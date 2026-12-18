# MASKX – Phase 2A: Database Integration Inspection Report

Date: 2026-12-13. **Inspection only.** No role, table, schema, record or file was created, altered or deleted.

What was actually executed during this phase:
- SQLite: opened read-only through the application's own engine (`mode=ro`, `PRAGMA query_only=1`). Only `SELECT`, `PRAGMA table_info/foreign_key_list/foreign_key_check` and catalog reads were run.
- PostgreSQL: catalog and `SELECT count(*)` queries only, run with `docker exec ... psql -U saffron` over the container's local socket. The admin password was never needed, read or printed.
- One real connection attempt through the application's configured PostgreSQL settings (see section 4). It failed, as expected.
- Secrets are not shown anywhere in this report (only whether a value is set and its length).

---

## 1. Existing SQLAlchemy architecture

Reviewed: `backend/app/core/config.py`, `core/database.py`, `main.py`, `requirements.txt`, root `.env`, `.env.example`, `docs/ARCHITECTURE.md`.

| Item | Current state |
|---|---|
| Settings | `Settings(BaseSettings)` reads root `.env` and environment variables. Secrets are `SecretStr`. `get_settings()` is `lru_cache`d. |
| Validators | `PG_USER` may not be `saffron` or `postgres`. `META_DB_PATH` must differ from `SQLITE_TARGET_PATH`. Relative paths resolve against the project root. |
| URL builders | `build_meta_url`, `build_sqlite_target_url` (adds `mode=ro&uri=true`), `build_postgres_target_url` (`postgresql+psycopg2`, password taken from `SecretStr`). |
| Engine builders | `build_meta_engine`, `build_sqlite_target_engine` (a `connect` listener sets `PRAGMA query_only=ON`), `build_postgres_target_engine` (`pool_pre_ping`, `connect_timeout`, `options=-c default_transaction_read_only=on`, `application_name=maskx`). |
| Cached accessors | `get_meta_engine()`, `get_target_engine(TargetDialect)` cached with `lru_cache`. `reset_engine_caches()` for tests. |
| Session factories | `meta_session_factory()`, `target_session_factory(dialect)`, and the FastAPI dependency `get_meta_session()` (not yet used by any route). |
| ORM base | `MetaBase(DeclarativeBase)` exists for metadata models. `app/models/` has no models yet. |
| App wiring | `main.py` configures logging and CORS, adds request-context middleware and error handlers, and includes the `/api` router. **No database is touched at startup.** Only `GET /api/health` exists, and it reports "configured" and never connects. |
| Dependencies | `SQLAlchemy>=2.0.30`, `psycopg2-binary`, `sqlglot`, `pydantic(-settings)`, `PyJWT`, `bcrypt`, `fastapi`, `uvicorn`, test packages. Installed: SQLAlchemy 2.0.59, psycopg2-binary 2.9.13, sqlglot 30.40.0 on Python 3.14. |
| `.env` | Contains all keys. `PG_PASSWORD` is **empty**. `JWT_SECRET` and `HMAC_SECRET` are set (64 characters each). `PG_USER=maskx_reader`. |
| `.env.example` | Placeholders only (`<set-in-phase-2>`, `<generate-...>`). |
| `docs/ARCHITECTURE.md` | Consistent with the code. It contains the reader-role plan. Section 8 below refines it. |

**Conclusion:** the connection layer already exists. Phase 2B+ should extend it (connectors, introspection, guards, API) and **not** build a second engine or settings mechanism.

---

## 2. Actual SQLite connection configuration

| Item | Value |
|---|---|
| Configured path | `SQLITE_TARGET_PATH=Dataset/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db` (resolved: `D:\MASKX\Dataset\B1_Smart_Data_Masking_PII\sql\sqlite\saffron_bank.db`) |
| File exists / readable | yes / yes, 29,487,104 bytes |
| Effective URL | `sqlite:///file:D:/MASKX/Dataset/.../saffron_bank.db?mode=ro&uri=true` |
| Connection test (actual) | **Connected successfully** via the application's `get_target_engine(SQLITE)`. |
| Read-only guard | `PRAGMA query_only` returned `1` on the app engine. `mode=ro` is set in the URL. |
| Foreign-key enforcement | `PRAGMA foreign_keys` is `0` on the app engine (SQLite default). Not needed for read-only use. |
| Duplicate copy | `D:\MASKX\data\saffron_bank.db` has an identical SHA-256 (`8E7434D0…8DCE`). The app does not use it. |
| Integrity after inspection | The SHA-256 of the original is unchanged. No `-journal`, `-wal` or `-shm` side files were created. |

---

## 3. SQLite table verification and row counts

Counts come from the app's read-only connection and match the Phase 0 report and the README.

| Table | Rows | Expected | Match | Columns | Primary key | Foreign keys |
|---|---:|---:|:--:|---:|---|---|
| accounts | 8,000 | 8,000 | yes | 14 | account_no | customer_id → customers; branch_code → branches |
| branches | 60 | 60 | yes | 11 | branch_code | none |
| cards | 6,000 | 6,000 | yes | 14 | CARD_REF | CUSTOMER_ID → customers; LINKED_ACCT → accounts |
| customers | 5,000 | 5,000 | yes | 20 | customer_id | home_branch → branches |
| international_customers | 300 | 300 | yes | 12 | customer_id | customer_id → customers |
| kyc_records | 5,400 | 5,400 | yes | 11 | kyc_id | customer_id → customers |
| loan_applications | 1,500 | 1,500 | yes | 15 | app_id | customer_id → customers |
| support_tickets | 3,000 | 3,000 | yes | 11 | ticket_id | customer_id → customers |
| transactions | 100,000 | 100,000 | yes | 12 | txn_id | account_no → accounts |
| **Total** | **129,260** | 129,260 | yes | **120** | | |

- 9 tables, no views or triggers. `PRAGMA foreign_key_check` found 0 violations.
- The table list, per-table column counts and total column count (120) match the Phase 0 report.

---

## 4. Actual PostgreSQL connection configuration

### Docker Compose
- File: `Dataset/B1_Smart_Data_Masking_PII/docker-compose.yml`. No `.env` exists next to it, so the defaults apply.
- Services defined: `postgres` (`postgres:16.15`) and `mysql` (`mysql:8.0.46`).
- Volumes: named `pgdata` and `mysqldata`. Init scripts are mounted read-only.
- Ports bind to `127.0.0.1` only.

### Container status (actual)
| Item | Value |
|---|---|
| Container | `b1_smart_data_masking_pii-postgres-1` |
| Status | Up 38 minutes, **healthy** |
| Mapping | `127.0.0.1:55432 -> 5432` |
| Only `postgres` is running | `mysql` is not running (not needed). |
| Other containers on the machine | `neurotwin_postgres` (host port 5432) and `neurotwin_neo4j`. They are unrelated, were not touched, and do not conflict. |

### Server facts
| Item | Value |
|---|---|
| Version | PostgreSQL 16.15 (Debian) |
| Database name | `saffron_bank` (owner `saffron`, about 40 MB). The default `postgres` database also exists. |
| Host / port (for the app) | `127.0.0.1` : `55432` |
| Application role configured | `maskx_reader` (`.env`) |
| Admin role | `saffron` (compose default `PG_USER`). Used only for inspection, via the container's local socket. |
| `password_encryption` | `scram-sha-256` |
| `ssl` | off (acceptable for loopback only) |
| `max_connections` | 100 |

### Real connection test through the application's configuration
- Result: **FAILED** with `OperationalError … fe_sendauth: no password supplied`.
- Meaning: TCP and the PostgreSQL server are reachable, and the server demanded password authentication. The role `maskx_reader` does not exist and `PG_PASSWORD` is empty. No session was opened, which was confirmed by `pg_stat_activity`.
- **PostgreSQL connectivity of the MASKX application is therefore NOT established.** Only server reachability and the catalog inspection through the admin role were verified.

### `pg_hba.conf` (rules only)
```
local   all  all                    trust
host    all  all  127.0.0.1/32      trust
host    all  all  ::1/128           trust
host    all  all  all               scram-sha-256
```
The `trust` lines apply only to connections that originate inside the container. A connection from the Windows host through Docker's port mapping arrives from the bridge gateway and falls to the last rule, `scram-sha-256`. The failed test above confirms that behaviour.

---

## 5. PostgreSQL role and privilege inspection

| Check | Result |
|---|---|
| Non-system roles | Exactly one: `saffron`. It has SUPERUSER, CREATEROLE, CREATEDB, LOGIN, REPLICATION and BYPASSRLS, with no connection limit and no expiry. |
| `maskx_reader` role | **Does not exist.** |
| Role- or database-level settings (`pg_db_role_setting`) | None. |
| Database ACL (`saffron_bank`) | `NULL`, so PostgreSQL defaults apply: **PUBLIC has CONNECT and TEMPORARY.** |
| Schema `public` | Owner `pg_database_owner`. ACL `pg_database_owner=UC`, `PUBLIC=U`. Every role can use the schema, but only the owner can create objects (PostgreSQL 16 default). |
| Table ACLs | All 9 tables are owned by `saffron` with a default (owner-only) ACL. **No role other than the owner and superusers can read them today.** |
| Default privileges (`pg_default_acl`) | none |
| Row-level security | Disabled on all 9 tables. 0 policies. |
| Functions in `public` | 0. Event triggers: 0. |
| Server settings | `statement_timeout=0`, `idle_in_transaction_session_timeout=0`, `default_transaction_read_only=off`, `log_connections=off`, `log_statement=none`, `search_path="$user", public` |

---

## 6. Database schema verification (SQLite vs PostgreSQL)

| Check | SQLite | PostgreSQL | Result |
|---|---|---|---|
| Table names | 9 | 9 (`public` only, no other schema) | identical |
| Row counts | 129,260 total | 129,260 total, per-table identical | identical |
| Column names and order | 120 | 120 | **identical in all 9 tables** |
| Primary keys and foreign keys | as in section 3 | same 9 PKs and 10 FKs (+1 UNIQUE on `branches.ifsc`) | identical |
| Indexes | 20 (including auto indexes) | 20 | same count |
| Identity, default or generated columns | none | none | n/a |

Type mapping observed (these are what the abstraction layer must reconcile):

| SQLite declared | PostgreSQL | Columns | Handling needed |
|---|---|---:|---|
| `VARCHAR(n)` | `character varying` | 85 | none |
| `DECIMAL(p,s)` | `numeric` | 11 | PostgreSQL returns `Decimal`, SQLite returns float. Normalise. |
| `DATE` | `date` | 10 | SQLite returns text (ISO), PostgreSQL returns `date` |
| `TIMESTAMP` | `timestamp without time zone` | 4 | same as above |
| `INTEGER` | `integer` | 4 | none |
| `TEXT` | `text` | 5 | none |
| `TEXT` (`kyc_meta`) | **`jsonb`** | 1 | PostgreSQL returns a parsed `dict`, SQLite returns a JSON string. Normalise before masking. |

Free-text lengths are small (longest `ticket_text` is 300 characters, longest `notes` is 115), so no streaming concerns.

---

## 7. Existing configuration issues

| # | Severity | Issue | Recommendation |
|---|---|---|---|
| 1 | High | `PG_USER` validation only blocks the names `saffron` and `postgres`. A differently named superuser, or a role with CREATE or write grants, would pass. | In Phase 2B add a **runtime guard**: after connecting, query `pg_roles` for the current role and refuse to serve queries if `rolsuper`, `rolcreaterole`, `rolcreatedb`, `rolbypassrls` or `rolreplication` is true, or if the role has any write privilege on the target tables (`has_table_privilege`). |
| 2 | High | `default_transaction_read_only=on` set in the connection `options` is a client-side hint. A session can undo it with `SET`. | Treat it as defence in depth. The real controls are the role's grants and role-level settings (section 8). Test that writes are denied. |
| 3 | Medium | `.env.example` placeholders such as `<set-in-phase-2>` and `<generate-a-long-random-string>` would load as literal secrets if copied unchanged. | Add validators: reject placeholder, empty or short `JWT_SECRET` and `HMAC_SECRET` when `APP_ENV != test`. |
| 4 | Medium | Tests read the developer's real `.env` file (`get_settings()` uses `env_file`). Once `PG_PASSWORD` is real, unit tests could pick it up. | In `conftest.py`, point settings at a non-existent env file (for example through a `MASKX_ENV_FILE` variable), or construct `Settings(_env_file=None)`. |
| 5 | Medium | The SQLite `connect` listener (`PRAGMA query_only`) was marked `pragma: no cover` and had never run. It has now been exercised (`query_only=1`). It needs a test. | Add a test (against a temp copy, never the original) that proves a write is rejected. |
| 6 | Medium | The metadata engine has no SQLite pragmas (no `foreign_keys=ON`, no WAL, no busy timeout). | Add a `connect` listener for the metadata engine only (section 9). |
| 7 | Low | `/api/health` reports `configured: true` for SQLite and metadata without checking that the files or directories exist. | Report real file existence (no connection). Keep `connectivity: not_tested` unless an explicit test endpoint is called. |
| 8 | Low | The PostgreSQL engine has no `statement_timeout`, and the SQLite engine has no equivalent row or time limit. | Add settings such as `PG_STATEMENT_TIMEOUT_MS` and `QUERY_ROW_LIMIT`. |
| 9 | Low | `create_engine(..., future=True)` is redundant in SQLAlchemy 2.x. | Harmless. Remove during cleanup. |
| 10 | Low | PUBLIC retains `CONNECT` and `TEMPORARY` on `saffron_bank`. | See section 8 (optional hardening). |
| 11 | Info | The SQLite target points into `Dataset/` (the original) while an identical copy exists in `data/`. | Keep the `Dataset/` path as the single source. Opening is read-only, and nothing is written next to it. Do not set the read-only file attribute, because that would modify the original file's metadata. |
| 12 | Info | The Phase 1 dev servers are still running on ports 8000 and 5173 (Vite on `::1` only). | Restart them after Phase 2B changes `.env`. |
| 13 | Info | Superuser `saffron` password is the compose default (a throwaway for local use). | For Phase 2B the admin SQL can run through the container's local-socket trust (`docker exec … psql -U saffron`), so no admin password needs to be handled. |

No secrets were found in the tracked files. `.env` is git-ignored (verified in Phase 1).

---

## 8. Recommended PostgreSQL reader role permissions

Proposal only. **Nothing has been created.** The SQL below is for review and will be run in Phase 2B only after you approve it.

### Role definition
```sql
CREATE ROLE maskx_reader
  LOGIN
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 10
  PASSWORD '<generated at run time; never stored in the SQL file>';
```

### Privileges (least privilege)
```sql
GRANT CONNECT ON DATABASE saffron_bank TO maskx_reader;
GRANT USAGE   ON SCHEMA public         TO maskx_reader;
GRANT SELECT  ON public.branches, public.customers, public.kyc_records,
                 public.international_customers, public.accounts, public.cards,
                 public.transactions, public.support_tickets, public.loan_applications
      TO maskx_reader;
-- explicitly NOT granted: INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER,
--   CREATE on schema/database, any role membership (no pg_read_all_data, no pg_write_all_data).
```
Use explicit table names and not `GRANT SELECT ON ALL TABLES`, so that tables added later are not exposed automatically. Do not use `ALTER DEFAULT PRIVILEGES`.

### Role-level guard rails
```sql
ALTER ROLE maskx_reader SET default_transaction_read_only        = on;
ALTER ROLE maskx_reader SET statement_timeout                    = '15s';
ALTER ROLE maskx_reader SET idle_in_transaction_session_timeout  = '30s';
ALTER ROLE maskx_reader SET lock_timeout                         = '3s';
ALTER ROLE maskx_reader SET search_path                          = public;
```

### Optional hardening (changes the database ACL, so needs explicit approval)
```sql
REVOKE TEMPORARY ON DATABASE saffron_bank FROM PUBLIC;   -- reader could otherwise create temp tables
```
This changes a database-level ACL (shared with all roles), not any table, row or schema. The alternative is to leave it and document it.

### Why the masking still lives in the application
The reader must be able to read raw values, because masking is applied by the MASKX backend per application role (Admin, Support, Analyst). PostgreSQL has only this one reader role, so **the backend is the enforcement point**. The reader credentials must stay server-side and the API must authenticate before it serves query results (Authentication is a later phase, so the Phase 2 API must expose metadata only, no row data).

### Acceptance tests for Phase 2B
1. The role exists with all of: not superuser, no createdb, no createrole, no bypassrls, no replication.
2. A real connection with the new credentials works, and `SELECT count(*)` on all 9 tables matches the expected counts.
3. `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `CREATE TABLE`, `DROP TABLE` and `ALTER TABLE` are each denied, run on a rolled-back or no-op target so no data can change.
4. `SHOW default_transaction_read_only` returns `on` and `SHOW statement_timeout` returns `15s`.
5. A catalog query shows no write privileges for the role on any of the 9 tables.
6. Row counts and a checksum of the 9 tables are identical before and after.

---

## 9. Metadata database (`maskx_meta.db`) initialization plan

Current state: configured by `META_DB_PATH=data/maskx_meta.db` and resolves to `D:\MASKX\data\maskx_meta.db`. The file does **not** exist. `data/` exists and is git-ignored (only `.gitkeep` is tracked). `MetaBase` exists. No models exist. Nothing creates the file at application startup, and that should stay true.

### Principles
1. **Explicit initialization only.** A dedicated script, `scripts/init_meta_db.py`, creates the file. The API process never creates or migrates it. If the file is missing at runtime, the API reports "metadata database not initialised" and does not create it silently.
2. **Never near banking data.** The script refuses to run if the resolved path equals `SQLITE_TARGET_PATH`, is inside `Dataset/`, or is a file that already contains banking tables (`customers`, `transactions`, etc.).
3. **Idempotent and non-destructive.** It uses `checkfirst` table creation and a `schema_version` table. There is no `drop_all`. A `--check` mode only reports state.
4. **Pragmas (metadata engine only):** `foreign_keys=ON`, `journal_mode=WAL`, `busy_timeout`, `synchronous=NORMAL`.
5. **No target-DB credentials stored.** The `db_connections` table stores non-secret descriptors (name, dialect, host, port, database name, role name). Passwords stay in `.env`.
6. **Keys stay out of the database.** `HMAC_SECRET` and `JWT_SECRET` remain in the environment.

### Proposed tables (to be created in a later phase, not now)
| Table | Purpose |
|---|---|
| `schema_version` | Applied schema versions |
| `app_users`, `app_credentials` | Seed users and roles from `users.csv` (without credentials). Credentials (bcrypt hash) are in a separate table. |
| `db_connections` | Non-secret connection descriptors for the two targets |
| `column_tags` | (connection, table, column) → sensitivity level, category, confidence, source (auto/manual), status |
| `scan_runs` | Scan history |
| `masking_policies` | role × sensitivity level → action (none, partial, redact, hash) |
| `query_audit_log` | Who ran what, which role view, how many values masked (the query text is stored scrubbed of PII). |
| `risk_events`, `risk_policies`, `alerts` | Zero-trust engine (later) |

Audit tables should be append-only (SQLite triggers that reject `UPDATE` and `DELETE`).

### Seeding rule
`users.csv` is read only to seed `app_users` (username, display name, role, email). No password exists in it. Credentials are set by a separate prompt-driven script that stores a bcrypt hash, and nothing is hard-coded or committed.

---

## 10. Exact implementation steps for Phase 2B onward

Each step ends with tests and a report and waits for your confirmation.

### Phase 2B – PostgreSQL reader role (needs your approval of section 8 before running)
1. Write `scripts/sql/pg_create_reader_role.sql` containing the statements in section 8, with no password in the file.
2. Write `scripts/setup_pg_reader.py`. It generates a random password, sets it with `ALTER ROLE … PASSWORD` over **stdin** to `docker exec … psql -U saffron` (the local-socket path, so no admin password and no secret on a command line), then writes `PG_PASSWORD` to the git-ignored `.env` only. Re-running must be safe (create if not exists, then re-apply grants).
3. Write `scripts/verify_pg_reader.py` implementing acceptance tests 1–6.
4. Run it, then record the results: before and after row counts and checksums of the 9 tables.
5. Add the runtime guard (issue 1) and the settings fixes (issues 3, 4, 8).

### Phase 2C – Metadata database initialization
1. Add the metadata engine pragmas listener and the path-safety guards.
2. Add the initial models (`schema_version`, `app_users`, `app_credentials`, `db_connections`) and `scripts/init_meta_db.py` with `--check`.
3. Tests run against a temp file. Verify the script refuses banking-DB paths and is idempotent.
4. Create `data/maskx_meta.db` only when you approve this step.

### Phase 2D – Database abstraction layer (`services/database/`)
1. Define a connector interface plus `SqliteConnector` and `PostgresConnector` that reuse the existing `get_target_engine`.
2. Schema introspection using the SQLAlchemy inspector: tables, columns, types, PKs, FKs, with row counts on request.
3. Normalisation of values across backends: `Decimal` vs float, `date` vs ISO text, `jsonb` dict vs JSON string, and the quoted upper-case `cards` columns.
4. Safe sampling: a hard row limit, statement timeout, identifier validation against the introspected schema, and no raw values written to logs.
5. Parity tests: the same logical queries return equal normalised results on SQLite and PostgreSQL.

### Phase 2E – API and frontend
1. Endpoints, metadata only (no row data until authentication exists): `GET /api/connections`, `POST /api/connections/{name}/test` (an explicit connection test), `GET /api/connections/{name}/schema`.
2. Update `/api/health` to report file existence and stay non-connecting.
3. Wire the Database Connections page: status per target, last test result, table and row-count list.
4. Safe errors: no host, user or password in responses or logs.

### Phase 2F – Verification
1. Backend: unit tests (no database), SQLite integration tests against the real read-only file, PostgreSQL integration tests marked `integration` (skipped when `PG_PASSWORD` is not set), and a test that proves SQLite writes are rejected on a temp copy.
2. Frontend: `npm run build`, route smoke test and the connections page rendering.
3. Final checks: SHA-256 of the SQLite original and PostgreSQL checksums unchanged. Report every test as PASS, FAIL or NOT RUN.

### Decisions needed from you
1. Approve the reader role in section 8, with or without the optional `REVOKE TEMPORARY … FROM PUBLIC`.
2. Confirm Phase 2B should use `docker exec … psql -U saffron` over the local socket (recommended) rather than a host connection with the admin password.
3. Confirm that Phase 2E exposes metadata only and that row data waits for authentication.
