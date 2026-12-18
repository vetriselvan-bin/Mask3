# MASKX – Phase 2B: PostgreSQL Reader Role Setup – Review Document

**Status: PREPARED, NOT EXECUTED.** Nothing in this phase has been run against PostgreSQL. No docker command was issued, no SQL was executed, no role, grant, setting or data was changed, and the root `.env` and both SQLite files are untouched. The only things that ran were `py_compile` on the script (compilation only) and the unit tests, which use fakes with `subprocess` hard-disabled (whole backend suite: **188 passed**, 0 skipped = 165 in the setup test module + 23 existing).

**Second review round (latest):** the audit now validates effective privileges on *every* non-system schema, and the `.env` rollback uses a compare-and-swap that closes the check-then-write race (section 2.6). The approved design is unchanged.

Files added by this phase: `scripts/setup_postgres_reader.py`, `backend/tests/test_setup_postgres_reader.py`, `docs/PHASE_2B_SETUP_REVIEW.md`. No existing application file was modified.

**Review revision (this document was updated after the first review round).** The script was improved in three areas, described in section 2.5: (1) an expanded permission audit that separates direct grants from privileges inherited through PUBLIC, (2) rollback-safe `.env` handling, and (3) duplicate-key detection that stops before any database access. The approved design is unchanged.

---

## 1. How the application picks its PostgreSQL credentials (task B)

| Step | Code |
|---|---|
| `.env` keys `PG_USER`, `PG_PASSWORD` | `backend/app/core/config.py` `Settings.pg_user` (default `maskx_reader`) and `Settings.pg_password` (`SecretStr`, default empty) |
| Guard | `Settings._reject_superuser` refuses `saffron` and `postgres` (case-insensitive) |
| URL | `backend/app/core/database.py` `build_postgres_target_url()` uses `settings.pg_user` and the password |
| Engine | `build_postgres_target_engine()` / `get_target_engine(TargetDialect.POSTGRESQL)` (read-only session option, 5 s connect timeout) |

So the application needs no code change: once `.env` contains `PG_USER=maskx_reader` and the generated `PG_PASSWORD`, every PostgreSQL engine it builds uses `maskx_reader`. The setup script reuses exactly this code (`Settings` and `build_postgres_target_engine`) for its final host-side login test, so it does not duplicate any engine or settings logic. A unit test (`test_app_settings_reject_admin_role_for_application_use`) confirms the URL uses `maskx_reader` and that `saffron` is rejected.

Existing files reviewed and left unchanged: `.env.example` (placeholders only, still correct), `.gitignore` (covers `.env`, `.env.*` and therefore the script's temporary `.env.tmp-*` file), `scripts/*.ps1`, `core/config.py`, `core/database.py`, `main.py`, the existing tests.

---

## 2. What the script will do

`scripts/setup_postgres_reader.py`, run with the backend virtualenv's Python (it imports the app's settings and SQLAlchemy for the last step).

### 2.1 Proposed SQL (the only statements that change the server)

Sent over stdin to `docker exec -i b1_smart_data_masking_pii-postgres-1 psql … -U saffron`, in **one transaction** (`BEGIN … COMMIT`, with `ON_ERROR_STOP=1`, so any error means nothing is committed):

```sql
BEGIN;
CREATE ROLE "maskx_reader" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT 10 PASSWORD '<SCRAM-SHA-256 verifier computed locally>';
GRANT CONNECT ON DATABASE "saffron_bank" TO "maskx_reader";
GRANT USAGE ON SCHEMA public TO "maskx_reader";
GRANT SELECT ON TABLE public."branches", public."customers", public."kyc_records",
  public."international_customers", public."accounts", public."cards", public."transactions",
  public."support_tickets", public."loan_applications" TO "maskx_reader";
ALTER ROLE "maskx_reader" SET default_transaction_read_only = on;
ALTER ROLE "maskx_reader" SET statement_timeout = '15s';
ALTER ROLE "maskx_reader" SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE "maskx_reader" SET lock_timeout = '3s';
ALTER ROLE "maskx_reader" SET search_path = public;
COMMIT;
```

For an existing, verified role with `--rotate-password` the only statement is
`ALTER ROLE "maskx_reader" WITH PASSWORD '<verifier>';`.

Deliberately absent (and asserted by tests): `REVOKE`, anything on `PUBLIC`, `TEMPORARY`, `ALTER DEFAULT PRIVILEGES`, `GRANT ... ON ALL TABLES`, INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER, `CREATE` privileges, role memberships, `pg_read_all_data`, `pg_write_all_data`, any `DROP`.

### 2.2 Password flow

1. `secrets.token_urlsafe(32)` gives a 43-character password with 256 bits of entropy. It is created at run time only.
2. The password is converted **locally** into a PostgreSQL SCRAM-SHA-256 verifier (PBKDF2-HMAC-SHA256, 4096 iterations, random 16-byte salt). Only the verifier goes into SQL. The plaintext never reaches `docker`, `psql`, the server, the server log (even if a statement errors) or the console.
3. The SQL travels on **stdin**. The command line contains no secret (see 2.4).
4. The plaintext is written only to the git-ignored root `.env` (`PG_PASSWORD`), and only after all verification has passed. The write is atomic: a temp file in the same folder, then `os.replace`. A failure leaves the original `.env` untouched. If the final host-side login fails, the original bytes are put back (section 2.5.2).
5. Every printed line passes through a redactor that removes the password, any `SCRAM-SHA-256$…` string and quoted `PASSWORD '…'` fragments. psql error text is reduced to its first line.
6. `.env` update rules: only the keys `PG_USER` and `PG_PASSWORD` are replaced in place (first occurrence), and everything else is kept byte-for-byte, including comments, key order and the file's CRLF line endings. A missing key is appended. (The existing comment line "# PG_PASSWORD is intentionally empty…" will remain and become stale; the script does not edit comments.)

### 2.3 Checks the script performs

**Preflight (read-only)**
- **First, before any docker or database call:** `.env` exists, is valid UTF-8 and is readable/writable; `PG_USER` and `PG_PASSWORD` are each defined at most once (section 2.5.3); neither is set in the process environment (it would override the file).
- `docker inspect` shows the container is `running` and `healthy`.
- Admin session over the local socket: database is `saffron_bank`, user is `saffron`, it is a superuser, server version is **15 or newer** (the audit reads `pg_parameter_acl`), and all 9 tables exist.
- Baseline: per-table row counts, and the **effective ACL entries** (defaults expanded) of the database, all schemas, all relations, **all sequences and all routines** in user schemas.

**Role audit (used for an existing role and again after creation)**
- Attributes: LOGIN yes; SUPERUSER, CREATEDB, CREATEROLE, INHERIT, REPLICATION, BYPASSRLS all no; connection limit 10; no `VALID UNTIL`.
- Memberships: member of no role (so no `pg_read_all_data` or `pg_write_all_data`), and no other role is a member of it.
- Role settings: exactly the five approved settings, database-wide, nothing extra.
- Owns no objects, has no `ALTER DEFAULT PRIVILEGES` entries.
- **Direct grants** (grantee is `maskx_reader` itself): exactly CONNECT on `saffron_bank`, USAGE on schema `public` and SELECT on the 9 tables (11 entries), none `WITH GRANT OPTION` (section 2.5.1).
- **Effective privileges** (direct plus inherited from PUBLIC, plus column-level grants): database CONNECT yes and CREATE no; schema `public` USAGE yes and CREATE no; **every other non-system schema USAGE no and CREATE no** (section 2.6.1); SELECT and nothing else on each of the 9 tables; no privilege at all on any other table, view, materialized view or foreign table; no `USAGE`/`UPDATE` on any sequence; no `SECURITY DEFINER` routine executable by the role.

**Functional checks, run as `maskx_reader`** (over the container's local socket, so no password is involved)
- `current_user` and `session_user` are `maskx_reader`; `is_superuser` is off; the five effective settings match.
- `SELECT count(*)` of all 9 tables as the reader equals the admin counts.
- Denial probes. Each runs in its own `BEGIN; … ROLLBACK;` and must fail with the expected SQLSTATE:

| Probe | Statement | Expected |
|---|---|---|
| default read-only | `INSERT INTO public.branches SELECT * FROM public.branches WHERE false` | `25006` (read-only transaction) |
| insert (privilege layer) | same, after `SET TRANSACTION READ WRITE` | `42501` |
| update | `UPDATE public.customers SET cust_nm = cust_nm WHERE false` | `42501` |
| delete | `DELETE FROM public.customers WHERE false` | `42501` |
| create table | `CREATE TABLE public.maskx_probe_tmp (id integer)` | `42501` |
| alter table | `ALTER TABLE public.branches ADD COLUMN maskx_probe integer` | `42501` |
| create schema | `CREATE SCHEMA maskx_probe_schema` | `42501` |
| create role | `CREATE ROLE maskx_probe_role` | `42501` |
| set role | `SET ROLE "saffron"` | `42501` |

  DML probes use `WHERE false`, so even a wrongly granted privilege could not change a row. DDL probes are transactional and rolled back. `TRUNCATE` and `DROP` are **not** attempted. They are covered by the catalog privilege audit (no TRUNCATE privilege; the role owns nothing).

**After the change**
- Effective ACL entries are compared to the baseline. Every entry not belonging to `maskx_reader` must be identical, `PUBLIC TEMPORARY` (and `PUBLIC CONNECT`) must be present before and after, and the role's own entries must be exactly: CONNECT on the database, USAGE on `public`, SELECT on the 9 tables.
- Row counts are re-read and must equal the baseline.
- **Only then** `.env` is updated, and finally a host-side login runs through the application's own `Settings` and `build_postgres_target_engine` (TCP `127.0.0.1:55432`, the real password). It checks `current_user`, `default_transaction_read_only = on`, not superuser, and the counts of all 9 tables. This is the only step that proves the password and TCP/SCRAM authentication work.

### 2.4 Exact commands that would be run

Docker commands (all arguments are fixed strings, run without a shell; the only variable part is stdin):

```text
docker inspect --format "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}" b1_smart_data_masking_pii-postgres-1
docker exec -i b1_smart_data_masking_pii-postgres-1 psql -X -q -U saffron   -d saffron_bank -At -F "|" -v ON_ERROR_STOP=1     < SQL on stdin   (admin: preflight, counts, ACL snapshot, audit, create/rotate)
docker exec -i b1_smart_data_masking_pii-postgres-1 psql -X -q -U maskx_reader -d saffron_bank -At -F "|" -v ON_ERROR_STOP=1     < SQL on stdin   (reader session check)
docker exec -i b1_smart_data_masking_pii-postgres-1 psql -X -q -U maskx_reader -d saffron_bank -At -F "|"                         < SQL on stdin   (each denial probe)
```

There is no `-h`, so psql uses the container's unix socket (`pg_hba: local all all trust`). There is no password, `PGPASSWORD` or connection string anywhere.

Commands for you to run, in this order, from `D:\MASKX`:

```powershell
# 1. Read-only rehearsal: preflight + baseline + plan. Changes nothing, but does run SELECTs in the container.
backend\.venv\Scripts\python scripts\setup_postgres_reader.py --dry-run

# 2. The real setup. You must type the role name to confirm (or pass --yes).
backend\.venv\Scripts\python scripts\setup_postgres_reader.py

# 3. Any time later: audit + probes only, never changes anything.
backend\.venv\Scripts\python scripts\setup_postgres_reader.py --verify-only

# only if the role is fine but .env has no working password:
backend\.venv\Scripts\python scripts\setup_postgres_reader.py --rotate-password
```

After a successful run, restart the backend (the settings are cached at process start).

### 2.5 Review improvements

#### 2.5.1 Expanded permission audit: direct grants vs. privileges inherited through PUBLIC

PostgreSQL's `has_*_privilege()` functions answer "can the role do this?" without saying why. The audit now asks two separate questions, in one read-only query.

**A. Direct grants (`direct_grants`).** Rows whose ACL grantee is the role's own OID (`aclexplode(<acl>) … WHERE grantee = <maskx_reader oid>`). PUBLIC is grantee `0`, so it can never appear here. NULL (default) ACLs yield no rows. Catalogs covered:

| Object | Catalog | Object | Catalog |
|---|---|---|---|
| databases | `pg_database` | types | `pg_type` |
| schemas | `pg_namespace` | languages | `pg_language` |
| tables, views, materialized views, foreign tables, **sequences** | `pg_class` | foreign-data wrappers / servers | `pg_foreign_data_wrapper`, `pg_foreign_server` |
| columns | `pg_attribute` | tablespaces | `pg_tablespace` |
| **functions / procedures (EXECUTE)** | `pg_proc` | large objects / server parameters | `pg_largeobject_metadata`, `pg_parameter_acl` |

The set must equal exactly `{CONNECT on saffron_bank, USAGE on schema public, SELECT on each of the 9 tables}`. The audit **fails closed** on any other direct grant (for example INSERT on a table, USAGE/SELECT/UPDATE on a sequence, EXECUTE on a routine, a column grant, CREATE or TEMPORARY on the database), on a missing approved grant, and on any grant `WITH GRANT OPTION`. Role memberships, ownership, default ACLs, `pg_read_all_data`/`pg_write_all_data`, schema CREATE and database CREATE continue to be checked as before.

**B. Effective privileges, each labelled `direct` or `inherited via PUBLIC`.** For tables/views, sequences (`USAGE`, `SELECT`, `UPDATE` tested separately), routines (`EXECUTE`, `SECURITY DEFINER` flag), schema CREATE and database CREATE, the audit takes the effective answer and then looks the privilege up in set A. If it is there the finding says `[direct]`, otherwise `[inherited via PUBLIC]`. Example findings:

```text
public.customers: privileges ['INSERT', 'SELECT'], expected ['SELECT'] (INSERT [inherited via PUBLIC])
sequence public.ticket_seq: write-capable privilege(s) ['USAGE'] inherited via PUBLIC
```

**C. PUBLIC defaults are reported, not rejected.** A privilege that exists only because PUBLIC holds it is **not** a failure by itself. Standard defaults such as TEMPORARY on the database, EXECUTE on routines, and USAGE on schema `public` produce informational lines (`[INFO ]`) only. Inherited access fails the audit only where it is dangerous: CREATE on the database or a schema, any table/view privilege other than SELECT on the nine tables (or any privilege on another relation), `USAGE`/`UPDATE` on a sequence (they allow `nextval()`/`setval()`), or a `SECURITY DEFINER` routine the role can execute. The script never revokes or changes PUBLIC. Typical output:

```text
[INFO ] direct grants to maskx_reader: 11 (expected 11: CONNECT on saffron_bank, USAGE on schema public, SELECT on 9 tables)
[INFO ] database saffron_bank CONNECT: effective=True, source=direct + PUBLIC
[INFO ] database saffron_bank TEMPORARY: effective=True, source=PUBLIC only
[INFO ] database saffron_bank CREATE: effective=False, source=none
[INFO ] schema public USAGE: effective=True, source=direct + PUBLIC
[INFO ] routines in user schemas executable by maskx_reader: N (N via PUBLIC, 0 direct)
```

(`public_grants` is a second query that lists what PUBLIC holds on the database, user schemas, relations, sequences and routines; it feeds these lines.) The before/after ACL snapshot now also includes **sequences and routines**, so any change to their ACLs during setup is detected and reported as "unrelated ACL entries changed".

#### 2.5.2 Rollback-safe `.env`

1. Before anything else the script reads `.env` as raw bytes (`original`). Nothing is parsed lossy; the exact bytes are kept in memory only.
2. After all verification passes, `update_env_file()` re-reads the file, **aborts if it differs from `original`** (something else edited it during setup, exit 5, nothing overwritten), renders only `PG_USER`/`PG_PASSWORD` (all other bytes, newline style, comments and unrelated settings unchanged) and writes it atomically (temp file in the same directory, `os.replace`). It returns the exact `original` and `updated` bytes.
3. The final host-side TCP login test then runs. **If it fails**, `restore_env_file()` writes `original` back with the compare-and-swap described in section 2.6.2 (it never overwrites a change made by someone else), and then re-reads the file to prove it equals `original` byte for byte. (Round 1 used "read, compare, `os.replace`", which had a race; see 2.6.2.)
4. Messages: on success `.env restored to its exact original bytes (the new password was discarded)` plus a warning that the role now has a password stored nowhere, so re-run with `--rotate-password`. The exit code stays 3 or 4 as before.
5. **If the restore itself fails** (permission error, concurrent edit, verification mismatch) the script prints a `CRITICAL` line saying `.env` still contains the new `PG_USER`/`PG_PASSWORD`, to inspect it manually, and exits with code 5. The temp file is always removed.
6. Neither the password nor the verifier is ever printed: every message passes through the redactor and the messages contain only error *type* names.

#### 2.5.3 Duplicate `PG_USER` / `PG_PASSWORD` detection

`render_env()` only updates the first occurrence, but dotenv-style parsers keep the **last** one, so a duplicated key would leave the application on a stale value even though setup reported success. `inspect_env_file()` therefore runs first and stops with exit 1, **before any docker or database call**, if:

- `PG_USER` or `PG_PASSWORD` is defined more than once (case-insensitive, optional `export ` prefix, comment lines ignored). The message names the key and the line numbers, never a value, e.g. `PG_PASSWORD defined 2 times (lines 6, 9) … Nothing was changed.`
- either key is also set in the **process environment**, which overrides `.env` in the application's settings and would make the final login test meaningless.
- `.env` is missing, not UTF-8, or not readable and writable.

This applies to every mode (`--dry-run`, `--verify-only`, `--rotate-password`, normal).

### 2.6 Second review round

#### 2.6.1 Effective schema privileges (`evaluate_role_state`)

The audit query already returned effective `USAGE` and `CREATE` (`has_schema_privilege`, i.e. direct plus PUBLIC) for **every** non-system schema (everything except `pg_*` and `information_schema`), but only `public` USAGE and any CREATE were evaluated, so USAGE on another schema was silently accepted. Now:

| Schema | USAGE | CREATE |
|---|---|---|
| `public` | must be `true` (finding: `no USAGE on schema public`) | must be `false` |
| every other non-system schema | must be `false` | must be `false` |
| `public` missing from the audit | finding `schema public not found in audit` | – |

Values must be exactly boolean (`None` or a missing key is a finding, never "fine"). Every finding states the source, taken from the direct-grant set:

```text
has USAGE on schema app (inherited via PUBLIC); only schema public may be usable
has USAGE on schema app (direct); only schema public may be usable      (+ "unexpected direct grant: schema app USAGE")
has CREATE on schema app (inherited via PUBLIC)
has CREATE on schema public (direct)
```

The tool still never changes PUBLIC: findings only stop the run (fail closed, exit 2 for an existing role). If a non-default PUBLIC grant such as `GRANT USAGE ON SCHEMA app TO PUBLIC` exists, you must remove it yourself.

#### 2.6.2 `.env` restore race: analysis and fix

**Round 1 had a race.** `restore_env_file()` did "read bytes, compare with what we wrote, `os.replace`". Another process could save `.env` between the compare and the replace, and its edit would be silently overwritten. The same window existed in the first write (`update_env_file`). This cannot be removed by comparing bytes alone, and editors do not honour advisory locks.

**Now (`compare_and_swap_file`, used for both the update and the restore):**
1. The new content is written to a temp file next to `.env`.
2. `.env` is atomically **renamed** to a unique `.env.quarantine-<random>` name (`os.replace`). From that instant nothing can modify the bytes being inspected through a normal save, and a process that has the file open on Windows makes this rename fail, which is safe.
3. The quarantined bytes are compared with what we expect. If they differ, the other process's version is **handed back untouched** (renamed back only if `.env` is still absent) and `EnvConflictError` is raised.
4. Otherwise the temp file is installed with **no-overwrite** semantics (`os.link`, which fails if the target exists; Windows `os.rename` as a fallback). If another process created `.env` in that tiny gap, their file wins, our previous version stays in quarantine and the message names it.
5. The quarantine file is re-read once more. If a process holding an old handle wrote into it during the swap, the file is **kept** (never deleted) and its name is reported.
6. On success the quarantine and temp files are removed; the result is verified byte for byte.

Guarantee: setup never overwrites or deletes bytes written by another process. If a conflict is detected the run reports `CRITICAL` / exit 5 and tells you what to inspect.

**Remaining limitations (cannot be removed without OS-level mandatory locking):**
- `.env` does not exist for a few microseconds during a swap. A process that opens it in exactly that window sees "file not found" (the dev servers read it only at start-up).
- On POSIX, a process that kept the old file open and writes **after** step 5 is not detected. On Windows an open handle blocks the rename (fail safe).
- In a conflict, a `.env.quarantine-*` file may remain. It can contain the new credentials, is covered by the `.env.*` rule in `.gitignore`, and should be merged/deleted by hand.
- The role/password remains out of sync with `.env` after a restore (by design; `--rotate-password` fixes it).

#### 2.6.3 Complete permission audit, re-checked

| Requirement | Where enforced |
|---|---|
| Direct grants are exactly the approved 11 (CONNECT, USAGE on `public`, SELECT on 9 tables), none with GRANT OPTION | `direct_grants` vs. `expected_direct_grants()`: unexpected, missing, grantable all fail |
| No other effective table/view/matview/foreign-table privilege; exactly SELECT on the 9 tables | `relations` check, labelled `[direct]` / `[inherited via PUBLIC]` |
| No `USAGE`/`UPDATE` on any sequence (direct or inherited) | sequences check plus direct-grant check (`SELECT` on a sequence, which only allows `currval`, is allowed only if inherited, never direct) |
| No routine privilege beyond PUBLIC's standard EXECUTE; no `SECURITY DEFINER` routine executable | any direct routine grant fails; `execute AND secdef` fails; standard PUBLIC EXECUTE on ordinary routines is reported as INFO only |
| Schema permissions | section 2.6.1 |
| Database: CONNECT yes, CREATE no; TEMPORARY is PUBLIC's default and only reported | database check |
| No role memberships (in either direction), no `pg_read_all_data`/`pg_write_all_data`, owns nothing, no default ACLs | memberships, `pg_has_role`, `pg_shdepend`, `pg_default_acl` checks |

One deliberate, documented limit: routine `EXECUTE` inherited from PUBLIC on **non-`SECURITY DEFINER`** routines is not rejected, because it is the standard PostgreSQL default (you asked that PUBLIC defaults not be rejected merely for existing). It is counted in the INFO output.

#### 2.6.4 New tests (34; fakes and temp files only)

- **Schemas** (16 cases): standard `public` plus unusable extra schemas passes; USAGE on another schema inherited via PUBLIC; direct USAGE on another schema (also reported as unexpected direct grant); CREATE on another schema, inherited and direct; USAGE and CREATE together; `public` without USAGE; `public` with CREATE, inherited and direct; empty schema list; missing or `None` values; audit SQL reports both privileges for every non-system schema and excludes none.
- **PUBLIC never modified** (11): for five inherited violations (schema USAGE, schema CREATE, sequence USAGE, SECURITY DEFINER routine, table INSERT) an existing role fails closed with exit 2, `.env` untouched and none of the SQL sent contains GRANT/REVOKE/ALTER/DROP/DDL/DML keywords; for a fresh setup the same violations fail verification (exit 4, `.env` untouched), exactly one mutating statement (the approved create transaction) was sent and it contains no `TO/FROM/ON PUBLIC`, REVOKE, TEMPORARY, default privileges; evaluation does not mutate its input.
- **Races** (7): an edit just before the swap is preserved for both update and restore; a `.env` recreated during the swap is not overwritten (previous version preserved in quarantine, nothing lost); a late write into the old file is preserved in quarantine; success leaves no temp or quarantine files and exact bytes; failure before any move leaves everything untouched; a login failure plus an edit during the restore gives `CRITICAL`, exit 5 and keeps the edit.

---

## 3. Idempotency and failure behaviour

| Situation | Behaviour | Exit |
|---|---|---|
| Docker CLI missing, container missing/stopped/unhealthy | Stops before any SQL | 1 |
| `.env` missing/unreadable, duplicate `PG_USER`/`PG_PASSWORD`, or either set in the process environment | Stops **before any docker/DB call**, names keys and line numbers (no values) | 1 |
| Not `saffron_bank`, admin not superuser, server < 15, tables missing | Stops before any change | 1 |
| Role does **not** exist | Create in one transaction, verify, then update `.env`, then host login test | 0 |
| Role exists and matches the design exactly, `.env` login works | Verify only. Nothing is changed, `.env` untouched. | 0 |
| Role exists but deviates in any way (superuser, extra direct grant, dangerous inherited privilege, membership, setting, connection limit…) | **Fail closed.** Lists each finding. Nothing is changed, not even with `--rotate-password`. | 2 |
| Role exists and matches, but `.env` password is empty or does not work | Nothing is changed. Tells you to re-run with `--rotate-password`. | 3 |
| `--rotate-password` on a verified role | Only `ALTER ROLE … PASSWORD`; then verify, then `.env` | 0 |
| Post-change verification fails (audit, ACLs, probes, counts) | `.env` is **not** updated. Prints the manual clean-up statements and does not run them. | 4 |
| `.env` write fails, or `.env` changed while setup ran | Password is not saved, nothing overwritten. Tells you to re-run with `--rotate-password`. | 5 |
| Host-side login fails after `.env` was updated | Reports the failure (error type only) and **restores the original `.env` bytes**; warns that the role needs `--rotate-password`. | 3 or 4 |
| Host-side login fails **and** the restore fails | `CRITICAL` message; `.env` still holds the new credentials. | 5 |
| You decline the confirmation | Nothing changed. | 130 |
| `--dry-run` / `--verify-only` | Never create, alter, rotate or write `.env`. They cannot be combined, and `--verify-only` cannot be combined with `--rotate-password`. | – |

The script never "repairs" an existing role by granting or revoking anything. It never drops anything, and it never edits PUBLIC privileges, other roles, tables, rows or schemas.

---

## 4. Tests (fakes only)

`backend/tests/test_setup_postgres_reader.py` (165 tests; the whole backend suite is 188 passed, 0 skipped; `python -m py_compile scripts/setup_postgres_reader.py` succeeds). `subprocess.run` and `Popen` are patched to raise for the whole module, so a real docker or psql call would fail the test. No test opens a database connection.

Covered:
- SCRAM verifier format and mathematical correctness (independent recomputation), password strength and uniqueness, redactor, identifier validation.
- The generated SQL: contains exactly the approved statements, contains none of the forbidden ones, rejects a malformed verifier (SQL-injection guard), parses with SQLGlot's PostgreSQL dialect (syntax only), read-only queries contain no mutating keywords, probes are rolled back and DML probes use `WHERE false`.
- Role evaluation: 29 individual deviations (each attribute, each membership, extra or missing table privilege, schema CREATE, settings drift, connection limit…) are each detected.
- Expanded audit (29 parametrized cases): an unexpected direct grant of every object type (database CREATE/TEMPORARY, schema CREATE, table INSERT, other table, column, sequence USAGE/UPDATE/SELECT, routine EXECUTE, type, language, FDW, server, tablespace, large object, parameter), a missing approved grant, GRANT OPTION, a missing `direct_grants` report, sequence USAGE/UPDATE and SECURITY DEFINER routines inherited via PUBLIC, and correct `[direct]` / `[inherited via PUBLIC]` labelling. A test confirms that standard PUBLIC defaults (database TEMPORARY, routine EXECUTE, schema USAGE) are reported as INFO but do not fail the audit. Others check that the audit SQL covers all 12 ACL catalogs with the grantee pinned to the role (never PUBLIC), that the ACL snapshot includes sequences and routines (and detects changes to them), and that no generated SQL ever grants to or revokes from PUBLIC.
- ACL comparison: PUBLIC TEMPORARY loss, unrelated ACL change and extra reader privilege are each detected.
- Schema privileges and PUBLIC immutability, compare-and-swap races: see section 2.6.4.
- `.env` rollback: login failure restores the exact original bytes (including a non-ASCII, no-final-newline file), no temp files remain, the new password and verifier are never printed; restore failure gives `CRITICAL` and exit 5 without leaking secrets and cleans its temp file; a concurrent edit is never overwritten (neither at update time nor at restore time); success keeps the new `.env`.
- Duplicate keys: 16 combinations (4 duplicate shapes, including lower-case and `export`, times 4 modes) stop before any docker call with no values in the message; commented-out keys are not duplicates; a process-environment override, a non-UTF-8 file and an unwritable file are refused.
- `.env` rendering: only the two keys change, CRLF preserved, missing keys appended, a failed replace leaves the original intact and removes the temp file.
- End-to-end flows with a fake executor: fresh setup (password absent from every argument, every stdin, stdout and stderr; verifier matches the password written to `.env`; local socket only; exactly one create statement; `.env` differs in exactly one line), wrong `PG_USER` in `.env` corrected, declined confirmation, dry-run, verify-only, existing clean role, existing role with elevated privileges (fails closed, nothing mutated), missing password (requires explicit rotation), rotation, Docker unavailable/unhealthy, an un-rejected probe, PUBLIC TEMPORARY removed, count mismatch, `.env` write failure, host-login failure, option conflicts, and that `SubprocessExecutor` never uses a shell.

**What the tests cannot prove** (needs the real server; the `--dry-run` then the real run will exercise it):
- That every catalog query is accepted by PostgreSQL 16.15 (the SQL was syntax-checked only).
- That a SCRAM verifier accepted by the server is the one psql/libpq will authenticate against (the host login test at the end proves it).
- The exact text psql prints for errors (the script reads the five-character SQLSTATE after `\set VERBOSITY verbose`; if the format differs, the probes fail closed and `.env` is not updated).

---

## 5. Concerns for your review

1. **`GRANT CONNECT … TO maskx_reader` rewrites the stored database ACL.** The database currently has `datacl = NULL` (defaults). Any explicit GRANT materialises the default entries into an explicit list. The *effective* permissions of everyone else, including `PUBLIC TEMPORARY` and `PUBLIC CONNECT`, stay identical, and the script proves it by comparing effective ACLs before and after. But the stored `datacl` value will no longer be `NULL`. The same applies to `public`'s schema ACL and the 9 tables' `relacl`, which become explicit lists. This follows from the approved grants. If "do not change any shared database ACL" is meant literally at the byte level, the alternative is to skip the explicit `GRANT CONNECT` (PUBLIC already has it). Please confirm which you want. I kept the approved design.
2. **Probes run write-shaped statements against the live database** (inside rolled-back transactions as the reader). If grants were wrong, DML probes still cannot change rows (`WHERE false`) and DDL is rolled back, but a misconfigured role could briefly take locks on `branches` or `customers`. `TRUNCATE` and `DROP` are deliberately not attempted.
3. **The reader's local-socket session is passwordless** (container `trust` rule), so functional checks do not prove password auth. Only the final host-side TCP login does. If it fails, `.env` is now restored to its original bytes, but the role keeps the new (unsaved) password, so `--rotate-password` is needed afterwards.
4. **Verification failure after creation leaves the role in place.** I chose not to auto-drop it (fail closed, no automatic destructive action). The manual statements are printed. Because creation is one transaction, a half-created role cannot exist, so this should only happen if the server's defaults differ from what the audit expects.
5. **Roles are cluster-wide.** `maskx_reader` can also connect to the default `postgres` database via PUBLIC's CONNECT, which this task must not change. It has no privileges there beyond PUBLIC defaults. The audit only inspects `saffron_bank`.
6. **Plaintext password at rest in `.env`** (normal for local development; gitignored). Windows file permissions are not tightened by the script.
7. **Not part of this task, still open from the Phase 2A report:** a runtime application-side guard that refuses to serve queries if the connected role is elevated, validators for placeholder/empty `JWT_SECRET` and `HMAC_SECRET`, test isolation from the real `.env`, `PG_STATEMENT_TIMEOUT` settings. The role-level `statement_timeout = 15s` set by this script covers the timeout for now.
8. After setup, `GET /api/health` will report `target_postgresql.configured: true` (it only checks that a password exists). `connectivity` stays `not_tested`.
9. The Phase 1 dev servers are still running with the old cached settings and need a restart after the real run.
10. **New audit queries are untested against a real server** (only syntax-checked with SQLGlot and exercised with fakes): the 12 catalog queries incl. `pg_parameter_acl` (PostgreSQL 15+, hence the new minimum version; the server is 16.15). Any query error stops the run before changes (the audit runs before creation on an existing role, and after creation otherwise, where it would leave the new role in place with `.env` not updated, per concern 4).
11. **Strictness of inherited-PUBLIC checks.** A non-default PUBLIC grant such as `GRANT USAGE ON SEQUENCE … TO PUBLIC` or a SECURITY DEFINER routine executable by PUBLIC (which fails the audit) would block setup. That is intended (fail closed), and the fix would be made by you outside this tool, since the tool never edits PUBLIC.
12. Application APIs remain metadata-only; this phase adds no API, no endpoint and no code that reads customer rows. The script reads only `count(*)` values and catalog data, and never prints a row.

---

## 6. Changed files

| File | Change |
|---|---|
| `scripts/setup_postgres_reader.py` | new, revised in this review round (not executed) |
| `backend/tests/test_setup_postgres_reader.py` | new, extended from 67 to 131 (round 1) and to 165 tests (round 2; fakes only) |
| `docs/PHASE_2B_SETUP_REVIEW.md` | new, updated in this review round |

Validation performed in round 2: `python -m py_compile scripts/setup_postgres_reader.py` (compilation only), `pytest tests/test_setup_postgres_reader.py` (**165 passed**), full backend `pytest` (**188 passed**, 0 skipped). (Round 1: 131 and 154.) The script was never run in any mode, no docker or psql command was issued, and the root `.env` was not touched (all tests use temporary files). Compiling created `scripts/__pycache__/` (a Python bytecode cache, gitignored by nature of `__pycache__`; safe to delete).

Unchanged: `.env`, `.env.example`, `.gitignore`, all application code, all existing tests, the SQLite databases, the PostgreSQL container and its data.
