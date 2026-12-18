# MASKX – Phase 2C: Metadata Database Foundation

**Status: implemented and tested; the metadata database has NOT been created yet.** The only database-touching command that was run against real paths is `scripts/init_meta_db.py --check`, which validates and reads `users.csv` but creates nothing (`data/` still contains only `.gitkeep` and the existing `saffron_bank.db` copy). All tests use temporary SQLite files.

---

## 1. Files created and modified

**Created**

| File | Purpose |
|---|---|
| `backend/app/models/meta.py` | SQLAlchemy models: `SchemaVersion`, `AppUser`, `AppCredential`, `DbConnection` (registered on the existing `MetaBase`) |
| `backend/app/services/metadata/__init__.py` | package marker (nothing runs at import) |
| `backend/app/services/metadata/paths.py` | fail-closed path validation and read-only inspection of an existing file |
| `backend/app/services/metadata/bootstrap.py` | `initialize_meta_database()`: idempotent creation of missing tables, schema version, integrity checks |
| `backend/app/services/metadata/seed.py` | `users.csv` parser/validator, user seeding, connection descriptors |
| `backend/app/services/metadata/credentials.py` | bcrypt hashing/verification, password policy, `set_credential()` |
| `scripts/init_meta_db.py` | explicit initialisation command (`--check`, `--users-csv`, `--skip-users`, `--skip-connections`) |
| `scripts/set_user_password.py` | explicit, interactive credential command (`--username`, `--update`) |
| `backend/tests/test_meta_db.py` | 85 tests |
| `docs/PHASE_2C_REPORT.md` | this report |

**Modified**

| File | Change |
|---|---|
| `backend/app/core/database.py` | `build_meta_engine()` now enables `PRAGMA foreign_keys = ON` on every connection (SQLite ignores foreign keys otherwise). No second engine or session factory was added; everything reuses `build_meta_engine`, `MetaBase` and `get_settings`. |
| `backend/app/models/__init__.py` | imports the models so they register on `MetaBase`; docstring updated |
| `README.md` | short "Metadata database (Phase 2C)" section |

Not changed: `.env`, `.env.example`, `.gitignore` (already ignores `data/*`, `*.db`), `core/config.py`, `main.py` (no start-up hook), `api/*`, the frontend, the banking datasets, and all Phase 2B files.

---

## 2. Metadata schema and relationships

```text
schema_version                 app_users                          app_credentials
--------------                 ---------                          ---------------
id            PK               id            PK                   id                  PK
version       UNIQUE, >= 1     username      UNIQUE, lowercase,   user_id             FK -> app_users.id
description                                    3..64 chars                              ON DELETE CASCADE, UNIQUE
applied_at                     display_name  non-blank            password_hash       60-char bcrypt ($2a/$2b/$2y)
                               role          Admin|Support|Analyst hash_algorithm     = 'bcrypt'
                               email         UNIQUE, nullable,    password_changed_at
                                             lowercase, has '@'   created_at, updated_at
db_connections                 is_active     0|1
--------------                 created_at, updated_at             app_users 1 ---- 0..1 app_credentials
id            PK
name          UNIQUE (also unique case-insensitively via lower(name))
db_type       sqlite|postgresql
host, port (1..65535), database_name      -- postgresql only
sqlite_path                               -- sqlite only
is_active     0|1
created_at, updated_at
```

- **Foreign key:** `app_credentials.user_id -> app_users.id` (cascade delete, one credential per user). Foreign keys are enforced on every connection and verified (`PRAGMA foreign_keys`, `PRAGMA foreign_key_check`) during initialisation.
- **Shape rule on `db_connections`** (CHECK): a SQLite descriptor needs `sqlite_path` and must have no host/port/database; a PostgreSQL descriptor needs host, port and database name and must have no `sqlite_path`.
- **Indexes:** `ix_app_users_role`, `ix_app_users_is_active`, `ix_db_connections_db_type`, `ix_db_connections_is_active`, plus the unique indexes behind each UNIQUE constraint and `uq_db_connections_name_lower`.
- **Timestamps:** `created_at`/`updated_at` are naive UTC; the ORM sets them and `updated_at` changes on update; a `CURRENT_TIMESTAMP` server default covers rows inserted by plain SQL.
- **No credential material anywhere except `app_credentials.password_hash`.** The CHECK constraint rejects anything that is not a 60-character bcrypt string, so a plaintext password cannot be stored. `db_connections` has no password, user, token or connection-string column. PostgreSQL credentials stay in the git-ignored `.env` and the connection still uses the `maskx_reader` settings.
- **Seed content:** `schema_version` row 1; the users from `users.csv`; two connection descriptors (`saffron_bank_sqlite` with the project-relative file path, `saffron_bank_postgresql` with host 127.0.0.1, port 55432, database `saffron_bank`). No user name or password is part of a descriptor.

---

## 3. Initialisation instructions

Nothing runs automatically. FastAPI start-up never creates or migrates the database (a test starts the app with a temporary `META_DB_PATH` and asserts that no file or directory appears).

```powershell
# 1. Optional: validate everything, create nothing
backend\.venv\Scripts\python scripts\init_meta_db.py --check

# 2. Create data\maskx_meta.db, tables, schema version, users from users.csv, connection descriptors
backend\.venv\Scripts\python scripts\init_meta_db.py
```

The script is safe to repeat: it creates only missing tables and missing rows, never drops, alters, or overwrites anything, and an unchanged database file is byte-identical after a second run (tested). Order of checks, all failing closed before anything is written:

1. Parse and validate `users.csv` completely (all or nothing).
2. Validate `META_DB_PATH`:
   - must not be the banking SQLite file (same path, same file by identity such as a hard link, name starting with `saffron_bank`, or in the same directory as it);
   - must not be inside `Dataset/` or any directory named `Dataset`;
   - must be a plain `.db`/`.sqlite`/`.sqlite3` file path (no `:memory:`, no directory).
3. If a file already exists it is opened **read-only** and refused if it is not SQLite, contains any banking table (`customers`, `accounts`, `transactions`, ...), or contains any table that is not a MASKX metadata table. A zero-byte file is acceptable.
4. Create missing tables; verify that existing tables have exactly the modelled columns (no automatic migration); refuse a schema version newer than the code.
5. Check foreign keys are on, `foreign_key_check` is clean and `quick_check` is `ok`.
6. Seed (one transaction): users and descriptors, insert-if-missing only. An existing user with different values is reported and left unchanged.

`users.csv` handling: only `username`, `role`, and the optional `display_name`/`email` columns are read. The supplied file has exactly the columns `username, display_name, role, email` (9 users, 3 per role) and no password column. If a file does contain a password-like column, its values are neither read nor stored and a warning names the column.

---

## 4. Credential creation instructions

Credentials are created only by a separate command, after initialisation:

```powershell
backend\.venv\Scripts\python scripts\set_user_password.py --username admin_anita
# replace an existing credential (refused without the flag):
backend\.venv\Scripts\python scripts\set_user_password.py --username admin_anita --update
```

- The password is typed at a hidden interactive prompt (twice). It cannot be passed as an argument, environment variable, file or pipe. The script refuses to run if stdin is not a terminal.
- Policy: 12 to 72 bytes (bcrypt's limit; longer input is rejected, never truncated), not blank, no NUL, no username inside, not trivially repetitive.
- Hashing: bcrypt, cost 12 (cost below 12 is only reachable from the test API), random salt per hash.
- The user must already exist (seeded) and be active; the database must already be initialised. The script never creates the database or users.
- Output only says "credential created/updated for '<username>'". Neither the password nor the hash is printed or logged.

---

## 5. Security validation results

| Requirement | Result |
|---|---|
| Metadata DB separate from the banking SQLite database, never the same file | PASS (path, hard-link identity, name and directory checks; tested) |
| Not inside `Dataset/` | PASS (project `Dataset/`, any `dataset` directory, custom roots; tested; nothing is created on refusal) |
| Refuses an existing DB with banking tables, unknown tables or a non-SQLite file, without modifying it | PASS (file hash unchanged in tests) |
| No auto-creation at FastAPI start-up | PASS (tested) |
| Foreign keys enforced | PASS (pragma on every connection; orphan insert rejected; cascade delete) |
| Unique username / email / connection name (incl. case variants) | PASS |
| bcrypt only; plaintext never stored | PASS (hash format CHECK; database file bytes and a full SQL dump searched for a canary password; plain-text inserts rejected) |
| No database password fields in metadata models | PASS (every column of every model is checked against a secret-name pattern; the only hits are `password_hash` and `password_changed_at`; `db_connections` has an exact column whitelist) |
| No default or hardcoded passwords | PASS (none exist; tests use values defined inside the test module only) |
| Passwords/hashes never printed or logged | PASS (scripts print fixed messages; tests inspect all output and prompts; a static test checks that no output line interpolates a password/hash variable) |
| `users.csv` password columns never read/stored | PASS (canary value test) |
| PostgreSQL untouched | PASS (no code in this phase connects to PostgreSQL; no roles or grants changed; no Docker command) |
| Banking datasets untouched | PASS (neither SQLite file is opened; see section 7) |
| `.env` secrets preserved | PASS (nothing in this phase writes `.env`; the init script reads settings only and prints no secret) |

Known limitations / notes:
- Passwords for existing users are never reset automatically; `--update` is explicit.
- The metadata file is plain SQLite (not encrypted); it holds only usernames, emails, roles, bcrypt hashes and non-secret descriptors, and is git-ignored (`data/*`, `*.db`).
- There is no login throttling or lockout table yet (later phase with authentication).
- Schema changes need an explicit migration in a later phase; the initialiser deliberately refuses a mismatching existing table.
- The `db_type` constraint currently allows only `sqlite` and `postgresql`; adding another type needs a table rebuild migration.

---

## 6. Test results

| Command | Result |
|---|---|
| `pytest tests/test_meta_db.py` | **85 passed** |
| Full backend suite (`pytest`) | **273 passed**, 0 failed, 0 skipped (85 new + 165 Phase 2B setup + 23 earlier) |
| `npm run lint` (frontend, oxlint) | clean (exit 0) |
| `npm run build` (frontend, `tsc -b && vite build`) | success (2843 modules) |
| `scripts/init_meta_db.py --check` against the real configuration | OK: users.csv valid (9 users), `D:\MASKX\data\maskx_meta.db` acceptable, nothing created |

The tests cover: initialisation, repeated initialisation without data loss (including byte-identical file), adding a missing table, refusing mismatching columns and a newer schema version, shared engine factory use, no start-up creation, path validation (Dataset variants, banking path, hard link, extensions, directory, `:memory:`), refusing banking/unknown/non-SQLite files, foreign-key enforcement, unique username/email/connection name, CHECK constraints (role, shape, port, hash format), timestamps, indexes, bcrypt hashing and verification, password policy, create/duplicate/update credential rules, no plaintext in the database file, no secret-like model columns, CSV parsing and validation, idempotent seeding, and both scripts end to end (including no password on the command line, mismatch, weak password, non-interactive, uninitialised database).

---

## 7. Original dataset and PostgreSQL configuration: unchanged

- `Dataset/.../sql/sqlite/saffron_bank.db`: size 29,487,104 bytes, last write 13-12-2026 10:24:18 (before this phase), SHA-256 `8E7434D09B2CAFB974499FA64121AD1BD6B6EE5000D587A6EA8CF488AFA68DCE` recorded after this phase. The same last-write time applies to the copy `data/saffron_bank.db`. Neither file is opened by any code in this phase.
- PostgreSQL: no connection, no SQL, no Docker command in this phase; `PG_USER=maskx_reader` configuration is untouched and the application still refuses `saffron`/`postgres`.
- `.env`: not read by any test (tests use `Settings(_env_file=None)`) and not written by this phase's code. Its last-write time (15:09) comes from the Phase 2B setup you ran in your own terminal, which set `PG_PASSWORD`; restart the backend dev server so it picks that up.

---

## 8. Exact commands

From `D:\MASKX`:

```powershell
# initialise the metadata database (add --check first if you want a dry validation)
backend\.venv\Scripts\python scripts\init_meta_db.py

# create the first user credential (you will be prompted twice, input is hidden)
backend\.venv\Scripts\python scripts\set_user_password.py --username admin_anita
```

Out of scope here (not implemented): PII scanning, dynamic masking, risk scoring, query execution, login/JWT endpoints.
