# Phase 2D – Database Connector Abstraction

Status: implemented, tested, awaiting review. Phase 2E and any database API endpoints are **not** started.

## 1. Architecture

```
registered name ──► factory.get_connector(name, meta_session)
                       │  Phase 2C db_connections descriptor (no secrets) validated against Settings
                       ▼
             existing get_target_engine(TargetDialect)   ← the ONLY engine source (no new engine/session factory)
                       ▼
        DatabaseConnector (ABC)
              └─ SqlAlchemyConnector  (shared: Inspector-based metadata, validation, sampling)
                    ├─ SqliteConnector      (read-only, mode=ro + PRAGMA query_only)
                    └─ PostgresConnector    (maskx_reader only, read-only sessions, schemas)
```

### Interface (`DatabaseConnector`)

| Method | Returns |
|---|---|
| `test_connection()` | `ConnectionTestResult` (ok, version, read_only, current_user, sanitised error) |
| `list_tables(schema=None)` | sorted table names |
| `get_table_schema(table, schema=None)` | `TableSchema` |
| `get_all_schemas(schema=None)` | `list[TableSchema]` |
| `get_row_count(table, schema=None)` | `int` |
| `get_primary_keys(...)` / `get_foreign_keys(...)` / `get_indexes(...)` | ordered PK columns / `ForeignKeyInfo` / `IndexInfo` |
| `sample_rows(table, columns=, limit=, schema=, normalize=)` | `SampleBatch` — **internal only** |

`TableSchema` / `ColumnSchema` (Pydantic, frozen, `app/schemas/database.py`) carry: database name and type, schema
name, table name, column name, **original type**, **normalized type**, nullable, primary-key flag/position, foreign
keys, default, length/precision/scale and index names; table level also has PKs, FKs and `IndexInfo`.

## 2. Files

Created
- `backend/app/schemas/database.py` – schema metadata models
- `backend/app/services/database/errors.py` – error hierarchy + `error_category()`
- `backend/app/services/database/types.py` – type and value normalisation
- `backend/app/services/database/base.py` – interface, shared implementation, safe sampling, `SampleBatch`
- `backend/app/services/database/sqlite.py`, `postgres.py`, `factory.py`
- `backend/tests/test_database_connectors.py` (133 tests, 3 opt-in skipped)
- `docs/PHASE_2D_REPORT.md`

Modified
- `backend/app/services/database/__init__.py` (was an empty placeholder; now exports)

Not modified: `core/database.py`, `core/config.py`, `.env`, models, scripts, the banking SQLite DB, PostgreSQL
roles/config. No existing engine, session factory, setting or utility was duplicated.

## 3. SQLite implementation

- Uses `get_target_engine(SQLITE)`; the constructor **refuses** any engine that is not `mode=ro` (so the writable
  metadata DB can never be wrapped).
- Reflection through SQLAlchemy Inspector; the declared type text is taken from `PRAGMA table_info` so
  `DECIMAL(15,2)`, `TIMESTAMP`, `DATE` are kept exactly (SQLAlchemy would collapse them).
- Indexes come from `PRAGMA index_list/index_info` (also reports inline `UNIQUE` autoindexes and expression indexes,
  which SQLAlchemy reflection misses). PK indexes are reported via `primary_keys`.
- Only `main` exists as a schema. `test_connection()` reports `ok=False` if `PRAGMA query_only` is not 1.
- Uppercase / spaced / quote-containing names (`cards."CARD_REF"`, `"Customer ID"`, `we"ird`) work: names are matched
  exactly against inspected metadata, then quoted.
- `kyc_records.kyc_meta` (TEXT holding JSON) is declared JSON through a `type_overrides` entry in the factory.

## 4. PostgreSQL implementation

- Uses `get_target_engine(POSTGRESQL)` (keeps `default_transaction_read_only=on`, connect timeout, app name).
- Constructor requires the URL user to be exactly `maskx_reader`; `saffron`, `postgres`, etc. are rejected.
- Schemas supported (default `public`; must exist exactly; `pg_*` and `information_schema` are never exposed).
- `test_connection()` checks `current_user == maskx_reader`, `transaction_read_only = on`, not superuser; any
  deviation → `ok=False` with a fixed message.
- JSONB, NUMERIC, DATE, TIMESTAMP, BYTEA are reflected via Inspector (`NUMERIC(15, 2)` parsed to precision/scale).
- Nothing alters roles, grants, tables or data; no other container/database is contacted.

## 5. Type normalisation

| Original (SQLite / PostgreSQL) | Normalized |
|---|---|
| INTEGER, INT, SMALLINT, SERIAL | INTEGER |
| BIGINT, BIGSERIAL | BIGINT |
| FLOAT, REAL, DOUBLE PRECISION | FLOAT |
| DECIMAL(p,s), NUMERIC(p,s) | DECIMAL |
| BOOLEAN | BOOLEAN |
| DATE | DATE |
| TIMESTAMP, DATETIME, TIMESTAMP [WITH/WITHOUT TIME ZONE] | TIMESTAMP |
| TEXT, VARCHAR(n), CHAR | TEXT |
| JSON, JSONB (and TEXT columns overridden as JSON) | JSON |
| BLOB, BYTEA | BINARY |
| anything else (arrays, geometry, ...) | UNKNOWN (never guessed; SQLite affinity rules only on SQLite) |

Value normalisation makes both engines return the same Python types:

| Type | SQLite driver | PostgreSQL driver | Normalised |
|---|---|---|---|
| DECIMAL | float | Decimal | `Decimal` |
| DATE | ISO text | date | `date` |
| TIMESTAMP | ISO text | datetime | `datetime` |
| JSON | JSON text | dict/list | parsed object |

Decimal precision: `Decimal` is never routed through float; SQLite floats use `Decimal(repr(x))` (so `0.1` →
`Decimal('0.1')`, not the binary expansion); the declared scale is applied (`1234.5` → `1234.50`) **only** if no digit
is lost; JSON numbers with fractions are parsed as `Decimal`. NaN/Infinity are rejected. Original type is always
kept next to the normalised type. Note: a value SQLite already stored as a binary float cannot regain precision
beyond what the float holds; this is inherent to the stored data (the supplied DB has 2-decimal values).

## 6. Safe sampling (internal only)

- `sample_rows` is not exposed through any API route (none were added).
- `limit` must be an `int` (not bool) in `1..1000` (default 10); results are additionally hard-capped with
  `fetchmany(limit)`; `LIMIT` is a bound parameter.
- Table, schema and column names must exactly equal inspected metadata (case-sensitive, no duplicates), then are
  quoted by SQLAlchemy (`quoted_name(..., True)`); anything ambiguous or unknown → `InvalidIdentifierError`.
- Ordered by primary key when one exists (deterministic, index-assisted).
- `SampleBatch` hides values in `repr`/`str`; sampling logs only counts and names; error messages never contain values.
- No synthetic replacement and no target modification.

## 7. Security / read-only validation

- Only `SELECT` and read-only `PRAGMA table_info/index_list/index_info/query_only` are executed (test captures every
  statement via `before_cursor_execute`).
- Errors: `raise ... from None`; messages come from `error_category()` (fixed text, never exception text, URLs,
  hostnames, passwords, SQL or parameters). Verified with a fake `OperationalError` stuffed with a password / DSN.
- `repr(connector)` shows only the class and database name; no URL/engine.
- The factory validates descriptors against `Settings` (SQLite path; PG host/port/database) so a metadata row cannot
  redirect to another database; credentials come only from `Settings`/`get_target_engine`; descriptor rows hold none.
- Inactive/unknown connection names → `ConnectionNotFoundError`; names are matched case-insensitively.
- Out of scope and not implemented: SQL masking, query-execution APIs, PII detection, risk scoring, frontend APIs.

## 8. Tests

Commands (from `backend/`, using the project venv):

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_database_connectors.py -o addopts="" -q   # Phase 2D only
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q                                     # full backend suite

# optional, opt-in, READ-ONLY against the local PostgreSQL (needs the running container and PG_PASSWORD in .env)
$env:MASKX_RUN_PG_INTEGRATION = "1"
.\.venv\Scripts\python.exe -m pytest tests/test_database_connectors.py -o addopts="" -q -k Integration
Remove-Item Env:MASKX_RUN_PG_INTEGRATION

# frontend
cd ..\frontend; npm run lint; npm run build
```

Results in this phase: Phase 2D file **130 passed, 3 skipped** (the three PostgreSQL integration tests);
full backend suite **403 passed, 3 skipped**; frontend `npm run lint` clean, `npm run build` succeeds.
Covered: interface, SQLite connection/failure, schema inspection, keys/indexes, quoted/uppercase identifiers,
invalid table/column/schema/limit inputs, sampling limits, type mapping, Decimal/date/timestamp/JSON normalisation,
PostgreSQL via fakes (mapping, schemas, quoting, role/read-only checks), read-only behaviour (temp copy only),
connection-failure handling, credential redaction, factory selection/rejection, and read-only tests against the
supplied banking DB (SHA-256 verified unchanged after each).

The PostgreSQL integration tests were **not run** (no real PostgreSQL connection was made in this phase).

## 9. Known limitations

- PG integration tests are unverified until the user runs them with the flag above.
- SQLite `DECIMAL` is stored as binary float; values are converted exactly from the float's shortest repr.
- Only the PostgreSQL default privileges of `maskx_reader` apply: tables it cannot SELECT may be listed
  by reflection but sampling them fails with a sanitised error.
- Views, materialized views, partitions, array types and PostgreSQL enums are not exposed (UNKNOWN for exotic types).
- Row counts use `COUNT(*)` (exact, can be slow on very large tables).
- `type_overrides` for SQLite JSON-in-TEXT is configured per known banking column (`kyc_records.kyc_meta`).
- The factory's descriptor check ties connections to the two configured targets; arbitrary registrations are rejected
  by design until a later phase defines how additional targets get credentials.

## 10. Confirmations

- Banking SQLite DB unchanged: SHA-256 `8E7434D09B2CAFB974499FA64121AD1BD6B6EE5000D587A6EA8CF488AFA68DCE` before and after.
  Only read-only connections were opened; no write probe ran against it.
- PostgreSQL configuration, roles, grants and data untouched; no connection to PostgreSQL was made; `.env` unchanged.
- No Docker containers started, stopped or restarted.
