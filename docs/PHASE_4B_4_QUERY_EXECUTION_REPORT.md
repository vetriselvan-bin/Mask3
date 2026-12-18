# Phase 4B.4 – Secure Query Execution & Result Masking

Status: **complete – stopped for review.** Phase 4B.5 was **not** started. **No public query-execution API, route, SQL
Playground endpoint or frontend change was added.**

## 1. Implementation plan (made after reading the code, before editing)

Read first: `sqlanalysis/` (types, planner, service, metadata), `masking/` (engine, policy integration), `policy/`,
`services/database/` (the "connectors" package of this repository), `core/database.py`, `core/security.py`
(`CurrentUser`), the connection/scan models and the 4B.1–4B.3 reports. Findings that shaped the design:

* `MaskingExecutionPlan` is token-protected, but a token-holder can still be forged inside the process, and a plan says
  nothing about *who* it was made for. So integrity is added **outside** the 4B.3 package (it is untouched): a
  `PlanIssuer` records every plan it obtains from the analyzer (identity, principal, connection, fingerprint, per-output
  signature) and later vouches for exactly those objects.
* The existing read-only connectors only offered sampling. Read-only *and* time limits had to be enforced at the database
  boundary, so a verified `read_only_execution()` hook was added to the connectors (additive).
* `Connection.exec_driver_sql` hands text and parameters straight to the DBAPI – the only way to execute `plan.sql`
  verbatim without re-compiling or interpolating it.
* `MaskingPlan.apply` supports exact `str`/`int`/finite `float`/finite `Decimal` only; dates and JSON need an explicit,
  lossless pre-step that exists only in the result masker.

## 2. Architecture and lifecycle

```
authenticated server-side CurrentUser ─┐
registered connection name ────────────┤
                                       ▼
   RegisteredConnectionResolver ──▶ TrustedConnection (registered, active, read-only connector)
   PlanIssuer ──(4B.3 SqlMaskingAnalyzer)──▶ MaskingExecutionPlan  (issued to this principal + connection)
   QueryExecutor ──▶ verified read-only session ──▶ exec_driver_sql(plan.sql, bound values) ──▶ bounded fetch
                                                                                              ──▶ RawResultSet (inert)
   ResultMasker ──▶ per-position transform ──▶ size check ──▶ serialisation dry-run ──▶ QueryResult (immutable)
```

`QueryExecutionService.run()` order (§14): validate principal → resolve connection → build catalog → analyse + issue plan →
verify plan (type, token, fingerprint, shape, per-output structure, issuance, principal, connection, dialect) → validate
parameters → open the read-only session (verified) → execute exact `plan.sql` with bound values → check column count
**before** reading rows → bounded batched fetch → roll back, close cursor, close connection → mask every cell by position →
re-check size → `json.dumps(allow_nan=False)` dry run → return the immutable `QueryResult`. Nothing is streamed before the
whole result is masked and validated.

## 3. Files

Created – `backend/app/services/query_execution/`
`__init__.py`, `errors.py`, `types.py`, `trust.py`, `executor.py`, `result_masker.py`, `service.py`
(the executor and the result masker are internal; **no route is registered**; `RawResultSet` is not exported).

Created – tests: `tests/test_query_execution_executor.py`, `…_masker.py`, `…_readonly.py`, `…_service.py`, helpers
`tests/qe_fixtures.py`, `tests/qe_stubs.py`.

Modified (additive, database package): `services/database/errors.py` (`ReadOnlyVerificationError`),
`base.py` (`read_only_execution` hook; unsupported by default), `sqlite.py`, `postgres.py` (`_open_read_only` /
`_close_read_only`), `__init__.py` (export). **No file of `sqlanalysis/`, `masking/`, `policy/`, `core/`, `api/`, the
frontend, scripts or configuration was changed** (4B.3 analysis behaviour is untouched).

## 4. Integration with Phase 4B.3 and plan trust (§4)

* `PlanIssuer.issue()` is the only way a plan enters the executor: it validates the principal, calls
  `SqlMaskingAnalyzer.plan`, re-checks the plan structurally (`check_plan`) and registers it (weak reference by identity –
  a recycled object id cannot impersonate a plan).
* `QueryExecutor` accepts only an object of the exact type `MaskingExecutionPlan` (strings, `text()`, dicts, namespaces,
  subclasses and mocks → `QUERY_PLAN_INVALID`). It then requires: private token intact; `sha256(sql) == fingerprint`; one
  statement only (no `;` – even inside a literal – no NUL, length-limited, `SELECT`/`WITH` start); known dialect; valid
  `QueryParameters`; contiguous outputs where ALLOW has no plan, MASK has an exact `MaskingPlan`, escalated outputs carry
  FULL_MASK, and DENY can never appear.
* `PlanIssuer.verify()` additionally requires that **this issuer issued this very object**, that SQL, fingerprint and the
  per-output (position, decision, plan identity) signature are unchanged since issue, that the `CurrentUser`
  (id, username, role) equals the one it was issued to, and that the connection name equals the analysed one
  (`QUERY_PLAN_INTEGRITY_FAILED` / `QUERY_EXECUTION_DENIED`).
* The exact `plan.sql` is passed to the driver; it is never parsed, regenerated, wrapped, appended to or replaced (an AST
  test pins both `exec_driver_sql` call sites to the argument `plan.sql`). No caller-supplied table or column list exists.
* `TrustedConnection` can only be created by `RegisteredConnectionResolver` (private token). The resolver reads the
  registered `db_connections` descriptor, refuses unknown/inactive/malformed names and descriptors that do not match the
  configured target, and builds the connector through the existing factory. No URL, host, path, user, password or engine
  setting is ever accepted from a caller.

## 5. Read-only safeguards (§5, §7) – independent of SQL parsing

SQLite (`SqliteConnector._open_read_only`): the constructor still refuses any engine that is not `mode=ro`; each execution
additionally requires `PRAGMA query_only` to read back `1` and a driver `set_progress_handler`, which implements the time
limit (SQLite has no statement timeout; handler aborts after the deadline and is reset when the connection returns to the
pool). Missing file ⇒ connection error (no file is created). Tests prove `DELETE/UPDATE/INSERT/CREATE/DROP` fail at the
database, that even `PRAGMA query_only = OFF` cannot write (file is read-only), and that `WITH x AS (…) DELETE/UPDATE/INSERT`
(which pass any prefix check) are stopped by the database with the file hash unchanged.

PostgreSQL (`PostgresConnector._open_read_only`): connection opens with the `postgresql_readonly=True` execution option;
the session must be `maskx_reader`, not superuser and `transaction_read_only = on`; `statement_timeout`, `lock_timeout`
and `idle_in_transaction_session_timeout` are read back from `pg_settings`, each set transaction-locally with bound
`set_config(:name, :value, true)` to *the stricter of* the role's existing limit and our cap (never loosened; a disabled
`0` is replaced), re-read and required non-zero and within the cap, and read-only is re-checked. Any failure closes the
connection and raises a fixed `ReadOnlyVerificationError` (→ `QUERY_READ_ONLY_REQUIRED`). Execution uses a server-side
cursor (`stream_results`) so the client buffer stays bounded. Everything is rolled back, never committed, then closed.
`saffron` / `postgres` / superusers are rejected by the connector constructor and again at execution.

## 6. Parameter binding (§6)

Values travel separately from the SQL, validated against `plan.parameters`:
NONE → no values (and the text is sent with `no_parameters`, so literal `%` needs no escaping);
NAMED → a plain `dict` whose keys equal the declared names exactly (malformed, missing, extra, case-different names refused);
POSITIONAL → a `list`/`tuple` of exactly `positional_count` values, order preserved. Named is never converted to positional
or the reverse. Allowed value types: `None`, `bool`, int64, finite `float`, text (no NUL, encodable, ≤ 100 000 chars) and
(PostgreSQL only) finite `Decimal`; everything else is refused. SQLite uses qmark / `:name`; psycopg2 uses `%s` /
`%(name)s` – PostgreSQL plans whose placeholders do not match the declared style/names, or that contain a stray `%`
alongside parameters, are refused (never rewritten). No f-strings, concatenation, `%`-formatting or `literal_binds` exist
in the package (AST test). Values never appear in errors, responses or logs (tested with sentinel values, DEBUG logging,
SQLAlchemy logger pinned to WARNING).

## 7. Positional result masking and derived outputs (§8–§11)

`ResultMasker` works only from the plan, strictly by output position: ALLOW → the value, after type/serialisation checks;
MASK → `outputs[i].plan.apply(value)` with exactly that output's `MaskingPlan`. Nothing is inferred from names or from
client input; no other column's plan is ever used; a failed transformation is never skipped. Derived outputs follow 4B.3:
all-ALLOW dependencies → raw; any MASK dependency → the approved FULL_MASK plan (verified `escalated ⇒ FULL_MASK`); DENY or
incomplete lineage never reaches execution (the query is refused by 4B.3 before any SQL runs – tested, including that no
data statement reaches the database).

Whole-result failure: rows are processed into a new structure; the first failure (wrong width or non-tuple row, rows fetched
for another plan, missing/invalid plan, unsupported or non-finite value, transformation error, engine answer that is not
text, size budget, non-serialisable value) discards **everything** (`rows.clear()`) and raises a fixed error – no partial
rows, no earlier rows after a later failure, no raw fallback. Types: `None`, `str`, `int`, `bool`, finite `float`,
finite `Decimal`, `date`/`datetime`/`time`, frozen JSON (raw ALLOW only). `date`/`datetime`/`time` are converted to ISO text
before masking; `bool`, `bytes`, `memoryview`, containers, `UUID`, NaN/Infinity and arbitrary objects are refused (masked)
or serialisation-failed (raw). `Decimal` is rendered as an exact string in JSON.

## 8. Buffer, resource limits and serialisation (§7, §9, §11)

`ExecutionLimits` (defaults / hard ceilings): rows 1 000 / 10 000, columns 100 / 500, cells 50 000 / 500 000, row bytes
256 KiB / 4 MiB, total bytes 4 MiB / 64 MiB, batch 200 / 1 000, timeout 10 s / 60 s. The column count is compared with the
plan **before any row is read**; fetching is batched (never more than one row past the limit) with a deadline check per
batch; the first exceeded limit stops fetching and discards everything. Sizes are re-checked after masking. `RawResultSet`
is inert (no iteration, `len`, indexing, pickling, copying, JSON; hidden `repr`), consumed once, bound to the plan
fingerprint it was fetched for, and emptied after masking on success **and** failure. No memory zeroisation is claimed.
`QueryResult` is frozen, holds only processed values, and a counts-only `repr`; `to_dict()` is dry-run through
`json.dumps(allow_nan=False)` inside the masker so serialisation cannot fail after the raw data is gone.

## 9. Errors and logging (§12, §13)

Fixed codes: `QUERY_PLAN_INVALID`, `QUERY_PLAN_INTEGRITY_FAILED`, `QUERY_CONNECTION_UNAVAILABLE`,
`QUERY_READ_ONLY_REQUIRED`, `QUERY_PARAMETER_INVALID`, `QUERY_EXECUTION_DENIED`, `QUERY_TIMEOUT`,
`QUERY_RESULT_LIMIT_EXCEEDED`, `QUERY_RESULT_SCHEMA_MISMATCH`, `QUERY_MASKING_FAILED`, `QUERY_RESULT_SERIALIZATION_FAILED`
plus one extra, `QUERY_EXECUTION_FAILED` (sanitised catch-all for database errors that are not timeouts). Messages are fixed
text; errors are built outside `except` blocks and raised `from None` (no `__cause__`/`__context__`), so driver text, SQL,
values and tracebacks are never attached. Analysis/policy refusals remain the 4B.3 `QueryAnalysisError`. Log lines carry only
the code, a connection name, a duration/row counts and a random 16-hex correlation id; tests assert no SQL, parameter, row,
name, e-mail, Aadhaar-style number or driver text appears in DEBUG logs.

## 10. Tests (§15) – synthetic/disposable only

New test counts: executor 146, masker 74, read-only/connection 57, service/static 44 = **321**.

Commands (from `backend/`):

```
.\.venv\Scripts\python.exe -m pytest tests/test_query_execution_executor.py  -p no:cacheprovider   # 146 passed
.\.venv\Scripts\python.exe -m pytest tests/test_query_execution_masker.py    -p no:cacheprovider   # 74 passed
.\.venv\Scripts\python.exe -m pytest tests/test_query_execution_readonly.py  -p no:cacheprovider   # 57 passed
.\.venv\Scripts\python.exe -m pytest tests/test_query_execution_service.py   -p no:cacheprovider   # 44 passed
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider                                           # full backend suite
```

**Full backend suite: 3505 passed, 4 skipped, 12 warnings** (baseline before this phase 3184 passed, 4 skipped; the 4 skips
are the pre-existing ones; no existing test was weakened, deleted, skipped or rewritten). Covered: plan validation (valid,
string/`text()`/dict/namespace/subclass/mock, never-issued, other issuer, modified SQL, bad fingerprint, replaced outputs,
decision/plan edits, wrong connection, user mismatch, unverifiable principal, wrong dialect, DML/multi-statement shapes);
parameters (SQLite positional/named on real SQL, PostgreSQL named/positional/`%` rules through a recording connection,
missing/extra/count/style/malformed names, unsupported values, injection strings); read-only (real SQLite writes blocked at
the database, `WITH … DML`, writable/foreign engines, missing `query_only`, missing file, PostgreSQL verification matrix on
a scripted fake – no server); timeouts (real SQLite engine-level abort and pooled-connection reset, clock-driven timeout
after partial fetch, server cancellation); resolver (unknown, inactive, malformed, mismatched descriptor, URL/path inputs);
masking (RAW, FULL/PARTIAL/EMAIL/HASH, derived FULL_MASK, null/empty, Decimal/date, count/order/position, missing/invalid
plan, transformation exception, unsupported types, non-finite numbers, engine misbehaviour, serialisation failure); whole-
result failure (later-row failure, one failing column, oversize row, metadata mismatch, DB error after partial fetch, no
values in errors/logs); resources (row/column/cell/byte limits, cursor closed, connection closed, rolled back, pool
check-out count, buffer emptied, no raw-row reference); end-to-end on a synthetic SQLite + real policies; static checks.

## 11. Protection checks (§16)

* `data/saffron_bank.db` and `Dataset/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db`: SHA-256
  `8E7434D0…A68DCE` – identical before and after. `data/maskx_meta.db`: `3673EDBC…317142` – identical.
* `.env`: not read, printed or copied; modification time unchanged (13 Dec 2026 03:09:56 PM).
* No PostgreSQL connection was made (all PostgreSQL tests use scripted fakes); `maskx_reader` grants, Docker containers,
  migrations and dataset files were not touched. No live banking data is used as a fixture – all tests run on temp files
  under pytest's `tmp_path` with synthetic values.
* No frontend or `api/` file changed; `sqlanalysis/`, `masking/`, `policy/` files untouched by this phase (their newest
  modification time predates the first Phase 4B.4 file). Scratch files were removed.

## 12. Known limitations

* PostgreSQL is verified with scripted fakes only; no live server test was run (by design: protected banking database).
* Plans are valid only for the `PlanIssuer` instance (and process) that issued them; there is no cross-process plan token.
* SQLite's time limit is enforced by a progress handler every 1 000 VM steps; a single long native operation is aborted at
  the next callback. Sizes are estimates, not exact memory use; Python strings may remain in memory until garbage collected
  (no zeroisation claimed).
* Fail-closed type coverage: `bytes`/BLOB, `UUID`, PostgreSQL arrays/intervals and other non-listed types in a selected
  column make the whole query fail (`QUERY_MASKING_FAILED` / `QUERY_RESULT_SERIALIZATION_FAILED`) rather than being exposed.
  A `;` anywhere in the SQL (even in a string literal) is refused. PostgreSQL plans containing a `%` alongside parameters are
  refused rather than rewritten.
* Filtering/sorting on masked columns remains refused by Phase 4B.3 (unchanged); a catalog is built from metadata on every
  call (no caching).

## 13. Statements

* **No public query execution API was added** – no route, no SQL Playground endpoint, no schema/model for HTTP, no frontend
  change, no background execution, scheduling, export, raw-result cache or streaming.
* **Phase 4B.5 was not started.**
