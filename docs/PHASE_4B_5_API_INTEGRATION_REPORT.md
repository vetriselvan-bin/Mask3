# Phase 4B.5 – Secure API Integration & SQL Playground

Status: **complete – stopped for review.** Phase 4C was **not** started.

**Read this first (operator action required before the API can run a query):** the audit requirement needed a new
metadata table, so this phase adds **schema version 4** (approved by you). The migration code and its tests are done, but
it has **not** been applied to `data/maskx_meta.db` (still schema v3, byte-identical). Until you back up the file and run
`scripts/init_meta_db.py` yourself, `POST /api/query/execute` answers `503 audit_store_unavailable` and runs nothing.
See §13.

## 1. Plan (made after reading the code, before editing)

Read first: `sqlanalysis/`, `query_execution/`, `masking/`, `policy/`, `database/`, `api/` (deps, router, connections,
policies), `core/` (security, errors, config, database), the metadata models/migrations/bootstrap/schema validator, the
4B.1–4B.4 reports, and `frontend/src` (api client, auth, connections, pages, UI components, layout, navigation, tests).
Findings that shaped the design:

* **Audit.** There was no audit table (`models/meta.py` had 8 tables; the "Audit Logs" page is a placeholder). The
  4B.5 audit requirement could not be met without one → blocker, you approved an additive, append-only **schema v4**.
* **Risk.** `services/risk/` was an empty stub; no risk engine, score or event store exists. The service needs a
  server-made `Restriction`. → you approved a provider interface with **no scoring**, a fixed operator floor and
  fail-closed (DENY) behaviour.
* The 4B.4 service already returns a processed `QueryResult` or a fixed error, so the API is a thin adapter around it:
  no second execution path, no second masking engine, no change to 4B.1–4B.4 code.
* Unknown / inactive connections and "driver unreachable" all collapse to `QUERY_CONNECTION_UNAVAILABLE` inside the
  service, so the API checks the registered connection itself (metadata only) to be able to answer 404 vs 503.

## 2. Architecture and request lifecycle

```
Bearer JWT ─► get_current_user (existing: user + role + is_active re-read from the metadata DB)
          ─► require_roles(Admin, Support, Analyst)                      (no role bypasses masking)
          ─► read_query_request: Content-Length / streamed byte cap, strict JSON, strict model (extra = forbid)
          ─► QueryConcurrencyLimiter slot (per user + global, process-local)         429 query_busy
          ─► audit store pre-flight (query_audit_log readable?)                      503 audit_store_unavailable
          ─► registered ACTIVE connection (case-insensitive, canonical name)         404 connection_not_found
          ─► RiskRestrictionProvider → Restriction  (unavailable / invalid ⇒ DENY floor)
          ─► QueryExecutionService.run(CurrentUser, connection, sql, parameters, risk=floor)   ← the 4B.2/4B.3/4B.4 pipeline
          ─► response model validation + JSON rendering (failure ⇒ no rows)
          ─► ONE append-only audit row (failure ⇒ 500 audit_unavailable, result discarded)
          ─► 200 with the processed result
```

* One `QueryRuntime` (service + `PlanIssuer` + audit writer + risk provider) is built **per request** from trusted
  settings: plans are never shared across users, requests or connections; no raw result is cached.
* `api/query.py` contains no SQL, no SQLAlchemy statement for user SQL, no engine, no connector, no masking code (a test
  asserts this). It never touches `RawResultSet`, `QueryExecutor` or `ResultMasker`.

## 3. Files

**Created – backend**
`api/query.py`, `schemas/query.py`, `services/audit/{__init__,query_audit}.py`, `services/risk/provider.py`,
`services/metadata/registry.py`, `services/metadata/migrations_v4.py`.

**Modified – backend (additive unless stated)**
`core/config.py` (8 optional `QUERY_*` settings with defaults), `api/router.py` (registers the router),
`models/meta.py` + `models/__init__.py` (`QueryAuditLog`, triggers, `CURRENT_SCHEMA_VERSION = 4`),
`services/metadata/{schema_check,migrations,bootstrap}.py` (v4 awareness; v2→v3 logic unchanged),
`scripts/init_meta_db.py` (messages/doc for v4), `.env.example` (commented placeholders only; `.env` untouched).
**Not modified:** `sqlanalysis/`, `query_execution/`, `masking/`, `policy/`, `database/`.

**Created – frontend**
`pages/SqlPlaygroundPage.tsx` (replaces the placeholder), `components/playground/{ParameterEditor,QueryErrorNotice,ResultsPanel,SafetyInfo}.tsx`,
`lib/query.ts`, `lib/queryParams.ts`. **Modified:** `lib/api.ts` (`ApiError` now also carries `requestId` / `executionId`
from the existing error envelope; nothing else changed).

**Created – tests:** `tests/test_audit_migration.py` (44), `tests/test_query_api.py` (149), `tests/test_query_support.py` (58),
`frontend/src/pages/SqlPlaygroundPage.test.tsx`, `frontend/src/lib/queryParams.test.ts`.

## 4. Endpoint contract

`POST /api/query/execute` – the only route under `/api/query` (no GET/PUT/PATCH/DELETE; 405). No history, export or
DB-management endpoint. Responses carry `Cache-Control: no-store` and `X-Request-ID`.

Request (strict, `extra="forbid"`): `connection_name` (registered-name pattern, ≤64), `sql` (1–10 000 chars, not blank,
no NUL), `parameters` (optional: object of `name → scalar` or array of scalars; ≤50 entries; scalar = text ≤1 000 chars /
64-bit integer / finite float / boolean / null; no nesting). Anything else – `username`, `role`, `user_id`,
`classification`, `detected_type`, policy / strategy, risk score or events, DB URL, credentials, schema metadata, plans,
limits – is a `422` before any work happens (27 field names are tested individually).

Success (`200`, strict model): `status`, `execution_id`, `connection_name`, `columns[{position,name,masked}]`, `rows`,
`row_count`, `column_count`, `execution_time_ms`, `masked_column_count`, `masked_column_positions`. Nothing else.

## 5. Authentication and authorisation

Existing dependencies only: missing / malformed / forged / expired token → `401`; unknown or inactive user → `401`
(the existing convention); roles and `is_active` are re-read from the database on every request (a test changes a role
between two calls with the same token). Roles other than Admin / Support / Analyst cannot exist (DB CHECK) and would get
`403`. Unknown or inactive connection → `404` (indistinguishable, same message). **No Admin bypass:** Admin goes through
the same policy pipeline (with no Admin policy, sensitive columns are denied/masked – tested). The body is not even read
for unauthenticated callers. A valid token does not authorise raw data: that remains the policy engine's decision.

## 6. `QueryExecutionService` integration and risk

`runtime.service.run(CurrentUser, canonical_connection_name, sql, parameters, risk=floor)` – inputs are exactly the
server-authenticated user, a registered name, the SQL / parameters and a server-made `Restriction`.

`RiskRestrictionProvider` (`services/risk/provider.py`) is only a seam: `restriction_for(principal, connection_name)`.
The default `ConfiguredFloorProvider` reads trusted settings: `QUERY_RISK_FLOOR` (default **`MASK`**),
`QUERY_RISK_FLOOR_STRATEGY` (default `FULL_MASK`), `QUERY_RISK_FLOOR_REASON` (default `SERVER_FLOOR`). `ALLOW` is returned
only if the operator configured exactly `ALLOW`; an unknown value, an unknown / parameterised strategy, a malformed reason
code or any exception is `RiskUnavailableError`, which the API turns into a `DENY` floor with reason `RISK_UNAVAILABLE`
(the existing fail-closed path → `403 sql_policy_denied`). A provider returning anything that is not a `Restriction` is
treated the same way. No scoring formula, no client input, no cache.

> **Consequence you should know about:** with the default floor `MASK/FULL_MASK` **every output column is fully masked,
> even where the policy would ALLOW it or the column is non-sensitive, and filtering / ordering on any column is refused**
> (4B.3 refuses masked columns in predicates). This is the stricter default you asked for. For policy-driven behaviour an
> operator must deliberately set `QUERY_RISK_FLOOR=ALLOW` in `.env`; I did not change `.env`.

## 7. Request / response safety

Strict Pydantic models both ways; body size cap from settings (`QUERY_MAX_BODY_BYTES`, default 64 KiB, enforced on
`Content-Length` *and* on the streamed bytes, → `413 request_too_large`); NaN / Infinity / invalid JSON / non-object /
deep nesting → `422`; the `422` handler (existing) drops submitted values. Limits are server-side only:
`QUERY_MAX_ROWS` (default 1 000, ceiling 10 000), `QUERY_TIMEOUT_SECONDS` (default 10, max 60) are passed into
`ExecutionLimits`; a client `max_rows` / `timeout` field is rejected. Responses are validated by the response model and
rendered before the audit row is written; any failure → `500 query_result_serialization_failed`, no rows.

Concurrency: process-local bounded slots (`QUERY_MAX_CONCURRENT_PER_USER` 2, `QUERY_MAX_CONCURRENT_TOTAL` 8) → `429`.
**No rate limiter was added** (there is no shared store, and a per-process limiter would give a false sense of
protection); the concurrency bound protects only the worker it runs in.

## 8. Audit

**Schema (v4, additive, append-only).** `query_audit_log`: `execution_id` (unique, 16 chars), `request_id`, `occurred_at`,
`actor_id` / `actor_username` / `actor_role` (snapshots, no FK), `connection_name` (registered names only), `outcome`
(`success`/`failure`), `error_code` (fixed vocabulary), `duration_ms`, `row_count`, `column_count`, `masked_count`,
`risk_floor`, `risk_reason_code`. **There is no column for SQL, literals, parameters, results, URLs, credentials or
exception text.** CHECK constraints tie success/failure to error code and counts; three triggers forbid UPDATE, DELETE and
replacement (tested).

**Behaviour.** One row per attempt that reaches the pipeline (success, policy / SQL refusal, timeout, limit, masking
failure …; unknown connection too, with `connection_name` NULL – a client string is never stored). Not audited: requests
refused before any execution attempt (401, 403 role, 422, 413, 429) – they are in the access log only.

* **Pre-flight:** before a query runs the audit table must be readable; otherwise `503 audit_store_unavailable`, nothing
  executes, and an ERROR log + counter record it. This avoids "ran but could not be audited" for the common mis-deployment.
* **Audit write fails after execution:** the result is discarded; the client gets `500 audit_unavailable` with the
  `execution_id` and the fixed message "The query ran, but its audit record could not be saved, so no result is returned."
  (it does not claim the query never ran). Operationally: ERROR log `AUDIT PERSISTENCE FAILED` (ids + exception type only)
  and `QueryAuditWriter.audit_failure_count()`.
* **Audit write fails for a refusal:** the original refusal is returned (no data involved), failure logged and counted.
* The writer validates every field against fixed shapes; free text (e.g. SQL as an error code) is refused.

## 9. Error mapping (existing envelope `{"error":{code,message,request_id,details?}}`)

| Status | Code(s) | Source |
|---|---|---|
| 401 | `not_authenticated` | existing auth |
| 403 | `forbidden` (role); `sql_policy_denied`, `query_execution_denied` (policy / risk DENY) | auth / 4B.3 / 4B.4 |
| 404 | `connection_not_found` | API (unknown **or** inactive) |
| 400 | `sql_parse_error`, `sql_statement_not_allowed`, `sql_unsupported_feature`, `sql_unknown_*`, `sql_ambiguous_column`, `sql_lineage_incomplete`, `query_plan_invalid` | 4B.3 / 4B.4 |
| 422 | `validation_error`; `query_parameter_invalid` | request model / 4B.4 |
| 504 | `query_timeout` | 4B.4 convention (see below) |
| 413 | `request_too_large`; `query_result_limit_exceeded` | API / 4B.4 |
| 429 | `query_busy` | API |
| 503 | `sql_metadata_unavailable`, `query_connection_unavailable`, `query_read_only_required`, `query_unavailable`, `audit_store_unavailable` | 4B.3 / 4B.4 / API |
| 500 | `query_execution_failed`, `query_masking_failed`, `query_result_schema_mismatch`, `query_result_serialization_failed`, `query_plan_integrity_failed`, `audit_unavailable` | 4B.4 / API |

Deviations from your list, chosen to follow the existing project convention: timeouts are **504** (the 4B.4 catalogue's
own status; the frontend treats 408 and 504 identically); invalid parameters are **422** (your list) rather than the 4B.4
catalogue's 400; `query_plan_integrity_failed` is **500** (never client-caused). Every error has a fixed code and message,
`request_id`, and (for executed attempts) `details.execution_id`; no SQL, value, exception text or partial rows
(tested, including log capture).

## 10. SQL Playground (frontend)

Implemented in place of the placeholder, reusing the API client / `ApiError`, Bearer handling, `PageHeader`,
`Feedback`, `StatusBadge`, `AccessTokenPanel`, `useAsync`, Tailwind and lucide icons; no new dependency, no second auth
mechanism, no frontend authorisation logic (the route is open to every authenticated role; the backend decides).
Sections: header ("SQL Playground" / "Execute SQL securely with policy-based dynamic masking." + last-known connection
status badge), connection selector (from `GET /api/connections`: display names only, nothing selected by default),
editor (textarea, 10 000-char counter, Insert example, Clear, Execute / Ctrl+Enter, loading state), safety info, results
panel (columns, rows, row count, duration, masked count, per-column "masked" indicators from the response's
`masked_column_positions`, horizontal scroll, `NULL` marker, empty-result message, execution id), error display
(401 → sign-in panel; 403 / 404 / 400 / 422 (field problems) / 408 / 504 / 413 / 429 / 503 / 500 / network, each a fixed
title + the backend's fixed message + correlation ids; no tracebacks), and an empty state.
Behaviour: `AbortController` per request, aborted on unmount; a synchronous guard plus disabled controls prevent duplicate
submissions; result and error are cleared when a new execution starts, fails, or the connection changes; SQL, parameters
and rows are never written to local/session storage, the console or a URL.

## 11. Parameters

A separate editor (None / Named `:name` / Positional `?`), each value typed explicitly (text / number / boolean / null),
validated client-side for UX only (names, 64-bit-safe numbers, ≤1 000 chars, ≤50 entries; `__proto__` is plain data) and
sent as the separate JSON property `parameters`; values are never concatenated into the SQL. The backend validates again
and 4B.4 binds them (`:name` ↔ names, `?` ↔ count; mismatches → 422 with no value echoed). Full 4B.4 contract supported in
the UI; dates, decimals and other types are not offered (the 4B.4 binder does not accept them over JSON anyway).

## 12. Tests and exact results

Backend (from `backend/`):

```
.\.venv\Scripts\python.exe -m pytest tests/test_audit_migration.py tests/test_query_api.py tests/test_query_support.py -p no:cacheprovider   # 251 passed
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -o addopts= -q -rs                                                                  # full suite
```

**Full backend suite: 3756 passed, 4 skipped, 12 warnings** (baseline 3505 passed, 4 skipped; +251 new; the 4 skips are the
pre-existing PostgreSQL-integration skips, which need `MASKX_RUN_PG_INTEGRATION=1`).

Frontend (from `frontend/`): `npx vitest run` → **7 files, 159 tests passed** (47 new in the Playground / parameter
files); `npm run lint` (oxlint) → clean; `npx tsc -b` → clean; `npm run build` → succeeded (`tsc -b && vite build`).

Coverage of §13: tokens (missing / invalid / forged / expired), inactive and unknown users, the three roles and
role re-read, 27 forbidden client fields, 23 invalid bodies, malformed JSON, NaN, body-size caps (declared and streamed),
unauthenticated bodies not read, unknown / inactive connection, 12 unsafe-SQL shapes (DML, DDL, PRAGMA, ATTACH,
multi-statement, parse error, `SELECT *`) with no SQL echoed in responses, logs or audit, policy DENY, mixed
query with one denied output, risk DENY / invalid configuration (6 variants) / provider failure / non-`Restriction`
return, default MASK floor, masked-per-policy results (FULL / EMAIL / HASH / PARTIAL masks, an explicitly permitted raw
column, Admin without bypass, missing HMAC), named / positional parameters, injection strings bound as data, all 12
execution error codes mapped, unexpected-exception sanitisation, serialisation failure, masking failure in the real
pipeline, a real SQLite timeout (504), result-limit (413) with a server-configured limit, audit success / refusal /
append-only / persistence failure (result withheld, logged, counted) / missing audit store (nothing executed), response
shape, no secret / token / raw value in responses or logs, concurrency (per user, global, slot release), route surface,
and a static check that the API has no execution path of its own. Integration tests use a synthetic disposable SQLite
database and real policies, auth, audit and pipeline; the API never returned a raw value where masking applies.
Migration tests cover v3→v4 (exact additions, untouched data, `--check`, no-op re-run, fresh install, refusals for wrong
versions / missing tables / name clashes / damage, atomic rollback, append-only triggers, every CHECK, no column that could
hold SQL or values, never automatic). Frontend tests cover rendering, connection loading, no selection, editor input,
success, masked indicators, empty result, loading and duplicate prevention, stale-result clearing, every error class
(400/403/404/408/504/413/429/500/503, 422 fields, 401 sign-in and recovery, network), unmount cancellation, token only in
the header, no storage / console leakage, typed parameters, scrollable table.

### Existing tests changed (transparent list; no security assertion weakened, none deleted or skipped)

All are consequences of the approved v4 schema or of this phase intentionally adding the first query route:

* Version / table-set expectations moved to the new current state: `test_policy_migration.py` (v3→v4 chain, `(1,2,3,4)`,
  created tables / triggers include the audit ones, script messages `v2 -> v4`, "newer than this code" now uses version 5,
  allow-list gains `migrations_v4.py`), `test_policy_schema.py`, `test_policy_schema_validation.py` (recorded version 4;
  after dropping the policy-versions table only the audit triggers remain), `test_meta_db.py`, `test_pii_scan_store.py`,
  `test_policy_service.py`.
* Static "no route / nothing imports it" guards, narrowed to **exactly** the sanctioned exceptions instead of removed:
  `test_connection_api.py` (the connections API still has no query endpoint; the only query-like route anywhere must be
  `/api/query/execute`), `test_query_execution_service.py` (importers of `query_execution` must equal
  `{api/query.py, services/audit/query_audit.py}`), `test_sql_metadata_catalog.py` (the only SQL route is the Playground
  endpoint and only `api/query.py` may refer to `sqlanalysis`).
* `tests/conftest.py`: the new `QUERY_*` keys are added to the environment-isolation list.

## 13. Operator steps for the schema change (NOT executed by me)

```
copy data\maskx_meta.db data\maskx_meta.db.bak-before-v4          # verified backup first; there is no downgrade
backend\.venv\Scripts\python scripts\init_meta_db.py --check      # read-only: reports the pending v3 -> v4
backend\.venv\Scripts\python scripts\init_meta_db.py              # explicit, atomic, additive migration
```

The API never migrates anything at start-up (tested). Until then the query endpoint is closed (`503`).

## 14. Protection checks

* `data/saffron_bank.db` and `Dataset/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db`: SHA-256 `8E7434D0…A68DCE` –
  identical before and after. `data/maskx_meta.db`: `3673EDBC…317142` – identical (schema v3, migration not applied).
* `.env`: not read, printed or copied; modification time unchanged (13 Dec 2026 03:09:56 PM). `.env.example` gained commented
  placeholders only. No dataset file changed.
* No PostgreSQL connection was made, no grants / roles / Docker containers touched, no migration run against a real
  database, no live banking data in tests (all tests use `tmp_path` files and synthetic values). Scratch files were removed.

## 15. Known limitations

* **Schema v4 must be applied by you** before queries can run (see top).
* The default floor `MASK/FULL_MASK` masks everything and blocks filter / order on any column (see §6); use
  `QUERY_RISK_FLOOR=ALLOW` for policy-driven output. There is no risk engine, score or event feed yet (Phase 5+).
* No rate limiter; the concurrency bound is per process, not distributed. Behind several workers the bounds multiply.
* Not audited: requests refused before an execution attempt (401, 403, 422, 413, 429). Audit rows for refusals raised by
  the 4B.3 analysis step carry the API's execution id (the 4B.3 error has none), so they do not match the id inside the
  service's own log line; the `request_id` correlates them.
* "Ran but could not be audited" is possible if the audit write fails after the pre-flight passed (disk full, lock); the
  result is withheld and the failure is surfaced operationally. The failure counter is in-process only.
* The audit table has no read API / UI yet (the "Audit Logs" page remains a placeholder). No history endpoint was added
  because a safe history would need exactly that table to be queryable per user.
* The existing connection-status badge shows the *last known* test result, not a live check.
* Everything inherited from 4B.3 / 4B.4 still applies (single SELECT only, `;` refused, `bytes` / UUID / arrays fail
  closed, results discarded entirely when a limit is hit, PostgreSQL verified only against scripted fakes).

## 16. Statements

* **No raw result is exposed**: the API returns only the processed `QueryResult` of the 4B.4 service through a strict
  response model; on any execution, masking, serialisation, validation or audit failure it returns a fixed error and no
  rows. Raw values appear only where an explicit policy / operator floor `ALLOW` permits them.
* The API does not execute SQL, create a second masking engine, bypass the auth dependencies, trust any client-supplied
  identity / role / policy / risk / limit, store SQL or values anywhere, export data or add any write / management route.
* The 4B.1–4B.4 packages were not modified. **Phase 4C was not started.**
