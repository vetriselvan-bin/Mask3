# MASKX – Phase 4C.1 Report: Risk Event Collection & Storage

Status: **implemented and tested. STOPPED here – Phase 4C.2 (risk scoring) is not started.**
No risk score, ranking, alert or leaderboard exists. This phase only *collects and stores* security signals.

## 1. Architecture inspected

| Area | Finding that shaped the design |
|---|---|
| Metadata models / schema v4 | `app/models/meta.py`: 9 tables, `CURRENT_SCHEMA_VERSION = 4`; append-only tables use `BEFORE UPDATE/DELETE/INSERT` triggers (`trg_*_no_update/no_delete/no_replace`). Actor columns are *snapshots* (no FK to `app_users`). |
| Migration framework | Explicit, atomic (`BEGIN IMMEDIATE`), additive, verified (before/after `sqlite_master`, row counts, `foreign_key_check`, `integrity_check`); run only by `scripts/init_meta_db.py`; no downgrade (restore a backup). |
| Schema validation | `schema_check.py` derives the expected schema from the models; compares columns, FKs, named CHECKs, uniques, indexes, exact trigger SQL. Any damage is refused, never repaired. |
| Query execution / API | `api/query.py` → `QueryExecutionService` (4B.3 analysis, 4B.2 policy, 4B.4 read-only execution, plan-based result masking). Audit row written once the outcome is known; no audit row → no result. |
| Audit writer | `QueryAuditWriter`: own session, fixed error, class-level failure counter, logs ids + exception type only. Authoritative execution history – **not duplicated**. |
| Temporary risk provider | `ConfiguredFloorProvider` (`services/risk/provider.py`) is a *restriction floor*, untouched. |
| Auth | `CurrentUser(id, username, role)` re-read from the metadata DB per request; no change. |
| Masking | `OutputTransform.sources[*].column.classification` in the execution plan is the trusted sensitivity label. |
| Guards | Static tests restrict who may mention `query_execution`/`sqlanalysis`, which routes exist, and which modules may run migrations; all still pass unchanged. |

## 2. Files created and modified

Created
- `backend/app/services/metadata/migrations_v5.py` – the v4 → v5 migration, preflight, v5 validation
- `backend/app/services/risk/events.py` – typed events, allowlisted metadata, severity and id derivation, UTC handling
- `backend/app/services/risk/event_store.py` – `RiskEventWriter` (the only writer of `risk_events`)
- `backend/app/services/risk/collector.py` – `QueryLifecycleFacts` + `RiskEventCollector` (best effort)
- `backend/tests/test_risk_events.py` (114 tests), `test_risk_events_api.py` (35), `test_risk_migration.py` (41)
- `docs/PHASE_4C_1_RISK_EVENTS_REPORT.md`

Modified
- `backend/app/models/meta.py` – `RiskEvent`, taxonomy tuples, `RISK_EVENT_TRIGGERS`, `CURRENT_SCHEMA_VERSION = 5`
- `backend/app/models/__init__.py` – exports
- `backend/app/services/metadata/schema_check.py`, `migrations.py`, `bootstrap.py` – v5 awareness (`risk_schema_problems`, `current_schema_problems`, mode `migrate_risk`, chained migrations)
- `scripts/init_meta_db.py` – docs and `--check` message for v4 → v5
- `backend/app/core/config.py` – `risk_events_enabled` (default true), `risk_bulk_row_threshold` (default 500, 1..10 000)
- `backend/app/services/query_execution/types.py`, `result_masker.py` – three additive, defaulted `QueryResult` counters (`sensitive_count`, `sensitive_raw_count`, `sensitive_classes`); no value, masking decision or serialised output changed
- `backend/app/api/query.py` – `QueryRuntime.collector` and two post-audit hooks
- Existing tests that asserted "schema version is 4" were updated transparently to 5 (see §9).

## 3. Migration details (schema v4 → v5)

- One additive migration; **one new table `risk_events`**, 3 indexes (`ix_re_actor_occurred`, `ix_re_type_occurred`, `ix_re_execution_id`), unique `event_id`, three append-only triggers, one `schema_version` row.
- Columns: `id, event_id, actor_id, actor_username, actor_role, connection_name, event_type, severity, occurred_at, execution_id, event_metadata, source, created_at`.
- FK decision (follows the existing conventions): `execution_id → query_audit_log.execution_id` (`RESTRICT`, so a query event cannot exist without its audited execution); **no FK to `app_users`** (actor is a snapshot, history outlives user changes).
- Database-enforced: valid `event_type` / `severity` / `source` / `actor_role` vocabularies, 32-hex lowercase `event_id`, query events require `execution_id`, `event_metadata` must be a JSON *object* ≤ 1024 chars; all timestamps UTC (`CURRENT_TIMESTAMP` / `utcnow`).
- Never run at application start-up (a test starts the app on a v4 file and proves it is byte-identical afterwards). Atomic; rolls back on any failure; verifies existing objects unchanged, row counts preserved, new table empty, FK and integrity checks.
- **The real `data/maskx_meta.db` has NOT been migrated.** `scripts/init_meta_db.py --check` on it reports: recorded schema v4, pending additive v4 → v5, nothing changed. Until it is migrated, queries behave exactly as before; event writes fail safely and are logged (see §7/§10).

Operator steps for the real database (when you choose to):
1. Stop the backend. 2. Copy `data\maskx_meta.db` to a dated backup. 3. `backend\.venv\Scripts\python scripts\init_meta_db.py --check` 4. `backend\.venv\Scripts\python scripts\init_meta_db.py` 5. Restart. Rollback = restore the backup.

## 4. Event types supported (generated today)

| Event | Generated only when (trusted fact) | Severity (fixed) | Metadata (allowlist) |
|---|---|---|---|
| `QUERY_SUCCESS` | query completed **and** its success audit row was saved | INFO | `row_count, column_count, masked_count` |
| `QUERY_DENIED` | an existing policy refused the query (`SQL_POLICY_DENIED`) **and** its audit row was saved | MEDIUM | `error_code, denied_count, policy_denied_count, predicate_denied_count` |
| `SENSITIVE_DATA_ACCESS` | the **execution plan** labels ≥ 1 returned output as derived from a sensitive column (`PII_HIGH`, `FINANCIAL_CONFIDENTIAL`, `REVIEW_REQUIRED`) | HIGH if any such output was returned raw, else LOW | `sensitive_column_count, raw_…, masked_…, sensitive_classes` |
| `BULK_DATA_REQUEST` | rows **actually returned** ≥ configured `risk_bulk_row_threshold` | MEDIUM | `row_count, threshold` |

## 5. Event types deferred (in the taxonomy and schema, never generated)

- `UNUSUAL_ACCESS_TIME`, `UNUSUAL_ACCESS_PATTERN` – need a defined baseline (later phases).
- `AUTHORIZATION_FAILURE` – auth/authorisation failures happen before any identity/connection is trusted and there is no safe hook yet; adding one would touch authentication, which this phase must not.
- Also not generated: non-policy failures (parse errors, unknown connection, timeouts, statement-not-allowed) – they are not "rejected by a security policy", so no event is invented for them. The audit log still records them.
- A sensitive column used only in a filter/join (not returned) is not counted as sensitive access.

## 6. Integration points

Only `api/query.py`, **after** the audit row is saved and **after** the response has been fully validated:
- failure path: policy refusal (`QueryDeniedError`, `SQL_POLICY_DENIED`) with a saved audit row → `QUERY_DENIED`;
- success path: after the audit row is saved → `QUERY_SUCCESS` (+ `SENSITIVE_DATA_ACCESS`, `BULK_DATA_REQUEST` when their facts hold).
Facts are plain counters copied from the processed `QueryResult` / the error's `DeniedOutput` reasons. The risk modules import nothing from the query pipeline or HTTP layer (tested). SQL execution, masking, policy precedence, authentication/JWT, the audit writer and the response schema are unchanged (the existing 4B.x suites pass unmodified).

## 7. Security controls

- **No sensitive content storable:** no column for SQL/parameters/results; metadata keys are an allowlist per event type, values are real `int` counts (bool/float rejected) or members of fixed vocabularies; unknown keys/types are *refused*, never repaired; rejection text never echoes values.
- **Not forgeable:** severity and `event_id` are derived (deterministic hash of execution id + type), never caller-chosen; the writer accepts only an exact `RiskEventDraft`, an exact `CurrentUser`, enabled event types; and **cross-checks every event against its authoritative audit row** (same actor, connection, outcome, counts). No HTTP route reads or writes events; request bodies containing event fields are rejected (422).
- **Immutable / idempotent:** append-only triggers (update, delete, replace); check-then-insert with race re-check; replays are `DUPLICATE`, row unchanged.
- **Atomic:** a batch is one transaction; any failure rolls back all of it.
- **Safe failure:** `RiskEventWriteError` has a fixed message and no chained cause; logs carry exception type only (no ids, names, SQL); in-process failure counter.
- **Fail-open for events only (deliberate):** the audit row remains the authoritative, fail-closed record (no audit row → no result). Event collection is best-effort and runs after the audit row; it can never change, delay into an error, or add data to a response, and no data is involved in it. No Admin bypass: every role is recorded identically.
- Migration safety: explicit only, atomic, verified, no downgrade, backup/restore tested; `.env`, banking databases and PostgreSQL roles untouched.

## 8. Backend test results (new)

- `tests/test_risk_events.py` 114 passed; `tests/test_risk_events_api.py` 35 passed; `tests/test_risk_migration.py` 41 passed.
- Covers: valid creation (all 4 types), invalid type/severity/source/actor/ids, invalid and malicious metadata, sensitive-data rejection, duplicates, idempotency and races, UTC timestamps, immutability (update/delete/replace), transaction rollback, unauthorised injection (foreign actor, missing/mismatching audit, forged severity/id, no routes, body-field injection), generation from real query lifecycle (roles, masked vs raw sensitive, derived outputs, bulk threshold, policy refusal, non-events), identical responses with events on/off, response unaffected by event-store failure (table missing) and collector exceptions, no SQL/parameters/PII/tokens in stored events, migration happy path/refusals/atomicity/backup-restore/never-automatic.

## 9. Existing regression test results

Full backend suite (`pytest -p no:cacheprovider -o addopts= -q -rs`, run from `backend/`): **4016 passed, 4 skipped, 0 failed** (baseline before the phase: 3826 passed, 4 skipped; +190 new tests; the 4 skips are the opt-in PostgreSQL integration tests).

Existing tests edited only for the schema version bump (v4 → v5 / 9 → 10 tables / new table and trigger names): `test_meta_db.py`, `test_audit_migration.py`, `test_pii_scan_store.py`, `test_policy_migration.py` (incl. "newer than code" sample 5 → 6), `test_policy_schema.py`, `test_policy_schema_validation.py`, `test_policy_service.py`, `test_audit_logs_api.py`. No assertion about masking, policy, authentication, SQL execution or audit behaviour was changed. The frontend was not touched (not re-run).

Protection verified after the run (Python hashing, not `Get-FileHash`): `maskx_meta.db` and both `saffron_bank.db` hashes identical to the pre-phase values, schema versions still `[1,2,3,4]`, 2 audit rows, `.env` mtime unchanged (13 Dec 2026 03:09:56 PM), scratch file removed.

## 10. Known limitations

- The real metadata DB is still v4 until you run the migration; until then each query logs `RISK EVENT PERSISTENCE FAILED` (type only) and increments the failure counter, and no events are stored. Queries are unaffected.
- Event recording is best-effort: if the event store is down, that execution has an audit row but no events (no backfill job exists; deterministic ids make a future backfill from audit idempotent).
- `SENSITIVE_DATA_ACCESS` depends on scanner tags; an untagged column is not counted (untagged columns are already denied/handled by policy fail-closed rules).
- `BULK_DATA_REQUEST` uses one global threshold (default 500), not per role/connection.
- No retention/archival for `risk_events`; no read API (intentionally – consumers arrive with 4C.2+).
- The `risk_events` `execution_id` FK means events cannot outlive audit rows (audit is append-only, so this holds today).
- `AUTHORIZATION_FAILURE`, `UNUSUAL_ACCESS_TIME`, `UNUSUAL_ACCESS_PATTERN` are deferred (see §5).
