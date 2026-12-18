# Phase 4A.4 – Policy Store & Persistence Service: Report

Status: **implemented and verified; awaiting review.** Phase 4A.5 (API) has **not** been started.

## 1. Architecture overview

```
 (4A.5 API, later)  ──►  PolicyService  ──►  store.py  ──►  masking_policies / masking_policy_versions
   authorisation          validation +        SQL, CAS,       (metadata DB, schema v3, append-only triggers)
   lives there            business rules      snapshots
                              │
                              └──►  serialization.py  ──►  PolicyView / PolicyVersionView / Page (frozen, safe)
```

| Module | Responsibility |
|---|---|
| `store.py` | The only code that touches the two policy tables. Never commits. `begin_write` (write lock), `get_policy`, `query_policies` / `query_versions` (SQL filters, ordering, `LIMIT/OFFSET`), `insert_policy`, `compare_and_swap` (the only way a policy row changes after creation), `insert_version` (plain INSERT). |
| `service.py` | `PolicyService`: validates, applies business rules, runs each write in exactly one transaction, returns views. No authorisation. |
| `serialization.py` | `PolicyView`, `PolicyVersionView`, `Page`, `canonical_json`, timestamp formatting, `to_rule()` (view → evaluator `PolicyRule`). ORM objects never leave the store/serialization boundary. |

Nothing was duplicated: models come from `models/meta.py`; shape rules from `PolicyRule.violations()` (4A.1); strategy
names/parameters from `REGISTRY.validate_params` (CUSTOM_MASK allow-list is still empty, so any custom id is rejected);
errors from `policy/errors.py`.

## 2. Files

**New**
- `backend/app/services/policy/store.py`
- `backend/app/services/policy/service.py`
- `backend/app/services/policy/serialization.py`
- `backend/tests/test_policy_service.py` (209 tests)
- `docs/PHASE_4A_4_POLICY_STORE_REPORT.md`

**Modified**
- `backend/app/services/policy/errors.py` – `PolicyStoreError` (`policy_store_error`, fixed message) added; `InvalidPolicyError` now also carries a `problems` tuple (backward compatible; first problem is the message).
- `backend/tests/test_policy_types.py` – two guard tests updated *deliberately* (not weakened): the allowed module set of the policy package now includes the three 4A.4 modules, and the error-code count is 9 (8 + `policy_store_error`).
- `docs/PHASE_4A_IMPLEMENTATION_PLAN.md` – 4A.4 marked complete.

Not touched: the models, schema, migration/bootstrap/schema-check code, the evaluator, `restrict.py`, `strategies.py`, `types.py`, `main.py`, any API, auth, frontend, script or `.env`.

## 3. Policy lifecycle

| Operation | Behaviour |
|---|---|
| `create_policy(definition, *, actor, change_reason=None)` | Validates the complete definition; connection must be registered **and active** (stored with its registered spelling); name unique case-insensitively; cap of 5000 policies; inserts the policy **inactive, version 1** and the `create` snapshot atomically. Unknown/unsettable fields (`is_active`, `version`, `created_by`, …) are rejected, never ignored. |
| `get_policy(id)` | One `PolicyView` or `PolicyNotFoundError` (also for malformed ids; the input is never echoed). |
| `list_policies(**filters, page, page_size)` | Exact-match filters applied in SQL: `is_active`, `connection_name`, `schema_name`, `table_name`, `column_name`, `role`, `decision`, `detected_type` (+ `classification`, `strategy`). Order `priority DESC, id ASC`. `page` 1–100000, `page_size` 1–200 (default 25). One count query + one page query (no N+1). |
| `update_policy(id, *, actor, expected_version, changes, change_reason)` | `expected_version` and `change_reason` mandatory. Merges `changes` into the stored definition and validates the **whole** result again (ALLOW guard included). Never changes `is_active`. Empty or unsupported payloads are rejected; a payload that changes nothing raises `PolicyStateUnchangedError` (no meaningless version). |
| `activate_policy(id, *, actor, expected_version, change_reason)` | Re-validates the whole stored definition (registry, ALLOW guard, connection registered **and active**), HASH_MASK needs a configured HMAC secret (`HmacNotConfiguredError`). Sets `is_active`, `activated_by/at`, appends an `activate` version. Already active → `PolicyStateUnchangedError`, no version. |
| `deactivate_policy(...)` | Sets inactive, `deactivated_by/at`, appends a `deactivate` version. Already inactive → `PolicyStateUnchangedError`, no version. |
| `list_versions(id, page, page_size, newest_first=True)` | **Default: newest first** (version descending); `newest_first=False` gives ascending. Version numbers are unique per policy, so the order is total. |
| `get_version(id, version)` | One snapshot. |

Two decisions beyond the letter of the brief (both fail-closed; please confirm in review):
1. **An active ALLOW policy cannot be edited, and an active policy cannot be edited *into* ALLOW** (`M_ACTIVE_ALLOW_EDIT`). Otherwise an `update` could put raw access live without the audited activation step. The path is: deactivate → edit → activate.
2. **Editing an active policy so that it uses HASH_MASK** also requires the HMAC secret (otherwise an update would be an implicit activation of a hash policy).

## 4. Transaction design

Every write method runs in `PolicyService._transaction()`:

1. open a session, `BEGIN IMMEDIATE` (`store.begin_write`) – SQLite's write lock is taken before anything is read, so *load → validate → write* cannot interleave with another writer;
2. load and validate under the lock; `compare_and_swap` the policy row; `insert_version` the snapshot (built from the row as stored **after** the update);
3. one `COMMIT`.

Any exception → `ROLLBACK` of everything (verified for: version insert raising, a DB CHECK rejecting the snapshot, and a failure *after* both writes but before the commit). `MaskxError`s pass through unchanged; any other `SQLAlchemyError` becomes `PolicyStoreError` (or `PolicyStoreUnavailableError` when the policy tables do not exist) with a fixed message and a type-name-only log line; non-SQLAlchemy exceptions are re-raised after rollback. Nothing is swallowed and nothing reports success unless it committed. The only hand-written SQL statement in the layer is the fixed text `BEGIN IMMEDIATE`; all values are bound parameters.

## 5. Optimistic concurrency

`expected_version` is a required keyword on update/activate/deactivate (omitted → `TypeError`; `None`, `0`, bool, string, float → `InvalidPolicyError`).

Two layers:
- under the write lock the row is re-read and compared (`stale → PolicyVersionConflictError`, nothing written);
- the write itself is a real compare-and-swap: `UPDATE masking_policies SET …, version = :expected + 1 WHERE id = :id AND version = :expected`. The affected-row count decides (0 → conflict or not-found, 1 → applied, anything else → `PolicyStoreError`). `id` and `version` cannot be passed in the value set. The store test proves the CAS refuses a stale version even for a caller that read the row earlier and proceeds.

Multi-threaded tests (6 racing updates, 4 racing activations on the same `expected_version`; re-run several times to check for flakiness) show exactly one winner, the others receive `PolicyVersionConflictError`, the final row equals the winner's result and the history has no gap or duplicate.

## 6. Version history design

- Version `n` row = complete snapshot of the policy right after change `n` (all structured fields + `is_active`), `change_type` (`create/update/activate/deactivate`), `change_reason`, `changed_by`, `changed_at`. `description` is deliberately not part of the snapshot (schema decision of 4A.3).
- Versions start at 1 and increase by exactly 1 (the CAS computes `expected + 1`; `UNIQUE (policy_id, version)` backs it).
- `change_reason` is required (5–300 characters) for update/activate/deactivate, optional on create (validated if given), matching the database CHECK.
- History is written only with a plain ORM INSERT. There is no UPDATE/DELETE/REPLACE/merge path and the service exposes no way to edit history (asserted by tests that scan the three modules and the public API). The three append-only triggers are untouched and tests prove direct UPDATE, DELETE and `INSERT OR REPLACE` are still rejected after a full lifecycle; `v3_schema_problems` is empty afterwards.

## 7. Validation rules reused / added

Reused unchanged: `PolicyRule.violations()` (name present, role format, decision, MASK⇔strategy, ALLOW = exact role + connection + justification ≥ 10, scope hierarchy, priority 0–1000, classification, detected-type format); `REGISTRY.validate_params` (strategy exists, parameters bounded/normalised/unknown keys rejected, applicability to the detected type, empty CUSTOM_MASK allow-list); the database CHECKs remain the last line of defence (a CHECK failure maps to `InvalidPolicyError`).

Added in the service because those cannot know them: field types (no coercion: `"5"`, `5.0`, `True` are not priorities; `"mask"` is not `MASK`), text bounds and control-character rejection, surrounding-whitespace rejection (nothing is trimmed silently), the known application roles (`Admin`, `Support`, `Analyst`, or `*`), non-MASK policies carrying parameters, connection registered/active, HASH_MASK activation guard, policy cap.

## 8. Error handling

Existing errors reused: `InvalidPolicyError` (422, fixed message + `problems`), `PolicyNotFoundError`, `PolicyNameExistsError`, `PolicyVersionConflictError`, `PolicyStateUnchangedError`, `HmacNotConfiguredError`, `PolicyLimitReachedError`, `PolicyStoreUnavailableError`. New: `PolicyStoreError`. All messages are fixed strings; none contains a submitted value, SQL, a path or a connection string. A sentinel test submits a PII-looking string through 16 different invalid inputs and asserts it appears in no message, `problems` tuple or log record; another injects a driver error containing a "secret" path, a password and SQL and asserts none of it surfaces.

## 9. Test coverage and exact results

`tests/test_policy_service.py` – **209 tests, all pass** (itself ≈ 17 s). Coverage: creation (39 invalid-definition cases, 6 invalid-ALLOW cases, duplicates, registered-name canonicalisation, cap, three rollback scenarios); retrieval/listing (19 filter/combination cases, pagination boundaries, 12 invalid-pagination and 12 invalid-filter cases, 5 SQL-injection payloads × 4 filters, query-count/no-N+1 check, view safety); update (13 invalid merges, no implicit activation, empty/unsupported/no-op payloads, stale versions, concurrency, CAS, rollbacks, snapshot immutability); activation/deactivation (audit fields, re-activation, repeats, stale versions, concurrency, 6 stored-invalid policies, inactive connection, HMAC guard, rollbacks); history (ordering, completeness, pagination, uniqueness, trigger enforcement, no edit API); security/robustness (no leaks in errors/logs/output, no target-database engine ever requested, no authorisation/target/unsafe-SQL code by static scan, determinism with an injected clock, v2 database → `PolicyStoreUnavailableError` with the file byte-identical, one commit per write).

| Run | Result |
|---|---|
| Baseline before 4A.4 (end of hardening) | 1884 passed, 4 skipped |
| `tests/test_policy_service.py` | 209 passed |
| **Full backend suite** | **2093 passed, 4 skipped, 0 failed** |
| PostgreSQL integration tests | 4 skipped (opt-in `MASKX_RUN_PG_INTEGRATION=1`; not run, so PostgreSQL was never contacted) |
| Frontend lint/build | not run: **no frontend file was changed** |

Source searches over `store.py`, `service.py`, `serialization.py`: no `INSERT OR REPLACE` / `REPLACE INTO` / `ON CONFLICT`, no `DELETE`/`.delete(`/`.merge(`, no UPDATE of version rows, no `text(`; the only `exec_driver_sql` is the literal `BEGIN IMMEDIATE`; log calls carry only ids, versions, actor names and exception type names; exactly one place sets a policy active; pagination is validated and bounded in every list method. (The repository is not a git repository, so "git diff" was replaced by a modification-time file listing: exactly the files in §2 changed.)

## 10. Protected resources – explicit confirmation

| Resource | Result |
|---|---|
| Real `data/maskx_meta.db` | **untouched**: SHA-256 `484764B3C276E7DD9B19297BE25C739BF67A22A3AEA47385563DCA8DFD47C2CB`, modified 05:28:03 PM – identical to before 4A.3. It was never opened by SQLite; no migration was run. |
| Banking SQLite (both copies) | **untouched**: SHA-256 `8E7434D09B2CAFB974499FA64121AD1BD6B6EE5000D587A6EA8CF488AFA68DCE`. |
| `.env` | **untouched** (modified 03:09:56 PM, never read; tests use `Settings(_env_file=None)`). |
| PostgreSQL | **no connection** (integration tests skipped; a test additionally booby-traps every target-engine factory while the lifecycle runs). |
| Credentials | none read, written or logged. |

All tests used disposable files under pytest's temp directory.

## 11. Known limitations

1. **No authorisation.** By design – the Admin-only API of 4A.5 must wrap every method and pass the authenticated user name as `actor`. The service trusts `actor` as given (validated for shape only).
2. **HMAC guard is injected.** `PolicyService` defaults to "not configured" (fail closed). 4A.5 must pass `hmac_configured=lambda: hmac_configured_from_settings(settings)`; that helper only reports `True/False`.
3. **Active ALLOW policies must be deactivated before editing** (section 3, decision 1) – stricter than the brief.
4. **No overlap/ambiguity `warnings`** (plan §6.1) – those belong to the API response in 4A.5.
5. **Write contention is serialised** by SQLite's single-writer lock; a writer waits up to the driver's busy timeout (5 s) and then fails with `PolicyStoreError` (nothing changed). Fine for an Admin UI; not a high-throughput design.
6. **`list_policies` total and page are two statements**; under concurrent writes the total can be one change ahead of the page.
7. **Filters are exact-match** (no name search, no "is NULL" filter); `q` search from the plan is left to 4A.5 if wanted.
8. **Connection descriptor deletion** is prevented by the schema (`ON DELETE RESTRICT`); deactivating a connection after policies exist blocks activation and connection changes (not edits of other fields) until it is reactivated.
9. **The service validates a stored policy again only on activation and update**; read paths return stored data as is (a corrupt `strategy_params` raises `PolicyStoreError`).
10. The v3 schema must already exist (explicit migration); the service never creates or repairs anything and reports a missing schema as `PolicyStoreUnavailableError`.

**Phase 4A.4 complete; Phase 4A.5 not started.**
