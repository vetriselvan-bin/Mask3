# Phase 4C.3 – Adaptive Risk-Based Enforcement

Status: implemented and verified. Full backend suite: **4294 passed, 4 skipped, 0 failed** (baseline before this phase: 4218 passed, 4 skipped; +76 new tests). Frontend: **214 passed** (baseline 210; +4), `tsc -b`, `oxlint` and the production build are clean. Phase 4C.4 (dashboard) and 4C.5 (policy manager) are **not** started.

## 1. Architecture inspected and findings

Read before writing code: the 4C.1 and 4C.2 reports, `services/risk/*` (collector, event store, `RiskAssessmentService`, `RiskAssessment`, `DEFAULT_RISK_POLICY`), `api/query.py` (`_execute`, `QueryRuntime`), the `RiskRestrictionProvider`/`ConfiguredFloorProvider` floor, the policy evaluator (`most_restrictive`), `services/audit/query_audit.py`, `api/deps.py` (`get_current_user`, `require_roles`), and the existing backend/frontend tests.

Findings and decisions (no architectural conflict blocked the work):
- **A restriction seam already existed.** The query pipeline already accepts a "risk floor" (`Restriction`) that can only tighten the policy result (policy DENY stays DENY, floor MASK masks every permitted column). Adaptive enforcement plugs into that seam rather than adding a new mechanism. The configured server floor (default `MASK`/`FULL_MASK`; tests use `ALLOW`) is kept and **combined** with the adaptive floor – the tighter one wins.
- **No second scoring engine.** Enforcement calls `RiskAssessmentService.assess_current_user(user)` and only validates and maps the result.
- **MEDIUM masks every returned column**, not only the sensitive ones. The existing floor mechanism is column-agnostic and masking everything is the strictly safer reading of "force FULL_MASK wherever sensitive data may be returned" (see limitations).
- **Audit schema needs no migration.** `query_audit_log.error_code` is format-only (3..40 chars); `risk_floor`/`risk_reason_code` already exist. The new error codes only had to be added to the Python vocabulary.
- **Previous-phase tests that assumed "scoring is purely informational / queries run without the event store"** now describe behaviour that 4C.3 intentionally changes (fail closed). They were updated transparently, see §8.

## 2. Execution flow

```
authenticate (existing dependency, role + active flag re-read from DB)
  → request validation (strict schema; no role/user/score fields accepted)
  → per-user concurrency slot
  → audit store available?  (existing, fail closed)
  → RiskEnforcer.decide(user)          ← fresh assessment, never cached
        assessor error            → REFUSE  503 risk_assessment_unavailable
        invalid result            → REFUSE  503 risk_assessment_invalid
        HIGH   (60–100)           → BLOCK   403 high_risk_blocked   (audit row, no DB connection)
        MEDIUM (30–59)            → floor = MASK / FULL_MASK
        LOW    (0–29)             → floor = ALLOW (no change)
  → configured floor combined with adaptive floor (tighter wins)
  → existing SQL validation, RBAC / masking policy (default-deny), secure execution
  → floor applied as an additional restriction (policy DENY is never relaxed)
  → audit row (existing append-only table)
  → existing 4C.1 event collection (after the audit row exists)
```

The assessment runs inside the per-user concurrency slot, immediately before execution, so concurrent requests by the same user are serialised up to the per-user limit.

## 3. Enforcement rules

| Level | Score | Effect |
|---|---|---|
| LOW | 0–29 | Normal RBAC / masking / default-deny, nothing weakened. |
| MEDIUM | 30–59 | Additional floor `MASK` with `FULL_MASK`. A policy DENY stays DENY; raw values are never returned because of risk. |
| HIGH | 60–100 | Query rejected **before** a target-database connection is opened; SQL is not executed. |
| unavailable / invalid assessment | – | Fail closed: query not executed. |

Validation of an assessment (`RiskEnforcer`): exact type `RiskAssessment`; `actor_id` equals the authenticated user; integer score 0..100 (bool, float, str rejected); a real `RiskLevel`; policy version equal to the active policy; the level must agree with `policy.level_for(score)`. Anything else is `INVALID`.

Applies identically to Admin, Support and Analyst – there is no Admin bypass. Weights and thresholds are unchanged (`risk-policy-v1`).

## 4. Files created / modified

Created
- `backend/app/services/risk/enforcement.py` – `EnforcementAction`, `AssessmentFailure`, `RiskEnforcementError`, `EnforcementDecision`, `RiskAssessor`, `service_assessor`, `RiskEnforcer`, `combine_floors`, `reason_code_for`.
- `backend/tests/test_risk_enforcement.py` – 76 tests.
- `docs/PHASE_4C_3_ADAPTIVE_ENFORCEMENT_REPORT.md`.

Modified
- `backend/app/api/query.py` – pipeline step, `QueryRuntime.enforcer`, error codes and structured refusals.
- `backend/app/services/audit/query_audit.py` – `API_ERROR_CODES` += `HIGH_RISK_BLOCKED`, `RISK_ASSESSMENT_UNAVAILABLE`, `RISK_ASSESSMENT_INVALID`.
- `frontend/src/lib/query.ts` – two new failure kinds and fixed messages.
- Tests updated transparently (see §8): `tests/test_risk_events_api.py`, `tests/test_risk_scoring_e2e.py`, `tests/test_query_support.py`, `frontend/src/lib/queryParams.test.ts` (new cases added).

Not touched: `.env`, PostgreSQL roles/grants, banking data, the 4C.1/4C.2 reports, scoring weights/thresholds, migrations.

## 5. Audit behaviour

Every refusal is written to the existing append-only `query_audit_log` (no SQL text, parameters or data):

| Case | HTTP | `error_code` | `risk_floor` | `risk_reason_code` |
|---|---|---|---|---|
| HIGH | 403 `high_risk_blocked` | `HIGH_RISK_BLOCKED` | `DENY` | `RISK_HIGH_S<score>` |
| Unavailable | 503 `risk_assessment_unavailable` | `RISK_ASSESSMENT_UNAVAILABLE` | `DENY` | `RISK_UNAVAILABLE` |
| Invalid | 503 `risk_assessment_invalid` | `RISK_ASSESSMENT_INVALID` | `DENY` | `RISK_UNAVAILABLE` |
| MEDIUM (executed) | 200 | – | `MASK` | `RISK_MEDIUM_S<score>` |

The row is correlated through `execution_id` (also returned in `details.execution_id`) and the request ID. The score is encoded in `risk_reason_code`. A structured log line (`request_id`, `user_id`, `execution_id`, level, score, policy version, action, executed flag) is emitted without SQL, parameters, tokens or values.

Existing risk-event collection is unchanged: events are only collected after the audit row exists, only for `SQL_POLICY_DENIED` failures and normal outcomes. Blocked or refused attempts produce **no** events, so a blocked user cannot raise their own score and there is no recursion or duplication.

## 6. Security decisions

- Backend-only: nothing in the request body, query string or headers influences the decision (tested); identity is the authenticated token user, not a username.
- Assessment is recomputed on every request (no cache) through the single scoring service.
- Fail closed on assessor exceptions, `None`, wrong type, out-of-range/non-integer score, level mismatch, other user's assessment, wrong policy version, missing enforcer, an unreadable `risk_events` table and any unexpected exception type. Error messages are fixed sentences; no exception text reaches the client.
- Risk can only tighten: the floor is combined with the policy result through the existing `most_restrictive`.
- HIGH is decided before any target-database engine is touched (tested with a service whose call counter must stay 0).

## 7. API errors

All use the existing error envelope. HIGH: "Queries are temporarily blocked for this account because of recent activity. The query was not run." Refusals: "...so the query was not run." Successful response formats are unchanged. The SQL Playground shows fixed messages for these codes (title "Queries are temporarily blocked" / "Queries are temporarily unavailable"), without scores or thresholds; the execution ID is still shown.

## 8. Tests

Backend, full suite: **4294 passed, 4 skipped, 0 failed**. New `tests/test_risk_enforcement.py`: 76 passed – LOW / MEDIUM / HIGH matrix for all three roles, boundaries 29/30/59/60, DENY stays DENY, masking/RBAC unaffected at LOW, HIGH never reaches the executor, audit rows, no events from blocked attempts, per-user isolation, recompute per request, 24 h ageing, no client influence, fail-closed matrix, error envelope, log hygiene (no SQL/params/tokens/raw PII), parallel HIGH requests, static ordering checks, unit tests for mapping/`combine_floors`.

Frontend: Vitest **214 passed** (9 files), `tsc -b` clean, `oxlint` clean, `npm run build` succeeded.

Existing tests changed because behaviour intentionally changed (none weakened or deleted):
- `test_risk_events_api.py::test_a_failing_event_store_does_not_change_the_result` – simulated failure now uses an insert-blocking trigger; dropping `risk_events` now (correctly) makes the assessment unreadable and the query refused.
- `test_risk_scoring_e2e.py` – the two "scoring is informational" tests were replaced by tests asserting HIGH blocks only SQL execution (other endpoints/users unaffected) and a failing scorer refuses queries yet never breaks event collection.
- `test_query_support.py` – the exact error-vocabulary test now includes the three new codes.

Protections verified after the runs: `saffron_bank.db` SHA-256 unchanged (`8e7434d09b2cafb9…`), `.env` unchanged (mtime Dec 13 15:09:56), tests use temporary databases; scratch files removed.

## 9. Known limitations

- MEDIUM masks **all** returned columns (including non-sensitive ones). Consequence: a masked column cannot be used in `ORDER BY`/predicates, so such queries are denied by the existing policy rules while at MEDIUM.
- The score and policy version are stored in `risk_reason_code` / the log line, not in dedicated audit columns; dedicated columns would need an additive schema v6 migration (not done).
- A small race window remains between concurrent requests of the same user from different processes (bounded by the per-user concurrency limit within a process).
- A HIGH block clears only as events age out of the 24 h window; there is no manual unblock (a possible later phase).
- Because blocked attempts create no events, a user's score does not grow while blocked.
- Assessment adds a few indexed reads of `risk_events` per query.

## 10. Database migration requirements

None. Schema stays at v5; no migration was added or edited.

## 11. Manual verification

1. Start the backend and sign in as any role. With a low score, run a normal query: it behaves as before.
2. Generate repeated policy denials (e.g. several queries on a denied column) until `/api/risk/me` reports `MEDIUM`; rerun a permitted query: all columns come back fully masked, even for Admin.
3. Continue until `/api/risk/me` reports `HIGH`: any query returns HTTP 403 `high_risk_blocked` and the SQL Playground shows "Queries are temporarily blocked"; `GET /api/audit-logs` (Admin) shows a `HIGH_RISK_BLOCKED` row with `risk_floor=DENY` and no SQL text.
4. `/api/risk/me` itself still works while blocked; the block lifts once the events age out of the 24 h window.
5. Optional fail-closed check: make the metadata store's risk read fail in a test environment; queries return 503 `risk_assessment_unavailable` and are audited.
