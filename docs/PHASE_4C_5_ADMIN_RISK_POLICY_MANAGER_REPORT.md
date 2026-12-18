# MASKX – Phase 4C.5: Admin Risk Policy Manager – Report

Scope: only Phase 4C.5. Nothing of Phase 5 was started.

## 1. How scoring and enforcement are connected (design summary)

Before this phase `RiskAssessmentService` read its weights and thresholds from a constant (`DEFAULT_RISK_POLICY`). Now:

1. An administrator creates a **DRAFT** policy (weights + thresholds) through `/api/risk/policies`, validates and previews it, and **activates** it.
2. Activation is one `BEGIN IMMEDIATE` transaction: the previous ACTIVE row becomes ARCHIVED, the new row becomes ACTIVE, two history rows are appended. A partial unique index guarantees there is never more than one ACTIVE row.
3. Every risk assessment (`/api/risk/me`, `/users`, user details, monitoring, and the assessment that adaptive enforcement runs before a query) goes through `RiskAssessmentService`, whose default policy provider (`DbRiskPolicyProvider`) reads the ACTIVE row from the metadata database **once per assessment** (no cache, so no stale policy) and uses that single snapshot for the whole assessment. The `policy_version` in every response is the version of that snapshot.
4. `RiskEnforcer` consumes the same `RiskAssessment` object. The assessment carries the policy snapshot it was computed with, and the enforcer validates the assessment against that snapshot, so an activation that happens between "assess" and "decide" can never cause an inconsistent decision. LOW = normal, MEDIUM = FULL_MASK floor, HIGH = blocked before any database access, exactly as in 4C.3; only the thresholds now come from the active policy.
5. If the active policy cannot be read (no row, more than one row, corrupt weights/thresholds, store error) the assessment raises `RiskPolicyUnavailableError` → **fail closed** (503 `risk_assessment_unavailable`, the query is refused and never executed). There is no silent fallback to built-in defaults.
6. Changing the active policy affects **future** assessments only. Stored risk events and audit rows are never rewritten.

The 24-hour window and the "3 distinct denied executions within 60 minutes" rule for REPEATED_QUERY_DENIED are **not** administrator-configurable (they remain defined by the 4C.2 engine); only weights and level thresholds are.

## 2. Architecture inspected

`RiskAssessmentService` / `scoring.py` (pure scoring), `RiskEnforcer`, the query API wiring, the metadata models/migration machinery (`bootstrap.py`, `migrations_v4/v5`, `schema_check.py`), `require_admin`, the error-envelope helpers, and on the frontend the Policy Management page, `useAsync`, `AdminOnly`, `Modal`, Feedback components and the API client. Existing pieces were reused (error envelope, admin guard, modal, fake-API test helpers); no existing functionality was duplicated.

## 3. Migration (schema v5 → v6)

* `CURRENT_SCHEMA_VERSION = 6`. Explicit, additive, atomic (`BEGIN IMMEDIATE`) migration in `app/services/metadata/migrations_v6.py`, chained by `initialize_meta_database` / `scripts/init_meta_db.py`. It **never runs at application startup** and never during tests against the live database.
* Adds `risk_policies` and `risk_policy_history`, seeds `risk-policy-v1` (ACTIVE, actor `system`) with exactly the 4C.2 values, and records the version. It refuses to run on a database whose preconditions/shape do not match, verifies the result (schema, triggers, exactly one ACTIVE row, seed equals the previous defaults) and rolls back otherwise. No downgrade exists.
* `--check` never changes anything and reports what would be applied.

**Instructions for the live database** (it is still at schema v5; this phase did not migrate it):

1. Stop the backend. Copy `data\maskx_meta.db` to a backup.
2. `backend\.venv\Scripts\python scripts\init_meta_db.py --check`
3. `backend\.venv\Scripts\python scripts\init_meta_db.py`
4. Start the backend.

**Until the migration is applied, the new backend fails closed:** risk assessments and queries answer 503 `risk_assessment_unavailable` because no active risk policy exists. This is intentional ("no silent migration", "no silent fallback").

## 4. Policy model

`risk_policies`: `id`, `policy_version` (`risk-policy-vN`, server generated), `policy_name`, `description`, `scoring_weights` (JSON object signal→integer), `low_max`, `medium_min`, `medium_max`, `high_min`, `maximum_score` (100), `status` (DRAFT/ACTIVE/ARCHIVED), `revision` (optimistic-concurrency token), `change_reason`, `cloned_from_id`, `created_by/at`, `updated_by/at`, `activated_by/at`, `archived_at`.

Database-level protection: CHECK constraints (contiguous, non-overlapping thresholds, LOW starts at 0, HIGH ends at 100, lifecycle fields consistent with status), partial unique index (one ACTIVE), triggers: no DELETE, no REPLACE, identity columns fixed, content frozen once not DRAFT, status flow DRAFT→ACTIVE→ARCHIVED only, ARCHIVED is final.

`risk_policy_history`: append-only (UPDATE/DELETE blocked by triggers): `policy_id`, `policy_version`, `action` (CREATED/UPDATED/CLONED/ACTIVATED/ARCHIVED), `actor`, `occurred_at`, `from_status`, `to_status`, `revision`, `reason`, `summary`.

## 5. Default policy `risk-policy-v1`

BULK_DATA_REQUEST 30, SENSITIVE_DATA_ACCESS 25, REPEATED_QUERY_DENIED 20, UNUSUAL_ACCESS_PATTERN 15, UNUSUAL_ACCESS_TIME 10; maximum 100; LOW 0–29, MEDIUM 30–59, HIGH 60–100. Unchanged semantics: QUERY_SUCCESS 0, a single QUERY_DENIED 0, repeated denial weighted once, SENSITIVE/BULK once per window, deduplication, 24 h window, UNUSUAL_* still NOT EVALUATED, AUTHORIZATION_FAILURE not newly scored, no synthetic events.

## 6. API endpoints (`/api/risk/policies`, all Admin only)

| Method | Path | Purpose |
|---|---|---|
| GET | `` | list versions (filter `status`, validated `page`/`page_size`) |
| GET | `/active` | the ACTIVE policy |
| GET | `/signals` | signal names, descriptions, whether the engine evaluates them, maximum score |
| GET | `/history` | lifecycle history (filters `policy_id`, `action`, pagination) |
| GET | `/{id}` | one version |
| GET | `/{id}/validate` | backend validation (problems + warnings) |
| POST | `/{id}/preview` | simulation (see §9) |
| POST | `` | create DRAFT (201) |
| PUT | `/{id}` | update DRAFT only (`expected_revision`) |
| POST | `/{id}/activate` | activate a valid DRAFT (`expected_revision`, `reason`) |
| POST | `/{id}/clone` | clone any version into a new DRAFT (201) |

There is deliberately **no deactivate and no delete**: deactivation would leave no active policy (fail closed); rollback = clone an older version and activate it.

Errors use the standard envelope with fixed messages: 401, 403, 404 `risk_policy_not_found`, 409 `risk_policy_conflict` / `risk_policy_not_editable` / `risk_policy_unchanged`, 422 `invalid_risk_policy` (problem list) or validation envelope without echoed values, 503 `risk_policy_store_unavailable`. All responses carry `Cache-Control: no-store`.

## 7. Authorization rules

`require_admin` on every route: 401 without a valid token, 403 for Analyst and Support; the role and active flag are re-read from the database on every request (a demoted or deactivated admin loses access immediately). Request models are strict Pydantic (`extra="forbid"`, no type coercion) and have **no** field for actor, id, version, status or timestamps – those are server decided. Path ids and pagination are validated. No credentials, tokens, SQL, paths or personal data are exposed.

## 8. Validation

Integer, non-negative, bounded weights; every known signal required; unknown signals rejected; thresholds contiguous and non-overlapping, LOW starts at 0, last level ends at the maximum 100. Validation runs on create, on update, **again on activation** (a corrupt stored draft is refused with 422) and on demand. Non-blocking warnings: a weight above the maximum, HIGH or MEDIUM unreachable with the signals currently evaluated, weights on signals the engine does not evaluate yet.

## 9. Preview / simulation

`POST /{id}/preview` takes a hypothetical set of signals; the backend applies the same `total_score` / level rules as the live engine to the stored policy. It writes nothing (no risk event, no audit row, no policy change, no SQL against banking data, no user score change) and always returns `simulation: true` with the notice "SIMULATION ONLY …".

## 10. Frontend implementation

* Route `/policies/risk` (admin only, `AdminOnly`) plus a tab strip ("Masking policies" / "Risk policies") added to the existing Policy Management page; the sidebar keeps its single "Policy Management" entry.
* `lib/riskPolicies.ts` (typed API client; new `apiPutJson`), `pages/RiskPolicyManagerPage.tsx`, and `components/riskPolicies/*`: active overview (weights bars + threshold ranges drawn to scale), versions table with status filter and pagination, editor for create/edit drafts (shape validation only, prefilled from the ACTIVE policy returned by the API), clone dialog, activation dialog (loads the latest copy, runs backend validation, explains the effect on future assessments and adaptive enforcement, requires a reason, uses the loaded revision), read-only detail drawer for any version (validate, preview marked **SIMULATION ONLY**, change history), change-history panel.
* ACTIVE and ARCHIVED versions show no Edit/Activate buttons and the edit dialog refuses a version that stopped being a draft. Loading / empty / error states with retry; conflict (409) shows "reload the latest version"; keyboard/ARIA labels; tables scroll horizontally and grids collapse on small screens.
* **No scoring logic in React**: the frontend contains no signal names, default weights, thresholds or policy versions and never computes a score; a Vitest test scans the source for this. Threshold fields are the highest LOW and MEDIUM score; the next boundary is "+1" so ranges cannot overlap (the backend still validates everything).

## 11. Auditability

Every create, update, clone and activation (including the archival of the previous version) appends a `risk_policy_history` row with actor, action, policy id/version, timestamp, statuses, revision, reason and a safe summary (e.g. `SENSITIVE_DATA_ACCESS 25->20`). The table is append-only at the database level; no existing query audit rows are modified; no secrets are stored.

## 12. Security safeguards

Admin-only with DB role re-read; strict request schemas; fixed error messages; `no-store`; parameterised SQL; immutable non-draft rows and append-only history via triggers; single ACTIVE guaranteed by index; optimistic concurrency and transactional activation (concurrent activation is serialised; the loser gets 409); fail-closed policy retrieval; logs contain no SQL/credentials/tokens (tested). `.env`, PostgreSQL roles/grants, banking databases, dataset files, read-only DB configuration, authentication, SQL parsing and masking safeguards were not touched. Tests use temporary metadata databases only.

## 13. Test results

| Gate | Result |
|---|---|
| Backend `pytest` (all) | **4683 passed, 4 skipped, 0 failed** (baseline 4469 passed / 4 skipped; +214 new) |
| New: `tests/test_risk_policy_migration.py` | 48 passed |
| New: `tests/test_risk_policy_api.py` | 166 passed |
| Frontend `vitest run` (all) | **259 passed** (baseline 242; +17), 11 files |
| `npx tsc -b` | exit 0, no errors |
| `npx oxlint` | exit 0 |
| `npm run build` | succeeded |

Backend coverage of the 28 required scenarios: default seeding, active retrieval, draft create/update, active/archived not editable, activation, single active, concurrent activation, invalid weights/thresholds, unknown signals, Admin ok / Analyst 403 / Support 403 / unauthenticated 401, version in assessments, weights change scores, thresholds change levels, enforcement uses the updated policy end to end (real queries), store failure fails closed, preview writes nothing, historical versions unchanged, no sensitive data, no history deletion, safe errors, no SQL/secrets in logs. Frontend covers the 15 scenarios (real-API active policy, create/edit draft, invalid input, backend preview, activation confirmation, history, read-only versions, errors/retry, loading/empty, non-admins see no controls, no mock values as real, responsive layout, no hardcoded scoring values).

Existing tests that asserted "schema v5" / table lists / the set of risk routes were updated to the v6 reality (transparent expectation updates, nothing weakened). One pre-existing flaky assertion (`'75' not in text`, which matched random hex request ids about 1 run in 8) was made exact (whole-number match). Regression: all 4C.1–4C.4 suites pass unchanged in behaviour.

The project is **not a git repository**, so a `git diff` could not be inspected; the change set was reviewed from the file list (new/modified files named in this report).

## 14. Known limitations

* The 24 h window and the repeated-denial rule are fixed by the engine, not configurable.
* UNUSUAL_ACCESS_PATTERN / UNUSUAL_ACCESS_TIME remain NOT EVALUATED; their weights can be edited and are stored, but they do not affect scores until a later phase evaluates them (the UI says so).
* No deactivate/delete (by design); rollback is clone + activate.
* The preview of unsaved form edits is not offered: a draft must be saved first, then previewed.
* Preview is a hypothetical single-window simulation, not a replay of real users' history.
* The live metadata database is still at v5 until the operator runs the migration (§3).

## 15. Manual verification checklist (NOT performed by me; to be done by you in a browser)

1. Back up `data\maskx_meta.db`; run `init_meta_db.py --check`, then `init_meta_db.py`. Start backend and frontend.
2. As Admin open **Policy Management → Risk policies**: the active policy shows `risk-policy-v1` with weights 30/25/20/15/10 and ranges LOW 0–29, MEDIUM 30–59, HIGH 60–100.
3. **New draft**: change a weight (e.g. SENSITIVE_DATA_ACCESS 25 → 40) and thresholds, give a reason, save. Confirm it appears as DRAFT and nothing else changed (e.g. `/api/risk/me` still reports `risk-policy-v1`).
4. Enter invalid values (negative weight, LOW above MEDIUM, empty reason) and confirm the form refuses them.
5. **View → Preview**: tick signals, run; confirm the **SIMULATION ONLY** banner and that no new rows appear in risk events / audit logs.
6. **Activate** the draft: read the confirmation text, enter a reason, confirm. The overview shows the new version; the old one becomes ARCHIVED; the history lists CREATED/ACTIVATED/ARCHIVED.
7. Check `/api/risk/me` (or Risk Monitoring) now shows the new `policy_version` and recomputed scores/levels; run a query as Analyst and confirm LOW/MEDIUM/HIGH behaviour follows the new thresholds (HIGH is blocked, MEDIUM fully masked).
8. Open an ARCHIVED version: no Edit/Activate buttons; **Clone** creates a new draft; activating the clone rolls back.
9. Sign in as Analyst and Support: the Risk policies route shows "Access denied"; direct API calls return 403; without a token 401.
10. Resize the browser to a phone width: tables scroll horizontally, nothing overflows.

## 16. Files

Backend new: `services/metadata/migrations_v6.py`, `services/risk/policy_provider.py`, `policy_manager.py`, `policy_errors.py`, `schemas/risk_policy.py`, `api/risk_policies.py`, tests `test_risk_policy_migration.py`, `test_risk_policy_api.py`. Backend modified: `models/meta.py`, `models/__init__.py`, `schema_check.py`, `migrations.py`, `migrations_v5.py`, `bootstrap.py`, `scripts/init_meta_db.py`, `risk/scoring.py`, `risk/assessment_service.py`, `risk/enforcement.py`, `api/query.py`, `api/router.py`, `main.py`, plus the test expectation updates listed above. Frontend new: `lib/riskPolicies.ts`, `pages/RiskPolicyManagerPage.tsx` (+ test), `components/riskPolicies/*`, `test/fakeRiskPolicyApi.ts`. Frontend modified: `lib/api.ts` (PUT helper), `App.tsx` (route), `pages/PolicyManagementPage.tsx` (tab strip).
