# Phase 4C.2 – Risk Scoring Engine

Status: implemented and verified. Full backend suite: **4160 passed, 4 skipped, 0 failed** (baseline before this phase: 4016 passed, 4 skipped; +144 new tests). Phase 4C.3 (enforcement), 4C.4 (dashboard) and 4C.5 (policy manager) are **not** started.

## 1. Architecture inspected

Read before writing code: `services/risk/` (4C.1 `events.py`, `event_store.py`, `collector.py`, `provider.py`), the metadata models and the v5 migration (`risk_events`: unique `event_id`, FK `execution_id` → `query_audit_log`, naive-UTC `occurred_at`, append-only triggers), `services/audit/`, `CurrentUser` and `api/deps.py` (`require_roles`/`require_admin`, role and active flag re-read from the metadata DB on every request), the Audit Logs API (`api/audit_logs.py`: no-store, `PageNo`/`PageSizeQ`, strict response models, fixed 503 errors), the error envelope (`MaskxError`), and the test fixtures (`qe_fixtures`, `policy_meta_helpers`, `test_audit_logs_api`, `test_query_api`, `test_risk_events_api`). Existing conventions were reused; 4C.1 event collection code is **unchanged**.

Design: `RiskEventReader` (read-only, narrow SELECT) → pure `compute_assessment()` (no I/O, no clock, no logging) → `RiskAssessmentService` → read-only `/api/risk/*` endpoints. The weights/thresholds live in one frozen, validated, versioned `RiskScoringPolicy` supplied by a `RiskPolicyProvider` (`StaticRiskPolicyProvider(DEFAULT_RISK_POLICY)` today), which is the seam Phase 4C.5 will replace – no engine change needed.

## 2. Files created / modified

Created
- `backend/app/services/risk/scoring_policy.py` – signals, levels, validated immutable policy, default policy `risk-policy-v1`, provider seam.
- `backend/app/services/risk/scoring.py` – pure engine and result types.
- `backend/app/services/risk/event_reader.py` – read-only reader of persisted events (never selects `event_metadata`).
- `backend/app/services/risk/assessment_service.py` – self / per-user / paginated organisation assessment.
- `backend/app/schemas/risk.py` – strict (`extra="forbid"`) response models.
- `backend/app/api/risk.py` – the three GET endpoints.
- `backend/tests/test_risk_scoring.py` (76), `tests/test_risk_assessment_api.py` (60), `tests/test_risk_scoring_e2e.py` (8).
- `docs/PHASE_4C_2_RISK_SCORING_REPORT.md`.

Modified
- `backend/app/api/router.py` – registers the risk router.
- `backend/tests/test_risk_events.py` – two 4C.1 static guard tests were updated transparently (the assertions are otherwise as strict as before): "no HTTP route can read or write risk events" now allows exactly `/api/risk/me`, `/api/risk/users`, `/api/risk/users/{user_id}` and still forbids any path containing `event`; "risk table written by exactly one module" now also allows `services/risk/event_reader.py` as a (read-only) consumer.

## 3. Scoring formula and deduplication

`score = min(100, Σ contribution(signal))`, with default weights (policy `risk-policy-v1`):

| Signal | Weight | Evidence |
|---|---|---|
| BULK_DATA_REQUEST | +30 | ≥ 1 `BULK_DATA_REQUEST` event in the window |
| SENSITIVE_DATA_ACCESS | +25 | ≥ 1 `SENSITIVE_DATA_ACCESS` event |
| REPEATED_QUERY_DENIED | +20 | repeated denials (see §4) |
| UNUSUAL_ACCESS_PATTERN | +15 | **not evaluated** – no events exist |
| UNUSUAL_ACCESS_TIME | +10 | **not evaluated** – no events exist |

Levels: LOW 0–29, MEDIUM 30–59, HIGH 60–100. Weights sum to exactly 100.

- `QUERY_SUCCESS` carries **no** penalty (it only counts toward the event totals). `AUTHORIZATION_FAILURE` events are counted but score 0.
- Signals are binary within the window (a user who runs 50 bulk queries gets +30 once), so a score cannot be inflated or double-counted by volume.
- Deduplication: events are deduplicated by the stable unique `event_id` (earliest copy wins); within a signal one `execution_id` counts once. One execution that legitimately produced two different signals (e.g. bulk + sensitive) contributes to both – by design, since they are different risks.
- Only persisted events are read. No request parameter carries events or scores. Grouping is by the authenticated numeric actor id (the username is only a display snapshot taken from the newest event). Users are isolated by the `actor_id` filter.
- Deterministic: events are sorted by (time, event_id); same events + same policy + same `now` ⇒ identical result (tested under shuffling).
- Result fields: user id, username snapshot, score, level, window start/end, total eligible events, unique events, per-signal contribution, contributing event ids, reasons, policy version, calculation timestamp. Never SQL text, parameters, returned data, raw PII, credentials, tokens or event metadata.

## 4. Scoring window and repeated-denial definition

- Window: the trailing **24 hours** `[now − 24h, now]`, inclusive, timezone-aware UTC (policy range 1 h – 30 d). Events outside it, or in the future, are ignored. Naive/IST inputs are normalised; a naive clock is refused.
- Repeated denial: **3 or more `QUERY_DENIED` events from 3 distinct executions within any 60-minute span** (inclusive boundary). One or two denials, or three spread further apart than 60 minutes, are not "repeated" (and the reason text says so). Threshold (2–1000) and span are policy fields.
- UNUSUAL_ACCESS_PATTERN / UNUSUAL_ACCESS_TIME: 4C.1 never generates these. They are reported as `NOT_EVALUATED` with 0 points and are never inferred. If such events ever exist (or a policy states a baseline is evaluated), the engine will score them – no rewrite required.

## 5. Migration

**None. Schema stays at v5.** Scores are a pure function of the persisted events and the policy version, computed on demand; persisting them would create stale or inconsistent snapshots, a second source of truth, a new write path in the request path, and risk to the live DB – with no requirement in this phase that needs history. A persistence table can be added as an additive v6 later (e.g. for 4C.4 trends). Nothing migrates at application start-up.

## 6. API endpoints and authorization

All GET-only (POST/PUT/PATCH/DELETE → 405), `Cache-Control: no-store`, strict response schemas.

| Endpoint | Who | Notes |
|---|---|---|
| `GET /api/risk/me` | any authenticated active Admin / Support / Analyst | Takes **no** user parameter (an unexpected `user_id`/`username` is ignored; the caller's own score is always returned). Limited "self" view: score, level, window, counts, triggered / not-evaluated signal names, fixed generic number-free reasons, version. No weights, thresholds, event ids or contributions (so it cannot be used to game the scoring). |
| `GET /api/risk/users` | Admin only | Paginated (`page` ≥ 1 ≤ 100 000, `page_size` 1–100, default 25), optional `risk_level`, ordered by score desc then id. Covers active users plus any actor with events in the window. |
| `GET /api/risk/users/{user_id}` | Admin only | Full explainable breakdown incl. contributing event ids; 404 `user_not_found`; id validated 1..2 147 483 647. |

Role and active status are re-read from the DB on every request (a demoted Admin gets 403 with the same token; a deactivated user gets 401). Errors: 401 unauthenticated, 403 forbidden, 404 `user_not_found`, 422 invalid parameters, **503 `risk_assessment_unavailable`** if events cannot be read.

## 7. Tests

- New: 144 (76 engine, 60 service/API, 8 end-to-end through the real query API).
- Full backend suite: **4160 passed, 4 skipped, 0 failed**; all 4C.1 tests pass (including the two edited guard tests).
- Covered, among others: zero events → 0 LOW; bulk 30; sensitive 25; one denial not repeated; repeated denials trigger; cap at 100; level boundaries (29/30/59/60); duplicate event ids not double-counted; same-actor grouping by id; actor isolation; unavailable baseline signals not fabricated; determinism; policy version preserved; non-Admin access to others' scores → 403; Admin authorization and role re-read; missing `risk_events` table / read cap exceeded / scoring exception → 503 with no score and no leakage; timezone handling (naive, UTC, IST); concurrent (8 threads) and repeated requests; read-only (metadata DB fingerprint unchanged after assessments); real executions → 25/55/75 with LOW/MEDIUM/HIGH; a HIGH or LOW score changes neither query results, masking nor role permissions; a scoring failure does not affect query execution or event collection.

## 8. Security considerations

- RBAC is never bypassed (a LOW score unlocks nothing); a score grants nothing and, in this phase, restricts nothing (no enforcement).
- Scores are computed only from persisted events; clients cannot supply events or scores.
- Self view hides scoring internals; Admin view is Admin-only and still contains no SQL, parameters, PII, tokens or event metadata (the reader never selects `event_metadata`; `ScoredEvent` repr is type-only).
- Fail safe: storage/scoring errors → 503, never a default score; logs record only the exception type, not messages.
- No writes anywhere in the read path; no changes to banking databases, DB credentials or grants; no auto-migration; event collection (4C.1) is independent of scoring (a static test enforces that collection modules never import scoring) and unchanged.
- Timezone-aware UTC throughout; each request computes from one snapshot read, so results are consistent under concurrency.

## 9. Known limitations

- SENSITIVE_DATA_ACCESS counts masked-only access too (4C.1 emits it for any sensitive output column); severity is not yet factored into the score.
- One global policy (`risk-policy-v1`); not Admin-editable until 4C.5.
- Org-wide list recomputes all users per request (single query, capped at 100 000 events in the window; over the cap → 503 rather than a truncated score).
- Baseline signals (unusual pattern / time) are never evaluated because no baselines exist.
- No score history/persistence or trends (candidate for 4C.4).
- The score is informational only; no enforcement (4C.3).

## 10. Manual verification

1. Backend tests: `cd backend; .\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -o addopts= -q` → expect 4160 passed, 4 skipped.
2. Make sure the live metadata DB is on schema v5 (already done in 4C.1; this phase needs no migration). Start the backend as usual.
3. Get tokens with `scripts/issue_access_token.py` for an Admin and an Analyst.
4. `GET /api/risk/me` with the Analyst token (Swagger `/docs` or curl `-H "Authorization: Bearer …"`) → 200, `risk_score`, `risk_level`, `not_evaluated_signals` = both baseline signals.
5. As the Analyst, run `POST /api/query/execute` with a query that returns a sensitive column (e.g. `SELECT email FROM customers`) → call `/api/risk/me` again: score 25 LOW. Run a policy-denied query 3 times within an hour (e.g. selecting a DENY column) → +20.
6. With the Analyst token, `GET /api/risk/users` and `/api/risk/users/1` → 403.
7. With the Admin token, `GET /api/risk/users` → list; `GET /api/risk/users/{analyst_id}` → full breakdown with contributing event ids that match rows in `risk_events`.
8. `GET /api/risk/me?user_id=<other id>` → still returns your own data.
9. Temporarily rename the `risk_events` table on a **copy** of the DB (never the live one) → endpoints return 503 `risk_assessment_unavailable`, and queries still work.
10. Confirm `POST /api/risk/me` → 405 and that no `risk_events` rows are added by calling the risk endpoints.

## Protection check after the run

- `saffron_bank.db` SHA-256 (both copies) still `8e7434d09b2cafb9…` – unchanged.
- `.env` modified time unchanged (13 Dec 2026 15:09:56).
- The live `data\maskx_meta.db` was only opened read-only by my verification; all tests use temporary databases. (Its file time is updated by the running dev server's own audit/risk writes when queries are executed; it currently holds 2 risk events and 4 audit rows, consistent with your earlier manual 4C.1 checks.)
- No scratch files were left in the repository.

Phase 4C.2 stops here.
