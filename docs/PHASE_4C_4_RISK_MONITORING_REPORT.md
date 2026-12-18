# Phase 4C.4 – Risk Monitoring Dashboard

Status: implemented and verified. Full backend suite: **4469 passed, 4 skipped, 0 failed** (baseline before this phase: 4294 passed, 4 skipped; +175 new tests). Frontend: **242 Vitest tests passed** (baseline 214; +28), `tsc -b` clean, `oxlint` clean, production build succeeded. Phase 4C.5 (Admin Risk Policy Manager) is **not** started. Scoring weights/thresholds and the 4C.3 enforcement behaviour are unchanged.

## 1. Architecture inspected

Read before writing code: the 4C.1/4C.2/4C.3 reports and code (`services/risk/*`, `api/risk.py`, `schemas/risk.py`, `api/query.py`), the `risk_events` and `query_audit_log` models and indexes, the audit reader and API conventions (`api/audit_logs.py`: `no-store`, strict models, fixed 503s), the auth/RBAC dependencies (`require_admin`, `require_roles`; role and active flag re-read from the metadata DB per request), and the frontend (router, `useAsync`, `useSession`, `AdminOnly`, audit page/components, Recharts use in `DashboardPage`, fake-API test helpers).

Findings that shaped the design:
- **Scores already have a single source of truth** – `RiskAssessmentService` (4C.2), also used by the 4C.3 enforcement. The monitoring layer calls it (`assess_all`, `assess_user`) and never scores anything itself.
- **Existing endpoints reused:** `GET /api/risk/me` (own assessment) and the per-user explainable breakdown model (`RiskAssessmentAdminResponse` via `to_admin_response`). `GET /api/risk/users` and `/me` are unchanged.
- **Enforcement history comes from the audit log.** Phase 4C.3 writes every block/refusal/medium restriction into `query_audit_log` (`error_code` `HIGH_RISK_BLOCKED` / `RISK_ASSESSMENT_*`, `risk_reason_code` `RISK_<LEVEL>_S<score>`). That is the "level and score at decision time" that is stored. **LOW decisions leave no marker** (nothing changes for them) so they are not listed; the **policy version is not stored** per decision (it appears on the user detail).
- The frontend had a placeholder `RiskMonitoringPage`; the Admin Leaderboard page is still a placeholder (not part of this task; the leaderboard lives inside the Risk Monitoring page).

## 2. APIs

New, all `GET`, `Cache-Control: no-store`, strict `extra="forbid"` models, fixed 503 on store failure (`risk_monitoring_unavailable`, no driver text):

| Endpoint | Access | Purpose |
|---|---|---|
| `/api/risk/monitoring/overview` | Admin | Monitored-user count, LOW/MEDIUM/HIGH counts, average score, events total/by type/by severity, activity series, top HIGH users, enforcement counts, recent blocks |
| `/api/risk/monitoring/leaderboard` | Admin | Users with score, level, role, last activity, eligible events; filters `risk_level`, `role`, `username`; `sort` (score/username/last_activity/events), `order`, `page`, `page_size` |
| `/api/risk/monitoring/users/{user_id}` | Admin | Username, role, active flag, last activity + the existing 4C.2 explainable assessment (version, window, triggered / not-evaluated signals, per-signal weight and points) |
| `/api/risk/monitoring/events` | Admin | Event feed; filters `event_type`, `severity`, `user_id`, `username`, `connection_name`, period, `order`, paging |
| `/api/risk/monitoring/enforcement` | Admin | Enforcement decisions; filters `risk_level`, `action`, `user_id`, `username`, `connection_name`, period, `order`, paging |
| `/api/risk/monitoring/me/events` | any signed-in user | The caller's **own** events (no user parameter exists) |
| `/api/risk/monitoring/me/enforcement` | any signed-in user | Decisions about the caller's **own** queries |

Period parameters (all endpoints with a period): `range` = `24h`/`7d` (default)/`30d`/`90d`, or `start_date` [+ `end_date`] (UTC days, inclusive; overrides `range`; `end_date` needs `start_date`; max 90 days; 2000–2100; future ends are clipped to now). Invalid page/size (1..100), dates, enums, text (max 64, no control characters) → 422 with the shared envelope.

Reused unchanged: `GET /api/risk/me`, `GET /api/risk/users`, `GET /api/risk/users/{id}`.

## 3. Authorization rules

- Organisation-wide endpoints use `require_admin`; Analyst/Support receive **403**, unauthenticated/inactive callers **401**.
- `/me/*` endpoints take the identity from the authenticated token only; any `user_id`/`username`/`role` query parameter is simply ignored (tested), so a non-admin can never read another user's events, decisions or details, and the admin detail route is 403 for every non-admin even for their own id (their own data is `/api/risk/me`).
- No filter widens access: the role check happens before any filter is looked at.
- The frontend picks the Admin or "own data" view from the backend-confirmed session (`/api/auth/me`), hides admin-only sections and username filters for non-admins, and calls only `/me/*` endpoints for them (tested). This is presentation only; every call is re-authorized by the API.

## 4. Data sources and integrity

| Figure | Source |
|---|---|
| Users, levels, average, leaderboard, detail | `RiskAssessmentService` (single scoring source; trailing 24 h window under policy `risk-policy-v1`) |
| Events, event types/severities, activity series | `risk_events` (read-only `SELECT`) |
| Enforcement history, block/mask/refusal counts | `query_audit_log` rows written by Phase 4C.3 |
| Role of a user | `app_users.role` (current) |

The selected time range limits events and enforcement figures; the **scores are always the current scoring window** (stated on the page). React never calculates a score or level (a test feeds it an inconsistent average and checks it is shown verbatim; another scans the dashboard sources for hardcoded scores/thresholds/mock data). No synthetic events are created; nothing is written (tested: table row counts are unchanged after calling every monitoring endpoint, and no events/audit rows are produced by monitoring reads, so there is no recursion into collection).

## 5. Security safeguards

- GET-only: openapi shows only `get` for all seven paths; POST/PUT/PATCH/DELETE → 405 (tested); static test: no write calls, no scoring/enforcement/collection symbols in the monitoring modules.
- Response models have no field for SQL text, parameters, result values, PII, tokens or passwords; event metadata is re-validated on the way out (only non-negative integers and fixed upper-case codes survive: a seeded `sql`, e-mail, phone number, nested object, boolean were dropped in tests).
- Safe fixed texts for event descriptions and enforcement reasons; no exception text (store failures → fixed 503 message; tested with a dropped table and a failing session).
- Client values are bound parameters; `LIKE` wildcards in `username` are escaped (`%`/`_` are literals).
- Request filters/payloads are never logged (tested with sentinel values across all endpoints).
- `Cache-Control: no-store` on every monitoring response.

## 6. Dashboard components (frontend)

`pages/RiskMonitoringPage.tsx` (lazy-loaded route; Recharts is code-split) with `components/risk/`:
- `OverviewPanels` – seven summary cards (monitored users, LOW/MEDIUM/HIGH, average score, events in period, enforcement blocks), recent high-risk users, recent enforcement blocks.
- `RiskCharts` – level distribution (donut), event-type breakdown (bars), activity over time (stacked bars per hour/day), each with a plain-text list of the same numbers and an empty-state message.
- `Leaderboard` – username, role, score, level, last activity, eligible events; filters (level, role, username, sort, order), pagination, "Details".
- `UserRiskDetail` – drawer with identity, score, level, policy version, window, triggered / not-evaluated signals and the score breakdown table.
- `EventFeed`, `EnforcementHistory` – filterable, paginated tables (`scope="all"` Admin, `scope="me"` own history).
- `MyRisk` – the member's own assessment (`/api/risk/me`).
- `PeriodControl` – shared time range (presets or custom UTC days with client-side validation mirroring the backend).
- `RiskUi` – badges (colour + icon + word), panels, `AsyncBoundary` (loading / error with request id and retry / empty), pager.
- `lib/riskMonitoring.ts` – types, GET-only API client, helpers.

Loading, empty and error states exist for every panel; an error in one panel does not hide the others.

## 7. Files

Created: `backend/app/services/risk/monitoring.py`, `backend/app/schemas/risk_monitoring.py`, `backend/app/api/risk_monitoring.py`, `backend/tests/test_risk_monitoring_api.py` (175 tests), `frontend/src/lib/riskMonitoring.ts`, `frontend/src/components/risk/{RiskUi,PeriodControl,RiskCharts,OverviewPanels,Leaderboard,EventFeed,EnforcementHistory,UserRiskDetail,MyRisk}.tsx`, `frontend/src/test/fakeRiskApi.ts`, `frontend/src/pages/RiskMonitoringPage.test.tsx` (28 tests), this report.

Modified: `backend/app/api/router.py` (registers the router), `frontend/src/pages/RiskMonitoringPage.tsx` (placeholder replaced), `frontend/src/App.tsx` (lazy route).

Existing tests changed transparently (two static guards from 4C.1, same approach as 4C.2): `backend/tests/test_risk_events.py::test_no_http_route_can_read_or_write_risk_events` now allows exactly the new monitoring routes (including the two read-only event feeds) and `…written_by_exactly_one_module` now lists `services/risk/monitoring.py` as a read-only consumer. Their assertions remain otherwise as strict (the writer set is still exactly `event_store.py`).

Not touched: `.env`, PostgreSQL roles/grants, banking data, historical reports, scoring weights/thresholds, 4C.3 enforcement, migrations.

## 8. Tests (exact results)

- Backend full suite: **4469 passed, 4 skipped, 0 failed**. New `tests/test_risk_monitoring_api.py`: 175 passed – admin access to every org-wide endpoint; 403 for Support/Analyst on each; no user can read another's details; 401 for missing/bad token and inactive admin; own-data endpoints ignore user parameters; GET-only + 405; no writes; empty-database overview; populated overview equals `/api/risk/users` scores; enforcement counts and recent blocks; period presets/custom days/validation (45 invalid combinations → 422); leaderboard filters/sorting/pagination/validation; user detail equals the existing assessment; event feed filters/order/pagination/metadata sanitising; enforcement classification/filters/period/pagination; unrecognised reason codes not misread; fixed 503 without internals; no sensitive keys/values in any response; filters never logged; static checks that monitoring neither scores, enforces nor writes.
- Frontend: Vitest **242 passed (10 files)**; the new page test (28) covers real-data summary, verbatim API figures, charts with real data (SVG sectors/bars rendered), empty datasets, loading/error/retry, panel-level error isolation, leaderboard filters/sort/pagination/drawer details, feed and enforcement filters sent to the API, time range and custom-range validation, Analyst view (own endpoints only, no admin controls), anonymous/checking/unavailable sessions, GET-only, no SQL/credentials text, no hardcoded scores or thresholds, responsive classes.
- `npx tsc -b`: clean. `npx oxlint`: clean. `npm run build`: succeeded (`RiskMonitoringPage` chunk 108 kB, shared chart chunk 392 kB, both lazy).
- Protections: `saffron_bank.db` SHA-256 unchanged (`8e7434d09b2cafb9…`), `.env` unchanged (mtime Dec 13 15:09:56), live `data\maskx_meta.db` untouched by the tests (tests use temporary databases); scratch files removed.

## 9. Database migration status

**None.** Schema stays at v5. Query plans were checked: actor- and type-filtered event queries use `ix_re_actor_occurred` / `ix_re_type_occurred`, the audit enforcement queries use `ix_qal_occurred_at`. The only query without a dedicated index is the unfiltered "all events in a period" listing/aggregation, which scans `ix_re_actor_occurred` (covering) and sorts; the 4C.2 scoring read has the same shape. A future additive `ix_re_occurred_at` would remove that – not needed at current volumes, so no migration was added.

## 10. Known limitations

- Enforcement history lists only decisions recorded in the audit log: blocks, fail-closed refusals and MEDIUM restrictions. LOW decisions are not recorded (nothing changes), and the scoring policy version is not stored per decision (it is shown on the page header note and user detail).
- A MEDIUM entry means the query passed through the full-mask floor; the query itself may still have failed for another reason (`query_outcome`/`error_code` are shown).
- Scores are always the current 24 h window; changing the time range does not re-score history.
- The leaderboard and overview score every monitored user from one read of the 24 h window (the 4C.2 service; the roster is capped at 20 000 users and the event read at 100 000 rows, failing with 503 rather than truncating).
- Charts are not auto-refreshing (use the Refresh button); no export.
- The separate "Admin Leaderboard" sidebar page remains the earlier placeholder.
- Unfiltered event listings use a covering-index scan plus sort (see §9).

## 11. Manual verification

1. Start backend and frontend; sign in as an Admin and open **Risk Monitoring**: summary cards, three charts, recent high-risk users and blocks, leaderboard, activity feed and enforcement history load from `/api/risk/monitoring/*` (browser network tab: only GETs).
2. Run a few denied queries as an Analyst in the SQL Playground until `/api/risk/me` shows MEDIUM/HIGH; refresh the dashboard: the user appears with the same score, level and breakdown (open **Details**). A blocked attempt appears under Enforcement history with its execution ID.
3. Change the time range (24 h / 7 d / 30 d / 90 d / custom) and filters (level, role, username, event type, severity, connection); every panel re-queries.
4. Sign in as an Analyst or Support user: the page shows only your own assessment, events and decisions; calling `/api/risk/monitoring/overview` or `/users/1` directly returns 403.
5. Sign out: the page asks for sign-in and issues no monitoring requests.
