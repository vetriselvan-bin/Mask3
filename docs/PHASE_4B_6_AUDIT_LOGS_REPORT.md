# Phase 4B.6 – Audit Logs Dashboard (report)

Status: implemented, all checks run (results below). Phase 4C was **not** started.

## 0. Inspection and plan (done before coding)

Inspected: `api/deps.py` (`require_admin`, `get_meta_db`), `api/policies.py` (list / pagination / `no-store` / error
conventions), `core/errors.py` (error envelope, validation handler), `models/meta.py` (`QueryAuditLog`, v4 CHECKs and
triggers), `services/audit/*`, the frontend routing (`App.tsx`, `config/navigation.ts`, `AdminOnly`, `AdminAccessProvider`),
the placeholder `AuditLogsPage.tsx`, and the policy page / table / filters / summary cards / drawer / test helpers, so
that nothing was duplicated. The real `data/maskx_meta.db` was inspected **read-only** (`mode=ro`): schema versions
1–4, table `query_audit_log` with indexes `ix_qal_occurred_at`, `ix_qal_actor_id` and the three `trg_qal_*` triggers, and
2 rows (one success, one `SQL_POLICY_DENIED`). Its schema matches the model exactly, so **no migration was needed**.

Plan: a read-only service (`SELECT` only) → Admin-only router registered next to the others → strict response models →
frontend `lib/audit.ts` + `components/audit/*` + page wrapped in the existing `AdminOnly` guard → tests → report.

## 1. Files created

| File | Purpose |
|---|---|
| `backend/app/api/audit_logs.py` | The router (GET only). |
| `backend/app/schemas/audit.py` | Strict (`extra="forbid"`, frozen) response models. |
| `backend/app/services/audit/query_audit_reader.py` | Read-only `AuditLogReader` (only `SELECT`), `AuditFilters`, sanitised `AuditReadError`. |
| `backend/tests/test_audit_logs_api.py` | 70 backend tests. |
| `frontend/src/lib/audit.ts` | Types, GET-only API functions, error description helpers. |
| `frontend/src/components/audit/AuditBadges.tsx`, `AuditSummaryCards.tsx`, `AuditFilters.tsx`, `AuditTable.tsx`, `AuditDetail.tsx` | Dashboard components. |
| `frontend/src/test/fakeAuditApi.ts` | Test double of the audit API. |
| `frontend/src/pages/AuditLogsPage.test.tsx` | 26 frontend tests. |
| `docs/PHASE_4B_6_AUDIT_LOGS_REPORT.md` | This report. |

## 2. Files modified

| File | Change |
|---|---|
| `backend/app/api/router.py` | Registers `audit_logs.router` (two lines). |
| `frontend/src/pages/AuditLogsPage.tsx` | Placeholder replaced by the dashboard. |
| `frontend/src/App.tsx` | `/audit-logs` wrapped in the existing `AdminOnly` guard. |
| `frontend/src/config/navigation.ts` | "Audit Logs" entry marked `adminOnly` (shown only after the backend confirms Admin). |
| `frontend/src/components/policies/AdminOnly.tsx` | New optional `feature` prop (default `"Policy Management"`, so existing behaviour and texts are unchanged) used in the denied / sign-in messages. |

No other existing source or test file was changed; no existing test was weakened or removed.

## 3. Backend endpoints

All are `GET`, require a Bearer JWT of an **active Admin** (role and active flag re-read from the metadata DB on every
request through the existing `require_admin`), and answer with `Cache-Control: no-store`. Any other method → `405`.

### `GET /api/audit-logs`
Query parameters (all optional): `page` (1..100000, default 1), `page_size` (1..**100**, default 25), `search`
(1–64 chars, no control characters: execution-id **prefix** or username **contains**, case-insensitive, `%` `_` `\`
treated literally), `outcome` (`success|failure`), `connection_name` (exact), `actor_role` (`Admin|Support|Analyst`),
`error_code` (`^[A-Z][A-Z0-9_]{2,39}$`, exact), `start_date` / `end_date` (`YYYY-MM-DD`, **inclusive UTC days**,
2000-01-01..2100-12-31, start ≤ end). Anything else → `422` in the shared envelope (location + fixed text; the
submitted value is never echoed).

Response:
```json
{ "items": [ { "execution_id": "…16 hex…", "request_id": "…|null", "occurred_at": "2026-12-14T09:21:12.371660Z",
               "actor_id": 1, "actor_username": "admin_anita", "actor_role": "Admin",
               "connection_name": "saffron_bank_sqlite|null", "outcome": "success|failure", "error_code": "…|null",
               "duration_ms": 12, "row_count": 3, "column_count": 4, "masked_count": 2,
               "risk_floor": "ALLOW|MASK|DENY|null", "risk_reason_code": "SERVER_FLOOR|null" } ],
  "total": 2, "page": 1, "page_size": 25, "total_pages": 1 }
```
Order: `occurred_at DESC, id DESC` (deterministic tie-break). `total` is a separate `COUNT` over the same filters.

### `GET /api/audit-logs/stats`
Same optional filters (no pagination). Calculated by the database from the stored rows:
`{ total_executions, successful_executions, failed_executions, total_masked_columns, average_duration_ms|null }`.
### `GET /api/audit-logs/facets` (small addition)
`{ connections: [...], error_codes: [...] }` – distinct values that actually occur in the log (max 200 each), used by
the filter drop-downs. Same security as the others.
### `GET /api/audit-logs/{execution_id}`
One record in the list-item shape. Unknown **or malformed** ids → `404 audit_record_not_found` (a malformed id cannot
exist and triggers no database lookup). Fixed routes (`/stats`, `/facets`) are declared before it.

Errors: `401 not_authenticated` (missing/invalid/expired token, inactive or unknown user), `403 forbidden` (not Admin),
`422 validation_error`, `404 audit_record_not_found`, `503` (`auth_unavailable` / `audit_store_unavailable`, fixed text:
no SQL, path, driver message or stack trace). `405` for other methods.

## 4. Frontend features

* Summary cards: Total Executions, Successful, Failed, Total Masked Columns (+ Average Duration), taken from
  `/stats` and following the applied filters (a caption says so when filters are active).
* Search (execution ID or username), filters for outcome, role, connection, error code (both with drop-down
  suggestions from `/facets`), UTC date range (start-after-end blocked client-side as well), **Apply** / **Reset filters**,
  **Refresh**.
* Table with the 12 requested columns, success/failure shown by icon **and** word, newest first, server-side
  pagination with page-size selector and "Showing x–y of n".
* Row / execution-ID click opens a detail drawer (accessible modal: labelled, Escape closes, focus trap and return) that
  re-fetches `GET /api/audit-logs/{id}`.
* Loading, empty (with / without filters), error (with retry and request id), partial failure (statistics only) states;
  401/403 from the API re-triggers the access check. Responsive (horizontal scroll, wrapping grids).
* `/audit-logs` is behind the existing `AdminOnly` guard and the nav entry is hidden unless the backend confirmed Admin.
  This is convenience only – the API enforces the role.

## 5. Security controls

* Admin-only on the backend (`require_admin`; role read from the DB per request, tokens carry no role; tested incl.
  promotion/demotion taking effect immediately, inactive/unknown users, forged/expired/non-Bearer tokens).
* Read-only by construction: GET-only routes, a reader that builds only `SELECT`s (asserted by capturing every
  statement), no write path, no use of the audit writer. Tests prove the database **file hash and all rows are
  identical** after reads and that `POST/PUT/PATCH/DELETE` → 405 without any change.
* Triggers untouched (still refuse `UPDATE` / `DELETE`); schema version still 4.
* Parameterised SQLAlchemy only; `LIKE` wildcards in a search term are escaped; strict validation of every parameter.
* Responses are strict models with exactly the audit columns: no SQL text, parameters, result values, PII, credentials
  or exception text (the table has no such column; tests check keys, columns, and an end-to-end SQL Playground run
  whose SQL sentinel, alias, table name and parameter value never appear in any audit response).
* Sanitised failures (missing DB, missing table → fixed `503`), no internal messages; `no-store` on every response,
  including refusals.
* No change to authentication / JWT, to SQL execution, masking, policies or risk restrictions. No Admin bypass added.

## 6. Database changes

None. No migration, no schema-version change, no trigger change, no write. `data/maskx_meta.db` was opened once,
read-only, for inspection.

## 7. Backend test results

* New file: `python -m pytest tests/test_audit_logs_api.py` → **70 passed**.
* Full backend suite (`pytest -o addopts= -q -rs`) → **3826 passed, 4 skipped** (the 4 skips are the existing opt-in
  PostgreSQL integration tests), 12 warnings (pre-existing httpx / JWT key-length). Baseline before this phase was
  3756 passed, 4 skipped → +70. The 4B.5 static guard tests (route surface / importer allow-lists) pass unchanged.
* Coverage of the requested cases: Admin lists; Support → 403; Analyst → 403; unauthenticated → 401; search by username
  and by execution ID; outcome, connection, role, error-code, date filters; combined filters; pagination, maximum
  page size, invalid pagination; empty results; detail retrieval; unknown id → 404; sensitive fields absent; SQL and
  parameter values never exposed; records immutable; statistics equal an independent recomputation; sanitised 503s.

## 8. Frontend test results

* `npx vitest run` → **8 files, 185 tests passed** (baseline 159 in 7 files; +26 in `AuditLogsPage.test.tsx`):
  loading, rendering/columns/order, summary cards from API totals, filters sent to the API, reset, search, pagination
  and page size, empty states, error states with retry (503, network, 422, statistics-only), detail drawer (open, close,
  Escape, load failure), GET-only requests, Admin-only access (Admin allowed, non-Admin denied with no audit request,
  sign-in when no token, 401 re-check).

## 9. Lint / type-check / build

* `npm run lint` (oxlint) → exit 0, no findings.
* `npx tsc -b` → exit 0.
* `npm run build` (`tsc -b && vite build`) → exit 0, built successfully.
* No Python linter is installed in the project (ruff is not available), so none was run on the backend code.

## 10. Known limitations

* Search is "execution-id prefix OR username contains"; it is not a full-text search and cannot search SQL (none is stored).
* Date filters are UTC calendar days (the table stores naive UTC); times are displayed in the browser's local zone, UTC
  is shown in the drawer.
* No export, no deletion, no editing (by design). Statistics follow the filters; there is no separate "all-time" card set.
* `OFFSET` pagination: very deep pages are slower on very large logs; page ≤ 100000 and page size ≤ 100 bound the cost.
* The client-side Admin check probes `/api/policies` (existing mechanism); a non-Admin therefore sees "Access denied"
  rather than a redirect. The backend is authoritative either way.
* Frontend tests use a test double of the API; the dashboard was not driven against a running server in this session.

## 11. Manual testing

1. Start the backend and the frontend as before (`uvicorn app.main:app` from `backend/`, `npm run dev` from `frontend/`).
2. Issue an Admin token: `backend\.venv\Scripts\python scripts\issue_access_token.py --username admin_anita`
   (prompts for the password); paste it on the Audit Logs sign-in panel ("Use token").
3. Open **Audit Logs**: you should see the records created by the SQL Playground (run a query as Analyst/Support/Admin,
   and a rejected one, then press **Refresh**). Try the filters, **Reset**, pagination and click a row.
4. Repeat with a Support or Analyst token: the page shows "Access denied" and the menu entry disappears; calling
   `GET /api/audit-logs` directly returns `403`.
5. API check (PowerShell): `Invoke-RestMethod http://127.0.0.1:8000/api/audit-logs?outcome=failure -Headers @{Authorization="Bearer $tok"}`;
   `.../api/audit-logs/stats`; `.../api/audit-logs/<execution_id>`.

## 12. Protection checks

* `data/maskx_meta.db` SHA-256 `6A7060B4…AF878FEE` before and after (unchanged; this is the v4 baseline taken at the
  start of this phase, after you migrated it). Banking databases `data/saffron_bank.db` and
  `Dataset/…/saffron_bank.db`: `8E7434D0…A68DCE`, unchanged. `.env` modification time unchanged (13 Dec 2026 03:09:56 PM,
  never read). PostgreSQL roles/grants untouched. No scratch files left. All tests use `tmp_path` databases.
