# Phase 4A.6 – Frontend Policy Management Dashboard

Status: **complete, awaiting review.** Frontend-only. Phase 4B has not been started.

Architecture: `React page → existing API client (lib/api.ts, Bearer token) → FastAPI /api/policies (Admin only) → PolicyService`.
The browser holds no persistence and makes no security decision: every rule it shows (ALLOW needs a role, a connection and a
justification; MASK needs a strategy; active ALLOW policies cannot be edited; version checks) is repeated by the backend, which
remains the authority and whose answer is always what the user finally sees.

## 1. UI architecture

| Layer | Files | Responsibility |
|---|---|---|
| API contract | `src/lib/policies.ts` | Types mirroring `backend/app/schemas/policy.py`; one function per endpoint; the (static) strategy catalogue. |
| Form logic | `src/lib/policyForm.ts` | Pure functions: empty form, form from policy, validation, create body, PATCH diff. Unit-tested without a DOM. |
| Errors | `src/lib/policyErrors.ts` | One mapping from `ApiError` to `{kind,title,message,details,fieldErrors}` for 401/403/404/409/422/503/network. |
| Access | `hooks/adminAccess.ts`, `components/layout/AdminAccessProvider.tsx`, `components/policies/AdminOnly.tsx` | Backend-confirmed Admin detection, route guard. |
| Components | `components/policies/*`, `components/ui/Modal.tsx` | Table, filters, summary cards, form, state dialog, detail, version history, badges, error notice. |
| Page | `src/pages/PolicyManagementPage.tsx` | Composition, filter/page state, dialogs, success notices. |

Existing pieces are reused: `PageHeader`, `Spinner`/`EmptyState`/`ErrorNotice`/`SuccessNotice`, `StatusBadge`, `useAsync`,
`AccessTokenPanel`, the layout/sidebar/header, Tailwind `brand` palette, lucide icons. No dependency was added. The app has
no toast system, so success is reported with the existing inline `SuccessNotice` (and errors with inline notices).

## 2. Screens and components

* **Header** – title, description, Refresh and **Create Policy**.
* **Summary cards** – Total, Active, Inactive, DENY, MASK, ALLOW. See §4: counts are the API `total` for six filtered queries.
* **Filters** – status, connection (with datalist of registered connections), schema, table, column, role, decision, detected
  type, classification, strategy. *Apply* sends them to the API and returns to page 1; *Reset* clears them. They combine.
* **Table** – Policy Name, Connection, Schema, Table, Column, Role, Detected Type, Decision, Strategy, Priority, Status,
  Version, Actions (View / Edit / Activate or Deactivate / History). Decision badges: DENY red, ALLOW amber, MASK indigo;
  status: ACTIVE green, INACTIVE slate. Footer: "Showing a–b of N policies · page p of n", rows-per-page, Previous/Next with
  disabled states, all from the API's `page`, `page_size`, `total`.
* **Create / Edit form** (modal) – sections Basic, Scope, Selectors, Masking configuration (MASK only), ALLOW warning
  (ALLOW only), Justification and Change reason.
* **Activate / Deactivate dialog** – summary (policy, decision, scope, role, strategy and parameters, current status, current
  version), ALLOW warning, HASH_MASK note, mandatory reason.
* **Detail drawer** – name, description, decision, status, scope, role, classification, detected type, strategy,
  parameters, priority, justification, version, created/updated/activated/deactivated metadata. No internal ids, credentials
  or secrets.
* **Version history drawer** – read-only table plus a version-detail view.

## 3. Routes and navigation

* Route `/policies` (the former placeholder `PolicyConfigurationPage`, now deleted) renders `<AdminOnly><PolicyManagementPage/></AdminOnly>`.
* Sidebar item **Policy Management** reuses the existing `/policies` entry in `config/navigation.ts` (new optional flag
  `adminOnly`). No second navigation system was created.

## 4. API integration

| UI action | Call |
|---|---|
| List / filter / paginate | `GET /api/policies?is_active&connection_name&schema_name&table_name&column_name&role&decision&detected_type&classification&strategy&page&page_size` |
| Summary cards | six `GET /api/policies?…&page=1&page_size=1` calls (all, `is_active=true`, `is_active=false`, `decision=DENY`, `MASK`, `ALLOW`); only `total` is read |
| Create | `POST /api/policies` |
| Load latest | `GET /api/policies/{id}` (before every edit / activate / deactivate / view) |
| Edit | `PATCH /api/policies/{id}` with `expected_version`, `change_reason` and the changed fields only |
| Activate / deactivate | `POST /api/policies/{id}/activate` and `/deactivate` with `{expected_version, change_reason}` |
| History | `GET /api/policies/{id}/versions?newest_first&page&page_size` |
| Version detail | `GET /api/policies/{id}/versions/{version}` |
| Connection suggestions | existing `GET /api/connections` |

Changes in the shared client `lib/api.ts` (all additive): a `PATCH` method (`apiPatchJson`) and `ApiError.details`
(`[{loc,msg}]` from the error envelope). Authentication is unchanged: the same `Authorization: Bearer` header from the
existing sessionStorage token; tokens never appear in URLs, no second auth path exists, nothing is logged. Requests carry an
`AbortSignal`; unmounting cancels loads (`useAsync`) and the submit handlers ignore results after unmount. Responses are
never written to browser storage, which is how the backend's `Cache-Control: no-store` is respected.

## 5. Form validation

Mirrors the backend (and is re-validated by it):

* name required, trimmed; role and decision required and **not preselected**; priority an integer 0–1000 (default 100).
* Scope hierarchy: schema needs a connection, table a schema, column a table.
* **MASK** requires a strategy. **DENY/ALLOW** send none (switching away from MASK clears strategy and parameters).
* Strategy parameters (only the relevant ones are shown): FULL_MASK `mask_char`, `fixed_length` 1–32; PARTIAL_MASK
  `keep_first` 0–8, `keep_last` 0–8, `mask_char`, sum ≤ 12; EMAIL_MASK `keep_first` 0–3, `mask_domain`, `mask_char`;
  HASH_MASK `hex_length` 8–64. Mask characters `* # X •`. Applicability: EMAIL_MASK only for the EMAIL type, PARTIAL_MASK not
  for FREE_TEXT.
* **CUSTOM_MASK** is listed but disabled ("unavailable"): the backend allow-list is empty, so nothing is invented.
* **ALLOW** shows a prominent warning that it permits access *without masking*; requires an exact role (the `*` option is
  disabled), an explicit connection and a justification of ≥ 10 characters. It is never preselected and no ALLOW policy is
  ever generated automatically.
* Change reason 5–300 characters (required when editing; optional when creating).
* Inline errors (`role="alert"`, `aria-invalid`), shown after the first submit attempt; backend 422 messages are mapped back
  onto fields.
* **Create body**: only definition fields, empty optionals omitted. Never `id`, `is_active`, `version`, `created_by`,
  `actor`, timestamps. New policies are always inactive (the API does not accept the flag).
* **Edit body**: a diff against the loaded policy plus `expected_version` (the loaded version, never typed) and
  `change_reason`. Unchanged forms send nothing ("Nothing has changed yet"). Unknown stored parameters (e.g. `key_label`)
  are preserved, so an edit cannot silently drop them. `is_active` has no control.
* Active ALLOW policies: edit button disabled and the form shows a locked notice (backend rule); an active policy cannot be
  changed to ALLOW. HASH_MASK can be saved without a server secret; activation is refused by the backend with 503
  `hmac_not_configured`, which is shown as "HASH_MASK is not available yet".

## 6. Version-conflict handling

Edit and activate/deactivate always load the latest policy first and send *its* version. If the backend answers 409
`policy_version_conflict` the UI shows "This policy was changed by someone else … Refresh to load the latest version, review
it, and submit again", **disables the submit button**, never retries, never overwrites, and offers **Refresh policy**, which
re-reads the policy (the form is rebuilt from the latest copy; the admin must review and submit again). Other 409s
(`policy_name_exists`, `policy_state_unchanged`, `policy_limit_reached`) show the backend's own message. If a policy is already
in the requested state when the dialog loads, no confirmation is offered. State is never changed optimistically: the table,
badges and cards update only after the API succeeds and the list is re-fetched.

## 7. Role-based UI behaviour

There is **no** `/api/auth/me`, the JWT carries no role, and the browser must not be trusted, so the role is never read from
the token or any storage. `AdminAccessProvider` instead asks the backend: `GET /api/policies?page=1&page_size=1` with the
user's token.

| Backend answer | State | Effect |
|---|---|---|
| no token | unauthenticated (no request sent) | nav hidden; route shows the sign-in token panel |
| 200 | admin | nav shown; page rendered |
| 403 | forbidden | nav hidden; route shows "Access denied" |
| 401 | unauthenticated | nav hidden; sign-in panel |
| 503 / network | unavailable | nav hidden; "cannot confirm access" with retry |

This fails closed. If the page's own calls later return 401/403 the provider re-checks and the guard swaps the page. The
backend still enforces Admin on every call regardless of what the UI displays.

## 8. Accessibility and responsiveness

* Modal/drawer: `role="dialog"`, `aria-modal`, labelled by its title, Escape closes (not while a request is running), Tab is
  trapped, focus returns to the opener.
* Every control has a label; errors use `role="alert"`; the table has `scope` headers; action buttons have specific
  `aria-label`s (e.g. "Activate Deny Aadhaar"); decision/status are text badges, never colour alone.
* Tables scroll horizontally on small screens; grids collapse (1/2/4/5 columns for filters, 2/6 for cards); drawers are
  full-width on mobile.

## 9. Tests

| File | Tests | Covers |
|---|---|---|
| `src/lib/policyForm.test.ts` | 15 | validation (required, priority, hierarchy, strategy params, ALLOW, reason, active rules), create body, PATCH diff |
| `src/components/policies/AdminAccess.test.tsx` | 11 | nav visible to Admin; hidden for 403 / no token / 401 / 503; stored-role ignored; route guard for each state; sign-in; retry; `App` wiring |
| `src/pages/PolicyManagementPage.test.tsx` | 56 | listing, cards, empty, errors, filters + reset, pagination, actions; detail; create; edit; activate/deactivate; history; 401/403/404/409/422/503 |
| existing | 30 | unchanged |

Tests use a stubbed `fetch` (`src/test/fakePolicyApi.ts`) that replays the API contract (filters, pagination, version
checks) in memory – no network, no banking database, no PostgreSQL, no metadata database.

Exact results (run in `frontend/`):

* `npx vitest run` → **5 test files passed (5); 112 tests passed (112)**, 0 failed (82 new + 30 existing).
* `npx oxlint` → no warnings or errors, exit 0.
* `npx tsc -b` → no errors.
* `npm run build` (`tsc -b && vite build`) → success, 2873 modules transformed.
* Backend `python -m pytest -p no:warnings` (to confirm nothing changed) → **2308 passed, 4 skipped**.

## 10. Files

Created (frontend `src/`): `lib/policies.ts`, `lib/policyForm.ts`, `lib/policyErrors.ts`, `hooks/adminAccess.ts`,
`components/layout/AdminAccessProvider.tsx`, `components/ui/Modal.tsx`, `components/policies/{AdminOnly,PolicyBadges,PolicyDetail,PolicyErrorNotice,PolicyFilters,PolicyForm,PolicyStateDialog,PolicySummaryCards,PolicyTable,VersionHistory,WithPolicy}.tsx`,
`pages/PolicyManagementPage.tsx`; tests `lib/policyForm.test.ts`, `components/policies/AdminAccess.test.tsx`,
`pages/PolicyManagementPage.test.tsx`, helper `test/fakePolicyApi.ts`.

Modified: `lib/api.ts` (PATCH, error details), `App.tsx` (route), `config/navigation.ts` (item renamed, `adminOnly`),
`components/layout/AppLayout.tsx` (provider), `components/layout/Sidebar.tsx` (hide admin-only items until confirmed).
Deleted: `pages/PolicyConfigurationPage.tsx` (placeholder). Docs: this report, `PHASE_4A_IMPLEMENTATION_PLAN.md`.

## 11. Known limitations

1. **No strategy-registry or role endpoint.** The strategy catalogue (parameters, ranges) is a static mirror of
   `services/policy/strategies.py`; if the backend registry changes, `lib/policies.ts` must be updated. Admin detection is a
   probe of the policies API (one extra cheap request per session/check) because no `me` endpoint exists.
2. **Summary counts take six small requests** (the API has no aggregate endpoint). They are exact, not paged.
3. The list shows a spinner while a page loads (the table is replaced), and does not auto-refresh; use Refresh.
4. The form validates against the backend's *documented* rules; the backend can still reject (e.g. unknown connection) and
   its message is shown.
5. Selecting a detected type/classification is limited to the scanner's known vocabularies (`lib/scans.ts`).
6. Key label for HASH_MASK is preserved but not shown (only `default` exists). No policy deletion, bulk action or
   approval flow (out of scope).
7. No toast system exists in the app; notices are inline.
8. Manual browser walk-through against a running backend was not performed; behaviour is verified by the automated tests
   and by the production build.

## 12. Protected resources

Not touched by this phase: backend source, PolicyService, evaluator, risk engine, DB models/schema, metadata migrations,
banking SQLite files, PostgreSQL (no connection made, roles/grants untouched), `.env` (not read, not printed, not modified)
and credentials. Verified after the final test run: `data/saffron_bank.db` and `Dataset/.../saffron_bank.db` SHA-256
`8E7434D09B2CAFB974499FA64121AD1BD6B6EE5000D587A6EA8CF488AFA68DCE` (unchanged), `data/maskx_meta.db` SHA-256
`484764B3C276E7DD9B19297BE25C739BF67A22A3AEA47385563DCA8DFD47C2CB`, last modified 05:28:03 PM (unchanged), `.env`
last modified 03:09:56 PM (unchanged). Source searches found no mock policies, hardcoded counts, localStorage use, second auth
mechanism, client-supplied actor/version fields, or secrets.
