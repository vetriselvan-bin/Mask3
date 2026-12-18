# Phase 2E – Metadata-only Database APIs

Status: implemented and tested, awaiting review. No PII detection, masking engine, risk scoring, query-execution
API or sample-data API was added.

## 1. API endpoints

All routes live under `/api/connections`, send `Cache-Control: no-store`, and use the existing error format
`{"error": {"code", "message", "request_id"}}` (fixed, sanitised messages).

| Method / path | Who | Purpose |
|---|---|---|
| `GET /api/connections` | any authenticated active user | Registered **active** connections (Phase 2C descriptors) |
| `POST /api/connections/{name}/test` | **Admin** | Read-only connectivity check through the Phase 2D connector |
| `GET /api/connections/{name}/schema[?schema=]` | **Admin** | Tables, columns, types, keys and indexes |

`name` must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` (otherwise 422) and be a registered, active connection
(otherwise 404, the input is not echoed). Lookup is case-insensitive. No endpoint takes a URL, host, path, SQL text or
request body; the connection is chosen **only** by registered name.

### `GET /api/connections`
```json
{"items": [{"name": "saffron_bank_postgresql", "display_name": "Saffron Bank (PostgreSQL)",
            "database_type": "postgresql", "host": "127.0.0.1", "port": 55432, "database_name": "saffron_bank",
            "is_active": true,
            "status": {"ok": true, "tested_at": "...", "response_time_ms": 12.3, "error_category": null}}],
 "total": 2}
```
`status` is `null` until a test has been run **by this server process** (in-memory, non-persistent, no secrets);
nothing is guessed. SQLite entries have no host/port and expose the file *stem* only (never the path).

### `POST /api/connections/{name}/test`
Returns `ok`, `database_type`, `database_name`, `server_version` (only when the test succeeded), `read_only`,
`error_category` (`connection_failed` | `safety_check_failed` | `configuration_error` | `internal_error`), a fixed
`message`, `response_time_ms` and `tested_at`. A failed check is a normal `200` with `ok=false`; unknown / inactive
connections are `404`. `safety_check_failed` means the session reached the database but violated a guard (wrong role,
superuser, not read-only). The connected role name is not returned.

### `GET /api/connections/{name}/schema`
Returns `database_name`, `database_type`, `schema_name`, `available_schemas`, `table_count`, `truncated` and `tables`
(the Phase 2D `TableSchema` model: original + normalized types, nullable, PK position, FKs, indexes, DDL default).
`?schema=` filters (default: `main` for SQLite, `public` for PostgreSQL; unknown schema → 400 `invalid_identifier`;
system schemas are never listed). Safe defaults instead of pagination: at most **500 tables** per response
(`truncated=true` + `table_count` tell the client). It never calls `sample_rows` or `get_row_count`.

## 2. Authentication and authorization

The architecture (`docs/ARCHITECTURE.md`: bcrypt credentials in the metadata DB, JWT issued by the backend,
server-side RBAC) and the existing `PyJWT` dependency and `JWT_*` settings were already in place, but **no login
endpoint or auth dependency existed**. Added the minimum consistent with that design:

- `app/core/security.py` – verifies Bearer JWTs (`exp`, `iat`, `sub` required). The algorithm is pinned from settings
  (HS256/384/512 only; the token header is never trusted, `none` is refused). All failures return the same
  `401 not_authenticated` message (no oracle). The **role and active flag are re-read from `app_users` on every
  request**, so demotion/deactivation is immediate and a role claim inside a token is ignored.
- `app/api/deps.py` – `get_current_user`, `require_roles("Admin")` (`403 forbidden`), `get_meta_db`.
- **Fail closed:** missing/short (<32 chars) `JWT_SECRET`, an unsupported algorithm, an unreadable metadata DB or an
  uninitialised metadata DB return `503 auth_unavailable`, never access. `get_meta_db` refuses a missing/empty file so
  a request can never create `data/maskx_meta.db` as a side effect.
- Tokens in query strings are not accepted; only `Authorization: Bearer`.
- `core/errors.py`: `MaskxError` gained an optional `headers` attribute (used for `WWW-Authenticate: Bearer`).
- **Token issuing:** there is still **no HTTP login** (out of scope; planned for a later phase). Operators obtain a
  token with `scripts/issue_access_token.py`, which asks for the user's password at an interactive hidden prompt,
  verifies it against the stored bcrypt hash, refuses (identical message) for unknown/inactive/no-credential/wrong
  password, and prints a short-lived token (default `JWT_EXPIRE_MINUTES`, max 8 h). The role is not placed in the token.
- RBAC rule chosen: listing = any authenticated active user (descriptor data only); test + schema = Admin only. Risk
  scores play no part.

## 3. Frontend integration

- `lib/api.ts`: attaches `Authorization: Bearer <token>` when a token exists, adds `apiPost`, and turns backend
  `{error:{code,message}}` bodies into `ApiError` (message is the sanitised backend text). `lib/auth.ts` keeps the token in
  `sessionStorage` only (tab-scoped; never localStorage/URL/bundle). `lib/connections.ts` holds the typed API calls.
- `pages/DatabaseConnectionsPage.tsx` replaces the placeholder: connection cards (type, database, host:port, status
  badge, **Test connection**, **Explore schema**), sanitised success/failure feedback, loading / empty / error states with
  retry, and a sign-in panel on `401` (paste an operator-issued token; real login comes later).
- `components/connections/SchemaExplorer.tsx`: schema selector (when several), filterable table list, column table
  (declared type, normalized type, nullable, PK / FK badges), foreign-key and index lists. No row data is displayed.
- Reusable additions: `components/ui/Feedback.tsx` (`Spinner`, `EmptyState`, `ErrorNotice`, `SuccessNotice`),
  `hooks/useAsync.ts`; existing `PageHeader` and `StatusBadge` are reused. Layout is responsive (1 column → `md:` 2
  columns of cards; explorer `lg:` split; wide tables scroll horizontally).

## 4. Security protections

- Metadata only: `ConnectionSummary` / `ConnectionTestResponse` / `ConnectionSchemaResponse` have no field for
  passwords, URLs, paths, SQL or values; tests assert a closed key whitelist and that sentinel row values never appear.
- Credentials only from `Settings` via the Phase 2D factory and `get_target_engine()`; descriptors that do not match the
  configured targets are rejected (`configuration_error`); PostgreSQL only as `maskx_reader`; SQLite only `mode=ro`.
- Errors: connector errors use fixed text; unexpected exceptions are logged by **type only** and returned as
  `internal_error` / generic 500; the logging filter additionally redacts secrets and bearer tokens.
- Validation: connection names (regex + length), `schema` (1–128 chars, no control characters, then exact match against
  inspected schemas), bodies ignored.
- Only three routes exist under `/api/connections`; the OpenAPI document is checked to contain no query/sql/sample
  endpoint.
- Not changed: CORS, `.env`, PostgreSQL roles/grants/data, the banking SQLite file, Docker.

## 5. Files

Created
- Backend: `app/core/security.py`, `app/api/deps.py`, `app/api/connections.py`, `app/schemas/connections.py`,
  `app/services/database/status.py`, `tests/test_connection_api.py`
- `scripts/issue_access_token.py`
- Frontend: `src/lib/auth.ts`, `src/lib/connections.ts`, `src/hooks/useAsync.ts`, `src/components/ui/Feedback.tsx`,
  `src/components/connections/{ConnectionCard,SchemaExplorer,AccessTokenPanel}.tsx`,
  `src/pages/DatabaseConnectionsPage.test.tsx`, `src/test/setup.ts`
- `docs/PHASE_2E_REPORT.md`

Modified
- `backend/app/api/router.py` (register router), `backend/app/core/errors.py` (optional response headers),
  `backend/app/services/database/{base,postgres}.py` (+`list_schemas()` on the connector interface),
  `backend/tests/test_database_connectors.py` (+`list_schemas` test)
- `frontend/src/lib/api.ts` (auth header, POST, error parsing), `frontend/src/pages/DatabaseConnectionsPage.tsx`,
  `frontend/vite.config.ts` (vitest settings), `frontend/package.json` + lockfile (dev dependencies `vitest`, `jsdom`,
  `@testing-library/react`, `@testing-library/user-event`, `@testing-library/jest-dom`; `npm test` script)

## 6. Tests and commands

```powershell
# backend (from D:\MASKX\backend)
.\.venv\Scripts\python.exe -m pytest tests/test_connection_api.py -o addopts="" -q    # Phase 2E API tests
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q                                 # full suite

# frontend (from D:\MASKX\frontend)
npm test; npm run lint; npm run build

# manual API checks (backend running: .\scripts\run_backend.ps1)
$tok = (backend\.venv\Scripts\python scripts\issue_access_token.py --username admin_anita)   # prompts for password
curl.exe -i http://127.0.0.1:8000/api/connections                                           # 401
curl.exe -H "Authorization: Bearer $tok" http://127.0.0.1:8000/api/connections
curl.exe -X POST -H "Authorization: Bearer $tok" http://127.0.0.1:8000/api/connections/saffron_bank_sqlite/test
curl.exe -H "Authorization: Bearer $tok" "http://127.0.0.1:8000/api/connections/saffron_bank_sqlite/schema"
curl.exe -X POST -H "Authorization: Bearer $tok" http://127.0.0.1:8000/api/connections/saffron_bank_postgresql/test  # needs the PG container + PG_PASSWORD
```

Prerequisites for manual use: `data/maskx_meta.db` initialised, a password set via `scripts/set_user_password.py`, and a
`JWT_SECRET` of at least 32 characters in `.env` (generate your own; not set or changed by this phase).

Results: **backend 466 passed, 3 skipped** (the opt-in PostgreSQL integration tests; Phase 2E file: 62 tests);
**frontend 15 tests passed**, `npm run lint` clean, `npm run build` succeeds.
Backend coverage: unauthenticated/forged/expired/wrong-algorithm/unknown/inactive tokens, fail-closed secret and
metadata-DB cases, Admin vs Support/Analyst, role read from DB, list contents and inactive filtering, invalid / unknown /
inactive names, test success + failure categories + unexpected exception, real SQLite failure sanitisation, schema
inspection (SQLite through the real factory, PostgreSQL via a stub), schema filter, truncation, no row data / no
`sample_rows` call, connector errors (503), 500 without details, secret redaction in responses and logs, operator token script.
Frontend coverage: list rendering, loading/empty/error/retry, 401 sign-in flow, test action (loading, success, failure, 403,
401), schema explorer (tables, selection, column/PK/FK/nullable/type rendering, filter, schema selector, loading/error/empty),
allowed URLs only, responsive layout classes. PostgreSQL integration tests were **not run**.

A read-only smoke check against the real files (token minted in-process with a temporary env secret, not stored):
`GET /api/connections` (2 active connections), SQLite `test` (ok, read-only) and `schema` (9 tables) succeeded and
unauthenticated access returned 401. PostgreSQL was not contacted.

## 7. Known limitations

- No HTTP login or logout yet; tokens come from the operator script and are pasted into the UI (kept in `sessionStorage`).
  No refresh, revocation list or rate limiting; lifetime and active-flag checks are the controls. Rate limiting/lockout belong
  with the future login endpoint.
- `JWT_SECRET` must be set in `.env` by the operator; until then protected endpoints answer 503.
- Connection status is in memory only (resets on restart; per process if several workers are used).
- The metadata session is the existing writable engine; these routes only read.
- DDL `default` expressions are returned as part of the schema (structure, not records).
- The schema response caps at 500 tables; no pagination (9 tables today).
- The PostgreSQL path is covered by stubs and the Phase 2D fakes; confirm it with the opt-in integration tests.
- Vitest 5 prints an engine warning on Node 25 (supports 22.12 / 24 / ≥26); tests run fine.

## 8. Confirmations

- Banking SQLite SHA-256 unchanged: `8E7434D09B2CAFB974499FA64121AD1BD6B6EE5000D587A6EA8CF488AFA68DCE`.
- PostgreSQL configuration, roles, grants and data untouched; no PostgreSQL connection was made.
- `.env` not modified; the metadata database was only read (integrity check `ok`, 2 connection descriptors) and is unchanged.
- No Docker container was started, stopped or restarted.
