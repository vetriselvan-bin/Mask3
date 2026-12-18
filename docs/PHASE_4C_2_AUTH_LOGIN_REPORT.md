# Phase 4C.2 QA – HTTP login and frontend sign-in

Context: during live testing Swagger worked, but the React app showed "Not signed in" everywhere because the backend had no login endpoint and the frontend had no login form (the only way in was pasting an operator-issued token). This change adds both. Phase 4C.3, the Sensitive Columns page, migrations and risk scoring are untouched.

## Results

| Suite | Before | After |
|---|---|---|
| Backend (pytest) | 4160 passed, 4 skipped | **4210 passed, 4 skipped, 0 failed** (+50 in `tests/test_auth_api.py`) |
| Frontend (vitest) | 185 tests | **210 passed, 0 failed** (+25 in `components/auth/Login.test.tsx`; 6 existing tests updated, see below) |
| `tsc -b`, `oxlint` | clean | clean |

## Backend

New
- `app/api/auth.py` – `POST /api/auth/login`, `GET /api/auth/me` (registered in `api/router.py`).
- `app/services/auth/throttle.py` – bounded in-memory login throttle.
- `app/schemas/auth.py` – strict request (`extra="forbid"`, password is a `SecretStr`) and response models.
- `tests/test_auth_api.py` – 50 tests.

Changed (additive only)
- `app/core/security.py` – `ensure_signing_configured()` (a public wrapper over the existing signing check) and an updated docstring. No change to token validation, `create_access_token` or the claims.

Behaviour
- Login reuses `verify_password` (bcrypt) and `create_access_token`. The token contains only `sub`, `iat`, `exp` – **no role or permission claims**. `authenticate_token` still re-reads role and active status from the metadata DB on every request, so a demoted or deactivated user is affected immediately (tested with the same token).
- **One generic failure:** unknown user, inactive user, user without a credential, wrong password, over-long password – all return the same `401 invalid_credentials / "Invalid username or password."` (verified byte-identical apart from `request_id`). A password check always runs (against a dummy bcrypt hash for unknown users) so timing does not reveal which names exist.
- If the JWT secret is missing/weak, login answers 503 for correct and incorrect credentials alike, before any credential is checked.
- Responses carry `Cache-Control: no-store` (and `Pragma: no-cache` on login). Passwords in the URL/query string are rejected (422); GET login is 405.
- Logs: only the fixed lines `login failed`, `login succeeded`, `login throttled` – never a username, password, token, hash or address. Tested with captured logs at DEBUG.
- Nothing is written to any database (fingerprint test), no migration was needed.
- `GET /api/auth/me` returns only `{username, role}` for the current token.

**Throttling (read this):** failed attempts are counted in a sliding 15-minute window per normalised username (5 failures, including usernames that do not exist, so the throttle does not reveal real names) and per client address (20 failures; the socket peer – `X-Forwarded-For` is deliberately not trusted). A throttled attempt gets `429 too_many_attempts` with `Retry-After` and never reaches the password check, even with the right password. A successful login clears that username's failures. Memory is bounded (10 000 keys per table, per-key history capped, expired entries purged, oldest evicted, long keys truncated). **It is process-local: each worker has its own counters, they reset on restart, and nothing is shared between machines. It is not a production, distributed rate limiter** – use a shared store or a gateway for that.

## Frontend

New: `lib/authApi.ts`, `hooks/session.ts`, `components/layout/SessionProvider.tsx`, `components/auth/LoginForm.tsx`, `pages/LoginPage.tsx` (route `/login`), `components/auth/Login.test.tsx`.

Changed
- `lib/auth.ts` – same `sessionStorage` key; now notifies subscribers when the token changes.
- `lib/api.ts` – on a 401 for a request that sent the current token the token is cleared (not for the login call itself, and a newer token is never cleared by a late 401); `Retry-After` is captured for 429.
- `components/layout/Header.tsx` – shows `username · Role` (from `/api/auth/me`, not from anything stored in the browser) and a **Sign out** button; otherwise "Not signed in" + a Sign in link; "Session unverified" if the backend can't be reached.
- `AccessTokenPanel` – the "paste a token" input is replaced by the username/password form (same component and test id, so every page that shows it on 401 now shows the login form).
- `AdminAccessProvider` – re-probes whenever the token changes (admin navigation appears after sign-in and disappears after sign-out).
- `AppLayout`, `App` – providers and the `/login` route. Wording tweaks in `AdminOnly` and three page messages.
- Sign out clears the token and navigates to `/login` so pages holding data loaded under the old session are left.

Existing tests updated (behaviour changed by design): 4 that pasted a token now sign in with the form (`DatabaseConnectionsPage`, `SqlPlaygroundPage`, `AdminAccess`, plus the wording check in `AuditLogsPage`); 2 that expected a re-probe after a 401 now assert that the rejected token is forgotten and the sign-in form is shown (`AdminAccess` "fails closed", `AuditLogsPage` 401 fallback).

Security properties (tested): password sent once in the POST body, never in a URL, storage, console or the DOM, and the field is cleared after every attempt; the token is in `sessionStorage` only (not `localStorage`), sent as a Bearer header; the 401 message shown is fixed regardless of what the server says; the role shown and the admin navigation come from the backend.

## Why Swagger authorisation didn't carry over (for the record)
Swagger's Authorize keeps the token in memory on the `/api/docs` page; the React app is a different origin with its own `sessionStorage`, and auth is a Bearer header (no cookie), so nothing is shared. Each client signs in on its own.

## Known limitations
- No server-side logout/revocation: tokens are stateless and valid until `JWT_EXPIRE_MINUTES` (60 by default). Sign out only forgets the token in the browser.
- The throttle is process-local (above). It can also be used to lock a known username out for 15 minutes (availability trade-off), and a flood from many addresses could evict old throttle entries from a full table.
- Only the socket address is used for the per-address limit; behind a reverse proxy every user would share the proxy's address, so a trusted-proxy configuration would be needed before deploying that way.
- Passwords are set by the operator (`scripts/set_user_password.py`); there is no password change/reset UI or endpoint.
- No remember-me / refresh token; the token expires and the user signs in again.
- `GET /api/auth/me` returns username and role only (no display name).
- Sensitive Columns is still the Phase 1 placeholder (separate task, as requested).

## Manual verification
1. Restart/let `uvicorn --reload` pick up the code; make sure only ONE server is listening on port 8000.
2. Frontend: `cd frontend; npm run dev`, open `http://localhost:5173`. Header shows "Not signed in" and a Sign in link.
3. Sign in as `analyst_kavya` with the password you set with `scripts/set_user_password.py`. Header shows `analyst_kavya · Analyst` and Sign out. SQL Playground now works; Policy Management / Audit Logs stay hidden.
4. Sign out → header "Not signed in", you land on `/login`; devtools → Application → Session Storage has no `maskx.access_token`.
5. Sign in as an Admin → Policy Management and Audit Logs appear.
6. Wrong password → "Invalid username or password." (same for a made-up username). After 5 wrong attempts for the same username you get "Too many sign-in attempts…" even with the right password, for ~15 minutes (restart the backend to reset the in-memory counters during testing).
7. Swagger: `POST /api/auth/login` returns `{access_token, token_type, expires_in}`; use the token in Authorize; `GET /api/auth/me` returns your username and role.

## Protection check
`saffron_bank.db` SHA-256 still `8e7434d09b2cafb9…`; `.env` modified time unchanged (13 Dec 2026 15:09:56); all tests use temporary databases; no migration, no change to RBAC, masking, risk scoring or database permissions. A live smoke test against the running server returned `401 invalid_credentials` for an unknown user and `401 not_authenticated` for `/api/auth/me` without a token, and both routes are in `/api/openapi.json`.
