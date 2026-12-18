# Phase 4A.5 – Policy Management API: report

Status: **complete, awaiting review.** Phase 4A.6 (frontend) has not been started.

## 1. Architecture

```
Frontend (future 4A.6)
   -> FastAPI  /api/policies  (app/api/policies.py)
   -> get_current_user -> require_admin        (existing JWT auth, app/api/deps.py + core/security.py)
   -> PolicyService (Phase 4A.4)               (built per request by get_policy_service)
   -> store -> metadata database (masking_policies, masking_policy_versions)
```

Routes never import a model, never run SQL and never see an ORM object: they validate and type the request, call
exactly one `PolicyService` method, and convert the returned safe view (`PolicyView` / `PolicyVersionView`) into a
response model. Nothing here masks a query result, parses SQL or reads a target database.

## 2. Endpoint inventory (all Admin only, all `Cache-Control: no-store`)

| Method and path | Success | Errors |
|---|---|---|
| `POST /api/policies` | 201 | 401 403 409 422 503 |
| `GET /api/policies` (filters, `page`, `page_size`) | 200 | 401 403 422 503 |
| `GET /api/policies/{policy_id}` | 200 | 401 403 404 422 503 |
| `PATCH /api/policies/{policy_id}` | 200 | 401 403 404 409 422 503 |
| `POST /api/policies/{policy_id}/activate` | 200 | 401 403 404 409 422 503 |
| `POST /api/policies/{policy_id}/deactivate` | 200 | 401 403 404 409 422 503 |
| `GET /api/policies/{policy_id}/versions` (`newest_first`, `page`, `page_size`) | 200 | 401 403 404 422 503 |
| `GET /api/policies/{policy_id}/versions/{version}` | 200 | 401 403 404 422 503 |

Other methods on these paths (PUT, DELETE …) answer 405: there is no delete and history is append-only.
List filters: `is_active, connection_name, schema_name, table_name, column_name, role, decision, detected_type,
classification, strategy` (exact matches), ordered by `priority DESC, id ASC`; pagination `page` 1–100000, `page_size`
1–200 (default 25); the response carries `total, page, page_size`. Version lists are newest first by default.

## 3. Authentication and Admin design

* Reuses the existing `get_current_user` (Bearer JWT, algorithm pinned from settings, `exp/iat/sub` required) and the
  existing `require_admin = require_roles("Admin")`. No new auth system; JWT validation is untouched.
* The role and the active flag are re-read from the metadata database on every request, so a demotion or deactivation
  applies to already-issued tokens immediately. Role claims in the JWT, headers or query string are ignored (tested).
* Statuses: missing / malformed / expired / bad-signature / wrong-algorithm / unknown-user tokens → 401; Support and
  Analyst → 403; **an inactive user → 401** (the existing auth layer treats an inactive account exactly like an
  invalid token, which also avoids account enumeration; this phase does not change it).
* Auth dependencies run before body validation, so unauthenticated callers never learn anything about the schema.
* No Admin bypass exists inside `PolicyService`; the service has no notion of roles.

## 4. Actor provenance

`actor=user.username` where `user` is the `CurrentUser` returned by `require_admin` (4 write routes). No request
model has an `actor`, user, role, id, version-to-assign, `is_active` or audit field; they are rejected as unknown
fields (`extra="forbid"`). A source-level test pins the 4 call sites and the absence of any request-derived actor.

## 5. Schemas (`app/schemas/policy.py`)

`PolicyCreateRequest`, `PolicyUpdateRequest`, `PolicyActionRequest`, `PolicyResponse`, `PolicyListResponse`,
`PolicyVersionResponse`, `PolicyVersionListResponse`, plus `ErrorResponse/ErrorBody/ErrorDetail` for OpenAPI.

* Requests: `extra="forbid"`, `strict=True` (no `True` as int, no `5.0`/`"5"` as int, exact enum members), every string
  bounded, `strategy_params` a JSON object of ≤16 scalar values (`str|int|bool`) with bounded keys. Enums (role,
  decision, classification, strategy) are `Literal`s; the strategy list is derived from the one strategy registry.
* `PATCH` carries only the explicitly sent fields (`model_fields_set`); an explicit `null` clears a nullable field and
  is rejected for `name/role/decision/priority`. An empty change set is refused by the service (422 `invalid_policy`).
  `expected_version` (≥1) and `change_reason` (5–300) are mandatory for update, activate and deactivate.
* Domain rules (hierarchy, ALLOW guard, connection registered/active, parameter names and ranges, name uniqueness …)
  stay in the service; the API does not duplicate them.
* Responses are built from `view.to_dict()`; timestamps are the service's ISO-8601 UTC strings.

## 6. Error mapping

| Service error | HTTP | Code |
|---|---:|---|
| `PolicyNotFoundError` | 404 | `policy_not_found` |
| `InvalidPolicyError` | 422 | `invalid_policy` (+ `details`: the fixed rule messages) |
| `PolicyVersionConflictError` | 409 | `policy_version_conflict` |
| `PolicyNameExistsError` | 409 | `policy_name_exists` |
| `PolicyStateUnchangedError` | 409 | `policy_state_unchanged` |
| `PolicyLimitReachedError` | 409 | `policy_limit_reached` |
| `HmacNotConfiguredError` | **503** | `hmac_not_configured` |
| `PolicyStoreUnavailableError` | 503 | `policy_store_unavailable` |
| `PolicyStoreError` | **503** | `policy_store_error` |

The classes keep their own statuses (409 for HMAC and 500 for the store error are pinned by the 4A.1 tests); the API
overrides them with handlers registered by `register_policy_error_handlers(app)` (specific handlers win over the
`MaskxError` handler by MRO) using a new public `core.errors.error_response` helper that emits the shared envelope
`{"error": {"code", "message", "request_id", "details"?}}`. Validation errors keep the existing value-free envelope;
unhandled exceptions are the existing generic 500. No SQLAlchemy text, path, secret or submitted value appears
(tested with sentinel strings and PII-looking inputs).

## 7. HMAC design

`get_policy_service` builds `PolicyService(lambda: session, hmac_configured=lambda: hmac_configured_from_settings(settings))`.
The service only ever receives a boolean (secret length ≥ 32). The secret is never read in route code, logged,
returned or placed in OpenAPI (tested by scanning responses and the OpenAPI document). No secret is created and `.env`
is not modified. Without a usable secret, `HASH_MASK` activation fails closed with 503 `hmac_not_configured`; a
31-character secret is treated as unusable.

## 8. Request-scoped session

`get_meta_db` is cached per request by FastAPI, so authentication and the service share **one** metadata session, which
the dependency closes when the request ends. `PolicyService` takes a `Callable[[], Session]` (its annotation was widened
from `sessionmaker[Session]`; behaviour is unchanged), and the API passes `lambda: session`. No global session, no
target engine, no hidden initialisation: `get_meta_db` still refuses (503) when the metadata file does not exist, so
a request can never create a database. A v2 database (no policy tables) yields 503 `policy_store_unavailable`.

## 9. Tests

`backend/tests/test_policy_api.py`: **215 tests** (all pass) on disposable databases with `TestClient`, the real JWT
code, `Settings.model_config["env_file"]` switched off (the real `.env` is not read) and autouse traps that fail the
test if a target engine, PostgreSQL engine or connector is ever requested.

Groups: auth (missing/malformed/expired/bad-signature/wrong-alg/none-alg/no-subject/unknown-user tokens, inactive
user, Support, Analyst, role spoofing via JWT claim/header/query, live demotion), create, list/get, update,
activate/deactivate (HMAC on/off/short), version history, error handling (all mapped errors, unexpected exceptions
via `raise_server_exceptions=False`, unavailable store, missing meta DB, missing JWT secret), PII non-echo,
dependency design (one session per request and a fresh one next request, service construction, boolean-only HMAC,
route-source scan, actor call-site scan, no migration/seed on requests) and OpenAPI.

| Run | Result |
|---|---|
| `tests/test_policy_api.py` | 215 passed |
| Full backend suite | **2308 passed, 4 skipped** (the 4 are the opt-in PostgreSQL integration tests) |
| Auth/API/policy subset (`policy_api, policy_service, pii_scan_api, connection_api, health, policy_types`) | 614 passed |

One earlier full-suite run showed a single failure in `test_setup_postgres_reader.py::test_create_role_sql_is_exactly_the_approved_design`;
it passes in isolation and in two later full runs. It checks a random SCRAM verifier against forbidden words such as
`DROP` case-insensitively, so it is an existing, unrelated random-data flake (not touched).

## 10. OpenAPI validation

The generated document (OpenAPI 3.1) was built with `app.openapi()`: 92 `$ref`s all resolve, the 8 policy operations
are present with their security requirement (HTTP bearer), summaries, status codes (incl. 401/403/409/422/503 with the
safe `ErrorResponse` schema), query parameters and request/response models; the three request models have
`additionalProperties: false` and none exposes id/version/is_active/audit/actor fields; no secret or path appears
(asserted in tests). No third-party OpenAPI validator is installed, so validation is structural.

## 11. Security and protected-resource verification

* Source searches over the changed files: no `MaskingPolicy`/`select(`/`.execute(`/session use/`get_secret_value`/logging
  in `api/policies.py`; no `get_secret_value` or logging in `api/deps.py`; no client-controlled actor or role; no
  automatic migration (`initialize_meta_database`/`create_all` absent from API code); no target-DB access; no auth
  bypass (`Depends(require_admin)` ×8, `get_current_user` is not used directly).
* SQL-injection strings in filters and ids are inert (literal comparison / 422); the policy and user tables are intact.
* Protected resources unchanged after all runs: banking SQLite SHA-256 `8E7434D0…A68DCE`, real metadata DB SHA-256
  `484764B3…47C2CB` (modified 05:28:03 PM), `.env` timestamp 03:09:56 PM. No PostgreSQL connection was made; the
  PostgreSQL integration tests stayed skipped. No frontend file was touched.

## 12. Files

New: `backend/app/api/policies.py`, `backend/app/schemas/policy.py`, `backend/tests/test_policy_api.py`,
`docs/PHASE_4A_5_POLICY_API_REPORT.md`.
Modified: `backend/app/api/deps.py` (adds `get_policy_service`), `backend/app/api/router.py` (registers the router),
`backend/app/main.py` (registers the error handlers), `backend/app/core/errors.py` (adds `error_response`),
`backend/app/services/policy/service.py` (annotation only), `docs/PHASE_4A_IMPLEMENTATION_PLAN.md`.

## 13. Known limitations

* The router prefix is `/api/policies` (the plan's §6 sketch said `/api/masking-policies`).
* An inactive user gets 401 (existing auth behaviour), not 403.
* `loc` in 422 validation bodies contains field names / dictionary keys (never values); a deliberately hostile field
  name is therefore echoed. Values are never echoed.
* Request validation messages are pydantic's generic ones; service-rule violations use the service's fixed messages.
* Other `PolicyService` write routes are synchronous and serialise on SQLite's write lock (`BEGIN IMMEDIATE`), as in 4A.4.
* Existing API tests that call `create_app()` without disabling `env_file` still let pydantic read `.env`; the new
  tests do not.
* No maker-checker approval, no bulk operations, no policy deletion, by design.
