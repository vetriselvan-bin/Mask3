# Phase 4A – Masking Policy Architecture: Implementation Plan

Status: **Revision 2 APPROVED.** Implementation progress: **4A.0–4A.4 are done; 4A.5 (Policy Management API – see
`docs/PHASE_4A_5_POLICY_API_REPORT.md`; routes live under `/api/policies`, not the `/api/masking-policies` of §6) is
COMPLETE; 4A.6 (Frontend Policy Management Dashboard – see `docs/PHASE_4A_6_FRONTEND_POLICY_REPORT.md`) is
COMPLETE and awaits review; 4B has not been started.** No migration has been run against the real metadata database. (Implementation note
for 4A.1: the registry is a `StrategyRegistry` class whose default instance `REGISTRY` is frozen at import; the
`CUSTOM_MASK` allow-list is empty and is extended only by editing code, never at run time.)

### Revision 2 – approved design requirements and what changed from revision 1
| # | Requirement from review | Effect on the plan |
|---|---|---|
| R1 | Two-plane security; one evaluator for all roles; raw access only via explicit ALLOW | unchanged in substance (§2.1); made a tested invariant (§9.1) |
| R2 | New ranking: location → selector count → exact role → **severity** → **priority** → protection → lowest id; priority must never override severity | **CHANGED** (rev. 1 ranked priority *above* severity). §5.2, §5.3, §9.1, D-2 |
| R3 | Explicit ALLOW: exact role, justification, connection scope, auditable creation + activation | already guarded in rev. 1; **audit made explicit** with `activated_*` / `deactivated_*` columns and per-version actor (§3.2, §3.3, §8.4) |
| R4 | Defaults: sensitive/REVIEW_REQUIRED/unclassified → DENY; NON_SENSITIVE → ALLOW; unknown or unavailable classification → fail closed | rev. 1 table extended with *unknown/unavailable/unrecognised classification* rows and reason codes (§5.4) |
| R5 | Evaluator takes no risk input; `most_restrictive()` implemented and tested; risk only tightens | contract specified precisely (§2.4) and tested as a monotonic lattice operation (§9.1) |
| R6 | Immutable versions; expected-version checks; conflict on concurrent update; record who created/modified/activated/deactivated | **DB-level immutability is now mandatory** (D-8 hardened); actor/time columns added (§3) |
| R7 | Boundaries: no custom roles, no `/api/auth/me`, no algorithms, SQL, risk engine, no changes to banking DBs / PG roles / `.env` / credentials; migration manual via `init_meta_db.py` | confirmed as hard non-goals (D-5, D-9, Appendix A) |
**Approved decisions recorded at 4A.3:**
- **Missing risk floor means DENY.** (The pure evaluator takes no risk input; whichever caller combines a policy decision with a risk floor via `most_restrictive()` must treat an *unavailable* floor as `DENY`, never as "no restriction".)
- **Ambiguous tie-breaking remains deterministic and informational.** (`ambiguous` is only a flag surfaced to administrators; resolution never depends on it, never raises and never changes with input order.)

**4A.3 implementation notes (deviations from §3, all strengthening):**
- Schema v3 is created by an explicit `migrate_v2_to_v3()` (one `BEGIN IMMEDIATE` transaction; verifies tables, indexes, triggers, row counts, foreign keys and `integrity_check` before commit) – strictly v2→v3, run only via `scripts/init_meta_db.py`. A fresh install creates v3 directly; a v1/unversioned file is stepped v1→v2 additively and then through the same strict migration.
- **Three** triggers guard `masking_policy_versions`: `BEFORE UPDATE`, `BEFORE DELETE` and a `BEFORE INSERT` guard, because `INSERT OR REPLACE` does **not** fire `DELETE` triggers in SQLite and would otherwise silently overwrite a snapshot.
- Version snapshots omit the free-text `description` column (only bounded `justification` and `change_reason` are kept); `change_reason` is DB-required for every change except `create`.
- Extra DB invariant: a policy can never be *born* active (`version >= 2 OR is_active = 0`); `strategy_params` must be compact canonical JSON object ≤ 1000 chars. Allowed param *keys* are validated by the 4A.4 service layer (SQLite CHECKs cannot consult the registry).
- Rollback is "restore the verified backup"; there is no downgrade.
- **Hardening:** `services/metadata/schema_check.py` derives the expected schema from the models (in a throw-away in-memory database) and compares every existing table structurally – columns, CHECK constraints (by name and normalised expression), foreign keys incl. `ON DELETE`, UNIQUE/PK constraints, explicit indexes (uniqueness, columns/expressions, partial condition) – plus the exact trigger SQL. It is read-only and runs before any write: in the migration preconditions (v2 tables), in `--check`, and on every v3 start of the init script. Damage is refused, never repaired (a missing trigger or table is not recreated).

Scope of 4A: policy *definitions*, policy *evaluation* (pure), policy *storage/versioning* and the Admin API/UI to
manage them. Out of scope (later phases): masking algorithms (4B), SQL parsing / query rewriting / query execution,
the risk engine and leaderboard, audit-log viewer, custom-role administration.

Baseline to protect (measured at the end of the Phase 3 review): backend `771 passed, 4 skipped`; frontend `30 passed`;
`oxlint` clean; `tsc -b` and `vite build` succeed; banking SQLite SHA-256
`8E7434D09B2CAFB974499FA64121AD1BD6B6EE5000D587A6EA8CF488AFA68DCE`.

---

## 1. Current architecture findings

All statements below were verified by reading the files named.

### 1.1 Backend layout and conventions
| Concern | Where | Finding relevant to 4A |
|---|---|---|
| App factory | `backend/app/main.py` | `create_app()` registers CORS (**already allows `PUT/PATCH/DELETE`**), request-context middleware, exception handlers and `api_router`. "No database is touched at startup" – so 4A must not add any startup migration. |
| Routing | `backend/app/api/router.py` | `api_router` (prefix `/api`) includes `health`, `connections`, `scans`. A new `masking_policies` router is added here. The file's comment already anticipates a `policies` router. |
| AuthN | `backend/app/core/security.py` | Bearer JWT; algorithm pinned from settings; secret ≥ 32 chars; fails closed (503 `auth_unavailable`). **Role and active flag are re-read from `app_users` on every request** (`CurrentUser(id, username, role)`), so role/deactivation changes are immediate. |
| AuthZ | `backend/app/api/deps.py` | `get_meta_db` (refuses a missing/empty metadata file), `get_current_user`, `require_roles(*roles)`, `require_admin`; 401 `not_authenticated`, 403 `forbidden`. |
| Errors | `backend/app/core/errors.py` | `MaskxError(status_code, code)` subclasses → envelope `{"error": {"code","message","request_id"}}`; 422 validation responses drop submitted values; unhandled → sanitised 500. |
| Scan API (template) | `backend/app/api/scans.py`, `backend/app/schemas/scans.py` | Pattern to copy: `Annotated` path/query validation (regex-constrained names, `page_size ≤ 200`), `Cache-Control: no-store` via `_no_store(response)`, `extra="forbid"` request models, frozen response models, Admin-only column-level reads (`require_admin`). `GET /api/sensitive-columns` already lists **active** classifications with filters. |
| Metadata models | `backend/app/models/meta.py` | Six tables: `schema_version`, `app_users`, `app_credentials`, `db_connections`, `scan_runs`, `column_tags`. `CURRENT_SCHEMA_VERSION = 2`. `ROLES = ("Admin","Support","Analyst")`, enforced by `ck_app_users_role` (a CHECK on `app_users`). `META_TABLE_NAMES` is the allow-list of tables a metadata DB may contain. Timestamps are naive UTC (`utcnow`). `started_by` style columns are plain usernames (no FK). |
| Classifications | `backend/app/models/meta.py` (`ColumnTag`), `backend/app/services/scanner/types.py` | `column_tags` holds one row per scan per column; exactly one `is_active=1` row per `(connection_name, schema_name, table_name, column_name)` (partial unique index `uq_column_tags_active_column`). `detected_type` ∈ `DetectedType` ∪ `NONE`; `classification` ∈ `PII_HIGH`, `FINANCIAL_CONFIDENTIAL`, `REVIEW_REQUIRED`, `NON_SENSITIVE`. |
| Migration system | `backend/app/services/metadata/bootstrap.py`, `scripts/init_meta_db.py` | Explicit, idempotent, **additive only**: `create_all(checkfirst=True)` creates missing tables; `_verify_columns` **fails closed if an existing table's column set differs from the model** ("No automatic migration is performed"); inserts the `schema_version` row if absent; refuses a DB whose newest version is greater than `CURRENT_SCHEMA_VERSION`. There is **no ALTER TABLE machinery**. |
| Metadata-file guard | `backend/app/services/metadata/paths.py` | `inspect_existing_database` (read-only) refuses any DB containing a table that is not in `META_TABLE_NAMES` or that looks like a banking table. Consequence: a version-3 DB cannot be opened by version-2 code via `init_meta_db.py` (rollback = restore a backup). |
| Connectors | `backend/app/services/database/*` | Read-only SQLite/PostgreSQL connectors; `get_connector(name, session, settings)`. Policy code does **not** need a connector: it works on metadata only. |
| Placeholders | `backend/app/services/masking/__init__.py`, `backend/app/services/risk/__init__.py` | Docstring-only packages reserved for Phase 4B / risk. 4A must not put algorithms in `masking/` and must not import `risk/`. |
| Config | `backend/app/core/config.py` | `hmac_secret: SecretStr = ""` exists (for HASH_MASK in 4B); `secrets_to_redact` already includes it. No new env/`.env` change is needed. |
| Tests | `backend/tests/*`, `backend/pytest.ini` | `pytest -q`, `testpaths = tests`. Reusable fixtures/helpers: `test_pii_scan_api.py` (`env`, `client`, tokens for Admin/Support/Analyst via `create_access_token`), `test_pii_scan_store.py` (`meta`, `session`, `new_run`, `finding`, `outcome`), `test_pii_detection.py` (`FakeConnector`). |

### 1.2 Existing tests that a schema-version bump will touch (must be updated deliberately in 4A)
- `backend/tests/test_meta_db.py`: `PHASE_TABLES` (line ~50), `schema_version == 2` (lines ~90, 97), table-set assertions (lines ~315, 551–552).
- `backend/tests/test_pii_scan_store.py`: `== [2]` (line ~88) and `== [1, 2]` (line ~114).

### 1.3 Frontend layout and conventions
| Concern | Where | Finding |
|---|---|---|
| Routing | `frontend/src/App.tsx` | Route `policies` → `PolicyConfigurationPage` (a `PlaceholderPage`). |
| Navigation | `frontend/src/config/navigation.ts` | Entry `/policies` labelled "Policy Configuration – Masking and risk policies". Only these two files reference the label (no test does). |
| API client | `frontend/src/lib/api.ts` | `request()` supports **GET and POST only** (`apiGet`, `apiPost`, `apiPostJson`); errors become `ApiError(status, code)` from the standard envelope. 4A must add `PATCH`. |
| Auth | `frontend/src/lib/auth.ts`, `components/connections/AccessTokenPanel.tsx` | Token in `sessionStorage`, sent as Bearer; 401 → `AccessTokenPanel`. **There is no `/api/me`**: the UI cannot know the user's role and must rely on 403 handling. |
| Data hooks / UI kit | `hooks/useAsync.ts` (`useAsync(loader, key)` → `[state, reload]`), `components/ui/Feedback.tsx` (`Spinner`, `EmptyState`, `ErrorNotice`, `SuccessNotice`), `components/ui/PageHeader.tsx`, `components/scanner/Badges.tsx` | Reuse for loading / empty / error / success states and badges. |
| Scanner client | `frontend/src/lib/scans.ts` | Has `DETECTED_TYPES`, `Classification`, `CLASSIFICATION_LABEL`, `typeLabel`, `formatTimestamp`, query-string helper (not exported), but **no wrapper for `GET /api/sensitive-columns`** (needed for the column picker). |
| Page pattern | `frontend/src/pages/PiiScannerPage.tsx` (+ `.test.tsx`) | Template for state handling, 401 panel and vitest/Testing-Library tests. |

### 1.4 Facts that shape the design
1. **Roles are fixed and DB-enforced** (`ck_app_users_role`). Changing the role set means rebuilding `app_users` – not additive, so *custom roles are not compatible with the current RBAC without a separate migration project*. The policy design must not depend on that CHECK (see §3).
2. **The metadata bootstrap cannot alter existing tables.** Therefore the 4A tables must be designed *complete* now (a later added column would need new migration machinery), and 4A must add **new tables only**.
3. **Classifications change on every scan** (new `column_tags` rows). Policies must therefore reference column *coordinates* (text), never `column_tags.id`/`scan_id`.
4. The scanner's default for a sensitive column is "needs a decision"; the policy layer decides what the role sees.

---

## 2. Proposed architecture and component responsibilities

### 2.1 Two planes, never mixed
- **Control plane** (who may *manage* policies): FastAPI routes guarded by `require_admin` (existing RBAC). Being Admin here grants **no data access**.
- **Data plane** (what a role may *see* of a column): the pure evaluator. Admin is evaluated exactly like any other role; **there is no implicit Admin bypass anywhere**. An Admin sees raw data only if an explicit, justified `ALLOW` policy names `Admin`.

### 2.2 New backend package `backend/app/services/policy/`
| Module | Responsibility | Purity / dependencies |
|---|---|---|
| `types.py` | Frozen value objects: `Decision` (`ALLOW|MASK|DENY`), `PolicyRule`, `ColumnContext`, `PolicyDecision`, `DecisionSource`, `Explanation`; constants (`WILDCARD_ROLE="*"`, priority bounds, tier names). **No sampled value field exists anywhere.** | stdlib only |
| `strategies.py` | **Strategy registry** (definitions only): `StrategyDefinition(name, description, params spec, applicable_types, protection_rank, deterministic, requires_hmac)`, the five built-ins, `validate_params()`, `STRATEGIES` (read-only mapping), `freeze()`; extension point `register()` usable at import time only. **No masking algorithm.** | stdlib only |
| `evaluator.py` | `evaluate(role, column, rules) -> PolicyDecision` and `explain(...) -> Explanation`; deterministic conflict resolution (§5); fail-closed defaults (§5.4). | **pure**: no DB, no I/O, no clock, no randomness; imports only `types`, `strategies` |
| `restrict.py` | `most_restrictive(decision, floor)` – the only sanctioned way for a later component (risk) to influence a decision, and only toward *more* restrictive (§2.4). Independent of `evaluate()`. | pure; imports only `types`, `strategies` |
| `store.py` | Persistence: create/update/activate/deactivate with version snapshots and optimistic concurrency, queries, `load_active_rules()`, `resolve_column_context()` (reads the active `column_tags` row; read-only). | SQLAlchemy, `app.models.meta` |
| `service.py` | Business validation shared by API and (later) CLI: role known, connection registered and active, scope hierarchy, strategy params, ALLOW guards, HMAC-configured check on activation, policy-count cap. | uses `store`, `strategies`, `Settings` |
| `errors.py` | `MaskxError` subclasses (§6.3). | `app.core.errors` |
| `__init__.py` | Public exports. | – |

Other new files: `backend/app/models/meta.py` (two models, §3), `backend/app/schemas/masking_policies.py` (Pydantic), `backend/app/api/masking_policies.py` (router). `services/masking/` and `services/risk/` stay untouched.

### 2.3 Data flow
```
Admin UI ──► /api/masking-policies (require_admin) ──► service.py (validate) ──► store.py ──► masking_policies / _versions
                                                                                   ▲
Phase 4B (later):  user role ──► resolve_column_context() ──► evaluate(role, ctx, load_active_rules()) ──► decision
                   (active column_tags row)                     pure, deterministic          └─► (4B) masking algorithm
Risk engine (later): may only TIGHTEN a decision via most_restrictive(); never an input to evaluate().
```

### 2.4 Separation of authorization and risk (hard rules)
1. `evaluate()` has **no parameter** for risk, scores, time or user history. A test asserts the signature and that `services/policy/**` imports neither `services.risk` nor `services.masking` nor `services.database`.
2. Composition contract for later phases: `final = most_restrictive(policy_decision, floor)` where `floor` is a `Restriction(decision, strategy|None)` produced by some later component. Order `DENY > MASK > ALLOW`. **Risk can only tighten; it can never turn a DENY/MASK into ALLOW.** `most_restrictive` ships in 4A in `services/policy/evaluator.py`'s sibling module `restrict.py` (pure, tested), with these exact semantics:
   - `DENY` with anything → `DENY`; `ALLOW` with `ALLOW` → `ALLOW`; `ALLOW` with a `MASK` floor → that `MASK`; `ALLOW` with a `DENY` floor → `DENY`.
   - `MASK` with `MASK` → the strategy with the higher `protection_rank` (equal rank → the first argument, i.e. the policy decision, is kept); a `MASK` floor without a strategy uses `FULL_MASK`.
   - Properties tested exhaustively: result is never less restrictive than **either** input; commutative on decision severity; idempotent; `floor=None` (or an `ALLOW` floor) returns the policy decision unchanged; never returns `ALLOW` unless both inputs are `ALLOW`.
   - The helper accepts a `Restriction`, **not** a score or event: the risk engine (later) decides how to derive a floor; this phase defines only what a floor can do. The evaluator never imports or calls it.

### 2.5 Strategy registry design
Registry entries (definitions and parameter validation only; algorithms arrive in 4B under the same names):

| Strategy | Params (all bounded, unknown keys rejected) | Applicable types | Protection rank | Notes |
|---|---|---|---|---|
| `FULL_MASK` | `mask_char` ∈ `* # X •` (default `*`); `fixed_length` 1–32 or absent (hide length) | any | 5 | strongest masking |
| `HASH_MASK` | `hex_length` 8–64 (default 16); `key_label` fixed `"default"` in 4A | any | 4 | HMAC-SHA256 with `HMAC_SECRET` in 4B; `requires_hmac=true`, `deterministic=true` |
| `CUSTOM_MASK` | `custom_id` ∈ code-registered allow-list (empty in 4A) + that entry's bounded params | per entry | 3 | **never** user-supplied code, regex or templates |
| `EMAIL_MASK` | `keep_first` 0–3, `mask_domain` bool, `mask_char` | `EMAIL` | 2 | |
| `PARTIAL_MASK` | `keep_first` 0–8, `keep_last` 0–8, `mask_char`; `keep_first + keep_last ≤ 12` | any except `FREE_TEXT` | 1 | 4B enforces a minimum masked share at run time |

`protection_rank` is used only for deterministic tie-breaking (§5). Validation returns a **normalised** params dict (defaults filled, sorted keys) which is what is stored.

---

## 3. Database migration design

### 3.1 Principles
- **Schema version 2 → 3, new tables only**: `masking_policies`, `masking_policy_versions`. No existing table, column, index or row changes (so `_verify_columns` stays happy and users, credentials, connections, scan runs and column tags are untouched by construction).
- Performed only by the existing explicit script (`scripts/init_meta_db.py`), **never at API start-up**. The script is not run in this phase.
- Because the bootstrap cannot ALTER tables, the column list below is deliberately complete for the foreseeable roadmap.
- Code changes: `CURRENT_SCHEMA_VERSION = 3`; two models; `META_TABLE_NAMES` extended; `SCHEMA_DESCRIPTIONS[3]`; `models/__init__.py` exports; the `init_meta_db.py` docstring.

### 3.2 `masking_policies` (current state, one row per policy)
| Column | Type | Rules |
|---|---|---|
| `id` | INTEGER PK | |
| `name` | VARCHAR(120) NOT NULL | unique case-insensitively (`lower(name)` unique index); trimmed, non-empty |
| `description` | VARCHAR(500) NULL | free text; UI warns "do not enter personal data" |
| `connection_name` | VARCHAR(64) NULL | FK → `db_connections.name`, `ON DELETE RESTRICT`; NULL = any connection. Stored in canonical case (as `scan_runs` does) |
| `schema_name` | VARCHAR(128) NULL | NULL = any schema of the connection |
| `table_name` | VARCHAR(128) NULL | NULL = any table of the schema |
| `column_name` | VARCHAR(128) NULL | NULL = any column of the table |
| `detected_type` | VARCHAR(40) NULL | a `DetectedType` value (validated in the service, **format-only CHECK** so new types need no migration); NULL = any |
| `classification` | VARCHAR(32) NULL | `PII_HIGH | FINANCIAL_CONFIDENTIAL | REVIEW_REQUIRED | NON_SENSITIVE`; NULL = any. *(Decision D-3: included now only because adding it later would require a table rebuild.)* |
| `role` | VARCHAR(32) NOT NULL | an application role name or `'*'` (any role). Format-only CHECK (`'*'` or `^[A-Za-z][A-Za-z0-9_-]{0,31}$` via GLOB/length); the **service** validates against `ROLES`. This deliberately does **not** replicate `ck_app_users_role`, so future custom roles need no policy-table change |
| `decision` | VARCHAR(8) NOT NULL | `CHECK decision IN ('ALLOW','MASK','DENY')` |
| `strategy` | VARCHAR(32) NULL | `NULL` unless `decision='MASK'`; the name is validated against the registry in the service (format-only CHECK) |
| `strategy_params` | TEXT NOT NULL DEFAULT `'{}'` | `json_valid`, length ≤ 1000, normalised JSON object |
| `priority` | INTEGER NOT NULL DEFAULT 100 | `BETWEEN 0 AND 1000` |
| `justification` | VARCHAR(500) NULL | mandatory (≥ 10 chars) for `ALLOW` |
| `is_active` | BOOLEAN NOT NULL DEFAULT 0 | `IN (0,1)`; **new policies start inactive** (D-1) |
| `version` | INTEGER NOT NULL DEFAULT 1 | `>= 1`; increments on every state change |
| `created_by`, `updated_by` | VARCHAR(64) NOT NULL | usernames (no FK – same convention as `scan_runs.started_by`); `updated_by` = last modification of any kind |
| `created_at`, `updated_at` | DATETIME NOT NULL | naive UTC (`utcnow`) |
| `activated_by`, `activated_at` | VARCHAR(64) NULL, DATETIME NULL | who/when the policy was **last activated** (both set together, or both NULL if never activated) |
| `deactivated_by`, `deactivated_at` | VARCHAR(64) NULL, DATETIME NULL | who/when it was **last deactivated** (both set together, or both NULL) |

Audit rule: every change of `is_active` sets the matching pair in the same transaction as the version snapshot; CHECKs require each pair to be both-NULL or both-set, and `is_active = 1 ⇒ activated_by IS NOT NULL`. The complete who/when trail (every create, edit, activation and deactivation, not only the last) is the immutable `masking_policy_versions` table below.

CHECK constraints (database-enforced, in addition to the service):
- `ck_mp_decision_strategy`: `(decision = 'MASK') = (strategy IS NOT NULL)`.
- `ck_mp_allow_guard`: `decision <> 'ALLOW' OR (role <> '*' AND justification IS NOT NULL AND length(trim(justification)) >= 10 AND connection_name IS NOT NULL)` – an `ALLOW` must name a role, state why, and cannot be global.
- `ck_mp_scope_hierarchy`: `(column_name IS NULL OR table_name IS NOT NULL) AND (table_name IS NULL OR schema_name IS NOT NULL) AND (schema_name IS NULL OR connection_name IS NOT NULL)`.
- `ck_mp_activation_audit`: `((activated_by IS NULL) = (activated_at IS NULL)) AND ((deactivated_by IS NULL) = (deactivated_at IS NULL)) AND (is_active = 0 OR activated_by IS NOT NULL)`.
- `priority`, `version`, `is_active`, `json_valid(strategy_params)`, name/role format checks.

Indexes: `ix_mp_active_scope (is_active, connection_name, schema_name, table_name, column_name)`, `ix_mp_role (role)`, `ix_mp_detected_type`, unique `uq_mp_name_lower (lower(name))`.
**No uniqueness on scope** – overlapping policies are allowed and resolved deterministically (§5); the API reports overlaps instead of refusing them.

### 3.3 `masking_policy_versions` (immutable history)
| Column | Type | Rules |
|---|---|---|
| `id` | INTEGER PK | also usable as a cheap "policy set revision" token for 4B caches (`MAX(id)`) |
| `policy_id` | INTEGER NOT NULL | FK → `masking_policies.id`, `RESTRICT` (policies are never deleted) |
| `version` | INTEGER NOT NULL | `UNIQUE (policy_id, version)` |
| `change_type` | VARCHAR(16) NOT NULL | `create | update | activate | deactivate` |
| `change_reason` | VARCHAR(300) NULL | required by the API for update/activate/deactivate |
| snapshot columns | same as the policy fields (`name … priority, justification, is_active`) | full copy → every version is self-contained |
| `changed_by` | VARCHAR(64) NOT NULL | username of the actor for **this** version (creator for `create`, editor for `update`, activator for `activate`, deactivator for `deactivate`) |
| `changed_at` | DATETIME NOT NULL | naive UTC |

**Immutability (mandatory, D-8):** two SQLite triggers (`BEFORE UPDATE`, `BEFORE DELETE` on `masking_policy_versions` → `RAISE(ABORT, 'masking_policy_versions is append-only')`) attached through SQLAlchemy `DDL` `after_create` events, so they are created **only together with the table** by the explicit init script (idempotent, no ALTER). Application code additionally exposes no update/delete path, and tests prove both layers. If the DDL-event approach cannot be made to work with `create_all`, implementation **stops and reports back** rather than silently relying on application-level enforcement only. The migration test asserts the triggers exist after upgrade and that `UPDATE`/`DELETE` raise.

### 3.4 Migration procedure (to be run by the user later, not now)
1. Manual backup: copy `data/maskx_meta.db` (rollback = restore this copy; 2.x code refuses a v3 file by design).
2. `backend\.venv\Scripts\python scripts\init_meta_db.py --check`, then without `--check`.
3. Expected report: `tables created: masking_policies, masking_policy_versions`; `schema version 3 recorded`; existing 6 tables unchanged.
4. Verification query (read-only): row counts of `app_users`, `app_credentials`, `db_connections`, `scan_runs`, `column_tags` equal pre-migration counts.

### 3.5 Compatibility behaviour
- **v3 code on a v2 database** (script not yet run): Phase 1–3 endpoints keep working; policy endpoints return **503 `policy_store_unavailable`** ("The metadata schema must be upgraded: run scripts/init_meta_db.py") – detected by a cheap `has_table` / max-version check in a dependency. Nothing is auto-created.
- **v2 code on a v3 database**: refused by the existing bootstrap guards (documented, expected).
- Test coverage: a genuine v2 fixture DB with users, credentials, connections, scan history and tags → upgrade → counts and content hashes of the five pre-existing data tables unchanged; second run is a no-op.

---

## 4. Policy model and example records

### 4.1 Semantics
A policy says: *for columns matching the **scope**, a user in **role** gets **decision** (with **strategy** if `MASK`)*.
- **Scope** = location (connection → schema → table → column, each optional but hierarchical) **plus** optional `detected_type` and `classification` selectors. All set fields must match (AND); NULL = wildcard.
- **Matching rules**: `connection_name` compared case-insensitively (as all connection lookups already are); schema/table/column compared **exactly** as stored by the scanner (dataset has upper-case `cards.CARD_NO`); selectors compare the active `column_tags` row. A column with **no active tag** matches only policies without a type/classification selector.
- **Roles**: `Admin`, `Analyst`, `Support` (from `ROLES`), or `'*'`. **`ALLOW` can never use `'*'`**.
- **Decisions**: `ALLOW` (raw access – only when explicitly authorised and justified), `MASK` (needs a strategy), `DENY` (column blocked).

### 4.2 Example records (illustrative; values are coordinates and parameters only)
```json
[
 {"id": 1, "name": "Admin may view Aadhaar (SQLite)", "connection_name": "saffron_bank_sqlite", "schema_name": null,
  "table_name": null, "column_name": null, "detected_type": "AADHAAR", "classification": null, "role": "Admin",
  "decision": "ALLOW", "strategy": null, "strategy_params": {}, "priority": 100,
  "justification": "KYC verification duty approved by data-protection officer", "is_active": true, "version": 3},

 {"id": 2, "name": "Support sees last 4 of Aadhaar", "connection_name": "saffron_bank_sqlite", "schema_name": null,
  "table_name": null, "column_name": null, "detected_type": "AADHAAR", "role": "Support", "decision": "MASK",
  "strategy": "PARTIAL_MASK", "strategy_params": {"keep_first": 0, "keep_last": 4, "mask_char": "X"},
  "priority": 100, "justification": null, "is_active": true, "version": 1},

 {"id": 3, "name": "Analyst gets hashed Aadhaar", "connection_name": "saffron_bank_sqlite", "detected_type": "AADHAAR",
  "role": "Analyst", "decision": "MASK", "strategy": "HASH_MASK", "strategy_params": {"hex_length": 16},
  "priority": 100, "is_active": true, "version": 1},

 {"id": 4, "name": "Nobody sees CVV", "connection_name": null, "detected_type": "CVV", "role": "*",
  "decision": "DENY", "strategy": null, "strategy_params": {}, "priority": 100, "is_active": true, "version": 1},

 {"id": 5, "name": "Support blocked on kyc_records.aadhaar_no", "connection_name": "saffron_bank_sqlite",
  "schema_name": "main", "table_name": "kyc_records", "column_name": "aadhaar_no", "role": "Support",
  "decision": "DENY", "strategy": null, "priority": 100, "is_active": true, "version": 2},

 {"id": 6, "name": "Support partial e-mail", "connection_name": "saffron_bank_sqlite", "detected_type": "EMAIL",
  "role": "Support", "decision": "MASK", "strategy": "EMAIL_MASK",
  "strategy_params": {"keep_first": 1, "mask_domain": false, "mask_char": "*"}, "priority": 100,
  "is_active": false, "version": 1}
]
```
Outcomes (see §5.5): Support → `kyc_records.aadhaar_no` = **DENY** (policy 5 beats 2); Analyst → HASH_MASK (3); Admin → ALLOW (1); Admin → `kyc_records.kyc_meta` (no policy) → **DENY** (default); everyone → any CVV column → DENY (4).

---

## 5. Policy conflict-resolution rules

### 5.1 Inputs
`evaluate(role: str, column: ColumnContext, rules: Sequence[PolicyRule]) -> PolicyDecision`, where `ColumnContext = (connection_name, schema_name, table_name, column_name, detected_type|None, classification|None)`. Only **active** rules are considered. There is **no** username, risk, time or value input.

### 5.2 Algorithm
1. **Applicability filter**: rule active; `rule.role == role or rule.role == '*'`; each set scope field equals the context's; set `detected_type`/`classification` equals the context's (an untagged column never matches a selector).
2. **Rank** each applicable rule by the tuple below, **highest wins** (lexicographic):

| # | Key | Order | Rationale |
|---|---|---|---|
| 1 | location tier | `COLUMN 4 > TABLE 3 > SCHEMA 2 > CONNECTION 1 > GLOBAL 0` | the most specific location wins; a broad `ALLOW` can never override a narrow `DENY` |
| 2 | selector count | `detected_type` set + `classification` set (0–2) | a type rule is more specific than a catch-all |
| 3 | role exactness | exact role `1` > `'*'` `0` | |
| 4 | severity | `DENY 2 > MASK 1 > ALLOW 0` | when the rules are equally specific, the safest decision wins – **priority can never outvote severity** |
| 5 | `priority` | higher wins (0–1000) | only separates rules that already agree on keys 1–4, i.e. rules with the same decision (e.g. two `MASK` rules with different strategies) |
| 6 | protection rank | the strategy's rank (§2.5), only for `MASK` | most protective masking when priority is also equal |
| 7 | `-id` | lower id wins | total order → **fully deterministic**, independent of input order |

3. Result = the top-ranked rule's decision (+ strategy and params). `PolicyDecision` carries `policy_id`, `policy_version`, `source`, `reason_code`, `candidate_count` and an `ambiguous` flag (true when ≥ 2 candidates tie on keys 1–3 **and** their decisions differ, i.e. severity had to settle it) – surfaced to admins, resolution still deterministic.

**Consequences of this ranking (documented for administrators and shown in the UI help text):**
- `priority` is **not** an override switch: a high-priority `ALLOW` cannot beat an equally specific `DENY`/`MASK`. To create an exception, add a **more specific** scope (narrower location, an extra selector, or an exact role) or deactivate the conflicting rule.
- A broad `'*'` `DENY` can be overridden by a *more specific* explicit `ALLOW` (e.g. a connection-scoped, role-named, justified `ALLOW`). That is the intended "explicit exception" path and is why every `ALLOW` is audited (§8.4).
- Two `MASK` rules at equal specificity: the higher `priority` wins even if its strategy is weaker; only equal priorities fall through to the more protective strategy.

### 5.3 Properties guaranteed (and tested)
Determinism under any permutation of `rules`; a more specific `DENY` always beats a broader `ALLOW`; **at equal keys 1–3, the more severe decision wins regardless of priority (including priority 1000 vs 0)**; an inactive rule never participates; adding an unrelated rule never changes the result; Admin has no special path; wildcard `ALLOW` cannot exist.

### 5.4 When no policy applies (fail-closed defaults)
| Column state (from the active `column_tags` row) | Decision | `reason_code` |
|---|---|---|
| `PII_HIGH`, `FINANCIAL_CONFIDENTIAL`, `REVIEW_REQUIRED` | **DENY** | `NO_POLICY_DENY` |
| no active tag (never scanned / unknown column) | **DENY** | `UNCLASSIFIED_DENY` |
| classification **unavailable** (the lookup failed or the tag could not be read) | **DENY** | `CLASSIFICATION_UNAVAILABLE_DENY` |
| classification value **unrecognised** (not one of the four known values, e.g. written by newer code) | **DENY** | `CLASSIFICATION_UNKNOWN_DENY` |
| `NON_SENSITIVE` (and nothing else applies) | ALLOW | `NON_SENSITIVE_DEFAULT_ALLOW` |
| evaluator error / malformed rule / unknown role | **DENY** | `EVALUATION_ERROR_DENY` |

Only an explicit, recognised `NON_SENSITIVE` tag can yield a default `ALLOW`; **every other state, including any doubt, is `DENY`**. The default applies to **every role including Admin**. "Unavailable" is signalled by the context resolver raising (or by the caller passing `classification=None`), never by guessing; the evaluator maps both to `DENY`. A matching explicit policy still wins over these defaults (e.g. an exact-role `ALLOW` on an unclassified column's *location* scope), because the defaults apply only when **no policy** matches.

### 5.5 Worked example (policies of §4.2)
Support asks for `kyc_records.aadhaar_no` (tag: AADHAAR/PII_HIGH): applicable = {2 (tier CONNECTION, selector 1), 5 (tier COLUMN)} → 5 outranks 2 on key 1 → **DENY** (and had both been at COLUMN tier with the same selectors and exact role, `DENY` would still win over `MASK` even if the `MASK` rule had priority 1000). Analyst: {3} → `MASK/HASH_MASK`. Admin: {1} → **ALLOW**. Admin asks `kyc_records.kyc_meta` (FREE_TEXT/REVIEW_REQUIRED): {} → default **DENY**.

### 5.6 Deactivation semantics (documented for administrators)
Deactivating a policy removes it from step 1: lower-ranked rules (or the default DENY) take over. Deactivating a narrow `DENY` can therefore *reveal* a broader `MASK`/`ALLOW`; the UI shows the "effective decision after this change" via the explain endpoint (§6) before confirming.

---

## 6. API endpoint specifications and access permissions

Router `backend/app/api/masking_policies.py`, prefix `/api/masking-policies`. **Every endpoint requires `Admin`** (`require_admin`): unauthenticated → 401, any other role → 403, store not upgraded → 503. All responses carry `Cache-Control: no-store` and use the standard error envelope. Request models use `extra="forbid"`; responses are frozen models. No endpoint accepts SQL, URLs, paths, credentials or data values; none returns a sampled value.

| Method & path | Purpose | Success |
|---|---|---|
| `GET /api/masking-policies` | List policies. Filters: `connection`, `schema`, `table`, `column`, `detected_type`, `classification`, `role`, `decision`, `strategy`, `is_active`, `q` (name contains, ≤ 64 chars); `page` (1–100000), `page_size` (1–200, default 25). Sort: `priority desc, id`. | 200 `{items,total,page,page_size}` |
| `POST /api/masking-policies` | Create (always **inactive**, version 1). | 201 policy (+ `warnings`) |
| `GET /api/masking-policies/{policy_id}` | One policy. | 200 |
| `PATCH /api/masking-policies/{policy_id}` | Partial update. Body requires `expected_version` and `change_reason`. | 200 policy (new version) |
| `POST /api/masking-policies/{policy_id}/activate` | Activate. Body `{expected_version, change_reason}`; re-validates everything (connection active, registry, HMAC configured, ALLOW guard). | 200 |
| `POST /api/masking-policies/{policy_id}/deactivate` | Deactivate. Same body. | 200 |
| `GET /api/masking-policies/{policy_id}/versions` | Version history, newest first, paginated; optional `?version=n` single snapshot. | 200 |
| `GET /api/masking-policies/options` | Reference data for the UI: roles, decisions, strategy definitions (names, descriptions, parameter specs), detected types, classifications, limits. Prevents UI/back-end drift. | 200 |
| `POST /api/masking-policies/evaluate` *(optional, P1)* | **Dry-run explain**: body `{role, connection_name, schema_name, table_name, column_name}` → effective decision, matched policy id/version/name, ranked candidate ids, `ambiguous`. Read-only; touches only policies and the active tag. | 200 |

There is **no DELETE**: history is retained; policies are deactivated.

### 6.1 Request/response shapes (abridged)
```json
POST /api/masking-policies
{ "name": "Support sees last 4 of Aadhaar", "description": "…", "connection_name": "saffron_bank_sqlite",
  "schema_name": null, "table_name": null, "column_name": null, "detected_type": "AADHAAR", "classification": null,
  "role": "Support", "decision": "MASK", "strategy": "PARTIAL_MASK",
  "strategy_params": {"keep_first": 0, "keep_last": 4, "mask_char": "X"}, "priority": 100, "justification": null }
→ 201 { "id": 2, "version": 1, "is_active": false, …all fields…, "created_by": "admin_anita",
        "created_at": "…", "updated_at": "…", "warnings": ["overlaps_active_policy:5"] }
```
`warnings` are fixed codes (`overlaps_active_policy:<id>`, `scope_not_in_active_scan`, `strategy_type_mismatch`, `ambiguous_with:<id>`) – never data.

### 6.2 Validation (service + Pydantic; every rule has a test)
- Names/identifiers: no control characters, length-bounded, connection must be a **registered, active** `db_connections` row (canonical name stored); schema/table/column free-text identifiers ≤ 128, hierarchical presence enforced.
- `role` ∈ `ROLES ∪ {'*'}`; `decision` enum; `strategy` required iff `MASK` and in the registry; `strategy_params` validated/normalised by `strategies.validate_params` (unknown keys rejected, bounds enforced, size ≤ 1000 bytes); strategy must be applicable to the `detected_type` when one is set.
- `ALLOW`: explicit non-wildcard role, `connection_name` required, `justification` 10–500 chars.
- `priority` 0–1000; `description` ≤ 500; `change_reason` 5–300 chars; free-text fields reject control characters.
- Total policy count capped (e.g. 5000) → 409 `policy_limit_reached`.
- `HASH_MASK` activation refused (409 `hmac_not_configured`) when `HMAC_SECRET` is missing or < 32 chars; the secret is never read into a response or log.
- Path `policy_id`: integer 1…2³¹−1; unknown → 404 `policy_not_found` (input not echoed).

### 6.3 Error codes (new `MaskxError` subclasses)
`policy_not_found` 404 · `invalid_policy` 422 (fixed message per rule) · `policy_name_exists` 409 · `policy_version_conflict` 409 (stale `expected_version`) · `policy_state_unchanged` 409 · `hmac_not_configured` 409 · `policy_limit_reached` 409 · `policy_store_unavailable` 503. Pydantic 422s keep the existing value-free `validation_error` envelope.

### 6.4 Concurrency and atomicity
Every mutation runs in one transaction: `UPDATE … WHERE id=:id AND version=:expected` (0 rows → 409), insert the snapshot into `masking_policy_versions`, commit. Concurrent edits therefore either serialise or fail cleanly; there is never a policy row without its version row.
- **`expected_version` is mandatory** on `PATCH`, `activate` and `deactivate` (omitted → 422). A stale value → **409 `policy_version_conflict`**, nothing written, no silent overwrite. Two simultaneous updates that both carry the same `expected_version`: exactly one succeeds, the other receives the 409 (proven with a multi-threaded test).
- **Actor recording** (from the authenticated `CurrentUser.username`, never from the request body): `create` → `created_by`/`updated_by` + version row `changed_by`; `update` → `updated_by` + version row; `activate` → `activated_by/at` + `updated_by` + version row; `deactivate` → `deactivated_by/at` + `updated_by` + version row. Client-supplied actor fields are rejected by `extra="forbid"`.
- Policy responses include `created_by/created_at`, `updated_by/updated_at`, `activated_by/activated_at`, `deactivated_by/deactivated_at` and `version`; version rows expose `changed_by`, `changed_at`, `change_type`, `change_reason` and the full snapshot.

---

## 7. Frontend implementation plan

### 7.1 Files
| Action | File | Purpose |
|---|---|---|
| modify | `frontend/src/lib/api.ts` | add `PATCH` to `request()` and export `apiPatchJson` (GET/POST behaviour unchanged) |
| new | `frontend/src/lib/maskingPolicies.ts` | types mirroring `schemas/masking_policies.py`; `listPolicies`, `createPolicy`, `updatePolicy`, `activatePolicy`, `deactivatePolicy`, `getPolicyVersions`, `getPolicyOptions`, `explainPolicy`; query builder |
| modify | `frontend/src/lib/scans.ts` | add `listSensitiveColumns(filters)` for `GET /api/sensitive-columns` (backend exists) and export the query helper |
| rename/replace | `frontend/src/pages/PolicyConfigurationPage.tsx` → `MaskingPoliciesPage.tsx` | the page; `App.tsx` import updated; route stays `/policies` |
| modify | `frontend/src/config/navigation.ts` | label "Masking Policies", description "Role-based masking rules" (route unchanged) |
| new | `frontend/src/components/policies/PolicyTable.tsx` | table, filters, pagination, row actions |
| new | `…/PolicyForm.tsx` | create/edit dialog |
| new | `…/ColumnPicker.tsx` | scope selection from active scan results (connection → schema → table → column) |
| new | `…/StrategyFields.tsx` | parameter inputs generated from `options.strategies[*].params` |
| new | `…/PolicyBadges.tsx` | `DecisionBadge`, `StatusBadge`-style active/inactive, role chip |
| new | `…/PolicyHistory.tsx` | version timeline (who, when, change type, reason, diff of changed fields) |
| new | `…/ConfirmActivation.tsx` | confirmation dialog (extra warning text for `ALLOW`) with change reason |
| new tests | `MaskingPoliciesPage.test.tsx`, `lib/maskingPolicies.test.ts` | vitest + Testing Library, same style as `PiiScannerPage.test.tsx` |

### 7.2 Page behaviour
- **Policy table**: name, scope (`connection · schema.table.column` or "any column of type EMAIL"), role, decision badge, strategy, priority, status (Active/Inactive), version, updated. Filters: connection, role, decision, status, detected type, name search. Row actions: Edit, Activate/Deactivate, History.
- **Create/Edit form**: role select (from `options`; "Any role" disabled when decision is ALLOW; connection required and justification mandatory for ALLOW, with a warning that Admin receives no implicit access and that activation is audited); scope selector (*specific column* via `ColumnPicker`, *whole table*, *by detected type*, *by classification*) showing each candidate's detected type + classification badges (never values); decision radio (Allow / Mask / Deny) with plain-language consequences; strategy select (enabled only for Mask) with generated parameter fields and validation messages; priority (help text: "Priority only orders rules of the same decision type and specificity. It never lets an Allow override a Deny or Mask; use a more specific scope for exceptions."); justification (required for Allow); change reason (required when editing). New policies are saved **inactive**; a "Save and activate" path goes through the confirmation dialog.
- **Effective-decision preview** (if `evaluate` endpoint is accepted): shows "Support → this column: DENY (policy #5)" before activation/deactivation.
- **Status handling**: loading (`Spinner`), empty (`EmptyState` with "Create policy"), error (`ErrorNotice`), success notices; **401** → `AccessTokenPanel`; **403** → "Administrator role required"; **503 `policy_store_unavailable`** → "Run `scripts/init_meta_db.py` to upgrade the metadata database"; **409 `policy_version_conflict`** → "This policy changed; reload" with a reload action; field-level messages from 422 `details` (location + message only).
- Because there is no `/api/me`, role gating is by server response only (D-9).
- Security/UX: all text rendered through React (no `dangerouslySetInnerHTML`); the page never requests sample data; only coordinates and labels are shown.

### 7.3 Frontend tests
Render states (loading/empty/error/401/403/503), filter query strings, pagination, create payload (including params), ALLOW requires justification and a named role, strategy fields appear only for Mask, activation confirmation + reason, 409 conflict message, history panel, no value-like strings rendered from fixtures, token never placed in URLs.

---

## 8. Security considerations and failure behaviour

### 8.1 Principles
1. **Deny by default**, for every role including Admin (§5.4).
2. **Authorization ≠ risk**: no risk input to `evaluate()`; risk may only tighten (§2.4).
3. **No hidden administrator path**: managing policies (control plane) never grants data access; `ALLOW` rows are explicit, role-named, scoped, justified and versioned.
4. **Least data**: policies store coordinates and parameters, never values; no endpoint reads banking data; the banking databases, PostgreSQL roles/grants and `.env` are never touched.
5. **No automatic migration**: nothing in `main.py`/`deps.py` creates or alters tables.

### 8.2 Threats and mitigations
| Threat | Mitigation |
|---|---|
| Over-broad `ALLOW` (typo, copy/paste) | DB CHECK + service guard: explicit role, connection required, justification ≥ 10 chars; confirmation dialog; version history with actor; optional later maker-checker (D-7) |
| Admin self-grant of raw access | Allowed only as a visible, justified, versioned policy; no implicit bypass; recommend dual-approval later (D-7) |
| Policy typo silently never matches | Fails closed: unmatched sensitive columns default to DENY; `scope_not_in_active_scan` warning |
| Classification drift after a rescan (type-based policies follow the new tag; a column becoming NON_SENSITIVE falls to default-allow) | Documented; optional freshness rule (D-4); column-level policies are stable; REVIEW_REQUIRED stays DENY |
| Mass assignment / injection | `extra="forbid"`, enums, bounded JSON params (no regex/code in `CUSTOM_MASK`), ORM-parameterised SQL only, no dynamic SQL |
| Concurrent edits / lost updates | optimistic `expected_version`; atomic version snapshot |
| Tampering with history | append-only triggers + no update/delete code path; tests |
| Information disclosure | Admin-only (schema/column structure is sensitive); `no-store`; errors value-free; logs contain ids and actor only (never params, justification or reasons text) |
| Secrets | HMAC secret never stored/returned/logged; `HASH_MASK` activation checks only *presence/length* |
| Resource exhaustion | page size ≤ 200, params ≤ 1000 bytes, policy cap, bounded `q` |
| Role confusion (custom/unknown roles) | service rejects unknown roles; evaluator returns DENY for unknown roles |
| Stale cached decisions (4B) | store exposes a revision token (`MAX(masking_policy_versions.id)`); 4B must re-load on change or per request |

### 8.3 Failure behaviour (fail closed)
| Failure | Behaviour |
|---|---|
| Policy tables missing (v2 DB) | admin API 503 `policy_store_unavailable`; Phase 1–3 APIs unaffected; data plane (4B) must DENY sensitive columns |
| DB error while loading rules | admin API sanitised 500/503; data plane DENY |
| A stored row fails re-validation (manual DB edit) | loader raises; callers treat as `EVALUATION_ERROR_DENY`; admin list flags the row |
| `HMAC_SECRET` missing | cannot activate `HASH_MASK`; already-active HASH rule → 4B must DENY rather than fall back to weaker masking |
| Unknown role / unknown strategy at evaluation | DENY |
| Classification unavailable / unrecognised / missing | DENY (`CLASSIFICATION_UNAVAILABLE_DENY`, `CLASSIFICATION_UNKNOWN_DENY`, `UNCLASSIFIED_DENY`) |
| Version conflict | 409, nothing written |

### 8.4 Auditability of ALLOW (and of every change)
- **Creation** of an `ALLOW` is auditable: the immutable version 1 row records the actor (`changed_by`), time, full snapshot and the mandatory `justification`; the policy row records `created_by/created_at`.
- **Activation** (the moment raw access becomes effective) is a separate, audited transition: a distinct `activate` version row with the actor and a mandatory `change_reason`, plus `activated_by/activated_at`. A newly created policy is never effective until this step (D-1).
- **Every later change** (edit, deactivation, reactivation) adds another immutable version row; nothing is overwritten or deleted, at database level (triggers) and in code.
- A dedicated application logger line is written for each successful mutation containing **only** `policy_id`, `version`, `change_type`, `decision`, `role`, actor username and request id – never justification/reason text or parameters.
- The enterprise audit-log *viewer* belongs to a later phase; until then `GET /api/masking-policies/{id}/versions` is the authoritative trail, and `masking_policy_versions` is designed so a future audit feature can read it unchanged.
- Admin status adds no shortcut: the same evaluator, the same default `DENY`, the same requirement for an exact-role, connection-scoped, justified, activated `ALLOW`.

---

## 9. Testing strategy

### 9.1 Unit tests (pure, no DB) – `test_policy_strategies.py`, `test_policy_evaluator.py`
- Registry: five built-ins present; param bounds (min/max/invalid types/unknown keys); normalisation idempotent; `CUSTOM_MASK` accepts only registered ids; applicability vs detected type; protection ranks unique; `freeze()` blocks later registration; no algorithm callables in definitions.
- Evaluator: applicability filter (role/wildcard/each scope level/selectors/untagged column/inactive); every ranking key in isolation and in combination; **severity beats priority at equal keys 1–3 (priority 1000 `ALLOW` vs priority 0 `DENY`/`MASK` → the severe one wins; priority 1000 `MASK` vs priority 0 `DENY` → `DENY`)**; priority decides between two `MASK` rules; protection rank decides only at equal priority; lowest id decides last; a more specific exact-role `ALLOW` overrides a broader wildcard `DENY` while an equally specific one does not; **wildcard-role `ALLOW` and `ALLOW` without a connection or justification are rejected** by the rule validator; **permutation invariance** (all permutations / seeded shuffles give the same decision); default-deny table of §5.4 for every role including Admin; Admin never bypasses; `ambiguous` flag; unknown role → DENY; malformed rule → DENY; classification `None`/unrecognised/`NON_SENSITIVE`/each sensitive value → the exact §5.4 outcome for Admin, Support and Analyst (identical results for all three roles when no role-specific rule exists); **`most_restrictive` full truth table plus lattice properties** (never less restrictive than either input, never `ALLOW` unless both are `ALLOW`, idempotent, an `ALLOW`/`None` floor leaves the decision unchanged, `MASK`×`MASK` keeps the higher protection rank, a risk floor can never loosen `DENY` or `MASK`); **purity/boundary tests**: signature has no risk/clock/user params, AST import scan proves `services/policy/{types,strategies,evaluator,restrict}.py` import no `sqlalchemy`, `risk`, `masking`, `database`, `random`, `time`, `datetime`; `evaluate()` does not import or call `restrict`.
- Boundary scores/priorities (0, 1000, 1001, −1), maximum param sizes, Unicode/case behaviour of identifier matching.

### 9.2 Persistence tests – `test_policy_store.py`, `test_policy_migration.py`
- Every CHECK (decision/strategy pairing, ALLOW guard, scope hierarchy, priority, JSON validity, FK to `db_connections`), unique lower-case name, version snapshots per change type, atomic rollback, optimistic-concurrency under threads (N concurrent updates with the same `expected_version`: exactly one succeeds, the rest get `policy_version_conflict`, the version history has no gap or duplicate), **append-only triggers (direct `UPDATE`/`DELETE` on `masking_policy_versions` raises) and no DELETE/UPDATE path in code**, **actor/time columns for create, update, activate and deactivate** (including that the actor comes from the token, not the body), the `ck_mp_activation_audit` rules, `load_active_rules` returns only active rows, `resolve_column_context` returns only the active tag and never a value.
- Migration: genuine v2 DB with users, credentials, connections, scan runs and column tags → `initialize_meta_database` → tables added, version row 3, **row counts and content hashes of the five older data tables unchanged**, second run no-op, v3 refused by an older-version guard simulation, existing `_verify_columns` still passes. Update the version-2 assertions listed in §1.2.

### 9.3 API tests – `test_policy_api.py`
401 (no/invalid token), 403 for Support and Analyst on **every** route, Admin success paths; all validation errors; filters/pagination; create → inactive; activate/deactivate/idempotency (409 unchanged); PATCH/activate/deactivate **without** `expected_version` → 422 and with a stale one → 409 (policy unchanged, no new version row); wildcard-role / connection-less / justification-less `ALLOW` → 422 on create, patch and activate; Admin-created `ALLOW` is inactive until a separate activation that records `activated_by`; history ordering and actors; `no-store` header on all (including errors); error envelope shape; 503 on a v2 DB; `options` content matches the registry; explain endpoint; **no-leakage sentinel test** (scan a bank fixture containing sentinel values, then exercise all policy endpoints and assert no sentinel in responses or captured logs); the evaluator is exercised end-to-end through stored policies for all three roles.

### 9.4 Integration and regression
- Using the existing helpers, run a real scan of the supplied SQLite banking dataset into a **temporary** metadata DB, create the §4.2 policies through the API, and evaluate `kyc_records.aadhaar_no`, `transactions.rrn`, `customers.emailid`, `cards.CARD_NO`, `kyc_records.kyc_meta` for Admin/Support/Analyst (read-only; SHA-256 of `saffron_bank.db` checked before/after). PostgreSQL variant only under `MASKX_RUN_PG_INTEGRATION=1`.
- Full regression gate after each step: backend `pytest` (≥ 771 passed + new tests, 4 skipped), frontend `npm test`, `npm run lint`, `npx tsc -b`, `npm run build`; confirm unchanged banking DB hash, unchanged `.env` timestamp, real `data/maskx_meta.db` untouched by tests (they use temp DBs).
- Static guard tests: no new module imports `app.services.risk`; no file under `services/policy/` contains masking algorithm code; `main.py` unchanged.

---

## 10. Exact implementation order and acceptance criteria

| Step | Work | Acceptance criteria |
|---|---|---|
| **4A.0** Baseline | Run the full suite; record counts and the banking hash. | 771 passed / 4 skipped; hash matches; clean tree for Phase 1–3 files. |
| **4A.1** Domain + registry | `services/policy/types.py`, `strategies.py`, `errors.py`; unit tests. | All five strategies defined with validated params; no algorithms; registry frozen after import; tests green. |
| **4A.2** Evaluator + `most_restrictive` | `evaluator.py`, `restrict.py`; unit tests incl. permutation invariance, the new ranking (severity before priority), the full §5.4 fail-closed matrix, `most_restrictive` lattice tests, purity/import-boundary tests. | Deterministic for all permutations; **severity beats priority at equal specificity**; Admin has no bypass and goes through the same code path as Support/Analyst; wildcard/unjustified/connection-less `ALLOW` rejected; unknown/unavailable/unrecognised classification → DENY; `evaluate()` has no risk/clock/user input and does not import `restrict`; `most_restrictive` never loosens a decision. |
| **4A.3** Metadata models + version 3 | `meta.py` models/constraints/triggers (incl. `activated_*`/`deactivated_*`), `META_TABLE_NAMES`, `CURRENT_SCHEMA_VERSION = 3`, `bootstrap.py` description, `models/__init__.py`, `init_meta_db.py` docstring; update §1.2 tests; migration tests. | New tables only; v2→v3 upgrade on a temp DB preserves all existing data (counts + hashes); second run no-op; **append-only triggers exist and block `UPDATE`/`DELETE` of versions** (if not achievable with `create_all`, stop and report); **migration not executed against `data/maskx_meta.db`**. |
| **4A.4** Store + service | `store.py`, `service.py`; store/service tests. | All CHECKs enforced; atomic version snapshots; **mandatory `expected_version`, stale → conflict, exactly-one-winner under concurrent threads**; creator/modifier/activator/deactivator recorded from the token; append-only history; ALLOW guard (exact role, justification, connection scope) and HMAC activation guard work; new policies start inactive. |
| **4A.5** API (**COMPLETE – 215 tests, report: `docs/PHASE_4A_5_POLICY_API_REPORT.md`; implemented as `schemas/policy.py`, `api/policies.py`, prefix `/api/policies`**) | `schemas/masking_policies.py`, `api/masking_policies.py`, router registration, error classes; API tests. | Admin-only on every endpoint (Admin gets no data access from this plane); 401/403/422/404/409/503 behave per §6; `no-store` everywhere; sentinel test passes; audit log lines carry ids/actor only; OpenAPI shows no value-bearing field. |
| **4A.6** Frontend (**COMPLETE – 112 frontend tests (82 new), oxlint/`tsc -b`/build clean; report: `docs/PHASE_4A_6_FRONTEND_POLICY_REPORT.md`**) | `api.ts` PATCH, `lib/maskingPolicies.ts`, `lib/scans.ts` addition, page + components, nav/route update; frontend tests. | All states handled; create/edit/activate/history flows work against mocked API; lint, `tsc -b`, build clean; existing 30 tests still pass. |
| **4A.7** Docs + optional seed | `docs/PHASE_4A_REPORT.md`, `docs/ARCHITECTURE.md` policy section; `scripts/seed_default_policies.py` (D-10 approved: explicit manual run only, all policies inserted **inactive**, idempotent, never overwrites existing policies or versions, **never seeds an `ALLOW`**, prints inserted/skipped lists, writes version rows with `change_type='create'`, refuses a DB that is not at schema v3). | Report lists files, tests, limitations and the manual migration steps. |
| **4A.8** Final verification | Full regression gate (§9.4), safety checks, stop for review. | Everything green; banking DB hash, `.env`, PG roles/grants unchanged; no Phase 4B/risk/SQL code present. |

---

## 11. Risks, assumptions and unresolved design decisions

### 11.1 Assumptions
- Roles remain `Admin`, `Support`, `Analyst` (DB-enforced); custom roles are out of 4A (D-5).
- Policies are evaluated per request from the metadata DB in 4B (small table; no cache required initially).
- The scanner's active `column_tags` are the single source of classification; column coordinates are stable text.
- Phase 4B will consume `evaluate()` and implement the algorithms under the same strategy names.

### 11.2 Risks
| Risk | Impact | Mitigation |
|---|---|---|
| Bootstrap cannot alter tables → any column missed now forces a future table rebuild | schema rigidity | complete column set (§3), decision D-3, plan a real migration framework before any later change to these tables |
| Defaults make a fresh install deny all sensitive data, including for Admin | surprising for demos | explicit documentation; optional seed script (D-10) with inactive defaults |
| Type-based policies shift after a rescan | unintended exposure/denial | column-level policies for critical columns; freshness rule (D-4); warnings |
| An `ALLOW` is the highest-impact record in the system | data exposure | CHECK + service guards, confirmation, history, future maker-checker (D-7) |
| `HASH_MASK` key management (rotation changes all hashes) | consistency | `key_label` reserved in params; rotation policy decided in 4B (D-6) |
| Append-only triggers via DDL events add bootstrap complexity | delivery risk | **mandatory** (D-8): if not workable with `create_all`, stop and report; no silent downgrade |
| Severity-before-priority removes "priority as override" | admins cannot force an ALLOW over an equally specific DENY | by design (R2); exceptions use a more specific scope; UI help text explains it |
| A global `'*'` DENY can be overridden by a more specific explicit ALLOW | an over-broad ALLOW exposes data | ALLOW requires exact role, connection scope, justification, separate audited activation (D-7 maker-checker deferred) |
| v2 code refuses a v3 DB (by design) | rollback friction | documented backup/restore step |
| UI cannot know the user's role | confusing 403 for non-admins | page-level 403 notice; `/api/auth/me` is out of scope (D-9) |

### 11.3 Unresolved decisions (recommendation first)
| ID | Question | Recommendation |
|---|---|---|
*Revision 2 status shown first; "REVISED" marks a change from revision 1.*

| ID | Decision | Status / final resolution |
|---|---|---|
| D-1 | New policies are created **inactive**; activation is a separate, audited step | Retained (supports R3/R6) |
| D-2 | Ranking: location → selector count → exact role → **severity → priority** → protection rank → lowest id; priority never overrides severity | **REVISED** (rev. 1 put priority above severity) |
| D-3 | Nullable `classification` selector in the model now (it counts toward "type/classification selectors") | Confirmed by R2 |
| D-4 | `NON_SENSITIVE` → default ALLOW; sensitive, `REVIEW_REQUIRED`, untagged, unknown, unrecognised or unavailable → DENY (fail closed). Scan-freshness rule deferred | **REVISED** (extra fail-closed rows, §5.4) |
| D-5 | Custom roles out of 4A (needs a non-additive `app_users` rebuild) | Confirmed (R7) |
| D-6 | `CUSTOM_MASK` semantics and HMAC key rotation (`key_label`) | Allow-listed ids only (empty registry in 4A); rotation designed in 4B |
| D-7 | Maker-checker (second Admin approves `ALLOW`)? | Defer; version history + justification now |
| D-8 | Version immutability | **REVISED – hardened:** DB-level append-only triggers are **mandatory**; application-level alone is not acceptable; if triggers cannot be created via `create_all`, report back |
| D-9 | `GET /api/auth/me` | Not in 4A (R7); the UI handles 403 |
| D-10 | Opt-in seed script of default policies | **APPROVED (revised scope).** Manual execution only; every seeded policy inserted **inactive**; idempotent; never overwrites an existing policy or version; **never seeds a raw-access `ALLOW`** (so the previously proposed "Admin ALLOW" default is dropped – only `MASK`/`DENY` defaults, e.g. Support `PARTIAL_MASK`, Analyst `HASH_MASK`, global CVV `DENY`); reports inserted and skipped policies. Built in 4A.7. |
| D-11 | Include the `evaluate` (explain) endpoint? | Yes (P1): it is read-only and makes activation safer |
| D-12 | Unmatched sensitive column: DENY or FULL_MASK? | **DENY** (safest); a configurable `FULL_MASK` default can follow in 4B |

---

## Appendix A – Out-of-scope guard rails for this phase
No masking algorithm, SQL parsing/rewriting, query execution, risk engine, leaderboard or audit viewer; **no custom roles; no `/api/auth/me`; no change to existing user credentials**; the risk score/events are never an input of `evaluate()`; no change to Phase 1–3 behaviour (only additive edits to `models/meta.py`, `models/__init__.py`, `bootstrap.py`, `router.py`, `frontend/src/lib/api.ts`, `lib/scans.ts`, `App.tsx`, `navigation.ts`, plus the two version-assertion test files); no change to `.env`, banking databases, PostgreSQL roles or grants; no automatic migration at API start-up; the metadata migration is executed only by the user running `scripts/init_meta_db.py`.
