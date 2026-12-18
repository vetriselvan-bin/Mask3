# Phase 4B.2 – Policy Integration Service

Status: **complete – awaiting review.** Phase 4B.3 has **not** been started.

## 1. Architecture and data flow

New module: `backend/app/services/masking/policy_integration.py` (the only new production file).

```
CurrentUser (server-derived)   ColumnContext                 Restriction (server-made risk floor)
        │                           │                                   │
        ▼ exact type, known role    ▼                                   ▼
 PolicyMaskingService.resolve / resolve_many
        │
        ├─ load_active_rules():  store.query_policies({"is_active": True}, page=1, page_size=MAX_POLICIES+1)
        │        └─ policy_to_view(row).to_rule()  → tuple[PolicyRule]      (ONE read, rolled back, closed)
        ├─ evaluate(role, column, rules)             → PolicyDecision        (Phase 4A evaluator, unchanged)
        ├─ most_restrictive(decision, risk)          → RestrictedDecision    (Phase 4A restrict, unchanged)
        └─ final MASK only → MaskingEngine.plan_for_decision(final, detected_type=column.detected_type)
                                                      → MaskingResolution (frozen; plan only for MASK)
```

* `resolve(principal, *, connection_name, schema_name, table_name, column_name, detected_type, classification, risk)` – one column.
* `resolve_many(principal, columns, *, risk)` – many columns, policies loaded **once** (no N+1), results in input order.
* `MaskingResolution` (frozen dataclass): `decision` (final `PolicyDecision`), `plan` (`MaskingPlan | None`), `reason`
  (`ResolutionReason`), `column`, `role`, `policy_decision` (evaluator output before risk), `restriction`
  (`RestrictionReason`), `tightened`, `risk_reason_code`. Its constructor enforces **plan present ⇔ final decision is MASK**
  and that the plan's strategy equals the decision's strategy. It has no field that can hold a data value, secret or user name.
* `ResolutionReason`: `POLICY_DECISION`, `PRINCIPAL_INVALID_DENY`, `POLICY_STORE_UNAVAILABLE_DENY`, `POLICY_SET_INVALID_DENY`,
  `POLICY_SET_INCOMPLETE_DENY`, `RISK_RESTRICTION_INVALID_DENY`, `MASKING_KEY_UNAVAILABLE_DENY`, `MASKING_PLAN_FAILED_DENY`,
  `INTERNAL_ERROR_DENY`.
* The module is **not** re-exported from `app.services.masking/__init__.py`, so importing the engine does not pull in the metadata
  store, SQLAlchemy models or `app.core.security`. Consumers import `app.services.masking.policy_integration`.

## 2. Exact interfaces reused

| Reused | From | How |
|---|---|---|
| `store.query_policies(session, filters, *, page, page_size)` | `policy/store.py` | `{"is_active": True}`, page 1 |
| `policy_to_view(row)` → `PolicyView.to_rule()` | `policy/serialization.py` | the existing row→rule conversion |
| `evaluate(role, column, rules)`, `KNOWN_ROLES` | `policy/evaluator.py` | unchanged; never raises |
| `most_restrictive(decision, floor)`, `Restriction`, `RestrictionReason` | `policy/restrict.py` | unchanged; `risk` passed straight through |
| `ColumnContext`, `PolicyRule`, `PolicyDecision`, `Decision`, `DecisionSource`, `ReasonCode` | `policy/types.py` | the evaluator's own context/types |
| `MAX_POLICIES` | `policy/service.py` | store capacity limit |
| `CurrentUser` | `core/security.py` | the principal the auth dependency builds from the verified token + `app_users` row |
| `MaskingEngine.plan_for_decision`, `MaskingPlan`, `MaskingError`, `MaskingKeyError` | `masking/` (4B.1) | unchanged |

No second evaluator, registry or conversion layer was written. `tests` assert the module's `evaluate`, `most_restrictive`,
`policy_to_view`, `store`, `KNOWN_ROLES`, `CurrentUser` and `MaskingEngine` are the very same objects as the originals.

## 3. Active-policy loading and consistency guarantees

* **One SELECT of active rows** (plus the count the store always runs, also filtered to `is_active`). Version history
  (`masking_policy_versions`) is never queried (asserted by capturing every SQL statement).
* **Complete, not paged.** `page_size = MAX_POLICIES + 1`. `PolicyService.list_policies` pages through separate sessions (not a
  consistent snapshot) and cannot filter on NULL scope, so it is deliberately *not* used; `store.query_policies` is.
  - More rows than `MAX_POLICIES` → set refused (`POLICY_SET_INCOMPLETE_DENY`), never truncated.
  - `total != len(rows)` (a concurrent activation between the two statements) → one retry (`LOAD_ATTEMPTS = 2`), then refused.
* **No silent skipping.** If any active row cannot be converted (corrupt params JSON, unknown decision, …) or ids repeat, the
  whole set is refused (`POLICY_SET_INVALID_DENY`). A row that converts but is *invalid as a policy* (MASK without strategy, ALLOW
  without justification, bad parameters, CUSTOM_MASK, …) is handed to the evaluator, which denies exactly the columns it applies to.
* **Read only.** A session that is rolled back and closed in `finally`; nothing is created, mutated or committed
  (a test makes `Session.commit` raise; the metadata file's SHA-256 is unchanged by resolving).
* **Deterministic.** Selection is the evaluator's total order; reversing the load order gives identical results (tested).
* **Always fresh.** Policies are re-read on every call; a deactivation takes effect on the next call. No cache.
* **No target databases.** The module can only reach the metadata session it is given (a test spies the sqlite connect hook and
  sees only the metadata file).

The interfaces were sufficient; no unsafe workaround was needed and the "stop and document" condition did not arise.

## 4. RBAC and fail-closed behaviour

Role source: only a `CurrentUser` of **exactly** that type (look-alikes, subclasses, dicts, strings, `None` → DENY) with a
non-blank `username` and a `role` in `KNOWN_ROLES` (Admin / Support / Analyst; case-sensitive; `*` is not a role). This is
decided **before** the store is touched. There is no branch on a role anywhere: Admin gets raw access only from an explicit ALLOW.
`resolve` has no `role`, `username`, `actor` or `risk_score` parameter (tested).

| Condition | Outcome |
|---|---|
| Missing / unauthenticated principal, unknown role | DENY `PRINCIPAL_INVALID_DENY` |
| Sensitive column, no matching policy | DENY (`NO_POLICY_DENY`) |
| Non-sensitive column, no matching policy | ALLOW (`NON_SENSITIVE_DEFAULT_ALLOW`) |
| Classification missing / `UNAVAILABLE` / unknown | DENY (evaluator codes) |
| Applicable invalid or contradictory active policy | DENY (evaluator `ERROR` source) / stricter policy wins |
| Unreadable active policy / incomplete set | DENY for everything (`POLICY_SET_*_DENY`) |
| Store failure (connection, query, missing table) | DENY `POLICY_STORE_UNAVAILABLE_DENY`; driver text discarded |
| Missing / malformed risk restriction | DENY `RISK_RESTRICTION_INVALID_DENY` (a policy DENY stays a plain policy DENY) |
| Masking plan cannot be built (engine error, no HMAC key, CUSTOM_MASK, strategy not suited to column) | DENY `MASKING_*_DENY` |
| Any unexpected exception | DENY `INTERNAL_ERROR_DENY` |

`resolve` / `resolve_many` never raise (apart from interpreter-level interrupts); error text is never carried into a result or log.
One fixed-text `WARNING` (`maskx.masking.integration`) is logged when the policies cannot be loaded: it contains only the failure code.

## 5. Risk restriction integration

`risk` is a **required** keyword argument of type `Restriction`, passed unchanged to `most_restrictive()`. The service does not
compute scores, read risk events or risk policies, or accept a score. `None` ("no information") is DENY per 4A semantics – a
caller with nothing to add passes `Restriction(Decision.ALLOW)`. Verified matrix (policy × floor): ALLOW→MASK(FULL_MASK/HASH_MASK)/DENY;
MASK→strengthened or DENY, never weaker; DENY never changes; an ALLOW floor never loosens anything, including default DENY.
A floor-induced MASK that cannot be planned (e.g. HASH_MASK floor without a key) becomes DENY.
`resolve_many` applies one floor to all columns of the call.

## 6. Test coverage and exact results

New: `backend/tests/test_masking_policy_integration.py` – **126 tests, 126 passed** (synthetic data; disposable schema-v3
metadata databases under `tmp_path`; policies created through the real `PolicyService`, corrupt rows inserted with CHECK
constraints disabled for that insert only). Coverage: Admin/Support/Analyst × ALLOW/MASK/DENY; sensitive and non-sensitive
no-match; missing/unavailable/unknown classification; multiple active policies and precedence; deterministic load order;
inactive ignored and live (de)activation; invalid, contradictory and unreadable active policies; store failures, completeness
limit, count mismatch with retry, duplicate ids, session rollback/close; 14 forged/missing principals; the full risk matrix and 20
malformed-risk cases; plans only for MASK (engine spy); HASH_MASK with/without/failing key; CUSTOM_MASK; strategy/column mismatch;
engine errors; read-only SQL (no writes, no version table, no commit, hash unchanged); one load for 60 columns; no leakage
(names, justification, user name, HMAC secret, driver text) in results/logs; immutability; static import/pattern scans.

Sanity-checked by mutation: removing the `is_active` filter, ignoring the risk floor, accepting any principal type, and dropping the
count check each make tests fail.

Existing 4B.1 test change (deliberate): `test_masking_security.py`'s two package scans (no logging/IO/DB; imports only policy
types/strategies) previously globbed every file in the package. They now cover every file **except** `policy_integration.py`
(the one module that must talk to the policy store), which has its own stricter scans in the new test file. The engine files keep
exactly the same guarantees; a new test also asserts they never reference the integration module.

## 7. Full backend regression

`.venv\Scripts\python.exe -m pytest tests` → **2764 passed, 4 skipped** (baseline 2638 passed + 126 new, same 4 skips). No Phase 4A
or 4B.1 test failed.

## 8. Files created and modified

Created
* `backend/app/services/masking/policy_integration.py`
* `backend/tests/test_masking_policy_integration.py`
* `docs/PHASE_4B_2_POLICY_INTEGRATION_REPORT.md`

Modified
* `backend/tests/test_masking_security.py` (the two package scans scoped to the pure engine files, as described in §6)

Not modified: evaluator, restrict, store, service, serialization, strategies, schema, masking engine/keys/transform/errors/`__init__`.

## 9. Protected-resource verification

* `data/saffron_bank.db` and `Dataset/.../saffron_bank.db` SHA-256 `8E7434D0…A68DCE` – unchanged (mtime 12-13 10:24:18 AM).
* `data/maskx_meta.db` SHA-256 `3673EDBC…317142` – unchanged (mtime 12-13 10:59:05 PM); migrations not run; schema untouched.
* `.env` – not read, mtime unchanged (12-13 03:09:56 PM). No credentials, roles, grants or Docker files touched.
* Frontend untouched; no API endpoints added; no dependencies added; no SQL parsing/execution; no PostgreSQL/SQLite target connections.
* Files modified during the phase: only those listed in §8.

## 10. Known limitations

* The principal is trusted by **type**: `CurrentUser` is a plain frozen dataclass, so server code that constructs one by hand would
  be believed. The guarantee is that this module accepts nothing else and that the auth dependency is the only intended constructor.
* The role is not re-read from `app_users` here (it comes from the request's principal, which the dependency read from that table).
* One corrupt/unreadable active row denies **all** columns until fixed (deliberate: no skipping). The DB CHECK constraints make this
  practically unreachable.
* The complete-set guarantee relies on one SELECT being atomic per statement (SQLite) plus the count-equals-rows check with one retry;
  a store that is concurrently changing faster than that fails closed rather than retrying forever.
* More than `MAX_POLICIES` (5000) active policies is refused, which cannot occur through `PolicyService` (it enforces the same cap).
* A masking plan is validated against the column's scanner `detected_type`: a strategy that does not suit it (e.g. EMAIL_MASK on a
  non-EMAIL column when the policy has no `detected_type` selector, PARTIAL_MASK on FREE_TEXT) is DENY by design.
* `resolve_many` applies one risk floor to all columns; per-column floors need separate calls.
* Where the principal's classification/detected type comes from (column tags) is the caller's job; this service only labels what it is given.

## 11. Phase 4B.3

**Phase 4B.3 has NOT been started.** Work stops here pending review and approval.
