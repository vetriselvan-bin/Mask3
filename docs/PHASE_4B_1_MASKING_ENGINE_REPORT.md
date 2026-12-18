# Phase 4B.1 – Core Dynamic Masking Engine

Status: **complete, awaiting review.** Backend-only, pure transformation layer. Phase 4B.2 has **not** been started.

## 1. Architecture and files

The engine turns **one value** into its masked form according to a Phase 4A strategy. It does not query a database, parse
SQL, decide who may see what, expose an API, or log anything. The Phase 4A definitions (names, parameters, ranges,
defaults, applicability, sum limits) are **reused unchanged** from `REGISTRY`; nothing is redefined.

```
PolicyDecision (4A evaluator / risk restriction)          strategy name + params (4A registry)
              │                                                          │
              └──────────►  MaskingEngine.plan(...)  ◄───────────────────┘
                              │  validates with REGISTRY.validate_params (fail closed)
                              │  binds HMAC key for HASH_MASK (keys.py, separate from transforms)
                              ▼
                        MaskingPlan  (immutable)  ──apply(value)──►  MaskResult(value, status, strategy)
                                                          └── pure functions in transform.py
```

New package `backend/app/services/masking/` (the former docstring-only placeholder):

| File | Responsibility |
|---|---|
| `errors.py` | `MaskingError` hierarchy. Fixed-text messages and stable `code`s; constructors accept no text. |
| `keys.py` | `HmacKey` (opaque, derived), `HmacKeyProvider` protocol, `StaticHmacKeyProvider`, `SettingsHmacKeyProvider`. |
| `transform.py` | Pure functions: `full_mask`, `partial_mask`, `email_mask`, `hash_mask`, cluster splitting, placeholder detection. |
| `engine.py` | `MaskingEngine`, `MaskingPlan`, `MaskResult`, `MaskStatus`; value coercion; registry validation; decision handling. |
| `__init__.py` | Public exports. |

Tests created (all in `backend/tests/`): `test_masking_transform.py`, `test_masking_keys.py`, `test_masking_engine.py`,
`test_masking_security.py`.

Modified: only `masking/__init__.py` (replaced the placeholder docstring) and `docs/` (this report). **No existing
production module was changed** – not `policy/*`, `evaluator.py`, `restrict.py`, `core/config.py`, models, API, scripts.
`app.services.policy` does not import `masking` (asserted by a test); `masking` imports only `policy.strategies`,
`policy.types` and, lazily in `SettingsHmacKeyProvider`, `core.config`.

Usage (for the later phases):

```python
engine = MaskingEngine(SettingsHmacKeyProvider())            # key provider is needed only for HASH_MASK
plan = engine.plan_for_decision(decision, detected_type="EMAIL")   # validates once, fails closed
masked = [plan.apply(v).value for v in column_values]         # None -> None; never the raw value
```

## 2. Strategy behaviour (synthetic examples, produced by the engine)

Characters are counted as display clusters (a base character plus its combining marks / emoji joiner sequence) after
NFC normalisation, so a mask never cuts a character in half. Output is always text.

| Strategy | Parameters (4A defaults) | Input → output |
|---|---|---|
| FULL_MASK | `mask_char` `*`, optional `fixed_length` | `Priya Sharma` → `************`; with `fixed_length=8, mask_char=#` → `########` |
| PARTIAL_MASK | `keep_first` 0, `keep_last` 4, `mask_char` | `1234567890123456` → `************3456`; `keep_first=1, keep_last=2` on `Priya Sharma` → `P*********ma`; a value no longer than `keep_first+keep_last` is masked entirely (`abc` → `***`) |
| EMAIL_MASK | `keep_first` 1, `mask_domain` false, `mask_char` | `jane.doe@example.test` → `j*******@example.test`; `keep_first=3, mask_domain=true` → `jan*****@*******.****` (dots kept); a one-character local part is masked entirely; at least one local character is always masked |
| EMAIL_MASK, malformed | – | `not-an-email`, `a@@b`, `@x.test`, `jane@`, `jane doe@x.test` → **fully masked** (`************`), never passed through |
| HASH_MASK | `hex_length` 16 (8–64), `key_label` `default` | `jane.doe@example.test` → `5e1534c104e3dbb9` (with the synthetic test secret); `hex_length=32` → first 32 hex characters |
| CUSTOM_MASK | – | always refused (`CustomMaskUnavailableError`) |

Common rules: `None` → `None` (`NULL_PRESERVED`); `""` → `""` (`EMPTY_PRESERVED`); whitespace-only values are masked like any
text. `int`, finite `float` and finite `Decimal` are masked as their text (output is a string). Everything else
(`bool`, `bytes`, containers, objects, subclasses of the supported types, NaN/Infinity, values over 100,000 characters,
integers beyond Python's digit limit) is refused with `UnsupportedValueError`.

HASH_MASK construction: `subkey = HMAC-SHA256(HMAC_SECRET, "maskx/hash_mask/key/v1/<label>")`;
`output = hex( HMAC-SHA256(subkey, "maskx/hash_mask/v1\0" || UTF-8(NFC(value))) )[:hex_length]`. Deterministic for a given
secret (so masked columns still join), different for another secret, never a plain SHA/MD5 of the value. Lone surrogates
are hashed (with `surrogatepass`) instead of raising an error that would quote them.

Already-masked values: FULL_MASK, PARTIAL_MASK and EMAIL_MASK are fixed points of themselves
(`mask(mask(x)) == mask(x)`, tested over many inputs and parameter sets), and a value made only of mask characters
(`* # X •`) is returned as is (`ALREADY_MASKED`) by PARTIAL_MASK, EMAIL_MASK and HASH_MASK. HASH_MASK output **cannot** be
recognised reliably (a raw 16-digit number is also valid hex), so HASH_MASK is deliberately *not* idempotent and a test
proves a 16-digit input is hashed rather than mistaken for a hash.

## 3. Security considerations

| Requirement | How it is met (and tested) |
|---|---|
| Never modify records / mutate inputs | No I/O at all; strings are immutable; parameters are copied into an immutable plan (`MappingProxyType`); later edits to the caller's dict do not change the plan; decisions are read-only. |
| No logging of values | The package contains no `logging`/`print`; a test captures logs, stdout and stderr across successes and failures and asserts they are empty; a static scan forbids logging, printing, file/network/DB/`os.environ` use, `random`, `time`, `json`, `pickle`, SHA-1/MD5. |
| No leakage in exceptions | Error classes take no text; each has a fixed message and a stable `code`. Errors are raised **outside** `except` blocks, so no original exception survives as `__cause__`/`__context__` (tests assert both are `None`, and that value, parameters and secret are absent from message, `args`, traceback text and `__dict__`). |
| Fail closed | Unknown/mistyped strategy, `CUSTOM_MASK`, registered-but-unimplemented strategy, invalid parameters, free-text/`PARTIAL_MASK` and non-e-mail/`EMAIL_MASK` combinations, missing or short HMAC secret, bad provider, unsupported/oversized value, non-`MASK` decision, and any unexpected internal error → `MaskingError`. |
| No raw-value fallback | Tests make each transform and the HMAC digest raise, return `None`/`""`/bytes/int, and assert a `MaskingFailedError` – never the input, and never a `None` that could be mistaken for a preserved NULL. Fuzz tests (seeded) assert output never equals or contains the input and that kept characters are exactly the configured ones. Malformed e-mails are fully masked. |
| HMAC secret handling | `keys.py` is separate from the transforms. The secret is never used directly (derived, domain-separated sub-key); `HmacKey` has `__slots__`, redacted `repr`/`str`, no pickling/copying/hashing/content comparison, immutable; secret ≥ 32 characters (same threshold as the 4A activation guard, asserted equal), not blank, `str`/`bytes`/`SecretStr` only; unknown key labels refused. Tests assert the secret and derived key never appear in results, plans, engines, providers, repr/str, logs or exceptions. HASH_MASK without a usable key fails when the **plan** is built, before any value is processed – no unkeyed fallback. |
| Unicode / odd types | NFC normalisation; cluster-aware masking (combining marks, emoji ZWJ sequences, skin tones, pathological mark runs capped); lone surrogates tolerated; exact-type coercion so a malicious `__str__`/`__repr__` is never invoked (tested). |
| Decisions | Only `Decision.MASK` with a strategy is executed. `DENY`, `ALLOW` (even with a strategy), a MASK without a strategy, or a non-`PolicyDecision` raise `NotAMaskingDecisionError`; the engine never "masks" an ALLOW or returns data for a DENY. Parameters are re-validated here (defence in depth). |
| CUSTOM_MASK | Refused unconditionally, even for a registry that has an allow-list entry (no implementation exists); a registered strategy without an implementation is refused too. |

## 4. Tests and exact results

New tests: **330**.

| File | Tests | Covers |
|---|---|---|
| `test_masking_transform.py` | 45 | clusters, placeholders, each pure function, unicode, malformed e-mail, HMAC construction vs an independent computation, not a plain hash, NFC, surrogates |
| `test_masking_keys.py` | 37 | accepted/refused secrets, label rules, threshold equals the 4A guard, key opacity (repr, pickle, copy, hash, setattr), providers, unusable/short/missing settings |
| `test_masking_engine.py` | 227 | every strategy and parameter, null/empty/whitespace, numbers, Unicode, invalid parameters (29 cases) with fixed errors, unknown strategies, CUSTOM_MASK, unsupported values, idempotency matrix, decisions, end-to-end with `evaluate` and `most_restrictive`, immutability, registry unchanged |
| `test_masking_security.py` | 21 | no logs/prints, static import/IO guard, no leakage in errors, no raw fallback (failing transforms/digests), fuzz properties, secret never surfaces, no unkeyed fallback |

All test values are synthetic (`jane.doe@example.test`, `1234567890123456`, fixed fake secrets). Tests use no database,
network, PostgreSQL, banking data or real `.env` (`Settings(_env_file=None)` is used wherever settings are built).

Exact results (run in `backend/`, Python from `.venv`):

* `pytest tests/test_masking_*.py` → **330 passed** (45 + 37 + 227 + 21).
* Masking + Phase 4A policy regression files (`test_policy_strategies`, `test_policy_evaluator`, `test_policy_restrict`,
  `test_policy_types`) → **1073 passed**.

## 5. Full backend regression

`python -m pytest -p no:warnings` → **2638 passed, 4 skipped** in 111 s (0 failed). Baseline before this phase:
2308 passed, 4 skipped; 2308 + 330 = 2638, so no existing test changed or was lost.

## 6. Protected resources

Not touched in this phase: banking databases, the metadata database, `.env`, PostgreSQL (no connection was made),
credentials, grants, roles, Docker configuration and the frontend. Only `backend/app/services/masking/*`,
`backend/tests/test_masking_*.py` and this report were created or changed (verified by listing every file modified since
the phase began).

* Banking SQLite (`data/saffron_bank.db` and the `Dataset/.../saffron_bank.db` copy): SHA-256
  `8E7434D09B2CAFB974499FA64121AD1BD6B6EE5000D587A6EA8CF488AFA68DCE`, modified 10:24:18 AM on 13 Dec – unchanged.
* `.env`: last modified 03:09:56 PM on 13 Dec – unchanged; its contents were not read or printed.
* `data/maskx_meta.db`: last modified 10:59:05 PM on 13 Dec (SHA-256
  `3673EDBC392EA2838E8B1BF390927385D26360BC159A592884AEB349FE317142`). **Note:** this differs from the hash recorded at the end
  of Phase 4A.6 (`484764B3…`) because the metadata database was migrated to schema v3 after that phase (a backup,
  `maskx_meta_backup_before_v3_20261213_222354.db`, sits next to it). That change pre-dates this phase by about 14 hours;
  nothing in 4B.1 opened or wrote it (the engine has no database access, and the tests build their own settings).
  I recorded the hash above as the new baseline.
* The frontend was not modified.

## 7. Known limitations and remaining risks

1. **Not wired to anything yet.** There is no SQL execution, query rewriting, row handling or API; those are later phases.
   Nothing yet guarantees that every sensitive column is routed through the engine.
2. **Length leakage.** FULL_MASK (without `fixed_length`), PARTIAL_MASK and EMAIL_MASK reveal the value's length and the
   position of kept characters, as the configured strategies imply. Use `fixed_length` where length is sensitive.
3. **PARTIAL_MASK shows what the policy asks for.** A value only slightly longer than `keep_first + keep_last` reveals most
   of itself (a 5-character value with `keep_last=4` shows 4 characters). Values at or below the limit are fully masked.
4. **HASH_MASK on low-entropy values** (e.g. 10-digit phone numbers) can be brute-forced by anyone who holds the HMAC
   secret, and equal inputs give equal outputs by design (a join/frequency signal). Truncating to a short `hex_length`
   creates collisions. No key rotation yet: only the label `default` exists (as in 4A). Treat `HMAC_SECRET` as a production
   secret; its value is never logged or returned by this code.
5. **Not idempotent for HASH_MASK**, and a *partially* masked value is only recognised as masked when it reproduces under
   the same strategy and parameters (otherwise it is masked again, which is safe but not "no-op").
6. **Cluster segmentation is an approximation** of Unicode UAX #29 (no regional-indicator flags, Hangul jamo or Indic
   conjunct rules); worst case a mask boundary falls inside a visually composed character, never causing a leak of more than
   the configured number of clusters.
7. **Numbers become text.** Masked integers/decimals are returned as strings; the later SQL layer must handle column types.
8. **Values over 100,000 characters are refused** (fail closed) rather than masked; span-level masking inside free text is
   not implemented (design item of a later phase).
9. **Python strings cannot be wiped from memory** and the derived key lives for the life of the plan/provider; this is
   inherent to the runtime and acceptable only for a server-side process boundary.
10. **Settings parsing.** `SettingsHmacKeyProvider()` without an argument uses the process settings, which `pydantic-settings`
    loads from the environment and the project `.env` – the same mechanism the rest of the app uses. Tests avoid it.

## 8. Phase boundary

Phase 4B.2 has **not** been started. No SQL execution, API endpoint, frontend change, schema change or migration was
added, and no database was opened.
