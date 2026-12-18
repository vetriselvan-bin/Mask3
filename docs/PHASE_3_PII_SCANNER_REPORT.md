# Phase 3 – Automated PII Scanner

Status: implemented and tested, awaiting review. No dynamic masking, query rewriting, SQL execution policy, risk
engine or leaderboard was added (those are later phases).

## 1. Architecture

```
React PII Scanner page ──► /api/scans, /api/sensitive-columns  (FastAPI, JWT, Admin for scan start + column results)
                                   │  BackgroundTasks (202 Accepted, then the scan runs)
                                   ▼
                  app/services/scanner/service.py   run_scan_job()  – never raises, sanitised failure summary
                                   │
        ┌──────────────────────────┴───────────────────────────┐
        ▼                                                      ▼
 engine.py  scan_schema()                               store.py  (metadata DB only)
   name_rules.py  column-name evidence                    scan_runs   – one row per scan
   validators.py  bounded value validation                column_tags – per-scan results, one *active* row/column
   freetext.py    aggregate counts for free text / JSON
        │
        ▼
 Phase 2D connector (get_all_schemas / sample_rows)  – the ONLY path to the banking databases
```

Everything is built on the existing layers: the Phase 2D `DatabaseConnector` (no new connection code), the Phase 2C
metadata database, the Phase 2E JWT/RBAC dependencies, the Phase 2E error envelope and `no-store` headers, and the
existing React pages / API client / design system.

## 2. Detection approach

Evidence is gathered per column from independent sources and combined (never double-counted):

1. **Column name** – anchored rules over a normalised name (case, `_`/`-`, camelCase, common abbreviations such as
   `dob`, `acct_no`, `mob`, `pin`). Each rule has a strength (0.5–0.92).
2. **Data type** – a *gate only*: an incompatible type halves name evidence. It is never sufficient by itself, so
   no numeric column is flagged merely for being numeric.
3. **Sample values** – a bounded sample is validated by type-specific checkers: e-mail, Indian mobile (6–9 prefix),
   Aadhaar (12 digits, Verhoeff checksum, spaced/hyphenated forms, partially masked forms), PAN pattern, US SSN,
   IFSC, PIN code, payment card (Luhn), bank account (context required), passport, CVV (field + context only),
   date of birth, person name, address.
4. **Context** – organisation context (branch/bank/office/merchant…) downgrades personal-contact types;
   identifier-lookalike names (`rrn`, `txn_id`, `ref`, `utr`, `ticket`, `kyc`…) suppress value-only promotion to
   Aadhaar/card/account/SSN/passport/PIN/CVV/mobile/phone; a name contradicted by the sample lowers name evidence.
5. **Foreign-key pass** – a column that references a column already classified as sensitive receives a modest
   second-pass evidence (0.6).
6. **Free text and JSON** (`ticket_text`, `notes`, `remarks`, `extra_info`, `narration`, `counterparty`, `kyc_meta`)
   – always `REVIEW_REQUIRED` candidates. Only *aggregate row counts* of embedded patterns and JSON key *type
   labels* are produced; original text, keys and values are never returned, stored or logged.

Detected types: PII – `PERSON_NAME, EMAIL, MOBILE_NUMBER, PHONE_NUMBER, AADHAAR, PAN, SSN, DATE_OF_BIRTH, ADDRESS,
PINCODE, PASSPORT`; financial – `BANK_ACCOUNT_NUMBER, IFSC, CARD_NUMBER, CVV, TRANSACTION_REFERENCE, BANK_BALANCE,
CREDIT_LIMIT, INCOME, LOAN_AMOUNT, FINANCIAL_INFORMATION`; plus `FREE_TEXT` (candidate marker) and `NONE`.

## 3. Confidence calculation

Evidence items `e_i ∈ [0,1]` are combined with a noisy-OR, `p = 1 − Π(1 − e_i)`:

- **One source** yields exactly its own strength (`p = e`): a name alone scores its rule strength, never more.
- **Two or more real sources** yield *more* than the strongest of them, e.g. `1 − (1 − 0.7)(1 − 0.6) = 0.88 > 0.7`,
  but `p` stays below 1 unless a source is itself 1. The operation is commutative and associative, and a zero
  source changes nothing. Nothing is counted twice (one name rule and one value validation per candidate type).
- The independence assumption is a simplification (name and values are correlated), so the score is a ranking
  *heuristic*, not a calibrated probability.

Inputs:

- Name evidence = rule strength (0.5–0.92); halved on an incompatible declared data type.
- **Contradiction:** if the column name implies a checkable type (e-mail, mobile, phone, Aadhaar, PAN, SSN, IFSC, PIN,
  card, passport, account) but fewer than **20 %** of at least **3** non-empty sampled values fit that type at all,
  the name evidence is multiplied by `1 − 0.4 × sample_factor(n)`: 0.60 for ≥20 values, 0.62 for 10–19, 0.66 for 5–9,
  0.72 for 3–4 (no reduction with fewer than 3 values, or when exactly 20 % or more fit). Date of birth, name and
  address columns are deliberately **not** contradiction-checked because their value formats are too varied.
- Value evidence = type strength × sample-size factor × match support. Strong checksummed types (PAN, e-mail,
  Aadhaar, card) carry high strength; weak ones (PIN, name, DOB, CVV, phone) are deliberately low. Weakly-graded
  matches weigh 0.6, partially masked values 0.5; below 50 % support there is no value evidence.
- Sample-size factor by non-empty values: ≥20 → 1.0, 10–19 → 0.95, 5–9 → 0.85, 3–4 → 0.7, 2 → 0.55, 1 → 0.4.
- `confidence_score = to_score(p)`: round **half up**, clamped to 0–99 (never certainty). Python's built-in
  `round()` (banker's rounding) is deliberately not used because it makes band edges depend on parity (69.5 → 70 but
  68.5 → 68). Every threshold compares this integer, never the raw probability.

`confidence_level` describes how sure the scanner is about the detected *type*; `classification` is the action
(see §4). They can legitimately differ: all-masked Aadhaar values can be `HIGH` confidence and `REVIEW_REQUIRED`.

| Level | Score |
|---|---|
| HIGH | 90–99 |
| MEDIUM | 70–89 |
| LOW | 40–69 |
| below 40 | not sensitive (`NON_SENSITIVE`, type `NONE`) |

## 4. Classification rules

Precedence (first match wins; a confirmed class is always the **last** resort):

| # | Condition | Result |
|---|---|---|
| 0 | best score < 40 | `NON_SENSITIVE`, type `NONE` |
| 1 | free text / JSON candidate | `REVIEW_REQUIRED` at **any** score |
| 2 | score 40–69 | `REVIEW_REQUIRED` |
| 3 | organisation reference data (branch/bank/office/merchant context) and type is address, phone, mobile, e-mail, PIN or IFSC | `REVIEW_REQUIRED` at any score |
| 4 | Aadhaar / card values nearly all masked (< 10 % unmasked, ≥ 50 % masked) | `REVIEW_REQUIRED` at any score |
| 5 | personal-identifier type, score ≥ 70 | `PII_HIGH` |
| 6 | financial type, score ≥ 70 | `FINANCIAL_CONFIDENTIAL` |

The foreign-key second pass can only turn a `NON_SENSITIVE` column into `REVIEW_REQUIRED`; it never confirms a
class. Identifier look-alike names (`rrn`, `txn_id`, `ref`…) never let digit-shaped values become Aadhaar, card,
account, SSN, passport, PIN, CVV, mobile or phone (they stay `TRANSACTION_REFERENCE`). When several types compete,
the highest score wins; equal scores resolve to the type name that sorts last, so results are deterministic.

`sensitive_columns_found` counts every column that is not `NON_SENSITIVE` (including `REVIEW_REQUIRED`), so
`high + medium + low == sensitive_columns_found`; `review_required_count` is a subset of it.

## 5. Metadata database changes

Schema version **1 → 2**, additive and idempotent (`CURRENT_SCHEMA_VERSION = 2`; no existing table is altered,
recreated or dropped). A version-1 `data/maskx_meta.db` is upgraded by re-running `scripts/init_meta_db.py`
(**manual step**; the real metadata file was not touched while developing this phase).

`scan_runs` – `scan_id` (PK, UUID text), `connection_name` (FK → `db_connections.name`, RESTRICT), `database_type`,
`schema_name`, `status` (`running|completed|failed`), `started_by`, `sample_size`, timestamps, table/column/finding
counters, `error_summary`. CHECK constraints: status/type domains, sample size 1–500, counters ≥ 0,
`completed_at` consistency, failed ⇒ error summary. Indexes: `(connection_name, started_at)`, `status`, and a
partial unique index `uq_scan_runs_one_running` (one running scan per connection).

Stale-scan rule: a `running` scan is marked failed only when it is older than 30 minutes **and no job of this server
process is executing it** (an in-process registry set by `run_scan_job`). A genuinely active scan that simply takes
longer than 30 minutes is therefore never failed or replaced; a scan orphaned by a restart is recovered after 30
minutes. A late `complete_scan` for a run that was failed by someone else changes nothing.

`column_tags` – one row per scan per column: `connection_name`, `schema_name`, `table_name`, `column_name`,
`detected_type`, `classification`, `confidence_score`, `confidence_level`, `detection_reasons` (JSON text, validated
by `json_valid`), `scan_id` (FK → `scan_runs`), `is_active`, timestamps. `UNIQUE(scan_id, schema, table, column)`,
partial unique index `uq_column_tags_active_column` (`WHERE is_active = 1`) so there is never more than one active
classification per column, score/level consistency CHECK, and lookup indexes.

Persistence rules: `complete_scan` retires the previous active rows for that connection+schema, inserts the new rows
and marks the run completed in **one transaction**; history is preserved (old rows stay, `is_active = 0`).
`fail_scan` records a sanitised error and leaves the previous active results untouched, so a failed scan can never
appear as a completed one. No credentials are stored.

## 6. API

All routes: `/api`, bearer JWT, `Cache-Control: no-store`, standard error envelope, strict input validation.

| Method / path | Who | Notes |
|---|---|---|
| `POST /api/scans/{connection_name}` | **Admin** | Body `{sample_size?: 1–500 (default 100), schema_name?}`, `extra=forbid`. `202` + scan run; `409 scan_in_progress` if one is running; `404` unknown/inactive connection |
| `GET /api/scans` | any authenticated user | Filters `connection`, `status`; `page`, `page_size ≤ 200` |
| `GET /api/scans/{scan_id}` | any authenticated user | Status and counters (used for progress polling) |
| `GET /api/scans/{scan_id}/results` | **Admin** | Filters `table`, `detected_type`, `classification`, `confidence_level`; paginated |
| `GET /api/sensitive-columns` | **Admin** | Active classifications; filters `connection`, `schema`, `table`, `detected_type`, `classification`, `confidence_level`; paginated |

Column-level results are Admin-only for the same reason the schema endpoint is. Responses contain coordinates,
type, classification, score, level and reasons – never sampled values, URLs, credentials or paths.

## 7. Security safeguards

- Banking databases are only reached through the Phase 2D connector: SQLite read-only (`mode=ro`), PostgreSQL as
  `maskx_reader`. No role, grant or schema change. Nothing is ever written to a banking database.
- Sampling is bounded (default 100, hard max 500, validated in API, engine and store), column-restricted, ordered
  by primary key, never loads a whole table, and accepts no user SQL. BINARY columns are skipped.
- Sample values live only in memory inside the engine; they are not in responses, DB rows, logs, exceptions or
  audit text. `detection_reasons` are fixed phrases plus aggregate counts. Free-text analysis returns counts only.
- Failures are logged by exception *type name* only; the stored `error_summary` is a fixed category message.
- Only Admins can start a scan; unauthenticated and non-admin calls are rejected before any database access.
- Scans run only against registered, active connections chosen by name.

## 8. Tests

| Suite | Result |
|---|---|
| Backend (`pytest`, full) | **771 passed, 4 skipped** (skips = opt-in PostgreSQL integration; 4 pre-existing warnings: Starlette/httpx deprecation, JWT key length in test tokens). 655 of these were present before the review; `test_pii_scanner_review.py` adds 116 |
| PG integration (`MASKX_RUN_PG_INTEGRATION=1`) | 4/4 passed in this phase's file |
| Frontend (`npm test`) | 30 passed (2 files, 15 for the scanner page) |
| `npm run lint` (oxlint), `tsc -b`, `npm run build` | clean / success |

New backend files: `test_pii_detection.py` (validators, false positives, partial Aadhaar masking, `col_7`, `rrn`,
empty/small tables, sampling limits, no value leakage), `test_pii_scan_store.py` (persistence, repeated scans,
history, failed scans, constraints), `test_pii_scan_api.py` (admin-only, unauthenticated, validation, pagination,
filtering, no raw values in responses or logs), `test_pii_scan_integration.py` (real SQLite dataset; PG opt-in).
Unit tests use synthetic values; metadata writes use temp databases only.

## 9. Actual scan results (executed, read-only, scratch metadata DB)

Run with `scripts/run_pii_scan.py` and over HTTP against a scratch server with a scratch metadata database. The
SQLite and PostgreSQL results are **identical**:

| Tables | Columns | Detected (non-`NON_SENSITIVE`) | HIGH | MEDIUM | LOW | of which REVIEW_REQUIRED |
|---|---|---|---|---|---|---|
| 9 | 120 | 48 | 21 | 25 | 2 | 14 |

Highlights: `loan_applications.col_7` → `PAN` (79, MEDIUM, `PII_HIGH`); `kyc_records.aadhaar_no` → `AADHAAR` (97);
`ssn` → `SSN` (98); `transactions.rrn` → `TRANSACTION_REFERENCE` (82, financial) and `txn_id` →
`TRANSACTION_REFERENCE` (55, review) – **neither is classified as Aadhaar or card**; branch contact data and IFSC →
`REVIEW_REQUIRED`; `kyc_meta`, `notes`, `ticket_text`, `remarks`, `extra_info`, `narration`, `counterparty` →
`FREE_TEXT`, `REVIEW_REQUIRED`; `amount_inr` → `FINANCIAL_INFORMATION` 50 (review); `credit_score` →
`FINANCIAL_INFORMATION` 70.
The HTTP run through the live server (202, then polling to `completed`) returned the same counts; the filter
`classification=PII_HIGH` returned 18 results and `/api/sensitive-columns` 48 active rows.

## 10. Known limitations

- Only the first *N* rows by primary key are sampled; rare values deeper in a table can be missed.
- Free text is a candidate flag only; no semantic PII/NER analysis and no span extraction.
- Person/employer names and cities are not inferred from values alone (weak signal); gender, occupation and city
  are not flagged.
- The dataset's Aadhaar numbers only partly satisfy the Verhoeff checksum, so confidence is driven by name + format.
- Pre-masked Aadhaar values are recognised as partially masked and weighted less; fully masked columns need review.
- One schema per scan (`schema_name` defaults to `main` / `public`); max 500 tables per scan.
- `REVIEW_REQUIRED` includes organisation data (branch contacts/IFSC) that needs a human decision.
- Scans are in-process background tasks: a server restart mid-scan leaves a `running` row (blocking new scans of
  that connection with 409) until it is marked failed after 30 minutes. The "alive" registry is per process, so a
  scan owned by a *different* process that runs longer than 30 minutes cannot be told apart from a dead one.
- The noisy-OR score assumes independent evidence and is a heuristic ranking, not a calibrated probability.
- Mixed-content columns (e.g. e-mails and mobile numbers in one `contact` column) receive a single best type.
- A column named like a date of birth keeps its name-based confidence even if its values are unparsable
  (date formats vary too much to contradict the name safely); name, address and date values are weak evidence.
- Identifier look-alike suppression does not cover PAN and e-mail: a column named `rrn` or `ref_no` that really
  holds PAN- or e-mail-shaped values is classified as PAN / e-mail (the patterns are specific enough to trust).
- A 16-digit, Luhn-valid, issuer-prefixed value under a generic name (e.g. `serial_no`) is treated as a card number.

## 12. Review hardening (post-implementation)

A review of confidence, classification, uniqueness, stale-scan handling and detection quality produced these
corrections (all with regression tests in `backend/tests/test_pii_scanner_review.py`):

1. **Stale scans (bug fixed):** the 30-minute rule used `started_at` only, so a scan that was still working could be
   marked failed by the next scan request, which then started a second scan and discarded the first one's results.
   Now stale means "older than 30 minutes and not executing in this process".
2. **Non-finite numbers (bug fixed):** a NaN/Infinity `float8` or `numeric` value (possible in PostgreSQL) made
   `to_text` raise and failed the whole scan. They are now treated as "no value".
3. **Score rounding (inconsistency fixed):** band edges used banker's rounding and a mix of raw and rounded
   comparisons. A single half-up `to_score()` is now used everywhere.
4. **Contradiction cliff (weakness fixed):** a contradicted name had no penalty with fewer than 5 values and the full
   penalty from 5; the penalty is now scaled by the sample-size factor starting at 3 values.
5. Documentation corrected (noisy-OR properties, rounding, contradiction scope, precedence table, stale rule).

Verified without needing a change: the noisy-OR implementation, the partial unique index scope
(`connection_name, schema_name, table_name, column_name` `WHERE is_active = 1`), the atomic complete/fail
transitions, the classification precedence, and SQLite/PostgreSQL parity (all 120 columns identical in type,
classification and score).

## 11. Manual steps

1. Upgrade the metadata DB: `backend\.venv\Scripts\python scripts\init_meta_db.py` (adds the two tables).
2. Issue a token with `scripts/issue_access_token.py`, open the PII Scanner page, choose a connection, Start Scan.
