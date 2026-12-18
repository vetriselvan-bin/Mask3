# MASKX Architecture (Phase 1 baseline)

Phase 1 only builds the skeleton. Everything under "Planned" is a design constraint for later phases and is **not implemented**.

## Components

```
Browser (React + Vite)  --/api-->  FastAPI backend  --->  MASKX metadata DB   (SQLite: data/maskx_meta.db)
                                         |
                                         +--(read-only)-->  Banking DB #1  SQLite   (saffron_bank.db, mode=ro)
                                         +--(read-only)-->  Banking DB #2  PostgreSQL (dedicated read-only role)
```

- The frontend never receives a database URL, password or secret. In development, Vite proxies `/api` to the backend.
- The metadata database holds MASKX's own state (users, credentials, policies, tags, audit, risk). It is a separate file and is never the banking database (the config rejects `META_DB_PATH == SQLITE_TARGET_PATH`).
- The target databases are opened read-only. SQLite uses `mode=ro` plus `PRAGMA query_only`. PostgreSQL sessions set `default_transaction_read_only=on`.

## Backend layout (`backend/app`)

| Package | Purpose |
|---|---|
| `core/` | Settings (env-only), safe logging, DB engine/session factories, global error handling |
| `api/` | HTTP routers (only `/api/health` in Phase 1) |
| `middleware/` | Request-ID, safe access log, security headers |
| `models/`, `schemas/` | Metadata ORM models and Pydantic schemas (empty placeholders) |
| `services/scanner` | PII scanner (planned) |
| `services/masking` | Dynamic masking engine (planned) |
| `services/risk` | Zero-trust risk engine (planned) |
| `services/database` | SQLite + PostgreSQL target abstraction (Phase 2) |

## Planned design constraints (from the Phase 0 findings)

### Scanner
- Signals: column name, regex, value profile, contextual validation (for example Luhn for cards).
- Must detect PAN in `loan_applications.col_7` from values, since the column name is meaningless.
- Must normalise multiple formats of mobile, card, Aadhaar and SSN before testing.
- Must not tag `transactions.rrn` (12 digits) or `txn_id` / `account_no` as Aadhaar or card.
- Must recognise Aadhaar values that are already partially masked (about a third of `kyc_records.aadhaar_no`).

### Free-text PII (span-level)
Columns: `ticket_text`, `notes`, `remarks`, `extra_info`, `kyc_meta`, `narration`, `counterparty`.
Detection returns spans (start, end, entity type). Masking replaces only those spans; the rest of the text stays readable. `kyc_meta` is JSON, so detection should work on string values inside the JSON structure and keep the JSON valid.

### Authentication and RBAC
- `Dataset/.../data/users.csv` is seed data for usernames and roles only. It has no credentials.
- Credentials live in the metadata DB with bcrypt hashes. JWT is issued by the backend. RBAC is enforced server-side on every route and query.

### Masking engine
- Role to action mapping: redaction, partial masking, keyed hashing.
- Idempotent: never re-mask an already-masked value.
- Keyed hashing uses HMAC-SHA256 with `HMAC_SECRET` so hashes are deterministic but not reversible without the key.
- Original banking data is never modified. Masking is applied to result sets (and/or validated rewritten queries using SQLGlot).

### Zero-trust engine
User activity monitoring, configurable risk scoring, risk policies, alerts and an admin leaderboard, all backed by the metadata DB.

## PostgreSQL role plan (for Phase 2)

The Docker superuser `saffron` must not run masked queries (superusers bypass grants and row-level security). The plan for Phase 2, to be approved before execution:

1. Create a role `maskx_reader` with `LOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`.
2. `GRANT CONNECT` on `saffron_bank`, `GRANT USAGE` on schema `public`, and `GRANT SELECT` on the 9 existing tables only.
3. `ALTER ROLE maskx_reader SET default_transaction_read_only = on` and a `statement_timeout`.
4. Put the generated password only in the git-ignored `.env` as `PG_PASSWORD`.
5. Verify with a real connection test that INSERT/UPDATE/DELETE/DDL are denied.

Creating a role is a change on the PostgreSQL server (not to the banking tables). Phase 1 does not do this.
