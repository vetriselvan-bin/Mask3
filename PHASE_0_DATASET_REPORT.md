# MASKX – Phase 0: Dataset Inspection Report

Generated: 2026-12-13. Inspection only. No dataset file, schema or database was modified.
No real values, passwords or secrets appear in this report. Where a value format is shown, it is a *shape* (`9` = digit, `A` = upper-case letter, `a` = lower-case letter), never an actual value.

Method:
- SQLite was opened with `file:...?mode=ro` (URI read-only).
- PostgreSQL was queried with read-only `SELECT`/catalog statements through `docker exec ... psql` into the running container.
- Pattern detection ran over the full table (free-text) or up to 3,000 non-empty values per column (profiling) and only aggregate match rates were kept.

---

## 1. Dataset directory structure

The brief said the dataset folder is `B1_Smart_Data_Masking_PII/`. The actual path is `Dataset/B1_Smart_Data_Masking_PII/`.

```
d:\MASKX
├── data\
│   └── saffron_bank.db                      29,487,104 B  (SQLite; byte-identical copy of sql\sqlite\saffron_bank.db, same SHA-256)
└── Dataset\B1_Smart_Data_Masking_PII\
    ├── README.md                            problem statement + dataset docs + setup options
    ├── docker-compose.yml                   PostgreSQL 16.15 + MySQL 8.0.46
    ├── .env.example                         default ports / users (no .env exists)
    ├── data\
    │   ├── users.csv                        9 sample users (username, display_name, role, email)
    │   └── csv\
    │       ├── branches.csv                 60 rows
    │       ├── customers.csv                5,000
    │       ├── kyc_records.csv              5,400
    │       ├── international_customers.csv  300
    │       ├── accounts.csv                 8,000
    │       ├── cards.csv                    6,000
    │       ├── transactions.csv             100,000
    │       ├── support_tickets.csv          3,000
    │       ├── support_tickets (2).csv      3,000  (byte-identical duplicate of support_tickets.csv)
    │       └── loan_applications.csv        1,500
    ├── load\
    │   ├── README.md
    │   └── load_sqlite.py                   rebuilds the SQLite DB from saffron_bank.sql (stdlib only)
    └── sql\
        ├── sqlite\   saffron_bank.db (ready DB), saffron_bank.sql (schema + data)
        ├── postgres\ 01_schema.sql, 02_data.sql
        └── mysql\    01_schema.sql, 02_data.sql
```

File types:

| Type | Files |
|---|---|
| CSV | 9 table CSVs + 1 duplicate + `users.csv` |
| SQLite | `Dataset/.../sql/sqlite/saffron_bank.db`, `saffron_bank.sql`, plus the copy `d:\MASKX\data\saffron_bank.db` |
| PostgreSQL SQL | `sql/postgres/01_schema.sql`, `02_data.sql` |
| MySQL SQL | `sql/mysql/01_schema.sql`, `02_data.sql` |
| README / setup | `README.md`, `load/README.md`, `.env.example`, `docker-compose.yml` |

The SQLite database has 9 tables, 20 indexes, and no views or triggers. `PRAGMA integrity_check` returned `ok` and `PRAGMA foreign_key_check` returned no violations.
All CSV row counts (via a real CSV parser) match the database counts.

---

## 2 and 3. Tables and row counts

| Table | SQLite rows | PostgreSQL rows | README expected | Match |
|---|---:|---:|---:|:--:|
| branches | 60 | 60 | 60 | yes |
| customers | 5,000 | 5,000 | 5,000 | yes |
| kyc_records | 5,400 | 5,400 | 5,400 | yes |
| international_customers | 300 | 300 | 300 | yes |
| accounts | 8,000 | 8,000 | 8,000 | yes |
| cards | 6,000 | 6,000 | 6,000 | yes |
| transactions | 100,000 | 100,000 | 100,000 | yes |
| support_tickets | 3,000 | 3,000 | 3,000 | yes |
| loan_applications | 1,500 | 1,500 | 1,500 | yes |
| **Total** | **129,260** | **129,260** | 129,260 | yes |

MySQL was not inspected live (see section 7). Its row counts are unverified.

---

## 4. Column names and data types (SQLite, with PostgreSQL differences)

PostgreSQL types are identical except where noted: `DECIMAL(p,s)` is `NUMERIC(p,s)` in PostgreSQL, `kyc_records.kyc_meta` is `TEXT` in SQLite and `JSONB` in PostgreSQL, and timestamps are `TIMESTAMP`. PostgreSQL has 120 columns in total. The same applies to MySQL, where `kyc_meta` is `JSON` and timestamps are `DATETIME`.

Key legend: PK = primary key, FK = foreign key, U = unique, NN = NOT NULL.

### branches
| Column | Type | NN | Key |
|---|---|:--:|---|
| branch_code | VARCHAR(6) | Y | PK |
| ifsc | VARCHAR(11) | Y | U |
| branch_nm | VARCHAR(80) | Y | |
| addr | VARCHAR(160) | Y | |
| city | VARCHAR(40) | Y | |
| state | VARCHAR(40) | Y | |
| pincode | VARCHAR(6) | Y | |
| branch_phone | VARCHAR(20) | Y | |
| branch_email | VARCHAR(80) | Y | |
| region | VARCHAR(16) | Y | |
| opened_on | DATE | Y | |

### customers
| Column | Type | NN | Key |
|---|---|:--:|---|
| customer_id | VARCHAR(16) | Y | PK |
| cust_nm | VARCHAR(80) | Y | |
| gender | VARCHAR(8) | | |
| dob_dt | DATE | Y | |
| mob_no | VARCHAR(20) | Y | |
| emailid | VARCHAR(80) | | |
| addr_line1 | VARCHAR(120) | Y | |
| addr_line2 | VARCHAR(120) | | |
| city | VARCHAR(40) | Y | |
| state | VARCHAR(40) | Y | |
| pincode | VARCHAR(6) | Y | |
| pita_nm | VARCHAR(80) | | |
| alt_mob | VARCHAR(20) | | |
| occupation | VARCHAR(40) | | |
| segment | VARCHAR(20) | Y | |
| risk_cat | VARCHAR(8) | Y | |
| home_branch | VARCHAR(6) | Y | FK → branches.branch_code |
| customer_since | DATE | Y | |
| preferred_lang | VARCHAR(12) | | |
| last_login_ts | TIMESTAMP | | |

### kyc_records
| Column | Type | NN | Key |
|---|---|:--:|---|
| kyc_id | VARCHAR(16) | Y | PK |
| customer_id | VARCHAR(16) | Y | FK → customers.customer_id |
| pan_no | VARCHAR(10) | | |
| aadhaar_no | VARCHAR(16) | | |
| ovd_type | VARCHAR(30) | | |
| kyc_status | VARCHAR(12) | Y | |
| kyc_mode | VARCHAR(16) | Y | |
| verified_on | DATE | | |
| verified_by | VARCHAR(12) | | |
| next_review_dt | DATE | | |
| kyc_meta | TEXT (SQLite) / JSONB (PG) | | |

### international_customers
| Column | Type | NN | Key |
|---|---|:--:|---|
| customer_id | VARCHAR(16) | Y | PK, FK → customers.customer_id |
| ssn | VARCHAR(11) | Y | |
| us_addr | VARCHAR(120) | Y | |
| us_city | VARCHAR(40) | Y | |
| us_state | VARCHAR(2) | Y | |
| us_zip | VARCHAR(10) | Y | |
| us_phone | VARCHAR(24) | | |
| residency_status | VARCHAR(20) | Y | |
| fatca_flag | VARCHAR(1) | Y | |
| tax_form | VARCHAR(8) | Y | |
| tin_country | VARCHAR(2) | Y | |
| fatca_reported_on | DATE | | |

### accounts
| Column | Type | NN | Key |
|---|---|:--:|---|
| account_no | VARCHAR(16) | Y | PK |
| customer_id | VARCHAR(16) | Y | FK → customers.customer_id |
| branch_code | VARCHAR(6) | Y | FK → branches.branch_code |
| ifsc | VARCHAR(11) | Y | |
| acct_type | VARCHAR(12) | Y | |
| curr_bal | DECIMAL(15,2) | Y | |
| open_dt | DATE | Y | |
| acct_status | VARCHAR(10) | Y | |
| nominee_nm | VARCHAR(80) | | |
| nominee_rel | VARCHAR(20) | | |
| od_limit_inr | DECIMAL(15,2) | | |
| int_rate_pct | DECIMAL(5,2) | Y | |
| extra_info | TEXT | | |
| last_txn_dt | DATE | | |

### cards (column names are UPPER-CASE, so quoted identifiers are required in PostgreSQL)
| Column | Type | NN | Key |
|---|---|:--:|---|
| CARD_REF | VARCHAR(16) | Y | PK |
| CUSTOMER_ID | VARCHAR(16) | Y | FK → customers.customer_id |
| LINKED_ACCT | VARCHAR(16) | | FK → accounts.account_no |
| CARD_NO | VARCHAR(19) | Y | |
| CARD_NETWORK | VARCHAR(12) | Y | |
| CARD_TYPE | VARCHAR(8) | Y | |
| CARD_VARIANT | VARCHAR(12) | Y | |
| NAME_ON_CARD | VARCHAR(26) | Y | |
| EXP_MM | INTEGER | Y | |
| EXP_YYYY | INTEGER | Y | |
| CREDIT_LIMIT | DECIMAL(15,2) | | |
| OUTSTANDING_AMT | DECIMAL(15,2) | | |
| CARD_STATUS | VARCHAR(12) | Y | |
| ISSUED_ON | DATE | Y | |

### transactions
| Column | Type | NN | Key |
|---|---|:--:|---|
| txn_id | VARCHAR(16) | Y | PK |
| account_no | VARCHAR(16) | Y | FK → accounts.account_no |
| txn_ts | TIMESTAMP | Y | |
| amount_inr | DECIMAL(15,2) | Y | |
| dr_cr | VARCHAR(2) | Y | |
| channel | VARCHAR(12) | Y | |
| counterparty | VARCHAR(80) | | |
| narration | TEXT | Y | |
| ref_no | VARCHAR(24) | | |
| rrn | VARCHAR(12) | | |
| bal_after | DECIMAL(15,2) | | |
| txn_status | VARCHAR(10) | Y | |

### support_tickets
| Column | Type | NN | Key |
|---|---|:--:|---|
| ticket_id | VARCHAR(16) | Y | PK |
| customer_id | VARCHAR(16) | | FK → customers.customer_id (152 NULLs) |
| created_ts | TIMESTAMP | Y | |
| channel | VARCHAR(16) | Y | |
| category | VARCHAR(32) | Y | |
| priority | VARCHAR(8) | Y | |
| ticket_text | TEXT | Y | |
| notes | TEXT | | |
| status | VARCHAR(12) | Y | |
| resolved_ts | TIMESTAMP | | |
| assigned_to | VARCHAR(20) | | |

### loan_applications
| Column | Type | NN | Key |
|---|---|:--:|---|
| app_id | VARCHAR(16) | Y | PK |
| customer_id | VARCHAR(16) | Y | FK → customers.customer_id |
| loan_type | VARCHAR(16) | Y | |
| applied_on | DATE | Y | |
| amt_requested_inr | DECIMAL(15,2) | Y | |
| tenure_mths | INTEGER | Y | |
| declared_income_inr | DECIMAL(15,2) | | |
| employer_nm | VARCHAR(60) | | |
| emp_type | VARCHAR(16) | Y | |
| credit_score | INTEGER | | |
| decision | VARCHAR(12) | Y | |
| sanctioned_amt_inr | DECIMAL(15,2) | | |
| roi_pct | DECIMAL(5,2) | | |
| col_7 | VARCHAR(12) | | |
| remarks | TEXT | | |

---

## 5. Primary and foreign keys

SQLite and PostgreSQL declare the same constraints. All FKs are enforced in PostgreSQL. In SQLite they are declared but not enforced unless `PRAGMA foreign_keys=ON`. The FK check found zero violations.

| Table | Primary key | Foreign keys |
|---|---|---|
| branches | branch_code | none (ifsc is UNIQUE) |
| customers | customer_id | home_branch → branches.branch_code |
| kyc_records | kyc_id | customer_id → customers.customer_id |
| international_customers | customer_id | customer_id → customers.customer_id (1:0..1) |
| accounts | account_no | customer_id → customers; branch_code → branches |
| cards | CARD_REF | CUSTOMER_ID → customers; LINKED_ACCT → accounts.account_no |
| transactions | txn_id | account_no → accounts.account_no |
| support_tickets | ticket_id | customer_id → customers.customer_id (nullable) |
| loan_applications | app_id | customer_id → customers.customer_id |

Notes:
- Secondary indexes exist on all FK columns.
- `customer_id` is a natural join key and is not itself masked in the source data. Join keys and surrogate IDs generally should stay readable so that joins keep working.
- Only 4,121 of 5,000 customers have cards and 6,648 of 8,000 accounts have transactions. This is normal sparsity.

---

## 6. PII and financial-sensitive field mapping

Confidence reflects both the column-name signal and the pattern match rate from data profiling. Match rates are aggregates only. "Level" is one of the two tags from the problem statement.

### 6.1 Structured columns

| Table | Column | Category | Detection reason | Level | Conf. |
|---|---|---|---|---|---|
| customers | cust_nm | Personal (name) | Name token `nm`; two-word capitalised shape; 28.6% repeated names | PII_HIGH | 0.95 |
| customers | gender | Personal (demographic) | Name `gender`; categorical, 4 variants (`M`/`F`/word forms) | PII_HIGH | 0.55 |
| customers | dob_dt | Personal (date of birth) | Name `dob`; 100% ISO date | PII_HIGH | 0.95 |
| customers | mob_no | Contact (mobile) | Name `mob`; 92% match Indian mobile regex; 7 different formats | PII_HIGH | 0.97 |
| customers | alt_mob | Contact (mobile) | Name `alt_mob`; 89% match mobile regex; 92% empty | PII_HIGH | 0.95 |
| customers | emailid | Contact (e-mail) | Name `email`; 100% match e-mail regex | PII_HIGH | 0.99 |
| customers | addr_line1 | Contact (postal address) | Name `addr`; house-number + street shape | PII_HIGH | 0.90 |
| customers | addr_line2 | Contact (postal address) | Name `addr`; locality/landmark text; 15% empty | PII_HIGH | 0.80 |
| customers | pincode | Contact (location) | Name `pincode`; 100% 6-digit; combined with city is quasi-identifier | PII_HIGH | 0.60 |
| customers | pita_nm | Personal (father's name; Hindi `pita`) | Non-English name token; name shape; 15% empty | PII_HIGH | 0.90 |
| customers | occupation | Personal (profile) | Categorical, 10 values; low risk alone | PII_HIGH | 0.30 |
| customers | last_login_ts | Behavioural | Timestamp; low risk | PII_HIGH | 0.20 |
| kyc_records | pan_no | Government ID (PAN) | Name `pan`; 100% match `AAAAA9999A` | PII_HIGH | 0.99 |
| kyc_records | aadhaar_no | Government ID (Aadhaar) | Name `aadhaar`; 12 digits in 4 formats. 1,682 of ~5,100 rows (about 33%) are already partly masked in the source (`XXXX XXXX 1234` or `xxxx-xxxx-1234` shape) | PII_HIGH | 0.99 |
| kyc_records | ovd_type | Government ID (document type) | Categorical, 5 values; low risk | PII_HIGH | 0.25 |
| kyc_records | verified_by | Employee identifier | Shape `A999999`; staff ID, not customer data | PII_HIGH | 0.30 |
| kyc_records | kyc_meta | Sensitive free-text (JSON) | JSON keys include `uid`, `pan`, `father_name`, `prev_mobile`, `alt_email`, `remarks`; 30% of values contain a 12-digit number, 8% a PAN, 6% a mobile | PII_HIGH | 0.90 |
| international_customers | ssn | Government ID (US SSN) | Name `ssn`; 3 formats (`999-99-9999`, `999999999`, `999 99 9999`); only 69% match the dashed regex | PII_HIGH | 0.99 |
| international_customers | us_addr | Contact (postal address) | Name `addr`; street shape | PII_HIGH | 0.90 |
| international_customers | us_city | Contact (location) | Categorical, 16 values | PII_HIGH | 0.40 |
| international_customers | us_state | Contact (location) | 2-letter code, 10 values | PII_HIGH | 0.30 |
| international_customers | us_zip | Contact (location) | Name `zip`; 100% 5 digits | PII_HIGH | 0.65 |
| international_customers | us_phone | Contact (phone) | Name `phone`; 100% match US phone regex | PII_HIGH | 0.97 |
| international_customers | residency_status, fatca_flag, tax_form, tin_country, fatca_reported_on | Regulatory/tax profile | Categorical; tax status of a person | PII_HIGH | 0.35 |
| accounts | account_no | Financial (account number) | Name `account_no`; 14-digit numeric PK | FINANCIAL_CONFIDENTIAL | 0.95 |
| accounts | curr_bal | Financial (balance) | Name `bal`; monetary decimal. The brief names account balances as sensitive | FINANCIAL_CONFIDENTIAL | 0.95 |
| accounts | od_limit_inr | Financial | Name `limit`; monetary; 97% empty | FINANCIAL_CONFIDENTIAL | 0.80 |
| accounts | int_rate_pct | Financial | Rate; 13 distinct values; low risk | FINANCIAL_CONFIDENTIAL | 0.30 |
| accounts | nominee_nm | Personal (third-party name) | Name `nominee_nm`; name shape; 30% empty | PII_HIGH | 0.90 |
| accounts | nominee_rel | Personal (relationship) | Categorical, 7 values; low risk | PII_HIGH | 0.25 |
| accounts | extra_info | Sensitive free-text | 107 note templates; 21 rows contain e-mail, 61 a 12-digit number, 70 a mobile number (legacy account no., joint-holder phone) | PII_HIGH | 0.80 |
| accounts | ifsc | Financial (branch routing code) | 100% match IFSC regex; identifies branch, not person | FINANCIAL_CONFIDENTIAL | 0.35 |
| cards | CARD_NO | Financial (payment card, PAN) | Name `card_no`; 16 digits, 3 formats (plain 61%, space 30%, dash 10%) | FINANCIAL_CONFIDENTIAL | 0.99 |
| cards | NAME_ON_CARD | Personal (name) | Upper-case name, max 26 chars | PII_HIGH | 0.90 |
| cards | EXP_MM, EXP_YYYY | Financial (card expiry) | Name `exp`; integers | FINANCIAL_CONFIDENTIAL | 0.80 |
| cards | CREDIT_LIMIT | Financial | Name `limit`; monetary; 70% empty (debit cards) | FINANCIAL_CONFIDENTIAL | 0.85 |
| cards | OUTSTANDING_AMT | Financial | Name `outstanding_amt`; monetary | FINANCIAL_CONFIDENTIAL | 0.85 |
| cards | LINKED_ACCT | Financial (account number FK) | Matches accounts.account_no | FINANCIAL_CONFIDENTIAL | 0.70 |
| transactions | account_no | Financial (account number FK) | Matches accounts.account_no | FINANCIAL_CONFIDENTIAL | 0.80 |
| transactions | amount_inr | Financial | Name `amount`; monetary | FINANCIAL_CONFIDENTIAL | 0.75 |
| transactions | bal_after | Financial (balance) | Name `bal`; monetary | FINANCIAL_CONFIDENTIAL | 0.90 |
| transactions | counterparty | Personal / financial (payee) | 28% contain a UPI handle, 15% a mobile number, rest merchant/person names | PII_HIGH | 0.80 |
| transactions | narration | Sensitive free-text | 22% UPI IDs, 12% mobile numbers; slash-delimited legacy formats (`UPI/…`, `NEFT/…`, `IMPS/…`). The apparent 52% "Aadhaar" hits are mostly false positives (12-digit RRNs and reference numbers) | FINANCIAL_CONFIDENTIAL | 0.80 |
| transactions | ref_no | Financial (reference) | Alphanumeric references; about 23% of sampled values match a 16-digit pattern | FINANCIAL_CONFIDENTIAL | 0.45 |
| transactions | rrn | Financial (retrieval ref. no.) | Name `rrn`; 100% 12 digits (matches Aadhaar-like pattern, so do not auto-tag it as Aadhaar) | FINANCIAL_CONFIDENTIAL | 0.55 |
| support_tickets | ticket_text | Sensitive free-text | Per-row matches: mobile 32%, Aadhaar-like 24%, card 9%, PAN 13%, e-mail 7%, UPI 5%, SSN 0.6%. 53% contain non-ASCII text (emoji/Hinglish) | PII_HIGH | 0.95 |
| support_tickets | notes | Sensitive free-text | Per-row matches: mobile 23%, Aadhaar-like 8%, card 7%, PAN 5%, e-mail 2%; 30% empty | PII_HIGH | 0.90 |
| support_tickets | assigned_to | Employee identifier | Shape `aaa_aaaa_99`; staff, not customer | PII_HIGH | 0.30 |
| loan_applications | declared_income_inr | Financial (income) | Name `income`; monetary | FINANCIAL_CONFIDENTIAL | 0.90 |
| loan_applications | amt_requested_inr | Financial | Name `amt`; monetary | FINANCIAL_CONFIDENTIAL | 0.75 |
| loan_applications | sanctioned_amt_inr | Financial | Name `sanctioned_amt`; monetary | FINANCIAL_CONFIDENTIAL | 0.80 |
| loan_applications | roi_pct | Financial | Rate; low risk | FINANCIAL_CONFIDENTIAL | 0.30 |
| loan_applications | credit_score | Financial (credit profile) | Name `credit_score`; integer 3 digits | FINANCIAL_CONFIDENTIAL | 0.90 |
| loan_applications | employer_nm | Personal (employment) | Name `employer`; 21 distinct employers; 40% empty | PII_HIGH | 0.55 |
| loan_applications | col_7 | Government ID (PAN, **unnamed column**) | Generic name `col_7`, but 100% of non-empty values match the PAN regex; 91% empty. Name-based detection would miss it | PII_HIGH | 0.95 |
| loan_applications | remarks | Sensitive free-text | Per-row matches: mobile 9%, e-mail 3%, PAN 1%, Aadhaar 1% | PII_HIGH | 0.75 |
| branches | branch_phone, branch_email, addr | Contact (organisational) | Valid phone/e-mail/address shapes, but a business, not a person | PII_HIGH | 0.25 |

Columns reviewed and judged not sensitive: IDs (`customer_id`, `kyc_id`, `txn_id`, `ticket_id`, `app_id`, `CARD_REF`, `branch_code`), status/category flags, `city`/`state` (low cardinality), dates other than `dob_dt`, `channel`, `priority`, `risk_cat`, `segment`, `kyc_status`, `kyc_mode`.

Where the confidence is 0.45 or lower, these are low-confidence candidates. They are listed for completeness, and a human should confirm them before they affect policy.

### 6.2 Detection traps found in the data

These matter for the Phase 1+ scanner design.

1. **Unnamed PII column:** `loan_applications.col_7` is a PAN column with a meaningless name. Only sampling detects it.
2. **Inconsistent formats of the same type:**
   - Mobile: 7 shapes (`9999999999`, `+99-9999999999`, `+99 99999 99999`, `99999 99999`, `+99-99999-99999`, `99999999999`, `+999999999999`).
   - Card: plain, spaced or dashed.
   - Aadhaar: spaced, plain, or already-masked (`XXXX XXXX 1234`, `xxxx-xxxx-1234`).
   - SSN: dashed (69%), plain 9 digits (21%), spaced (10%).
3. **Pre-masked values in source data:** about a third of `aadhaar_no` is already partly masked. A masking engine must not double-mask or break on these.
4. **Regex false positives:**
   - `transactions.rrn` (12 digits) and `narration` reference numbers look like Aadhaar.
   - `txn_id` (16 digits) and `account_no` (14 digits) look like card numbers.
   - Digit patterns alone are insufficient. Combine them with a Luhn check for cards and with column-name and context hints.
5. **PII embedded in free text** in 7 columns (ticket_text, notes, remarks, extra_info, kyc_meta, narration, counterparty). Column-level masking alone will not protect these. Value-level regex redaction is needed.
6. **Mixed-case column names in `cards`** (`CARD_NO` etc.). PostgreSQL needs quoted identifiers.
7. **Mixed language and emoji** (Hinglish, 53% of tickets contain non-ASCII). Encoding must be handled in all layers.
8. **Duplicate-name collisions:** 28.6% of customer names repeat, so name is not a unique key.

---

## 7. Available database configurations

| Item | SQLite | PostgreSQL | MySQL |
|---|---|---|---|
| Availability | Available, read-only open succeeded | Running and healthy, queried successfully | **Not running, not accessible** |
| Location | `d:\MASKX\Dataset\B1_Smart_Data_Masking_PII\sql\sqlite\saffron_bank.db` (also `d:\MASKX\data\saffron_bank.db`, identical) | Docker container `b1_smart_data_masking_pii-postgres-1`, image `postgres:16.15` | Not started; image `mysql:8.0.46` is not pulled locally |
| Database name | n/a (file) | `saffron_bank` | `saffron_bank` (per schema script) |
| Host / port | n/a | `127.0.0.1:55432` on the host (mapped to 5432 in the container). TCP test from the host succeeded | `127.0.0.1:53306` (configured). TCP test failed, nothing is listening |
| Username | n/a | `saffron` (compose default `PG_USER`) | `saffron`, and `root` |
| Password | n/a | Not printed. Set in compose or `.env.example` (throwaway local-only default). No `.env` file exists, so the compose defaults apply | Not printed. Same as above |
| Compose service name | n/a | `postgres` | `mysql` |
| Config source | n/a | `docker-compose.yml` (`PG_*` env vars, defaults) | `docker-compose.yml` (`MYSQL_*` env vars, defaults) |

Other facts:
- Compose volumes: named volumes `pgdata`, `mysqldata`. Init scripts are mounted read-only from `./sql/postgres` and `./sql/mysql` and run only on first start.
- Ports bind to `127.0.0.1` only.
- The healthcheck uses `pg_isready`.
- Only the `postgres` service is up. `docker compose ps -a` lists nothing for `mysql`.
- PostgreSQL has the `plpgsql` extension only. There are no views, no other schemas and no extra roles.
- A separate, unrelated container `neurotwin_postgres` is on host port 5432. It was not touched. It does not conflict with port 55432.
- Installed Python 3.14.0. Docker 29.10.1.
- Python packages already installed: `psycopg2-binary`, `SQLAlchemy`, `pandas`, `fastapi`, `uvicorn`, `streamlit`, `pydantic`, `bcrypt`, `passlib`, `Flask`.
- **Not installed:** `PyMySQL` / `mysql-connector`, `sqlglot`, `sqlparse`, `pytest`.

---

## 6b. Sample users (`data/users.csv`)

- Columns: `username`, `display_name`, `role`, `email`.
- 9 rows, 3 per role: **Admin** (`admin_anita`, `admin_farhan`, `admin_meera`), **Support** (`support_ravi`, `support_neha`, `support_joseph`), **Analyst** (`analyst_kavya`, `analyst_arnab`, `analyst_hetal`).
- E-mails use `@saffronbank.example` (reserved domain).
- **There is no password, password hash, token or any credential column.** The README confirms that these users are not stored in any database.
- Consequence: the file is only a roster of identities and roles. It cannot be used as-is for application authentication. Phase 1 will have to define its own credential handling (for example, a MASKX-owned auth store with bcrypt hashes) or use a role switcher for the demo. Any passwords created must not be reused from this file, because none exist.
- The three roles (Admin, Support, Analyst) are the ones named in the problem statement. No finer permissions exist in the data.

---

## 8. Missing files and setup issues

1. **Path mismatch:** The data lives under `Dataset/B1_Smart_Data_Masking_PII/`, not directly under the workspace root as the brief described.
2. **Duplicate files:**
   - `support_tickets (2).csv` is byte-identical to `support_tickets.csv`.
   - `d:\MASKX\data\saffron_bank.db` is byte-identical to the shipped DB. One of them should be designated the working copy, and neither should be modified.
3. **MySQL unavailable:** the container is not running, the port is closed and the image is not downloaded (the README quotes about 1.3 GB for the PostgreSQL and MySQL images together). MySQL SQL scripts exist and were read only for structure. No live results exist for MySQL. The README requires at least two backends, and SQLite plus PostgreSQL already satisfy that.
4. **PostgreSQL privileges:** the only role, `saffron`, is a **superuser** (also CREATEROLE and CREATEDB). It bypasses all grants and row security. It must not be used as the masked-query connection, otherwise role-based restrictions could be circumvented.
5. **No `.env` file** exists. Compose defaults are in use.
6. **SQLite foreign keys** are not enforced by default (needs `PRAGMA foreign_keys=ON`).
7. **SQLite journal mode** is `delete`. Opening it in write mode can lock or modify the file, so always open with `mode=ro` or `query_only`.
8. **No users/credentials table, no audit table, no policy table** exist in either database. MASKX will need its own metadata store, which should not live in the original `saffron_bank` tables.
9. **No views.** Dynamic masking via views would need new objects. That is a schema change and needs your approval.
10. **Type differences across backends** that a database abstraction layer must handle: `kyc_meta` (TEXT/JSONB/JSON), `NUMERIC` vs `DECIMAL` returns (SQLite returns floats, e.g. `13652.3`), `TIMESTAMP` format (`T` vs space), row order without `ORDER BY`, and quoted upper-case identifiers in `cards`.
11. MySQL's `local-infile` is disabled in compose. This is fine.
12. The README says to *never call or message any phone number* in the data, even though all of it is synthetic.

---

## 9. Recommendations for MASKX integration

1. **Working database:** use `Dataset/.../sql/sqlite/saffron_bank.db` and the running PostgreSQL as the two backends. Treat both as read-only. Open SQLite with `mode=ro` (and `PRAGMA query_only=ON`). Defer MySQL, and only add it later if you want a third backend (this needs the MySQL image pull).
2. **Do not use `saffron`/superuser for masked queries.** In PostgreSQL, a dedicated read-only login role for the masking engine (SELECT only, no BYPASSRLS) is the recommended approach. That is a database change, so I will ask before making it.
3. **Keep MASKX metadata separate:** store tags, policies, users and audit logs in a separate SQLite file (for example `maskx_meta.db`) outside the source dataset. Do not alter the 9 source tables.
4. **Scanner design:**
   - Combine three signals: column-name keywords (including abbreviations: `nm`, `mob`, `pita`, `dob`, `addr`, `amt`, `bal`), regex/validators on sampled values (Luhn for cards, PAN and SSN formats), and free-text scanning for embedded PII.
   - Handle `loan_applications.col_7` through data-based detection.
   - Treat `rrn`, `txn_id`, `ref_no` and `account_no` carefully to avoid false positives.
   - Plan for multi-format input: normalise digits before testing (strip spaces and dashes).
5. **Masking engine design:**
   - Each column has a tag (`PII_HIGH` or `FINANCIAL_CONFIDENTIAL`) and each role has a per-tag action (Admin: none; Support: partial; Analyst: redact or hash).
   - Apply masking in a Python result-set layer so one code path works on both SQLite and PostgreSQL. A query-rewrite path is an alternative, but it needs a SQL parser (`sqlglot` is not installed).
   - Partial mask examples: cards as `4111-XXXX-XXXX-1111` (the card format varies, so normalise first), phone as last 4 digits, PAN and Aadhaar as last 4 characters.
   - Use a deterministic salted hash for the Analyst role so that analysts can still group and join on masked IDs.
   - Free-text columns need regex-based redaction of embedded mobile, e-mail, PAN, Aadhaar, card and SSN values.
   - Make the masker idempotent, because about a third of `aadhaar_no` is already masked.
   - Numeric columns (`curr_bal`, `amount_inr`, `bal_after`) need a numeric-aware strategy (bucket or redact). A `****` string would break the numeric type.
6. **Join keys:** leave `customer_id` unmasked (or only hash it consistently for Analyst) so that table relationships still work.
7. **Auth:** build a small MASKX user store seeded with the 9 roster users and **new** bcrypt-hashed demo credentials generated at setup time. Never commit those credentials. Alternatively, a role selector in the UI is acceptable because the problem statement asks evaluators to "toggle user roles".
8. **Demo UI:** `streamlit` is already installed (and `fastapi`/`uvicorn` for an API). Use `psycopg2` (installed) for PostgreSQL and the standard-library `sqlite3` for SQLite. Add `pytest` only if tests are wanted.
9. **Performance:** `transactions` has 100,000 rows. Scan with sampling and apply masking per page (LIMIT/OFFSET). Avoid full-table masking on every query.
10. **Verification of the "tables stay intact" requirement:** record SHA-256 of the SQLite file (`8E7434D0…8DCE`) and PostgreSQL row counts and checksums now, and re-check them after the demo.

---

## Appendix: inspection commands

All of them are non-mutating. The temporary scripts were written to the OS temp folder (`%TEMP%\maskx_p0`), not into the workspace.

- SQLite: `sqlite3.connect("file:<path>?mode=ro", uri=True)` with `PRAGMA table_info`, `foreign_key_list`, `index_list`, `integrity_check`, `foreign_key_check`, and `SELECT` queries for counts and pattern statistics.
- PostgreSQL: `docker exec <container> psql -U saffron -d saffron_bank -c "<SELECT or catalog query>"` against `information_schema`, `pg_constraint`, `pg_roles`, `pg_extension` and `count(*)`.
- Docker: `docker ps -a`, `docker compose ps -a`, `docker inspect`, `docker images`.
- Files: directory listing, SHA-256 hashes and CSV row counts through the Python `csv` module.

