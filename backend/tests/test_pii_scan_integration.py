"""Phase 3 integration tests against the SUPPLIED banking dataset (read-only).

* SQLite: the real ``saffron_bank.db`` is opened through the Phase 2D read-only connector; its SHA-256 is checked
  before and after. Results are written to a TEMPORARY metadata database, never to ``data/maskx_meta.db``.
* PostgreSQL: runs only with ``MASKX_RUN_PG_INTEGRATION=1`` (as ``maskx_reader``, read-only); never modifies it.

Assertions use column coordinates, types and classifications only. No sampled value is read into an assertion.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import build_meta_engine
from app.models.meta import ColumnTag, ScanRun
from app.services.database import get_connector
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.seed import default_connection_descriptors, seed_connection_descriptors
from app.services.scanner import store
from app.services.scanner.service import run_scan_job

BANK_DB = Settings(_env_file=None).sqlite_target_path
RUN_PG = os.environ.get("MASKX_RUN_PG_INTEGRATION") == "1"


def sha256(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan(settings: Settings, connection: str, sample_size: int = 100):
    """Run one real scan into the temporary metadata DB; returns ({(table, column): tag}, scan_run)."""
    initialize_meta_database(settings)
    engine = build_meta_engine(settings)
    try:
        with Session(engine) as s:
            seed_connection_descriptors(s, default_connection_descriptors(settings))
            s.commit()
            connector = get_connector(connection, s, settings)
            run = store.create_scan_run(s, connection_name=connection, database_type=connector.database_type.value,
                                        schema_name=connector.default_schema, sample_size=sample_size, started_by="test")
            scan_id, schema = run.scan_id, connector.default_schema
        run_scan_job(scan_id, connector, schema, sample_size, lambda: Session(engine, expire_on_commit=False))
        with Session(engine, expire_on_commit=False) as s:
            run = s.get(ScanRun, scan_id)
            tags = {(t.table_name, t.column_name): t for t in s.scalars(select(ColumnTag).where(ColumnTag.scan_id == scan_id))}
            return tags, run
    finally:
        engine.dispose()


@pytest.fixture
def temp_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "meta" / "scratch_meta.db"))
    return Settings(_env_file=None)


def expect(tags, table, column, detected, classification=None, min_score=None, level=None):
    t = tags[(table, column)]
    assert t.detected_type == detected, (table, column, t.detected_type)
    if classification:
        assert t.classification == classification, (table, column, t.classification)
    if min_score is not None:
        assert t.confidence_score >= min_score, (table, column, t.confidence_score)
    if level:
        assert t.confidence_level == level, (table, column, t.confidence_level)


def assert_banking_expectations(tags, run):
    assert run.status == "completed" and run.tables_scanned == 9 and run.columns_scanned == 120
    assert len(tags) == 120
    # personal data
    expect(tags, "customers", "cust_nm", "PERSON_NAME", "PII_HIGH", 90)
    expect(tags, "customers", "pita_nm", "PERSON_NAME", "PII_HIGH")
    expect(tags, "customers", "emailid", "EMAIL", "PII_HIGH", 90, "HIGH")
    expect(tags, "customers", "mob_no", "MOBILE_NUMBER", "PII_HIGH", 90, "HIGH")
    expect(tags, "customers", "alt_mob", "MOBILE_NUMBER", "PII_HIGH")
    expect(tags, "customers", "dob_dt", "DATE_OF_BIRTH", "PII_HIGH", 90)
    expect(tags, "customers", "addr_line1", "ADDRESS", "PII_HIGH")
    expect(tags, "customers", "pincode", "PINCODE", "PII_HIGH")
    expect(tags, "international_customers", "ssn", "SSN", "PII_HIGH", 90, "HIGH")
    expect(tags, "kyc_records", "pan_no", "PAN", "PII_HIGH", 90, "HIGH")
    expect(tags, "kyc_records", "aadhaar_no", "AADHAAR", "PII_HIGH", 90, "HIGH")
    # financial data
    expect(tags, "accounts", "account_no", "BANK_ACCOUNT_NUMBER", "FINANCIAL_CONFIDENTIAL", 90)
    expect(tags, "accounts", "ifsc", "IFSC", "FINANCIAL_CONFIDENTIAL")
    expect(tags, "cards", "CARD_NO", "CARD_NUMBER", "FINANCIAL_CONFIDENTIAL", 90, "HIGH")
    expect(tags, "cards", "CREDIT_LIMIT", "CREDIT_LIMIT", "FINANCIAL_CONFIDENTIAL")
    expect(tags, "accounts", "curr_bal", "BANK_BALANCE", "FINANCIAL_CONFIDENTIAL")
    expect(tags, "loan_applications", "declared_income_inr", "INCOME", "FINANCIAL_CONFIDENTIAL")
    expect(tags, "loan_applications", "sanctioned_amt_inr", "LOAN_AMOUNT", "FINANCIAL_CONFIDENTIAL")
    # traps from the Phase 0 dataset report
    expect(tags, "loan_applications", "col_7", "PAN", "PII_HIGH", 70)  # meaningless name, PAN-like values
    assert not any("naming pattern" in r for r in json.loads(tags[("loan_applications", "col_7")].detection_reasons))
    for column in ("rrn", "txn_id"):
        t = tags[("transactions", column)]
        assert t.detected_type == "TRANSACTION_REFERENCE" and t.detected_type not in ("AADHAAR", "CARD_NUMBER")
    reasons = " ".join(json.loads(tags[("kyc_records", "aadhaar_no")].detection_reasons))
    assert "partially masked" in reasons and "not counted" in reasons  # pre-masked Aadhaar recognised, not "valid"
    # organisation reference data is not an individual's personal data
    for column in ("addr", "branch_email", "branch_phone", "pincode", "ifsc"):
        assert tags[("branches", column)].classification == "REVIEW_REQUIRED", column
    # free text / JSON are review candidates, never claimed as extracted PII
    for table, column in [("support_tickets", "ticket_text"), ("support_tickets", "notes"), ("loan_applications", "remarks"),
                          ("accounts", "extra_info"), ("transactions", "narration"), ("transactions", "counterparty"),
                          ("kyc_records", "kyc_meta")]:
        t = tags[(table, column)]
        assert t.detected_type == "FREE_TEXT" and t.classification == "REVIEW_REQUIRED", (table, column)
    # plain business columns stay non-sensitive
    for table, column in [("customers", "customer_id"), ("customers", "city"), ("accounts", "acct_type"),
                          ("accounts", "int_rate_pct"), ("loan_applications", "tenure_mths"), ("cards", "CARD_STATUS"),
                          ("transactions", "dr_cr"), ("loan_applications", "roi_pct")]:
        assert tags[(table, column)].classification == "NON_SENSITIVE", (table, column)
    # no stored reason may contain what looks like data: no digits runs of 9+ and no @-addresses
    import re

    for t in tags.values():
        for r in json.loads(t.detection_reasons):
            assert not re.search(r"\d{9,}", r) and "@" not in r, (t.table_name, t.column_name)


@pytest.mark.skipif(not BANK_DB.exists(), reason="banking SQLite database not present")
def test_real_sqlite_banking_scan_and_database_unchanged(temp_settings):
    before = sha256(BANK_DB)
    tags, run = scan(temp_settings, "saffron_bank_sqlite")
    assert sha256(BANK_DB) == before, "banking database changed!"
    assert_banking_expectations(tags, run)
    assert run.sensitive_columns_found == run.high_confidence_count + run.medium_confidence_count + run.low_confidence_count
    assert not temp_settings.meta_db_path.samefile(BANK_DB)


@pytest.mark.skipif(not BANK_DB.exists(), reason="banking SQLite database not present")
def test_repeating_the_real_scan_does_not_duplicate_active_classifications(temp_settings):
    scan(temp_settings, "saffron_bank_sqlite", 20)
    tags, run = scan(temp_settings, "saffron_bank_sqlite", 20)
    engine = build_meta_engine(temp_settings)
    try:
        with Session(engine) as s:
            rows = s.scalars(select(ColumnTag)).all()
            active = [t for t in rows if t.is_active]
            assert len(rows) == 240 and len(active) == 120  # history kept, one active row per column
            assert {t.scan_id for t in active} == {run.scan_id}
    finally:
        engine.dispose()


@pytest.mark.skipif(not BANK_DB.exists(), reason="banking SQLite database not present")
def test_small_sample_still_works_on_real_data(temp_settings):
    tags, run = scan(temp_settings, "saffron_bank_sqlite", 1)
    assert run.status == "completed" and len(tags) == 120
    assert tags[("customers", "emailid")].detected_type == "EMAIL"


@pytest.mark.skipif(not RUN_PG, reason="set MASKX_RUN_PG_INTEGRATION=1 to run against the local PostgreSQL")
def test_real_postgresql_scan_matches_sqlite(temp_settings):
    """READ-ONLY as maskx_reader: nothing in PostgreSQL is modified; results go to a temporary metadata DB."""
    from app.core.database import TargetDialect, get_target_engine

    settings = Settings().model_copy(update={"meta_db_path": temp_settings.meta_db_path})
    assert settings.pg_user == "maskx_reader"
    try:
        pg_tags, pg_run = scan(settings, "saffron_bank_postgresql")
        assert_banking_expectations(pg_tags, pg_run)
        sq_tags, _sq_run = scan(settings, "saffron_bank_sqlite")
    finally:
        get_target_engine(TargetDialect.POSTGRESQL).dispose()
    assert set(pg_tags) == set(sq_tags)
    differing = {k for k in pg_tags if (pg_tags[k].detected_type, pg_tags[k].classification, pg_tags[k].confidence_score)
                 != (sq_tags[k].detected_type, sq_tags[k].classification, sq_tags[k].confidence_score)}
    assert not differing, sorted(differing)
