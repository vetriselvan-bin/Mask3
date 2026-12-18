"""Phase 3 review hardening tests.

Covers: the noisy-OR confidence maths and contradiction handling, classification precedence and score boundaries,
active-column uniqueness across connections, stale / concurrent / failed scans, and cross-database detection
consistency. All values are SYNTHETIC; metadata writes go to temporary databases only.
"""

from __future__ import annotations

import datetime as dt
import itertools
import json
import threading
import uuid
from decimal import Decimal

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.meta import ColumnTag, ScanRun, utcnow
from app.services.scanner import engine as eng
from app.services.scanner import service as scan_service
from app.services.scanner import store
from app.services.scanner import validators as v
from app.services.scanner.name_rules import ORG_SENSITIVE_TYPES, best_rule_per_type
from app.services.scanner.service import run_scan_job
from app.services.scanner.types import (
    FINANCIAL_TYPES,
    PII_TYPES,
    Classification,
    ConfidenceLevel,
    DetectedType as D,
    ScanOutcome,
    level_for,
    to_score,
)

# fixtures and helpers shared with the other Phase 3 test modules
from tests.test_pii_detection import (  # noqa: F401
    AADHAAR_OK,
    AADHAAR_OK2,
    CARD_MC,
    CARD_OK,
    EMAIL_OK,
    MOBILE_OK,
    PAN_OK,
    FakeConnector,
    T,
    _col,
    _table,
    analyze,
)
from tests.test_pii_scan_store import CONN, _factory, finding, meta, new_run, outcome, session  # noqa: F401

PG_CONN = "saffron_bank_postgresql"


# =========================================================================== 1. confidence maths
def test_noisy_or_is_exactly_one_minus_the_product_of_complements():
    assert eng._noisy_or() == 0.0
    assert eng._noisy_or(0.7) == pytest.approx(0.7)  # a single source is exactly its own strength
    assert eng._noisy_or(0.7, 0.6) == pytest.approx(1 - 0.3 * 0.4)  # 0.88
    assert eng._noisy_or(0.5, 0.5, 0.5) == pytest.approx(0.875)
    assert eng._noisy_or(0.9, 0.0) == pytest.approx(0.9)  # a zero source changes nothing


def test_noisy_or_properties_hold_over_a_grid():
    grid = [0.0, 0.1, 0.35, 0.5, 0.65, 0.9, 0.99]
    for a, b in itertools.product(grid, grid):
        p = eng._noisy_or(a, b)
        assert p == pytest.approx(eng._noisy_or(b, a))  # commutative
        assert p >= max(a, b) - 1e-12  # combined evidence never lowers confidence
        assert p < 1.0 or (a >= 1.0 or b >= 1.0)  # never reaches certainty from sub-certain sources
        if a > 0 and b > 0:
            assert p > max(a, b)  # two real sources strictly exceed the strongest one
        for c in grid:
            assert eng._noisy_or(a, b, c) == pytest.approx(eng._noisy_or(eng._noisy_or(a, b), c))  # associative
    assert eng._noisy_or(-3.0, 2.0) == pytest.approx(1.0)  # out-of-range inputs are clamped to [0, 1]


def test_combined_name_and_value_evidence_matches_the_formula_and_exceeds_each_source():
    values = [f"user{i}@example.test" for i in range(30)]
    name_only = analyze("emailid", [])
    values_only = analyze("contact_x", values)
    both = analyze("emailid", values)
    expected = to_score(eng._noisy_or(name_only.confidence_score / 100, values_only.confidence_score / 100))
    assert abs(both.confidence_score - expected) <= 1  # +-1: each operand was itself rounded to an integer
    assert both.confidence_score > name_only.confidence_score
    assert both.confidence_score > values_only.confidence_score
    assert both.confidence_score >= max(name_only.confidence_score, values_only.confidence_score) + 1


def test_a_single_source_never_exceeds_its_own_strength():
    strength = best_rule_per_type("emailid")[D.EMAIL].strength
    assert analyze("emailid", []).confidence_score == to_score(strength)  # name alone == rule strength exactly


@pytest.mark.parametrize(
    "p, expected",
    [(0.0, 0), (-1.0, 0), (0.29, 29), (0.3949, 39), (0.395, 40), (0.6849, 68), (0.685, 69), (0.6949, 69),
     (0.695, 70), (0.7, 70), (0.8949, 89), (0.895, 90), (0.9, 90), (0.989, 99), (0.99, 99), (1.0, 99), (7.0, 99)],
)
def test_score_rounding_is_half_up_clamped_and_never_banker_style(p, expected):
    assert to_score(p) == expected  # 0.685 -> 69 (round() would give 68) and 0.695 -> 70 are both "half up"


def test_every_band_edge_maps_to_the_documented_level():
    edges = {39: None, 40: ConfidenceLevel.LOW, 69: ConfidenceLevel.LOW, 70: ConfidenceLevel.MEDIUM,
             89: ConfidenceLevel.MEDIUM, 90: ConfidenceLevel.HIGH, 99: ConfidenceLevel.HIGH}
    for score, level in edges.items():
        if level is not None:
            assert level_for(score) is level


def test_contradiction_factor_is_scaled_by_sample_size_and_never_stronger_than_the_base_factor():
    assert eng.contradiction_factor(20) == pytest.approx(eng.CONTRADICTION_FACTOR)
    assert eng.contradiction_factor(500) == pytest.approx(eng.CONTRADICTION_FACTOR)
    factors = [eng.contradiction_factor(n) for n in (3, 4, 5, 9, 10, 19, 20)]
    assert factors == sorted(factors, reverse=True)  # more contradicting values -> stronger reduction
    assert all(eng.CONTRADICTION_FACTOR <= f < 1.0 for f in factors)


def test_contradicting_samples_reduce_confidence_by_the_documented_amount():
    strength = best_rule_per_type("emailid")[D.EMAIL].strength
    for n in (3, 4, 5, 10, 20, 100):
        f = analyze("emailid", ["not an address"] * n)
        assert f.detected_type == "EMAIL"
        assert f.confidence_score == to_score(strength * eng.contradiction_factor(n)), n
        assert f.confidence_score < to_score(strength)
        assert any("name evidence was reduced" in r for r in f.reasons)


def test_contradiction_needs_at_least_three_values_and_under_twenty_percent_support():
    strength = best_rule_per_type("emailid")[D.EMAIL].strength
    unpenalised = to_score(strength)
    assert analyze("emailid", ["x"] * 2).confidence_score == unpenalised  # 2 values prove nothing
    assert analyze("emailid", ["x"] * 3).confidence_score < unpenalised  # 3 do
    valid = [EMAIL_OK]
    assert analyze("emailid", valid * 4 + ["x"] * 16).confidence_score >= unpenalised  # exactly 20 %: not contradicted
    assert analyze("emailid", valid * 3 + ["x"] * 17).confidence_score < unpenalised  # 15 %: contradicted


def test_contradicted_names_cannot_stay_confirmed_sensitive():
    for name, bad in [("emailid", "n/a"), ("mob_no", "unknown"), ("pan_no", "none"), ("aadhaar_no", "missing"),
                      ("ssn", "tbd"), ("card_no", "null")]:
        f = analyze(name, [bad] * 10)
        assert f.classification is Classification.REVIEW_REQUIRED and f.confidence_score < 70, name


# =========================================================================== 2. classification priority
def _cand(detected: D, *, unmasked: float = 1.0, masked: float = 0.0) -> eng._Candidate:
    return eng._Candidate(detected, 0.9, ["x"], unmasked_support=unmasked, masked_share=masked)


def _classify(detected: D, score: int, *, table: str = "customers", column: str = "some_col", **kw):
    col = _col(column)
    return eng._classify(_table(table, col), col, _cand(detected, **kw), score, None)[0]


@pytest.mark.parametrize("score, expected", [
    (40, Classification.REVIEW_REQUIRED), (69, Classification.REVIEW_REQUIRED), (70, Classification.PII_HIGH),
    (89, Classification.PII_HIGH), (90, Classification.PII_HIGH), (99, Classification.PII_HIGH),
])
def test_pii_type_is_confirmed_only_from_score_70(score, expected):
    assert _classify(D.PAN, score) is expected


@pytest.mark.parametrize("score, expected", [
    (69, Classification.REVIEW_REQUIRED), (70, Classification.FINANCIAL_CONFIDENTIAL),
    (99, Classification.FINANCIAL_CONFIDENTIAL),
])
def test_financial_type_is_confirmed_only_from_score_70(score, expected):
    assert _classify(D.BANK_BALANCE, score) is expected


@pytest.mark.parametrize("score", [40, 69, 70, 90, 99])
def test_free_text_is_review_required_at_every_score(score):
    assert _classify(D.FREE_TEXT, score) is Classification.REVIEW_REQUIRED


@pytest.mark.parametrize("detected", sorted(ORG_SENSITIVE_TYPES, key=lambda d: d.value))
@pytest.mark.parametrize("table", ["branches", "bank_branch_master", "merchants", "offices"])
def test_organisation_reference_data_is_review_required_even_at_maximum_confidence(detected, table):
    assert _classify(detected, 99, table=table) is Classification.REVIEW_REQUIRED


def test_organisation_rule_does_not_swallow_personal_identifiers_in_other_types():
    assert _classify(D.PAN, 99, table="branches") is Classification.PII_HIGH
    assert _classify(D.EMAIL, 99, table="customers") is Classification.PII_HIGH


@pytest.mark.parametrize("detected", [D.AADHAAR, D.CARD_NUMBER])
def test_mostly_masked_values_never_confirm_even_at_maximum_confidence(detected):
    assert _classify(detected, 99, unmasked=0.0, masked=1.0) is Classification.REVIEW_REQUIRED
    assert _classify(detected, 99, unmasked=0.09, masked=0.5) is Classification.REVIEW_REQUIRED  # boundary
    assert _classify(detected, 99, unmasked=0.1, masked=0.5) is not Classification.REVIEW_REQUIRED  # 10 % real values
    assert _classify(detected, 99, unmasked=0.09, masked=0.49) is not Classification.REVIEW_REQUIRED
    assert _classify(detected, 99, unmasked=1.0, masked=0.0) is not Classification.REVIEW_REQUIRED


def test_mandatory_review_rules_apply_together_and_each_one_alone_is_enough():
    assert _classify(D.EMAIL, 95, table="branches", unmasked=0.0, masked=1.0) is Classification.REVIEW_REQUIRED
    assert _classify(D.FREE_TEXT, 95, table="branches") is Classification.REVIEW_REQUIRED
    assert _classify(D.AADHAAR, 69, unmasked=1.0) is Classification.REVIEW_REQUIRED


def _patched_engine(monkeypatch, p: float, detected: D = D.EMAIL):
    def fake(d, col, texts, rules, suppressed_out):
        return eng._Candidate(detected, p, ["synthetic evidence"]) if d is detected else None

    monkeypatch.setattr(eng, "_evaluate_type", fake)


@pytest.mark.parametrize("p, detected_type, classification, level, score", [
    (0.3949, "NONE", Classification.NON_SENSITIVE, ConfidenceLevel.LOW, 39),
    (0.395, "EMAIL", Classification.REVIEW_REQUIRED, ConfidenceLevel.LOW, 40),
    (0.6949, "EMAIL", Classification.REVIEW_REQUIRED, ConfidenceLevel.LOW, 69),
    (0.695, "EMAIL", Classification.PII_HIGH, ConfidenceLevel.MEDIUM, 70),
    (0.8949, "EMAIL", Classification.PII_HIGH, ConfidenceLevel.MEDIUM, 89),
    (0.895, "EMAIL", Classification.PII_HIGH, ConfidenceLevel.HIGH, 90),
    (0.9999, "EMAIL", Classification.PII_HIGH, ConfidenceLevel.HIGH, 99),
])
def test_score_boundaries_drive_classification_level_and_type_consistently(
    monkeypatch, p, detected_type, classification, level, score
):
    _patched_engine(monkeypatch, p)
    f = analyze("zz_unrelated", [])
    assert (f.detected_type, f.classification, f.confidence_level, f.confidence_score) == (
        detected_type, classification, level, score)


def test_review_candidates_below_forty_are_not_sensitive_and_free_text_uses_the_same_boundary(monkeypatch):
    # a free-text candidate at p = 0.395 (score 40) is kept; at 0.3949 (score 39) it is dropped
    for p, kept in [(0.395, True), (0.3949, False)]:
        monkeypatch.setattr(eng, "_free_text_candidate", lambda *a, _p=p, **k: eng._Candidate(D.FREE_TEXT, _p, ["x"]))
        f = analyze("zz_unrelated", [])
        assert (f.classification is Classification.REVIEW_REQUIRED) is kept
        assert (f.detected_type == "FREE_TEXT") is kept


def test_equal_scores_are_resolved_deterministically(monkeypatch):
    def fake(d, col, texts, rules, suppressed_out):
        return eng._Candidate(d, 0.8, ["tie"]) if d in (D.EMAIL, D.PAN, D.MOBILE_NUMBER) else None

    monkeypatch.setattr(eng, "_evaluate_type", fake)
    results = {analyze("zz_unrelated", []).detected_type for _ in range(5)}
    assert results == {"PAN"}  # highest score, then the type name that sorts last: stable run to run


def test_conflicting_evidence_the_strongest_candidate_wins_and_weaker_never_leaks_in():
    # the name says account number but the values are valid PANs: PAN evidence (0.93) beats the name (0.9 x 0.35)
    f = analyze("acct_no", [PAN_OK] * 20)
    assert f.detected_type == "PAN" and f.classification is Classification.PII_HIGH
    # a PAN-named column holding mobile numbers: the contradicted name loses, MOBILE is only a review candidate
    f = analyze("pan_no", [MOBILE_OK] * 20)
    assert f.detected_type == "MOBILE_NUMBER" and f.classification is Classification.REVIEW_REQUIRED
    # identifier-lookalike names suppress value-only promotion even when the values pass strict checksums
    for name, values in [("rrn", [AADHAAR_OK, AADHAAR_OK2] * 15), ("txn_id", [CARD_OK, CARD_MC] * 15)]:
        f = analyze(name, values)
        assert f.detected_type == "TRANSACTION_REFERENCE" and f.detected_type not in ("AADHAAR", "CARD_NUMBER")


def test_foreign_key_evidence_can_only_produce_review_required_even_for_a_very_strong_parent():
    from app.schemas.database import ForeignKeyInfo

    parent = _table("kyc", _col("aadhaar_no"))
    child = _table("audit", _col("ref_x", fks=[ForeignKeyInfo(
        constrained_columns=["ref_x"], referred_table="kyc", referred_columns=["aadhaar_no"])]))
    findings, probs = {}, {}
    for t, rows in ((parent, [AADHAAR_OK, AADHAAR_OK2] * 10), (child, ["abc"] * 10)):
        f, p = eng.analyze_column(t, t.columns[0], rows)
        findings[(t.schema_name, t.table_name, t.columns[0].name)] = f
        probs[(t.schema_name, t.table_name, t.columns[0].name)] = p
    assert findings[("main", "kyc", "aadhaar_no")].classification is Classification.PII_HIGH
    eng._apply_fk_propagation([parent, child], findings, probs)
    got = findings[("main", "audit", "ref_x")]
    assert got.detected_type == "AADHAAR" and got.classification is Classification.REVIEW_REQUIRED


NAMES = ["emailid", "email", "mob_no", "phone", "aadhaar_no", "pan_no", "ssn", "ifsc", "pincode", "card_no", "cvv",
         "account_no", "dob", "cust_nm", "addr", "rrn", "txn_id", "ref_no", "notes", "remarks", "curr_bal",
         "amount_inr", "col_7", "customer_id", "status", "city", "branch_email", "kyc_meta"]
VALUE_SETS = {
    "empty": [],
    "email": [EMAIL_OK] * 12,
    "mobile": [MOBILE_OK] * 12,
    "aadhaar": [AADHAAR_OK, AADHAAR_OK2] * 6,
    "aadhaar_masked": [f"XXXX XXXX {AADHAAR_OK[8:]}"] * 12,
    "pan": [PAN_OK] * 12,
    "card": [CARD_OK, CARD_MC] * 6,
    "digits12": ["123456789012"] * 12,
    "words": ["approved after review of the documents provided"] * 12,
    "garbage": ["n/a"] * 12,
    "mixed": [EMAIL_OK, MOBILE_OK, "x", "y"] * 3,
}


@pytest.mark.parametrize("table", ["customers", "branches"])
def test_classification_invariants_hold_for_every_name_and_value_combination(table):
    for name, (vname, values) in itertools.product(NAMES, VALUE_SETS.items()):
        f = analyze(name, values, table=table)
        where = (name, vname, table, f.detected_type, f.classification.value, f.confidence_score)
        assert 0 <= f.confidence_score <= 99, where
        assert f.confidence_level is level_for(f.confidence_score), where
        assert f.reasons, where
        assert (f.classification is Classification.NON_SENSITIVE) == (f.detected_type == "NONE") == (f.confidence_score < 40), where
        if f.classification is Classification.PII_HIGH:
            assert D(f.detected_type) in PII_TYPES and f.confidence_score >= 70, where
        if f.classification is Classification.FINANCIAL_CONFIDENTIAL:
            assert D(f.detected_type) in FINANCIAL_TYPES and f.confidence_score >= 70, where
        if f.detected_type == "FREE_TEXT":
            assert f.classification is Classification.REVIEW_REQUIRED, where
        if table == "branches" and f.detected_type != "NONE" and D(f.detected_type) in ORG_SENSITIVE_TYPES:
            assert f.classification is Classification.REVIEW_REQUIRED, where
        if f.detected_type in ("AADHAAR", "CARD_NUMBER") and vname == "aadhaar_masked":
            assert f.classification is Classification.REVIEW_REQUIRED, where
        if name in ("rrn", "txn_id", "ref_no") and vname in ("aadhaar", "card", "digits12", "mobile"):
            assert f.detected_type not in ("AADHAAR", "CARD_NUMBER", "MOBILE_NUMBER"), where


# =========================================================================== 3. active-column uniqueness
def _tag_row(**kw) -> ColumnTag:
    base = dict(connection_name=CONN, schema_name="main", table_name="customers", column_name="emailid",
                detected_type="EMAIL", classification="PII_HIGH", confidence_score=99, confidence_level="HIGH",
                detection_reasons="[]", is_active=True)
    return ColumnTag(**{**base, **kw})


def test_the_partial_unique_index_is_scoped_to_connection_schema_table_and_column(meta):
    _s, engine = meta
    with engine.connect() as c:
        ddl = c.execute(text("SELECT sql FROM sqlite_master WHERE name = 'uq_column_tags_active_column'")).scalar_one()
    normalised = " ".join(ddl.split()).lower()
    assert "create unique index" in normalised
    assert "(connection_name, schema_name, table_name, column_name)" in normalised
    assert normalised.endswith("where is_active = 1")
    # and it is exactly the index SQLite reports: unique, partial, four columns in that order
    with engine.connect() as c:
        info = c.execute(text("PRAGMA index_list('column_tags')")).mappings().all()
        cols = [r["name"] for r in c.execute(text("PRAGMA index_info('uq_column_tags_active_column')")).mappings()]
    entry = next(r for r in info if r["name"] == "uq_column_tags_active_column")
    assert entry["unique"] == 1 and entry["partial"] == 1
    assert cols == ["connection_name", "schema_name", "table_name", "column_name"]


def test_identical_table_and_column_names_on_different_connections_do_not_collide(session):
    a, b = new_run(session, CONN), new_run(session, PG_CONN)
    store.complete_scan(session, a.scan_id, outcome(finding(), finding(column="mob_no", detected="MOBILE_NUMBER")))
    store.complete_scan(session, b.scan_id, outcome(finding(), finding(column="mob_no", detected="MOBILE_NUMBER")))
    active = session.scalars(select(ColumnTag).where(ColumnTag.is_active.is_(True))).all()
    assert len(active) == 4
    assert {(t.connection_name, t.column_name) for t in active} == {
        (c, col) for c in (CONN, PG_CONN) for col in ("emailid", "mob_no")}
    # rescanning one connection retires only ITS rows and leaves the other connection's classification active
    again = new_run(session, CONN)
    store.complete_scan(session, again.scan_id, outcome(finding(score=80)))
    active = session.scalars(select(ColumnTag).where(ColumnTag.is_active.is_(True))).all()
    by_conn = {c: sorted(t.column_name for t in active if t.connection_name == c) for c in (CONN, PG_CONN)}
    assert by_conn == {CONN: ["emailid"], PG_CONN: ["emailid", "mob_no"]}
    assert {t.scan_id for t in active if t.connection_name == PG_CONN} == {b.scan_id}
    listed, total = store.list_active_sensitive(session, store.TagFilters(connection_name=PG_CONN), page=1, page_size=50)
    assert total == 2 and {t.connection_name for t, _ in listed} == {PG_CONN}


def test_the_database_enforces_uniqueness_per_scope_not_globally(session):
    a, b = new_run(session, CONN), new_run(session, PG_CONN)
    store.complete_scan(session, a.scan_id, outcome(finding()))
    # same table+column, different connection: allowed (b is another connection)
    session.add(_tag_row(connection_name=PG_CONN, scan_id=b.scan_id))
    session.commit()
    # same connection and column, different schema: allowed
    session.add(_tag_row(schema_name="public", scan_id=a.scan_id))
    session.commit()
    # same connection, schema and column but a different table / column: allowed
    session.add(_tag_row(table_name="accounts", scan_id=a.scan_id))
    session.add(_tag_row(column_name="other", scan_id=a.scan_id))
    session.commit()
    # an inactive duplicate is history, not a conflict
    session.add(_tag_row(scan_id=a.scan_id, is_active=False, schema_name="archive"))
    session.add(_tag_row(scan_id=a.scan_id, is_active=False, schema_name="archive", table_name="t2"))
    session.commit()
    # a second ACTIVE row for the very same (connection, schema, table, column) is refused, in either scan
    for scan in (a.scan_id, b.scan_id):
        session.add(_tag_row(scan_id=scan))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_same_schema_scan_of_one_connection_retires_only_that_schema(session):
    run = new_run(session, CONN)
    store.complete_scan(session, run.scan_id, outcome(finding()))
    session.add(_tag_row(schema_name="public", scan_id=run.scan_id))  # another schema of the same connection
    session.commit()
    nxt = new_run(session, CONN)
    store.complete_scan(session, nxt.scan_id, outcome(finding(score=85)))
    rows = session.scalars(select(ColumnTag).where(ColumnTag.is_active.is_(True))).all()
    assert {(t.schema_name, t.scan_id) for t in rows} == {("main", nxt.scan_id), ("public", run.scan_id)}


# =========================================================================== 4. stale, concurrent and failed scans
@pytest.fixture(autouse=True)
def _clean_live_registry():
    yield
    for scan_id in store.live_scan_ids():
        store.mark_finished(scan_id)


def test_a_scan_younger_than_thirty_minutes_is_never_stale(session):
    run = new_run(session)
    session.execute(update(ScanRun).where(ScanRun.scan_id == run.scan_id).values(
        started_at=utcnow() - store.STALE_AFTER + dt.timedelta(minutes=1)))
    session.commit()
    with pytest.raises(store.ScanConflictError):
        new_run(session)
    assert store.get_scan(session, run.scan_id).status == "running"


def test_a_scan_older_than_thirty_minutes_with_no_live_job_is_failed_and_replaced(session):
    run = new_run(session)
    session.execute(update(ScanRun).where(ScanRun.scan_id == run.scan_id).values(
        started_at=utcnow() - store.STALE_AFTER - dt.timedelta(seconds=5)))
    session.commit()
    fresh = new_run(session)
    session.expire_all()
    old = store.get_scan(session, run.scan_id)
    assert old.status == "failed" and old.completed_at is not None and old.error_summary
    assert fresh.status == "running"


def test_a_genuinely_active_long_running_scan_is_never_marked_failed(session):
    run = new_run(session)
    session.execute(update(ScanRun).where(ScanRun.scan_id == run.scan_id).values(
        started_at=utcnow() - dt.timedelta(hours=5)))
    session.commit()
    store.mark_live(run.scan_id)  # its job is executing in this process
    for _ in range(3):
        with pytest.raises(store.ScanConflictError):
            new_run(session)
    session.expire_all()
    assert store.get_scan(session, run.scan_id).status == "running"
    store.mark_finished(run.scan_id)  # the job ended without recording an outcome (process-internal crash)
    fresh = new_run(session)
    session.expire_all()
    assert store.get_scan(session, run.scan_id).status == "failed" and fresh.status == "running"


def test_staleness_is_scoped_to_the_connection_being_scanned(session):
    other = new_run(session, PG_CONN)
    session.execute(update(ScanRun).where(ScanRun.scan_id == other.scan_id).values(
        started_at=utcnow() - dt.timedelta(hours=2)))
    session.commit()
    new_run(session, CONN)  # creating a scan of another connection must not touch this one
    session.expire_all()
    assert store.get_scan(session, other.scan_id).status == "running"


def test_concurrent_scan_requests_for_one_connection_start_exactly_one_scan(meta):
    _s, engine = meta
    workers = 8
    barrier = threading.Barrier(workers)
    results: list[object] = []
    lock = threading.Lock()

    def attempt():
        with Session(engine, expire_on_commit=False) as s:
            barrier.wait(timeout=10)
            try:
                outcome_ = store.create_scan_run(s, connection_name=CONN, database_type="sqlite", schema_name="main",
                                                 sample_size=100, started_by="racer")
            except Exception as exc:  # noqa: BLE001 - classified below
                outcome_ = exc
        with lock:
            results.append(outcome_)

    threads = [threading.Thread(target=attempt) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    started = [r for r in results if isinstance(r, ScanRun)]
    conflicts = [r for r in results if isinstance(r, store.ScanConflictError)]
    others = [r for r in results if not isinstance(r, (ScanRun, store.ScanConflictError))]
    assert len(results) == workers and not others, others
    assert len(started) == 1 and len(conflicts) == workers - 1
    with Session(engine) as s:
        assert s.scalar(select(func.count()).select_from(ScanRun).where(ScanRun.status == "running")) == 1


def test_concurrent_requests_on_different_connections_both_start(meta):
    _s, engine = meta
    barrier = threading.Barrier(2)
    out: dict[str, object] = {}

    def attempt(name):
        with Session(engine, expire_on_commit=False) as s:
            barrier.wait(timeout=10)
            try:
                out[name] = store.create_scan_run(s, connection_name=name, database_type="sqlite", schema_name="main",
                                                  sample_size=100, started_by="racer")
            except Exception as exc:  # noqa: BLE001
                out[name] = exc

    threads = [threading.Thread(target=attempt, args=(n,)) for n in (CONN, PG_CONN)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert all(isinstance(r, ScanRun) for r in out.values()), out


class _BlockingConnector(FakeConnector):
    """Holds the scan inside ``sample_rows`` until the test releases it."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.entered = threading.Event()
        self.release = threading.Event()

    def sample_rows(self, *a, **k):
        self.entered.set()
        assert self.release.wait(timeout=30)
        return super().sample_rows(*a, **k)


def _tables(email_values=None):
    rows = [{"emailid": f"user{i}@example.test"} for i in range(20)] if email_values is None else email_values
    return {"customers": ([_col("emailid")], rows)}


def test_a_running_job_survives_a_competing_request_and_still_completes(meta, session):
    _s, engine = meta
    run = new_run(session)
    connector = _BlockingConnector(_tables())
    worker = threading.Thread(target=run_scan_job, args=(run.scan_id, connector, "main", 100, _factory(engine)))
    worker.start()
    try:
        assert connector.entered.wait(timeout=30)
        session.execute(update(ScanRun).where(ScanRun.scan_id == run.scan_id).values(
            started_at=utcnow() - dt.timedelta(hours=3)))  # looks ancient, but the job is alive
        session.commit()
        with pytest.raises(store.ScanConflictError):
            new_run(session)
    finally:
        connector.release.set()
        worker.join(timeout=30)
    session.expire_all()
    done = store.get_scan(session, run.scan_id)
    assert done.status == "completed" and done.error_summary is None
    assert not store.live_scan_ids()  # released after the job ended
    assert new_run(session).status == "running"  # a finished scan no longer blocks


def test_failure_after_a_good_scan_keeps_the_previous_active_results_and_recovers(meta, session):
    _s, engine = meta
    good = new_run(session)
    run_scan_job(good.scan_id, FakeConnector(_tables()), "main", 100, _factory(engine))
    session.expire_all()
    assert store.get_scan(session, good.scan_id).status == "completed"
    before = sorted((t.column_name, t.scan_id, t.confidence_score) for t in session.scalars(
        select(ColumnTag).where(ColumnTag.is_active.is_(True))))

    bad = new_run(session)  # the next scan fails while reading the database
    run_scan_job(bad.scan_id, FakeConnector(_tables(), fail_on="customers"), "main", 100, _factory(engine))
    session.expire_all()
    failed = store.get_scan(session, bad.scan_id)
    assert failed.status == "failed" and failed.error_summary and failed.completed_at is not None
    assert not store.live_scan_ids()
    after = sorted((t.column_name, t.scan_id, t.confidence_score) for t in session.scalars(
        select(ColumnTag).where(ColumnTag.is_active.is_(True))))
    assert after == before and all(row[1] == good.scan_id for row in after)  # previous results untouched
    assert session.scalars(select(ColumnTag).where(ColumnTag.scan_id == bad.scan_id)).all() == []

    recovered = new_run(session)  # a failed scan does not block the next attempt
    run_scan_job(recovered.scan_id, FakeConnector(_tables()), "main", 100, _factory(engine))
    session.expire_all()
    assert store.get_scan(session, recovered.scan_id).status == "completed"
    active = session.scalars(select(ColumnTag).where(ColumnTag.is_active.is_(True))).all()
    assert {t.scan_id for t in active} == {recovered.scan_id} and len(active) == 1
    assert len(session.scalars(select(ColumnTag)).all()) == 2  # history of both good scans kept


def test_a_failure_while_storing_results_rolls_back_and_keeps_the_previous_active_results(meta, session, monkeypatch):
    _s, engine = meta
    good = new_run(session)
    store.complete_scan(session, good.scan_id, outcome(finding(), finding(column="mob_no", detected="MOBILE_NUMBER")))
    bad = new_run(session)
    duplicate = ScanOutcome(findings=[finding(), finding()], tables_scanned=1, columns_scanned=2)  # violates a UNIQUE
    monkeypatch.setattr(scan_service, "scan_schema", lambda *a, **k: duplicate)
    run_scan_job(bad.scan_id, FakeConnector(_tables()), "main", 100, _factory(engine))
    session.expire_all()
    assert store.get_scan(session, bad.scan_id).status == "failed"
    active = session.scalars(select(ColumnTag).where(ColumnTag.is_active.is_(True))).all()
    assert {t.scan_id for t in active} == {good.scan_id} and len(active) == 2
    assert session.scalars(select(ColumnTag).where(ColumnTag.scan_id == bad.scan_id)).all() == []


def test_a_scan_that_was_failed_by_someone_else_cannot_later_overwrite_results(meta, session):
    """e.g. another process declared the run stale: when the slow job finally ends it must change nothing."""
    _s, engine = meta
    good = new_run(session)
    store.complete_scan(session, good.scan_id, outcome(finding(score=99)))
    run = new_run(session)
    connector = _BlockingConnector(_tables())
    worker = threading.Thread(target=run_scan_job, args=(run.scan_id, connector, "main", 100, _factory(engine)))
    worker.start()
    try:
        assert connector.entered.wait(timeout=30)
        store.fail_scan(session, run.scan_id, "The scan did not finish and was marked failed.")
    finally:
        connector.release.set()
        worker.join(timeout=30)
    session.expire_all()
    late = store.get_scan(session, run.scan_id)
    assert late.status == "failed" and late.error_summary == "The scan did not finish and was marked failed."
    assert session.scalars(select(ColumnTag).where(ColumnTag.scan_id == run.scan_id)).all() == []
    assert [t.scan_id for t in session.scalars(select(ColumnTag).where(ColumnTag.is_active.is_(True)))] == [good.scan_id]


# =========================================================================== 5. detection quality / cross-database consistency
@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), Decimal("NaN"), Decimal("Infinity"),
                                   Decimal("-Infinity")])
def test_non_finite_numbers_are_ignored_not_fatal(value):
    assert v.to_text(value) is None  # PostgreSQL float8 / numeric can hold these; int(nan) used to raise
    f = analyze("card_no", [value] * 5, normalized=T.FLOAT, original="DOUBLE PRECISION")
    assert f.confidence_score < 70 and f.classification is not Classification.PII_HIGH


def test_a_scan_survives_non_finite_numbers_in_the_sample():
    rows = [{"amount": float("nan")}, {"amount": float("inf")}, {"amount": 12.5}]
    out = eng.scan_schema(FakeConnector({"t": ([_col("amount", T.FLOAT, "DOUBLE PRECISION")], rows)}), "main", 100)
    assert out.tables_scanned == 1 and len(out.findings) == 1


# the same logical value as SQLite hands it over (text / int / float) and as psycopg2 does (Decimal / date / UUID ...)
REPRESENTATIONS = [
    ("emailid", T.TEXT, "TEXT", EMAIL_OK, "CHAR(40)", EMAIL_OK.ljust(40)),
    ("mob_no", T.TEXT, "TEXT", MOBILE_OK, "BIGINT", int(MOBILE_OK)),
    ("mob_no", T.TEXT, "TEXT", MOBILE_OK, "NUMERIC(10,0)", Decimal(MOBILE_OK)),
    ("pincode", T.TEXT, "TEXT", "411001", "INTEGER", 411001),
    ("dob_dt", T.TEXT, "TEXT", "1990-05-17", "DATE", dt.date(1990, 5, 17)),
    ("dob_dt", T.TEXT, "TEXT", "1990-05-17 00:00:00", "TIMESTAMP", dt.datetime(1990, 5, 17)),
    ("curr_bal", T.FLOAT, "REAL", 1500.0, "NUMERIC(15,2)", Decimal("1500.00")),
    ("account_no", T.TEXT, "TEXT", "123456789012", "NUMERIC(12,0)", Decimal("123456789012")),
    ("pan_no", T.TEXT, "TEXT", PAN_OK, "CHAR(12)", PAN_OK.ljust(12)),
]


@pytest.mark.parametrize("name, sq_type, sq_orig, sq_value, pg_orig, pg_value", REPRESENTATIONS)
def test_sqlite_and_postgresql_value_representations_give_identical_findings(
    name, sq_type, sq_orig, sq_value, pg_orig, pg_value
):
    pg_type = {"BIGINT": T.BIGINT, "INTEGER": T.INTEGER, "DATE": T.DATE, "TIMESTAMP": T.TIMESTAMP}.get(
        pg_orig, T.DECIMAL if pg_orig.startswith("NUMERIC") else T.TEXT)
    sq = analyze(name, [sq_value] * 25, normalized=sq_type, original=sq_orig)
    pg = analyze(name, [pg_value] * 25, normalized=pg_type, original=pg_orig)
    assert (sq.detected_type, sq.classification, sq.confidence_score) == (
        pg.detected_type, pg.classification, pg.confidence_score), (name, sq, pg)


def test_json_and_uuid_representations_are_equivalent_across_drivers():
    as_text = ['{"pan": "XQZPK4321M", "note": "x"}'] * 10
    as_dict = [{"pan": "XQZPK4321M", "note": "x"}] * 10  # psycopg2 returns JSONB as dict
    a = analyze("kyc_meta", as_text, normalized=T.JSON, original="JSON")
    b = analyze("kyc_meta", as_dict, normalized=T.JSON, original="JSONB")
    assert (a.detected_type, a.classification, a.confidence_score) == (b.detected_type, b.classification, b.confidence_score)
    ids = [str(uuid.uuid4()) for _ in range(20)]
    assert analyze("row_uuid", ids).classification is Classification.NON_SENSITIVE
    assert analyze("row_uuid", [uuid.UUID(i) for i in ids]).classification is Classification.NON_SENSITIVE


def test_false_positive_guards_on_look_alike_values():
    cases = [
        ("order_id", [AADHAAR_OK, AADHAAR_OK2] * 15),  # 12-digit checksum-valid numbers under a generic id name
        ("reference_x", ["123456789012"] * 30),
        ("order_no", ["1234567890", "2345678901"] * 15),  # 10 digits that do not start with 6-9 are not mobiles
        ("customer_id", list(range(1, 31))),
        ("otp", [123456] * 30),
        ("status", ["ACTIVE", "CLOSED"] * 15),
        ("username", ["jane_doe", "john"] * 15),
        ("created_date", [dt.date(2020, 5, 17)] * 30),
    ]
    for name, values in cases:
        f = analyze(name, values, normalized=T.INTEGER if isinstance(values[0], int) else T.TEXT,
                    original="INTEGER" if isinstance(values[0], int) else "VARCHAR(40)")
        assert f.classification is Classification.NON_SENSITIVE, (name, f.detected_type, f.confidence_score)


def test_false_negative_guards_on_real_world_formats():
    cases = {
        ("mob_no", "+91 98765 12345"): "MOBILE_NUMBER",
        ("aadhaar_no", "2345 6789 0123"): "AADHAAR",
        ("pan", PAN_OK.lower()): "PAN",
        ("ifsc", "sbin0001234"): "IFSC",
        ("ssn", "123456789"): "SSN",
        ("card_no", "-".join(CARD_OK[i:i + 4] for i in range(0, 16, 4))): "CARD_NUMBER",
        ("x_code", AADHAAR_OK): "AADHAAR",  # unnamed column: values alone
    }
    for (name, value), expected in cases.items():
        f = analyze(name, [value] * 30, table="accounts" if name == "ifsc" else "customers")
        assert f.detected_type == expected, (name, f.detected_type)
        assert f.classification is not Classification.NON_SENSITIVE


def test_partially_masked_card_and_aadhaar_columns_stay_review_candidates():
    for name, value in [("card_no", f"XXXX-XXXX-XXXX-{CARD_OK[12:]}"), ("card_no", CARD_OK[:6] + "******" + CARD_OK[12:]),
                        ("aadhaar_no", f"XXXX XXXX {AADHAAR_OK[8:]}")]:
        f = analyze(name, [value] * 30)
        assert f.classification is Classification.REVIEW_REQUIRED, (name, f.classification)
        assert any("masked" in r for r in f.reasons), name


def test_free_text_fields_are_always_review_candidates_and_never_confirmed():
    text_with_ids = [f"customer aadhaar {AADHAAR_OK} pan {PAN_OK} mail {EMAIL_OK}"] * 12
    for name in ("ticket_text", "notes", "remarks", "extra_info", "narration", "counterparty"):
        f = analyze(name, text_with_ids)
        assert f.detected_type == "FREE_TEXT" and f.classification is Classification.REVIEW_REQUIRED, name
        blob = json.dumps(list(f.reasons))
        assert AADHAAR_OK not in blob and PAN_OK not in blob and EMAIL_OK not in blob, name
