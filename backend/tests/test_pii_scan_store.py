"""Phase 3 tests: metadata persistence (scan_runs / column_tags), migration, scan jobs and failure handling.

Only temporary metadata databases are used. Scans run against a fake in-memory connector.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import timedelta

import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, clear_settings_cache
from app.core.database import MetaBase, build_meta_engine, reset_engine_caches
from app.models.meta import ColumnTag, ScanRun, SchemaVersion, utcnow
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.seed import default_connection_descriptors, seed_connection_descriptors
from app.services.scanner import store
from app.services.scanner.service import run_scan_job
from app.services.scanner.types import Classification, ColumnFinding, ConfidenceLevel, ScanOutcome, level_for
from tests.test_pii_detection import FakeConnector, _col

CONN = "saffron_bank_sqlite"


@pytest.fixture
def meta(monkeypatch, tmp_path):
    path = tmp_path / "data" / "maskx_meta.db"
    monkeypatch.setenv("META_DB_PATH", str(path))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(tmp_path / "bank.db"))
    clear_settings_cache()
    reset_engine_caches()
    settings = Settings(_env_file=None)
    initialize_meta_database(settings)
    engine = build_meta_engine(settings)
    with Session(engine) as s:
        seed_connection_descriptors(s, default_connection_descriptors(settings))
        s.commit()
    yield settings, engine
    engine.dispose()


@pytest.fixture
def session(meta):
    _settings, engine = meta
    with Session(engine, expire_on_commit=False) as s:
        yield s


def finding(table="customers", column="emailid", detected="EMAIL", cls=Classification.PII_HIGH, score=99,
            reasons=("Column name matches.",)) -> ColumnFinding:
    return ColumnFinding("main", table, column, detected, cls, score, level_for(score), tuple(reasons))


def outcome(*findings: ColumnFinding) -> ScanOutcome:
    tables = {f.table_name for f in findings}
    return ScanOutcome(findings=list(findings), tables_scanned=len(tables), columns_scanned=len(findings))


def new_run(session, name=CONN, sample=100):
    return store.create_scan_run(session, connection_name=name, database_type="sqlite", schema_name="main",
                                 sample_size=sample, started_by="tester")


# =========================================================================== schema / migration
def test_schema_has_the_new_tables_indexes_and_constraints(meta):
    _s, engine = meta
    insp = inspect(engine)
    assert {"scan_runs", "column_tags"} <= set(insp.get_table_names())
    runs = {c["name"] for c in insp.get_columns("scan_runs")}
    assert {"scan_id", "connection_name", "database_type", "status", "started_at", "completed_at", "tables_scanned",
            "columns_scanned", "sensitive_columns_found", "high_confidence_count", "medium_confidence_count",
            "low_confidence_count", "error_summary"} <= runs
    tags = {c["name"] for c in insp.get_columns("column_tags")}
    assert {"id", "connection_name", "schema_name", "table_name", "column_name", "detected_type", "classification",
            "confidence_score", "confidence_level", "detection_reasons", "scan_id", "created_at", "updated_at"} <= tags
    assert not any(n in {"sample", "samples", "value", "values", "sample_values", "raw_value"} for n in tags | runs)
    idx = {i["name"]: i for i in insp.get_indexes("column_tags")}
    assert "uq_column_tags_active_column" in idx and idx["uq_column_tags_active_column"]["unique"]
    assert {fk["referred_table"] for fk in insp.get_foreign_keys("column_tags")} == {"db_connections", "scan_runs"}
    assert {fk["referred_table"] for fk in insp.get_foreign_keys("scan_runs")} == {"db_connections"}
    with Session(engine) as s:
        assert [v.version for v in s.scalars(select(SchemaVersion))] == [7]  # fresh install records the current version


def test_existing_version_1_database_is_upgraded_without_touching_existing_data(monkeypatch, tmp_path):
    path = tmp_path / "data" / "maskx_meta.db"
    monkeypatch.setenv("META_DB_PATH", str(path))
    clear_settings_cache()
    settings = Settings(_env_file=None)
    path.parent.mkdir(parents=True)
    # build a genuine version-1 database: only the four Phase 2C tables, schema version 1, one user
    engine = build_meta_engine(settings)
    v1 = ["schema_version", "app_users", "app_credentials", "db_connections"]
    MetaBase.metadata.create_all(engine, tables=[MetaBase.metadata.tables[t] for t in v1])
    with engine.begin() as c:
        c.execute(text("INSERT INTO schema_version (version, description) VALUES (1, 'initial')"))
        c.execute(text("INSERT INTO app_users (username, display_name, role, is_active) "
                       "VALUES ('old_user', 'Old User', 'Admin', 1)"))
    engine.dispose()

    report = initialize_meta_database(settings)
    # v1 -> v2 (Phase 3 tables) and then the strict v2 -> v3 migration (Phase 4A policy tables)
    assert sorted(report.created_tables) == [
        "column_tags", "masking_policies", "masking_policy_versions", "query_audit_log", "risk_events", "risk_policies",
        "risk_policy_history", "scan_runs",
    ] and report.version_row_created
    again = initialize_meta_database(settings)
    assert again.created_tables == [] and not again.version_row_created  # idempotent

    con = sqlite3.connect(path)
    try:
        assert [r[0] for r in con.execute("SELECT version FROM schema_version ORDER BY version")] == [1, 2, 3, 4, 5, 6, 7]
        assert con.execute("SELECT username FROM app_users").fetchall() == [("old_user",)]
    finally:
        con.close()


def test_database_constraints_reject_inconsistent_rows(session):
    run = new_run(session)
    store.complete_scan(session, run.scan_id, outcome(finding()))

    def tag(**kw):
        base = dict(connection_name=CONN, schema_name="main", table_name="t", column_name="c", detected_type="EMAIL",
                    classification="PII_HIGH", confidence_score=95, confidence_level="HIGH",
                    detection_reasons="[]", scan_id=run.scan_id, is_active=False)
        return ColumnTag(**{**base, **kw})

    for bad in [dict(classification="SECRET"), dict(confidence_level="HIGH", confidence_score=80),
                dict(confidence_score=101), dict(detection_reasons="not json"), dict(connection_name="nope"),
                dict(scan_id="0" * 36)]:
        session.add(tag(**bad))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    ts = utcnow()
    for bad in [dict(sample_size=501), dict(status="done"), dict(status="running", completed_at=ts),
                dict(status="completed", completed_at=None), dict(status="failed", completed_at=ts, error_summary=None),
                dict(database_type="oracle")]:
        base = dict(scan_id="a" * 36, connection_name="legacy", database_type="sqlite", schema_name="main",
                    status="running", sample_size=100)
        session.add(ScanRun(**{**base, "connection_name": CONN, **bad}))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


# =========================================================================== scan lifecycle
def test_only_one_running_scan_per_connection(session):
    first = new_run(session)
    with pytest.raises(store.ScanConflictError):
        new_run(session)
    store.complete_scan(session, first.scan_id, outcome(finding()))
    second = new_run(session)  # a finished scan no longer blocks
    assert second.status == "running" and second.scan_id != first.scan_id
    other = new_run(session, name="saffron_bank_postgresql")  # another connection is independent
    assert other.status == "running"


def test_stale_running_scans_are_failed_and_do_not_block(session):
    stale = new_run(session)
    stale.started_at = utcnow() - store.STALE_AFTER - timedelta(minutes=1)
    session.commit()
    fresh = new_run(session)
    session.refresh(stale)
    assert stale.status == "failed" and stale.completed_at is not None and "did not finish" in stale.error_summary
    assert fresh.status == "running"


def test_completed_scan_stores_results_and_counts_atomically(session):
    run = new_run(session)
    out = outcome(
        finding(column="emailid", score=99),
        finding(column="mob_no", detected="MOBILE_NUMBER", score=75),
        finding(column="notes", detected="FREE_TEXT", cls=Classification.REVIEW_REQUIRED, score=55),
        finding(column="city", detected="NONE", cls=Classification.NON_SENSITIVE, score=0),
    )
    store.complete_scan(session, run.scan_id, out)
    done = store.get_scan(session, run.scan_id)
    assert done.status == "completed" and done.completed_at is not None and done.error_summary is None
    assert (done.columns_scanned, done.sensitive_columns_found) == (4, 3)
    assert (done.high_confidence_count, done.medium_confidence_count, done.low_confidence_count) == (1, 1, 1)
    assert done.review_required_count == 1 and done.tables_total == done.tables_scanned == 1
    tags = session.scalars(select(ColumnTag).where(ColumnTag.scan_id == run.scan_id)).all()
    assert len(tags) == 4 and all(t.is_active for t in tags)
    assert json.loads(tags[0].detection_reasons) == ["Column name matches."]


def test_repeated_scans_keep_history_and_exactly_one_active_row_per_column(session):
    runs = []
    for score in (80, 95, 99):
        run = new_run(session)
        store.complete_scan(session, run.scan_id, outcome(finding(score=score), finding(column="mob_no", detected="MOBILE_NUMBER")))
        runs.append(run.scan_id)

    all_rows = session.scalars(select(ColumnTag)).all()
    assert len(all_rows) == 6  # history preserved: 3 scans x 2 columns
    active = [t for t in all_rows if t.is_active]
    assert len(active) == 2 and {t.scan_id for t in active} == {runs[-1]}
    assert {(t.table_name, t.column_name) for t in active} == {("customers", "emailid"), ("customers", "mob_no")}
    assert [r.scan_id for r in store.list_scans(session, connection_name=CONN, status=None, page=1, page_size=10)[0]] == runs[::-1]

    # the database itself refuses a second active row
    with pytest.raises(IntegrityError):
        session.add(ColumnTag(connection_name=CONN, schema_name="main", table_name="customers", column_name="emailid",
                              detected_type="EMAIL", classification="PII_HIGH", confidence_score=99,
                              confidence_level="HIGH", detection_reasons="[]", scan_id=runs[0], is_active=True))
        session.commit()
    session.rollback()


def test_a_removed_column_stops_being_active_after_the_next_scan(session):
    first = new_run(session)
    store.complete_scan(session, first.scan_id, outcome(finding(), finding(column="gone")))
    second = new_run(session)
    store.complete_scan(session, second.scan_id, outcome(finding()))
    active, _ = store.list_active_sensitive(session, store.TagFilters(), page=1, page_size=50)
    assert [t.column_name for t, _db in active] == ["emailid"]


def test_failed_scan_leaves_no_results_and_keeps_the_previous_active_classification(session):
    good = new_run(session)
    store.complete_scan(session, good.scan_id, outcome(finding()))
    bad = new_run(session)
    store.fail_scan(session, bad.scan_id, "Scan failed: database error.")
    failed = store.get_scan(session, bad.scan_id)
    assert failed.status == "failed" and failed.completed_at is not None and failed.error_summary
    assert failed.sensitive_columns_found == 0 and failed.columns_scanned == 0
    assert session.scalars(select(ColumnTag).where(ColumnTag.scan_id == bad.scan_id)).all() == []
    active, total = store.list_active_sensitive(session, store.TagFilters(), page=1, page_size=10)
    assert total == 1 and active[0][0].scan_id == good.scan_id


def test_storage_failure_rolls_back_everything_and_the_scan_never_looks_completed(session):
    good = new_run(session)
    store.complete_scan(session, good.scan_id, outcome(finding()))
    run = new_run(session)
    duplicate = outcome(finding(), finding())  # the same column twice violates uq_column_tags_scan_column
    with pytest.raises(IntegrityError):
        store.complete_scan(session, run.scan_id, duplicate)
    assert store.get_scan(session, run.scan_id).status == "running"  # not completed
    assert session.scalars(select(ColumnTag).where(ColumnTag.scan_id == run.scan_id)).all() == []
    assert [t.scan_id for t in session.scalars(select(ColumnTag).where(ColumnTag.is_active.is_(True)))] == [good.scan_id]


def test_failed_or_completed_scans_cannot_be_completed_again(session):
    run = new_run(session)
    store.fail_scan(session, run.scan_id, "x")
    with pytest.raises(store.ScanNotFoundError):
        store.complete_scan(session, run.scan_id, outcome(finding()))
    with pytest.raises(store.ScanNotFoundError):
        store.get_scan(session, "f" * 36)


# =========================================================================== background job
def _factory(engine):
    return lambda: Session(engine, expire_on_commit=False)


def test_scan_job_success_stores_findings(meta, session):
    _s, engine = meta
    fake = FakeConnector({"customers": ([_col("emailid"), _col("city")], [{"emailid": "a@example.test", "city": "Pune"}] * 20)})
    run = new_run(session)
    run_scan_job(run.scan_id, fake, "main", 100, _factory(engine))
    session.expire_all()
    done = store.get_scan(session, run.scan_id)
    assert done.status == "completed" and done.tables_scanned == 1 and done.columns_scanned == 2
    rows = {t.column_name: t for t in session.scalars(select(ColumnTag).where(ColumnTag.scan_id == run.scan_id))}
    assert rows["emailid"].detected_type == "EMAIL" and rows["city"].classification == "NON_SENSITIVE"


def test_scan_job_failure_is_recorded_sanitised_and_never_leaks(meta, session, caplog):
    _s, engine = meta
    caplog.set_level(logging.DEBUG)
    fake = FakeConnector({"customers": ([_col("emailid")], [{"emailid": "SENTINEL-FAIL@example.test"}])}, fail_on="customers")
    run = new_run(session)
    run_scan_job(run.scan_id, fake, "main", 100, _factory(engine))  # must not raise
    session.expire_all()
    failed = store.get_scan(session, run.scan_id)
    assert failed.status == "failed" and failed.completed_at is not None
    assert failed.error_summary == "Scan failed: unexpected error."
    for needle in ("SECRETPW", "postgresql://", "driver exploded", "SENTINEL-FAIL"):
        assert needle not in (failed.error_summary or "") and needle not in caplog.text
    assert session.scalars(select(ColumnTag).where(ColumnTag.scan_id == run.scan_id)).all() == []
    assert any("failed (RuntimeError)" in r.getMessage() for r in caplog.records)  # the TYPE only


def test_scan_job_rejects_an_invalid_sample_size_as_a_failed_scan(meta, session):
    _s, engine = meta
    run = new_run(session)
    run_scan_job(run.scan_id, FakeConnector({"t": ([_col("a")], [])}), "main", 100_000, _factory(engine))
    session.expire_all()
    assert store.get_scan(session, run.scan_id).status == "failed"
