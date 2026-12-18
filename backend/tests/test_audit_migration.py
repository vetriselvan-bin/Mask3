"""Phase 4B.5 - the explicit, additive, atomic schema-version 3 -> 4 migration (``query_audit_log``).

Only disposable databases under pytest's tmp_path are used: the real ``data/maskx_meta.db`` is never opened and the
migration is never applied to it by these tests.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest

import app.services.metadata.migrations_v4 as m4
from app.models.meta import AUDIT_TABLE_NAMES, QUERY_AUDIT_TRIGGERS, RISK_TABLE_NAMES
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.migrations import MigrationError, migrate_v2_to_v3, read_schema_versions
from app.services.metadata.migrations_v4 import migrate_v3_to_v4, preflight_v3_to_v4, v4_schema_problems
from app.services.metadata.migrations_v5 import v5_schema_problems
from app.services.metadata.paths import MetaDatabaseStateError
from tests.policy_meta_helpers import (
    build_v2_database,
    fingerprint,
    insert,
    make_settings,
    raw,
    sha256,
    table_names,
    trigger_names,
)


@pytest.fixture
def settings(monkeypatch, tmp_path):
    return make_settings(monkeypatch, tmp_path)


@pytest.fixture
def v3(settings) -> Path:
    path = build_v2_database(settings)
    migrate_v2_to_v3(settings)
    return path


def audit_row(**overrides):
    base = dict(
        execution_id="a" * 16, actor_id=1, actor_username="alice_admin", actor_role="Admin",
        connection_name="saffron_bank_sqlite", outcome="success", duration_ms=5, row_count=3, column_count=2,
        masked_count=1,
    )
    base.update(overrides)
    return base


# ---- the happy path ------------------------------------------------------------------------------------------------
def test_the_fixture_is_a_genuine_version_3_database(v3):
    assert read_schema_versions(v3) == (1, 2, 3)
    assert not (table_names(v3) & set(AUDIT_TABLE_NAMES))
    assert "trg_qal_no_update" not in trigger_names(v3)


def test_the_migration_adds_exactly_the_audit_table_and_triggers_and_touches_nothing_else(settings, v3):
    before = fingerprint(v3)
    report = migrate_v3_to_v4(settings)
    assert (report.from_version, report.to_version) == (3, 4)
    assert report.created_tables == sorted(AUDIT_TABLE_NAMES)
    assert report.created_triggers == sorted(QUERY_AUDIT_TRIGGERS)
    assert read_schema_versions(v3) == (1, 2, 3, 4)
    after = fingerprint(v3)
    old_objects = set(before["master"])
    assert old_objects <= set(after["master"]), "no existing schema object may be altered or removed"
    for table, rows in before["rows"].items():
        if table == "schema_version":
            assert after["rows"][table][: len(rows)] == rows and len(after["rows"][table]) == len(rows) + 1
        else:
            assert after["rows"][table] == rows, f"{table} must be untouched"
    assert after["rows"]["query_audit_log"] == []
    assert v4_schema_problems(v3) == []


def test_the_audit_table_has_no_column_that_could_hold_sql_or_values(settings, v3):
    migrate_v3_to_v4(settings)
    with raw(v3) as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(query_audit_log)")]
    assert cols == [
        "id", "execution_id", "request_id", "occurred_at", "actor_id", "actor_username", "actor_role",
        "connection_name", "outcome", "error_code", "duration_ms", "row_count", "column_count", "masked_count",
        "risk_floor", "risk_reason_code",
    ]
    assert not [c for c in cols if re.search(r"sql|param|value|result|query_text|password|secret|url|message", c)]


def test_check_only_reports_a_pending_v3_to_v4_without_writing(settings, v3):
    before = sha256(v3)
    report = initialize_meta_database(settings, check_only=True)
    assert report.check_only and report.recorded_version == 3 and not report.migrated
    assert sha256(v3) == before and not (table_names(v3) & set(AUDIT_TABLE_NAMES))
    preflight_v3_to_v4(v3)  # would not refuse
    assert sha256(v3) == before


def test_the_initialiser_upgrades_v3_to_v4_and_a_rerun_is_byte_identical(settings, v3):
    report = initialize_meta_database(settings)
    assert report.migrated and report.recorded_version == 3 and report.schema_version == 7  # 7 = Phase 4C.6.1
    assert set(AUDIT_TABLE_NAMES | RISK_TABLE_NAMES) <= set(report.created_tables)
    digest = sha256(v3)
    for _ in range(2):
        again = initialize_meta_database(settings)
        assert not again.migrated and again.created_tables == [] and again.recorded_version == 7
    assert sha256(v3) == digest


def test_a_fresh_install_has_the_audit_table_and_triggers(settings):
    report = initialize_meta_database(settings)
    assert report.created_file and report.schema_version == 7
    assert AUDIT_TABLE_NAMES <= table_names(settings.meta_db_path)
    assert set(QUERY_AUDIT_TRIGGERS) <= trigger_names(settings.meta_db_path)
    assert v5_schema_problems(settings.meta_db_path) == []


# ---- strictly v3 -> v4: everything else is refused, nothing is written ------------------------------------------------
def _refused(settings, path: Path, match: str, call=migrate_v3_to_v4):
    before = sha256(path)
    with pytest.raises((MigrationError, MetaDatabaseStateError), match=match):
        call(settings)
    assert sha256(path) == before, "a refused migration must not touch the file"


def test_a_version_2_database_is_refused_by_the_v3_to_v4_migration(settings):
    path = build_v2_database(settings)
    _refused(settings, path, "expected schema version 3")


def test_a_version_4_database_is_refused(settings, v3):
    migrate_v3_to_v4(settings)
    _refused(settings, v3, "already records schema version 4")


@pytest.mark.parametrize("extra", [(99,), (5,)])
def test_a_newer_database_is_refused(settings, v3, extra):
    with raw(v3) as c:
        insert(c, "schema_version", dict(version=extra[0], description="future"))
        c.commit()
    _refused(settings, v3, "already records")


def test_a_missing_policy_table_is_refused(settings, v3):
    with raw(v3, foreign_keys=False) as c:
        c.execute("DROP TABLE masking_policy_versions")
        c.commit()
    _refused(settings, v3, "does not have exactly the version-3 tables")


def test_a_name_clash_is_refused(settings, v3):
    with raw(v3) as c:
        c.execute("CREATE INDEX ix_qal_occurred_at ON app_users (created_at)")
        c.commit()
    _refused(settings, v3, "new names already exist")


def test_a_missing_database_is_refused(settings):
    with pytest.raises((MigrationError, MetaDatabaseStateError)):
        migrate_v3_to_v4(settings)
    assert not settings.meta_db_path.exists()


def test_a_damaged_existing_schema_is_refused(settings, v3):
    with raw(v3) as c:
        c.execute("DROP TRIGGER trg_mpv_no_update")
        c.commit()
    _refused(settings, v3, "does not match the expected schema")


# ---- atomicity ---------------------------------------------------------------------------------------------------
def test_a_failure_after_the_ddl_rolls_everything_back(settings, v3, monkeypatch):
    fp, digest = fingerprint(v3), sha256(v3)

    def boom(*args, **kwargs):
        raise MigrationError("Verification failed: simulated")

    monkeypatch.setattr(m4, "_verify_after", boom)
    with pytest.raises(MigrationError, match="simulated"):
        migrate_v3_to_v4(settings)
    assert fingerprint(v3) == fp and sha256(v3) == digest
    assert not (table_names(v3) & set(AUDIT_TABLE_NAMES))
    monkeypatch.undo()
    migrate_v3_to_v4(settings)  # still migratable afterwards
    assert read_schema_versions(v3) == (1, 2, 3, 4)


def test_a_failed_insert_of_the_version_row_rolls_the_table_back(settings, v3, monkeypatch):
    fp = fingerprint(v3)
    real = m4.TARGET_DESCRIPTION
    monkeypatch.setattr(m4, "TARGET_DESCRIPTION", None)  # NOT NULL violation on the version row
    with pytest.raises(Exception):  # noqa: B017 - any failure must roll back
        migrate_v3_to_v4(settings)
    monkeypatch.setattr(m4, "TARGET_DESCRIPTION", real)
    assert fingerprint(v3) == fp


# ---- the table itself: append-only and constrained ----------------------------------------------------------------
@pytest.fixture
def audit_db(settings, v3) -> Path:
    migrate_v3_to_v4(settings)
    return v3


def test_a_valid_success_and_failure_row_can_be_appended(audit_db):
    with raw(audit_db) as c:
        insert(c, "query_audit_log", audit_row())
        insert(c, "query_audit_log", audit_row(
            execution_id="b" * 16, outcome="failure", error_code="QUERY_TIMEOUT", row_count=None, column_count=None,
            masked_count=None, risk_floor="MASK", risk_reason_code="OPERATOR_FLOOR"))
        c.commit()
        assert c.execute("SELECT count(*) FROM query_audit_log").fetchone()[0] == 2


@pytest.mark.parametrize("statement", [
    "UPDATE query_audit_log SET outcome = 'success'",
    "UPDATE query_audit_log SET actor_role = 'Analyst' WHERE id = 1",
    "DELETE FROM query_audit_log",
    "DELETE FROM query_audit_log WHERE id = 1",
    "INSERT OR REPLACE INTO query_audit_log (id, execution_id, actor_id, actor_username, actor_role, outcome, "
    "duration_ms, row_count, column_count, masked_count) VALUES (1, 'cccccccccccccccc', 1, 'x', 'Admin', 'success', "
    "1, 0, 1, 0)",
])
def test_the_audit_log_is_append_only(audit_db, statement):
    with raw(audit_db) as c:
        insert(c, "query_audit_log", audit_row())
        c.commit()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            c.execute(statement)
        c.rollback()
        assert c.execute("SELECT count(*) FROM query_audit_log").fetchone()[0] == 1


def test_a_duplicate_execution_id_cannot_be_appended(audit_db):
    with raw(audit_db) as c:
        insert(c, "query_audit_log", audit_row())
        c.commit()
        with pytest.raises(sqlite3.DatabaseError):
            insert(c, "query_audit_log", audit_row())


@pytest.mark.parametrize("bad", [
    dict(execution_id="short"),
    dict(actor_role="Root"),
    dict(actor_username="   "),
    dict(outcome="partial"),
    dict(outcome="success", error_code="QUERY_TIMEOUT"),
    dict(outcome="failure", error_code=None, row_count=None, column_count=None, masked_count=None),
    dict(outcome="failure", error_code="QUERY_TIMEOUT"),  # a failure may carry no counts
    dict(duration_ms=-1),
    dict(row_count=-1),
    dict(masked_count=5, column_count=2),
    dict(column_count=0, masked_count=0),
    dict(risk_floor="OPEN"),
    dict(request_id=""),
    dict(request_id="x" * 33),
    dict(connection_name="x" * 65),
])
def test_the_constraints_reject_inconsistent_rows(audit_db, bad):
    with raw(audit_db) as c:
        with pytest.raises(sqlite3.IntegrityError):
            insert(c, "query_audit_log", audit_row(**bad))


@pytest.mark.parametrize("extra", ["sql_text", "parameters", "result_values", "error_message", "database_url"])
def test_there_is_nowhere_to_store_sql_parameters_or_values(audit_db, extra):
    with raw(audit_db) as c:
        with pytest.raises(sqlite3.OperationalError, match="no column named"):
            insert(c, "query_audit_log", audit_row(**{extra: "SELECT 1"}))


# ---- never automatic ----------------------------------------------------------------------------------------------
def test_nothing_in_the_application_runs_the_v4_migration_automatically():
    app_dir = Path(m4.__file__).resolve().parents[2]
    allowed = {"bootstrap.py", "migrations_v4.py"}
    offenders = [
        str(p.relative_to(app_dir)) for p in app_dir.rglob("*.py")
        if p.name not in allowed and re.search(r"migrate_v3_to_v4|preflight_v3_to_v4", p.read_text(encoding="utf-8"))
    ]
    assert offenders == [], f"modules that may trigger a migration: {offenders}"
