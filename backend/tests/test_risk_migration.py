"""Phase 4C.1 - the explicit, additive, atomic schema-version 4 -> 5 migration (``risk_events``).

Only disposable databases under pytest's tmp_path are used: the real ``data/maskx_meta.db`` is never opened and the
migration is never applied to it by these tests.
"""

from __future__ import annotations

import re
import shutil
import sqlite3
from pathlib import Path

import pytest

import app.services.metadata.migrations_v5 as m5
from app.core.config import clear_settings_cache
from app.models.meta import RISK_EVENT_TRIGGERS, RISK_TABLE_NAMES, RiskEvent
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.migrations import MigrationError, migrate_v2_to_v3, read_schema_versions
from app.services.metadata.migrations_v4 import migrate_v3_to_v4, v4_schema_problems
from app.services.metadata.migrations_v5 import migrate_v4_to_v5, preflight_v4_to_v5, v5_schema_problems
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

EID = "a" * 16
RISK_COLUMNS = [
    "id", "event_id", "actor_id", "actor_username", "actor_role", "connection_name", "event_type", "severity",
    "occurred_at", "execution_id", "event_metadata", "source", "created_at",
]


@pytest.fixture
def settings(monkeypatch, tmp_path):
    return make_settings(monkeypatch, tmp_path)


def audit_row(**overrides):
    base = dict(
        execution_id=EID, actor_id=1, actor_username="alice_admin", actor_role="Admin",
        connection_name="saffron_bank_sqlite", outcome="success", duration_ms=5, row_count=3, column_count=2,
        masked_count=1,
    )
    base.update(overrides)
    return base


def risk_row(**overrides):
    base = dict(
        event_id="b" * 32, actor_id=1, actor_username="alice_admin", actor_role="Admin",
        connection_name="saffron_bank_sqlite", event_type="QUERY_SUCCESS", severity="INFO", execution_id=EID,
        event_metadata='{"column_count":2,"masked_count":1,"row_count":3}', source="query_api",
    )
    base.update(overrides)
    return base


@pytest.fixture
def v4(settings) -> Path:
    path = build_v2_database(settings)
    migrate_v2_to_v3(settings)
    migrate_v3_to_v4(settings)
    with raw(path) as c:
        insert(c, "query_audit_log", audit_row())
        c.commit()
    return path


# ---- the happy path ------------------------------------------------------------------------------------------------
def test_the_fixture_is_a_genuine_version_4_database(v4):
    assert read_schema_versions(v4) == (1, 2, 3, 4)
    assert not (table_names(v4) & set(RISK_TABLE_NAMES))
    assert not (trigger_names(v4) & set(RISK_EVENT_TRIGGERS))
    assert v4_schema_problems(v4) == []


def test_the_migration_adds_exactly_the_risk_table_and_triggers_and_touches_nothing_else(settings, v4):
    before = fingerprint(v4)
    report = migrate_v4_to_v5(settings)
    assert (report.from_version, report.to_version) == (4, 5)
    assert report.created_tables == sorted(RISK_TABLE_NAMES)
    assert report.created_triggers == sorted(RISK_EVENT_TRIGGERS)
    assert sorted(report.created_indexes) == sorted(i.name for i in RiskEvent.__table__.indexes)
    assert read_schema_versions(v4) == (1, 2, 3, 4, 5)
    after = fingerprint(v4)
    assert set(before["master"]) <= set(after["master"]), "no existing schema object may be altered or removed"
    for table, rows in before["rows"].items():
        if table == "schema_version":
            assert after["rows"][table][: len(rows)] == rows and len(after["rows"][table]) == len(rows) + 1
        else:
            assert after["rows"][table] == rows, f"{table} (users, credentials, connections, policies, audit...) untouched"
    assert after["rows"]["risk_events"] == []
    assert len(after["rows"]["query_audit_log"]) == 1  # the audit record is preserved
    assert v5_schema_problems(v4) == []


def test_the_risk_table_has_exactly_the_planned_columns_and_nowhere_to_put_sql_or_values(settings, v4):
    migrate_v4_to_v5(settings)
    with raw(v4) as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(risk_events)")]
        fks = c.execute("PRAGMA foreign_key_list(risk_events)").fetchall()
    assert cols == RISK_COLUMNS
    assert not [c for c in cols if re.search(r"sql|param|result|query_text|password|secret|url|message|token|email", c)]
    assert [(f[2], f[3], f[4], f[6]) for f in fks] == [("query_audit_log", "execution_id", "execution_id", "RESTRICT")]


def test_check_only_reports_a_pending_v4_to_v5_without_writing(settings, v4):
    before = sha256(v4)
    report = initialize_meta_database(settings, check_only=True)
    assert report.check_only and report.recorded_version == 4 and not report.migrated
    assert sha256(v4) == before and not (table_names(v4) & set(RISK_TABLE_NAMES))
    preflight_v4_to_v5(v4)  # would not refuse
    assert sha256(v4) == before


def test_the_initialiser_upgrades_v4_to_v5_and_a_rerun_is_byte_identical(settings, v4):
    report = initialize_meta_database(settings)
    # the initialiser always upgrades to the CURRENT version (Phase 4C.5: 4 -> 5 -> 6, each step atomic)
    assert report.migrated and report.recorded_version == 4 and report.schema_version == 7
    assert set(RISK_TABLE_NAMES) <= set(report.created_tables)
    assert set(RISK_EVENT_TRIGGERS) <= set(report.created_triggers)
    digest = sha256(v4)
    for _ in range(2):
        again = initialize_meta_database(settings)
        assert not again.migrated and again.created_tables == [] and again.recorded_version == 7
    assert sha256(v4) == digest


def test_a_fresh_install_has_the_risk_table_and_triggers(settings):
    report = initialize_meta_database(settings)
    assert report.created_file and report.schema_version == 7  # 7 = current (Phase 4C.6.1); risk_events came with 5
    assert RISK_TABLE_NAMES <= table_names(settings.meta_db_path)
    assert set(RISK_EVENT_TRIGGERS) <= trigger_names(settings.meta_db_path)
    assert v5_schema_problems(settings.meta_db_path) == []


def test_a_backup_taken_before_the_migration_restores_the_previous_state_exactly(settings, v4, tmp_path):
    backup = tmp_path / "backup.db"
    shutil.copyfile(v4, backup)
    digest = sha256(v4)
    migrate_v4_to_v5(settings)
    assert sha256(v4) != digest
    shutil.copyfile(backup, v4)  # the documented rollback: restore the verified backup (there is no downgrade)
    assert sha256(v4) == digest and read_schema_versions(v4) == (1, 2, 3, 4)
    migrate_v4_to_v5(settings)  # and it can be migrated again
    assert read_schema_versions(v4) == (1, 2, 3, 4, 5)


# ---- strictly v4 -> v5: everything else is refused, nothing is written ------------------------------------------------
def _refused(settings, path: Path, match: str, call=migrate_v4_to_v5):
    before = sha256(path)
    with pytest.raises((MigrationError, MetaDatabaseStateError), match=match):
        call(settings)
    assert sha256(path) == before, "a refused migration must not touch the file"


def test_a_version_3_database_is_refused_by_the_v4_to_v5_migration(settings):
    path = build_v2_database(settings)
    migrate_v2_to_v3(settings)
    _refused(settings, path, "expected schema version 4")


def test_a_version_5_database_is_refused(settings, v4):
    migrate_v4_to_v5(settings)
    _refused(settings, v4, "already records schema version 5")


@pytest.mark.parametrize("extra", [(99,), (6,)])
def test_a_newer_database_is_refused(settings, v4, extra):
    with raw(v4) as c:
        insert(c, "schema_version", dict(version=extra[0], description="future"))
        c.commit()
    _refused(settings, v4, "already records")


def test_a_missing_audit_table_is_refused(settings, v4):
    with raw(v4, foreign_keys=False) as c:
        c.execute("DROP TABLE query_audit_log")
        c.commit()
    _refused(settings, v4, "does not have exactly the version-4 tables")


def test_a_name_clash_is_refused(settings, v4):
    with raw(v4) as c:
        c.execute("CREATE INDEX ix_re_execution_id ON app_users (created_at)")
        c.commit()
    _refused(settings, v4, "new names already exist")


def test_a_missing_database_is_refused(settings):
    with pytest.raises((MigrationError, MetaDatabaseStateError)):
        migrate_v4_to_v5(settings)
    assert not settings.meta_db_path.exists()


def test_a_damaged_existing_schema_is_refused(settings, v4):
    with raw(v4) as c:
        c.execute("DROP TRIGGER trg_qal_no_update")
        c.commit()
    _refused(settings, v4, "does not match the expected schema")


def test_the_initialiser_refuses_a_damaged_version_5_database_and_never_repairs_it(settings, v4):
    migrate_v4_to_v5(settings)
    with raw(v4) as c:
        c.execute("DROP TRIGGER trg_re_no_delete")
        c.commit()
    before = sha256(v4)
    with pytest.raises(MetaDatabaseStateError, match="trg_re_no_delete"):
        initialize_meta_database(settings)
    assert sha256(v4) == before and "trg_re_no_delete" not in trigger_names(v4)


# ---- atomicity ---------------------------------------------------------------------------------------------------
def test_a_failure_after_the_ddl_rolls_everything_back(settings, v4, monkeypatch):
    fp, digest = fingerprint(v4), sha256(v4)

    def boom(*args, **kwargs):
        raise MigrationError("Verification failed: simulated")

    monkeypatch.setattr(m5, "_verify_after", boom)
    with pytest.raises(MigrationError, match="simulated"):
        migrate_v4_to_v5(settings)
    assert fingerprint(v4) == fp and sha256(v4) == digest
    assert not (table_names(v4) & set(RISK_TABLE_NAMES))
    monkeypatch.undo()
    migrate_v4_to_v5(settings)  # still migratable afterwards
    assert read_schema_versions(v4) == (1, 2, 3, 4, 5)


def test_a_failed_insert_of_the_version_row_rolls_the_table_back(settings, v4, monkeypatch):
    fp = fingerprint(v4)
    monkeypatch.setattr(m5, "TARGET_DESCRIPTION", None)  # NOT NULL violation on the version row
    with pytest.raises(Exception):  # noqa: B017 - any failure must roll back
        migrate_v4_to_v5(settings)
    monkeypatch.undo()
    assert fingerprint(v4) == fp


# ---- the table's own guarantees --------------------------------------------------------------------------------------
@pytest.fixture
def v5(settings, v4) -> Path:
    migrate_v4_to_v5(settings)
    return v4


def test_a_valid_event_can_be_inserted_and_all_timestamps_default_to_utc(v5):
    with raw(v5) as c:
        insert(c, "risk_events", risk_row())
        c.commit()
        occurred, created = c.execute("SELECT occurred_at, created_at FROM risk_events").fetchone()
        utc_now = c.execute("SELECT datetime('now')").fetchone()[0]
    assert occurred[:10] == created[:10] == utc_now[:10] and len(created) == 19  # SQLite CURRENT_TIMESTAMP is UTC


@pytest.mark.parametrize("bad", [
    dict(event_type="NOT_A_TYPE"), dict(event_type="query_success"), dict(severity="URGENT"), dict(severity="info"),
    dict(source="browser"), dict(event_id="short"), dict(event_id="G" * 32), dict(event_id="B" * 32),
    dict(actor_role="Root"), dict(actor_username="  "), dict(connection_name=""), dict(execution_id="short"),
    dict(execution_id=None),  # a query event must point at its audit row
    dict(event_metadata="not json"), dict(event_metadata="[1,2]"), dict(event_metadata='"x"'),
    dict(event_metadata='{"k":"' + "x" * 1100 + '"}'),
])
def test_the_database_itself_rejects_invalid_rows(v5, bad):
    with raw(v5) as c:
        with pytest.raises(sqlite3.IntegrityError):
            insert(c, "risk_events", risk_row(**bad))


def test_an_event_for_an_unknown_execution_is_rejected_by_the_foreign_key(v5):
    with raw(v5) as c:
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            insert(c, "risk_events", risk_row(execution_id="f" * 16))


def test_event_ids_are_unique(v5):
    with raw(v5) as c:
        insert(c, "risk_events", risk_row())
        # the no-replace trigger fires before the UNIQUE constraint; either way the second row is refused
        with pytest.raises(sqlite3.DatabaseError, match="UNIQUE|append-only"):
            insert(c, "risk_events", risk_row())
        assert c.execute("SELECT count(*) FROM risk_events").fetchone()[0] == 1


def test_risk_events_are_append_only(v5):
    with raw(v5) as c:
        insert(c, "risk_events", risk_row())
        c.commit()
        for sql in (
            "UPDATE risk_events SET severity = 'LOW'",
            "DELETE FROM risk_events",
        ):
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                c.execute(sql)
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):  # replace-by-insert is refused as well
            c.execute(
                "INSERT OR REPLACE INTO risk_events (event_id, actor_id, actor_username, actor_role, event_type, "
                "severity, execution_id, event_metadata, source) VALUES (?, 1, 'x', 'Admin', 'QUERY_SUCCESS', "
                "'INFO', ?, '{}', 'query_api')",
                ("b" * 32, EID),
            )
        assert c.execute("SELECT count(*) FROM risk_events").fetchone()[0] == 1
        with pytest.raises(sqlite3.DatabaseError):  # the audit row an event points at cannot be removed either
            c.execute("DELETE FROM query_audit_log")


# ---- never automatic -----------------------------------------------------------------------------------------------
def test_nothing_in_the_application_runs_the_v5_migration_automatically():
    app_dir = Path(m5.__file__).resolve().parents[2]
    allowed = {"bootstrap.py", "migrations_v5.py"}
    offenders = [
        str(p.relative_to(app_dir)) for p in app_dir.rglob("*.py")
        if p.name not in allowed and re.search(r"migrate_v4_to_v5|preflight_v4_to_v5", p.read_text(encoding="utf-8"))
    ]
    assert offenders == [], f"modules that may trigger a migration: {offenders}"


def test_starting_the_application_never_migrates_a_version_4_database(settings, v4):
    from fastapi.testclient import TestClient

    from app.main import create_app

    clear_settings_cache()
    digest = sha256(v4)
    with TestClient(create_app()) as client:
        assert client.get("/api/health").status_code == 200
    assert sha256(v4) == digest and read_schema_versions(v4) == (1, 2, 3, 4)
