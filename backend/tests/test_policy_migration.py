"""Phase 4A.3 - the explicit, additive, atomic schema-version 2 -> 3 migration.

Only disposable databases under pytest's tmp_path are used: the real ``data/maskx_meta.db`` is never opened.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import create_engine

import app.services.metadata.migrations as migrations
from app.models.meta import (
    AUDIT_TABLE_NAMES,
    CURRENT_SCHEMA_VERSION,
    POLICY_TABLE_NAMES,
    POLICY_VERSION_TRIGGERS,
    QUERY_AUDIT_TRIGGERS,
    RISK_EVENT_TRIGGERS,
    RISK_POLICY_HISTORY_TRIGGERS,
    RISK_POLICY_TABLE_NAMES,
    RISK_POLICY_TRIGGERS,
    RISK_TABLE_NAMES,
)
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.migrations import (
    LEGACY_TABLE_NAMES,
    MigrationError,
    migrate_v2_to_v3,
    policy_schema_problems,
    read_schema_versions,
)
from app.services.metadata.paths import MetaDatabaseStateError
from tests.policy_meta_helpers import (
    CONN,
    build_v2_database,
    fingerprint,
    insert,
    insert_policy,
    insert_version,
    make_settings,
    raw,
    sha256,
    table_names,
    trigger_names,
)

NEW_INDEXES = {"uq_mp_name_lower", "ix_mp_active_scope", "ix_mp_role", "ix_mp_detected_type", "ix_mpv_changed_at"}


@pytest.fixture
def settings(monkeypatch, tmp_path):
    return make_settings(monkeypatch, tmp_path)


@pytest.fixture
def v2(settings):
    return build_v2_database(settings)


# ---- the happy path ------------------------------------------------------------------------------------------------
def test_the_fixture_is_a_genuine_version_2_database(v2):
    assert table_names(v2) == set(LEGACY_TABLE_NAMES)
    assert read_schema_versions(v2) == (1, 2)
    assert trigger_names(v2) == set()
    with raw(v2) as c:
        assert c.execute("SELECT count(*) FROM app_users").fetchone()[0] == 2
        assert c.execute("SELECT count(*) FROM column_tags").fetchone()[0] == 2


def test_migration_adds_exactly_two_tables_three_triggers_and_their_indexes(settings, v2):
    report = migrate_v2_to_v3(settings)
    assert (report.from_version, report.to_version) == (2, 3)
    assert report.created_tables == sorted(POLICY_TABLE_NAMES)
    assert report.created_triggers == sorted(POLICY_VERSION_TRIGGERS)
    assert set(report.created_indexes) == NEW_INDEXES
    assert table_names(v2) == set(LEGACY_TABLE_NAMES) | set(POLICY_TABLE_NAMES)
    assert trigger_names(v2) == set(POLICY_VERSION_TRIGGERS)
    assert read_schema_versions(v2) == (1, 2, 3)
    engine = create_engine(f"sqlite:///{v2}")
    try:
        with engine.connect() as conn:
            assert policy_schema_problems(conn) == []
    finally:
        engine.dispose()


def test_existing_metadata_is_preserved_exactly(settings, v2):
    before = fingerprint(v2)
    report = migrate_v2_to_v3(settings)
    after = fingerprint(v2)
    legacy_before = {k: v for k, v in before["rows"].items()}
    # every old table: same rows (schema_version gains exactly one row, the new version)
    for table, rows in legacy_before.items():
        if table == "schema_version":
            assert after["rows"][table][: len(rows)] == rows
            assert len(after["rows"][table]) == len(rows) + 1 and after["rows"][table][-1][1] == 3
        else:
            assert after["rows"][table] == rows, table
    # every old schema object (tables, indexes, constraints) is byte-identical
    assert [m for m in after["master"] if m in before["master"]] == before["master"]
    added = [m for m in after["master"] if m not in before["master"]]
    assert {m[1] for m in added if m[0] == "table"} == set(POLICY_TABLE_NAMES)
    assert {m[1] for m in added if m[0] == "trigger"} == set(POLICY_VERSION_TRIGGERS)
    assert {m[1] for m in added if m[0] == "index"} == NEW_INDEXES
    assert report.preserved_row_counts["app_users"] == 2


def test_the_migrated_database_is_sound(settings, v2):
    migrate_v2_to_v3(settings)
    with raw(v2) as c:
        assert c.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []
        assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        for table in POLICY_TABLE_NAMES:
            assert c.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0


def test_version_history_is_kept_whether_the_database_recorded_one_or_two_rows(settings):
    path = build_v2_database(settings, versions=(2,))
    migrate_v2_to_v3(settings)
    assert read_schema_versions(path) == (2, 3)


def test_the_migrated_database_enforces_all_policy_rules_and_foreign_keys(settings, v2):
    migrate_v2_to_v3(settings)
    with raw(v2) as c:
        with pytest.raises(sqlite3.IntegrityError):  # unknown connection (foreign key on)
            insert_policy(c, connection_name="no_such_connection")
        c.rollback()
        with pytest.raises(sqlite3.IntegrityError):  # wildcard ALLOW
            insert_policy(c, role="*", decision="ALLOW", connection_name=CONN, justification="long enough reason")
        c.rollback()
        pid = insert_policy(c, name="after migration", connection_name=CONN)
        insert_version(c, pid)
        c.commit()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            c.execute("UPDATE masking_policy_versions SET priority = 1")
        c.rollback()
        with pytest.raises(sqlite3.IntegrityError):  # the old connection row is now referenced
            c.execute("DELETE FROM db_connections WHERE name = ?", (CONN,))
        c.rollback()


# ---- through the explicit initialiser (what the operator script calls) ----------------------------------------------
def test_initialize_meta_database_upgrades_a_v2_database_and_a_rerun_is_a_noop(settings, v2):
    before = fingerprint(v2)
    r1 = initialize_meta_database(settings)
    # since Phase 4B.5 the initialiser carries a version-2 database on to the current version (7): v2 -> ... -> v6 -> v7
    assert r1.migrated and r1.recorded_version == 2 and r1.schema_version == CURRENT_SCHEMA_VERSION == 7
    assert r1.altered_objects == ["table risk_policies", "trigger trg_rp_frozen_content"]  # the v6 -> v7 step
    assert r1.version_row_created
    assert r1.created_tables == sorted(
        POLICY_TABLE_NAMES | AUDIT_TABLE_NAMES | RISK_TABLE_NAMES | RISK_POLICY_TABLE_NAMES
    )
    assert r1.created_triggers == sorted(
        set(POLICY_VERSION_TRIGGERS) | set(QUERY_AUDIT_TRIGGERS) | set(RISK_EVENT_TRIGGERS)
        | set(RISK_POLICY_TRIGGERS) | set(RISK_POLICY_HISTORY_TRIGGERS)
    )
    assert not r1.created_file
    assert fingerprint(v2, exclude_tables=POLICY_TABLE_NAMES)["rows"]["app_users"] == before["rows"]["app_users"]

    digest = sha256(v2)
    r2 = initialize_meta_database(settings)
    r3 = initialize_meta_database(settings)
    for r in (r2, r3):
        assert not r.migrated and r.created_tables == [] and not r.version_row_created and r.recorded_version == 7
    assert sha256(v2) == digest  # byte-for-byte unchanged: safe to run twice


def test_check_only_reports_the_pending_upgrade_without_writing(settings, v2):
    before = sha256(v2)
    report = initialize_meta_database(settings, check_only=True)
    assert report.check_only and report.recorded_version == 2 and not report.migrated
    assert sha256(v2) == before and table_names(v2) == set(LEGACY_TABLE_NAMES)


def test_a_fresh_install_creates_the_current_version_directly_with_the_guards(settings):
    report = initialize_meta_database(settings)
    assert report.created_file and report.schema_version == 7 and not report.migrated
    assert read_schema_versions(settings.meta_db_path) == (7,)
    assert trigger_names(settings.meta_db_path) == (
        set(POLICY_VERSION_TRIGGERS) | set(QUERY_AUDIT_TRIGGERS) | set(RISK_EVENT_TRIGGERS)
        | set(RISK_POLICY_TRIGGERS) | set(RISK_POLICY_HISTORY_TRIGGERS)
    )


def test_a_version_1_database_is_stepped_through_2_to_3_without_touching_its_data(settings):
    path = build_v2_database(settings, versions=(1,), with_data=False)
    # make it a real v1: drop the Phase 3 tables
    with raw(path) as c:
        c.execute("DROP TABLE column_tags")
        c.execute("DROP TABLE scan_runs")
        insert(c, "app_users", dict(username="old_user", display_name="Old", role="Admin"))
        c.commit()
    report = initialize_meta_database(settings)
    assert report.migrated and read_schema_versions(path) == (1, 2, 3, 4, 5, 6, 7)
    assert table_names(path) == (
        set(LEGACY_TABLE_NAMES) | set(POLICY_TABLE_NAMES) | set(AUDIT_TABLE_NAMES) | set(RISK_TABLE_NAMES)
        | set(RISK_POLICY_TABLE_NAMES)
    )
    with raw(path) as c:
        assert c.execute("SELECT username FROM app_users").fetchall() == [("old_user",)]


def _run_script(settings, *flags):
    import importlib.util

    script = Path(__file__).resolve().parents[2] / "scripts" / "init_meta_db.py"
    spec = importlib.util.spec_from_file_location("init_meta_db_under_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    lines: list[str] = []
    args = module.build_parser().parse_args(["--skip-users", "--skip-connections", *flags])
    code = module.run(args, settings, out=lines.append)
    return code, "\n".join(lines)


def test_the_operator_script_reports_then_applies_the_upgrade(settings, v2):
    digest = sha256(v2)
    code, out = _run_script(settings, "--check")
    assert code == 0 and "v2 -> v3" in out and "back up" in out
    assert sha256(v2) == digest

    code, out = _run_script(settings)
    assert code == 0 and "migrated schema v2 -> v7" in out and "trg_mpv_no_update" in out
    assert "trg_qal_no_update" in out and "altered in place: table risk_policies, trigger trg_rp_frozen_content" in out
    assert read_schema_versions(v2) == (1, 2, 3, 4, 5, 6, 7)

    code, out = _run_script(settings)
    assert code == 0 and "migrated" not in out and "schema version 7" in out


# ---- strictly v2 -> v3: everything else is refused, nothing is written ----------------------------------------------
def _refused(settings, path: Path, match: str, call=migrate_v2_to_v3):
    before = sha256(path)
    with pytest.raises(MetaDatabaseStateError, match=match):
        call(settings)
    assert sha256(path) == before, "a refused migration must not touch the file"


def test_running_the_migration_on_a_v3_database_is_rejected(settings, v2):
    migrate_v2_to_v3(settings)
    _refused(settings, v2, "already records schema version 3")


@pytest.mark.parametrize("versions", [(1,), (99,), (2, 99), (4,), ()])
def test_the_migration_refuses_every_version_but_2(settings, versions):
    path = build_v2_database(settings, versions=versions)
    _refused(settings, path, "already records|expected schema version")


@pytest.mark.parametrize("versions", [(99,), (2, 99), (8,)])  # 7 is the current version since Phase 4C.6.1
def test_the_initialiser_refuses_a_database_newer_than_the_code(settings, versions):
    path = build_v2_database(settings, versions=versions)
    _refused(settings, path, "newer than this code", call=initialize_meta_database)


def test_a_database_without_a_schema_version_table_is_refused(settings):
    path = build_v2_database(settings)
    with raw(path, foreign_keys=False) as c:
        c.execute("DROP TABLE schema_version")
        c.commit()
    _refused(settings, path, "no schema_version table")


def test_a_missing_expected_table_is_refused(settings, v2):
    with raw(v2) as c:
        c.execute("DROP TABLE column_tags")
        c.commit()
    _refused(settings, v2, "exactly the version-2 tables")


def test_an_unknown_table_is_refused(settings, v2):
    with raw(v2) as c:
        c.execute("CREATE TABLE stray_table (x INTEGER)")
        c.commit()
    _refused(settings, v2, "not MASKX metadata tables")


def test_an_existing_table_with_drifted_columns_is_refused(settings, v2):
    with raw(v2) as c:
        c.execute("ALTER TABLE app_users ADD COLUMN password_plain TEXT")
        c.commit()
    _refused(settings, v2, "does not match the expected schema")


def test_a_database_that_already_has_a_policy_table_is_refused(settings, v2):
    with raw(v2) as c:
        c.execute("CREATE TABLE masking_policies (id INTEGER PRIMARY KEY)")
        c.commit()
    _refused(settings, v2, "unexpected state|not match|exactly the version-2 tables", call=initialize_meta_database)
    _refused(settings, v2, "exactly the version-2 tables")


def test_a_preexisting_trigger_blocks_the_migration(settings, v2):
    with raw(v2) as c:
        c.execute("CREATE TRIGGER legacy_guard AFTER INSERT ON app_users BEGIN SELECT 1; END")
        c.commit()
    _refused(settings, v2, "unexpectedly contains triggers")


def test_a_name_collision_with_a_new_object_blocks_the_migration(settings, v2):
    with raw(v2) as c:
        c.execute("CREATE INDEX ix_mp_role ON app_users (role)")
        c.commit()
    _refused(settings, v2, "new names already exist")


@pytest.mark.parametrize("make", ["missing", "empty"])
def test_a_missing_or_empty_file_is_not_migrated(settings, make):
    path = settings.meta_db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    if make == "empty":
        path.write_bytes(b"")
    with pytest.raises(MigrationError, match="no existing version-2"):
        migrate_v2_to_v3(settings)
    assert not path.exists() or path.stat().st_size == 0


def test_the_banking_database_path_is_refused(monkeypatch, tmp_path):
    bank = tmp_path / "bank" / "saffron_bank.db"
    bank.parent.mkdir()
    sqlite3.connect(bank).close()
    monkeypatch.setenv("META_DB_PATH", str(bank))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(bank))
    from app.core.config import Settings, clear_settings_cache

    clear_settings_cache()
    with pytest.raises(Exception, match="must differ from SQLITE_TARGET_PATH"):
        migrate_v2_to_v3(Settings(_env_file=None))  # the configuration itself cannot aim a migration at the bank DB


# ---- atomicity: a failure at any point leaves the database exactly as it was ---------------------------------------
def _assert_untouched(path: Path, before_fp: dict, before_hash: str) -> None:
    assert table_names(path) == set(LEGACY_TABLE_NAMES)
    assert trigger_names(path) == set()
    assert read_schema_versions(path) == (1, 2)
    assert fingerprint(path) == before_fp
    assert sha256(path) == before_hash
    assert not Path(str(path) + "-journal").exists()


def test_a_failure_while_recording_the_version_rolls_everything_back(settings, v2, monkeypatch):
    fp, digest = fingerprint(v2), sha256(v2)

    def boom(conn):
        raise RuntimeError("simulated failure after the DDL")

    monkeypatch.setattr(migrations, "_record_version", boom)
    with pytest.raises(RuntimeError):
        migrate_v2_to_v3(settings)
    _assert_untouched(v2, fp, digest)


def test_a_failure_halfway_through_the_ddl_rolls_back_the_first_table(settings, v2, monkeypatch):
    fp, digest = fingerprint(v2), sha256(v2)
    real = migrations._create_v3_schema

    def half(conn):
        migrations.MaskingPolicy.__table__.create(bind=conn, checkfirst=False)  # parent created ...
        raise RuntimeError("simulated failure between the two tables")  # ... then the failure

    monkeypatch.setattr(migrations, "_create_v3_schema", half)
    with pytest.raises(RuntimeError):
        migrate_v2_to_v3(settings)
    _assert_untouched(v2, fp, digest)
    monkeypatch.setattr(migrations, "_create_v3_schema", real)
    migrate_v2_to_v3(settings)  # and the database is still migratable afterwards
    assert read_schema_versions(v2) == (1, 2, 3)


def test_a_verification_failure_rolls_everything_back(settings, v2, monkeypatch):
    fp, digest = fingerprint(v2), sha256(v2)

    def fail(*args, **kwargs):
        raise MigrationError("Verification failed: simulated")

    monkeypatch.setattr(migrations, "_verify_after", fail)
    with pytest.raises(MigrationError, match="simulated"):
        migrate_v2_to_v3(settings)
    _assert_untouched(v2, fp, digest)


def test_a_missing_trigger_after_the_ddl_fails_verification_and_rolls_back(settings, v2, monkeypatch):
    fp, digest = fingerprint(v2), sha256(v2)
    real = migrations._create_v3_schema

    def without_trigger(conn):
        real(conn)
        conn.exec_driver_sql("DROP TRIGGER trg_mpv_no_replace")

    monkeypatch.setattr(migrations, "_create_v3_schema", without_trigger)
    with pytest.raises(MigrationError, match="Verification failed"):
        migrate_v2_to_v3(settings)
    _assert_untouched(v2, fp, digest)


def test_the_migration_holds_the_write_lock_so_a_concurrent_writer_cannot_interleave(settings, v2, monkeypatch):
    # while the migration runs inside its transaction, another connection cannot write
    seen = {}
    real = migrations._record_version

    def probe(conn):
        other = sqlite3.connect(v2, timeout=0.2)
        try:
            other.execute("INSERT INTO app_users (username, display_name, role) VALUES ('intruder', 'I', 'Admin')")
            seen["wrote"] = True
        except sqlite3.OperationalError:
            seen["wrote"] = False
        finally:
            other.close()
        real(conn)

    monkeypatch.setattr(migrations, "_record_version", probe)
    migrate_v2_to_v3(settings)
    assert seen == {"wrote": False}
    with raw(v2) as c:
        assert c.execute("SELECT count(*) FROM app_users WHERE username='intruder'").fetchone()[0] == 0


# ---- never automatic, never against the real database ----------------------------------------------------------------
def test_nothing_in_the_application_runs_a_migration_automatically():
    app_dir = Path(migrations.__file__).resolve().parents[2]
    allowed = {"bootstrap.py", "migrations.py", "migrations_v4.py"}
    offenders = []
    for path in app_dir.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if path.name in allowed:
            continue
        if re.search(r"migrate_v2_to_v3|initialize_meta_database", text):
            offenders.append(str(path.relative_to(app_dir)))
    assert offenders == [], f"modules that may trigger a migration: {offenders}"


def test_application_startup_does_not_touch_the_metadata_database(monkeypatch, tmp_path):
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "data" / "maskx_meta.db"))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(tmp_path / "bank" / "saffron_bank.db"))
    from app.core.config import clear_settings_cache

    clear_settings_cache()
    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app()) as client:
        assert client.get("/api/health").status_code == 200
    assert not (tmp_path / "data").exists(), "start-up must not create or migrate the metadata database"


def test_the_tests_never_point_at_the_real_metadata_database(settings):
    real = Path(__file__).resolve().parents[2] / "data" / "maskx_meta.db"
    assert settings.meta_db_path.resolve() != real.resolve()
    assert "pytest" in str(settings.meta_db_path).lower() or "tmp" in str(settings.meta_db_path).lower()
