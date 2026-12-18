"""Phase 4C.5 - the explicit schema migration 5 -> 6 (risk policies) and the database-level guarantees of the new tables.

Only disposable databases under pytest's tmp_path are used: the real ``data/maskx_meta.db`` is never opened and the
migration is never applied to it by these tests.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

import app.services.metadata.migrations_v6 as m6
from app.models.meta import (
    DEFAULT_RISK_POLICY_SEED,
    RISK_POLICY_HISTORY_TRIGGERS,
    RISK_POLICY_TABLE_NAMES,
    RISK_POLICY_TRIGGERS,
)
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.migrations import MigrationError, migrate_v2_to_v3, read_schema_versions
from app.services.metadata.migrations_v4 import migrate_v3_to_v4
from app.services.metadata.migrations_v5 import migrate_v4_to_v5, v5_schema_problems
from app.services.metadata.migrations_v6 import migrate_v5_to_v6, preflight_v5_to_v6, v6_schema_problems
from app.services.metadata.migrations_v7 import v7_schema_problems
from app.services.metadata.paths import MetaDatabaseStateError
from app.services.risk.policy_provider import scoring_policy_from_values
from app.services.risk.scoring_policy import DEFAULT_RISK_POLICY, RiskSignal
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

ALL_NEW_TRIGGERS = set(RISK_POLICY_TRIGGERS) | set(RISK_POLICY_HISTORY_TRIGGERS)


@pytest.fixture
def settings(monkeypatch, tmp_path):
    return make_settings(monkeypatch, tmp_path)


@pytest.fixture
def v5(settings) -> Path:
    path = build_v2_database(settings)
    migrate_v2_to_v3(settings)
    migrate_v3_to_v4(settings)
    migrate_v4_to_v5(settings)
    return path


@pytest.fixture
def v6(settings, v5) -> Path:
    migrate_v5_to_v6(settings)
    return v5


def rows(path: Path, sql: str, params=()):
    with raw(path) as c:
        return c.execute(sql, params).fetchall()


# ---- the happy path ------------------------------------------------------------------------------------------------
def test_the_fixture_is_a_genuine_version_5_database(v5):
    assert read_schema_versions(v5) == (1, 2, 3, 4, 5)
    assert not (table_names(v5) & set(RISK_POLICY_TABLE_NAMES))
    assert not (trigger_names(v5) & ALL_NEW_TRIGGERS)
    assert v5_schema_problems(v5) == []


def test_the_migration_adds_exactly_the_policy_tables_and_triggers_and_touches_nothing_else(settings, v5):
    before = fingerprint(v5)
    report = migrate_v5_to_v6(settings)
    assert (report.from_version, report.to_version) == (5, 6)
    assert report.created_tables == sorted(RISK_POLICY_TABLE_NAMES)
    assert report.created_triggers == sorted(ALL_NEW_TRIGGERS)
    assert "ux_rp_single_active" in report.created_indexes
    after = fingerprint(v5)
    new_tables = set(RISK_POLICY_TABLE_NAMES)
    kept = [m for m in before["master"]]
    assert all(m in after["master"] for m in kept), "no existing schema object may change"
    for table, data in before["rows"].items():
        if table == "schema_version":
            assert after["rows"][table][: len(data)] == data and len(after["rows"][table]) == len(data) + 1
        else:
            assert after["rows"][table] == data, table
    assert set(after["rows"]) - set(before["rows"]) == new_tables
    assert read_schema_versions(v5) == (1, 2, 3, 4, 5, 6)
    assert v6_schema_problems(v5) == []


def test_the_migration_seeds_exactly_one_active_policy_with_the_phase_4c2_values(v6):
    stored = rows(v6, "SELECT policy_version, status, scoring_weights, low_max, medium_min, medium_max, high_min, "
                      "maximum_score, revision, created_by, activated_by, cloned_from_id FROM risk_policies")
    assert len(stored) == 1
    version, status, weights, low, mmin, mmax, hmin, top, revision, created_by, activated_by, cloned = stored[0]
    assert (version, status) == ("risk-policy-v1", "ACTIVE")
    assert json.loads(weights) == {
        "BULK_DATA_REQUEST": 30, "SENSITIVE_DATA_ACCESS": 25, "REPEATED_QUERY_DENIED": 20,
        "UNUSUAL_ACCESS_PATTERN": 15, "UNUSUAL_ACCESS_TIME": 10,
    }
    assert (low, mmin, mmax, hmin, top) == (29, 30, 59, 60, 100)
    assert (revision, created_by, activated_by, cloned) == (1, "system", "system", None)


def test_the_seed_is_exactly_the_built_in_default_policy(v6):
    (version, weights, low, mmin, mmax, hmin, top), = rows(
        v6, "SELECT policy_version, scoring_weights, low_max, medium_min, medium_max, high_min, maximum_score "
            "FROM risk_policies")
    seeded = scoring_policy_from_values(version, weights, low, mmin, mmax, hmin, top)
    assert seeded.version == DEFAULT_RISK_POLICY.version
    assert dict(seeded.weights) == dict(DEFAULT_RISK_POLICY.weights)
    assert (seeded.medium_min, seeded.high_min) == (DEFAULT_RISK_POLICY.medium_min, DEFAULT_RISK_POLICY.high_min)
    assert (seeded.window, seeded.denied_repeat_threshold, seeded.denied_repeat_span) == (
        DEFAULT_RISK_POLICY.window, DEFAULT_RISK_POLICY.denied_repeat_threshold, DEFAULT_RISK_POLICY.denied_repeat_span)
    assert {s.value for s in RiskSignal} == set(DEFAULT_RISK_POLICY_SEED["scoring_weights"])


def test_the_seed_writes_the_two_lifecycle_history_rows(v6):
    history = rows(v6, "SELECT action, actor, from_status, to_status, revision FROM risk_policy_history ORDER BY id")
    assert history == [("CREATED", "system", None, "DRAFT", 1), ("ACTIVATED", "system", "DRAFT", "ACTIVE", 1)]


def test_the_initialiser_upgrades_v5_to_v6_and_a_rerun_is_byte_identical(settings, v5):
    report = initialize_meta_database(settings)
    assert report.migrated and report.recorded_version == 5 and report.schema_version == 7  # v5 -> v6 -> v7
    assert report.created_tables == sorted(RISK_POLICY_TABLE_NAMES)
    assert report.created_triggers == sorted(ALL_NEW_TRIGGERS)
    digest = sha256(v5)
    for _ in range(2):
        again = initialize_meta_database(settings)
        assert not again.migrated and again.created_tables == [] and again.recorded_version == 7
    assert sha256(v5) == digest


def test_check_only_reports_the_pending_migration_and_writes_nothing(settings, v5):
    digest = sha256(v5)
    report = initialize_meta_database(settings, check_only=True)
    assert report.check_only and report.recorded_version == 5 and not report.migrated
    preflight_v5_to_v6(v5)  # would not refuse
    assert sha256(v5) == digest and not (table_names(v5) & set(RISK_POLICY_TABLE_NAMES))


def test_a_fresh_install_has_the_seeded_policy_tables_and_triggers(settings):
    report = initialize_meta_database(settings)
    assert report.created_file and report.schema_version == 7
    assert set(RISK_POLICY_TABLE_NAMES) <= table_names(settings.meta_db_path)
    assert ALL_NEW_TRIGGERS <= trigger_names(settings.meta_db_path)
    assert v7_schema_problems(settings.meta_db_path) == []  # a fresh database is version 7 straight away
    assert rows(settings.meta_db_path, "SELECT count(*) FROM risk_policies WHERE status = 'ACTIVE'") == [(1,)]


def test_the_application_never_migrates_the_database_at_start_up(settings, v5, monkeypatch):
    from fastapi.testclient import TestClient

    from app.core.config import clear_settings_cache
    from app.core.database import reset_engine_caches
    from app.main import create_app

    monkeypatch.setenv("JWT_SECRET", "unit-test-jwt-secret-0123456789-abcdefghijklmnop")
    clear_settings_cache()
    reset_engine_caches()
    digest = sha256(v5)
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        client.get("/api/health")
    assert sha256(v5) == digest and not (table_names(v5) & set(RISK_POLICY_TABLE_NAMES))


def test_a_backup_taken_before_the_migration_restores_the_previous_state_exactly(settings, v5, tmp_path):
    backup = tmp_path / "backup.db"
    shutil.copyfile(v5, backup)
    digest = sha256(v5)
    migrate_v5_to_v6(settings)
    assert sha256(v5) != digest
    shutil.copyfile(backup, v5)  # the documented rollback: restore the verified backup (there is no downgrade)
    assert sha256(v5) == digest and read_schema_versions(v5) == (1, 2, 3, 4, 5)
    migrate_v5_to_v6(settings)
    assert read_schema_versions(v5) == (1, 2, 3, 4, 5, 6)


# ---- strictly v5 -> v6: everything else is refused, nothing is written ------------------------------------------------
def _refused(settings, path: Path, match: str, call=migrate_v5_to_v6):
    before = sha256(path)
    with pytest.raises((MigrationError, MetaDatabaseStateError), match=match):
        call(settings)
    assert sha256(path) == before, "a refused migration must not touch the file"


def test_a_version_4_database_is_refused_by_the_v5_to_v6_migration(settings):
    path = build_v2_database(settings)
    migrate_v2_to_v3(settings)
    migrate_v3_to_v4(settings)
    _refused(settings, path, "expected schema version 5")


def test_a_version_6_database_is_refused(settings, v6):
    _refused(settings, v6, "already records schema version 6")


@pytest.mark.parametrize("extra", [(99,), (7,)])
def test_a_newer_database_is_refused(settings, v5, extra):
    with raw(v5) as c:
        insert(c, "schema_version", dict(version=extra[0], description="future"))
        c.commit()
    _refused(settings, v5, "already records")


def test_a_missing_risk_events_table_is_refused(settings, v5):
    with raw(v5, foreign_keys=False) as c:
        c.execute("DROP TABLE risk_events")
        c.commit()
    _refused(settings, v5, "does not have exactly the version-5 tables")


def test_a_name_clash_is_refused(settings, v5):
    with raw(v5) as c:
        c.execute("CREATE INDEX ix_rp_status ON app_users (created_at)")
        c.commit()
    _refused(settings, v5, "new names already exist")


def test_a_missing_database_is_refused(settings):
    with pytest.raises((MigrationError, MetaDatabaseStateError)):
        migrate_v5_to_v6(settings)
    assert not settings.meta_db_path.exists()


def test_a_damaged_existing_schema_is_refused(settings, v5):
    with raw(v5) as c:
        c.execute("DROP TRIGGER trg_re_no_update")
        c.commit()
    _refused(settings, v5, "does not match the expected schema")


def test_the_initialiser_refuses_a_damaged_version_6_database_and_never_repairs_it(settings, v6):
    with raw(v6) as c:
        c.execute("DROP TRIGGER trg_rp_no_delete")
        c.commit()
    before = sha256(v6)
    with pytest.raises(MetaDatabaseStateError, match="trg_rp_no_delete"):
        initialize_meta_database(settings)
    assert sha256(v6) == before and "trg_rp_no_delete" not in trigger_names(v6)


def test_the_initialiser_refuses_a_version_6_database_without_exactly_one_active_policy(settings, v6):
    with raw(v6) as c:
        c.execute("DROP TRIGGER trg_rp_status_flow")
        c.execute("DROP TRIGGER trg_rp_frozen_content")
        c.execute("DROP TRIGGER trg_rp_fixed_identity")
        c.execute("UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP")
        c.commit()
    with pytest.raises(MetaDatabaseStateError):
        initialize_meta_database(settings)


# ---- atomicity ---------------------------------------------------------------------------------------------------
def test_a_failure_after_the_ddl_rolls_everything_back(settings, v5, monkeypatch):
    fp, digest = fingerprint(v5), sha256(v5)

    def boom(*args, **kwargs):
        raise MigrationError("Verification failed: simulated")

    monkeypatch.setattr(m6, "_verify_after", boom)
    with pytest.raises(MigrationError, match="simulated"):
        migrate_v5_to_v6(settings)
    assert fingerprint(v5) == fp and sha256(v5) == digest
    assert not (table_names(v5) & set(RISK_POLICY_TABLE_NAMES))
    monkeypatch.undo()
    migrate_v5_to_v6(settings)  # still migratable afterwards
    assert read_schema_versions(v5) == (1, 2, 3, 4, 5, 6)


def test_a_failed_insert_of_the_version_row_rolls_the_tables_back(settings, v5, monkeypatch):
    fp = fingerprint(v5)
    monkeypatch.setattr(m6, "TARGET_DESCRIPTION", None)  # NOT NULL violation on the version row
    with pytest.raises(Exception):  # noqa: B017 - any failure must roll back
        migrate_v5_to_v6(settings)
    assert fingerprint(v5) == fp


# ---- the database itself protects the policy history -------------------------------------------------------------------
def _policy(**over):
    base = dict(
        policy_version="risk-policy-v2", policy_name="Second", description=None,
        scoring_weights=json.dumps(DEFAULT_RISK_POLICY_SEED["scoring_weights"]), low_max=29, medium_min=30,
        medium_max=59, high_min=60, maximum_score=100, status="DRAFT", revision=1, change_reason="because",
        created_by="admin", updated_by="admin",
    )
    base.update(over)
    return base


def test_a_second_active_policy_is_impossible(v6):
    with raw(v6) as c:
        c.execute("PRAGMA foreign_keys = ON")
        with pytest.raises(sqlite3.IntegrityError):
            insert(c, "risk_policies", _policy(status="ACTIVE", activated_by="a", activated_at="2026-12-14 00:00:00"))


@pytest.mark.parametrize("sql", [
    "UPDATE risk_policies SET scoring_weights = '{}' WHERE id = 1",
    "UPDATE risk_policies SET policy_name = 'renamed' WHERE id = 1",
    "UPDATE risk_policies SET high_min = 70, medium_max = 69 WHERE id = 1",
    "UPDATE risk_policies SET change_reason = 'rewritten' WHERE id = 1",
    "UPDATE risk_policies SET activated_by = 'someone else' WHERE id = 1",
    "UPDATE risk_policies SET status = 'DRAFT', activated_by = NULL, activated_at = NULL WHERE id = 1",
    "UPDATE risk_policies SET policy_version = 'risk-policy-v9' WHERE id = 1",
    "UPDATE risk_policies SET created_by = 'someone else' WHERE id = 1",
    "DELETE FROM risk_policies WHERE id = 1",
])
def test_an_active_policy_cannot_be_rewritten_downgraded_or_deleted(v6, sql):
    with raw(v6) as c, pytest.raises(sqlite3.DatabaseError):
        c.execute(sql)


def test_an_archived_policy_is_final_and_the_history_is_append_only(v6):
    with raw(v6) as c:
        c.execute("UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP WHERE id = 1")
        c.commit()
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("UPDATE risk_policies SET status = 'ACTIVE', archived_at = NULL WHERE id = 1")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("UPDATE risk_policies SET revision = 99 WHERE id = 1")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("UPDATE risk_policy_history SET reason = 'edited' WHERE id = 1")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("DELETE FROM risk_policy_history WHERE id = 1")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("INSERT OR REPLACE INTO risk_policy_history (id, policy_id, policy_version, action, actor, "
                      "to_status, revision, reason, summary) VALUES (1, 1, 'risk-policy-v1', 'CREATED', 'x', 'DRAFT', 1, 'r', 's')")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("INSERT OR REPLACE INTO risk_policies (id, policy_version, policy_name, scoring_weights, low_max, "
                      "medium_min, medium_max, high_min, maximum_score, status, revision, change_reason, created_by, "
                      "updated_by) VALUES (1, 'risk-policy-v1', 'x', '{}', 29, 30, 59, 60, 100, 'DRAFT', 1, 'r', 'a', 'a')")


def test_a_draft_may_change_but_never_its_identity_or_creator(v6):
    with raw(v6) as c:
        pid = insert(c, "risk_policies", _policy())
        c.execute("UPDATE risk_policies SET policy_name = 'edited', revision = 2 WHERE id = ?", (pid,))
        for sql in (
            "UPDATE risk_policies SET policy_version = 'risk-policy-v8' WHERE id = ?",
            "UPDATE risk_policies SET created_by = 'other' WHERE id = ?",
            "UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP, activated_by = 'a', "
            "activated_at = CURRENT_TIMESTAMP WHERE id = ?",  # DRAFT -> ARCHIVED is not a legal transition
        ):
            with pytest.raises(sqlite3.DatabaseError):
                c.execute(sql, (pid,))


@pytest.mark.parametrize("override", [
    dict(maximum_score=99), dict(low_max=-1, medium_min=0), dict(medium_min=31), dict(high_min=61),
    dict(medium_max=29, high_min=30, medium_min=30), dict(high_min=101, medium_max=100),
    dict(status="PENDING"), dict(scoring_weights="[1,2]"), dict(scoring_weights="not json"), dict(revision=0),
    dict(policy_version="Risk-Policy-V2"), dict(policy_version="other-policy-v2"), dict(change_reason="  "),
    dict(status="ARCHIVED"),  # an archived row must carry its activation facts
])
def test_the_database_refuses_invalid_policy_rows(v6, override):
    with raw(v6) as c, pytest.raises(sqlite3.IntegrityError):
        insert(c, "risk_policies", _policy(**override))
