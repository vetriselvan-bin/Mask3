"""Phase 4C.6.1.1 - the explicit schema migration 6 -> 7 (``risk_policies.scoring_semantics``).

Only disposable databases under pytest's tmp_path are used: the real ``data/maskx_meta.db`` is never opened and the
migration is never applied to it by these tests. The "live shape" fixture imitates the deployment the migration is meant
for (an ARCHIVED ``risk-policy-v1``, an ACTIVE ``risk-policy-v2`` with different weights, a draft, lifecycle history) -
built with plain SQL on a genuine version-6 database that the REAL v2 -> ... -> v6 migrations produced.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import app.services.metadata.migrations_v7 as m7
from app.core.database import build_meta_engine
from app.models.meta import (
    CURRENT_SCHEMA_VERSION,
    RISK_POLICY_TRIGGERS,
    RISK_POLICY_TRIGGERS_V6,
    RiskPolicy,
)
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.migrations import MigrationError, migrate_v2_to_v3, read_schema_versions
from app.services.metadata.migrations_v4 import migrate_v3_to_v4
from app.services.metadata.migrations_v5 import migrate_v4_to_v5
from app.services.metadata.migrations_v6 import migrate_v5_to_v6, v6_schema_problems
from app.services.metadata.migrations_v7 import migrate_v6_to_v7, preflight_v6_to_v7, v7_schema_problems
from app.services.metadata.paths import MetaDatabaseStateError
from app.services.metadata.schema_check import (
    current_schema_problems,
    describe_table,
    expected_shape,
    trigger_problems,
)
from app.services.risk.policy_provider import load_active_policy
from app.services.risk.scoring import ScoredEvent, compute_assessment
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

V6_POLICY_COLUMNS = m7.V6_COLUMNS
V2_WEIGHTS = {
    "BULK_DATA_REQUEST": 30, "SENSITIVE_DATA_ACCESS": 40, "REPEATED_QUERY_DENIED": 20,
    "UNUSUAL_ACCESS_PATTERN": 15, "UNUSUAL_ACCESS_TIME": 10,
}


@pytest.fixture
def settings(monkeypatch, tmp_path):
    return make_settings(monkeypatch, tmp_path)


def _policy(**over):
    base = dict(
        policy_version="risk-policy-v9", policy_name="Another", description=None,
        scoring_weights=json.dumps(V2_WEIGHTS), low_max=29, medium_min=30, medium_max=59, high_min=60,
        maximum_score=100, status="DRAFT", revision=1, change_reason="because", created_by="alice_admin",
        updated_by="alice_admin",
    )
    base.update(over)
    return base


def _history(c, policy_id, version, action, frm, to, revision, summary="summary"):
    insert(c, "risk_policy_history", dict(
        policy_id=policy_id, policy_version=version, action=action, actor="alice_admin", from_status=frm, to_status=to,
        revision=revision, reason="test", summary=summary))


@pytest.fixture
def v6(settings) -> Path:
    """A genuine version-6 database with the LIVE SHAPE: v1 ARCHIVED, v2 ACTIVE (other weights), v3 DRAFT, history."""
    path = build_v2_database(settings)
    for step in (migrate_v2_to_v3, migrate_v3_to_v4, migrate_v4_to_v5, migrate_v5_to_v6):
        step(settings)
    with raw(path) as c:
        c.execute("UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP WHERE id = 1")
        _history(c, 1, "risk-policy-v1", "ARCHIVED", "ACTIVE", "ARCHIVED", 1, "Archived: superseded by risk-policy-v2")
        v2 = insert(c, "risk_policies", _policy(
            policy_version="risk-policy-v2", policy_name="Raised sensitive weight", status="ACTIVE", revision=3,
            cloned_from_id=1, activated_by="alice_admin", activated_at="2026-12-14 10:00:00",
            change_reason="Sensitive access matters more"))
        _history(c, v2, "risk-policy-v2", "CLONED", None, "DRAFT", 1)
        _history(c, v2, "risk-policy-v2", "ACTIVATED", "DRAFT", "ACTIVE", 3)
        v3 = insert(c, "risk_policies", _policy(policy_version="risk-policy-v3", policy_name="Work in progress"))
        _history(c, v3, "risk-policy-v3", "CREATED", None, "DRAFT", 1)
        c.commit()
    assert read_schema_versions(path) == (1, 2, 3, 4, 5, 6) and v6_schema_problems(path) == []
    return path


@pytest.fixture
def v7(settings, v6) -> Path:
    migrate_v6_to_v7(settings)
    return v6


def rows(path: Path, sql: str, params=()):
    with raw(path) as c:
        return c.execute(sql, params).fetchall()


def policy_rows(path: Path, columns=V6_POLICY_COLUMNS):
    return rows(path, f"SELECT {', '.join(columns)} FROM risk_policies ORDER BY id")


def history_rows(path: Path):
    return rows(path, "SELECT * FROM risk_policy_history ORDER BY id")


def column_names(path: Path):
    return [r[1] for r in rows(path, 'PRAGMA table_info("risk_policies")')]


def trigger_sql(path: Path, name: str) -> str:
    return rows(path, "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?", (name,))[0][0]


# ---- the happy path ------------------------------------------------------------------------------------------------
def test_the_fixture_is_a_genuine_version_6_database_with_the_live_shape(v6):
    assert "scoring_semantics" not in column_names(v6)
    assert [(r[1], r[2]) for r in policy_rows(v6, ("id", "policy_version", "status"))] == [
        ("risk-policy-v1", "ARCHIVED"), ("risk-policy-v2", "ACTIVE"), ("risk-policy-v3", "DRAFT")]
    assert "scoring_semantics" not in trigger_sql(v6, "trg_rp_frozen_content")
    assert trigger_sql(v6, "trg_rp_frozen_content") != RISK_POLICY_TRIGGERS["trg_rp_frozen_content"]


def test_the_v6_to_v7_migration_succeeds_and_records_version_7(settings, v6):
    report = migrate_v6_to_v7(settings)
    assert (report.from_version, report.to_version) == (6, 7)
    assert read_schema_versions(v6) == (1, 2, 3, 4, 5, 6, 7)
    assert report.created_tables == [] and report.created_indexes == [] and report.created_triggers == []
    assert report.altered_objects == ["table risk_policies", "trigger trg_rp_frozen_content"]
    assert v7_schema_problems(v6) == []
    assert CURRENT_SCHEMA_VERSION == 7
    assert report.preserved_row_counts["risk_policies"] == 3 and report.preserved_row_counts["risk_policy_history"] == 6
    with raw(v6) as c:
        assert c.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []


def test_the_migration_adds_one_column_and_changes_one_trigger_and_nothing_else(settings, v6):
    before = fingerprint(v6)
    migrate_v6_to_v7(settings)
    after = fingerprint(v6)
    before_objects, after_objects = {(m[0], m[1]): m for m in before["master"]}, {(m[0], m[1]): m for m in after["master"]}
    assert set(before_objects) == set(after_objects)  # no object created or dropped
    changed = sorted(k for k in before_objects if before_objects[k] != after_objects[k])
    assert changed == [("table", "risk_policies"), ("trigger", "trg_rp_frozen_content")]
    for table, data in before["rows"].items():
        if table == "schema_version":
            assert after["rows"][table][: len(data)] == data and len(after["rows"][table]) == len(data) + 1
        elif table == "risk_policies":
            assert after["rows"][table] == [row + (1,) for row in data]  # the same values, plus semantics 1 at the end
        else:
            assert after["rows"][table] == data, table  # every other table is byte-for-byte the same rows


def test_every_existing_policy_receives_scoring_semantics_1_as_an_integer(v7):
    assert rows(v7, "SELECT policy_version, scoring_semantics, typeof(scoring_semantics) FROM risk_policies ORDER BY id") == [
        ("risk-policy-v1", 1, "integer"), ("risk-policy-v2", 1, "integer"), ("risk-policy-v3", 1, "integer")]


def test_the_seeded_policy_v1_is_still_the_default_policy_and_semantics_1(settings):
    path = build_v2_database(settings)
    for step in (migrate_v2_to_v3, migrate_v3_to_v4, migrate_v4_to_v5, migrate_v5_to_v6, migrate_v6_to_v7):
        step(settings)
    assert rows(path, "SELECT policy_version, status, scoring_semantics FROM risk_policies") == [
        ("risk-policy-v1", "ACTIVE", 1)]


def test_the_active_policy_stays_active_and_the_archived_one_stays_archived(settings, v6):
    before = policy_rows(v6, ("id", "policy_version", "status", "activated_by", "activated_at", "archived_at", "revision"))
    migrate_v6_to_v7(settings)
    after = policy_rows(v6, ("id", "policy_version", "status", "activated_by", "activated_at", "archived_at", "revision"))
    assert after == before
    assert [(r[1], r[2]) for r in after] == [("risk-policy-v1", "ARCHIVED"), ("risk-policy-v2", "ACTIVE"), ("risk-policy-v3", "DRAFT")]
    assert rows(v6, "SELECT count(*) FROM risk_policies WHERE status = 'ACTIVE'") == [(1,)]  # exactly one ACTIVE


def test_weights_thresholds_ids_and_every_other_value_are_unchanged(settings, v6):
    before = policy_rows(v6)
    migrate_v6_to_v7(settings)
    assert policy_rows(v6) == before  # all 21 version-6 columns of every row, value for value
    weights = {r[0]: json.loads(r[1]) for r in rows(v6, "SELECT policy_version, scoring_weights FROM risk_policies")}
    assert weights["risk-policy-v2"] == V2_WEIGHTS and weights["risk-policy-v1"]["SENSITIVE_DATA_ACCESS"] == 25
    assert rows(v6, "SELECT low_max, medium_min, medium_max, high_min FROM risk_policies WHERE id = 2") == [(29, 30, 59, 60)]


def test_the_policy_history_is_unchanged(settings, v6):
    before = history_rows(v6)
    assert len(before) == 6  # 2 seeded + the 4 added by the fixture
    migrate_v6_to_v7(settings)
    assert history_rows(v6) == before
    with raw(v6) as c, pytest.raises(sqlite3.DatabaseError):
        c.execute("UPDATE risk_policy_history SET reason = 'edited' WHERE id = 1")  # still append-only


def test_old_policy_versions_remain_readable_and_score_identically(settings, v6):
    """The engine sees the same ACTIVE policy and produces the same assessment before and after the migration.

    Phase 4C.6.1.2: the provider now reads ``scoring_semantics``, so on the UNMIGRATED v6 database it fails closed (503)
    instead of assuming legacy semantics. The v6 policy is therefore built from its stored values exactly as the
    pre-4C.6.1.2 provider did (no semantics = legacy 1) and compared with what the provider reads after the migration."""
    from sqlalchemy.orm import Session

    from app.services.risk.policy_provider import RiskPolicyUnavailableError, scoring_policy_from_values

    now = datetime.now(timezone.utc)

    def provider_policy():
        engine = build_meta_engine(settings)
        try:
            with Session(engine) as session:
                return load_active_policy(session)
        finally:
            engine.dispose()

    def stored_v6_policy():
        with raw(settings.meta_db_path) as c:
            row = c.execute(
                "SELECT policy_version, scoring_weights, low_max, medium_min, medium_max, high_min, maximum_score "
                "FROM risk_policies WHERE status = 'ACTIVE'"
            ).fetchone()
        return scoring_policy_from_values(*row)

    def active_and_assessment(policy):
        events = [
            ScoredEvent("a" * 32, "SENSITIVE_DATA_ACCESS", now - timedelta(minutes=5), "0" * 16, 7, "x"),
            ScoredEvent("b" * 32, "BULK_DATA_REQUEST", now - timedelta(minutes=4), "1" * 16, 7, "x"),
        ]
        result = compute_assessment(7, "x", events, policy, now)
        return policy, result.score, result.level, [s.status for s in result.signals]

    with pytest.raises(RiskPolicyUnavailableError):
        provider_policy()  # new code on an unmigrated store: fail closed, never a guessed semantics
    before_policy, *before = active_and_assessment(stored_v6_policy())
    migrate_v6_to_v7(settings)
    after_policy, *after = active_and_assessment(provider_policy())
    assert (before_policy.version, dict(before_policy.weights)) == (after_policy.version, dict(after_policy.weights))
    assert before_policy.version == "risk-policy-v2" and after_policy == before_policy
    assert after_policy.scoring_semantics == 1
    assert before == after and before[0] > 0  # the same score, level and signal statuses under the same policy


# ---- the frozen-content trigger ------------------------------------------------------------------------------------
def test_the_new_frozen_content_trigger_is_exactly_the_model_and_covers_the_new_column(v7):
    sql = trigger_sql(v7, "trg_rp_frozen_content")
    assert " ".join(sql.split()) == " ".join(RISK_POLICY_TRIGGERS["trg_rp_frozen_content"].split())
    assert "NEW.scoring_semantics IS NOT OLD.scoring_semantics" in sql
    assert "NEW.scoring_semantics" not in RISK_POLICY_TRIGGERS_V6["trg_rp_frozen_content"]  # v6 text is kept apart
    assert trigger_problems(sqlite3.connect(v7)) == []  # all triggers exactly as expected (current version)
    assert trigger_names(v7) == set(RISK_POLICY_TRIGGERS) | {
        "trg_rph_no_update", "trg_rph_no_delete", "trg_rph_no_replace"} | {
        n for n in trigger_names(v7) if not n.startswith(("trg_rp_", "trg_rph_"))}


@pytest.mark.parametrize("policy_id,state", [(2, "ACTIVE"), (1, "ARCHIVED")])
def test_an_activated_or_archived_policy_cannot_change_its_scoring_semantics(v7, policy_id, state):
    with raw(v7) as c:
        assert c.execute("SELECT status FROM risk_policies WHERE id = ?", (policy_id,)).fetchone() == (state,)
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            c.execute("UPDATE risk_policies SET scoring_semantics = 2 WHERE id = ?", (policy_id,))
        with pytest.raises(sqlite3.DatabaseError):  # an invalid value never gets through either (CHECK or trigger)
            c.execute("UPDATE risk_policies SET scoring_semantics = 3 WHERE id = ?", (policy_id,))
        if state == "ACTIVE":  # writing the value it already has is not a change (an archived row refuses any update)
            c.execute("UPDATE risk_policies SET scoring_semantics = 1 WHERE id = ?", (policy_id,))
        assert c.execute("SELECT scoring_semantics FROM risk_policies WHERE id = ?", (policy_id,)).fetchone() == (1,)


def test_a_draft_can_change_semantics_until_it_is_activated_and_then_it_is_frozen(v7):
    with raw(v7) as c:
        c.execute("UPDATE risk_policies SET scoring_semantics = 2, revision = 2 WHERE id = 3")
        c.execute("UPDATE risk_policies SET scoring_semantics = 1, revision = 3 WHERE id = 3")
        c.execute("UPDATE risk_policies SET scoring_semantics = 2, revision = 4 WHERE id = 3")
        # activate it the way the application does: archive the old ACTIVE row, then ACTIVE the draft
        c.execute("UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP WHERE id = 2")
        c.execute("UPDATE risk_policies SET status = 'ACTIVE', activated_by = 'alice_admin', "
                  "activated_at = CURRENT_TIMESTAMP, revision = 5 WHERE id = 3")
        assert c.execute("SELECT status, scoring_semantics FROM risk_policies WHERE id = 3").fetchone() == ("ACTIVE", 2)
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            c.execute("UPDATE risk_policies SET scoring_semantics = 1 WHERE id = 3")
        c.execute("UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP WHERE id = 3")
        with pytest.raises(sqlite3.DatabaseError):  # archived is final
            c.execute("UPDATE risk_policies SET scoring_semantics = 1 WHERE id = 3")


@pytest.mark.parametrize("sql", [
    "UPDATE risk_policies SET scoring_weights = '{}' WHERE id = 2",
    "UPDATE risk_policies SET policy_name = 'renamed' WHERE id = 2",
    "UPDATE risk_policies SET high_min = 70, medium_max = 69 WHERE id = 2",
    "UPDATE risk_policies SET change_reason = 'rewritten' WHERE id = 2",
    "UPDATE risk_policies SET activated_by = 'someone else' WHERE id = 2",
    "UPDATE risk_policies SET status = 'DRAFT', activated_by = NULL, activated_at = NULL WHERE id = 2",
    "DELETE FROM risk_policies WHERE id = 2",
])
def test_the_existing_guards_still_protect_an_active_policy_after_the_migration(v7, sql):
    with raw(v7) as c, pytest.raises(sqlite3.DatabaseError):
        c.execute(sql)


@pytest.mark.parametrize("value", [0, 3, -1, 99, None, "x", 1.5, ""])  # ("1" is coerced to the integer 1 by the column affinity)
def test_the_database_refuses_an_invalid_scoring_semantics(v7, value):
    with raw(v7) as c, pytest.raises(sqlite3.IntegrityError):
        insert(c, "risk_policies", _policy(policy_version="risk-policy-v10", scoring_semantics=value))


@pytest.mark.parametrize("value", [1, 2])
def test_the_database_accepts_the_two_legal_values_and_defaults_to_1(v7, value):
    with raw(v7) as c:
        insert(c, "risk_policies", _policy(policy_version="risk-policy-v10", scoring_semantics=value))
        insert(c, "risk_policies", _policy(policy_version="risk-policy-v11"))  # no value: the legacy default
        assert c.execute("SELECT scoring_semantics FROM risk_policies WHERE policy_version = 'risk-policy-v10'").fetchone() == (value,)
        assert c.execute("SELECT scoring_semantics FROM risk_policies WHERE policy_version = 'risk-policy-v11'").fetchone() == (1,)


# ---- strictly v6 -> v7: re-running is safe, everything else is refused, nothing is written ---------------------------------
def _refused(settings, path: Path, match: str, call=migrate_v6_to_v7):
    before = sha256(path)
    with pytest.raises((MigrationError, MetaDatabaseStateError), match=match):
        call(settings)
    assert sha256(path) == before, "a refused migration must not touch the file"


def test_rerunning_the_migration_is_refused_and_leaves_the_file_byte_identical(settings, v7):
    _refused(settings, v7, "already records schema version 7")
    _refused(settings, v7, "already records schema version 7", call=lambda s: preflight_v6_to_v7(v7))


def test_the_initialiser_is_idempotent_on_a_version_7_database(settings, v7):
    digest = sha256(v7)
    for _ in range(3):
        report = initialize_meta_database(settings)
        assert not report.migrated and report.altered_objects == [] and report.recorded_version == 7
    assert sha256(v7) == digest


def test_the_initialiser_upgrades_a_version_6_database_and_check_only_writes_nothing(settings, v6):
    digest = sha256(v6)
    report = initialize_meta_database(settings, check_only=True)
    assert report.check_only and report.recorded_version == 6 and not report.migrated
    assert sha256(v6) == digest and "scoring_semantics" not in column_names(v6)
    report = initialize_meta_database(settings)
    assert report.migrated and report.recorded_version == 6 and report.schema_version == 7
    assert report.created_tables == [] and report.altered_objects == ["table risk_policies", "trigger trg_rp_frozen_content"]
    assert read_schema_versions(v6) == (1, 2, 3, 4, 5, 6, 7) and v7_schema_problems(v6) == []


@pytest.mark.parametrize("newer", [7, 8, 99])
def test_a_database_that_records_version_7_or_newer_is_refused(settings, v6, newer):
    with raw(v6) as c:
        insert(c, "schema_version", dict(version=newer, description="recorded by something else"))
        c.commit()
    _refused(settings, v6, f"already records schema version {newer}")


def test_a_version_5_database_is_refused(settings):
    path = build_v2_database(settings)
    for step in (migrate_v2_to_v3, migrate_v3_to_v4, migrate_v4_to_v5):
        step(settings)
    _refused(settings, path, "expected schema version 6")


def test_a_missing_database_is_refused(settings):
    with pytest.raises((MigrationError, MetaDatabaseStateError)):
        migrate_v6_to_v7(settings)
    assert not settings.meta_db_path.exists()


def test_a_database_that_already_has_the_column_is_refused(settings, v6):
    with raw(v6) as c:
        c.execute(m7.ADD_COLUMN_SQL)
        c.commit()
    _refused(settings, v6, "does not match the expected schema")


def test_a_missing_table_is_refused(settings, v6):
    with raw(v6, foreign_keys=False) as c:
        c.execute("DROP TABLE risk_policy_history")
        c.commit()
    _refused(settings, v6, "does not have exactly the version-6 tables")


@pytest.mark.parametrize("trigger", ["trg_rp_no_delete", "trg_rp_frozen_content", "trg_re_no_update"])
def test_a_damaged_version_6_schema_is_refused(settings, v6, trigger):
    with raw(v6) as c:
        c.execute(f"DROP TRIGGER {trigger}")
        c.commit()
    _refused(settings, v6, "does not match the expected schema")


def test_a_version_6_database_that_already_runs_the_new_trigger_text_is_refused(settings, v6):
    with raw(v6) as c:
        c.execute("DROP TRIGGER trg_rp_frozen_content")
        c.execute(RISK_POLICY_TRIGGERS["trg_rp_frozen_content"])  # references a column that does not exist yet
        c.commit()
    _refused(settings, v6, "does not match the expected schema")


def test_a_store_without_exactly_one_active_policy_is_refused(settings, v6):
    with raw(v6) as c:
        for t in ("trg_rp_status_flow", "trg_rp_frozen_content", "trg_rp_fixed_identity"):
            c.execute(f"DROP TRIGGER {t}")
        c.execute("UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP WHERE status = 'ACTIVE'")
        c.commit()
    _refused(settings, v6, "(does not match|exactly one ACTIVE)")


def test_a_name_clash_is_refused(settings, v6):
    with raw(v6) as c:
        c.execute("CREATE VIEW risk_policy_view AS SELECT id FROM risk_policies")
        c.commit()
    _refused(settings, v6, "not MASKX metadata tables")  # a stray view is refused before anything is attempted


# ---- atomicity ----------------------------------------------------------------------------------------------------
def _structure(path: Path):
    return (column_names(path), trigger_sql(path, "trg_rp_frozen_content"), read_schema_versions(path))


def test_a_failure_in_the_verification_rolls_everything_back(settings, v6, monkeypatch):
    fp, digest, structure = fingerprint(v6), sha256(v6), _structure(v6)

    def boom(*args, **kwargs):
        raise MigrationError("Verification failed: simulated")

    monkeypatch.setattr(m7, "_verify_after", boom)
    with pytest.raises(MigrationError, match="simulated"):
        migrate_v6_to_v7(settings)
    assert fingerprint(v6) == fp and sha256(v6) == digest and _structure(v6) == structure
    monkeypatch.undo()
    migrate_v6_to_v7(settings)  # still migratable afterwards
    assert read_schema_versions(v6)[-1] == 7 and "scoring_semantics" in column_names(v6)


def test_a_failure_after_the_column_was_added_rolls_the_column_and_the_trigger_back(settings, v6, monkeypatch):
    """The ALTER TABLE has already happened and the old trigger is already dropped when the new trigger fails."""
    fp, digest, structure = fingerprint(v6), sha256(v6), _structure(v6)
    broken = {**RISK_POLICY_TRIGGERS, "trg_rp_frozen_content": "CREATE TRIGGER trg_rp_frozen_content nonsense"}
    monkeypatch.setattr(m7, "RISK_POLICY_TRIGGERS", broken)
    with pytest.raises(Exception):  # noqa: B017 - any failure must roll back
        migrate_v6_to_v7(settings)
    assert "scoring_semantics" not in column_names(v6)  # the ADD COLUMN was undone
    assert "NEW.scoring_semantics" not in trigger_sql(v6, "trg_rp_frozen_content")  # and the OLD trigger is back
    assert fingerprint(v6) == fp and sha256(v6) == digest and _structure(v6) == structure
    assert v6_schema_problems(v6) == []  # still a perfectly valid version-6 database


def test_a_failed_insert_of_the_version_row_rolls_the_schema_change_back(settings, v6, monkeypatch):
    fp = fingerprint(v6)
    monkeypatch.setattr(m7, "TARGET_DESCRIPTION", None)  # NOT NULL violation on the version row
    with pytest.raises(Exception):  # noqa: B017
        migrate_v6_to_v7(settings)
    assert fingerprint(v6) == fp and "scoring_semantics" not in column_names(v6)


def test_a_column_that_would_give_existing_policies_semantics_2_never_commits(settings, v6, monkeypatch):
    """A DEFAULT of 2 (existing policies would silently become raw-exposure scoring) is caught by verification."""
    monkeypatch.setattr(m7, "ADD_COLUMN_SQL", m7.ADD_COLUMN_SQL.replace("DEFAULT 1", "DEFAULT 2"))
    digest = sha256(v6)
    with pytest.raises(MigrationError, match="Verification failed"):
        migrate_v6_to_v7(settings)
    assert sha256(v6) == digest and "scoring_semantics" not in column_names(v6)


def test_a_backup_taken_before_the_migration_restores_the_previous_state_exactly(settings, v6, tmp_path):
    backup = tmp_path / "backup.db"
    shutil.copyfile(v6, backup)
    digest = sha256(v6)
    migrate_v6_to_v7(settings)
    assert sha256(v6) != digest
    shutil.copyfile(backup, v6)  # the documented rollback: restore the verified backup (there is no downgrade)
    assert sha256(v6) == digest and read_schema_versions(v6) == (1, 2, 3, 4, 5, 6)
    migrate_v6_to_v7(settings)
    assert read_schema_versions(v6) == (1, 2, 3, 4, 5, 6, 7)


def test_there_is_no_downgrade_path(v7):
    for name in dir(m7):
        assert "downgrade" not in name.lower() and "v7_to_v6" not in name.lower()
    import app.services.metadata.bootstrap as bootstrap

    assert not [n for n in dir(bootstrap) if "downgrade" in n.lower() or "v7_to_v6" in n.lower()]


# ---- never automatic -----------------------------------------------------------------------------------------------
def test_the_application_never_migrates_the_database_at_start_up(settings, v6, monkeypatch):
    from fastapi.testclient import TestClient

    from app.core.config import clear_settings_cache
    from app.core.database import reset_engine_caches
    from app.main import create_app

    monkeypatch.setenv("JWT_SECRET", "unit-test-jwt-secret-0123456789-abcdefghijklmnop")
    clear_settings_cache()
    reset_engine_caches()
    digest = sha256(v6)
    with TestClient(create_app(), raise_server_exceptions=False) as client:
        client.get("/api/health")
    assert sha256(v6) == digest and read_schema_versions(v6) == (1, 2, 3, 4, 5, 6)
    assert "scoring_semantics" not in column_names(v6)


def test_only_the_initialiser_runs_the_migration():
    app_dir = Path(__file__).resolve().parents[1] / "app"
    users = sorted(
        p.name for p in app_dir.rglob("*.py")
        if "migrate_v6_to_v7" in p.read_text(encoding="utf-8")
    )
    assert users == ["bootstrap.py", "migrations_v7.py"]
    bootstrap_users = sorted(
        p.name for p in app_dir.rglob("*.py")
        if "metadata.bootstrap" in p.read_text(encoding="utf-8") and p.name not in ("bootstrap.py",)
    )
    assert bootstrap_users == []  # nothing in the application imports the initialiser (it is a script-only entry point)


def test_the_operator_script_reports_the_pending_v6_to_v7_step_without_writing(settings, v6):
    import importlib.util

    script = Path(__file__).resolve().parents[2] / "scripts" / "init_meta_db.py"
    spec = importlib.util.spec_from_file_location("init_meta_db_v7_test", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    lines: list[str] = []
    args = module.build_parser().parse_args(["--skip-users", "--skip-connections", "--check"])
    digest = sha256(v6)
    assert module.run(args, settings, out=lines.append) == 0
    out = "\n".join(lines)
    assert "v6 -> v7" in out and "back up" in out and "nothing was created or changed" in out
    assert sha256(v6) == digest
    lines.clear()
    assert module.run(module.build_parser().parse_args(["--skip-users", "--skip-connections"]), settings, out=lines.append) == 0
    out = "\n".join(lines)
    assert "migrated schema v6 -> v7" in out and "altered in place: table risk_policies, trigger trg_rp_frozen_content" in out


# ---- a fresh initialisation produces the same schema ---------------------------------------------------------------
def test_a_fresh_initialisation_produces_the_version_7_schema(settings):
    report = initialize_meta_database(settings)
    path = settings.meta_db_path
    assert report.created_file and report.schema_version == 7 and not report.migrated
    assert read_schema_versions(path) == (7,)
    assert v7_schema_problems(path) == [] and v6_schema_problems(path) != []  # it is a v7 shape, not a v6 one
    assert column_names(path)[-1] == "scoring_semantics"
    assert rows(path, "SELECT policy_version, status, scoring_semantics FROM risk_policies") == [
        ("risk-policy-v1", "ACTIVE", 1)]
    assert " ".join(trigger_sql(path, "trg_rp_frozen_content").split()) == " ".join(
        RISK_POLICY_TRIGGERS["trg_rp_frozen_content"].split())


def test_a_migrated_and_a_fresh_database_have_the_same_schema(settings, v7, tmp_path, monkeypatch):
    fresh_settings = make_settings(monkeypatch, tmp_path / "other")
    initialize_meta_database(fresh_settings)
    fresh = fresh_settings.meta_db_path

    def shape(path):
        con = sqlite3.connect(path)
        try:
            return describe_table(con, "risk_policies")
        finally:
            con.close()

    assert shape(v7) == shape(fresh)  # columns, defaults, CHECKs, indexes, foreign keys
    assert column_names(v7) == column_names(fresh)  # even in the same order: the new column is last in both
    assert {r[0] for r in rows(v7, "SELECT name FROM sqlite_master WHERE type = 'trigger'")} == {
        r[0] for r in rows(fresh, "SELECT name FROM sqlite_master WHERE type = 'trigger'")}


# ---- schema verification: accepts v7, rejects anything malformed -----------------------------------------------------
def test_the_models_describe_version_7_and_the_checker_derives_version_6_from_them():
    current, previous = expected_shape("risk_policies"), expected_shape("risk_policies", 6)
    assert "scoring_semantics" in current.columns and "scoring_semantics" not in previous.columns
    assert any(n == "ck_rp_scoring_semantics" for n, _ in current.checks)
    assert not any(n == "ck_rp_scoring_semantics" for n, _ in previous.checks)
    assert current.columns["scoring_semantics"] == ("INTEGER", 1, "1", 0)  # type, NOT NULL, DEFAULT 1, not a key
    assert [n for n, e in current.checks if n == "ck_rp_scoring_semantics"] and dict(current.checks)[
        "ck_rp_scoring_semantics"] == "scoring_semantics in(1,2)"
    assert expected_shape("risk_policy_history", 6) == expected_shape("risk_policy_history")  # nothing else differs
    assert RiskPolicy.__table__.c.scoring_semantics is list(RiskPolicy.__table__.columns)[-1]


def test_each_version_check_rejects_the_other_versions_shape(settings, v6, tmp_path):
    assert v6_schema_problems(v6) == [] and v7_schema_problems(v6) != []
    migrate_v6_to_v7(settings)
    assert v7_schema_problems(v6) == [] and v6_schema_problems(v6) != []


def _tampered(path: Path, tmp_path: Path, statements) -> Path:
    copy = tmp_path / "tampered.db"
    shutil.copyfile(path, copy)
    con = sqlite3.connect(copy)
    try:
        for s in statements:
            con.execute(s)
        con.commit()
    finally:
        con.close()
    return copy


@pytest.mark.parametrize("name,statements,expect", [
    ("trigger without the new column",
     ["DROP TRIGGER trg_rp_frozen_content", RISK_POLICY_TRIGGERS_V6["trg_rp_frozen_content"]],
     "trg_rp_frozen_content"),
    ("trigger removed", ["DROP TRIGGER trg_rp_frozen_content"], "trg_rp_frozen_content"),
    ("trigger weakened",
     ["DROP TRIGGER trg_rp_frozen_content",
      "CREATE TRIGGER trg_rp_frozen_content BEFORE UPDATE ON risk_policies WHEN 0 BEGIN SELECT 1; END"],
     "trg_rp_frozen_content"),
    ("another trigger removed", ["DROP TRIGGER trg_rp_archived_final"], "trg_rp_archived_final"),
    ("an unexpected trigger", ["CREATE TRIGGER trg_extra BEFORE DELETE ON risk_policies BEGIN SELECT 1; END"], "trg_extra"),
    ("an unexpected view", ["CREATE VIEW v_extra AS SELECT id FROM risk_policies"], "v_extra"),
])
def test_the_v7_check_rejects_a_malformed_schema(settings, v7, tmp_path, name, statements, expect):
    copy = _tampered(v7, tmp_path, statements)
    problems = v7_schema_problems(copy)
    assert problems and any(expect in p for p in problems), (name, problems)


@pytest.mark.parametrize("old,new,expect", [
    ("scoring_semantics IN (1, 2)", "scoring_semantics IN (1, 2, 3)", "ck_rp_scoring_semantics"),
    ("CONSTRAINT ck_rp_scoring_semantics CHECK (scoring_semantics IN (1, 2))", "", "ck_rp_scoring_semantics"),
    ("DEFAULT 1", "DEFAULT 2", "scoring_semantics"),
    ("scoring_semantics INTEGER NOT NULL", "scoring_semantics INTEGER", "scoring_semantics"),
])
def test_the_v7_check_rejects_a_weakened_column_or_constraint(settings, v7, tmp_path, old, new, expect):
    copy = tmp_path / "weakened.db"
    shutil.copyfile(v7, copy)
    con = sqlite3.connect(copy)
    try:
        sql = con.execute("SELECT sql FROM sqlite_master WHERE name = 'risk_policies'").fetchone()[0]
        assert old in sql
        con.execute("PRAGMA writable_schema = ON")
        con.execute("UPDATE sqlite_master SET sql = ? WHERE type = 'table' AND name = 'risk_policies'", (sql.replace(old, new),))
        con.commit()
    finally:
        con.close()
    problems = v7_schema_problems(copy)  # a fresh connection re-reads the (now altered) schema text
    assert problems and any(expect in p for p in problems), problems


def test_the_v7_check_rejects_a_missing_column_and_extra_columns(settings, v6, tmp_path):
    problems = v7_schema_problems(_tampered(v6, tmp_path, []))  # an unmigrated copy: no scoring_semantics column
    assert any("scoring_semantics" in p for p in problems), problems
    migrate_v6_to_v7(settings)
    extra = _tampered(v6, tmp_path, ["ALTER TABLE risk_policies ADD COLUMN notes TEXT"])
    problems = v7_schema_problems(extra)
    assert any("notes" in p for p in problems), problems


def test_a_stored_invalid_semantics_value_is_reported_by_the_store_check(settings, v7, tmp_path):
    """The CHECK normally makes this impossible; with the constraint bypassed the read-only check still reports it."""
    copy = tmp_path / "bad_value.db"
    shutil.copyfile(v7, copy)
    con = sqlite3.connect(copy)
    try:
        con.execute("PRAGMA ignore_check_constraints = ON")
        con.execute("DROP TRIGGER trg_rp_frozen_content")
        con.execute("UPDATE risk_policies SET scoring_semantics = 7 WHERE id = 3")
        con.commit()
    finally:
        con.close()
    assert any("invalid scoring_semantics" in p for p in v7_schema_problems(copy))


def test_the_initialiser_refuses_a_damaged_version_7_database_and_never_repairs_it(settings, v7):
    with raw(v7) as c:
        c.execute("DROP TRIGGER trg_rp_frozen_content")
        c.commit()
    before = sha256(v7)
    with pytest.raises(MetaDatabaseStateError, match="trg_rp_frozen_content"):
        initialize_meta_database(settings)
    assert sha256(v7) == before and "trg_rp_frozen_content" not in trigger_names(v7)


def test_the_version_6_helpers_still_describe_a_version_6_database_after_the_models_moved_on(v6):
    with sqlite3.connect(v6) as con:
        assert current_schema_problems(con, version=6) == []
        assert any("scoring_semantics" in p for p in current_schema_problems(con))  # judged as version 7 it is incomplete
        assert table_names(v6) >= {"risk_policies", "risk_policy_history"}
