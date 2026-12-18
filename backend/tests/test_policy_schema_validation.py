"""Phase 4A.3 hardening - deep, read-only structural validation of the metadata schema.

Every database here is a disposable file under pytest's tmp_path; the real ``data/maskx_meta.db`` is never opened.
Damage is injected with plain SQL (DROP/CREATE INDEX/TRIGGER) or by rewriting the stored CREATE statement of a table
(``PRAGMA writable_schema``), which is only done on empty policy tables or on throw-away copies.
"""

from __future__ import annotations

import importlib.util
import re
import sqlite3
from pathlib import Path

import pytest

import app.services.metadata.migrations as migrations
from app.models.meta import POLICY_TABLE_NAMES, POLICY_VERSION_TRIGGERS, QUERY_AUDIT_TRIGGERS, RISK_EVENT_TRIGGERS
from app.models.meta import RISK_POLICY_HISTORY_TRIGGERS, RISK_POLICY_TRIGGERS
from app.services.metadata import schema_check as sc
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.migrations import (
    LEGACY_TABLE_NAMES,
    MigrationError,
    migrate_v2_to_v3,
    policy_schema_problems,
    preflight_v2_to_v3,
    v3_schema_problems,
)
from app.services.metadata.paths import MetaDatabaseStateError
from tests.policy_meta_helpers import build_v2_database, make_settings, sha256, table_names, trigger_names


@pytest.fixture
def settings(monkeypatch, tmp_path):
    return make_settings(monkeypatch, tmp_path)


@pytest.fixture
def v3(settings) -> Path:
    initialize_meta_database(settings)
    return settings.meta_db_path


@pytest.fixture
def v2(settings) -> Path:
    return build_v2_database(settings)


# ---- damage helpers ------------------------------------------------------------------------------------------------
def rewrite(path: Path, name: str, fn) -> None:
    """Replace the stored CREATE statement of schema object ``name`` with ``fn(old_sql)`` (must change it)."""
    con = sqlite3.connect(path)
    try:
        (old,) = con.execute("SELECT sql FROM sqlite_master WHERE name = ?", (name,)).fetchone()
        new = fn(old)
        assert new != old, "the damage did not change the schema text"
        con.execute("PRAGMA writable_schema = ON")
        con.execute("UPDATE sqlite_master SET sql = ? WHERE name = ?", (new, name))
        con.execute("PRAGMA writable_schema = OFF")
        con.commit()
    finally:
        con.close()


def sql(path: Path, *statements: str) -> None:
    con = sqlite3.connect(path)
    try:
        for s in statements:
            con.execute(s)
        con.commit()
    finally:
        con.close()


def remove_check(constraint: str):
    def go(text: str) -> str:
        start = text.index(f"CONSTRAINT {constraint} CHECK (")
        open_at = text.index("(", start)
        close_at = sc._match_paren(text, open_at)
        head = text[:start].rstrip()
        tail = text[close_at + 1 :]
        if head.endswith(","):
            head = head[:-1]  # it was not the first constraint: drop the separator in front of it
            return head + tail
        return head + tail.lstrip(", ")

    return go


def remove_fk(constraint: str):
    def go(text: str) -> str:
        return re.sub(rf",\s*CONSTRAINT {constraint} FOREIGN KEY\(.*?\) ON DELETE \w+( \w+)?", "", text, flags=re.S)

    return go


def sub(old: str, new: str, count: int = 0):
    return lambda text: text.replace(old, new, count) if count else text.replace(old, new)


def snapshot(path: Path) -> tuple[str, int]:
    return sha256(path), path.stat().st_mtime_ns


def assert_no_side_files(path: Path) -> None:
    for suffix in ("-journal", "-wal", "-shm"):
        assert not Path(str(path) + suffix).exists()


# ===================================================================================================================
# unit tests of the comparison primitives
# ===================================================================================================================
def test_normalise_ignores_layout_case_and_quoting_but_not_literals():
    assert sc.normalise('Priority   BETWEEN 0\n\tAND 1000') == sc.normalise("priority between 0 and 1000")
    assert sc.normalise('x IN ( "a" , \'B\' )') == sc.normalise("x in ('B') ".replace("('B')", "(a,'B')"))
    assert sc.normalise("role = 'Admin'") != sc.normalise("role = 'admin'")  # literals are compared verbatim
    assert sc.normalise("a = 'it''s'") == "a = 'it''s'"


def test_extract_checks_reads_names_expressions_nesting_and_ignores_literals():
    ddl = (
        "CREATE TABLE t (a INT, b TEXT DEFAULT 'CHECK (1)', "
        "CONSTRAINT ck_one CHECK (a IN (1, 2) AND (b = ')' OR b IS NULL)), "
        "CHECK (a > 0), "
        'CONSTRAINT "ck_two" CHECK (length(b) < 5))'
    )
    assert sc.extract_checks(ddl) == [
        ("ck_one", "a in(1,2)and(b = ')' or b is null)"),
        (None, "a > 0"),
        ("ck_two", "length(b)< 5"),
    ]


def test_parse_index_reads_uniqueness_columns_expressions_and_partial_condition():
    assert sc.parse_index("CREATE UNIQUE INDEX u ON t (lower(name))") == (True, "t", "lower(name)", None)
    assert sc.parse_index("CREATE INDEX i ON t (a, b)") == (False, "t", "a,b", None)
    assert sc.parse_index("CREATE UNIQUE INDEX p ON t (a) WHERE status = 'running'") == (
        True,
        "t",
        "a",
        "status = 'running'",
    )
    assert sc.parse_index("garbage")[2].startswith("<unparseable")


def test_shape_problems_reports_each_kind_of_difference():
    base = sc.TableShape(
        columns={"a": ("INTEGER", 1, None, 1), "b": ("TEXT", 0, None, 0)},
        foreign_keys={(("b",), "other", ("id",), "NO ACTION", "RESTRICT")},
        checks=[("ck_a", "a > 0"), (None, "b is null")],
        uniques={("u", ("a", "b"))},
        indexes={"ix": (False, "t", "a", None)},
    )
    assert sc.shape_problems("t", base, base) == []

    def with_(**kw):
        data = dict(
            columns=dict(base.columns),
            foreign_keys=set(base.foreign_keys),
            checks=list(base.checks),
            uniques=set(base.uniques),
            indexes=dict(base.indexes),
        )
        data.update(kw)
        return sc.TableShape(**data)

    assert any("unique" in p.lower() for p in sc.shape_problems("t", with_(uniques=set()), base))
    assert any("unnamed CHECK" in p for p in sc.shape_problems("t", with_(checks=[("ck_a", "a > 0")]), base))
    assert any("missing CHECK constraint 'ck_a'" in p for p in sc.shape_problems("t", with_(checks=[(None, "b is null")]), base))
    assert any("'ck_a' has been altered" in p for p in sc.shape_problems("t", with_(checks=[("ck_a", "a > -1"), (None, "b is null")]), base))
    assert any("foreign keys differ" in p for p in sc.shape_problems("t", with_(foreign_keys=set()), base))
    assert any("column 'b' differs" in p for p in sc.shape_problems("t", with_(columns={**base.columns, "b": ("TEXT", 1, None, 0)}), base))
    assert any("unexpected index 'extra'" in p for p in sc.shape_problems("t", with_(indexes={**base.indexes, "extra": (False, "t", "b", None)}), base))


def test_a_healthy_fresh_database_has_no_problems(v3):
    before = snapshot(v3)
    assert v3_schema_problems(v3) == []
    con = sqlite3.connect(f"{v3.as_uri()}?mode=ro", uri=True)  # even a read-only handle can run every check
    try:
        assert policy_schema_problems(con) == []
        assert sc.legacy_schema_problems(con) == []
        assert sc.unexpected_object_problems(con) == []
    finally:
        con.close()
    assert snapshot(v3) == before


def test_a_migrated_database_is_as_sound_as_a_fresh_one(settings, v2):
    migrate_v2_to_v3(settings)
    assert v3_schema_problems(v2) == []


# ===================================================================================================================
# damaged version-3 databases: reported, refused, never written, never repaired
# ===================================================================================================================
def _drop_trigger(name):
    return lambda p: sql(p, f"DROP TRIGGER {name}")


def _alter_trigger(name):
    def go(p):
        text = POLICY_VERSION_TRIGGERS[name].replace("ABORT", "FAIL")
        sql(p, f"DROP TRIGGER {name}", text)

    return go


def _drop_create(index, create):
    return lambda p: sql(p, f"DROP INDEX {index}", create)


MP, MPV = "masking_policies", "masking_policy_versions"

V3_DAMAGE = {
    # ---- CHECK constraints
    "missing check (policies)": (lambda p: rewrite(p, MP, remove_check("ck_mp_priority")), "missing CHECK constraint 'ck_mp_priority'"),
    "missing check (versions)": (lambda p: rewrite(p, MPV, remove_check("ck_mpv_create_is_version_1")), "missing CHECK constraint 'ck_mpv_create_is_version_1'"),
    "missing allow guard": (lambda p: rewrite(p, MP, remove_check("ck_mp_allow_guard")), "missing CHECK constraint 'ck_mp_allow_guard'"),
    "weakened priority bound": (lambda p: rewrite(p, MP, sub("priority BETWEEN 0 AND 1000", "priority BETWEEN 0 AND 100000")), "'ck_mp_priority' has been altered"),
    "weakened allow justification": (lambda p: rewrite(p, MP, sub("length(trim(justification)) >= 10", "length(trim(justification)) >= 1")), "'ck_mp_allow_guard' has been altered"),
    "weakened never-born-active": (lambda p: rewrite(p, MPV, sub("version >= 2 OR is_active = 0", "version >= 1 OR is_active = 0")), "'ck_mpv_new_inactive' has been altered"),
    "weakened decision list": (lambda p: rewrite(p, MP, sub("decision IN ('ALLOW', 'MASK', 'DENY')", "decision IN ('ALLOW', 'MASK', 'DENY', 'BYPASS')")), "'ck_mp_decision' has been altered"),
    "weakened literal case": (lambda p: rewrite(p, MP, sub("role = '*' OR", "role = 'x' OR")), "'ck_mp_role_format' has been altered"),
    "extra check": (lambda p: rewrite(p, MP, sub("CONSTRAINT ck_mp_version CHECK (version >= 1),", "CONSTRAINT ck_mp_version CHECK (version >= 1), CONSTRAINT ck_mp_extra CHECK (1),")), "unexpected CHECK constraint 'ck_mp_extra'"),
    # ---- foreign keys
    "missing foreign key (versions)": (lambda p: rewrite(p, MPV, remove_fk("fk_mpv_policy")), "foreign keys differ"),
    "missing foreign key (policies)": (lambda p: rewrite(p, MP, remove_fk("fk_masking_policies_connection")), "foreign keys differ"),
    "foreign key to another column": (lambda p: rewrite(p, MPV, sub("REFERENCES masking_policies (id)", "REFERENCES masking_policies (version)")), "foreign keys differ"),
    "foreign key to another table": (lambda p: rewrite(p, MP, sub("REFERENCES db_connections (name)", "REFERENCES app_users (username)")), "foreign keys differ"),
    "foreign key from another column": (lambda p: rewrite(p, MPV, sub("FOREIGN KEY(policy_id)", "FOREIGN KEY(version)")), "foreign keys differ"),
    "on delete cascade (versions)": (lambda p: rewrite(p, MPV, sub("ON DELETE RESTRICT", "ON DELETE CASCADE")), "foreign keys differ"),
    "on delete cascade (policies)": (lambda p: rewrite(p, MP, sub("ON DELETE RESTRICT", "ON DELETE CASCADE")), "foreign keys differ"),
    "on delete set null": (lambda p: rewrite(p, MPV, sub("ON DELETE RESTRICT", "ON DELETE SET NULL")), "foreign keys differ"),
    "on delete no action": (lambda p: rewrite(p, MPV, sub(" ON DELETE RESTRICT", "")), "foreign keys differ"),
    # ---- indexes
    "missing index": (lambda p: sql(p, "DROP INDEX ix_mp_role"), "missing index 'ix_mp_role'"),
    "missing expression index": (lambda p: sql(p, "DROP INDEX uq_mp_name_lower"), "missing index 'uq_mp_name_lower'"),
    "missing index (versions)": (lambda p: sql(p, "DROP INDEX ix_mpv_changed_at"), "missing index 'ix_mpv_changed_at'"),
    "index with fewer columns": (_drop_create("ix_mp_active_scope", "CREATE INDEX ix_mp_active_scope ON masking_policies (is_active, connection_name)"), "'ix_mp_active_scope' has incorrect indexed columns"),
    "index on another column": (_drop_create("ix_mp_role", "CREATE INDEX ix_mp_role ON masking_policies (decision)"), "'ix_mp_role' has incorrect indexed columns"),
    "index with reordered columns": (_drop_create("ix_mp_active_scope", "CREATE INDEX ix_mp_active_scope ON masking_policies (connection_name, is_active, schema_name, table_name, column_name)"), "'ix_mp_active_scope' has incorrect indexed columns"),
    "expression index lost its lower()": (_drop_create("uq_mp_name_lower", "CREATE UNIQUE INDEX uq_mp_name_lower ON masking_policies (name)"), "'uq_mp_name_lower' has incorrect indexed columns"),
    "unique index made non-unique": (_drop_create("uq_mp_name_lower", "CREATE INDEX uq_mp_name_lower ON masking_policies (lower(name))"), "'uq_mp_name_lower' has incorrect uniqueness"),
    "plain index made unique": (_drop_create("ix_mp_role", "CREATE UNIQUE INDEX ix_mp_role ON masking_policies (role)"), "'ix_mp_role' has incorrect uniqueness"),
    "index made partial": (_drop_create("ix_mp_role", "CREATE INDEX ix_mp_role ON masking_policies (role) WHERE is_active = 1"), "'ix_mp_role' has incorrect partial-index condition"),
    "unexpected index (policies)": (lambda p: sql(p, "CREATE INDEX ix_mp_extra ON masking_policies (priority)"), "unexpected index 'ix_mp_extra'"),
    "unexpected index (versions)": (lambda p: sql(p, "CREATE UNIQUE INDEX ix_mpv_extra ON masking_policy_versions (name)"), "unexpected index 'ix_mpv_extra'"),
    # ---- triggers
    "missing no_update trigger": (_drop_trigger("trg_mpv_no_update"), "trigger 'trg_mpv_no_update' is missing"),
    "missing no_delete trigger": (_drop_trigger("trg_mpv_no_delete"), "trigger 'trg_mpv_no_delete' is missing"),
    "missing no_replace trigger": (_drop_trigger("trg_mpv_no_replace"), "trigger 'trg_mpv_no_replace' is missing"),
    "modified no_update trigger": (_alter_trigger("trg_mpv_no_update"), "'trg_mpv_no_update' does not have the expected definition"),
    "modified no_delete trigger": (_alter_trigger("trg_mpv_no_delete"), "'trg_mpv_no_delete' does not have the expected definition"),
    "modified no_replace trigger": (_alter_trigger("trg_mpv_no_replace"), "'trg_mpv_no_replace' does not have the expected definition"),
    "no_replace trigger without its guard": (lambda p: sql(p, "DROP TRIGGER trg_mpv_no_replace", "CREATE TRIGGER trg_mpv_no_replace BEFORE INSERT ON masking_policy_versions WHEN 0 BEGIN SELECT RAISE(ABORT, 'x'); END"), "'trg_mpv_no_replace' does not have the expected definition"),
    "unexpected trigger (versions)": (lambda p: sql(p, "CREATE TRIGGER trg_extra AFTER INSERT ON masking_policy_versions BEGIN SELECT 1; END"), "unexpected trigger(s) present: trg_extra"),
    "unexpected trigger (other table)": (lambda p: sql(p, "CREATE TRIGGER trg_other AFTER INSERT ON app_users BEGIN SELECT 1; END"), "unexpected trigger(s) present: trg_other"),
    # ---- tables, columns, objects
    "missing version table": (lambda p: sql(p, "DROP TABLE masking_policy_versions"), "table 'masking_policy_versions' is missing"),
    "missing policy table": (lambda p: sql(p, "DROP TABLE masking_policies"), "table 'masking_policies' is missing"),
    "extra column": (lambda p: sql(p, "ALTER TABLE masking_policies ADD COLUMN notes TEXT"), "unexpected column 'notes'"),
    "column definition changed": (lambda p: rewrite(p, MP, sub("priority INTEGER DEFAULT 100 NOT NULL", "priority INTEGER DEFAULT 5 NOT NULL")), "column 'priority' differs"),
    "column made nullable": (lambda p: rewrite(p, MPV, sub("changed_by VARCHAR(64) NOT NULL", "changed_by VARCHAR(64)")), "column 'changed_by' differs"),
    # ---- a damaged version-1/2 table inside a version-3 file
    "weakened legacy check inside v3": (lambda p: rewrite(p, "app_users", sub("'Admin', 'Support', 'Analyst'", "'Admin', 'Support', 'Analyst', 'Root'")), "'ck_app_users_role' has been altered"),
}


@pytest.fixture(params=sorted(V3_DAMAGE))
def damaged_v3(request, v3):
    damage, expected = V3_DAMAGE[request.param]
    damage(v3)
    return v3, expected


def test_damage_is_reported_precisely(damaged_v3):
    path, expected = damaged_v3
    problems = v3_schema_problems(path)
    assert any(expected in p for p in problems), f"expected '{expected}' in {problems}"


def test_a_damaged_version_3_database_is_refused_without_a_single_write(damaged_v3, settings):
    path, expected = damaged_v3
    before = snapshot(path)
    tables_before, triggers_before = table_names(path), trigger_names(path)
    for check_only in (True, False, False):
        with pytest.raises(MetaDatabaseStateError, match="damaged or does not match the expected schema") as e:
            initialize_meta_database(settings, check_only=check_only)
        assert expected in str(e.value)
    assert snapshot(path) == before, "a refused run must leave the file byte-identical (content and mtime)"
    assert table_names(path) == tables_before and trigger_names(path) == triggers_before, "nothing was repaired"
    assert_no_side_files(path)


def test_a_missing_trigger_or_table_is_never_silently_recreated(v3, settings):
    sql(v3, "DROP TRIGGER trg_mpv_no_delete")
    with pytest.raises(MetaDatabaseStateError):
        initialize_meta_database(settings)
    assert "trg_mpv_no_delete" not in trigger_names(v3)

    sql(v3, "DROP TABLE masking_policy_versions")  # takes the remaining triggers with it
    with pytest.raises(MetaDatabaseStateError):
        initialize_meta_database(settings)
    # the append-only audit-log (v4) and risk-event (v5) triggers belong to different tables and are untouched
    assert MPV not in table_names(v3) and trigger_names(v3) == set(QUERY_AUDIT_TRIGGERS) | set(RISK_EVENT_TRIGGERS) | set(RISK_POLICY_TRIGGERS) | set(RISK_POLICY_HISTORY_TRIGGERS)


def test_the_operator_script_refuses_damage_and_check_does_not_touch_the_file(v3, settings):
    sql(v3, "CREATE INDEX ix_mp_extra ON masking_policies (priority)")
    script = Path(__file__).resolve().parents[2] / "scripts" / "init_meta_db.py"
    spec = importlib.util.spec_from_file_location("init_meta_db_hardening", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    before = snapshot(v3)
    for flags in (["--check"], []):
        args = module.build_parser().parse_args(["--skip-users", "--skip-connections", *flags])
        with pytest.raises(MetaDatabaseStateError, match="unexpected index 'ix_mp_extra'"):
            module.run(args, settings, out=lambda *_: None)
    assert snapshot(v3) == before


# ===================================================================================================================
# --check is strictly read-only
# ===================================================================================================================
def test_check_leaves_a_healthy_version_3_file_byte_identical(v3, settings):
    before = snapshot(v3)
    report = initialize_meta_database(settings, check_only=True)
    assert report.check_only and report.recorded_version == 7 and not report.migrated and report.created_tables == []
    assert snapshot(v3) == before
    assert_no_side_files(v3)


def test_check_leaves_a_healthy_version_2_file_byte_identical_and_reports_the_pending_upgrade(v2, settings):
    before = snapshot(v2)
    report = initialize_meta_database(settings, check_only=True)
    assert report.recorded_version == 2 and not report.migrated
    assert snapshot(v2) == before and table_names(v2) == set(LEGACY_TABLE_NAMES)
    assert_no_side_files(v2)


def test_check_does_not_create_a_missing_database(settings):
    assert not settings.meta_db_path.exists()
    initialize_meta_database(settings, check_only=True)
    assert not settings.meta_db_path.exists()


def test_check_on_a_read_only_file_still_works(v3, settings):
    import os
    import stat

    os.chmod(v3, stat.S_IREAD)
    try:
        before = sha256(v3)
        assert initialize_meta_database(settings, check_only=True).recorded_version == 7
        assert sha256(v3) == before
    finally:
        os.chmod(v3, stat.S_IREAD | stat.S_IWRITE)


# ===================================================================================================================
# damaged version-2 databases: refused before a single object is created
# ===================================================================================================================
V2_DAMAGE = {
    "missing check": (lambda p: rewrite(p, "app_users", remove_check("ck_app_users_role")), "missing CHECK constraint 'ck_app_users_role'"),
    "missing check (last constraint of a table)": (lambda p: rewrite(p, "db_connections", remove_check("ck_db_connections_shape")), "missing CHECK constraint 'ck_db_connections_shape'"),
    "weakened role list": (lambda p: rewrite(p, "app_users", sub("'Admin', 'Support', 'Analyst'", "'Admin', 'Support', 'Analyst', 'Root'")), "'ck_app_users_role' has been altered"),
    "weakened range": (lambda p: rewrite(p, "scan_runs", sub("sample_size BETWEEN 1 AND 500", "sample_size BETWEEN 1 AND 50000")), "'ck_scan_runs_sample_size' has been altered"),
    "weakened bcrypt guard": (lambda p: rewrite(p, "app_credentials", sub("length(password_hash) = 60", "length(password_hash) > 0")), "'ck_app_credentials_bcrypt_hash' has been altered"),
    "missing foreign key": (lambda p: rewrite(p, "app_credentials", remove_fk("fk_app_credentials_user")), "foreign keys differ"),
    "missing foreign key (column_tags)": (lambda p: rewrite(p, "column_tags", sub("CONSTRAINT fk_column_tags_scan FOREIGN KEY(scan_id) REFERENCES scan_runs (scan_id) ON DELETE RESTRICT", "CONSTRAINT x CHECK (1)")), "foreign keys differ"),
    "altered on delete (credentials)": (lambda p: rewrite(p, "app_credentials", sub("ON DELETE CASCADE", "ON DELETE RESTRICT")), "foreign keys differ"),
    "altered on delete (scan_runs)": (lambda p: rewrite(p, "scan_runs", sub("ON DELETE RESTRICT", "ON DELETE CASCADE")), "foreign keys differ"),
    "altered foreign key target": (lambda p: rewrite(p, "scan_runs", sub("REFERENCES db_connections (name)", "REFERENCES db_connections (host)")), "foreign keys differ"),
    "missing index": (lambda p: sql(p, "DROP INDEX ix_app_users_role"), "missing index 'ix_app_users_role'"),
    "index on wrong column": (_drop_create("ix_scan_runs_status", "CREATE INDEX ix_scan_runs_status ON scan_runs (started_at)"), "'ix_scan_runs_status' has incorrect indexed columns"),
    "unique index made non-unique": (_drop_create("uq_db_connections_name_lower", "CREATE INDEX uq_db_connections_name_lower ON db_connections (lower(name))"), "'uq_db_connections_name_lower' has incorrect uniqueness"),
    "partial condition changed": (_drop_create("uq_scan_runs_one_running", "CREATE UNIQUE INDEX uq_scan_runs_one_running ON scan_runs (connection_name) WHERE status = 'completed'"), "'uq_scan_runs_one_running' has incorrect partial-index condition"),
    "unexpected index": (lambda p: sql(p, "CREATE INDEX ix_extra ON column_tags (is_active)"), "unexpected index 'ix_extra'"),
    "column type changed": (lambda p: rewrite(p, "app_users", sub("username VARCHAR(64)", "username VARCHAR(128)")), "column 'username' differs"),
    "extra column": (lambda p: sql(p, "ALTER TABLE app_users ADD COLUMN password_plain TEXT"), "unexpected column 'password_plain'"),
}


@pytest.fixture(params=sorted(V2_DAMAGE))
def damaged_v2(request, v2):
    damage, expected = V2_DAMAGE[request.param]
    damage(v2)
    return v2, expected


def test_a_damaged_version_2_database_is_refused_before_anything_is_created(damaged_v2, settings):
    path, expected = damaged_v2
    before = snapshot(path)
    with pytest.raises(MigrationError, match="does not match the expected schema") as e:
        migrate_v2_to_v3(settings)
    assert expected in str(e.value)
    assert snapshot(path) == before
    assert table_names(path) == set(LEGACY_TABLE_NAMES) and trigger_names(path) == set()
    assert_no_side_files(path)


def test_a_damaged_version_2_database_is_refused_by_the_initialiser_and_by_check(damaged_v2, settings):
    path, expected = damaged_v2
    before = snapshot(path)
    for check_only in (True, False):
        with pytest.raises(MigrationError) as e:
            initialize_meta_database(settings, check_only=check_only)
        assert expected in str(e.value)
    with pytest.raises(MigrationError):
        preflight_v2_to_v3(path)
    assert snapshot(path) == before
    assert not (set(POLICY_TABLE_NAMES) & table_names(path))


def test_the_refusal_happens_before_the_transaction_would_create_objects(v2, settings, monkeypatch):
    sql(v2, "CREATE INDEX ix_extra ON column_tags (is_active)")
    called = []
    monkeypatch.setattr(migrations, "_create_v3_schema", lambda conn: called.append("ddl"))
    with pytest.raises(MigrationError):
        migrate_v2_to_v3(settings)
    assert called == []


def test_the_existing_version_2_tables_are_never_altered_by_a_successful_migration(v2, settings):
    legacy_sql = {t: sc._rows(sqlite3.connect(v2), f"SELECT sql FROM sqlite_master WHERE name = '{t}'") for t in LEGACY_TABLE_NAMES}
    migrate_v2_to_v3(settings)
    con = sqlite3.connect(v2)
    try:
        for t, rows in legacy_sql.items():
            assert sc._rows(con, f"SELECT sql FROM sqlite_master WHERE name = '{t}'") == rows
    finally:
        con.close()


@pytest.mark.parametrize("version", [2, 3])
def test_a_stray_view_is_reported_and_refused(settings, version):
    path = build_v2_database(settings) if version == 2 else None
    if version == 3:
        initialize_meta_database(settings)
        path = settings.meta_db_path
    sql(path, "CREATE VIEW v_stray AS SELECT id FROM app_users")
    before = snapshot(path)
    with sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True) as con:  # the deep check names it ...
        assert any("view 'v_stray'" in p for p in sc.unexpected_object_problems(con))
    for check_only in (True, False):  # ... and the path inspection refuses the file before any validation or write
        with pytest.raises(MetaDatabaseStateError, match="not MASKX metadata tables"):
            initialize_meta_database(settings, check_only=check_only)
    with pytest.raises(MetaDatabaseStateError, match="not MASKX metadata tables"):
        migrate_v2_to_v3(settings)
    assert snapshot(path) == before


def test_a_missing_file_or_non_database_is_not_a_schema_to_validate(settings):
    path = settings.meta_db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"this is not a sqlite database at all, just some text" * 4)
    before = sha256(path)
    with pytest.raises(MetaDatabaseStateError):
        v3_schema_problems(path)
    with pytest.raises(MetaDatabaseStateError):
        initialize_meta_database(settings, check_only=True)
    assert sha256(path) == before


def test_validation_works_on_the_models_alone_no_second_hand_written_schema(v3):
    # the reference is derived from the models, so any model change is automatically part of the contract
    ref = sc.expected_shape("masking_policies")
    assert "ck_mp_allow_guard" in {n for n, _ in ref.checks}
    assert any(fk[4] == "RESTRICT" for fk in sc.expected_shape("masking_policy_versions").foreign_keys)
    assert "uq_mp_name_lower" in ref.indexes and ref.indexes["uq_mp_name_lower"][0] is True
