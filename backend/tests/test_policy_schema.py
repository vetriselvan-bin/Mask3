"""Phase 4A.3 - the masking-policy tables: columns, constraints, foreign keys and append-only enforcement.

Every test uses a disposable database created under pytest's tmp_path.
"""

from __future__ import annotations

import json
import sqlite3

import pytest
from sqlalchemy import inspect
from sqlalchemy.orm import Session

from app.core.database import build_meta_engine
from app.models.meta import (
    AUDIT_TABLE_NAMES,
    CURRENT_SCHEMA_VERSION,
    META_TABLE_NAMES,
    POLICY_TABLE_NAMES,
    POLICY_VERSION_TRIGGERS,
    QUERY_AUDIT_TRIGGERS,
    RISK_EVENT_TRIGGERS,
    RISK_POLICY_HISTORY_TRIGGERS,
    RISK_POLICY_TRIGGERS,
    MaskingPolicy,
    MaskingPolicyVersion,
)
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.paths import MetaDatabaseStateError
from app.services.policy.strategies import REGISTRY
from tests.policy_meta_helpers import (
    CONN,
    allow_values,
    insert,
    insert_policy,
    insert_version,
    make_settings,
    policy_values,
    raw,
    sha256,
    trigger_names,
    version_values,
)


@pytest.fixture
def db(monkeypatch, tmp_path):
    """A fresh version-3 metadata database with one registered connection."""
    settings = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(settings)
    with raw(settings.meta_db_path) as con:
        insert(con, "db_connections", dict(name=CONN, db_type="sqlite", sqlite_path="Dataset/x/saffron_bank.db"))
        insert(con, "db_connections", dict(name="other_conn", db_type="sqlite", sqlite_path="Dataset/x/other.db"))
        con.commit()
    return settings.meta_db_path


@pytest.fixture
def con(db):
    with raw(db) as c:
        yield c


def rejected(con, **overrides) -> None:
    # a failed statement is undone by SQLite on its own; earlier uncommitted rows of the test stay in place
    with pytest.raises(sqlite3.IntegrityError):
        insert_policy(con, **overrides)


# ---- structure ---------------------------------------------------------------------------------------------------
def test_schema_version_and_registry():
    assert CURRENT_SCHEMA_VERSION == 7  # 7 = Phase 4C.6.1 scoring semantics (6 = Phase 4C.5 risk policies)
    assert POLICY_TABLE_NAMES == {"masking_policies", "masking_policy_versions"}
    assert POLICY_TABLE_NAMES <= META_TABLE_NAMES and len(META_TABLE_NAMES) == 12
    assert AUDIT_TABLE_NAMES == {"query_audit_log"} and AUDIT_TABLE_NAMES <= META_TABLE_NAMES


def test_masking_policies_has_exactly_the_planned_columns(db):
    cols = [c["name"] for c in inspect(build_meta_engine_for(db)).get_columns("masking_policies")]
    assert cols == [
        "id", "name", "description", "connection_name", "schema_name", "table_name", "column_name", "detected_type",
        "classification", "role", "decision", "strategy", "strategy_params", "priority", "justification",
        "is_active", "version", "created_by", "updated_by", "created_at", "updated_at", "activated_by",
        "activated_at", "deactivated_by", "deactivated_at",
    ]


def test_versions_table_is_a_structured_snapshot_without_values_secrets_or_free_text_description(db):
    cols = [c["name"] for c in inspect(build_meta_engine_for(db)).get_columns("masking_policy_versions")]
    assert cols == [
        "id", "policy_id", "version", "change_type", "change_reason", "name", "connection_name", "schema_name",
        "table_name", "column_name", "detected_type", "classification", "role", "decision", "strategy",
        "strategy_params", "priority", "justification", "is_active", "changed_by", "changed_at",
    ]
    assert "description" not in cols
    for forbidden in ("value", "sample", "secret", "password", "token", "credential", "key", "row", "data"):
        assert not [c for c in cols if forbidden in c], forbidden


def build_meta_engine_for(path):
    from sqlalchemy import create_engine

    return create_engine(f"sqlite:///{path}")


def test_indexes_exist(db):
    with raw(db) as c:  # read from sqlite_master: SQLAlchemy cannot reflect the expression index
        rows = c.execute("SELECT name, tbl_name, sql FROM sqlite_master WHERE type = 'index' "
                         "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'").fetchall()
    by_name = {r[0]: r for r in rows}
    assert {"uq_mp_name_lower", "ix_mp_active_scope", "ix_mp_role", "ix_mp_detected_type"} <= set(by_name)
    assert by_name["ix_mpv_changed_at"][1] == "masking_policy_versions"
    assert "UNIQUE" in by_name["uq_mp_name_lower"][2].upper() and "lower(name)" in by_name["uq_mp_name_lower"][2]


def test_foreign_keys_are_declared_with_restrict(db):
    insp = inspect(build_meta_engine_for(db))
    mp = insp.get_foreign_keys("masking_policies")
    assert [(f["referred_table"], f["constrained_columns"], f["options"].get("ondelete")) for f in mp] == [
        ("db_connections", ["connection_name"], "RESTRICT")
    ]
    mpv = insp.get_foreign_keys("masking_policy_versions")
    assert [(f["referred_table"], f["constrained_columns"], f["options"].get("ondelete")) for f in mpv] == [
        ("masking_policies", ["policy_id"], "RESTRICT")
    ]


# ---- defaults ------------------------------------------------------------------------------------------------------
def test_a_new_policy_is_inactive_version_1_with_default_priority_and_empty_params(con):
    pid = insert_policy(con)
    row = con.execute(
        "SELECT is_active, version, priority, strategy_params, activated_by, deactivated_by, created_at "
        "FROM masking_policies WHERE id = ?", (pid,)
    ).fetchone()
    assert row[:6] == (0, 1, 100, "{}", None, None) and row[6] is not None


def test_orm_default_is_inactive(db):
    from sqlalchemy import create_engine

    engine = create_engine(f"sqlite:///{db}")
    with Session(engine) as s, s.begin():
        p = MaskingPolicy(name="orm policy", role="Support", decision="DENY", created_by="a", updated_by="a")
        s.add(p)
        s.flush()
        assert p.is_active is False and p.version == 1 and p.priority == 100 and p.strategy_params == "{}"
    engine.dispose()


def test_a_policy_cannot_be_born_active_or_activated_anonymously(con):
    rejected(con, is_active=1, version=1, activated_by="alice_admin", activated_at="2026-01-01 00:00:00")
    rejected(con, is_active=1, version=2)  # active but no activator recorded
    insert_policy(con, is_active=1, version=2, activated_by="alice_admin", activated_at="2026-01-01 00:00:00")


@pytest.mark.parametrize(
    "extra",
    [
        dict(activated_by="a"),  # actor without a time
        dict(activated_at="2026-01-01 00:00:00"),
        dict(deactivated_by="a"),
        dict(deactivated_at="2026-01-01 00:00:00"),
        dict(activated_by="  ", activated_at="2026-01-01 00:00:00"),
    ],
)
def test_activation_audit_pairs_must_be_complete(con, extra):
    rejected(con, **extra)


def test_activation_and_deactivation_audit_can_be_recorded_together(con):
    insert_policy(con, version=3, is_active=0, activated_by="a", activated_at="2026-01-01 00:00:00",
                  deactivated_by="b", deactivated_at="2026-01-02 00:00:00")


# ---- ALLOW guards ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["Admin", "Support", "Analyst"])
def test_an_explicit_allow_is_accepted_for_every_role_alike(con, role):
    insert_policy(con, **allow_values(role=role, name=f"allow {role}"))


@pytest.mark.parametrize(
    "overrides",
    [
        dict(role="*"),  # wildcard
        dict(justification=None),
        dict(justification=""),
        dict(justification="123456789"),  # 9 characters
        dict(justification="   short   "),  # trimmed to < 10
        dict(justification="          "),
        dict(connection_name=None),  # global ALLOW
        dict(connection_name=None, schema_name=None, table_name=None, column_name=None),
        dict(strategy="FULL_MASK"),  # contradictory: ALLOW with a strategy
        dict(strategy_params='{"keep_last":4}'),
    ],
)
@pytest.mark.parametrize("role", ["Admin", "Support", "Analyst"])
def test_invalid_allow_configurations_are_rejected_for_every_role_including_admin(con, overrides, role):
    values = allow_values(role=role)
    values.update(overrides)
    if overrides.get("role") == "*":
        values["role"] = "*"
    with pytest.raises(sqlite3.IntegrityError):
        insert(con, "masking_policies", values)
    con.rollback()


def test_allow_justification_boundary_is_ten_characters(con):
    insert_policy(con, **allow_values(justification="1234567890", name="ten"))
    rejected(con, **allow_values(justification=" 123456789 ", name="nine trimmed"))


def test_admin_has_no_implicit_raw_access_in_the_schema(con):
    # there is no role-based default row and no way to store an Admin ALLOW without its reason and scope
    assert con.execute("SELECT count(*) FROM masking_policies").fetchone()[0] == 0
    rejected(con, **allow_values(role="Admin", justification=None))
    rejected(con, **allow_values(role="Admin", connection_name=None))


# ---- decision / strategy pairing ---------------------------------------------------------------------------------
def test_mask_needs_a_strategy_and_only_mask_may_have_one(con):
    insert_policy(con, name="m ok", decision="MASK", strategy="PARTIAL_MASK", strategy_params='{"keep_last":4}')
    rejected(con, name="m none", decision="MASK")
    rejected(con, name="m empty-ish", decision="MASK", strategy=None, strategy_params='{"keep_last":4}')
    rejected(con, name="d strat", decision="DENY", strategy="FULL_MASK")
    rejected(con, name="d params", decision="DENY", strategy_params='{"keep_last":4}')
    rejected(con, name="bad decision", decision="REVEAL")
    rejected(con, name="lower decision", decision="deny")


@pytest.mark.parametrize("strategy", ["partial_mask", "PARTIAL MASK", "1MASK", "A" * 33, "", "FULL;DROP", "X-Y"])
def test_strategy_format(con, strategy):
    rejected(con, decision="MASK", strategy=strategy)


# ---- scope hierarchy ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "scope",
    [
        dict(schema_name="main"),
        dict(table_name="customers"),
        dict(column_name="emailid"),
        dict(connection_name=CONN, table_name="customers"),
        dict(connection_name=CONN, column_name="emailid"),
        dict(connection_name=CONN, schema_name="main", column_name="emailid"),
        dict(schema_name="main", table_name="customers"),
    ],
)
def test_non_hierarchical_scopes_are_rejected(con, scope):
    rejected(con, **scope)


@pytest.mark.parametrize(
    "scope",
    [
        {}, dict(connection_name=CONN), dict(connection_name=CONN, schema_name="main"),
        dict(connection_name=CONN, schema_name="main", table_name="customers"),
        dict(connection_name=CONN, schema_name="main", table_name="customers", column_name="emailid"),
    ],
)
def test_hierarchical_scopes_are_accepted(con, scope):
    insert_policy(con, **scope)


@pytest.mark.parametrize("field", ["connection_name", "schema_name", "table_name", "column_name"])
def test_blank_scope_text_is_rejected(con, field):
    scope = dict(connection_name=CONN, schema_name="main", table_name="t", column_name="c")
    scope[field] = "   "
    rejected(con, **scope)


def test_connection_must_be_a_registered_connection(con):
    rejected(con, connection_name="no_such_connection")
    insert_policy(con, name="registered", connection_name="other_conn")


def test_a_referenced_connection_cannot_be_deleted(con):
    insert_policy(con, connection_name=CONN)
    con.commit()
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM db_connections WHERE name = ?", (CONN,))
    con.rollback()


# ---- formats ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("role", ["", "1admin", "a b", "x" * 33, "**", "ad;min", "admin!", "-admin", "_a"])
def test_bad_role_formats_are_rejected(con, role):
    rejected(con, role=role)


@pytest.mark.parametrize("role", ["*", "Admin", "Support", "Analyst", "custom_role-1", "a", "x" * 32])
def test_good_role_formats_are_accepted(con, role):
    insert_policy(con, name=f"role {role}", role=role)


@pytest.mark.parametrize("cls", ["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW_REQUIRED", "NON_SENSITIVE", None])
def test_valid_classifications(con, cls):
    insert_policy(con, classification=cls)


@pytest.mark.parametrize("cls", ["TOP_SECRET", "pii_high", "", "PII HIGH", "UNAVAILABLE"])
def test_invalid_classifications(con, cls):
    rejected(con, classification=cls)


@pytest.mark.parametrize("typ", ["EMAIL", "AADHAAR", "BANK_ACCOUNT_NUMBER", "X", None])
def test_valid_detected_types(con, typ):
    insert_policy(con, name=f"type {typ}", detected_type=typ)


@pytest.mark.parametrize("typ", ["email", "1EMAIL", "EMAIL;", "E MAIL", "A" * 41, "", "É"])
def test_invalid_detected_types(con, typ):
    rejected(con, detected_type=typ)


@pytest.mark.parametrize("priority", [0, 1, 100, 1000])
def test_priority_in_range(con, priority):
    insert_policy(con, name=f"p{priority}", priority=priority)


@pytest.mark.parametrize("priority", [-1, 1001, 10**6])
def test_priority_out_of_range(con, priority):
    rejected(con, priority=priority)


@pytest.mark.parametrize("field, value", [("is_active", 2), ("is_active", -1), ("version", 0), ("version", -3)])
def test_flag_and_version_bounds(con, field, value):
    rejected(con, **{field: value})


# ---- names ------------------------------------------------------------------------------------------------------
def test_name_rules(con):
    insert_policy(con, name="Mask Aadhaar")
    rejected(con, name="mask aadhaar")  # case-insensitive uniqueness
    rejected(con, name="MASK AADHAAR")
    rejected(con, name=" padded ")
    rejected(con, name="")
    rejected(con, name="   ")
    rejected(con, name="x" * 121)
    insert_policy(con, name="x" * 120)


def test_description_and_justification_are_bounded(con):
    insert_policy(con, name="d500", description="d" * 500)
    rejected(con, name="d501", description="d" * 501)
    rejected(con, name="j501", justification="j" * 501)


def test_not_null_columns(con):
    for missing in ("name", "role", "decision", "created_by", "updated_by"):
        values = policy_values()
        values.pop(missing)
        with pytest.raises(sqlite3.IntegrityError):
            insert(con, "masking_policies", values)
        con.rollback()


@pytest.mark.parametrize("actor", ["", "   ", "u" * 65])
def test_actor_names_are_bounded(con, actor):
    rejected(con, created_by=actor)
    rejected(con, updated_by=actor)


# ---- strategy parameters: safe, deterministic, bounded JSON --------------------------------------------------------
def test_params_must_be_a_compact_json_object_within_the_size_bound(con):
    insert_policy(con, name="ok", decision="MASK", strategy="PARTIAL_MASK", strategy_params='{"keep_last":4}')
    for i, bad in enumerate(
        ['{"keep_last": 4}', "not json", "[]", '"text"', "4", "null", "{", '{"a":1,}', ""]
    ):
        rejected(con, name=f"bad{i}", decision="MASK", strategy="PARTIAL_MASK", strategy_params=bad)
    big = json.dumps({"k": "v" * 1000}, separators=(",", ":"))
    assert len(big) > 1000
    rejected(con, name="big", decision="MASK", strategy="PARTIAL_MASK", strategy_params=big)
    ok = json.dumps({"k": "v" * 980}, separators=(",", ":"))
    assert len(ok) <= 1000
    insert_policy(con, name="edge", decision="MASK", strategy="PARTIAL_MASK", strategy_params=ok)


def test_every_registry_normalised_params_value_is_storable_and_stored_verbatim(con):
    # the exact text the service will store: canonical, compact, sorted, unicode kept (e.g. the bullet mask char)
    n = 0
    for name in ("FULL_MASK", "HASH_MASK", "EMAIL_MASK", "PARTIAL_MASK"):
        for params in ({}, {"mask_char": "\u2022"} if name != "HASH_MASK" else {"hex_length": 8}):
            n += 1
            canonical = json.dumps(REGISTRY.validate_params(name, params), sort_keys=True, ensure_ascii=False,
                                   separators=(",", ":"))
            pid = insert_policy(con, name=f"{name} {n}", decision="MASK", strategy=name,
                                strategy_params=canonical)
            assert con.execute("SELECT strategy_params FROM masking_policies WHERE id = ?", (pid,)).fetchone()[0] == canonical


def test_json_serialisation_is_deterministic():
    a = json.dumps({"keep_last": 4, "keep_first": 0, "mask_char": "*"}, sort_keys=True, ensure_ascii=False,
                   separators=(",", ":"))
    b = json.dumps({"mask_char": "*", "keep_first": 0, "keep_last": 4}, sort_keys=True, ensure_ascii=False,
                   separators=(",", ":"))
    assert a == b == '{"keep_first":0,"keep_last":4,"mask_char":"*"}'
    assert REGISTRY.validate_params("PARTIAL_MASK", {"keep_last": 4}) == REGISTRY.validate_params(
        "PARTIAL_MASK", {"keep_last": 4, "keep_first": 0, "mask_char": "*"})


# =====================================================================================================================
# masking_policy_versions
# =====================================================================================================================
def make_policy(con) -> int:
    pid = insert_policy(con)
    insert_version(con, pid)
    con.commit()
    return pid


def test_a_creation_version_is_accepted(con):
    pid = insert_policy(con)
    vid = insert_version(con, pid)
    row = con.execute("SELECT version, change_type, is_active, changed_at FROM masking_policy_versions WHERE id = ?",
                      (vid,)).fetchone()
    assert row[:3] == (1, "create", 0) and row[3] is not None


def test_version_numbers_are_unique_per_policy_and_policies_are_independent(con):
    p1, p2 = insert_policy(con), insert_policy(con, name="policy two")
    insert_version(con, p1)
    insert_version(con, p2)  # same version number, other policy
    insert_version(con, p1, version=2, change_type="update", change_reason="tune the masking")
    with pytest.raises(sqlite3.IntegrityError):
        insert_version(con, p1, version=2, change_type="update", change_reason="again")
    con.rollback()


def test_a_version_needs_an_existing_policy(con):
    with pytest.raises(sqlite3.IntegrityError):
        insert_version(con, 9999)
    con.rollback()


def test_a_policy_with_history_cannot_be_deleted(con):
    pid = make_policy(con)
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM masking_policies WHERE id = ?", (pid,))
    con.rollback()


@pytest.mark.parametrize(
    "overrides",
    [
        dict(change_type="drop"),
        dict(change_type="create", version=2),  # create must be version 1
        dict(change_type="update", version=1, change_reason="some reason"),  # only create is version 1
        dict(change_type="update", version=2),  # reason required
        dict(change_type="update", version=2, change_reason="    "),
        dict(change_type="update", version=2, change_reason="abcd"),  # too short
        dict(change_type="update", version=2, change_reason="r" * 301),
        dict(change_type="activate", version=2, change_reason="turn it on please", is_active=0),
        dict(change_type="deactivate", version=3, change_reason="turn it off please", is_active=1),
        dict(version=1, is_active=1),  # born active
        dict(version=0), dict(version=-1),
        dict(changed_by=""), dict(changed_by="u" * 65),
        dict(decision="ALLOW", role="*", connection_name=CONN, justification="long enough reason"),
        dict(decision="ALLOW", role="Admin", justification="long enough reason"),  # no connection
        dict(decision="ALLOW", role="Admin", connection_name=CONN, justification="short"),
        dict(decision="MASK"),
        dict(decision="DENY", strategy="FULL_MASK"),
        dict(strategy_params="not json"), dict(strategy_params='{"a": 1}'),
        dict(priority=1001), dict(role="bad role"), dict(classification="TOP_SECRET"),
        dict(table_name="t"),  # scope hierarchy
        dict(name=" padded "),
    ],
)
def test_snapshot_rows_obey_the_same_invariants_as_policies(con, overrides):
    pid = insert_policy(con)
    with pytest.raises(sqlite3.IntegrityError):
        insert_version(con, pid, **overrides)
    con.rollback()


def test_valid_activation_and_deactivation_snapshots(con):
    pid = insert_policy(con)
    insert_version(con, pid)
    insert_version(con, pid, version=2, change_type="activate", change_reason="approved by the DPO", is_active=1)
    insert_version(con, pid, version=3, change_type="deactivate", change_reason="incident review", is_active=0)


def test_an_allow_snapshot_keeps_its_justification(con):
    pid = insert_policy(con, **allow_values())
    insert_version(con, pid, **{k: v for k, v in allow_values().items() if k not in ("created_by", "updated_by")})


# ---- append-only enforcement (the database, not the application) ---------------------------------------------------
def test_the_expected_triggers_exist_with_the_expected_definitions(db):
    assert trigger_names(db) == set(POLICY_VERSION_TRIGGERS) | set(QUERY_AUDIT_TRIGGERS) | set(RISK_EVENT_TRIGGERS) | set(RISK_POLICY_TRIGGERS) | set(RISK_POLICY_HISTORY_TRIGGERS)
    with raw(db) as con:
        stored = {name: sql for name, sql in con.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger'")}
    for name, sql in {**POLICY_VERSION_TRIGGERS, **QUERY_AUDIT_TRIGGERS, **RISK_EVENT_TRIGGERS, **RISK_POLICY_TRIGGERS, **RISK_POLICY_HISTORY_TRIGGERS}.items():
        assert " ".join(stored[name].split()) == " ".join(sql.split())
    assert "BEFORE UPDATE" in POLICY_VERSION_TRIGGERS["trg_mpv_no_update"]
    assert "BEFORE DELETE" in POLICY_VERSION_TRIGGERS["trg_mpv_no_delete"]
    assert "BEFORE INSERT" in POLICY_VERSION_TRIGGERS["trg_mpv_no_replace"]


@pytest.fixture
def versioned(con):
    pid = insert_policy(con)
    v1 = insert_version(con, pid)
    v2 = insert_version(con, pid, version=2, change_type="update", change_reason="first change", priority=200)
    con.commit()
    snapshot = con.execute("SELECT * FROM masking_policy_versions ORDER BY id").fetchall()
    return con, pid, v1, v2, snapshot


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE masking_policy_versions SET priority = 1",
        "UPDATE masking_policy_versions SET version = version",  # a no-op write is still refused
        "UPDATE masking_policy_versions SET decision = 'ALLOW', role = 'Admin' WHERE id = {v1}",
        "UPDATE masking_policy_versions SET changed_by = 'someone_else' WHERE id = {v1}",
        "UPDATE masking_policy_versions SET policy_id = policy_id WHERE id = {v2}",
        "UPDATE OR REPLACE masking_policy_versions SET version = 1 WHERE id = {v2}",
        "UPDATE OR IGNORE masking_policy_versions SET priority = 5 WHERE id = {v1}",
    ],
)
def test_update_of_a_version_row_is_rejected(versioned, sql):
    con, pid, v1, v2, snapshot = versioned
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        con.execute(sql.format(v1=v1, v2=v2))
    con.rollback()
    assert con.execute("SELECT * FROM masking_policy_versions ORDER BY id").fetchall() == snapshot


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM masking_policy_versions",
        "DELETE FROM masking_policy_versions WHERE id = {v1}",
        "DELETE FROM masking_policy_versions WHERE policy_id = {pid}",
        "DELETE FROM masking_policy_versions WHERE 1 = 0",  # a delete that matches nothing never fires; guard below
    ],
)
def test_delete_of_a_version_row_is_rejected(versioned, sql):
    con, pid, v1, v2, snapshot = versioned
    if "1 = 0" in sql:
        con.execute(sql)  # matches no row: nothing to protect, nothing changes
    else:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            con.execute(sql.format(v1=v1, pid=pid))
    con.rollback()
    assert con.execute("SELECT * FROM masking_policy_versions ORDER BY id").fetchall() == snapshot


@pytest.mark.parametrize(
    "sql",
    [
        # INSERT OR REPLACE silently deletes the conflicting row without firing a DELETE trigger; it must not work
        "INSERT OR REPLACE INTO masking_policy_versions (id, policy_id, version, change_type, name, role, decision, "
        "priority, is_active, strategy_params, changed_by) VALUES ({v1}, {pid}, 1, 'create', 'tampered', 'Support', "
        "'DENY', 100, 0, '{{}}', 'mallory')",
        "INSERT OR REPLACE INTO masking_policy_versions (policy_id, version, change_type, name, role, decision, "
        "priority, is_active, strategy_params, changed_by) VALUES ({pid}, 1, 'create', 'tampered', 'Support', "
        "'DENY', 100, 0, '{{}}', 'mallory')",
        "REPLACE INTO masking_policy_versions (policy_id, version, change_type, name, role, decision, priority, "
        "is_active, strategy_params, changed_by) VALUES ({pid}, 1, 'create', 'tampered', 'Support', 'DENY', 100, 0, "
        "'{{}}', 'mallory')",
        "INSERT INTO masking_policy_versions (policy_id, version, change_type, name, role, decision, priority, "
        "is_active, strategy_params, changed_by) VALUES ({pid}, 1, 'create', 'tampered', 'Support', 'DENY', 100, 0, "
        "'{{}}', 'mallory') ON CONFLICT(policy_id, version) DO UPDATE SET name = 'tampered'",
        "INSERT OR IGNORE INTO masking_policy_versions (policy_id, version, change_type, name, role, decision, "
        "priority, is_active, strategy_params, changed_by) VALUES ({pid}, 1, 'create', 'tampered', 'Support', "
        "'DENY', 100, 0, '{{}}', 'mallory')",
    ],
)
def test_an_existing_version_cannot_be_replaced_by_an_insert(versioned, sql):
    con, pid, v1, v2, snapshot = versioned
    try:
        con.execute(sql.format(v1=v1, pid=pid))
    except sqlite3.IntegrityError:
        pass  # rejected (the expected outcome for every statement except OR IGNORE, which must be a no-op)
    con.rollback()
    assert con.execute("SELECT * FROM masking_policy_versions ORDER BY id").fetchall() == snapshot


def test_replace_protection_also_holds_with_recursive_triggers_off_and_on(versioned):
    con, pid, v1, v2, snapshot = versioned
    for setting in ("OFF", "ON"):
        con.execute(f"PRAGMA recursive_triggers = {setting}")
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(
                "INSERT OR REPLACE INTO masking_policy_versions (id, policy_id, version, change_type, name, role, "
                "decision, priority, is_active, strategy_params, changed_by) VALUES (?, ?, 1, 'create', 'x', "
                "'Support', 'DENY', 100, 0, '{}', 'm')", (v1, pid),
            )
        con.rollback()
    assert con.execute("SELECT * FROM masking_policy_versions ORDER BY id").fetchall() == snapshot


def test_changing_a_policy_appends_a_new_version_and_never_touches_older_snapshots(versioned):
    con, pid, v1, v2, snapshot = versioned
    # the current-state row IS mutable (that is what "current state" means) ...
    con.execute("UPDATE masking_policies SET priority = 500, version = 3, updated_by = 'bob' WHERE id = ?", (pid,))
    # ... and the change is recorded as a NEW immutable snapshot
    insert_version(con, pid, version=3, change_type="update", change_reason="raise the priority", priority=500)
    con.commit()
    rows = con.execute("SELECT * FROM masking_policy_versions ORDER BY id").fetchall()
    assert rows[:2] == snapshot and len(rows) == 3
    assert [r[2] for r in rows] == [1, 2, 3]
    assert [r[16] for r in rows] == [100, 200, 500]  # priorities of the three snapshots


def test_the_append_only_guard_survives_other_writes(versioned):
    con, pid, v1, v2, snapshot = versioned
    insert_policy(con, name="another")
    con.execute("UPDATE masking_policies SET priority = 1 WHERE id = ?", (pid,))
    con.commit()
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM masking_policy_versions WHERE id = ?", (v1,))
    con.rollback()


# ---- the bootstrap refuses a damaged guard -------------------------------------------------------------------------
def _settings_for(db, monkeypatch, tmp_path):
    return make_settings(monkeypatch, tmp_path)


def test_bootstrap_refuses_a_database_whose_append_only_trigger_was_removed(db, monkeypatch, tmp_path):
    with raw(db) as c:
        c.execute("DROP TRIGGER trg_mpv_no_update")
        c.commit()
    before = sha256(db)
    with pytest.raises(MetaDatabaseStateError, match="trg_mpv_no_update"):
        initialize_meta_database(_settings_for(db, monkeypatch, tmp_path))
    assert sha256(db) == before  # refused without touching the file


def test_bootstrap_refuses_a_database_whose_trigger_was_weakened(db, monkeypatch, tmp_path):
    with raw(db) as c:
        c.execute("DROP TRIGGER trg_mpv_no_delete")
        c.execute("CREATE TRIGGER trg_mpv_no_delete BEFORE DELETE ON masking_policy_versions "
                  "BEGIN SELECT 1; END")  # same name, no longer aborts
        c.commit()
    before = sha256(db)
    with pytest.raises(MetaDatabaseStateError, match="expected definition"):
        initialize_meta_database(_settings_for(db, monkeypatch, tmp_path))
    assert sha256(db) == before


def test_bootstrap_refuses_an_unexpected_extra_trigger(db, monkeypatch, tmp_path):
    with raw(db) as c:
        c.execute("CREATE TRIGGER sneaky AFTER INSERT ON masking_policies BEGIN SELECT 1; END")
        c.commit()
    with pytest.raises(MetaDatabaseStateError, match="unexpected trigger"):
        initialize_meta_database(_settings_for(db, monkeypatch, tmp_path))


def test_a_healthy_v3_database_is_a_byte_for_byte_noop(db, monkeypatch, tmp_path):
    before = sha256(db)
    report = initialize_meta_database(_settings_for(db, monkeypatch, tmp_path))
    assert report.created_tables == [] and not report.version_row_created and not report.migrated
    assert sha256(db) == before


def test_orm_models_expose_the_snapshot_and_policy_columns():
    policy_cols = {c.name for c in MaskingPolicy.__table__.columns}
    version_cols = {c.name for c in MaskingPolicyVersion.__table__.columns}
    shared = {"name", "connection_name", "schema_name", "table_name", "column_name", "detected_type",
              "classification", "role", "decision", "strategy", "strategy_params", "priority", "justification",
              "is_active"}
    assert shared <= policy_cols and shared <= version_cols
    assert {"policy_id", "version", "change_type", "change_reason", "changed_by", "changed_at"} <= version_cols
