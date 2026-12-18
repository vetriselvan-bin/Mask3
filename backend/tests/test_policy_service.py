"""Phase 4A.4 - policy store and persistence service.

Every database is a disposable file under pytest's tmp_path (fresh schema version 3 created by the explicit
initialiser). The real ``data/maskx_meta.db``, the banking databases, PostgreSQL and ``.env`` are never involved:
settings are built with ``_env_file=None`` and every target-database engine factory is booby-trapped in one test.
"""

from __future__ import annotations

import itertools
import json
import re
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import event
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, sessionmaker

import app.services.policy.service as service_module
from app.core.config import Settings
from app.core.database import build_meta_engine
from app.models.meta import POLICY_VERSION_TRIGGERS, QUERY_AUDIT_TRIGGERS, RISK_EVENT_TRIGGERS
from app.models.meta import RISK_POLICY_HISTORY_TRIGGERS, RISK_POLICY_TRIGGERS
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.migrations import v3_schema_problems
from app.services.policy import store
from app.services.policy.errors import (
    HmacNotConfiguredError,
    InvalidPolicyError,
    PolicyLimitReachedError,
    PolicyNameExistsError,
    PolicyNotFoundError,
    PolicyStateUnchangedError,
    PolicyStoreError,
    PolicyStoreUnavailableError,
    PolicyVersionConflictError,
)
from app.services.policy.serialization import PolicyVersionView, PolicyView, canonical_json
from app.services.policy.service import (
    MAX_PAGE_SIZE,
    PolicyService,
    hmac_configured_from_settings,
    validate_definition,
)
from app.services.policy.strategies import REGISTRY
from tests.policy_meta_helpers import CONN, build_v2_database, insert, make_settings, raw, sha256

OTHER = "other_conn"
RETIRED = "retired_conn"
ACTOR = "admin_anita"
REASON = "Reviewed with the data owner"
SNAPSHOT_KEYS = (
    "name", "connection_name", "schema_name", "table_name", "column_name", "detected_type", "classification",
    "role", "decision", "strategy", "strategy_params", "priority", "justification", "is_active",
)
BACKEND_APP = Path(service_module.__file__).resolve().parents[2]
POLICY_SOURCES = [BACKEND_APP / "services" / "policy" / f"{n}.py" for n in ("store", "service", "serialization")]


# ---- fixtures and helpers ------------------------------------------------------------------------------------------
class Clock:
    """A deterministic clock: every call is one second after the previous one."""

    def __init__(self) -> None:
        self.now = datetime(2026, 12, 13, 12, 0, 0)

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now


@pytest.fixture
def settings(monkeypatch, tmp_path) -> Settings:
    s = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(s)
    with raw(s.meta_db_path) as con:
        insert(con, "db_connections", dict(name=CONN, db_type="sqlite", sqlite_path="Dataset/x/saffron_bank.db"))
        insert(con, "db_connections", dict(name=OTHER, db_type="sqlite", sqlite_path="Dataset/x/other.db"))
        insert(con, "db_connections", dict(name=RETIRED, db_type="sqlite", sqlite_path="Dataset/x/old.db", is_active=0))
        con.commit()
    return s


@pytest.fixture
def path(settings) -> Path:
    return settings.meta_db_path


@pytest.fixture
def factory(settings):
    engine = build_meta_engine(settings)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def svc(factory) -> PolicyService:
    return PolicyService(factory, clock=Clock())


@pytest.fixture
def hmac_svc(factory) -> PolicyService:
    return PolicyService(factory, hmac_configured=lambda: True, clock=Clock())


def mask_def(**overrides) -> dict:
    base = dict(
        name="Analysts see masked e-mail", role="Analyst", decision="MASK", strategy="EMAIL_MASK",
        connection_name=CONN, detected_type="EMAIL",
    )
    base.update(overrides)
    return base


def allow_def(**overrides) -> dict:
    base = dict(
        name="Admin raw access to the bank db", role="Admin", decision="ALLOW", connection_name=CONN,
        justification="Approved by the data protection officer",
    )
    base.update(overrides)
    return base


def create(svc: PolicyService, **overrides) -> PolicyView:
    return svc.create_policy(mask_def(**overrides), actor=ACTOR)


def activate(svc, view: PolicyView, **kw) -> PolicyView:
    return svc.activate_policy(view.id, actor=kw.get("actor", ACTOR), expected_version=view.version, change_reason=REASON)


def deactivate(svc, view: PolicyView, **kw) -> PolicyView:
    return svc.deactivate_policy(view.id, actor=kw.get("actor", ACTOR), expected_version=view.version, change_reason=REASON)


def update(svc, view: PolicyView, changes: dict, **kw) -> PolicyView:
    return svc.update_policy(
        view.id, actor=kw.get("actor", ACTOR), expected_version=kw.get("expected", view.version), changes=changes,
        change_reason=REASON,
    )


def scalar(path: Path, sql: str, *args):
    with raw(path) as con:
        return con.execute(sql, args).fetchone()[0]


def policy_count(path: Path) -> int:
    return scalar(path, "SELECT count(*) FROM masking_policies")


def version_count(path: Path) -> int:
    return scalar(path, "SELECT count(*) FROM masking_policy_versions")


def table_dump(path: Path) -> dict:
    with raw(path) as con:
        return {
            t: con.execute(f"SELECT * FROM {t} ORDER BY id").fetchall()
            for t in ("masking_policies", "masking_policy_versions")
        }


def assert_snapshot_matches(snapshot: PolicyVersionView, policy: PolicyView) -> None:
    for key in SNAPSHOT_KEYS:
        assert getattr(snapshot, key) == getattr(policy, key), key
    assert snapshot.version == policy.version and snapshot.policy_id == policy.id


# =====================================================================================================================
# creation
# =====================================================================================================================
def test_create_policy_starts_inactive_at_version_1_with_a_complete_snapshot(svc, path):
    view = create(svc, strategy_params={"mask_char": "#"}, priority=250, description="Hide the mailbox part")
    assert isinstance(view, PolicyView) and view.id == 1
    assert (view.is_active, view.version) == (False, 1)
    assert view.activated_by is None and view.activated_at is None and view.deactivated_by is None
    assert view.created_by == view.updated_by == ACTOR
    assert view.created_at == view.updated_at == "2026-12-13T12:00:01.000000Z"
    assert dict(view.strategy_params) == {"keep_first": 1, "mask_char": "#", "mask_domain": False}  # registry defaults
    assert (view.role, view.decision, view.strategy, view.priority) == ("Analyst", "MASK", "EMAIL_MASK", 250)

    history = svc.list_versions(view.id)
    assert history.total == 1
    snap = history.items[0]
    assert (snap.version, snap.change_type, snap.change_reason, snap.changed_by) == (1, "create", None, ACTOR)
    assert snap.changed_at == view.created_at and snap.is_active is False
    assert_snapshot_matches(snap, view)
    assert scalar(path, "SELECT strategy_params FROM masking_policies WHERE id = 1") == canonical_json(
        view.strategy_params
    )


def test_create_applies_documented_defaults(svc):
    view = svc.create_policy(dict(name="deny support", role="Support", decision="DENY"), actor=ACTOR)
    assert (view.priority, view.strategy, view.connection_name, view.justification, view.description) == (
        100, None, None, None, None,
    )
    assert dict(view.strategy_params) == {} and view.is_active is False


def test_create_accepts_an_optional_change_reason(svc):
    view = svc.create_policy(mask_def(), actor=ACTOR, change_reason="Requested in ticket 4711")
    assert svc.get_version(view.id, 1).change_reason == "Requested in ticket 4711"
    with pytest.raises(InvalidPolicyError):
        svc.create_policy(mask_def(name="x2"), actor=ACTOR, change_reason="no")


def test_a_valid_explicit_allow_is_created_inactive(svc):
    view = svc.create_policy(allow_def(), actor=ACTOR)
    assert (view.decision, view.role, view.is_active, view.version) == ("ALLOW", "Admin", False, 1)
    assert svc.list_versions(view.id).items[0].decision == "ALLOW"


INVALID_CREATIONS = {
    "empty name": ({"name": ""}, "policy name"),
    "blank name": ({"name": "   "}, "policy name"),
    "padded name": ({"name": " padded"}, "policy name"),
    "name too long": ({"name": "n" * 121}, "policy name"),
    "control character in name": ({"name": "bad\x00name"}, "policy name"),
    "newline in name": ({"name": "two\nlines"}, "policy name"),
    "name of the wrong type": ({"name": 5}, "policy name"),
    "unknown role": ({"role": "Root"}, "recognised application role"),
    "role in the wrong case": ({"role": "analyst"}, "recognised application role"),
    "malformed role": ({"role": "An alyst!"}, "not a valid role"),
    "unknown decision": ({"decision": "BYPASS"}, "ALLOW, MASK or DENY"),
    "lower-case decision": ({"decision": "mask"}, "ALLOW, MASK or DENY"),
    "MASK without strategy": ({"strategy": None, "detected_type": None}, "requires a masking strategy"),
    "DENY with a strategy": ({"decision": "DENY"}, "Only a MASK policy may carry a masking strategy"),
    "DENY with parameters": ({"decision": "DENY", "strategy": None, "strategy_params": {"mask_char": "#"}}, "may carry strategy parameters"),
    "schema without connection": ({"connection_name": None, "schema_name": "main"}, "not hierarchical"),
    "table without schema": ({"table_name": "customers"}, "not hierarchical"),
    "column without table": ({"schema_name": "main", "column_name": "email"}, "not hierarchical"),
    "priority too high": ({"priority": 1001}, "priority must be"),
    "priority negative": ({"priority": -1}, "priority must be"),
    "priority boolean": ({"priority": True}, "wrong type"),
    "priority string": ({"priority": "5"}, "wrong type"),
    "priority float": ({"priority": 5.0}, "wrong type"),
    "unknown classification": ({"classification": "SECRET"}, "classification is not"),
    "lower-case detected type": ({"detected_type": "email"}, "not a valid type name"),
    "unknown strategy": ({"strategy": "ROT13"}, "Unknown masking strategy"),
    "unknown parameter": ({"strategy_params": {"evil": 1}}, "Unknown parameters"),
    "parameter out of range": ({"strategy": "PARTIAL_MASK", "detected_type": None, "strategy_params": {"keep_last": 99}}, "between 0 and 8"),
    "parameters not an object": ({"strategy_params": ["a"]}, "wrong type"),
    "strategy does not suit the type": ({"detected_type": "PHONE"}, "does not suit"),
    "CUSTOM_MASK without an allow-list entry": ({"strategy": "CUSTOM_MASK", "detected_type": None, "strategy_params": {"custom_id": "anything"}}, "not registered"),
    "CUSTOM_MASK without parameters": ({"strategy": "CUSTOM_MASK", "detected_type": None}, "not registered"),
    "description too long": ({"description": "d" * 501}, "description"),
    "empty scope identifier": ({"schema_name": ""}, "must be non-empty"),
    "padded scope identifier": ({"schema_name": " main", "table_name": None}, "must be non-empty"),
    "connection name too long": ({"connection_name": "c" * 65}, "must be non-empty"),
    "justification with control character": ({"justification": "bad\treason here"}, "justification"),
    "connection not registered": ({"connection_name": "no_such_connection"}, "not registered"),
    "connection not active": ({"connection_name": RETIRED}, "not active"),
}


@pytest.mark.parametrize("case", sorted(INVALID_CREATIONS))
def test_an_invalid_policy_is_rejected_and_nothing_is_stored(svc, path, case):
    overrides, fragment = INVALID_CREATIONS[case]
    with pytest.raises(InvalidPolicyError) as e:
        svc.create_policy(mask_def(**overrides), actor=ACTOR)
    assert fragment in e.value.message or any(fragment in p for p in e.value.problems)
    assert (policy_count(path), version_count(path)) == (0, 0)


INVALID_ALLOWS = {
    "wildcard role": ({"role": "*"}, "exact role"),
    "no connection": ({"connection_name": None}, "scoped to a connection"),
    "no justification": ({"justification": None}, "justification of at least 10"),
    "nine-character justification": ({"justification": "123456789"}, "justification of at least 10"),
    "justification padded with spaces": ({"justification": "short   "}, "justification"),
    "ALLOW with a strategy": ({"strategy": "FULL_MASK"}, "Only a MASK policy"),
}


@pytest.mark.parametrize("case", sorted(INVALID_ALLOWS))
def test_an_invalid_allow_is_rejected(svc, path, case):
    overrides, fragment = INVALID_ALLOWS[case]
    with pytest.raises(InvalidPolicyError) as e:
        svc.create_policy(allow_def(**overrides), actor=ACTOR)
    assert any(fragment in p for p in e.value.problems)
    assert policy_count(path) == 0


def test_a_ten_character_justification_is_accepted_and_no_role_gets_implicit_raw_access(svc):
    ok = svc.create_policy(allow_def(justification="0123456789"), actor=ACTOR)
    assert ok.decision == "ALLOW" and ok.is_active is False
    for role in ("Admin", "Support", "Analyst"):  # no role, Admin included, is special-cased
        with pytest.raises(InvalidPolicyError):
            svc.create_policy(allow_def(name=f"{role} raw", role=role, justification=None), actor=ACTOR)


def test_the_service_never_creates_a_default_policy(svc, path):
    assert svc.list_policies().total == 0
    assert policy_count(path) == 0 and version_count(path) == 0


def test_duplicate_names_are_rejected_case_insensitively(svc, path):
    create(svc, name="Unique Name")
    for variant in ("Unique Name", "unique name", "UNIQUE NAME"):
        with pytest.raises(PolicyNameExistsError):
            create(svc, name=variant)
    assert (policy_count(path), version_count(path)) == (1, 1)


def test_the_connection_is_stored_with_its_registered_spelling(svc):
    assert create(svc, connection_name=CONN.upper()).connection_name == CONN


@pytest.mark.parametrize("field", ["is_active", "version", "id", "created_by", "activated_by", "updated_at", "bogus"])
def test_fields_that_cannot_be_set_are_rejected(svc, path, field):
    with pytest.raises(InvalidPolicyError, match="cannot be set"):
        svc.create_policy({**mask_def(), field: 1}, actor=ACTOR)
    assert policy_count(path) == 0


@pytest.mark.parametrize("missing", ["name", "role", "decision"])
def test_required_fields_are_required(svc, missing):
    definition = mask_def()
    definition.pop(missing)
    with pytest.raises(InvalidPolicyError, match="required"):
        svc.create_policy(definition, actor=ACTOR)


@pytest.mark.parametrize("actor", ["", " ", "a" * 65, "bad\x00actor", None, 5, " padded"])
def test_an_invalid_actor_is_rejected(svc, path, actor):
    with pytest.raises(InvalidPolicyError, match="acting user"):
        svc.create_policy(mask_def(), actor=actor)
    assert policy_count(path) == 0


def test_the_policy_count_is_capped(factory):
    capped = PolicyService(factory, max_policies=2, clock=Clock())
    create(capped, name="p1")
    create(capped, name="p2")
    with pytest.raises(PolicyLimitReachedError):
        create(capped, name="p3")


def test_a_failed_snapshot_insert_rolls_the_policy_insert_back(svc, path, monkeypatch):
    def boom(*args, **kwargs):
        raise SQLAlchemyError("simulated failure while writing the snapshot")

    monkeypatch.setattr(store, "insert_version", boom)
    with pytest.raises(PolicyStoreError):
        create(svc)
    assert (policy_count(path), version_count(path)) == (0, 0)
    monkeypatch.undo()
    assert create(svc).id == 1  # the failed attempt left no gap that matters and no partial row


def test_a_database_rejection_of_the_snapshot_rolls_the_policy_back(svc, path, monkeypatch):
    real = store.insert_version

    def corrupt(session, policy, **kwargs):
        return real(session, policy, **{**kwargs, "change_type": "not-a-change-type"})  # violates a CHECK

    monkeypatch.setattr(store, "insert_version", corrupt)
    with pytest.raises(InvalidPolicyError):
        create(svc)
    assert (policy_count(path), version_count(path)) == (0, 0)


def test_a_failure_after_both_inserts_still_rolls_both_back(svc, path, monkeypatch):
    def boom(row):
        raise RuntimeError("failure after both inserts, before the commit")

    monkeypatch.setattr(service_module, "policy_to_view", boom)
    with pytest.raises(RuntimeError):
        create(svc)
    assert (policy_count(path), version_count(path)) == (0, 0)


# =====================================================================================================================
# retrieval and listing
# =====================================================================================================================
def test_get_policy_returns_the_stored_policy(svc):
    created = create(svc)
    assert svc.get_policy(created.id) == created


@pytest.mark.parametrize("bad_id", [999, 0, -1, 2**31, "1", 1.0, True, None])
def test_a_missing_or_malformed_id_is_not_found(svc, bad_id):
    create(svc)
    with pytest.raises(PolicyNotFoundError):
        svc.get_policy(bad_id)


@pytest.fixture
def populated(svc):
    p = {}
    p["email"] = svc.create_policy(mask_def(name="p1 email", schema_name="main", table_name="customers", column_name="email", priority=300), actor=ACTOR)
    p["aadhaar"] = svc.create_policy(dict(name="p2 aadhaar", role="Support", decision="DENY", connection_name=CONN, schema_name="main", table_name="customers", column_name="aadhaar_no", detected_type="AADHAAR", classification="PII_HIGH", priority=300), actor=ACTOR)
    p["account"] = svc.create_policy(dict(name="p3 account", role="Support", decision="MASK", strategy="PARTIAL_MASK", connection_name=OTHER, schema_name="public", table_name="accounts", column_name="acc_no", detected_type="ACCOUNT_NUMBER", priority=100), actor=ACTOR)
    p["global"] = svc.create_policy(dict(name="p4 global deny", role="*", decision="DENY", priority=100), actor=ACTOR)
    p["allow"] = svc.create_policy(allow_def(name="p5 allow", priority=50), actor=ACTOR)
    p["table"] = svc.create_policy(dict(name="p6 table", role="Analyst", decision="MASK", strategy="FULL_MASK", connection_name=CONN, schema_name="main", table_name="customers", classification="FINANCIAL_CONFIDENTIAL", priority=100), actor=ACTOR)
    p["email"] = activate(svc, p["email"])
    p["global"] = activate(svc, p["global"])
    return p


def ids(page) -> list[int]:
    return [v.id for v in page.items]


def test_list_is_ordered_by_priority_then_id(svc, populated):
    page = svc.list_policies()
    assert page.total == 6 and (page.page, page.page_size) == (1, 25)
    assert ids(page) == [1, 2, 3, 4, 6, 5]  # 300, 300, 100, 100, 100, 50 - ties by ascending id
    assert ids(svc.list_policies()) == ids(page)  # deterministic


@pytest.mark.parametrize(
    "filters, expected",
    [
        ({"is_active": True}, [1, 4]),
        ({"is_active": False}, [2, 3, 6, 5]),
        ({"connection_name": CONN}, [1, 2, 6, 5]),
        ({"connection_name": OTHER}, [3]),
        ({"schema_name": "main"}, [1, 2, 6]),
        ({"table_name": "customers"}, [1, 2, 6]),
        ({"column_name": "email"}, [1]),
        ({"role": "Support"}, [2, 3]),
        ({"role": "*"}, [4]),
        ({"decision": "DENY"}, [2, 4]),
        ({"decision": "MASK"}, [1, 3, 6]),
        ({"decision": "ALLOW"}, [5]),
        ({"detected_type": "AADHAAR"}, [2]),
        ({"classification": "PII_HIGH"}, [2]),
        ({"strategy": "PARTIAL_MASK"}, [3]),
        ({"connection_name": CONN, "decision": "MASK"}, [1, 6]),
        ({"connection_name": CONN, "role": "Analyst", "is_active": True}, [1]),
        ({"schema_name": "main", "table_name": "customers", "decision": "DENY", "detected_type": "AADHAAR"}, [2]),
        ({"connection_name": OTHER, "role": "Analyst"}, []),
    ],
)
def test_every_filter_and_combination_is_applied_in_the_query(svc, populated, filters, expected):
    page = svc.list_policies(**filters)
    assert ids(page) == expected and page.total == len(expected)


def test_filters_are_applied_by_the_database_not_in_python(factory, svc, populated):
    seen: list[str] = []
    engine = factory.kw["bind"]

    @event.listens_for(engine, "before_cursor_execute")
    def capture(conn, cursor, statement, params, context, executemany):  # noqa: ANN001
        seen.append(statement)

    svc.list_policies(connection_name=CONN, decision="MASK", page_size=1)
    event.remove(engine, "before_cursor_execute", capture)
    data = [s for s in seen if "masking_policies" in s]
    assert len(data) == 2  # one count + one page: no per-row queries (no N+1)
    assert all("WHERE" in s and "connection_name" in s and "decision" in s for s in data)
    assert any("LIMIT" in s for s in data)


def test_pagination_boundaries(svc, populated):
    first = svc.list_policies(page=1, page_size=4)
    second = svc.list_policies(page=2, page_size=4)
    assert (ids(first), ids(second)) == ([1, 2, 3, 4], [6, 5]) and first.total == second.total == 6
    assert svc.list_policies(page=3, page_size=4).items == () and svc.list_policies(page=3, page_size=4).total == 6
    assert ids(svc.list_policies(page=1, page_size=1)) == [1] and ids(svc.list_policies(page=6, page_size=1)) == [5]
    assert len(svc.list_policies(page=1, page_size=MAX_PAGE_SIZE).items) == 6
    assert svc.list_policies(page=100_000).items == ()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"page": 0}, {"page": -1}, {"page": 100_001}, {"page": "1"}, {"page": True}, {"page": 1.0},
        {"page_size": 0}, {"page_size": -5}, {"page_size": MAX_PAGE_SIZE + 1}, {"page_size": 10**9},
        {"page_size": "25"}, {"page_size": None},
    ],
)
def test_pagination_is_bounded_and_validated(svc, populated, kwargs):
    with pytest.raises(InvalidPolicyError, match="out of range"):
        svc.list_policies(**kwargs)


@pytest.mark.parametrize(
    "filters",
    [
        {"is_active": "yes"}, {"is_active": 1}, {"decision": "BYPASS"}, {"decision": "mask"}, {"role": "Root"},
        {"detected_type": "email"}, {"classification": "SECRET"}, {"connection_name": ""}, {"schema_name": "x" * 129},
        {"table_name": 5}, {"column_name": "bad\x00"}, {"strategy": " FULL"},
    ],
)
def test_invalid_filter_values_are_rejected(svc, populated, filters):
    with pytest.raises(InvalidPolicyError, match="filter"):
        svc.list_policies(**filters)


@pytest.mark.parametrize(
    "payload", ["x' OR '1'='1", "'; DROP TABLE masking_policies; --", "%", "_", "main' UNION SELECT name FROM sqlite_master --"]
)
def test_filters_cannot_inject_sql(svc, populated, path, payload):
    for key in ("connection_name", "schema_name", "table_name", "column_name"):
        page = svc.list_policies(**{key: payload})
        assert page.items == () and page.total == 0  # the payload is only ever a bound value
    assert policy_count(path) == 6 and version_count(path) == 6 + 2


def test_views_are_safe_domain_objects_not_database_objects(svc, populated):
    page = svc.list_policies()
    for view in page.items:
        assert isinstance(view, PolicyView) and not isinstance(view, DeclarativeBase)
        assert "_sa_instance_state" not in vars(view) and not hasattr(view, "metadata")
    expected = {
        "id", "name", "description", "connection_name", "schema_name", "table_name", "column_name", "detected_type",
        "classification", "role", "decision", "strategy", "strategy_params", "priority", "justification",
        "is_active", "version", "created_by", "updated_by", "created_at", "updated_at", "activated_by",
        "activated_at", "deactivated_by", "deactivated_at",
    }
    assert set(page.items[0].to_dict()) == expected
    assert json.loads(page.items[0].to_json()) == page.items[0].to_dict()
    assert set(page.to_dict()) == {"items", "total", "page", "page_size"}
    with pytest.raises(Exception):
        page.items[0].name = "tampered"  # frozen
    with pytest.raises(TypeError):
        page.items[0].strategy_params["x"] = 1  # read-only mapping


def test_a_view_converts_to_a_valid_evaluator_rule(svc, populated):
    for view in svc.list_policies().items:
        rule = view.to_rule()
        assert rule.violations() == () and rule.id == view.id and rule.is_active == view.is_active


# =====================================================================================================================
# update
# =====================================================================================================================
def test_update_changes_fields_bumps_the_version_once_and_appends_a_snapshot(svc, path):
    v1 = create(svc)
    v2 = update(svc, v1, {"priority": 500, "strategy_params": {"mask_char": "X"}, "description": "now documented"})
    assert (v2.version, v2.priority, v2.is_active) == (2, 500, False)
    assert dict(v2.strategy_params)["mask_char"] == "X" and v2.description == "now documented"
    assert v2.updated_by == ACTOR and v2.updated_at > v1.updated_at and v2.created_at == v1.created_at
    assert (v2.activated_by, v2.deactivated_by) == (None, None)

    history = svc.list_versions(v2.id, newest_first=False)
    assert [h.version for h in history.items] == [1, 2]
    snap = history.items[1]
    assert (snap.change_type, snap.change_reason, snap.changed_by) == ("update", REASON, ACTOR)
    assert_snapshot_matches(snap, v2)
    assert_snapshot_matches(history.items[0], v1)  # the old snapshot is intact


def test_each_update_increments_the_version_by_exactly_one(svc):
    view = create(svc)
    for expected in (2, 3, 4):
        view = update(svc, view, {"priority": 100 + expected})
        assert view.version == expected
    assert [h.version for h in svc.list_versions(view.id, newest_first=False).items] == [1, 2, 3, 4]


def test_a_stale_expected_version_is_a_conflict_and_changes_nothing(svc, path):
    v1 = create(svc)
    update(svc, v1, {"priority": 1})
    before = table_dump(path)
    with pytest.raises(PolicyVersionConflictError):
        update(svc, v1, {"priority": 2}, expected=1)
    with pytest.raises(PolicyVersionConflictError):
        update(svc, v1, {"priority": 2}, expected=3)  # a version from the future is not trusted either
    assert table_dump(path) == before and svc.get_policy(v1.id).priority == 1


def test_expected_version_is_mandatory_and_validated(svc):
    view = create(svc)
    with pytest.raises(TypeError):
        svc.update_policy(view.id, actor=ACTOR, changes={"priority": 1}, change_reason=REASON)  # type: ignore[call-arg]
    for bad in (None, 0, -1, "1", 1.0, True):
        with pytest.raises(InvalidPolicyError, match="expected version"):
            svc.update_policy(view.id, actor=ACTOR, expected_version=bad, changes={"priority": 1}, change_reason=REASON)
    assert svc.get_policy(view.id).version == 1


def test_concurrent_updates_with_the_same_expected_version_have_exactly_one_winner(svc, path):
    view = create(svc)
    workers = 6
    barrier = threading.Barrier(workers)
    outcomes: list[object] = [None] * workers

    def run(i: int) -> None:
        barrier.wait()
        try:
            outcomes[i] = svc.update_policy(
                view.id, actor=f"user_{i}", expected_version=1, changes={"priority": 10 + i}, change_reason=REASON
            )
        except Exception as e:  # noqa: BLE001
            outcomes[i] = e

    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    [t.start() for t in threads]
    [t.join(timeout=60) for t in threads]
    winners = [o for o in outcomes if isinstance(o, PolicyView)]
    losers = [o for o in outcomes if isinstance(o, PolicyVersionConflictError)]
    assert len(winners) == 1 and len(losers) == workers - 1, outcomes
    final = svc.get_policy(view.id)
    assert final.version == 2 and final == winners[0]  # the winner's write survived intact
    versions = svc.list_versions(view.id, newest_first=False).items
    assert [v.version for v in versions] == [1, 2] and versions[1].changed_by == winners[0].updated_by
    assert version_count(path) == 2


def test_the_compare_and_swap_itself_refuses_a_stale_version(factory, svc):
    """Even a caller that read the row earlier and then proceeds cannot overwrite a newer change."""
    view = create(svc)
    reader = factory()
    stale = store.get_policy(reader, view.id)
    assert stale is not None and stale.version == 1
    update(svc, view, {"priority": 777})  # somebody else wins in between
    writer = factory()
    store.begin_write(writer)
    with pytest.raises(PolicyVersionConflictError):
        store.compare_and_swap(writer, view.id, stale.version, {"priority": 1})
    writer.rollback()
    assert svc.get_policy(view.id).priority == 777
    reader.close(), writer.close()


def test_compare_and_swap_reports_a_missing_policy_and_protects_id_and_version(factory):
    session = factory()
    store.begin_write(session)
    with pytest.raises(PolicyNotFoundError):
        store.compare_and_swap(session, 42, 1, {"priority": 1})
    with pytest.raises(ValueError):
        store.compare_and_swap(session, 1, 1, {"version": 99})
    session.rollback()
    session.close()


INVALID_MERGES = {
    "MASK turned DENY keeping its strategy": ({"decision": "DENY"}, "Only a MASK policy may carry a masking strategy"),
    "MASK turned DENY keeping parameters": ({"decision": "DENY", "strategy": None}, "may carry strategy parameters"),
    "turned ALLOW without justification": ({"decision": "ALLOW", "strategy": None, "strategy_params": {}}, "justification of at least 10"),
    "role widened to wildcard on ALLOW": ({"role": "*", "decision": "ALLOW", "strategy": None, "strategy_params": {}, "justification": "Long enough justification"}, "exact role"),
    "connection removed from ALLOW": ({"connection_name": None, "schema_name": None, "table_name": None, "column_name": None}, None),
    "strategy swapped for a nonsense one": ({"strategy": "ROT13"}, "Unknown masking strategy"),
    "parameters invalid for the strategy": ({"strategy_params": {"mask_char": "SENTINEL"}}, "not one of the allowed values"),
    "type no longer suits the strategy": ({"detected_type": "PHONE"}, "does not suit"),
    "schema set without a connection": ({"connection_name": None, "schema_name": "main"}, "not hierarchical"),
    "priority out of range": ({"priority": 5000}, "priority must be"),
    "CUSTOM_MASK is not allowed": ({"strategy": "CUSTOM_MASK", "strategy_params": {"custom_id": "x"}}, "not registered"),
    "new connection unknown": ({"connection_name": "ghost"}, "not registered"),
    "new connection retired": ({"connection_name": RETIRED}, "not active"),
}


@pytest.mark.parametrize("case", sorted(INVALID_MERGES))
def test_the_whole_merged_policy_is_validated(svc, path, case):
    changes, fragment = INVALID_MERGES[case]
    base = svc.create_policy(allow_def(), actor=ACTOR) if case.startswith("connection removed") else create(svc)
    if case == "role widened to wildcard on ALLOW":
        base = create(svc, name="to be widened")
    before = table_dump(path)
    with pytest.raises(InvalidPolicyError) as e:
        update(svc, base, changes)
    if fragment:
        assert any(fragment in p for p in e.value.problems), e.value.problems
    assert table_dump(path) == before and svc.get_policy(base.id).version == 1


def test_an_update_cannot_activate_or_deactivate_a_policy(svc):
    inactive = create(svc)
    for forbidden in ({"is_active": True}, {"activated_by": ACTOR}, {"version": 9}, {"id": 5}, {"updated_by": "x"}):
        with pytest.raises(InvalidPolicyError, match="cannot be set"):
            update(svc, inactive, forbidden)
    changed = update(svc, inactive, {"priority": 9})
    assert changed.is_active is False and changed.activated_at is None

    live = activate(svc, changed)
    edited = update(svc, live, {"priority": 8})
    assert edited.is_active is True and edited.activated_by == live.activated_by and edited.activated_at == live.activated_at
    stopped = deactivate(svc, edited)
    assert update(svc, stopped, {"priority": 7}).is_active is False


def test_an_empty_or_unsupported_update_is_rejected(svc):
    view = create(svc)
    with pytest.raises(InvalidPolicyError, match="at least one field"):
        update(svc, view, {})
    with pytest.raises(InvalidPolicyError, match="cannot be set"):
        update(svc, view, {"no_such_field": 1})
    with pytest.raises(InvalidPolicyError, match="cannot be set"):
        svc.update_policy(view.id, actor=ACTOR, expected_version=1, changes=["priority"], change_reason=REASON)  # type: ignore[arg-type]
    assert svc.get_policy(view.id).version == 1


def test_an_update_that_changes_nothing_creates_no_version(svc, path):
    view = create(svc)
    with pytest.raises(PolicyStateUnchangedError):
        update(svc, view, {"priority": view.priority, "name": view.name})
    assert version_count(path) == 1 and svc.get_policy(view.id).version == 1


@pytest.mark.parametrize("reason", [None, "", "    ", "abc", "x" * 301, "bad\x00reason", 5])
def test_a_change_reason_is_required_for_every_change(svc, reason):
    view = create(svc)
    for call in (
        lambda: svc.update_policy(view.id, actor=ACTOR, expected_version=1, changes={"priority": 1}, change_reason=reason),
        lambda: svc.activate_policy(view.id, actor=ACTOR, expected_version=1, change_reason=reason),
        lambda: svc.deactivate_policy(view.id, actor=ACTOR, expected_version=1, change_reason=reason),
    ):
        with pytest.raises(InvalidPolicyError, match="change reason"):
            call()


def test_renaming_to_an_existing_name_is_refused(svc, path):
    one, two = create(svc, name="first"), create(svc, name="second")
    with pytest.raises(PolicyNameExistsError):
        update(svc, two, {"name": "FIRST"})
    assert update(svc, one, {"name": "First"}).name == "First"  # a case change of its own name is fine
    assert version_count(path) == 3


def test_editing_an_active_allow_policy_is_refused_until_it_is_deactivated(svc):
    allow = svc.create_policy(allow_def(), actor=ACTOR)
    edited = update(svc, allow, {"justification": "Updated approval by the DPO"})  # inactive: editable
    live = activate(svc, edited)
    with pytest.raises(InvalidPolicyError, match="deactivate it first"):
        update(svc, live, {"justification": "Another reason for access"})
    deny_live = activate(svc, create(svc, name="to become allow"))
    with pytest.raises(InvalidPolicyError, match="deactivate it first"):  # an active policy cannot turn into ALLOW
        update(svc, deny_live, {"decision": "ALLOW", "role": "Admin", "strategy": None, "strategy_params": {}, "justification": "Long enough justification"})


def test_activating_a_hash_strategy_by_editing_an_active_policy_needs_the_hmac_secret(svc, hmac_svc):
    live = activate(svc, create(svc, name="live mask", strategy="FULL_MASK", detected_type=None))
    with pytest.raises(HmacNotConfiguredError):
        update(svc, live, {"strategy": "HASH_MASK", "strategy_params": {}})
    assert update(hmac_svc, live, {"strategy": "HASH_MASK", "strategy_params": {}}).strategy == "HASH_MASK"


def test_a_failed_snapshot_insert_rolls_the_update_back(svc, path, monkeypatch):
    view = create(svc)
    before = table_dump(path)

    def boom(*args, **kwargs):
        raise SQLAlchemyError("simulated failure while writing the snapshot")

    monkeypatch.setattr(store, "insert_version", boom)
    with pytest.raises(PolicyStoreError):
        update(svc, view, {"priority": 999, "name": "renamed"})
    monkeypatch.undo()
    assert table_dump(path) == before
    after = svc.get_policy(view.id)
    assert after == view and after.version == 1


def test_a_failure_after_the_update_and_snapshot_still_rolls_back(svc, path, monkeypatch):
    view = create(svc)
    before = table_dump(path)
    monkeypatch.setattr(service_module, "policy_to_view", lambda row: (_ for _ in ()).throw(RuntimeError("late failure")))
    with pytest.raises(RuntimeError):
        update(svc, view, {"priority": 5})
    assert table_dump(path) == before


def test_previous_snapshots_are_never_touched_by_later_changes(svc, path):
    v1 = create(svc)
    with raw(path) as con:
        v1_row = con.execute("SELECT * FROM masking_policy_versions WHERE version = 1").fetchone()
    v2 = update(svc, v1, {"priority": 2})
    v3 = activate(svc, v2)
    v4 = update(svc, v3, {"priority": 4})
    deactivate(svc, v4)
    with raw(path) as con:
        assert con.execute("SELECT * FROM masking_policy_versions WHERE version = 1").fetchone() == v1_row
        assert con.execute("SELECT count(*) FROM masking_policy_versions").fetchone()[0] == 5


# =====================================================================================================================
# activation and deactivation
# =====================================================================================================================
def test_activation_creates_an_activate_version_with_audit_fields(svc):
    created = create(svc)
    live = svc.activate_policy(created.id, actor="activator_bob", expected_version=1, change_reason="Go live approved")
    assert (live.is_active, live.version) == (True, 2)
    assert (live.activated_by, live.updated_by, live.created_by) == ("activator_bob", "activator_bob", ACTOR)
    assert live.activated_at == live.updated_at and live.deactivated_at is None
    snap = svc.get_version(created.id, 2)
    assert (snap.change_type, snap.change_reason, snap.changed_by, snap.is_active) == (
        "activate", "Go live approved", "activator_bob", True,
    )
    assert_snapshot_matches(snap, live)
    assert svc.list_policies(is_active=True).total == 1


def test_deactivation_creates_a_deactivate_version_with_audit_fields(svc):
    live = activate(svc, create(svc))
    off = svc.deactivate_policy(live.id, actor="deactivator_carol", expected_version=2, change_reason="Rolled back")
    assert (off.is_active, off.version) == (False, 3)
    assert (off.deactivated_by, off.updated_by) == ("deactivator_carol", "deactivator_carol")
    assert off.deactivated_at == off.updated_at and off.activated_by == live.activated_by
    snap = svc.get_version(off.id, 3)
    assert (snap.change_type, snap.is_active, snap.changed_by) == ("deactivate", False, "deactivator_carol")
    assert_snapshot_matches(snap, off)


def test_reactivation_after_deactivation_is_a_new_version(svc):
    v = create(svc)
    v = activate(svc, v)
    v = deactivate(svc, v)
    again = activate(svc, v)
    assert (again.version, again.is_active) == (4, True)
    assert again.activated_at > v.activated_at and again.deactivated_by == ACTOR
    assert [h.change_type for h in svc.list_versions(again.id, newest_first=False).items] == [
        "create", "activate", "deactivate", "activate",
    ]


def test_repeating_an_activation_or_deactivation_is_refused_without_a_new_version(svc, path):
    fresh = create(svc)
    with pytest.raises(PolicyStateUnchangedError):
        deactivate(svc, fresh)  # already inactive
    live = activate(svc, fresh)
    with pytest.raises(PolicyStateUnchangedError):
        activate(svc, live)  # already active
    off = deactivate(svc, live)
    with pytest.raises(PolicyStateUnchangedError):
        deactivate(svc, off)
    assert version_count(path) == 3 and svc.get_policy(fresh.id).version == 3  # create, activate, deactivate only


def test_stale_versions_are_rejected_by_activation_and_deactivation(svc, path):
    v1 = create(svc)
    v2 = update(svc, v1, {"priority": 3})
    before = table_dump(path)
    with pytest.raises(PolicyVersionConflictError):
        activate(svc, v1)  # v1 is stale
    assert table_dump(path) == before
    live = activate(svc, v2)
    with pytest.raises(PolicyVersionConflictError):
        deactivate(svc, v2)  # stale again
    assert svc.get_policy(live.id).is_active is True


def test_concurrent_activations_have_exactly_one_winner(svc):
    view = create(svc)
    barrier = threading.Barrier(4)
    outcomes: list[object] = [None] * 4

    def run(i: int) -> None:
        barrier.wait()
        try:
            outcomes[i] = svc.activate_policy(view.id, actor=f"user_{i}", expected_version=1, change_reason=REASON)
        except Exception as e:  # noqa: BLE001
            outcomes[i] = e

    threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
    [t.start() for t in threads]
    [t.join(timeout=60) for t in threads]
    assert sum(isinstance(o, PolicyView) for o in outcomes) == 1
    assert sum(isinstance(o, PolicyVersionConflictError) for o in outcomes) == 3
    assert svc.get_policy(view.id).version == 2


def _insert_unvalidated_policy(path: Path, **overrides) -> int:
    """A policy row that satisfies every database CHECK but that the service rules would never have allowed
    (e.g. written by an older tool). Used to prove activation re-validates the whole definition."""
    values = dict(
        name="legacy row", role="Support", decision="DENY", created_by="old_tool", updated_by="old_tool",
    )
    values.update(overrides)
    with raw(path) as con:
        pid = insert(con, "masking_policies", values)
        con.execute(
            "INSERT INTO masking_policy_versions (policy_id, version, change_type, name, role, decision, priority, "
            "is_active, strategy_params, changed_by, strategy, connection_name, detected_type) "
            "VALUES (?, 1, 'create', ?, ?, ?, 100, 0, ?, 'old_tool', ?, ?, ?)",
            (pid, values["name"], values["role"], values["decision"], values.get("strategy_params", "{}"),
             values.get("strategy"), values.get("connection_name"), values.get("detected_type")),
        )
        con.commit()
    return pid


@pytest.mark.parametrize(
    "overrides, fragment",
    [
        ({"decision": "MASK", "strategy": "ROT13"}, "Unknown masking strategy"),
        ({"decision": "MASK", "strategy": "CUSTOM_MASK", "strategy_params": '{"custom_id":"x"}'}, "not registered"),
        ({"decision": "MASK", "strategy": "FULL_MASK", "strategy_params": '{"evil":1}'}, "Unknown parameters"),
        ({"decision": "MASK", "strategy": "EMAIL_MASK", "detected_type": "PHONE"}, "does not suit"),
        ({"role": "Root"}, "recognised application role"),
        ({"decision": "MASK", "strategy": "FULL_MASK", "connection_name": RETIRED}, "not active"),
    ],
)
def test_an_invalid_stored_policy_cannot_be_activated(svc, path, overrides, fragment):
    pid = _insert_unvalidated_policy(path, **overrides)
    before = table_dump(path)
    with pytest.raises(InvalidPolicyError) as e:
        svc.activate_policy(pid, actor=ACTOR, expected_version=1, change_reason=REASON)
    assert any(fragment in p for p in e.value.problems)
    assert table_dump(path) == before and svc.get_policy(pid).is_active is False


def test_activation_requires_an_active_connection(svc, path):
    view = create(svc)
    with raw(path) as con:
        con.execute("UPDATE db_connections SET is_active = 0 WHERE name = ?", (CONN,))
        con.commit()
    with pytest.raises(InvalidPolicyError, match="not active"):
        activate(svc, view)
    assert svc.get_policy(view.id).is_active is False


def test_hash_mask_activation_needs_a_configured_hmac_secret(svc, hmac_svc):
    view = create(svc, name="hash it", strategy="HASH_MASK", detected_type=None)
    with pytest.raises(HmacNotConfiguredError):
        activate(svc, view)
    assert svc.get_policy(view.id).is_active is False and svc.get_policy(view.id).version == 1
    assert activate(hmac_svc, view).is_active is True


def test_the_hmac_guard_reads_the_setting_without_exposing_it(settings, monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", "s" * 31)
    assert hmac_configured_from_settings(Settings(_env_file=None)) is False
    monkeypatch.setenv("HMAC_SECRET", "s" * 32)
    assert hmac_configured_from_settings(Settings(_env_file=None)) is True


@pytest.mark.parametrize("operation", ["activate", "deactivate"])
def test_a_failed_snapshot_insert_rolls_activation_and_deactivation_back(svc, path, monkeypatch, operation):
    view = create(svc)
    if operation == "deactivate":
        view = activate(svc, view)
    before = table_dump(path)

    def boom(*args, **kwargs):
        raise SQLAlchemyError("simulated failure while writing the snapshot")

    monkeypatch.setattr(store, "insert_version", boom)
    with pytest.raises(PolicyStoreError):
        (activate if operation == "activate" else deactivate)(svc, view)
    monkeypatch.undo()
    assert table_dump(path) == before and svc.get_policy(view.id) == view


def test_missing_policies_are_not_found_for_every_operation(svc):
    with pytest.raises(PolicyNotFoundError):
        svc.activate_policy(404, actor=ACTOR, expected_version=1, change_reason=REASON)
    with pytest.raises(PolicyNotFoundError):
        svc.deactivate_policy(404, actor=ACTOR, expected_version=1, change_reason=REASON)
    with pytest.raises(PolicyNotFoundError):
        svc.update_policy(404, actor=ACTOR, expected_version=1, changes={"priority": 1}, change_reason=REASON)
    with pytest.raises(PolicyNotFoundError):
        svc.list_versions(404)
    with pytest.raises(PolicyNotFoundError):
        svc.get_version(404, 1)


# =====================================================================================================================
# version history
# =====================================================================================================================
@pytest.fixture
def history(svc):
    """A policy taken through every kind of change; returns the policy state after each step, oldest first."""
    states = [create(svc, strategy_params={"mask_char": "#"})]
    states.append(update(svc, states[-1], {"priority": 400, "strategy_params": {"mask_char": "X", "keep_first": 2}}))
    states.append(activate(svc, states[-1]))
    states.append(update(svc, states[-1], {"role": "Support", "name": "Support sees masked e-mail"}))
    states.append(deactivate(svc, states[-1]))
    return states


def test_history_is_ordered_newest_first_by_default_and_oldest_first_on_request(svc, history):
    pid = history[0].id
    newest = svc.list_versions(pid)
    oldest = svc.list_versions(pid, newest_first=False)
    assert [v.version for v in newest.items] == [5, 4, 3, 2, 1]
    assert [v.version for v in oldest.items] == [1, 2, 3, 4, 5]
    assert newest.total == oldest.total == 5


def test_every_snapshot_is_the_complete_policy_state_at_that_version(svc, history):
    pid = history[0].id
    snapshots = svc.list_versions(pid, newest_first=False).items
    assert [s.change_type for s in snapshots] == ["create", "update", "activate", "update", "deactivate"]
    assert [s.change_reason for s in snapshots] == [None, REASON, REASON, REASON, REASON]
    for snapshot, state in zip(snapshots, history):
        assert_snapshot_matches(snapshot, state)
        assert snapshot.changed_by == ACTOR
    assert [s.is_active for s in snapshots] == [False, False, True, True, False]
    assert snapshots[1].priority == 400 and snapshots[3].role == "Support" and snapshots[0].role == "Analyst"


def test_history_pagination_and_single_version_lookup(svc, history):
    pid = history[0].id
    assert [v.version for v in svc.list_versions(pid, page=1, page_size=2).items] == [5, 4]
    assert [v.version for v in svc.list_versions(pid, page=3, page_size=2).items] == [1]
    assert svc.list_versions(pid, page=4, page_size=2).items == ()
    assert svc.get_version(pid, 3).change_type == "activate"
    for bad in (0, -1, "1", True, None):
        with pytest.raises(InvalidPolicyError):
            svc.get_version(pid, bad)
    with pytest.raises(PolicyNotFoundError):
        svc.get_version(pid, 6)
    with pytest.raises(InvalidPolicyError):
        svc.list_versions(pid, page_size=MAX_PAGE_SIZE + 1)


def test_version_numbers_are_contiguous_and_unique_in_the_database(svc, history, path):
    pid = history[0].id
    with raw(path) as con:
        rows = con.execute("SELECT version FROM masking_policy_versions WHERE policy_id = ? ORDER BY version", (pid,)).fetchall()
        assert [r[0] for r in rows] == [1, 2, 3, 4, 5]
        with pytest.raises(sqlite3.IntegrityError):  # the unique constraint (or the replace guard) stays in force
            con.execute(
                "INSERT INTO masking_policy_versions (policy_id, version, change_type, change_reason, name, role, "
                "decision, priority, is_active, strategy_params, changed_by) "
                "VALUES (?, 3, 'update', 'duplicate version', 'n', 'Support', 'DENY', 1, 0, '{}', 'x')",
                (pid,),
            )


def test_the_database_triggers_still_block_direct_changes_to_history(svc, history, path):
    with raw(path) as con:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            con.execute("UPDATE masking_policy_versions SET priority = 1 WHERE version = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            con.execute("DELETE FROM masking_policy_versions WHERE version = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            con.execute(
                "INSERT OR REPLACE INTO masking_policy_versions (id, policy_id, version, change_type, name, role, "
                "decision, priority, is_active, strategy_params, changed_by) "
                "VALUES (1, 1, 1, 'create', 'forged', 'Support', 'DENY', 1, 0, '{}', 'x')"
            )
    assert v3_schema_problems(path) == []  # the lifecycle never touched triggers, tables or indexes


def test_the_service_offers_no_way_to_edit_or_delete_history():
    public = {n for n in dir(PolicyService) if not n.startswith("_")}
    assert public == {
        "create_policy", "get_policy", "list_policies", "update_policy", "activate_policy", "deactivate_policy",
        "list_versions", "get_version",
    }
    store_public = {n for n in dir(store) if not n.startswith("_") and callable(getattr(store, n))}
    assert not {n for n in store_public if "delete" in n.lower() or "remove" in n.lower()}


def test_a_failed_transaction_leaves_no_partial_version(svc, path, monkeypatch):
    view = create(svc)
    count = version_count(path)
    for patched in ("update", "activate"):
        def boom(*args, **kwargs):
            raise RuntimeError("failure while appending the snapshot")

        monkeypatch.setattr(store, "insert_version", boom)
        with pytest.raises(RuntimeError):
            update(svc, view, {"priority": 3}) if patched == "update" else activate(svc, view)
        monkeypatch.undo()
        assert version_count(path) == count
        assert scalar(path, "SELECT version FROM masking_policies WHERE id = ?", view.id) == 1


# =====================================================================================================================
# security and robustness
# =====================================================================================================================
def test_no_raw_values_leak_into_errors_or_logs(svc, caplog):
    sentinel = "SENTINEL_PII_4111111111111111"
    caplog.set_level("DEBUG")
    attempts = [
        lambda: svc.create_policy(mask_def(name=sentinel + "\x00"), actor=ACTOR),
        lambda: svc.create_policy(mask_def(strategy_params={"mask_char": sentinel}), actor=ACTOR),
        lambda: svc.create_policy(mask_def(strategy_params={sentinel: 1}), actor=ACTOR),
        lambda: svc.create_policy(mask_def(strategy=sentinel), actor=ACTOR),
        lambda: svc.create_policy(mask_def(role=sentinel), actor=ACTOR),
        lambda: svc.create_policy(mask_def(decision=sentinel), actor=ACTOR),
        lambda: svc.create_policy(mask_def(connection_name=sentinel), actor=ACTOR),
        lambda: svc.create_policy(mask_def(classification=sentinel), actor=ACTOR),
        lambda: svc.create_policy(mask_def(detected_type=sentinel), actor=ACTOR),
        lambda: svc.create_policy(mask_def(), actor=sentinel + "\x00"),
        lambda: svc.create_policy({**mask_def(), sentinel: 1}, actor=ACTOR),
        lambda: svc.create_policy(allow_def(justification=sentinel[:9]), actor=ACTOR),
        lambda: svc.list_policies(column_name=sentinel + "\x00"),
        lambda: svc.list_policies(decision=sentinel),
        lambda: svc.update_policy(1, actor=ACTOR, expected_version=1, changes={sentinel: 1}, change_reason=REASON),
        lambda: svc.get_policy(sentinel),
    ]
    for attempt in attempts:
        with pytest.raises((InvalidPolicyError, PolicyNotFoundError)) as e:
            attempt()
        assert sentinel not in str(e.value) and sentinel not in e.value.message
        assert all(sentinel not in p for p in getattr(e.value, "problems", ()))
    ok = svc.create_policy(mask_def(name="legit", justification="Reason " + sentinel[:20]), actor=ACTOR)
    assert ok.id
    assert sentinel not in caplog.text and "Reason" not in caplog.text  # logs carry ids, versions and actors only


def test_database_failures_surface_fixed_safe_errors(svc, monkeypatch, caplog):
    secret_text = "sqlite:///C:/secret/path/maskx_meta.db password=hunter2 INSERT INTO masking_policies VALUES ('PII')"

    def boom(*args, **kwargs):
        raise SQLAlchemyError(secret_text)

    monkeypatch.setattr(store, "insert_policy", boom)
    with pytest.raises(PolicyStoreError) as e:
        create(svc)
    assert "hunter2" not in e.value.message and "secret" not in e.value.message and "INSERT" not in e.value.message
    assert "hunter2" not in caplog.text and "secret" not in caplog.text


def test_serialised_output_contains_no_secret_and_no_internals(settings, factory, monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", "SENTINEL_HMAC_" + "k" * 40)
    monkeypatch.setenv("PG_PASSWORD", "SENTINEL_PG_PASSWORD")
    configured = Settings(_env_file=None)
    svc = PolicyService(factory, hmac_configured=lambda: hmac_configured_from_settings(configured), clock=Clock())
    view = activate(svc, create(svc, name="hash it", strategy="HASH_MASK", detected_type=None))
    blob = " ".join(
        [view.to_json()]
        + [json.dumps(v.to_dict()) for v in svc.list_versions(view.id).items]
        + [json.dumps(svc.list_policies().to_dict())]
    )
    assert "HASH_MASK" in blob  # the strategy *name* is configuration; the key behind it never appears
    for forbidden in ("SENTINEL", "password", "secret", "hmac", str(settings.meta_db_path), "sqlite:", "_sa_"):
        assert forbidden.lower() not in blob.lower(), forbidden
    keys = set(view.to_dict()) | set(svc.get_version(view.id, 1).to_dict())
    assert not {k for k in keys if re.search(r"password|secret|token|url|path|credential|hash_key|dsn", k)}


def test_no_target_or_banking_database_is_ever_opened(svc, monkeypatch):
    import app.core.database as database

    def forbidden(*args, **kwargs):
        raise AssertionError("a target (banking) database engine was requested")

    forbidden.cache_clear = lambda: None  # the suite's teardown clears engine caches
    for name in ("get_target_engine", "build_sqlite_target_engine", "build_postgres_target_engine", "target_session_factory"):
        monkeypatch.setattr(database, name, forbidden)
    live = activate(svc, create(svc))
    live = update(svc, live, {"priority": 1})
    svc.list_policies(is_active=True)
    svc.list_versions(live.id)
    deactivate(svc, live)


def test_the_service_layer_has_no_authorisation_target_access_or_unsafe_sql():
    banned_imports = re.compile(
        r"^\s*(from|import)\s+(app\.api|app\.auth|app\.services\.scanner|psycopg2|fastapi|app\.core\.security)", re.M
    )
    for source in POLICY_SOURCES:
        text = source.read_text(encoding="utf-8")
        assert not banned_imports.search(text), source.name
        assert not re.search(r"INSERT\s+OR\s+REPLACE|REPLACE\s+INTO|ON\s+CONFLICT", text, re.I), source.name
        assert not re.search(r"\bDELETE\s+FROM\b|\.delete\(|\bdelete\(|\.merge\(|session\.delete", text), source.name
        assert not re.search(r"UPDATE\s+masking_policy_versions|update\(\s*MaskingPolicyVersion", text, re.I), source.name
        assert "text(" not in text.replace("_clean_text(", "").replace("def text", ""), source.name
        assert not re.search(r"""f["'][^"']*(SELECT|INSERT|UPDATE|DELETE|WHERE)\b""", text, re.I), source.name
        assert "get_settings" not in text and "os.environ" not in text and "load_dotenv" not in text
        assert not re.search(r"logger\.\w+\([^)]*(justification|params|password|secret|reason)", text), source.name
    # the only hand-written statement in the whole layer is the fixed write-lock statement
    statements = re.findall(r"exec_driver_sql\(([^)]*)\)", "".join(s.read_text(encoding="utf-8") for s in POLICY_SOURCES))
    assert statements == ['"BEGIN IMMEDIATE"']


def test_updates_go_through_the_compare_and_swap_only():
    text = (BACKEND_APP / "services" / "policy" / "store.py").read_text(encoding="utf-8")
    assert len(re.findall(r"\bupdate\(MaskingPolicy\)", text)) == 1
    assert re.search(r"MaskingPolicy\.version == expected_version", text)
    service_text = (BACKEND_APP / "services" / "policy" / "service.py").read_text(encoding="utf-8")
    assert not re.search(r"setattr|\.is_active\s*=|\.version\s*=", service_text)  # no direct attribute mutation


def test_activation_is_only_possible_through_activate_policy():
    text = (BACKEND_APP / "services" / "policy" / "service.py").read_text(encoding="utf-8")
    assert len(re.findall(r'"is_active": True', text)) == 1  # one place sets a policy active
    assert "is_active" not in set(__import__("app.services.policy.store", fromlist=["x"]).DEFINITION_FIELDS)
    assert re.search(r'"is_active": False,\s*"version": 1', text)  # creation is inactive, version 1


def test_the_same_inputs_give_identical_results(factory, settings, tmp_path, monkeypatch):
    def run(svc) -> list:
        a = create(svc, name="a", strategy_params={"mask_char": "#"})
        b = create(svc, name="b", priority=300)
        a = update(svc, a, {"priority": 200})
        b = activate(svc, b)
        return [
            [v.to_dict() for v in svc.list_policies().items],
            [v.to_dict() for v in svc.list_versions(a.id).items],
            [v.to_dict() for v in svc.list_versions(b.id, newest_first=False).items],
        ]

    first = run(PolicyService(factory, clock=Clock()))
    other = make_settings(monkeypatch, tmp_path / "second")
    initialize_meta_database(other)
    with raw(other.meta_db_path) as con:
        insert(con, "db_connections", dict(name=CONN, db_type="sqlite", sqlite_path="Dataset/x/saffron_bank.db"))
        con.commit()
    engine = build_meta_engine(other)
    try:
        second = run(PolicyService(sessionmaker(bind=engine, autoflush=False, expire_on_commit=False), clock=Clock()))
    finally:
        engine.dispose()
    assert first == second


def test_validation_is_pure_and_matches_the_registry_encoding():
    raw_def = dict(
        name="n", description=None, connection_name=None, schema_name=None, table_name=None, column_name=None,
        detected_type=None, classification=None, role="Analyst", decision="MASK", strategy="FULL_MASK",
        strategy_params={"mask_char": "\u2022"}, priority=100, justification=None,
    )
    clean = validate_definition(raw_def)
    assert clean["strategy_params"] == REGISTRY.validate_params("FULL_MASK", {"mask_char": "\u2022"})
    assert canonical_json(clean["strategy_params"]) == '{"mask_char":"\u2022"}'
    assert raw_def["strategy_params"] == {"mask_char": "\u2022"}  # the input was not mutated


def test_a_database_without_the_policy_tables_is_reported_not_repaired_or_migrated(settings, monkeypatch, tmp_path):
    other = make_settings(monkeypatch, tmp_path / "v2only")
    path = build_v2_database(other)
    before = sha256(path)
    engine = build_meta_engine(other)
    try:
        old = PolicyService(sessionmaker(bind=engine, autoflush=False, expire_on_commit=False), clock=Clock())
        with pytest.raises(PolicyStoreUnavailableError, match="upgraded"):
            old.list_policies()
        with pytest.raises(PolicyStoreUnavailableError):
            old.create_policy(dict(name="x", role="Support", decision="DENY"), actor=ACTOR)
    finally:
        engine.dispose()
    assert sha256(path) == before  # nothing was created, altered or migrated


def test_the_lifecycle_leaves_schema_triggers_and_integrity_untouched(svc, path):
    view = create(svc)
    view = update(svc, view, {"priority": 12})
    view = activate(svc, view)
    deactivate(svc, view)
    with raw(path) as con:
        assert con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert con.execute("PRAGMA foreign_key_check").fetchall() == []
        assert {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")} == (
            set(POLICY_VERSION_TRIGGERS) | set(QUERY_AUDIT_TRIGGERS) | set(RISK_EVENT_TRIGGERS)
            | set(RISK_POLICY_TRIGGERS) | set(RISK_POLICY_HISTORY_TRIGGERS))
    assert v3_schema_problems(path) == []


def test_each_write_is_one_transaction_with_one_commit(factory, svc):
    commits: list[int] = []
    engine = factory.kw["bind"]

    @event.listens_for(engine, "commit")
    def count_commit(conn):  # noqa: ANN001
        commits.append(1)

    try:
        view = create(svc)
        assert len(commits) == 1
        update(svc, view, {"priority": 3})
        assert len(commits) == 2
    finally:
        event.remove(engine, "commit", count_commit)
