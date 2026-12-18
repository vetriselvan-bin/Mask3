"""Phase 4B.2 - policy integration service: CurrentUser + column + risk floor -> decision (+ masking plan for MASK).

Synthetic data only. Every database is a disposable schema-v3 file under pytest's tmp_path; the real
``data/maskx_meta.db``, the banking databases, PostgreSQL and ``.env`` are never involved (settings use
``_env_file=None``). No data value ever enters this layer: columns are identified by name and labelled by the scanner.
"""

from __future__ import annotations

import dataclasses
import inspect
import itertools
import logging
import re
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import event
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

import app.services.masking as masking_pkg
import app.services.masking.policy_integration as pi
from app.core.config import Settings
from app.core.database import build_meta_engine
from app.core.security import CurrentUser
from app.services.masking import MaskingEngine, StaticHmacKeyProvider
from app.services.masking.errors import CustomMaskUnavailableError, MaskingFailedError, MaskingKeyError
from app.services.masking.policy_integration import (
    ActivePolicyLoadError,
    MaskingResolution,
    PolicyMaskingService,
    ResolutionReason,
    load_active_rules,
)
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.policy import store
from app.services.policy.evaluator import CLASSIFICATION_UNAVAILABLE
from app.services.policy.restrict import Restriction, RestrictionReason
from app.services.policy.service import PolicyService
from app.services.policy.types import ColumnContext, Decision, DecisionSource, PolicyDecision, ReasonCode
from tests.policy_meta_helpers import CONN, insert, insert_policy, make_settings, raw, sha256

OTHER_CONN = "other_conn"
ACTOR = "admin_anita"
REASON = "Reviewed with the data owner"
JUSTIFICATION = "Approved by the data protection officer"
SECRET = "SENTINEL-HMAC-synthetic-secret-0123456789-abcdef"
SENTINEL_USER = "SENTINEL_USER_jane_doe"
SENTINEL_NAME = "SENTINEL policy name"
SENTINEL_TEXT = "SENTINEL-DRIVER-TEXT: SELECT secret FROM somewhere"
ROLES = ("Admin", "Support", "Analyst")
NO_RISK = Restriction(Decision.ALLOW)

BACKEND_APP = Path(pi.__file__).resolve().parents[2]
MODULE_PATH = Path(pi.__file__)


# ---- fixtures and helpers ------------------------------------------------------------------------------------------
@pytest.fixture
def settings(monkeypatch, tmp_path) -> Settings:
    s = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(s)
    with raw(s.meta_db_path) as con:
        insert(con, "db_connections", dict(name=CONN, db_type="sqlite", sqlite_path="Dataset/x/saffron_bank.db"))
        insert(con, "db_connections", dict(name=OTHER_CONN, db_type="sqlite", sqlite_path="Dataset/x/other.db"))
        con.commit()
    return s


@pytest.fixture
def path(settings) -> Path:
    return settings.meta_db_path


@pytest.fixture
def db_engine(settings):
    engine = build_meta_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def factory(db_engine):
    return sessionmaker(bind=db_engine, autoflush=False, expire_on_commit=False)


@pytest.fixture
def policies(factory) -> PolicyService:
    return PolicyService(factory, hmac_configured=lambda: True)


@pytest.fixture
def engine() -> MaskingEngine:
    return MaskingEngine(StaticHmacKeyProvider(SECRET))


@pytest.fixture
def service(factory, engine) -> PolicyMaskingService:
    return PolicyMaskingService(factory, engine)


def user(role: str = "Analyst", username: str = "synthetic_user") -> CurrentUser:
    return CurrentUser(id=1, username=username, role=role)


def col(column: str = "email", *, detected="EMAIL", classification="PII_HIGH", connection=CONN, table="customers",
        schema="main") -> ColumnContext:
    return ColumnContext(connection, schema, table, column, detected, classification)


_names = itertools.count(1)


def add(policies: PolicyService, *, active: bool = True, **fields):
    """Create (and by default activate) a policy through the real service."""
    definition = dict(name=f"synthetic policy {next(_names)}", role="Analyst", decision="MASK",
                      strategy="EMAIL_MASK", connection_name=CONN, detected_type="EMAIL")
    definition.update(fields)
    if definition.get("column_name"):  # the scope must be hierarchical: a column needs its table and schema
        definition.setdefault("table_name", "customers")
    if definition.get("table_name"):
        definition.setdefault("schema_name", "main")
    if definition["decision"] != "MASK":  # only MASK carries a strategy
        definition.pop("strategy", None)
        definition.pop("strategy_params", None)
    if definition["decision"] == "ALLOW":
        definition.setdefault("justification", JUSTIFICATION)
    view = policies.create_policy(definition, actor=ACTOR)
    if active:
        view = policies.activate_policy(view.id, actor=ACTOR, expected_version=view.version, change_reason=REASON)
    return view


def corrupt(path: Path, **values) -> int:
    """An ACTIVE policy row that the service would never have accepted (CHECK constraints off for this insert only)."""
    with raw(path) as con:
        con.execute("PRAGMA ignore_check_constraints = ON")
        pid = insert_policy(con, is_active=1, **values)
        con.commit()
    return pid


def resolve(service, who, column=None, risk=NO_RISK) -> MaskingResolution:
    c = column or col()
    return service.resolve(
        who, connection_name=c.connection_name, schema_name=c.schema_name, table_name=c.table_name,
        column_name=c.column_name, detected_type=c.detected_type, classification=c.classification, risk=risk,
    )


def assert_deny(r: MaskingResolution, reason: ResolutionReason | None = None) -> None:
    assert r.decision.decision is Decision.DENY and r.is_deny and not r.is_allow and not r.is_mask
    assert r.plan is None and r.decision.strategy is None and dict(r.decision.strategy_params) == {}
    if reason is not None:
        assert r.reason is reason


class Spy:
    """Records plan requests and delegates to the real engine."""

    def __init__(self, real: MaskingEngine) -> None:
        self.real, self.calls = real, []

    def plan_for_decision(self, decision, *, detected_type=None):
        self.calls.append((decision, detected_type))
        return self.real.plan_for_decision(decision, detected_type=detected_type)


class StatementLog:
    def __init__(self, db_engine) -> None:
        self.statements: list[str] = []
        event.listen(db_engine, "before_cursor_execute", self._record)

    def _record(self, conn, cursor, statement, parameters, context, executemany) -> None:
        self.statements.append(statement)

    @property
    def selects(self) -> list[str]:
        return [s for s in self.statements if s.lstrip().upper().startswith("SELECT")]


# ---- RBAC: Admin, Support, Analyst; explicit ALLOW / MASK / DENY -----------------------------------------------------
@pytest.mark.parametrize("role", ROLES)
def test_an_explicit_mask_policy_gives_every_role_a_plan_with_the_policy_strategy_and_parameters(service, policies, role):
    add(policies, role=role, strategy="EMAIL_MASK", strategy_params={"keep_first": 2, "mask_domain": True, "mask_char": "#"})
    r = resolve(service, user(role))
    assert r.decision.decision is Decision.MASK and r.is_mask and r.reason is ResolutionReason.POLICY_DECISION
    assert r.decision.source is DecisionSource.POLICY and r.decision.reason_code is ReasonCode.POLICY_MATCH
    assert r.plan.strategy == "EMAIL_MASK"
    assert dict(r.plan.params) == {"keep_first": 2, "mask_domain": True, "mask_char": "#"}
    assert r.plan.apply("synthetic.person@example.test").value != "synthetic.person@example.test"
    assert r.role == role and r.column == col() and r.tightened is False


@pytest.mark.parametrize("role", ROLES)
def test_an_explicit_allow_policy_allows_without_a_plan(service, policies, role):
    add(policies, role=role, decision="ALLOW")
    r = resolve(service, user(role))
    assert r.is_allow and r.plan is None and r.decision.source is DecisionSource.POLICY
    assert r.decision.strategy is None


@pytest.mark.parametrize("role", ROLES)
def test_an_explicit_deny_policy_denies_without_a_plan(service, policies, role):
    add(policies, role=role, decision="DENY")
    r = resolve(service, user(role))
    assert_deny(r, ResolutionReason.POLICY_DECISION)
    assert r.decision.source is DecisionSource.POLICY and r.decision.policy_id is not None


def test_a_role_only_gets_the_policies_written_for_it(service, policies):
    add(policies, role="Analyst", decision="MASK")
    add(policies, role="Support", decision="DENY", name="support denied")
    assert resolve(service, user("Analyst")).is_mask
    assert_deny(resolve(service, user("Support")), ResolutionReason.POLICY_DECISION)
    assert_deny(resolve(service, user("Admin")), ResolutionReason.POLICY_DECISION)  # no policy for Admin: not special


def test_admin_gets_no_automatic_allow_or_raw_access(service, policies):
    for column in (col(), col("balance", detected="AMOUNT", classification="FINANCIAL_CONFIDENTIAL")):
        r = resolve(service, user("Admin"), column)
        assert_deny(r, ResolutionReason.POLICY_DECISION)
        assert r.decision.reason_code is ReasonCode.NO_POLICY_DENY
    add(policies, role="Admin", decision="ALLOW", column_name="email")  # raw access exists only where a policy says so
    assert resolve(service, user("Admin")).is_allow
    assert_deny(resolve(service, user("Admin"), col("balance", detected="AMOUNT", classification="FINANCIAL_CONFIDENTIAL")))


def test_a_wildcard_policy_applies_to_every_role_including_admin(service, policies):
    add(policies, role="*", decision="DENY")
    for role in ROLES:
        assert_deny(resolve(service, user(role)))


# ---- no matching policy ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("classification", ["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW_REQUIRED"])
@pytest.mark.parametrize("role", ROLES)
def test_a_sensitive_column_with_no_matching_policy_is_denied(service, role, classification):
    r = resolve(service, user(role), col(classification=classification))
    assert_deny(r, ResolutionReason.POLICY_DECISION)
    assert r.decision.reason_code is ReasonCode.NO_POLICY_DENY and r.decision.source is DecisionSource.DEFAULT


@pytest.mark.parametrize("role", ROLES)
def test_a_non_sensitive_column_with_no_matching_policy_is_allowed(service, role):
    r = resolve(service, user(role), col("branch_name", detected="NONE", classification="NON_SENSITIVE"))
    assert r.is_allow and r.plan is None
    assert r.decision.reason_code is ReasonCode.NON_SENSITIVE_DEFAULT_ALLOW and r.decision.source is DecisionSource.DEFAULT


@pytest.mark.parametrize("label, code", [
    (None, ReasonCode.UNCLASSIFIED_DENY),
    (CLASSIFICATION_UNAVAILABLE, ReasonCode.CLASSIFICATION_UNAVAILABLE_DENY),
    ("SOMETHING_ELSE", ReasonCode.CLASSIFICATION_UNKNOWN_DENY),
])
def test_missing_or_unavailable_classification_is_denied(service, label, code):
    r = resolve(service, user("Analyst"), col(classification=label))
    assert_deny(r, ResolutionReason.POLICY_DECISION)
    assert r.decision.reason_code is code


def test_a_policy_for_another_connection_does_not_apply(service, policies):
    add(policies, role="Analyst", decision="MASK", connection_name=OTHER_CONN)
    assert_deny(resolve(service, user("Analyst")))  # CONN column, policy is for OTHER_CONN


# ---- multiple active policies, deterministic precedence, inactive policies --------------------------------------------
def test_the_most_specific_active_policy_wins(service, policies):
    add(policies, name="connection-wide", role="Analyst", decision="MASK", strategy="FULL_MASK", detected_type=None)
    add(policies, name="email column", role="Analyst", decision="MASK", strategy="EMAIL_MASK", column_name="email")
    r = resolve(service, user("Analyst"))
    assert r.plan.strategy == "EMAIL_MASK"
    other = resolve(service, user("Analyst"), col("phone", detected="PHONE"))
    assert other.plan.strategy == "FULL_MASK"


def test_selection_is_deterministic_and_independent_of_load_order(factory, engine, policies, monkeypatch):
    add(policies, name="a", role="Analyst", decision="MASK", strategy="FULL_MASK", detected_type=None, priority=100)
    add(policies, name="b", role="Analyst", decision="MASK", strategy="PARTIAL_MASK", detected_type=None, priority=100)
    add(policies, name="c", role="Analyst", decision="DENY", detected_type=None, priority=50)
    original = store.query_policies
    outcomes = set()
    for reverse in (False, True, False, True):
        def query(session, filters, *, page, page_size, _r=reverse):
            rows, total = original(session, filters, page=page, page_size=page_size)
            return (list(reversed(rows)) if _r else rows), total
        monkeypatch.setattr(store, "query_policies", query)
        r = resolve(PolicyMaskingService(factory, engine), user("Analyst"))
        outcomes.add((r.decision.decision, r.decision.strategy, r.decision.policy_id, r.decision.reason_code))
    assert len(outcomes) == 1


def test_inactive_policies_are_ignored(service, policies):
    add(policies, role="Analyst", decision="MASK", active=False)
    add(policies, name="admin allow, never activated", role="Admin", decision="ALLOW", active=False)
    assert_deny(resolve(service, user("Analyst")))
    assert_deny(resolve(service, user("Admin")))


def test_deactivating_and_activating_take_effect_on_the_next_call(service, policies):
    view = add(policies, role="Analyst", decision="MASK")
    assert resolve(service, user("Analyst")).is_mask
    view = policies.deactivate_policy(view.id, actor=ACTOR, expected_version=view.version, change_reason=REASON)
    assert_deny(resolve(service, user("Analyst")))
    policies.activate_policy(view.id, actor=ACTOR, expected_version=view.version, change_reason=REASON)
    assert resolve(service, user("Analyst")).is_mask


def test_a_deny_policy_beats_a_less_specific_allow_and_mask(service, policies):
    add(policies, name="allow", role="Analyst", decision="ALLOW")
    add(policies, name="deny", role="Analyst", decision="DENY", column_name="email")
    assert_deny(resolve(service, user("Analyst")))


# ---- invalid and contradictory active policies -----------------------------------------------------------------------
def test_an_applicable_invalid_policy_denies(service, path):
    corrupt(path, name="mask without strategy", role="Analyst", decision="MASK", connection_name=CONN)
    r = resolve(service, user("Analyst"))
    assert_deny(r, ResolutionReason.POLICY_DECISION)
    assert r.decision.source is DecisionSource.ERROR and r.decision.reason_code is ReasonCode.EVALUATION_ERROR_DENY


def test_an_applicable_allow_without_justification_denies(service, path):
    corrupt(path, name="allow w/o justification", role="Admin", decision="ALLOW", connection_name=CONN)
    assert_deny(resolve(service, user("Admin")))


def test_an_applicable_mask_with_invalid_parameters_denies(service, path):
    corrupt(path, name="bad params", role="Analyst", decision="MASK", strategy="EMAIL_MASK", connection_name=CONN,
            strategy_params='{"keep_first": 99}')
    assert_deny(resolve(service, user("Analyst")))


def test_a_custom_mask_policy_denies_because_custom_mask_is_unavailable(service, path):
    corrupt(path, name="custom", role="Analyst", decision="MASK", strategy="CUSTOM_MASK", connection_name=CONN,
            strategy_params='{"custom_id": "x"}')
    assert_deny(resolve(service, user("Analyst")))


def test_two_contradictory_active_policies_resolve_to_the_stricter_one(service, policies):
    add(policies, name="allow", role="Analyst", decision="ALLOW", column_name="email")
    add(policies, name="deny", role="Analyst", decision="DENY", column_name="email")
    r = resolve(service, user("Analyst"))
    assert_deny(r)
    assert r.decision.candidate_count == 2


def test_an_invalid_policy_for_another_role_does_not_affect_this_role(service, policies, path):
    add(policies, role="Analyst", decision="MASK")
    corrupt(path, name="broken support policy", role="Support", decision="MASK", connection_name=CONN)
    assert resolve(service, user("Analyst")).is_mask
    assert_deny(resolve(service, user("Support")))


@pytest.mark.parametrize("bad", [{"strategy_params": "not json"}, {"strategy_params": "[1, 2]"}, {"decision": "PERMIT"}])
def test_an_active_policy_that_cannot_be_read_is_never_skipped(service, path, policies, bad):
    add(policies, role="Analyst", decision="MASK")  # a perfectly good policy next to the broken one
    corrupt(path, name="unreadable", role="Support", connection_name=CONN, **bad)
    for role in ROLES:
        r = resolve(service, user(role))
        assert_deny(r, ResolutionReason.POLICY_SET_INVALID_DENY)  # the whole set is refused, nothing is skipped
    with pytest.raises(ActivePolicyLoadError):
        load_active_rules(service._session_factory)


# ---- policy store failure and completeness ---------------------------------------------------------------------------
def test_a_store_failure_denies_every_role_with_a_fixed_reason(engine, caplog):
    def factory():
        raise SQLAlchemyError(SENTINEL_TEXT)

    svc = PolicyMaskingService(factory, engine)
    caplog.set_level(logging.DEBUG)
    for role in ROLES:
        r = resolve(svc, user(role, SENTINEL_USER))
        assert_deny(r, ResolutionReason.POLICY_STORE_UNAVAILABLE_DENY)
        assert SENTINEL_TEXT not in repr(r) + str(r)
    assert SENTINEL_TEXT not in caplog.text and SENTINEL_USER not in caplog.text


def test_a_query_failure_denies_and_leaves_no_driver_text(factory, engine, monkeypatch, caplog):
    def boom(*a, **k):
        raise OperationalError("SELECT secret", {}, Exception(SENTINEL_TEXT))

    monkeypatch.setattr(store, "query_policies", boom)
    caplog.set_level(logging.DEBUG)
    r = resolve(PolicyMaskingService(factory, engine), user("Analyst"))
    assert_deny(r, ResolutionReason.POLICY_STORE_UNAVAILABLE_DENY)
    assert SENTINEL_TEXT not in caplog.text and "SELECT secret" not in caplog.text
    with pytest.raises(ActivePolicyLoadError) as info:
        load_active_rules(factory)
    assert SENTINEL_TEXT not in str(info.value) + repr(info.value) and info.value.__cause__ is None


def test_a_missing_policy_table_denies(service, path):
    with raw(path) as con:
        con.execute("DROP TABLE masking_policy_versions")
        con.execute("DROP TABLE masking_policies")
        con.commit()
    assert_deny(resolve(service, user("Analyst")), ResolutionReason.POLICY_STORE_UNAVAILABLE_DENY)


def test_the_session_is_always_rolled_back_and_closed(engine):
    events = []

    class FakeSession:
        def rollback(self):
            events.append("rollback")

        def close(self):
            events.append("close")

    monkey = pytest.MonkeyPatch()
    monkey.setattr(store, "query_policies", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    try:
        r = resolve(PolicyMaskingService(FakeSession, engine), user("Analyst"))
    finally:
        monkey.undo()
    assert_deny(r, ResolutionReason.POLICY_STORE_UNAVAILABLE_DENY)
    assert events == ["rollback", "close"]


def test_more_active_policies_than_the_limit_are_refused_not_truncated(factory, engine, policies):
    add(policies, name="one", role="Analyst", decision="DENY")
    add(policies, name="two", role="Support", decision="DENY")
    svc = PolicyMaskingService(factory, engine, max_policies=1)
    assert_deny(resolve(svc, user("Support")), ResolutionReason.POLICY_SET_INCOMPLETE_DENY)
    ok = resolve(PolicyMaskingService(factory, engine, max_policies=2), user("Support"))
    assert_deny(ok, ResolutionReason.POLICY_DECISION)  # exactly at the limit is fine


def test_a_count_that_disagrees_with_the_rows_is_retried_once_then_refused(factory, engine, policies, monkeypatch):
    add(policies, role="Analyst", decision="MASK")
    original, calls = store.query_policies, []

    def torn(session, filters, *, page, page_size):
        rows, total = original(session, filters, page=page, page_size=page_size)
        calls.append(1)
        return rows, total + 1

    monkeypatch.setattr(store, "query_policies", torn)
    assert_deny(resolve(PolicyMaskingService(factory, engine), user("Analyst")), ResolutionReason.POLICY_SET_INCOMPLETE_DENY)
    assert len(calls) == pi.LOAD_ATTEMPTS == 2


def test_a_transient_count_mismatch_is_recovered_by_the_retry(factory, engine, policies, monkeypatch):
    add(policies, role="Analyst", decision="MASK")
    original, calls = store.query_policies, []

    def flaky(session, filters, *, page, page_size):
        rows, total = original(session, filters, page=page, page_size=page_size)
        calls.append(1)
        return rows, total + (1 if len(calls) == 1 else 0)

    monkeypatch.setattr(store, "query_policies", flaky)
    assert resolve(PolicyMaskingService(factory, engine), user("Analyst")).is_mask
    assert len(calls) == 2


def test_duplicate_policy_ids_are_refused(factory, engine, policies, monkeypatch):
    add(policies, role="Analyst", decision="MASK")
    original = store.query_policies

    def doubled(session, filters, *, page, page_size):
        rows, total = original(session, filters, page=page, page_size=page_size)
        return rows + rows, total * 2

    monkeypatch.setattr(store, "query_policies", doubled)
    assert_deny(resolve(PolicyMaskingService(factory, engine), user("Analyst")), ResolutionReason.POLICY_SET_INVALID_DENY)


# ---- principal: missing / unknown / forged role ----------------------------------------------------------------------
class LookAlike:
    id, username, role = 1, "synthetic_user", "Admin"


@dataclasses.dataclass(frozen=True)
class SubUser(CurrentUser):
    pass


@pytest.mark.parametrize("principal", [
    None, "Admin", {"role": "Admin", "username": "x"}, LookAlike(), SubUser(1, "synthetic_user", "Admin"),
    CurrentUser(1, "synthetic_user", "Root"), CurrentUser(1, "synthetic_user", "admin"), CurrentUser(1, "synthetic_user", ""),
    CurrentUser(1, "synthetic_user", None), CurrentUser(1, "synthetic_user", "*"), CurrentUser(1, "synthetic_user", ["Admin"]),
    CurrentUser(1, "", "Admin"), CurrentUser(1, "   ", "Admin"), CurrentUser(1, None, "Admin"),
], ids=repr)
def test_a_missing_forged_or_unknown_principal_is_denied_without_touching_the_store(engine, policies, factory, principal):
    add(policies, role="Admin", decision="ALLOW")  # even an explicit ALLOW for Admin must not help
    add(policies, name="wild", role="*", decision="MASK")
    calls = []
    svc = PolicyMaskingService(lambda: calls.append(1) or factory(), engine)
    r = resolve(svc, principal)
    assert_deny(r, ResolutionReason.PRINCIPAL_INVALID_DENY)
    assert calls == [] and r.policy_decision is None and r.role is None


def test_the_role_is_never_taken_from_anywhere_but_the_principal(service, policies):
    add(policies, role="Admin", decision="ALLOW")
    assert_deny(resolve(service, user("Analyst")))  # the policy names Admin; an Analyst principal does not get it
    params = set(inspect.signature(PolicyMaskingService.resolve).parameters)
    assert not params & {"role", "username", "actor", "risk_score", "score", "user"}


# ---- risk restriction ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("policy_decision, floor, expected, strategy, tightened", [
    ("ALLOW", Restriction(Decision.ALLOW), Decision.ALLOW, None, False),
    ("ALLOW", Restriction(Decision.MASK), Decision.MASK, "FULL_MASK", True),
    ("ALLOW", Restriction(Decision.MASK, "HASH_MASK"), Decision.MASK, "HASH_MASK", True),
    ("ALLOW", Restriction(Decision.DENY), Decision.DENY, None, True),
    ("MASK", Restriction(Decision.ALLOW), Decision.MASK, "EMAIL_MASK", False),
    ("MASK", Restriction(Decision.MASK, "PARTIAL_MASK"), Decision.MASK, "EMAIL_MASK", False),  # weaker floor: no loosening
    ("MASK", Restriction(Decision.MASK), Decision.MASK, "FULL_MASK", True),  # stronger floor tightens the strategy
    ("MASK", Restriction(Decision.DENY), Decision.DENY, None, True),
    ("DENY", Restriction(Decision.ALLOW), Decision.DENY, None, False),
    ("DENY", Restriction(Decision.MASK), Decision.DENY, None, False),
    ("DENY", Restriction(Decision.DENY), Decision.DENY, None, False),
])
def test_a_risk_restriction_can_only_tighten_the_policy_decision(factory, engine, policies, policy_decision, floor,
                                                                expected, strategy, tightened):
    add(policies, role="Analyst", decision=policy_decision)
    spy = Spy(engine)
    r = resolve(PolicyMaskingService(factory, spy), user("Analyst"), risk=floor)
    assert r.decision.decision is expected and r.decision.strategy == strategy and r.tightened is tightened
    assert r.policy_decision.decision.value == policy_decision  # the evaluator's own answer is kept for audit
    assert (r.plan is not None) == (expected is Decision.MASK)
    assert r.plan is None or r.plan.strategy == strategy
    assert len(spy.calls) == (1 if expected is Decision.MASK else 0)


def test_a_risk_floor_cannot_loosen_a_default_deny(service):
    r = resolve(service, user("Admin"), risk=Restriction(Decision.ALLOW, reason_code="RISK_LOW"))
    assert_deny(r)
    assert r.decision.reason_code is ReasonCode.NO_POLICY_DENY


def test_a_risk_floor_tightens_a_non_sensitive_default_allow(service):
    non_sensitive = col("branch_name", detected="NONE", classification="NON_SENSITIVE")
    assert resolve(service, user("Support"), non_sensitive).is_allow
    r = resolve(service, user("Support"), non_sensitive, risk=Restriction(Decision.MASK, reason_code="RISK_ELEVATED"))
    assert r.is_mask and r.plan.strategy == "FULL_MASK" and r.risk_reason_code == "RISK_ELEVATED"
    assert r.restriction is RestrictionReason.TIGHTENED_TO_MASK
    assert_deny(resolve(service, user("Support"), non_sensitive, risk=Restriction(Decision.DENY)))


@pytest.mark.parametrize("policy_decision", ["ALLOW", "MASK"])
@pytest.mark.parametrize("risk", [
    None, "DENY", {"decision": "ALLOW"}, 7, Restriction("ALLOW"), Restriction(Decision.ALLOW, "FULL_MASK"),
    Restriction(Decision.MASK, "NOPE"), Restriction(Decision.MASK, "CUSTOM_MASK"), Restriction(Decision.DENY, "FULL_MASK"),
    Restriction(Decision.ALLOW, reason_code="lowercase bad"),
], ids=repr)
def test_a_missing_or_malformed_risk_restriction_fails_closed(service, policies, policy_decision, risk):
    add(policies, role="Analyst", decision=policy_decision)
    r = resolve(service, user("Analyst"), risk=risk)
    assert_deny(r, ResolutionReason.RISK_RESTRICTION_INVALID_DENY)
    assert r.restriction in (RestrictionReason.FLOOR_MISSING_DENY, RestrictionReason.FLOOR_INVALID_DENY)
    assert r.policy_decision.decision.value == policy_decision


def test_a_policy_deny_stays_a_plain_policy_deny_even_without_risk_input(service, policies):
    add(policies, role="Analyst", decision="DENY")
    r = resolve(service, user("Analyst"), risk=None)
    assert_deny(r, ResolutionReason.POLICY_DECISION)
    assert r.restriction is RestrictionReason.POLICY_ALREADY_DENY


def test_risk_is_a_required_argument_and_no_score_is_accepted(service):
    with pytest.raises(TypeError):
        service.resolve(user(), connection_name=CONN, schema_name="main", table_name="t", column_name="c",
                        detected_type=None, classification=None)
    with pytest.raises(TypeError):
        service.resolve(user(), connection_name=CONN, schema_name="main", table_name="t", column_name="c",
                        detected_type=None, classification=None, risk=NO_RISK, risk_score=0)


# ---- plans exist only for a final MASK ---------------------------------------------------------------------------
def test_only_a_final_mask_decision_ever_reaches_the_engine(factory, engine, policies):
    add(policies, name="mask", role="Analyst", decision="MASK", column_name="email")
    add(policies, name="allow", role="Support", decision="ALLOW")
    add(policies, name="deny", role="Admin", decision="DENY")
    spy = Spy(engine)
    svc = PolicyMaskingService(factory, spy)
    for who in ROLES:
        for floor in (Restriction(Decision.ALLOW), Restriction(Decision.MASK), Restriction(Decision.DENY), None):
            for column in (col(), col("branch_name", detected="NONE", classification="NON_SENSITIVE"),
                           col(classification=None)):
                before = len(spy.calls)
                r = resolve(svc, user(who), column, risk=floor)
                final_is_mask = r.decision.decision is Decision.MASK
                assert (r.plan is not None) == final_is_mask
                assert len(spy.calls) - before == (1 if final_is_mask else 0)  # DENY / ALLOW never reach the engine
    assert all(c[0].decision is Decision.MASK for c in spy.calls)


def test_a_resolution_cannot_be_built_with_an_inconsistent_plan(engine):
    plan = engine.plan("FULL_MASK")
    mask = PolicyDecision(Decision.MASK, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, strategy="FULL_MASK")
    deny = PolicyDecision(Decision.DENY, DecisionSource.POLICY, ReasonCode.POLICY_MATCH)
    allow = PolicyDecision(Decision.ALLOW, DecisionSource.POLICY, ReasonCode.POLICY_MATCH)
    other = PolicyDecision(Decision.MASK, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, strategy="PARTIAL_MASK")
    ok = ResolutionReason.POLICY_DECISION
    assert MaskingResolution(mask, plan, ok).is_mask
    for bad in ((deny, plan), (allow, plan), (mask, None), (other, plan)):
        with pytest.raises(ValueError):
            MaskingResolution(bad[0], bad[1], ok)
    with pytest.raises(ValueError):
        MaskingResolution("DENY", None, ok)  # not even a decision


# ---- HASH_MASK, CUSTOM_MASK, strategy/column fit, engine errors -------------------------------------------------------
def test_hash_mask_produces_a_keyed_plan_when_the_hmac_key_is_configured(service, policies):
    add(policies, role="Analyst", decision="MASK", strategy="HASH_MASK", strategy_params={"hex_length": 12})
    r = resolve(service, user("Analyst"))
    assert r.is_mask and r.plan.strategy == "HASH_MASK" and dict(r.plan.params)["hex_length"] == 12
    out = r.plan.apply("synthetic-value").value
    assert re.fullmatch(r"[0-9a-f]{12}", out) and SECRET not in repr(r) + repr(r.plan)


def test_hash_mask_without_an_hmac_key_is_denied(factory, policies):
    add(policies, role="Analyst", decision="MASK", strategy="HASH_MASK")
    r = resolve(PolicyMaskingService(factory, MaskingEngine()), user("Analyst"))
    assert_deny(r, ResolutionReason.MASKING_KEY_UNAVAILABLE_DENY)
    assert r.policy_decision.decision is Decision.MASK  # what the policy said is kept; the outcome is DENY
    assert r.tightened is True


def test_hash_mask_with_a_too_short_or_failing_key_provider_is_denied(factory, policies):
    add(policies, role="Analyst", decision="MASK", strategy="HASH_MASK")

    class Short:
        def get_key(self, label):
            raise MaskingKeyError()

    class Exploding:
        def get_key(self, label):
            raise RuntimeError(SECRET)

    for provider in (Short(), Exploding()):
        r = resolve(PolicyMaskingService(factory, MaskingEngine(provider)), user("Analyst"))
        assert_deny(r)
        assert SECRET not in repr(r) + str(r)


def test_a_hash_mask_risk_floor_needs_the_key_too(factory, policies):
    add(policies, role="Analyst", decision="ALLOW")
    r = resolve(PolicyMaskingService(factory, MaskingEngine()), user("Analyst"), risk=Restriction(Decision.MASK, "HASH_MASK"))
    assert_deny(r, ResolutionReason.MASKING_KEY_UNAVAILABLE_DENY)


def test_a_strategy_that_does_not_suit_the_columns_detected_type_is_denied(service, policies):
    add(policies, role="Analyst", decision="MASK", strategy="PARTIAL_MASK", detected_type=None)
    assert resolve(service, user("Analyst"), col("note", detected="PHONE", classification="PII_HIGH")).is_mask
    r = resolve(service, user("Analyst"), col("note", detected="FREE_TEXT", classification="PII_HIGH"))
    assert_deny(r, ResolutionReason.MASKING_PLAN_FAILED_DENY)


@pytest.mark.parametrize("error, reason", [
    (CustomMaskUnavailableError(), ResolutionReason.MASKING_PLAN_FAILED_DENY),
    (MaskingFailedError(), ResolutionReason.MASKING_PLAN_FAILED_DENY),
    (MaskingKeyError(), ResolutionReason.MASKING_KEY_UNAVAILABLE_DENY),
    (RuntimeError(SENTINEL_TEXT), ResolutionReason.INTERNAL_ERROR_DENY),
])
def test_masking_engine_errors_deny_and_are_not_echoed(factory, policies, error, reason, caplog):
    add(policies, role="Analyst", decision="MASK")

    class Broken:
        def plan_for_decision(self, decision, *, detected_type=None):
            raise error

    caplog.set_level(logging.DEBUG)
    r = resolve(PolicyMaskingService(factory, Broken()), user("Analyst", SENTINEL_USER))
    assert_deny(r, reason)
    assert SENTINEL_TEXT not in repr(r) + str(r) + caplog.text
    assert r.decision.policy_id == r.policy_decision.policy_id  # provenance survives


def test_a_plan_for_a_different_strategy_than_the_decision_is_refused(factory, policies, engine):
    add(policies, role="Analyst", decision="MASK", strategy="EMAIL_MASK")

    class Swapped:
        def plan_for_decision(self, decision, *, detected_type=None):
            return engine.plan("FULL_MASK")

    assert_deny(resolve(PolicyMaskingService(factory, Swapped()), user("Analyst")), ResolutionReason.MASKING_PLAN_FAILED_DENY)


# ---- resolve_many: one load, ordered, mixed outcomes -----------------------------------------------------------------
def test_resolve_many_loads_the_policies_once_for_any_number_of_columns(path, db_engine, factory, engine, policies):
    add(policies, role="Analyst", decision="MASK")
    log = StatementLog(db_engine)
    svc = PolicyMaskingService(factory, engine)
    resolve(svc, user("Analyst"))
    one = len(log.selects)
    log.statements.clear()
    columns = [col(f"c{i}") for i in range(60)]
    results = svc.resolve_many(user("Analyst"), columns, risk=NO_RISK)
    assert len(results) == 60 and all(r.is_mask for r in results)
    assert len(log.selects) == one == 2  # the count and the one SELECT - not one query per column


def test_resolve_many_keeps_the_order_and_mixes_outcomes(service, policies):
    add(policies, role="Analyst", decision="MASK", column_name="email")
    columns = [col("balance", detected="AMOUNT", classification="FINANCIAL_CONFIDENTIAL"),
               col("email"), col("branch_name", detected="NONE", classification="NON_SENSITIVE")]
    results = service.resolve_many(user("Analyst"), columns, risk=NO_RISK)
    assert [r.column.column_name for r in results] == ["balance", "email", "branch_name"]
    assert [r.decision.decision for r in results] == [Decision.DENY, Decision.MASK, Decision.ALLOW]
    assert [r.plan is not None for r in results] == [False, True, False]


def test_resolve_many_edge_cases_fail_closed(factory, engine, service):
    calls = []
    svc = PolicyMaskingService(lambda: calls.append(1) or factory(), engine)
    assert svc.resolve_many(user(), [], risk=NO_RISK) == () and calls == []
    assert_deny(svc.resolve_many(user(), "email", risk=NO_RISK)[0], ResolutionReason.INTERNAL_ERROR_DENY)
    assert_deny(svc.resolve_many(user(), 5, risk=NO_RISK)[0])
    mixed = svc.resolve_many(user(), [col(), "not a column", None], risk=NO_RISK)
    assert len(mixed) == 3
    assert all(m.is_deny for m in mixed[1:]) and all(m.column is None for m in mixed[1:])


def test_resolve_never_raises_on_hostile_input(service):
    for bad in (None, 5, object(), ["x"]):
        r = service.resolve(user(), connection_name=bad, schema_name=bad, table_name=bad, column_name=bad,
                            detected_type=bad, classification=bad, risk=NO_RISK)
        assert_deny(r)
    assert_deny(resolve(service, user(), ColumnContext("", "", "", "", "EMAIL", "PII_HIGH")))


def test_an_unexpected_error_anywhere_in_the_pipeline_is_a_deny(service, policies, monkeypatch):
    add(policies, role="Analyst", decision="ALLOW")
    monkeypatch.setattr(pi, "evaluate", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(SENTINEL_TEXT)))
    r = resolve(service, user("Analyst"))
    assert_deny(r, ResolutionReason.INTERNAL_ERROR_DENY)
    assert SENTINEL_TEXT not in repr(r)
    monkeypatch.undo()
    monkeypatch.setattr(pi, "most_restrictive", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(SENTINEL_TEXT)))
    assert_deny(resolve(service, user("Analyst")), ResolutionReason.INTERNAL_ERROR_DENY)
    monkeypatch.undo()
    monkeypatch.setattr(pi, "load_active_rules", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(SENTINEL_TEXT)))
    assert_deny(resolve(service, user("Analyst")), ResolutionReason.INTERNAL_ERROR_DENY)


# ---- read-only, no side effects ---------------------------------------------------------------------------------------
def test_resolving_is_read_only_and_never_reads_version_history(path, db_engine, factory, engine, policies, monkeypatch):
    add(policies, role="Analyst", decision="MASK")
    add(policies, name="x", role="Support", decision="DENY", active=False)
    before = sha256(path)
    log = StatementLog(db_engine)

    def no_commit(self, *a, **k):
        raise AssertionError("commit called")

    monkeypatch.setattr("sqlalchemy.orm.Session.commit", no_commit)
    svc = PolicyMaskingService(factory, engine)
    for role in ROLES:
        resolve(svc, user(role))
    svc.resolve_many(user("Analyst"), [col(), col("phone", detected="PHONE")], risk=NO_RISK)
    assert log.selects
    writes = ("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "VACUUM")
    assert not [s for s in log.statements if s.lstrip().upper().startswith(writes)]
    joined = " ".join(log.statements).lower()
    assert "masking_policies" in joined and "masking_policy_versions" not in joined
    assert all("is_active" in s.lower() for s in log.selects)  # the count and the rows are both filtered to active
    assert sha256(path) == before


def test_resolving_opens_only_the_metadata_database(settings, path, policies, engine, monkeypatch):
    add(policies, role="Analyst", decision="MASK")
    opened = []
    real_connect = sqlite3.dbapi2.connect  # the attribute SQLAlchemy's pysqlite dialect calls
    monkeypatch.setattr(sqlite3.dbapi2, "connect", lambda database, *a, **k: opened.append(str(database)) or real_connect(database, *a, **k))
    fresh = build_meta_engine(settings)  # a new engine, so a real connection is opened under the spy
    try:
        r = resolve(PolicyMaskingService(sessionmaker(bind=fresh), engine), user("Analyst"))
    finally:
        fresh.dispose()
    assert r.is_mask and opened and all(Path(p) == path for p in opened)


# ---- no leakage, immutability ----------------------------------------------------------------------------------------
def test_results_carry_no_names_secrets_or_user_data(service, policies, factory, caplog):
    add(policies, name=SENTINEL_NAME, role="Analyst", decision="MASK", justification=SENTINEL_NAME)
    add(policies, name="admin allow", role="Admin", decision="ALLOW", justification=SENTINEL_NAME)
    caplog.set_level(logging.DEBUG)
    results = [resolve(service, user(r, SENTINEL_USER)) for r in ROLES]
    results.append(resolve(service, user("Analyst", SENTINEL_USER), risk=None))
    for r in results:
        text = repr(r) + str(r) + repr(r.plan) + repr(r.decision) + repr(r.policy_decision) + repr(r.column)
        for sentinel in (SENTINEL_NAME, SENTINEL_USER, SECRET):
            assert sentinel not in text
    assert SENTINEL_USER not in caplog.text and SENTINEL_NAME not in caplog.text and SECRET not in caplog.text
    assert repr(service) == "PolicyMaskingService()"
    assert {f.name for f in dataclasses.fields(MaskingResolution)} == {
        "decision", "plan", "reason", "column", "role", "policy_decision", "restriction", "tightened", "risk_reason_code"}


def test_results_and_the_service_are_immutable(service, policies):
    add(policies, role="Analyst", decision="MASK", strategy_params={"mask_char": "#"})
    r = resolve(service, user("Analyst"))
    for name, value in (("plan", None), ("decision", None), ("reason", None), ("tightened", True)):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(r, name, value)
    with pytest.raises(TypeError):
        r.decision.strategy_params["mask_char"] = "*"
    with pytest.raises(TypeError):
        r.plan.params["mask_char"] = "*"
    with pytest.raises(AttributeError):
        r.plan.strategy = "FULL_MASK"
    with pytest.raises(AttributeError):
        service.anything = 1
    with pytest.raises(AttributeError):
        service._engine = None
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.column.column_name = "other"


def test_the_service_keeps_no_state_between_calls(service, policies):
    first = resolve(service, user("Analyst"))
    add(policies, role="Analyst", decision="MASK")
    second = resolve(service, user("Analyst"))
    assert_deny(first)
    assert second.is_mask
    assert first.decision.decision is Decision.DENY  # the earlier result is a snapshot and does not change


# ---- static guarantees -----------------------------------------------------------------------------------------------
def _code(path: Path) -> str:
    code = re.sub(r'"""[\s\S]*?"""', "", path.read_text(encoding="utf-8"))
    return "\n".join(line.split("#")[0] for line in code.splitlines())


def test_the_integration_module_only_imports_the_layers_it_integrates():
    allowed = {"app.core.security", "app.services.masking", "app.services.policy.evaluator",
               "app.services.policy.restrict", "app.services.policy.serialization", "app.services.policy.service",
               "app.services.policy.store", "app.services.policy.types"}
    text = MODULE_PATH.read_text(encoding="utf-8")
    for module, names in re.findall(r"^\s*(?:from|import)\s+(app[\w.]*)(?:\s+import\s+([\w, ]+))?", text, re.MULTILINE):
        if module == "app.services.policy":  # ``from app.services.policy import store`` - and nothing else from the package
            assert names.strip() == "store"
            continue
        assert any(module == a or module.startswith(a + ".") for a in allowed), module
    for module in re.findall(r"^\s*(?:from|import)\s+(sqlalchemy[\w.]*)", text, re.MULTILINE):
        assert module == "sqlalchemy.orm"  # only the Session type; no engine, no statements, no exception handling on it


def test_the_integration_module_has_no_io_write_or_target_database_code():
    code = _code(MODULE_PATH)
    forbidden = [r"\bprint\(", r"\bsqlite3\b", r"\bpsycopg", r"\bsocket\b", r"\bsubprocess\b", r"\burllib\b", r"\brequests\b",
                 r"\bhttpx\b", r"\bopen\(", r"\bos\.environ\b", r"\bgetenv\b", r"\brandom\b", r"\bsecrets\b", r"\btime\.",
                 r"\bdatetime\b", r"\bpickle\b", r"\bjson\b", r"\.commit\(", r"\.add\(", r"\.add_all\(", r"\.execute\(",
                 r"\.flush\(", r"\.delete\(", r"\.merge\(", r"\bbegin_write\b", r"\binsert_policy\b", r"\bcompare_and_swap\b",
                 r"\binsert_version\b", r"\bquery_versions\b", r"\bget_version\b", r"\.apply\(", r"\.mask\(", r"\bmask_decision\b",
                 r"\bget_settings\b", r"\bhmac_secret\b", r"\.env\b", r"\bFastAPI\b", r"\bAPIRouter\b"]
    for pattern in forbidden:
        assert not re.search(pattern, code), pattern
    assert code.count("logger.") == 1  # the one fixed-text warning for a policy-load failure


def test_the_pure_engine_files_do_not_know_about_the_integration_module():
    for p in masking_pkg.__path__:
        for path in Path(p).glob("*.py"):
            if path.name != "policy_integration.py":
                assert "policy_integration" not in path.read_text(encoding="utf-8"), path.name
    assert not hasattr(masking_pkg, "PolicyMaskingService")  # importing the engine does not pull in the metadata store


def test_the_integration_reuses_the_existing_phase_4a_functions_rather_than_copies():
    from app.services.policy import evaluator, restrict, serialization
    assert pi.evaluate is evaluator.evaluate and pi.most_restrictive is restrict.most_restrictive
    assert pi.policy_to_view is serialization.policy_to_view and pi.store is store
    assert pi.KNOWN_ROLES is evaluator.KNOWN_ROLES and pi.CurrentUser is CurrentUser
    assert pi.MaskingEngine is MaskingEngine
