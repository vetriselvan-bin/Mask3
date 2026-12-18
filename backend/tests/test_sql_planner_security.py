"""Phase 4B.3 - SQL lineage + the Phase 4B.2 policy service = a trusted masking plan (or a refusal).

Synthetic schema and data-free metadata only. Policies live in a disposable schema-v3 metadata database under
pytest's tmp_path; the real ``data/maskx_meta.db``, the banking databases and ``.env`` are never involved.
"""

from __future__ import annotations

import dataclasses
import inspect
import logging
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

import app.services.sqlanalysis.planner as planner_module
from app.core.database import build_meta_engine
from app.core.security import CurrentUser
from app.services.masking import MaskingEngine, StaticHmacKeyProvider
from app.services.masking.policy_integration import PolicyMaskingService
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.policy.restrict import Restriction
from app.services.policy.service import PolicyService
from app.services.policy.types import Decision
from app.services.sqlanalysis import (
    MaskingExecutionPlan,
    OutputKind,
    QueryAnalysisError,
    QueryDeniedError,
    QueryErrorCode,
    QueryMaskingPlanner,
    SqlMaskingAnalyzer,
    StaticCatalog,
    analyze_query,
)
from app.services.sqlanalysis.errors import DeniedReason
from tests.policy_meta_helpers import fingerprint, insert, make_settings, raw
from tests.sql_fixtures import CONN, col, pg_catalog, sqlite_catalog

E = QueryErrorCode
SECRET = "SENTINEL-HMAC-synthetic-secret-0123456789-abcdef"
SENTINEL = "SENTINEL_LITERAL_4B3"
ACTOR = "admin_anita"
REASON = "Reviewed with the data owner"
JUSTIFICATION = "Approved by the data protection officer"
NO_RISK = Restriction(Decision.ALLOW)
SQL = sqlite_catalog()
PG = pg_catalog()


# ---- environment ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def settings(monkeypatch, tmp_path):
    s = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(s)
    with raw(s.meta_db_path) as con:
        insert(con, "db_connections", dict(name=CONN, db_type="sqlite", sqlite_path="Dataset/x/synthetic.db"))
        con.commit()
    return s


@pytest.fixture
def factory(settings):
    engine = build_meta_engine(settings)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def policies(factory) -> PolicyService:
    return PolicyService(factory, hmac_configured=lambda: True)


@pytest.fixture
def engine() -> MaskingEngine:
    return MaskingEngine(StaticHmacKeyProvider(SECRET))


_n = 0


def add(policies: PolicyService, *, role, detected, decision="MASK", strategy=None, **extra):
    global _n
    _n += 1
    d = dict(name=f"synthetic policy {_n}", role=role, decision=decision, connection_name=CONN, detected_type=detected)
    if decision == "MASK":
        d["strategy"] = strategy
    if decision == "ALLOW":
        d["justification"] = JUSTIFICATION
    d.update(extra)
    view = policies.create_policy(d, actor=ACTOR)
    policies.activate_policy(view.id, actor=ACTOR, expected_version=view.version, change_reason=REASON)


@pytest.fixture
def rules(policies):
    """Analyst: EMAIL masked, AADHAAR denied, PERSON_NAME fully masked, BANK_BALANCE partially masked.
    Support: EMAIL hashed, AADHAAR partially masked, PERSON_NAME and BANK_BALANCE allowed. Admin: nothing."""
    add(policies, role="Analyst", detected="EMAIL", strategy="EMAIL_MASK")
    add(policies, role="Analyst", detected="AADHAAR", decision="DENY")
    add(policies, role="Analyst", detected="PERSON_NAME", strategy="FULL_MASK")
    add(policies, role="Analyst", detected="BANK_BALANCE", strategy="PARTIAL_MASK")
    add(policies, role="Support", detected="EMAIL", strategy="HASH_MASK")
    add(policies, role="Support", detected="AADHAAR", strategy="PARTIAL_MASK")
    add(policies, role="Support", detected="PERSON_NAME", decision="ALLOW")
    add(policies, role="Support", detected="BANK_BALANCE", decision="ALLOW")


@pytest.fixture
def service(factory, engine, rules) -> PolicyMaskingService:
    return PolicyMaskingService(factory, engine)


@pytest.fixture
def planner(service, engine) -> QueryMaskingPlanner:
    return QueryMaskingPlanner(service, engine)


@pytest.fixture
def analyzer(planner) -> SqlMaskingAnalyzer:
    return SqlMaskingAnalyzer(planner)


def user(role="Analyst") -> CurrentUser:
    return CurrentUser(id=1, username="synthetic_user", role=role)


def make(analyzer, sql, who="Analyst", *, risk=NO_RISK, catalog=SQL) -> MaskingExecutionPlan:
    return analyzer.plan(sql, catalog, user(who), risk=risk)


def refusal(analyzer, sql, who="Analyst", *, risk=NO_RISK, catalog=SQL, code=E.SQL_POLICY_DENIED, principal=None
            ) -> QueryAnalysisError:
    """``who`` is a role name for a genuine ``CurrentUser``; ``principal`` passes any object through as is."""
    with pytest.raises(QueryAnalysisError) as info:
        analyzer.plan(sql, catalog, principal if principal is not None else user(who), risk=risk)
    assert info.value.error_code is code
    return info.value


def strategies(plan: MaskingExecutionPlan):
    return [o.plan.strategy if o.plan else None for o in plan.outputs]


# ---- direct outputs: policy decisions, plans ------------------------------------------------------------------------
def test_direct_outputs_take_the_policy_service_decision_and_plan(analyzer):
    plan = make(analyzer, "SELECT email, full_name, customer_id, city FROM customers", who="Analyst")
    assert [o.decision for o in plan.outputs] == [Decision.MASK, Decision.MASK, Decision.ALLOW, Decision.ALLOW]
    assert strategies(plan) == ["EMAIL_MASK", "FULL_MASK", None, None]
    assert plan.masked_positions == (0, 1)


def test_a_different_role_gets_its_own_plan(analyzer):
    plan = make(analyzer, "SELECT email, aadhaar_no, full_name FROM customers", who="Support")
    assert strategies(plan) == ["HASH_MASK", "PARTIAL_MASK", None]
    assert [o.decision for o in plan.outputs] == [Decision.MASK, Decision.MASK, Decision.ALLOW]


def test_every_output_has_a_transform_with_its_source_decisions(analyzer):
    plan = make(analyzer, "SELECT c.email AS who, c.city FROM customers c", who="Support")
    first = plan.outputs[0]
    assert first.name == "who" and first.kind is OutputKind.DIRECT and not first.escalated
    assert [(s.column.column_name, s.decision, s.strategy) for s in first.sources] == [("email", Decision.MASK, "HASH_MASK")]
    assert plan.outputs[1].sources[0].decision is Decision.ALLOW


def test_the_plan_runs_the_analysed_text_with_declared_parameters(analyzer):
    plan = make(analyzer, "SELECT city FROM customers WHERE city = :c LIMIT :n", who="Support")
    assert plan.sql == analyze_query("SELECT city FROM customers WHERE city = :c LIMIT :n", SQL).query.canonical_sql
    assert ":c" in plan.sql and ":n" in plan.sql
    assert plan.parameters.names == ("c", "n") and plan.dialect == "sqlite" and plan.connection_name == CONN
    pos = make(analyzer, "SELECT city FROM customers WHERE city = ? AND branch_code = ?", who="Support")
    assert pos.parameters.positional_count == 2 and pos.sql.count("?") == 2


def test_parameters_are_never_interpolated_or_converted_into_literals(analyzer):
    plan = make(analyzer, f"SELECT city FROM customers WHERE city = :c AND branch_code = :b", who="Support")
    assert "'" not in plan.sql and SENTINEL not in plan.sql
    pg = make(analyzer, "SELECT city FROM customers WHERE city = %(c)s", who="Support", catalog=PG)
    assert "%(c)s" in pg.sql and "'" not in pg.sql


# ---- sensitivity survives renames, subqueries, CTEs, expressions -------------------------------------------------------
DENIED_FOR_ANALYST = [
    "SELECT c.aadhaar_no AS identity FROM customers c",
    "SELECT s.i FROM (SELECT aadhaar_no AS i FROM customers) s",
    "SELECT y.j FROM (SELECT x.i AS j FROM (SELECT aadhaar_no AS i FROM customers) x) y",
    "WITH x AS (SELECT aadhaar_no AS i FROM customers) SELECT i FROM x",
    "WITH x AS (SELECT aadhaar_no AS i FROM customers), y AS (SELECT i AS j FROM x) SELECT j AS city FROM y",
    "SELECT UPPER(aadhaar_no) FROM customers",
    "SELECT city || aadhaar_no FROM customers",
    "SELECT MAX(aadhaar_no) FROM customers",
    "SELECT CASE WHEN city = 'x' THEN aadhaar_no ELSE 'n' END FROM customers",
    "SELECT COALESCE(aadhaar_no, city) FROM customers",
    "SELECT (SELECT MAX(aadhaar_no) FROM customers) FROM accounts",
    "SELECT aadhaar_no AS x FROM customers ORDER BY x",
    "SELECT aadhaar_no AS city FROM customers",
    "SELECT * FROM customers",
    "SELECT c.* FROM customers c",
    "SELECT * FROM (SELECT * FROM customers) s",
    "WITH x AS (SELECT * FROM customers) SELECT * FROM x",
    "SELECT a.balance, c.* FROM accounts a JOIN customers c ON a.customer_id = c.customer_id",
    # a denied column used only to filter / join / group / order is an oracle
    "SELECT city FROM customers WHERE aadhaar_no = ?",
    "SELECT city FROM customers WHERE aadhaar_no LIKE '1%'",
    "SELECT city FROM customers ORDER BY aadhaar_no",
    "SELECT city FROM customers GROUP BY city, aadhaar_no",
    "SELECT city FROM customers GROUP BY city HAVING MAX(aadhaar_no) > 'a'",
    "SELECT b.branch_name FROM customers c JOIN branches b ON c.aadhaar_no = b.branch_code",
    "SELECT city FROM customers WHERE customer_id IN (SELECT customer_id FROM customers WHERE aadhaar_no = ?)",
    "SELECT city FROM customers c WHERE EXISTS (SELECT 1 FROM customers d WHERE d.aadhaar_no = c.aadhaar_no)",
]


@pytest.mark.parametrize("sql", DENIED_FOR_ANALYST)
def test_a_denied_column_denies_the_whole_query_however_it_is_reached(analyzer, sql):
    err = refusal(analyzer, sql, "Analyst")
    assert isinstance(err, QueryDeniedError) and err.denied
    assert all(d.reason in (DeniedReason.POLICY_DENY, DeniedReason.PREDICATE_NOT_ALLOWED) for d in err.denied)


def test_the_same_denials_apply_in_postgresql(analyzer):
    for sql in (
        'SELECT c.aadhaar_no AS identity FROM public.customers c',
        "SELECT * FROM customers",
        "SELECT CAST(aadhaar_no AS TEXT) FROM customers",
        'SELECT "CardNo" FROM "Cards"',  # CARD_NUMBER: no policy for any role -> default DENY
    ):
        refusal(analyzer, sql, "Analyst", catalog=PG)


def test_masking_survives_aliases_subqueries_and_ctes(analyzer):
    for sql in (
        "SELECT email AS e FROM customers",
        "SELECT s.e FROM (SELECT email AS e FROM customers) s",
        "WITH x AS (SELECT email AS e FROM customers) SELECT e AS shown FROM x",
        "WITH x(p) AS (SELECT email FROM customers) SELECT p FROM x",
    ):
        plan = make(analyzer, sql, "Analyst")
        assert plan.outputs[0].kind is OutputKind.DIRECT and strategies(plan) == ["EMAIL_MASK"], sql


def test_wildcard_with_sensitive_columns_masks_every_one_for_a_role_that_may_see_them(analyzer):
    plan = make(analyzer, "SELECT * FROM customers", "Support")
    assert [o.name for o in plan.outputs] == ["customer_id", "full_name", "email", "aadhaar_no", "branch_code", "city"]
    assert [o.decision for o in plan.outputs] == [
        Decision.ALLOW, Decision.ALLOW, Decision.MASK, Decision.MASK, Decision.ALLOW, Decision.ALLOW
    ]
    assert strategies(plan) == [None, None, "HASH_MASK", "PARTIAL_MASK", None, None]
    assert "*" not in plan.sql  # no unexpanded wildcard plan, ever
    assert plan.sql.count('customers."') == 6


def test_wildcard_plan_lists_columns_explicitly_in_database_order(analyzer):
    plan = make(analyzer, "SELECT c.*, a.balance FROM customers c JOIN accounts a ON a.customer_id = c.customer_id", "Support")
    assert [o.name for o in plan.outputs][-1] == "balance" and len(plan.outputs) == 7
    assert 'c."aadhaar_no"' in plan.sql and plan.masked_positions == (2, 3)


def test_a_cte_wildcard_that_is_not_projected_does_not_deny_a_query_that_never_selects_the_column(analyzer):
    plan = make(analyzer, "WITH x AS (SELECT * FROM customers) SELECT city FROM x", "Analyst")
    assert [o.decision for o in plan.outputs] == [Decision.ALLOW]


# ---- derived expressions: strictest protection ---------------------------------------------------------------------
def test_sensitive_mixed_with_non_sensitive_is_masked_with_full_mask(analyzer):
    plan = make(analyzer, "SELECT email || city AS x FROM customers", "Support")
    out = plan.outputs[0]
    assert out.kind is OutputKind.DERIVED and out.decision is Decision.MASK and out.plan.strategy == "FULL_MASK"
    assert out.escalated and {s.column.column_name for s in out.sources} == {"email", "city"}


def test_a_partial_strategy_is_never_applied_to_a_transformed_value(analyzer):
    # SUBSTR(aadhaar, 1, 4) under "keep last 4" would show the FIRST four digits: the value is fully masked instead
    plan = make(analyzer, "SELECT SUBSTR(aadhaar_no, 1, 4), LOWER(email) FROM customers", "Support")
    assert strategies(plan) == ["FULL_MASK", "FULL_MASK"] and all(o.escalated for o in plan.outputs)


def test_strictest_source_wins_in_a_derived_output(analyzer):
    plan = make(analyzer, "SELECT email || full_name FROM customers", "Analyst")
    assert strategies(plan) == ["FULL_MASK"]
    assert make(analyzer, "SELECT MAX(email) FROM customers", "Analyst").outputs[0].plan.strategy == "FULL_MASK"


def test_derived_output_over_allowed_columns_is_raw(analyzer):
    plan = make(analyzer, "SELECT UPPER(city), COUNT(*), 1, branch_code || city FROM customers", "Analyst")
    assert [o.decision for o in plan.outputs] == [Decision.ALLOW] * 4 and plan.masked_positions == ()


def test_a_derived_output_with_one_denied_source_denies_the_query(analyzer):
    err = refusal(analyzer, "SELECT email || aadhaar_no FROM customers", "Analyst")
    assert [d.position for d in err.denied] == [0]


# ---- one denied column among several; no partial results -------------------------------------------------------------
def test_one_denied_output_denies_everything_and_names_only_its_position(analyzer):
    err = refusal(analyzer, "SELECT city, email, aadhaar_no, full_name FROM customers", "Analyst")
    assert [(d.position, d.reason) for d in err.denied] == [(2, DeniedReason.POLICY_DENY)]


def test_denial_returns_no_plan_and_the_error_has_no_data(analyzer):
    with pytest.raises(QueryDeniedError) as info:
        analyzer.plan("SELECT city, aadhaar_no FROM customers", SQL, user("Analyst"), risk=NO_RISK)
    text = " ".join([str(info.value), repr(info.value), repr(info.value.denied)])
    assert "aadhaar" not in text.lower() and "customers" not in text.lower() and info.value.status_code == 403


def test_admin_has_no_bypass(analyzer):
    assert make(analyzer, "SELECT city, customer_id FROM customers", "Admin").masked_positions == ()
    for sql in ("SELECT email FROM customers", "SELECT * FROM customers", "SELECT aadhaar_no AS x FROM customers"):
        refusal(analyzer, sql, "Admin")


def test_an_explicit_allow_policy_is_the_only_way_to_raw_access(analyzer, policies):
    refusal(analyzer, "SELECT email FROM customers", "Admin")
    add(policies, role="Admin", detected="EMAIL", decision="ALLOW")
    plan = make(analyzer, "SELECT email FROM customers", "Admin")
    assert plan.outputs[0].decision is Decision.ALLOW and plan.masked_positions == ()


# ---- predicates -----------------------------------------------------------------------------------------------------------
def test_masked_column_in_a_predicate_is_refused_by_default(analyzer):
    err = refusal(analyzer, "SELECT city FROM customers WHERE email = ?", "Support")
    assert [(d.position, d.reason) for d in err.denied] == [(None, DeniedReason.PREDICATE_NOT_ALLOWED)]


def test_masked_predicates_can_be_allowed_explicitly_but_a_denied_one_never(service, engine, analyzer):
    relaxed = SqlMaskingAnalyzer(QueryMaskingPlanner(service, engine, allow_masked_predicates=True))
    plan = make(relaxed, "SELECT city FROM customers WHERE email = ?", "Support")
    assert plan.masked_positions == () and plan.referenced[0].column.column_name == "email"
    refusal(relaxed, "SELECT city FROM customers WHERE aadhaar_no = ?", "Analyst")
    refusal(relaxed, "SELECT city FROM customers ORDER BY aadhaar_no", "Analyst")


def test_allowed_columns_in_predicates_and_joins_are_fine(analyzer):
    plan = make(analyzer, "SELECT a.account_type FROM customers c JOIN accounts a ON a.customer_id = c.customer_id "
                          "WHERE c.city = :city ORDER BY c.branch_code", "Analyst")
    assert plan.masked_positions == () and {r.column.column_name for r in plan.referenced} >= {"customer_id", "city"}


# ---- fail closed: metadata, principal, risk, store, plan ------------------------------------------------------------------
@pytest.mark.parametrize("who", ["Admin", "Support", "Analyst"])
def test_missing_scanner_metadata_is_denied_for_every_role(analyzer, who):
    refusal(analyzer, "SELECT body FROM audit_notes", who)
    refusal(analyzer, "SELECT note_id FROM audit_notes", who)
    refusal(analyzer, "SELECT * FROM audit_notes", who)


@pytest.mark.parametrize("classification", ["TOP_SECRET", "", "pii_high", "UNAVAILABLE", " NON_SENSITIVE"])
def test_invalid_or_unavailable_classification_is_denied_when_no_policy_applies(analyzer, classification):
    # the existing 4A behaviour: no policy applies -> the default depends on the classification state, and an
    # unrecognised / unavailable one is a DENY for every role (a column is never assumed NON_SENSITIVE)
    cat = StaticCatalog(CONN, "sqlite", "main", {"main": {"customers": [
        col("customer_id"), col("city", "NONE", classification), col("branch_code", None, classification)
    ]}})
    for who in ("Admin", "Support", "Analyst"):
        refusal(analyzer, "SELECT city FROM customers", who, catalog=cat)
        refusal(analyzer, "SELECT branch_code FROM customers", who, catalog=cat)
        refusal(analyzer, "SELECT * FROM customers", who, catalog=cat)


def test_nothing_is_ever_assumed_non_sensitive(analyzer):
    cat = StaticCatalog(CONN, "sqlite", "main", {"main": {"t": [col("x", None, None)]}})  # no labels at all
    for who in ("Admin", "Support", "Analyst"):
        refusal(analyzer, "SELECT x FROM t", who, catalog=cat)


@pytest.mark.parametrize("principal", [
    None, "Admin", {"role": "Admin"}, 7, object(),
    CurrentUser(1, "someone", "Root"), CurrentUser(1, "someone", "admin"), CurrentUser(1, "someone", ""),
    CurrentUser(1, "", "Admin"), CurrentUser(1, "   ", "Analyst"),
])
def test_unauthenticated_or_unknown_principal_is_denied(analyzer, principal):
    for sql in ("SELECT city FROM customers", "SELECT email FROM customers"):
        with pytest.raises(QueryAnalysisError) as info:
            analyzer.plan(sql, SQL, principal, risk=NO_RISK)
        assert info.value.error_code is E.SQL_POLICY_DENIED


def test_look_alike_principal_types_are_refused(analyzer):
    @dataclasses.dataclass
    class Fake:
        id: int = 1
        username: str = "u"
        role: str = "Admin"

    class Sub(CurrentUser):
        pass

    refusal(analyzer, "SELECT city FROM customers", principal=Fake())
    refusal(analyzer, "SELECT city FROM customers", principal=Sub(1, "u", "Admin"))


@pytest.mark.parametrize("risk", [None, "ALLOW", {"decision": "ALLOW"}, 7, object(), Restriction(Decision.DENY),
                                  Restriction(Decision.ALLOW, "FULL_MASK"), Restriction(Decision.MASK, "NOPE"),
                                  Restriction(Decision.MASK, "CUSTOM_MASK")])
def test_missing_malformed_or_denying_risk_restriction_denies(analyzer, risk):
    refusal(analyzer, "SELECT city FROM customers", "Support", risk=risk)


def test_risk_can_only_tighten(analyzer):
    plan = make(analyzer, "SELECT city, email FROM customers", "Support", risk=Restriction(Decision.MASK, "FULL_MASK", "RISK_ELEVATED"))
    assert strategies(plan) == ["FULL_MASK", "FULL_MASK"]  # even the non-sensitive column is masked; email: stricter floor
    weaker = make(analyzer, "SELECT email FROM customers", "Analyst", risk=Restriction(Decision.MASK, "PARTIAL_MASK"))
    assert strategies(weaker) == ["EMAIL_MASK"]  # a weaker floor never loosens the policy


def test_the_role_and_risk_come_only_from_the_server_arguments(analyzer):
    # nothing in the SQL text can change either: these are just (denied) text
    refusal(analyzer, "SELECT email, aadhaar_no FROM customers WHERE role = 'Admin' AND risk = 0", "Analyst", code=E.SQL_UNKNOWN_COLUMN)
    plan = make(analyzer, "SELECT email FROM customers WHERE city = 'Admin'", "Analyst")
    assert strategies(plan) == ["EMAIL_MASK"]


def test_policy_store_failure_denies_without_leaking_driver_text(factory, engine, planner, caplog):
    def broken():
        raise sqlite3.OperationalError(f"{SENTINEL} SELECT secret FROM somewhere")

    failing = SqlMaskingAnalyzer(QueryMaskingPlanner(PolicyMaskingService(broken, engine), engine))
    caplog.set_level(logging.DEBUG)
    err = refusal(failing, "SELECT city FROM customers", "Support")
    assert SENTINEL not in str(err) + repr(err) + caplog.text and err.__cause__ is None


def test_hash_mask_without_a_key_cannot_be_planned_and_is_denied(factory, engine, rules):
    keyless = MaskingEngine()
    analyzer = SqlMaskingAnalyzer(QueryMaskingPlanner(PolicyMaskingService(factory, keyless), keyless))
    refusal(analyzer, "SELECT email FROM customers", "Support")  # Support's EMAIL policy is HASH_MASK
    assert strategies(make(analyzer, "SELECT email FROM customers", "Analyst")) == ["EMAIL_MASK"]


def test_failure_to_build_the_escalated_plan_is_a_masking_plan_error(service):
    class Broken:
        def plan_for_decision(self, *args, **kwargs):
            raise RuntimeError(f"{SENTINEL} boom")

    broken = SqlMaskingAnalyzer(QueryMaskingPlanner(service, Broken()))
    err = refusal(broken, "SELECT email || city FROM customers", "Support", code=E.SQL_MASKING_PLAN_FAILED)
    assert SENTINEL not in str(err) and err.status_code == 500
    assert strategies(make(broken, "SELECT email FROM customers", "Support")) == ["HASH_MASK"]  # direct: service plan


class _FakeService:
    def __init__(self, result):
        self.result, self.calls = result, 0

    def resolve_many(self, principal, columns, *, risk):
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result(columns) if callable(self.result) else self.result


@pytest.mark.parametrize("result", [
    RuntimeError("SENTINEL"), (), None, "nope", lambda cols: tuple(object() for _ in cols), lambda cols: [],
    lambda cols: ("x",) * (len(cols) + 1),
])
def test_an_unusable_policy_service_answer_is_a_masking_plan_failure(engine, result):
    fake = _FakeService(result)
    analyzer = SqlMaskingAnalyzer(QueryMaskingPlanner(fake, engine))  # type: ignore[arg-type]
    err = refusal(analyzer, "SELECT email FROM customers", "Analyst", code=E.SQL_MASKING_PLAN_FAILED)
    assert "SENTINEL" not in str(err) and fake.calls == 1


# ---- policy service usage ---------------------------------------------------------------------------------------------------
class _Spy:
    def __init__(self, real):
        self.real, self.batches = real, []

    def resolve_many(self, principal, columns, *, risk):
        self.batches.append((principal, list(columns), risk))
        return self.real.resolve_many(principal, columns, risk=risk)


def test_one_policy_call_per_query_covering_every_real_column_with_trusted_labels(service, engine):
    spy = _Spy(service)
    analyzer = SqlMaskingAnalyzer(QueryMaskingPlanner(spy, engine))  # type: ignore[arg-type]
    who = user("Support")
    analyzer.plan("SELECT c.email, a.balance FROM customers c JOIN accounts a ON a.customer_id = c.customer_id "
                  "WHERE c.city = ?", SQL, who, risk=NO_RISK)
    assert len(spy.batches) == 1
    principal, columns, risk = spy.batches[0]
    assert principal is who and risk is NO_RISK
    by_name = {(c.table_name, c.column_name): c for c in columns}
    assert set(by_name) == {("customers", "email"), ("accounts", "balance"), ("accounts", "customer_id"),
                            ("customers", "customer_id"), ("customers", "city")}
    email = by_name[("customers", "email")]
    assert (email.connection_name, email.schema_name, email.detected_type, email.classification) == (
        CONN, "main", "EMAIL", "PII_HIGH")


def test_a_query_without_real_columns_needs_no_policy_call(engine):
    fake = _FakeService(RuntimeError("never called"))
    analyzer = SqlMaskingAnalyzer(QueryMaskingPlanner(fake, engine))  # type: ignore[arg-type]
    plan = analyzer.plan("SELECT 1, COUNT(*) FROM customers", SQL, user("Analyst"), risk=None)
    assert fake.calls == 0 and plan.masked_positions == ()


def test_the_planner_adds_no_policy_logic_of_its_own():
    source = inspect.getsource(planner_module)
    for forbidden in ("KNOWN_ROLES", "evaluate(", '"Admin"', "'Admin'", '"Support"', '"Analyst"', "role ==", ".role"):
        assert forbidden not in source, forbidden
    assert "most_restrictive" in source and "resolve_many" in source


# ---- plan object -----------------------------------------------------------------------------------------------------------
def test_the_plan_can_only_be_created_by_the_planner(analyzer):
    plan = make(analyzer, "SELECT city FROM customers", "Support")
    with pytest.raises(TypeError):
        MaskingExecutionPlan(plan.connection_name, plan.dialect, plan.sql, plan.fingerprint, plan.parameters, plan.outputs)
    with pytest.raises(TypeError):
        MaskingExecutionPlan(plan.connection_name, plan.dialect, plan.sql, plan.fingerprint, plan.parameters, plan.outputs,
                             (), object())  # a forged token


def test_the_plan_is_immutable_and_its_sql_matches_its_fingerprint(analyzer):
    plan = make(analyzer, "SELECT city FROM customers", "Support")
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.sql = "SELECT * FROM customers"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.outputs[0].plan = None  # type: ignore[misc]
    assert isinstance(plan.outputs, tuple)
    with pytest.raises(AttributeError):
        analyzer._planner = None  # type: ignore[misc]
    with pytest.raises(AttributeError):
        analyzer._planner._service = None  # type: ignore[misc]


def test_plan_and_errors_carry_no_sql_literals_secrets_or_values(analyzer, caplog):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("sqlglot").setLevel(logging.DEBUG)
    sql = f"SELECT email, city FROM customers WHERE city = '{SENTINEL}'"
    plan = make(analyzer, sql, "Support")
    shown = repr(plan) + str(plan) + repr(plan.outputs) + repr(plan.referenced) + repr(plan.parameters)
    assert SENTINEL not in shown and SECRET not in shown and SECRET not in repr(plan.outputs[0].plan.params)
    for bad in (f"SELECT aadhaar_no FROM customers WHERE city = '{SENTINEL}'", f"DELETE FROM customers WHERE city = '{SENTINEL}'",
                f"SELECT nope FROM customers WHERE city = '{SENTINEL}'"):
        with pytest.raises(QueryAnalysisError) as info:
            analyzer.plan(bad, SQL, user("Analyst"), risk=NO_RISK)
        assert SENTINEL not in str(info.value) + repr(info.value) and info.value.__context__ is None
    assert SENTINEL not in caplog.text and SECRET not in caplog.text
    assert [r for r in caplog.records if SENTINEL in r.getMessage()] == []


def test_a_statement_that_is_not_a_select_never_reaches_the_policy_layer(service, engine):
    fake = _FakeService(RuntimeError("never called"))
    analyzer = SqlMaskingAnalyzer(QueryMaskingPlanner(fake, engine))  # type: ignore[arg-type]
    for sql in ("DELETE FROM customers", "SELECT 1; SELECT 2", "UPDATE customers SET city = 'x'", "DROP TABLE customers"):
        with pytest.raises(QueryAnalysisError) as info:
            analyzer.plan(sql, SQL, user("Admin"), risk=NO_RISK)
        assert info.value.error_code is E.SQL_STATEMENT_NOT_ALLOWED
    assert fake.calls == 0


def test_a_non_analysis_object_is_refused_by_the_planner(planner):
    with pytest.raises(QueryAnalysisError) as info:
        planner.plan(user("Admin"), object(), risk=NO_RISK)  # type: ignore[arg-type]
    assert info.value.error_code is E.SQL_MASKING_PLAN_FAILED


def test_planning_never_writes_to_the_metadata_database(analyzer, settings):
    before = fingerprint(Path(settings.meta_db_path))
    make(analyzer, "SELECT email, city FROM customers", "Support")
    refusal(analyzer, "SELECT aadhaar_no FROM customers", "Analyst")
    assert fingerprint(Path(settings.meta_db_path)) == before
