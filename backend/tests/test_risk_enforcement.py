"""Phase 4C.3 - adaptive risk-based enforcement of ``POST /api/query/execute``.

Risk events are seeded as persisted ``risk_events`` rows (exactly what Phase 4C.1 stores) so the user's CURRENT
assessment is computed by the REAL 4C.2 engine from them; everything else is the real pipeline (authentication, RBAC,
policy/masking, audit writer) over disposable databases with synthetic data. Nothing here touches a live database.
"""

from __future__ import annotations

import dataclasses
import logging
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

import app.services.risk.enforcement as enforcement_module
from app.core.security import CurrentUser
from app.services.audit.query_audit import QueryAuditEvent, validate_event
from app.services.policy.restrict import Restriction
from app.services.policy.types import Decision
from app.services.risk.enforcement import (
    AssessmentFailure,
    EnforcementAction,
    RiskEnforcementError,
    RiskEnforcer,
    combine_floors,
    reason_code_for,
    service_assessor,
)
from app.services.risk.scoring import RiskAssessment
from app.services.risk.scoring_policy import DEFAULT_RISK_POLICY, RiskLevel, RiskSignal
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged, target_engine  # noqa: F401
from tests.test_query_api import (  # noqa: F401  (fixtures and helpers)
    ADMIN,
    ALL_RAW,
    ANALYST,
    PARAM_SENTINEL,
    SQL_SENTINEL,
    SUPPORT,
    StubService,
    app_client,
    assert_error,
    assert_no_raw,
    audit_rows,
    auth,
    client,
    env,
    override_runtime,
    run,
    set_floor,
)
from tests.test_risk_assessment_api import seed, uid
from tests.test_risk_events_api import risk_rows

SELECT_ALL = "SELECT customer_id, full_name, email FROM customers"  # (no ORDER BY: a masked column cannot be sorted on)
DENIED_SQL = "SELECT customer_id, aadhaar_no FROM customers"  # AADHAAR is DENY for the Analyst in the fixtures
ROLES = [ADMIN, SUPPORT, ANALYST]


def make_level(env, user: str, level: str) -> int:
    """Persist real events that make ``user`` score MEDIUM (30) or HIGH (75) under the default policy. 'LOW' = none."""
    if level == "MEDIUM":
        seed(env, user, "BULK_DATA_REQUEST")
        return 30
    if level == "HIGH":
        seed(env, user, "BULK_DATA_REQUEST")
        seed(env, user, "SENSITIVE_DATA_ACCESS")
        for minutes in (30, 20, 10):
            seed(env, user, "QUERY_DENIED", minutes)
        return 75
    return 0


def api_audit(env):
    """Audit rows written by the query API (the seeded fixtures rows have no request id)."""
    return [r for r in audit_rows(env) if r["request_id"] is not None]


def event_count(env) -> int:
    return len(risk_rows(env))


def never_runs():
    stub = StubService(lambda *a: pytest.fail("the target database pipeline must not run"))
    return stub


@pytest.fixture(autouse=True)
def _reset_event_counters():
    from app.services.risk.event_store import RiskEventWriter
    from app.services.audit import QueryAuditWriter

    RiskEventWriter.reset_failure_count()
    QueryAuditWriter.reset_failure_count()


# ---------------------------------------------------------------------------------------------------------------
# LOW
# ---------------------------------------------------------------------------------------------------------------
def test_a_low_risk_user_runs_a_permitted_query_with_the_existing_masking(client, env):
    r = run(client, env, "SELECT customer_id, email FROM customers ORDER BY customer_id", user=ANALYST)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["masked_column_count"] == 1 and body["masked_column_positions"] == [1]  # the policy's EMAIL mask only
    assert not any(email in r.text for email in __import__("tests.qe_fixtures", fromlist=["EMAILS"]).EMAILS)
    row = api_audit(env)[0]
    assert (row["outcome"], row["risk_floor"], row["risk_reason_code"]) == ("success", "ALLOW", "SERVER_FLOOR")


def test_low_risk_keeps_rbac_and_default_deny(client, env):
    denied = run(client, env, DENIED_SQL, user=ANALYST)
    assert_error(denied, 403, "sql_policy_denied", with_execution_id=True)
    assert client.get("/api/risk/users", headers=auth(env, ANALYST)).status_code == 403  # RBAC elsewhere unchanged
    assert_no_raw(denied.text)


@pytest.mark.parametrize("user", ROLES)
def test_low_risk_changes_nothing_for_any_role(client, env, user):
    r = run(client, env, "SELECT customer_id FROM customers", user=user)
    assert r.status_code == 200 and "RISK_" not in str(api_audit(env)[0]["risk_reason_code"])


# ---------------------------------------------------------------------------------------------------------------
# MEDIUM
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("user", ROLES)
def test_a_medium_risk_user_gets_full_mask_and_every_role_is_treated_alike(client, env, user):
    """Admin included: there is no Admin bypass. Even columns the policies would return as-is come back FULL_MASKed."""
    assert make_level(env, user, "MEDIUM") == 30
    low_equivalent = "SELECT customer_id, city FROM customers"  # nothing sensitive: unmasked at LOW for every role
    r = run(client, env, low_equivalent, user=user)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["masked_column_count"] == 2 and body["masked_column_positions"] == [0, 1]
    assert "Pune" not in r.text and "Delhi" not in r.text
    row = api_audit(env)[0]
    assert (row["outcome"], row["risk_floor"], row["risk_reason_code"]) == ("success", "MASK", "RISK_MEDIUM_S30")


@pytest.mark.parametrize("user", [SUPPORT, ANALYST])
def test_sensitive_values_are_fully_masked_at_medium_whatever_the_policy_allows(client, env, user):
    make_level(env, user, "MEDIUM")
    r = run(client, env, SELECT_ALL, user=user)
    assert r.status_code == 200, r.text
    assert r.json()["masked_column_count"] == 3 and r.json()["masked_column_positions"] == [0, 1, 2]
    assert_no_raw(r.text)  # no raw names, e-mails or Aadhaar numbers, even for Support whose policy allows names


def test_medium_is_strictly_tighter_than_low_for_the_same_user_and_query(client, env):
    low = run(client, env, SELECT_ALL, user=SUPPORT).json()
    make_level(env, SUPPORT, "MEDIUM")
    medium = run(client, env, SELECT_ALL, user=SUPPORT).json()
    assert medium["masked_column_count"] > low["masked_column_count"]
    assert set(medium["masked_column_positions"]) >= set(low["masked_column_positions"])
    assert medium["rows"] != low["rows"]


def test_a_medium_risk_user_still_cannot_read_denied_columns(client, env):
    make_level(env, ANALYST, "MEDIUM")
    r = run(client, env, DENIED_SQL, user=ANALYST)
    assert_error(r, 403, "sql_policy_denied", with_execution_id=True)  # a risk floor never turns a DENY into anything
    assert_no_raw(r.text)


def test_a_medium_risk_floor_never_loosens_a_stricter_configured_floor(client, env, monkeypatch):
    set_floor(monkeypatch, "DENY", reason="INCIDENT_LOCKDOWN")
    make_level(env, ANALYST, "MEDIUM")
    r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    assert_error(r, 403, "sql_policy_denied")
    row = api_audit(env)[0]
    assert (row["risk_floor"], row["risk_reason_code"]) == ("DENY", "INCIDENT_LOCKDOWN")


def test_medium_combined_with_a_configured_mask_floor_keeps_the_stronger_one(client, env, monkeypatch):
    set_floor(monkeypatch, "MASK", strategy="FULL_MASK", reason="SERVER_FLOOR")
    make_level(env, SUPPORT, "MEDIUM")
    r = run(client, env, SELECT_ALL, user=SUPPORT)
    assert r.status_code == 200 and r.json()["masked_column_count"] == 3
    assert api_audit(env)[0]["risk_reason_code"] == "RISK_MEDIUM_S30"
    assert_no_raw(r.text)


def test_medium_risk_executions_create_exactly_one_event_each_and_no_enforcement_events(client, env):
    make_level(env, ANALYST, "MEDIUM")
    before = event_count(env)
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200
    rows = risk_rows(env)
    assert len(rows) == before + 1 and rows[-1]["event_type"] == "QUERY_SUCCESS"
    assert len({r["event_id"] for r in rows}) == len(rows)  # no duplicates


# ---------------------------------------------------------------------------------------------------------------
# HIGH
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("user", ROLES)
def test_a_high_risk_user_is_blocked_before_the_pipeline_runs_for_every_role_including_admin(app_client, env, user):
    app, client = app_client
    stub = never_runs()
    override_runtime(app, env, service=stub)
    assert make_level(env, user, "HIGH") == 75
    r = run(client, env, "SELECT customer_id FROM customers", user=user)
    err = assert_error(r, 403, "high_risk_blocked", with_execution_id=True)
    assert "temporarily blocked" in err["message"].lower() and "not run" in err["message"].lower()
    assert stub.calls == 0  # the pipeline that opens the target database was never called
    assert "rows" not in r.json() and "columns" not in r.json()


def test_the_block_is_audited_safely_with_correlation_ids(app_client, env):
    app, client = app_client
    override_runtime(app, env, service=never_runs())
    make_level(env, ANALYST, "HIGH")
    sql = f"SELECT {SQL_SENTINEL} FROM customers WHERE city = '{PARAM_SENTINEL}'"
    r = run(client, env, sql, user=ANALYST, params=[PARAM_SENTINEL])
    err = assert_error(r, 403, "high_risk_blocked", with_execution_id=True)
    (row,) = api_audit(env)
    assert row["execution_id"] == err["details"]["execution_id"] and row["request_id"] == err["request_id"]
    assert (row["outcome"], row["error_code"]) == ("failure", "HIGH_RISK_BLOCKED")
    assert (row["risk_floor"], row["risk_reason_code"]) == ("DENY", "RISK_HIGH_S75")
    assert (row["row_count"], row["column_count"], row["masked_count"]) == (None, None, None)
    assert row["connection_name"] == CONN and row["actor_username"] == ANALYST and row["actor_role"] == "Analyst"
    assert SQL_SENTINEL not in str(row) and PARAM_SENTINEL not in str(row)  # no SQL, no parameters in the audit row
    assert SQL_SENTINEL not in r.text and PARAM_SENTINEL not in r.text


def test_the_audit_log_api_shows_the_block_without_sql(client, env):
    make_level(env, ANALYST, "HIGH")
    run(client, env, f"SELECT {SQL_SENTINEL} FROM customers", user=ANALYST)
    listing = client.get("/api/audit-logs", headers=auth(env, ADMIN))
    assert listing.status_code == 200
    blocked = [i for i in listing.json()["items"] if i["error_code"] == "HIGH_RISK_BLOCKED"]
    assert len(blocked) == 1 and blocked[0]["risk_floor"] == "DENY" and blocked[0]["risk_reason_code"] == "RISK_HIGH_S75"
    assert SQL_SENTINEL not in listing.text


def test_a_blocked_request_is_refused_before_sql_analysis_so_even_invalid_sql_gets_the_block(client, env):
    make_level(env, ANALYST, "HIGH")
    for sql in ("this is not sql", "DELETE FROM customers", DENIED_SQL, "SELECT 1; DROP TABLE customers"):
        assert_error(run(client, env, sql, user=ANALYST), 403, "high_risk_blocked", with_execution_id=True)


def test_blocked_attempts_create_no_risk_events_so_the_score_cannot_snowball(client, env):
    make_level(env, ANALYST, "HIGH")
    before = event_count(env)
    for _ in range(6):
        assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 403
    assert event_count(env) == before  # no recursion, no duplicates
    assert client.get("/api/risk/me", headers=auth(env, ANALYST)).json()["risk_score"] == 75
    assert len(api_audit(env)) == 6  # but every attempt is audited


def test_one_users_high_risk_does_not_affect_anyone_else(client, env):
    make_level(env, ANALYST, "HIGH")
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 403
    assert run(client, env, "SELECT customer_id FROM customers", user=SUPPORT).status_code == 200
    assert run(client, env, "SELECT customer_id FROM customers", user=ADMIN).status_code == 200


def test_the_risk_endpoints_and_authentication_are_not_blocked_by_a_high_score(client, env):
    make_level(env, ANALYST, "HIGH")
    me = client.get("/api/risk/me", headers=auth(env, ANALYST))
    assert me.status_code == 200 and me.json()["risk_level"] == "HIGH"
    assert client.get("/api/auth/me", headers=auth(env, ANALYST)).status_code == 200


def test_the_score_is_recomputed_on_every_request_never_cached(client, env):
    sql = "SELECT customer_id FROM customers"
    assert run(client, env, sql, user=ANALYST).status_code == 200  # LOW
    make_level(env, ANALYST, "MEDIUM")
    medium = run(client, env, "SELECT customer_id, email FROM customers", user=ANALYST)
    assert medium.status_code == 200 and medium.json()["masked_column_count"] == 2  # MEDIUM: everything fully masked
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    for minutes in (30, 20, 10):
        seed(env, ANALYST, "QUERY_DENIED", minutes)
    assert_error(run(client, env, sql, user=ANALYST), 403, "high_risk_blocked", with_execution_id=True)  # HIGH, next request


def test_old_events_age_out_of_the_window_so_a_block_is_never_permanent(client, env):
    for minutes in (25 * 60, 25 * 60 + 5):  # older than the 24 hour window
        seed(env, ANALYST, "BULK_DATA_REQUEST", minutes)
        seed(env, ANALYST, "SENSITIVE_DATA_ACCESS", minutes)
    for minutes in (26 * 60, 26 * 60 + 5, 26 * 60 + 10):
        seed(env, ANALYST, "QUERY_DENIED", minutes)
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200


def test_the_thresholds_are_the_documented_ones_and_the_weights_were_not_touched():
    p = DEFAULT_RISK_POLICY
    assert {s.value: w for s, w in p.weights.items()} == {
        "BULK_DATA_REQUEST": 30, "SENSITIVE_DATA_ACCESS": 25, "REPEATED_QUERY_DENIED": 20,
        "UNUSUAL_ACCESS_PATTERN": 15, "UNUSUAL_ACCESS_TIME": 10,
    }
    assert (p.medium_min, p.high_min, p.version) == (30, 60, "risk-policy-v1")
    assert [p.level_for(s).value for s in (0, 29, 30, 59, 60, 100)] == ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH"]


def test_boundaries_29_is_low_30_is_medium_59_is_medium_60_is_high_through_the_api(client, env):
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")  # 25: LOW
    r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    assert r.status_code == 200 and r.json()["masked_column_count"] == 0
    seed(env, ANALYST, "BULK_DATA_REQUEST")  # 55: MEDIUM
    r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    assert r.status_code == 200 and r.json()["masked_column_count"] == 1
    for minutes in (30, 20, 10):  # +20 = 75: HIGH
        seed(env, ANALYST, "QUERY_DENIED", minutes)
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 403


# ---------------------------------------------------------------------------------------------------------------
# client input can never influence enforcement
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("field,value", [
    ("risk_score", 0), ("risk_level", "LOW"), ("role", "Admin"), ("user_id", 1), ("username", ADMIN), ("risk", "LOW"),
    ("enforcement", "ALLOW"), ("bypass_risk", True),
])
def test_no_client_field_can_name_a_score_level_role_or_user(client, env, field, value):
    make_level(env, ANALYST, "HIGH")
    r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST, extra={field: value})
    assert r.status_code == 422  # strict request model: unknown fields are refused, nothing is read from them


def test_headers_and_query_parameters_cannot_change_the_decision(client, env):
    make_level(env, ANALYST, "HIGH")
    headers = {**auth(env, ANALYST), "X-Risk-Score": "0", "X-Risk-Level": "LOW", "X-User-Role": "Admin", "X-User-Id": "1",
               "X-Forwarded-User": ADMIN}
    r = client.post("/api/query/execute?risk_score=0&role=Admin&user_id=1&username=" + ADMIN,
                    json={"connection_name": CONN, "sql": "SELECT customer_id FROM customers"}, headers=headers)
    assert_error(r, 403, "high_risk_blocked", with_execution_id=True)


def test_the_decision_uses_the_token_identity_not_a_lookalike_username(client, env):
    make_level(env, ANALYST, "HIGH")
    seed(env, SUPPORT, "QUERY_SUCCESS", snapshot_name=ANALYST)  # another user's event wearing the Analyst's name
    assert run(client, env, "SELECT customer_id FROM customers", user=SUPPORT).status_code == 200
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 403


# ---------------------------------------------------------------------------------------------------------------
# failing closed
# ---------------------------------------------------------------------------------------------------------------
def enforcer_returning(value):
    return RiskEnforcer(lambda user: value)


def enforcer_raising(exc):
    def assessor(user):
        raise exc

    return RiskEnforcer(assessor)


def real_assessment(env, factory, user=ANALYST):
    return service_assessor(factory)(CurrentUser(uid(env, user), user, "Analyst"))


def test_an_assessor_that_raises_refuses_the_query_and_leaks_nothing(app_client, env, caplog):
    app, client = app_client
    stub = never_runs()
    override_runtime(app, env, service=stub, enforcer=enforcer_raising(RuntimeError(f"db at 10.9.9.9 {ALL_RAW[0]}")))
    caplog.set_level(logging.DEBUG)
    r = run(client, env, f"SELECT {SQL_SENTINEL} FROM customers", user=ANALYST)
    err = assert_error(r, 503, "risk_assessment_unavailable", with_execution_id=True)
    assert "10.9.9.9" not in r.text and ALL_RAW[0] not in r.text and "RuntimeError" not in r.text
    assert stub.calls == 0
    (row,) = api_audit(env)
    assert (row["error_code"], row["risk_floor"], row["risk_reason_code"]) == (
        "RISK_ASSESSMENT_UNAVAILABLE", "DENY", "RISK_UNAVAILABLE")
    assert row["execution_id"] == err["details"]["execution_id"]
    for leaked in ("10.9.9.9", ALL_RAW[0], SQL_SENTINEL):
        assert leaked not in caplog.text


@pytest.mark.parametrize("kind", ["none", "wrong_type", "score_high", "score_negative", "score_bool", "score_str",
                                  "score_float", "level_mismatch", "level_str", "other_user", "wrong_version"])
def test_missing_or_invalid_assessments_fail_closed(app_client, env, factory, kind):
    app, client = app_client
    good = real_assessment(env, factory)
    bad = {
        "none": None,
        "wrong_type": {"score": 0, "level": "LOW"},
        "score_high": dataclasses.replace(good, score=101),
        "score_negative": dataclasses.replace(good, score=-1),
        "score_bool": dataclasses.replace(good, score=False),
        "score_str": dataclasses.replace(good, score="0"),
        "score_float": dataclasses.replace(good, score=0.0),
        "level_mismatch": dataclasses.replace(good, score=75, level=RiskLevel.LOW),  # 75 is HIGH, not LOW
        "level_str": dataclasses.replace(good, level="LOW"),
        "other_user": dataclasses.replace(good, actor_id=good.actor_id + 1),
        "wrong_version": dataclasses.replace(good, policy_version="risk-policy-v999"),
    }[kind]
    stub = never_runs()
    override_runtime(app, env, service=stub, enforcer=enforcer_returning(bad))
    r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    assert_error(r, 503, "risk_assessment_invalid", with_execution_id=True)
    assert stub.calls == 0
    (row,) = api_audit(env)
    assert row["error_code"] == "RISK_ASSESSMENT_INVALID" and row["risk_floor"] == "DENY"


def test_a_valid_assessment_object_is_accepted_by_the_same_path(app_client, env, factory):
    app, client = app_client
    override_runtime(app, env, enforcer=enforcer_returning(real_assessment(env, factory)))
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200


def test_a_runtime_without_an_enforcer_refuses_queries(app_client, env):
    app, client = app_client
    stub = never_runs()
    override_runtime(app, env, service=stub, enforcer=None)
    assert_error(run(client, env, "SELECT customer_id FROM customers", user=ANALYST), 503,
                 "risk_assessment_unavailable", with_execution_id=True)
    assert stub.calls == 0


def test_an_unreadable_event_store_fails_closed_for_every_role(client, env, caplog):
    con = sqlite3.connect(env.meta_db_path)
    con.execute("DROP TABLE risk_events")  # e.g. a metadata database that was never upgraded to schema v5
    con.commit()
    con.close()
    caplog.set_level(logging.DEBUG)
    for user in ROLES:
        r = run(client, env, f"SELECT {SQL_SENTINEL} FROM customers", user=user)
        assert_error(r, 503, "risk_assessment_unavailable", with_execution_id=True)
        assert "risk_events" not in r.text and "no such table" not in r.text
    assert "no such table" not in caplog.text and SQL_SENTINEL not in caplog.text
    assert [r["error_code"] for r in api_audit(env)] == ["RISK_ASSESSMENT_UNAVAILABLE"] * 3


def test_the_scoring_engine_raising_fails_closed(client, env, monkeypatch):
    import app.services.risk.assessment_service as svc

    monkeypatch.setattr(svc, "compute_assessment", lambda *a, **k: (_ for _ in ()).throw(ValueError("boom")))
    assert_error(run(client, env, "SELECT customer_id FROM customers", user=ADMIN), 503,
                 "risk_assessment_unavailable", with_execution_id=True)


def test_an_unexpected_exception_type_from_the_enforcer_is_treated_as_invalid(app_client, env):
    app, client = app_client

    class Broken:
        def decide(self, user):
            raise KeyError("x")

    override_runtime(app, env, service=never_runs(), enforcer=Broken())
    assert_error(run(client, env, "SELECT 1", user=ANALYST), 503, "risk_assessment_invalid", with_execution_id=True)


def test_the_error_bodies_are_the_standard_envelope_without_internals(app_client, env, factory):
    app, client = app_client
    make_level(env, ANALYST, "HIGH")
    blocked = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    override_runtime(app, env, enforcer=enforcer_raising(RuntimeError("secret")))
    unavailable = run(client, env, "SELECT customer_id FROM customers", user=SUPPORT)
    for r in (blocked, unavailable):
        body = r.json()
        assert set(body) == {"error"} and set(body["error"]) == {"code", "message", "request_id", "details"}
        assert set(body["error"]["details"]) == {"execution_id"}
        text = r.text.lower()
        for word in ("traceback", "exception", "sqlalchemy", "score", "risk_events", "secret", "policy_version"):
            assert word not in text, word
        # The score itself must not leak. It is matched as a whole number: the random hex request / execution ids can
        # contain "75" by chance (a flaky substring check before Phase 4C.5).
        assert not re.search(r"(?<![0-9a-z])75(?![0-9a-z])", text)


# ---------------------------------------------------------------------------------------------------------------
# logging, concurrency, structure
# ---------------------------------------------------------------------------------------------------------------
def test_enforcement_logs_the_decision_but_never_sql_parameters_values_or_tokens(client, env, caplog):
    caplog.set_level(logging.DEBUG)
    make_level(env, SUPPORT, "MEDIUM")
    make_level(env, ANALYST, "HIGH")
    sql = f"SELECT customer_id, full_name FROM customers WHERE city = :p -- {SQL_SENTINEL}"
    run(client, env, sql, user=SUPPORT, params={"p": PARAM_SENTINEL})
    run(client, env, sql, user=ANALYST, params={"p": PARAM_SENTINEL})
    run(client, env, "SELECT customer_id FROM customers", user=ADMIN)
    text = caplog.text
    assert "Risk enforcement:" in text and "level=HIGH score=75" in text and "action=BLOCK executed=false" in text
    assert "level=MEDIUM score=30" in text and "action=FULL_MASK_FLOOR" in text and "policy_version=risk-policy-v1" in text
    for forbidden in (SQL_SENTINEL, PARAM_SENTINEL, "Bearer ", auth(env, ANALYST)["Authorization"].split()[1], *ALL_RAW):
        assert forbidden not in text, forbidden


def test_a_high_risk_user_firing_parallel_requests_never_reaches_the_pipeline(app_client, env):
    app, client = app_client
    stub = never_runs()
    override_runtime(app, env, service=stub)
    make_level(env, ANALYST, "HIGH")
    barrier = threading.Barrier(8)

    def go(_):
        barrier.wait(timeout=10)
        return run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code

    with ThreadPoolExecutor(8) as pool:
        statuses = list(pool.map(go, range(8)))
    assert set(statuses) <= {403, 429} and 403 in statuses  # blocked (or turned away as busy), never executed
    assert stub.calls == 0


def test_the_assessment_is_taken_inside_the_per_user_concurrency_slot_after_authentication():
    import inspect

    import app.api.query as q

    source = inspect.getsource(q.execute_query) + inspect.getsource(q._execute)
    assert source.index("limiter.slot(user.id)") < source.index("_enforcement(runtime, user)")
    assert source.index("_enforcement(runtime, user)") < source.index("runtime.service.run(")
    assert source.index("high_risk_blocked") < source.index("runtime.service.run(")


def test_the_enforcement_module_scores_nothing_and_collects_nothing():
    import inspect

    source = inspect.getsource(enforcement_module)
    for forbidden in ("compute_assessment", "risk_events", "RiskEventWriter", "RiskEventCollector", "record_query",
                      "execute(", "text(", "SELECT "):
        assert forbidden not in source, forbidden
    assert "RiskAssessmentService" in source  # it reuses the existing engine instead of duplicating it


# ---------------------------------------------------------------------------------------------------------------
# unit level: the decision mapping and the floor combination
# ---------------------------------------------------------------------------------------------------------------
USER = CurrentUser(7, "someone", "Analyst")


def fake_assessment(score: int, level: RiskLevel, actor_id: int = 7) -> RiskAssessment:
    from datetime import datetime, timezone

    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    return RiskAssessment(
        actor_id=actor_id, username="someone", score=score, level=level, window_start=now, window_end=now,
        total_eligible_events=0, unique_event_count=0, signals=(), contributing_event_ids=(), reasons=(),
        policy_version="risk-policy-v1", calculated_at=now,
    )


@pytest.mark.parametrize("score,level,action,floor", [
    (0, RiskLevel.LOW, EnforcementAction.ALLOW, Decision.ALLOW),
    (29, RiskLevel.LOW, EnforcementAction.ALLOW, Decision.ALLOW),
    (30, RiskLevel.MEDIUM, EnforcementAction.FULL_MASK_FLOOR, Decision.MASK),
    (59, RiskLevel.MEDIUM, EnforcementAction.FULL_MASK_FLOOR, Decision.MASK),
    (60, RiskLevel.HIGH, EnforcementAction.BLOCK, Decision.DENY),
    (100, RiskLevel.HIGH, EnforcementAction.BLOCK, Decision.DENY),
])
def test_the_level_to_action_mapping(score, level, action, floor):
    d = RiskEnforcer(lambda u: fake_assessment(score, level)).decide(USER)
    assert (d.action, d.floor.decision, d.level, d.score, d.policy_version) == (action, floor, level, score, "risk-policy-v1")
    assert d.blocked is (action is EnforcementAction.BLOCK)
    if floor is Decision.MASK:
        assert d.floor.strategy == "FULL_MASK"  # never a weaker or raw strategy
    assert d.reason_code == reason_code_for(level, score) and len(d.reason_code) <= 40


def test_audit_reason_codes_are_accepted_by_the_audit_vocabulary():
    for score in (0, 30, 100):
        level = DEFAULT_RISK_POLICY.level_for(score)
        event = QueryAuditEvent(execution_id="0" * 16, actor=USER, success=False, duration_ms=1,
                                error_code="HIGH_RISK_BLOCKED", risk_floor="DENY", risk_reason_code=reason_code_for(level, score))
        validate_event(event)  # raises on an invalid event


def test_enforcer_errors_carry_only_a_fixed_kind():
    err = None
    try:
        RiskEnforcer(lambda u: (_ for _ in ()).throw(RuntimeError("secret detail"))).decide(USER)
    except RiskEnforcementError as e:
        err = e
    assert err is not None and err.kind is AssessmentFailure.UNAVAILABLE and "secret" not in str(err)
    assert err.__cause__ is None and err.__suppress_context__


@pytest.mark.parametrize("configured,adaptive,expected", [
    (Restriction(Decision.ALLOW), Restriction(Decision.ALLOW), Decision.ALLOW),
    (Restriction(Decision.ALLOW), Restriction(Decision.MASK, strategy="FULL_MASK"), Decision.MASK),
    (Restriction(Decision.MASK, strategy="FULL_MASK"), Restriction(Decision.ALLOW), Decision.MASK),
    (Restriction(Decision.DENY), Restriction(Decision.MASK, strategy="FULL_MASK"), Decision.DENY),
    (Restriction(Decision.MASK, strategy="FULL_MASK"), Restriction(Decision.DENY), Decision.DENY),
    (Restriction(Decision.DENY), Restriction(Decision.DENY), Decision.DENY),
])
def test_floors_are_only_ever_combined_towards_the_stricter(configured, adaptive, expected):
    for label in (True, False):
        assert combine_floors(configured, adaptive, label_with_adaptive=label).decision is expected


def test_a_weaker_adaptive_floor_never_replaces_a_stronger_configured_strategy():
    from app.services.policy.strategies import REGISTRY

    names = [n for n in ("FULL_MASK", "HASH", "PARTIAL_MASK", "EMAIL_MASK") if _usable(REGISTRY, n)]
    strongest = max(names, key=REGISTRY.protection_rank)
    combined = combine_floors(Restriction(Decision.MASK, strategy=strongest, reason_code="SERVER_FLOOR"),
                              Restriction(Decision.MASK, strategy="FULL_MASK", reason_code="RISK_MEDIUM_S30"),
                              label_with_adaptive=True)
    assert REGISTRY.protection_rank(combined.strategy) >= REGISTRY.protection_rank("FULL_MASK")
    assert REGISTRY.protection_rank(combined.strategy) >= REGISTRY.protection_rank(strongest)


def _usable(registry, name) -> bool:
    try:
        registry.validate_params(name, {})
        return True
    except Exception:  # noqa: BLE001
        return False


def test_signal_catalogue_is_unchanged_by_this_phase():
    assert {s.value for s in RiskSignal} == {
        "BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS", "REPEATED_QUERY_DENIED", "UNUSUAL_ACCESS_PATTERN",
        "UNUSUAL_ACCESS_TIME",
    }
