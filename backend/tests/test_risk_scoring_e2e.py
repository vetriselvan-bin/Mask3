"""Phase 4C.2 - end to end: real query executions (Phase 4C.1 collects the events) -> real scoring through ``/api/risk``.

Nothing is seeded: every event below was produced by the real query API. The risk score is checked to be informational
only - it never changes what a query returns, what is masked, or what a role may do.
"""

from __future__ import annotations

import pytest

from app.services.risk.event_store import RiskEventWriter
from app.services.audit import QueryAuditWriter
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged, target_engine  # noqa: F401
from tests.test_query_api import (  # noqa: F401  (fixtures and helpers)
    ADMIN,
    ANALYST,
    SUPPORT,
    app_client,
    audit_rows,
    auth,
    client,
    env,
    run,
)
from tests.test_risk_events_api import risk_rows, set_threshold


@pytest.fixture(autouse=True)
def _reset_counters():
    RiskEventWriter.reset_failure_count()
    QueryAuditWriter.reset_failure_count()


def me(client, env, user):
    r = client.get("/api/risk/me", headers=auth(env, user))
    assert r.status_code == 200, r.text
    return r.json()


def test_a_fresh_system_scores_everyone_zero_low(client, env):
    for user in (ADMIN, SUPPORT, ANALYST):
        body = me(client, env, user)
        assert (body["risk_score"], body["risk_level"]) == (0, "LOW")


def test_real_executions_drive_the_score_and_only_for_the_executing_user(client, env, monkeypatch):
    set_threshold(monkeypatch, 4)
    assert run(client, env, "SELECT customer_id, city FROM customers", user=ANALYST).status_code == 200  # 4 rows: bulk
    assert (me(client, env, ANALYST)["risk_score"], me(client, env, ANALYST)["risk_level"]) == (30, "MEDIUM")
    assert run(client, env, "SELECT email FROM customers LIMIT 2", user=ANALYST).status_code == 200  # masked sensitive
    body = me(client, env, ANALYST)
    assert (body["risk_score"], body["risk_level"]) == (55, "MEDIUM")
    assert body["triggered_signals"] == ["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS"]
    assert me(client, env, SUPPORT)["risk_score"] == 0 and me(client, env, ADMIN)["risk_score"] == 0


def test_a_single_policy_denial_is_not_repeated_but_three_in_the_window_are(client, env):
    denied = "SELECT customer_id, aadhaar_no FROM customers"  # AADHAAR is DENY for the Analyst
    for expected in (0, 0, 20):
        assert run(client, env, denied, user=ANALYST).status_code == 403
        assert me(client, env, ANALYST)["risk_score"] == expected
    assert len(risk_rows(env)) == 3


def test_the_score_can_reach_high_and_the_admin_view_explains_it(client, env, monkeypatch):
    set_threshold(monkeypatch, 4)
    run(client, env, "SELECT customer_id, email FROM customers", user=ANALYST)  # bulk + masked sensitive: 55
    for _ in range(3):
        run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)  # +20 repeated denial
    mine = me(client, env, ANALYST)
    assert (mine["risk_score"], mine["risk_level"]) == (75, "HIGH")
    uid = mine["user_id"]
    r = client.get(f"/api/risk/users/{uid}", headers=auth(env, ADMIN))
    assert r.status_code == 200
    body = r.json()
    assert body["risk_score"] == 75 and len(body["contributing_event_ids"]) == 5
    stored = {e["event_id"] for e in risk_rows(env)}
    assert set(body["contributing_event_ids"]) <= stored  # every id traces to a persisted event
    listing = client.get("/api/risk/users", headers=auth(env, ADMIN), params={"risk_level": "HIGH"}).json()
    assert [i["username"] for i in listing["items"]] == [ANALYST]


def test_a_high_score_changes_no_permission_other_than_blocking_sql_execution(client, env, monkeypatch):
    """Phase 4C.3 changed this on purpose (4C.2 had no enforcement): HIGH now blocks query execution. Everything else
    - role permissions, the risk APIs, other users - is untouched. (The full enforcement matrix is in
    test_risk_enforcement.py.)"""
    set_threshold(monkeypatch, 1)  # every returned row set counts as bulk: bulk 30 + sensitive 25 = MEDIUM (55)
    assert run(client, env, "SELECT customer_id, email FROM customers", user=ANALYST).status_code == 200
    for _ in range(3):
        run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)  # MEDIUM still executes -> denials
    assert me(client, env, ANALYST)["risk_level"] == "HIGH"
    blocked = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "high_risk_blocked"
    assert client.get("/api/risk/users", headers=auth(env, ANALYST)).status_code == 403  # still not an Admin
    assert client.get("/api/risk/me", headers=auth(env, ANALYST)).status_code == 200  # the user can still see why
    assert run(client, env, "SELECT customer_id FROM customers", user=ADMIN).status_code == 200  # others unaffected


def test_a_low_score_does_not_bypass_rbac_or_the_sql_policy(client, env):
    assert me(client, env, ANALYST)["risk_level"] == "LOW"
    assert run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST).status_code == 403
    assert run(client, env, "DELETE FROM customers", user=ANALYST).status_code in (400, 403)
    assert client.get("/api/risk/users", headers=auth(env, ANALYST)).status_code == 403


def test_a_failing_scorer_refuses_queries_fail_closed_but_never_breaks_event_collection(client, env, monkeypatch):
    import app.services.risk.assessment_service as svc

    real = svc.compute_assessment

    def boom(*a, **k):
        raise RuntimeError("scoring is down")

    monkeypatch.setattr(svc, "compute_assessment", boom)
    assert client.get("/api/risk/me", headers=auth(env, ANALYST)).status_code == 503
    r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    assert r.status_code == 503 and r.json()["error"]["code"] == "risk_assessment_unavailable"  # Phase 4C.3: fail closed
    assert risk_rows(env) == [] and len(audit_rows(env)) == 1  # refused and audited; no query ran, so no event
    monkeypatch.setattr(svc, "compute_assessment", real)  # scoring is back: the user can query again, events are collected
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200
    assert [e["event_type"] for e in risk_rows(env)] == ["QUERY_SUCCESS"]


def test_scoring_requests_do_not_generate_audit_rows_or_risk_events(client, env):
    run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    events, audits = len(risk_rows(env)), len(audit_rows(env))
    for _ in range(3):
        me(client, env, ANALYST)
        client.get("/api/risk/users", headers=auth(env, ADMIN))
    assert (len(risk_rows(env)), len(audit_rows(env))) == (events, audits)
