"""Phase 4C.4 - the read-only Risk Monitoring API (``/api/risk/monitoring``), on a disposable schema-v5 database.

Events and audit rows are seeded as plain rows (exactly what Phases 4C.1/4C.3 would have stored); the REAL
authentication code, the REAL scoring service and monitoring reader and FastAPI's TestClient are used. The real metadata
database, the banking databases, PostgreSQL and ``.env`` are never opened.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import OperationalError

from app.services.risk.monitoring import (
    Period,
    PeriodRequest,
    RiskMonitoringService,
    bucket_starts,
    classify_enforcement,
    resolve_period,
    safe_metadata,
)
from tests.policy_meta_helpers import insert, raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged  # noqa: F401  (fixtures)
from tests.test_audit_logs_api import ADMIN, ANALYST, RETIRED, SUPPORT, auth, client, env, row  # noqa: F401  (fixtures)
from tests.test_risk_assessment_api import seed as seed_event, stamp, uid

BASE = "/api/risk/monitoring"
ADMIN_ONLY = ["/overview", "/leaderboard", "/events", "/enforcement"]
OWN = ["/me/events", "/me/enforcement"]
_n = [0]


def get(client, env, path, *, user=ADMIN, **params):
    return client.get(f"{BASE}{path}", params=params, headers=auth(env, user))


def audit(env, user: str, minutes_ago: float = 5, *, error_code=None, risk_floor="MASK", reason="SERVER_FLOOR",
          connection=CONN, role="Analyst") -> str:
    """One audit row as Phase 4C.3 writes them (a success when ``error_code`` is None)."""
    _n[0] += 1
    execution = f"e{_n[0]:015x}"
    over = dict(
        execution_id=execution, actor_id=uid(env, user), actor_username=user, actor_role=role, connection_name=connection,
        occurred_at=stamp(minutes_ago), risk_floor=risk_floor, risk_reason_code=reason, request_id=f"r{_n[0]:06d}",
    )
    if error_code:
        over.update(outcome="failure", error_code=error_code, row_count=None, column_count=None, masked_count=None)
    with raw(env.meta_db_path) as c:
        insert(c, "query_audit_log", row(1, **over))
        c.commit()
    return execution


def blocked(env, user, minutes_ago=5, score=87, **kw):
    return audit(env, user, minutes_ago, error_code="HIGH_RISK_BLOCKED", risk_floor="DENY", reason=f"RISK_HIGH_S{score}", **kw)


def masked(env, user, minutes_ago=5, score=35, **kw):
    return audit(env, user, minutes_ago, error_code=None, risk_floor="MASK", reason=f"RISK_MEDIUM_S{score}", **kw)


def refused(env, user, minutes_ago=5, code="RISK_ASSESSMENT_UNAVAILABLE", **kw):
    return audit(env, user, minutes_ago, error_code=code, risk_floor="DENY", reason="RISK_UNAVAILABLE", **kw)


def populate(env):
    """Analyst: bulk + sensitive + 3 denied = 75 (HIGH). Support: bulk = 30 (MEDIUM). Admin: nothing = 0 (LOW)."""
    seed_event(env, ANALYST, "BULK_DATA_REQUEST", 50, metadata='{"row_count": 5000, "threshold": 1000}')
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", 40)
    for m in (30, 20, 10):
        seed_event(env, ANALYST, "QUERY_DENIED", m)
    seed_event(env, SUPPORT, "BULK_DATA_REQUEST", 15, connection="other_conn")


def table_counts(env):
    with raw(env.meta_db_path) as c:
        return tuple(c.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("risk_events", "query_audit_log"))


# ===================================================================================================================
# Authorization
# ===================================================================================================================
@pytest.mark.parametrize("path", ADMIN_ONLY)
def test_admin_can_read_every_organisation_wide_endpoint(client, env, path):
    r = get(client, env, path)
    assert r.status_code == 200, r.text
    assert r.headers["Cache-Control"] == "no-store"


def test_admin_can_read_a_users_details(client, env):
    r = get(client, env, f"/users/{uid(env, ANALYST)}")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("path", ADMIN_ONLY)
@pytest.mark.parametrize("user", [SUPPORT, ANALYST])
def test_non_admins_get_403_for_every_organisation_wide_endpoint(client, env, path, user):
    populate(env)
    r = get(client, env, path, user=user)
    assert r.status_code == 403
    assert r.json()["error"]["code"] and "items" not in r.text and "users" not in r.json()


@pytest.mark.parametrize("user", [SUPPORT, ANALYST])
def test_a_user_cannot_inspect_another_users_details_or_their_own_via_the_admin_route(client, env, user):
    populate(env)
    for target in (ADMIN, ANALYST, SUPPORT):
        r = get(client, env, f"/users/{uid(env, target)}", user=user)
        assert r.status_code == 403, (user, target)
        assert "risk_score" not in r.text


@pytest.mark.parametrize("path", ADMIN_ONLY + OWN + ["/users/1"])
def test_no_token_or_a_bad_token_is_401(client, env, path):
    assert client.get(f"{BASE}{path}").status_code == 401
    assert client.get(f"{BASE}{path}", headers={"Authorization": "Bearer not-a-token"}).status_code == 401


def test_an_inactive_admin_is_refused(client, env):
    assert get(client, env, "/overview", user=RETIRED).status_code == 401


@pytest.mark.parametrize("user", [ADMIN, SUPPORT, ANALYST])
@pytest.mark.parametrize("path", OWN)
def test_every_role_can_read_its_own_history(client, env, path, user):
    r = get(client, env, path, user=user)
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"


def test_own_event_feed_only_ever_contains_the_callers_events_whatever_the_request_says(client, env):
    populate(env)
    admin_id, analyst_id = uid(env, ADMIN), uid(env, ANALYST)
    seed_event(env, ADMIN, "QUERY_SUCCESS", 5)
    for params in ({}, {"user_id": admin_id}, {"username": ADMIN}, {"actor_id": admin_id}, {"role": "Admin"}):
        r = get(client, env, "/me/events", user=SUPPORT, **params)
        assert r.status_code == 200
        body = r.json()
        assert body["total"] == 1 and {i["username"] for i in body["items"]} == {SUPPORT}
    body = get(client, env, "/me/events", user=ANALYST).json()
    assert body["total"] == 5 and {i["actor_id"] for i in body["items"]} == {analyst_id}


def test_own_enforcement_history_only_ever_contains_the_callers_decisions(client, env):
    blocked(env, ANALYST)
    masked(env, SUPPORT)
    blocked(env, ADMIN, role="Admin")
    for params in ({}, {"user_id": uid(env, ADMIN)}, {"username": ADMIN}):
        body = get(client, env, "/me/enforcement", user=ANALYST, **params).json()
        assert body["total"] == 1 and body["items"][0]["username"] == ANALYST and body["items"][0]["action"] == "BLOCK"
    assert get(client, env, "/me/enforcement", user=SUPPORT).json()["items"][0]["action"] == "FULL_MASK_FLOOR"


def test_the_own_score_is_the_existing_risk_me_endpoint(client, env):
    populate(env)
    r = client.get("/api/risk/me", headers=auth(env, ANALYST))
    assert r.status_code == 200 and r.json()["risk_score"] == 75


def test_every_monitoring_route_is_get_only(client, env):
    from app.main import create_app

    spec = create_app().openapi()["paths"]
    paths = {p: m for p, m in spec.items() if p.startswith("/api/risk/monitoring")}
    assert len(paths) == 9  # Phase 4C.6.1.2 added /shadow-detections and /data-quality (GET only)
    for path, methods in paths.items():
        assert set(methods) == {"get"}, path
    for path in ADMIN_ONLY + OWN + ["/users/1", "/shadow-detections", "/data-quality"]:
        for method in ("post", "put", "patch", "delete"):
            r = client.request(method.upper(), f"{BASE}{path}", headers=auth(env, ADMIN), json={})
            assert r.status_code == 405, (method, path)


def test_monitoring_requests_never_write_anything(client, env):
    populate(env)
    blocked(env, ANALYST)
    before = table_counts(env)
    for path in ADMIN_ONLY + OWN + [f"/users/{uid(env, ANALYST)}"]:
        assert get(client, env, path).status_code == 200
    assert table_counts(env) == before  # no events, no audit rows (no recursion into collection)


# ===================================================================================================================
# Overview
# ===================================================================================================================
def test_an_empty_database_gives_a_valid_overview(client, env):
    r = get(client, env, "/overview")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["users"] == {"total_monitored": 3, "low": 3, "medium": 0, "high": 0, "average_score": 0.0}
    assert body["events"]["total"] == 0 and body["events"]["by_type"] == [] and body["events"]["by_severity"] == []
    assert body["events"]["activity"] and all(p["total"] == 0 and p["counts"] == {} for p in body["events"]["activity"])
    assert body["enforcement"] == {"blocked": 0, "refused": 0, "full_mask": 0, "recent_blocks": []}
    assert body["high_risk_users"] == []
    assert body["scoring"]["policy_version"] == "risk-policy-v1"
    assert body["period"]["range"] == "7d" and body["period"]["bucket"] == "day"


def test_the_overview_reflects_the_real_scores_levels_and_events(client, env):
    populate(env)
    body = get(client, env, "/overview").json()
    assert body["users"] == {"total_monitored": 3, "low": 1, "medium": 1, "high": 1, "average_score": 35.0}
    assert body["events"]["total"] == 6
    assert {i["name"]: i["count"] for i in body["events"]["by_type"]} == {
        "QUERY_DENIED": 3, "BULK_DATA_REQUEST": 2, "SENSITIVE_DATA_ACCESS": 1}
    assert [i["name"] for i in body["events"]["by_type"]][0] == "QUERY_DENIED"
    assert {i["name"]: i["count"] for i in body["events"]["by_severity"]} == {"MEDIUM": 6}
    assert sum(p["total"] for p in body["events"]["activity"]) == 6
    assert [u["username"] for u in body["high_risk_users"]] == [ANALYST]
    top = body["high_risk_users"][0]
    assert (top["risk_score"], top["risk_level"], top["role"], top["eligible_events"]) == (75, "HIGH", "Analyst", 5)
    assert top["last_activity_at"].endswith("Z")


def test_overview_scores_are_exactly_the_scoring_services_scores(client, env):
    populate(env)
    ours = {e["username"]: (e["risk_score"], e["risk_level"]) for e in get(client, env, "/leaderboard").json()["items"]}
    theirs = {
        i["username"]: (i["risk_score"], i["risk_level"])
        for i in client.get("/api/risk/users", params={"page_size": 100}, headers=auth(env, ADMIN)).json()["items"]
    }
    assert ours == theirs == {ANALYST: (75, "HIGH"), SUPPORT: (30, "MEDIUM"), ADMIN: (0, "LOW")}


def test_the_overview_counts_enforcement_decisions_and_lists_recent_blocks(client, env):
    blocked(env, ANALYST, 30, score=80)
    blocked(env, ANALYST, 10, score=90)
    masked(env, SUPPORT, 20)
    refused(env, SUPPORT, 25)
    audit(env, SUPPORT, 5)  # an ordinary row: not an enforcement decision
    body = get(client, env, "/overview").json()["enforcement"]
    assert (body["blocked"], body["refused"], body["full_mask"]) == (2, 1, 1)
    assert [b["risk_score"] for b in body["recent_blocks"]] == [90, 80]  # newest first
    assert all(b["outcome"] == "BLOCKED" and b["risk_level"] == "HIGH" for b in body["recent_blocks"])


def test_the_selected_period_limits_events_but_not_the_current_score(client, env):
    seed_event(env, ANALYST, "BULK_DATA_REQUEST", 60 * 24 * 3)  # three days old: not in the 24 h scoring window
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", 5)
    assert get(client, env, "/overview", range="24h").json()["events"]["total"] == 1
    assert get(client, env, "/overview", range="7d").json()["events"]["total"] == 2
    assert get(client, env, "/overview", range="30d").json()["events"]["total"] == 2
    body = get(client, env, "/overview", range="24h").json()
    assert body["period"]["bucket"] == "hour" and len(body["events"]["activity"]) in (24, 25)
    assert body["users"]["high"] == 0 and body["users"]["medium"] == 0  # 25 points: still LOW


def test_explicit_dates_select_whole_utc_days(client, env):
    seed_event(env, ANALYST, "QUERY_SUCCESS", 5)
    seed_event(env, ANALYST, "QUERY_SUCCESS", 60 * 24 * 10)
    today = datetime.now(timezone.utc).date()
    two_days = (today - timedelta(days=2)).isoformat()
    assert get(client, env, "/overview", start_date=two_days, end_date=today.isoformat()).json()["events"]["total"] == 1
    long_ago = get(client, env, "/overview", start_date=(today - timedelta(days=30)).isoformat(),
                   end_date=(today - timedelta(days=5)).isoformat()).json()
    assert long_ago["events"]["total"] == 1 and long_ago["period"]["range"] is None and long_ago["period"]["bucket"] == "day"
    assert get(client, env, "/overview", start_date=two_days).json()["events"]["total"] == 1  # open end = now


@pytest.mark.parametrize("params", [
    {"range": "1y"}, {"range": ""}, {"start_date": "2026-13-01"}, {"start_date": "yesterday"},
    {"start_date": "2026-12-10", "end_date": "2026-12-01"}, {"end_date": "2026-12-01"},
    {"start_date": "2026-01-01", "end_date": "2026-12-01"},  # more than 90 days
    {"start_date": "1999-12-31"}, {"start_date": "2101-01-01"},
])
@pytest.mark.parametrize("path", ["/overview", "/events", "/enforcement", "/me/events", "/me/enforcement"])
def test_invalid_periods_are_rejected_with_422(client, env, path, params):
    r = get(client, env, path, **params)
    assert r.status_code == 422, (path, params, r.text)
    assert "Traceback" not in r.text


def test_the_overview_is_a_503_not_a_default_when_the_event_store_is_gone(client, env):
    with raw(env.meta_db_path) as c:
        c.execute("DROP TABLE risk_events")
        c.commit()
    r = get(client, env, "/overview")
    assert r.status_code == 503
    assert r.json()["error"]["code"] in {"risk_assessment_unavailable", "risk_monitoring_unavailable"}
    for word in ("risk_events", "sqlite", "no such table", "Traceback", "SELECT"):
        assert word not in r.text


# ===================================================================================================================
# Leaderboard / user details
# ===================================================================================================================
def test_the_leaderboard_is_ranked_with_role_last_activity_and_event_counts(client, env):
    populate(env)
    body = get(client, env, "/leaderboard").json()
    assert [(e["username"], e["role"], e["risk_score"], e["risk_level"], e["eligible_events"]) for e in body["items"]] == [
        (ANALYST, "Analyst", 75, "HIGH", 5), (SUPPORT, "Support", 30, "MEDIUM", 1), (ADMIN, "Admin", 0, "LOW", 0)]
    assert body["items"][2]["last_activity_at"] is None and body["items"][0]["last_activity_at"].endswith("Z")
    assert (body["total"], body["page"], body["total_pages"]) == (3, 1, 1)
    assert body["scoring"]["policy_version"] == "risk-policy-v1"


@pytest.mark.parametrize("params,expected", [
    ({"risk_level": "HIGH"}, [ANALYST]), ({"risk_level": "MEDIUM"}, [SUPPORT]), ({"risk_level": "LOW"}, [ADMIN]),
    ({"role": "Support"}, [SUPPORT]), ({"username": "ANA"}, [ANALYST]), ({"username": "s"}, [ANALYST, SUPPORT]),
    ({"username": "zzz"}, []), ({"username": "%"}, []), ({"username": "__"}, []), ({"username": "_"}, [ANALYST, SUPPORT, ADMIN]),
    ({"sort": "username", "order": "asc"}, [ADMIN, ANALYST, SUPPORT]),
    ({"sort": "score", "order": "asc"}, [ADMIN, SUPPORT, ANALYST]),
    ({"sort": "events", "order": "desc"}, [ANALYST, SUPPORT, ADMIN]),
    ({"sort": "last_activity", "order": "asc"}, [ADMIN, SUPPORT, ANALYST]),
])
def test_leaderboard_filters_and_sorting(client, env, params, expected):
    populate(env)
    r = get(client, env, "/leaderboard", **params)
    assert r.status_code == 200, r.text
    assert [e["username"] for e in r.json()["items"]] == expected


def test_leaderboard_pagination(client, env):
    populate(env)
    first = get(client, env, "/leaderboard", page=1, page_size=2).json()
    second = get(client, env, "/leaderboard", page=2, page_size=2).json()
    assert (first["total"], first["total_pages"], len(first["items"]), len(second["items"])) == (3, 2, 2, 1)
    assert get(client, env, "/leaderboard", page=9, page_size=2).json()["items"] == []


@pytest.mark.parametrize("params", [
    {"page": 0}, {"page": -1}, {"page": 100_001}, {"page": "x"}, {"page_size": 0}, {"page_size": 101},
    {"risk_level": "EXTREME"}, {"role": "Root"}, {"sort": "password"}, {"order": "sideways"}, {"username": ""},
    {"username": "a" * 65}, {"username": "a\x00b"},
])
def test_leaderboard_rejects_invalid_parameters(client, env, params):
    assert get(client, env, "/leaderboard", **params).status_code == 422


def test_user_details_combine_identity_and_the_existing_explainable_assessment(client, env):
    populate(env)
    r = get(client, env, f"/users/{uid(env, ANALYST)}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["user"] == {"user_id": uid(env, ANALYST), "username": ANALYST, "role": "Analyst", "is_active": True}
    a = body["assessment"]
    assert (a["risk_score"], a["risk_level"], a["scoring_version"]) == (75, "HIGH", "risk-policy-v1")
    assert {s["signal"]: s["status"] for s in a["signals"]}["BULK_DATA_REQUEST"] == "TRIGGERED"
    assert {s["signal"] for s in a["signals"] if s["status"] == "NOT_EVALUATED"} == {
        "UNUSUAL_ACCESS_PATTERN", "UNUSUAL_ACCESS_TIME"}
    assert a["window_start"].endswith("Z") and a["window_end"].endswith("Z") and body["last_activity_at"].endswith("Z")
    existing = client.get(f"/api/risk/users/{uid(env, ANALYST)}", headers=auth(env, ADMIN)).json()
    assert {k: a[k] for k in ("risk_score", "risk_level", "signals", "reasons", "contributing_event_ids")} == {
        k: existing[k] for k in ("risk_score", "risk_level", "signals", "reasons", "contributing_event_ids")}


def test_user_details_for_an_unknown_user_is_404_and_a_bad_id_is_422(client, env):
    assert get(client, env, "/users/99999").status_code == 404
    assert get(client, env, "/users/0").status_code == 422
    assert get(client, env, "/users/abc").status_code == 422


# ===================================================================================================================
# Event feed
# ===================================================================================================================
def test_the_event_feed_has_safe_fields_newest_first(client, env):
    populate(env)
    body = get(client, env, "/events").json()
    assert body["total"] == 6
    items = body["items"]
    assert [i["occurred_at"] for i in items] == sorted((i["occurred_at"] for i in items), reverse=True)
    bulk = next(i for i in items if i["event_type"] == "BULK_DATA_REQUEST" and i["username"] == ANALYST)
    assert set(bulk) == {"event_id", "event_type", "severity", "actor_id", "username", "role", "connection_name",
                         "occurred_at", "execution_id", "description", "metadata"}
    assert bulk["metadata"] == {"row_count": 5000, "threshold": 1000}
    assert bulk["execution_id"] and bulk["connection_name"] == CONN and bulk["severity"] == "MEDIUM"
    assert bulk["description"].endswith(".") and "SELECT" not in bulk["description"]


@pytest.mark.parametrize("params,count", [
    ({"event_type": "QUERY_DENIED"}, 3), ({"event_type": "BULK_DATA_REQUEST"}, 2), ({"severity": "MEDIUM"}, 6),
    ({"severity": "HIGH"}, 0), ({"connection_name": "other_conn"}, 1), ({"connection_name": CONN}, 5),
    ({"username": "analyst"}, 5), ({"username": "SUPPORT"}, 1), ({"username": "%"}, 0), ({"username": "nobody"}, 0),
    ({"event_type": "QUERY_DENIED", "username": "support"}, 0),
])
def test_event_feed_filters(client, env, params, count):
    populate(env)
    r = get(client, env, "/events", **params)
    assert r.status_code == 200 and r.json()["total"] == count and len(r.json()["items"]) == count


def test_event_feed_user_filter_ordering_and_pagination(client, env):
    populate(env)
    analyst = uid(env, ANALYST)
    assert get(client, env, "/events", user_id=analyst).json()["total"] == 5
    asc = get(client, env, "/events", order="asc").json()["items"]
    desc = get(client, env, "/events", order="desc").json()["items"]
    assert [i["event_id"] for i in asc] == [i["event_id"] for i in reversed(desc)]
    p1 = get(client, env, "/events", page=1, page_size=4).json()
    p2 = get(client, env, "/events", page=2, page_size=4).json()
    assert (p1["total"], p1["total_pages"], len(p1["items"]), len(p2["items"])) == (6, 2, 4, 2)
    assert not {i["event_id"] for i in p1["items"]} & {i["event_id"] for i in p2["items"]}


@pytest.mark.parametrize("params", [
    {"event_type": "DROP_TABLE"}, {"severity": "FATAL"}, {"user_id": 0}, {"user_id": "x"}, {"order": "random"},
    {"page_size": 500}, {"connection_name": ""}, {"username": "x\x07"},
])
def test_event_feed_rejects_invalid_parameters(client, env, params):
    assert get(client, env, "/events", **params).status_code == 422


def test_event_metadata_is_reduced_to_counts_and_fixed_codes(client, env):
    seed_event(env, ANALYST, "QUERY_SUCCESS", 5,
               metadata=json.dumps({"row_count": 3, "sql": "SELECT * FROM customers WHERE email='a@b.in'",
                                    "note": "call 9876543210", "email": "ana@example.com", "nested": {"a": 1},
                                    "error_code": "SQL_POLICY_DENIED", "neg": -4, "flag": True}))
    meta = get(client, env, "/events").json()["items"][0]["metadata"]
    assert meta == {"row_count": 3, "error_code": "SQL_POLICY_DENIED"}


def test_safe_metadata_unit():
    assert safe_metadata(None) == {} and safe_metadata("not json") == {} and safe_metadata("[1,2]") == {}
    assert safe_metadata('{"a_b": 1, "c": "FIXED_CODE", "d": ["X", "Y"]}') == {"a_b": 1, "c": "FIXED_CODE", "d": ["X", "Y"]}
    assert safe_metadata('{"a": 1.5, "b": true, "c": "lower", "d": ["ok", 1], "E": 1, "f": 99999999999}') == {}
    assert len(safe_metadata(json.dumps({f"k{i}": i for i in range(40)}))) <= 12


# ===================================================================================================================
# Enforcement history
# ===================================================================================================================
def test_enforcement_history_lists_only_enforcement_decisions_with_level_and_score(client, env):
    blocked(env, ANALYST, 30, score=87)
    masked(env, SUPPORT, 20, score=35)
    refused(env, SUPPORT, 10, code="RISK_ASSESSMENT_INVALID")
    audit(env, ADMIN, 5)  # ordinary (configured floor): not listed
    audit(env, ADMIN, 4, error_code="SQL_POLICY_DENIED", risk_floor="DENY", reason="POLICY")  # ordinary denial
    body = get(client, env, "/enforcement").json()
    assert body["total"] == 3
    by_action = {i["action"]: i for i in body["items"]}
    assert set(by_action) == {"BLOCK", "FULL_MASK_FLOOR", "REFUSE"}
    b = by_action["BLOCK"]
    assert (b["outcome"], b["risk_level"], b["risk_score"], b["username"], b["role"], b["query_outcome"]) == (
        "BLOCKED", "HIGH", 87, ANALYST, "Analyst", "failure")
    assert b["error_code"] == "HIGH_RISK_BLOCKED" and b["execution_id"] and b["reason"].startswith("Blocked")
    m = by_action["FULL_MASK_FLOOR"]
    assert (m["outcome"], m["risk_level"], m["risk_score"], m["query_outcome"]) == ("ALLOWED", "MEDIUM", 35, "success")
    r = by_action["REFUSE"]
    assert (r["outcome"], r["risk_level"], r["risk_score"], r["error_code"]) == (
        "REFUSED", None, None, "RISK_ASSESSMENT_INVALID")
    assert [i["occurred_at"] for i in body["items"]] == sorted((i["occurred_at"] for i in body["items"]), reverse=True)


@pytest.mark.parametrize("params,expected", [
    ({"risk_level": "HIGH"}, {"BLOCK"}), ({"risk_level": "MEDIUM"}, {"FULL_MASK_FLOOR"}), ({"risk_level": "LOW"}, set()),
    ({"action": "BLOCK"}, {"BLOCK"}), ({"action": "REFUSE"}, {"REFUSE"}), ({"action": "FULL_MASK_FLOOR"}, {"FULL_MASK_FLOOR"}),
    ({"action": "ALLOW"}, set()), ({"username": "support"}, {"FULL_MASK_FLOOR", "REFUSE"}), ({"username": "%"}, set()),
    ({"connection_name": "elsewhere"}, {"BLOCK"}), ({"connection_name": "nothing"}, set()),
])
def test_enforcement_filters(client, env, params, expected):
    blocked(env, ANALYST, 30, connection="elsewhere")
    masked(env, SUPPORT, 20)
    refused(env, SUPPORT, 10)
    r = get(client, env, "/enforcement", **params)
    assert r.status_code == 200, r.text
    assert {i["action"] for i in r.json()["items"]} == expected
    assert r.json()["total"] == len(r.json()["items"])


def test_enforcement_period_user_order_and_pagination(client, env):
    for minutes in (10, 20, 30):
        blocked(env, ANALYST, minutes)
    blocked(env, ANALYST, 60 * 24 * 20)  # outside 7d
    blocked(env, SUPPORT, 5)
    assert get(client, env, "/enforcement", range="7d").json()["total"] == 4
    assert get(client, env, "/enforcement", range="30d").json()["total"] == 5
    assert get(client, env, "/enforcement", user_id=uid(env, SUPPORT)).json()["total"] == 1
    asc = get(client, env, "/enforcement", order="asc").json()["items"]
    assert [i["occurred_at"] for i in asc] == sorted(i["occurred_at"] for i in asc)
    page = get(client, env, "/enforcement", page=2, page_size=3).json()
    assert (page["total"], page["total_pages"], len(page["items"])) == (4, 2, 1)


@pytest.mark.parametrize("params", [
    {"risk_level": "X"}, {"action": "DELETE"}, {"user_id": -1}, {"page": 0}, {"page_size": 101}, {"order": "up"},
])
def test_enforcement_rejects_invalid_parameters(client, env, params):
    assert get(client, env, "/enforcement", **params).status_code == 422


def test_unrecognised_reason_codes_are_not_misread_as_decisions(client, env):
    audit(env, ANALYST, 5, reason="RISK_HIGH_Sabc")
    audit(env, ANALYST, 4, reason="RISK_EXTREME_S99")
    audit(env, ANALYST, 3, reason="SERVER_FLOOR")
    assert get(client, env, "/enforcement").json()["total"] == 0


def test_classify_enforcement_unit():
    class R:
        execution_id, occurred_at, actor_id, actor_username, actor_role = "a" * 16, datetime(2026, 1, 1), 1, "u", "Admin"
        connection_name, outcome, error_code, risk_reason_code = "c", "success", None, None

    r = R()
    assert classify_enforcement(r) is None
    r.risk_reason_code = "RISK_HIGH_S101"
    v = classify_enforcement(r)
    assert v.action == "BLOCK" and v.risk_score is None  # an out-of-range score is not shown
    r.risk_reason_code = "RISK_LOW_S3"
    assert classify_enforcement(r).action == "ALLOW"


# ===================================================================================================================
# Period arithmetic
# ===================================================================================================================
NOW = datetime(2026, 12, 14, 10, 30, tzinfo=timezone.utc)


def test_period_resolution_and_buckets():
    p = resolve_period(PeriodRequest("24h"), NOW)
    assert (p.end - p.start, p.bucket, p.range) == (timedelta(hours=24), "hour", "24h")
    hours = bucket_starts(p)
    assert hours[0] == datetime(2026, 12, 13, 10, tzinfo=timezone.utc) and hours[-1] == datetime(2026, 12, 14, 10, tzinfo=timezone.utc)
    week = resolve_period(PeriodRequest("7d"), NOW)
    assert week.bucket == "day" and len(bucket_starts(week)) == 8
    assert len(bucket_starts(resolve_period(PeriodRequest("90d"), NOW))) <= 91


def test_explicit_dates_are_clipped_to_now_and_an_empty_period_stays_empty():
    future = resolve_period(PeriodRequest(start_date=date(2026, 12, 13), end_date=date(2026, 12, 30)), NOW)
    assert future.end == NOW and future.start == datetime(2026, 12, 13, tzinfo=timezone.utc) and future.range is None
    empty = resolve_period(PeriodRequest(start_date=date(2027, 1, 1)), NOW)
    assert empty.start == empty.end == NOW


# ===================================================================================================================
# Safety: no sensitive content, fail-closed errors, no logging of payloads
# ===================================================================================================================
FORBIDDEN_KEYS = {"sql", "sql_text", "statement", "parameters", "params", "password", "password_hash", "token",
                  "access_token", "secret", "email", "result", "rows", "exception", "traceback", "event_metadata"}


def _keys(node):
    if isinstance(node, dict):
        for k, v in node.items():
            yield k.lower()
            yield from _keys(v)
    elif isinstance(node, list):
        for v in node:
            yield from _keys(v)


@pytest.mark.parametrize("path", ADMIN_ONLY + OWN + ["/users/{id}"])
def test_no_response_carries_sql_pii_credentials_or_tokens(client, env, path):
    populate(env)
    blocked(env, ANALYST)
    masked(env, ANALYST)
    seed_event(env, ANALYST, "QUERY_SUCCESS", 5, metadata=json.dumps({"row_count": 1, "sql": "SELECT aadhaar_no FROM customers"}))
    path = path.replace("{id}", str(uid(env, ANALYST)))
    r = get(client, env, path, user=ADMIN if path in ADMIN_ONLY or "/users/" in path else ANALYST)
    assert r.status_code == 200
    assert not FORBIDDEN_KEYS & set(_keys(r.json())), set(_keys(r.json())) & FORBIDDEN_KEYS
    text = r.text.lower()
    for needle in ("select aadhaar", "customers", "bearer", "jwt", "traceback", "@example", "9876543210", "sqlite"):
        assert needle not in text, needle


def test_a_failing_store_is_a_fixed_503_without_internals(client, env, monkeypatch):
    def boom(self, *a, **k):
        raise OperationalError("SELECT secret_column FROM risk_events", {"p": "9876543210"}, Exception("disk I/O error"))

    monkeypatch.setattr("sqlalchemy.orm.Session.execute", boom)
    # authentication also reads the store: a different, fixed 503 is acceptable there; what matters is the shape
    r = get(client, env, "/events")
    assert r.status_code in (500, 503)
    for word in ("secret_column", "9876543210", "disk I/O", "OperationalError", "Traceback", "risk_events"):
        assert word not in r.text


def test_the_monitoring_reader_raises_a_fixed_error(client, env):
    populate(env)
    with raw(env.meta_db_path) as c:
        c.execute("DROP TABLE risk_events")
        c.commit()
    r = get(client, env, "/events")
    assert r.status_code == 503 and r.json()["error"]["code"] == "risk_monitoring_unavailable"
    assert r.json()["error"]["message"] == "Risk monitoring data is temporarily unavailable."
    assert get(client, env, "/me/events", user=SUPPORT).status_code == 503


def test_filters_and_payloads_are_never_logged(client, env, caplog):
    populate(env)
    blocked(env, ANALYST)
    caplog.set_level(logging.DEBUG)
    sentinel = "zz-sentinel-user"
    for path in ADMIN_ONLY + OWN:
        get(client, env, path, username=sentinel, connection_name="zz-sentinel-conn") if path in ADMIN_ONLY else get(client, env, path)
    text = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith(("httpx", "httpcore")))  # server-side logs
    for needle in (sentinel, "zz-sentinel-conn", ANALYST, "Bearer", "BULK_DATA_REQUEST"):
        assert needle not in text, needle


# ===================================================================================================================
# 4C.1 - 4C.3 are untouched
# ===================================================================================================================
def test_the_monitoring_module_neither_scores_nor_enforces_nor_writes():
    import ast
    from pathlib import Path

    app_dir = Path(__file__).resolve().parents[1] / "app"
    for rel in ("services/risk/monitoring.py", "api/risk_monitoring.py"):
        source = (app_dir / rel).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        for banned in ("compute_assessment", "RiskEnforcer", "DEFAULT_RISK_POLICY", "add", "commit", "delete", "insert",
                       "update", "flush", "RiskEventStore", "collect"):
            assert banned not in names, (rel, banned)
        assert "medium_min" not in source and "high_min" not in source and "weights" not in source
    api = (app_dir / "api" / "risk_monitoring.py").read_text(encoding="utf-8")
    assert "@router.post" not in api and "@router.put" not in api and "@router.delete" not in api and "@router.patch" not in api


def test_scoring_and_enforcement_still_work_while_monitoring_is_used(client, env):
    """Reading the dashboard data does not change what the existing /api/risk endpoints say."""
    populate(env)
    before = client.get("/api/risk/users", params={"page_size": 100}, headers=auth(env, ADMIN)).json()["items"]
    for path in ADMIN_ONLY:
        get(client, env, path)
    after = client.get("/api/risk/users", params={"page_size": 100}, headers=auth(env, ADMIN)).json()["items"]
    strip = lambda items: [{k: v for k, v in i.items() if k != "calculated_at" and k not in ("window_start", "window_end")} for i in items]
    assert strip(before) == strip(after)
