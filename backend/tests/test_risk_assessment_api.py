"""Phase 4C.2 - the risk assessment service and the read-only ``/api/risk`` endpoints, on a disposable schema-v5 database.

Events are seeded as persisted ``risk_events`` rows (with their audit rows, because of the foreign key) through plain SQL
- exactly what Phase 4C.1 would have stored. The REAL authentication code, the REAL reader/engine/service and FastAPI's
TestClient are used. The real metadata database, the banking databases, PostgreSQL and ``.env`` are never opened.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.api.risk import get_risk_service
from app.core.database import build_meta_engine
from app.core.security import CurrentUser
from app.models.meta import AppUser
from app.schemas.risk import RiskAssessmentAdminResponse, RiskAssessmentSelfResponse
from app.services.risk.assessment_service import RiskAssessmentService
from app.services.risk.event_reader import RiskEventReader, RiskStoreUnavailableError
from app.services.risk.scoring_policy import DEFAULT_RISK_POLICY, RiskLevel
from tests.policy_meta_helpers import fingerprint, insert, raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged  # noqa: F401  (fixtures)
from tests.test_audit_logs_api import ADMIN, ANALYST, RETIRED, SUPPORT, auth, client, env  # noqa: F401  (fixtures)

_counter = [0]


def stamp(minutes_ago: float) -> str:
    moment = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=minutes_ago)
    return moment.strftime("%Y-%m-%d %H:%M:%S.%f")


def uid(env, username: str) -> int:
    with raw(env.meta_db_path) as c:
        return c.execute("SELECT id FROM app_users WHERE username = ?", (username,)).fetchone()[0]


def seed(env, user: str, kind: str, minutes_ago: float = 5, *, execution: str | None = None, event_id: str | None = None,
         snapshot_name: str | None = None, metadata: str = "{}", connection: str = CONN) -> str:
    """Persist one risk event (and its audit row if needed) for ``user``; returns the event id."""
    _counter[0] += 1
    n = _counter[0]
    actor = uid(env, user)
    execution = execution or f"{n:016x}"
    event_id = event_id or f"{n + 10_000:032x}"
    denied = kind == "QUERY_DENIED"
    with raw(env.meta_db_path) as c:
        if c.execute("SELECT 1 FROM query_audit_log WHERE execution_id = ?", (execution,)).fetchone() is None:
            insert(c, "query_audit_log", dict(
                execution_id=execution, actor_id=actor, actor_username=user, actor_role="Analyst", connection_name=CONN,
                outcome="failure" if denied else "success", error_code="SQL_POLICY_DENIED" if denied else None,
                duration_ms=1, row_count=None if denied else 3, column_count=None if denied else 2,
                masked_count=None if denied else 1, occurred_at=stamp(minutes_ago)))
        insert(c, "risk_events", dict(
            event_id=event_id, actor_id=actor, actor_username=snapshot_name or user, actor_role="Analyst",
            connection_name=connection, event_type=kind, severity="MEDIUM", execution_id=execution,
            event_metadata=metadata,
            source="query_api", occurred_at=stamp(minutes_ago)))
        c.commit()
    return event_id


def get(client, env, path, *, user=ADMIN, **params):
    return client.get(f"/api/risk{path}", params=params, headers=auth(env, user))


# ---------------------------------------------------------------------------------------------------------------
# /api/risk/me
# ---------------------------------------------------------------------------------------------------------------
def test_zero_events_is_score_zero_low_with_baseline_signals_reported_as_not_evaluated(client, env):
    r = get(client, env, "/me", user=ANALYST)
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["risk_score"], body["risk_level"], body["user_id"], body["username"]) == (0, "LOW", uid(env, ANALYST), ANALYST)
    assert (body["total_eligible_events"], body["unique_event_count"]) == (0, 0)
    assert body["triggered_signals"] == [] and body["reasons"] == []
    assert sorted(body["not_evaluated_signals"]) == ["UNUSUAL_ACCESS_PATTERN", "UNUSUAL_ACCESS_TIME"]
    assert body["scoring_version"] == "risk-policy-v1"
    assert body["window_end"].endswith("Z") and body["calculated_at"].endswith("Z")
    start = datetime.strptime(body["window_start"], "%Y-%m-%dT%H:%M:%S.%fZ")
    end = datetime.strptime(body["window_end"], "%Y-%m-%dT%H:%M:%S.%fZ")
    assert end - start == timedelta(hours=24)
    assert r.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("user", [ADMIN, SUPPORT, ANALYST])
def test_every_role_can_read_its_own_assessment(client, env, user):
    seed(env, user, "BULK_DATA_REQUEST")
    r = get(client, env, "/me", user=user)
    assert r.status_code == 200 and r.json()["risk_score"] == 30 and r.json()["user_id"] == uid(env, user)


def test_the_self_view_scores_each_signal_and_hides_the_scoring_internals(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    for m in (30, 20, 10):
        seed(env, ANALYST, "QUERY_DENIED", m)
    seed(env, ANALYST, "QUERY_SUCCESS")
    r = get(client, env, "/me", user=ANALYST)
    body = r.json()
    assert (body["risk_score"], body["risk_level"]) == (75, "HIGH")
    assert body["triggered_signals"] == ["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS", "REPEATED_QUERY_DENIED"]
    assert (body["total_eligible_events"], body["unique_event_count"]) == (6, 6)
    assert set(body) == set(RiskAssessmentSelfResponse.model_fields)
    text = json.dumps(body).lower()
    for hidden in ("weight", "threshold", "contribution", "event_id", "burst", "minute"):
        assert hidden not in text, hidden
    assert not any(k in body for k in ("signals", "contributing_event_ids", "weights", "thresholds"))
    assert all(not any(ch.isdigit() for ch in reason) for reason in body["reasons"])  # generic, number-free reasons


def test_only_the_callers_own_events_are_scored_and_the_request_cannot_name_anyone_else(client, env):
    seed(env, ADMIN, "BULK_DATA_REQUEST")
    seed(env, ADMIN, "SENSITIVE_DATA_ACCESS")
    seed(env, SUPPORT, "BULK_DATA_REQUEST")
    admin_id = uid(env, ADMIN)
    for params in ({}, {"user_id": admin_id}, {"username": ADMIN}, {"actor_id": admin_id, "target": ADMIN}):
        r = get(client, env, "/me", user=ANALYST, **params)
        assert r.status_code == 200
        assert r.json()["user_id"] == uid(env, ANALYST) and r.json()["risk_score"] == 0  # the Analyst has no events
    assert get(client, env, "/me", user=SUPPORT).json()["risk_score"] == 30
    assert get(client, env, "/me", user=ADMIN).json()["risk_score"] == 55


def test_grouping_uses_the_authenticated_id_not_the_username_snapshot(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST", snapshot_name="somebody_else")
    seed(env, SUPPORT, "SENSITIVE_DATA_ACCESS", snapshot_name=ANALYST)  # another user's event wearing the Analyst's name
    body = get(client, env, "/me", user=ANALYST).json()
    assert body["risk_score"] == 30 and body["triggered_signals"] == ["BULK_DATA_REQUEST"]
    assert body["username"] == "somebody_else"  # the snapshot is reported as such


def test_events_outside_the_window_do_not_count_and_the_boundary_is_the_policy_window(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST", 24 * 60 + 5)
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS", 24 * 60 - 5)
    body = get(client, env, "/me", user=ANALYST).json()
    assert body["risk_score"] == 25 and body["total_eligible_events"] == 1


def test_query_success_events_never_raise_the_score(client, env):
    for i in range(30):
        seed(env, ANALYST, "QUERY_SUCCESS", i)
    body = get(client, env, "/me", user=ANALYST).json()
    assert (body["risk_score"], body["risk_level"], body["total_eligible_events"]) == (0, "LOW", 30)


def test_one_denied_query_is_not_repeated_denial_and_three_are(client, env):
    seed(env, ANALYST, "QUERY_DENIED", 10)
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 0
    seed(env, ANALYST, "QUERY_DENIED", 8)
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 0
    seed(env, ANALYST, "QUERY_DENIED", 6)
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 20


def test_unauthenticated_and_inactive_callers_are_refused(client, env):
    assert client.get("/api/risk/me").status_code == 401
    assert client.get("/api/risk/me", headers={"Authorization": "Bearer nonsense"}).status_code == 401
    assert get(client, env, "/me", user=RETIRED).status_code == 401
    for path in ("/me", "/users", "/users/1"):
        assert client.get(f"/api/risk{path}").status_code == 401


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
@pytest.mark.parametrize("path", ["/me", "/users", "/users/1"])
def test_there_is_no_write_method(client, env, method, path):
    r = client.request(method.upper(), f"/api/risk{path}", headers=auth(env, ADMIN), json={"risk_score": 0})
    assert r.status_code == 405


# ---------------------------------------------------------------------------------------------------------------
# Admin views
# ---------------------------------------------------------------------------------------------------------------
ADMIN_PATHS = ["/users", "/users/1"]


@pytest.mark.parametrize("path", ADMIN_PATHS)
@pytest.mark.parametrize("user", [SUPPORT, ANALYST])
def test_non_admins_cannot_read_anyone_elses_assessment(client, env, path, user):
    seed(env, ADMIN, "BULK_DATA_REQUEST")
    r = get(client, env, path, user=user)
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert "risk_score" not in r.text and "BULK" not in r.text


def test_a_non_admin_cannot_read_their_own_admin_view_either(client, env):
    assert get(client, env, f"/users/{uid(env, ANALYST)}", user=ANALYST).status_code == 403


def test_the_role_is_re_read_on_every_request(client, env):
    assert get(client, env, "/users", user=ADMIN).status_code == 200
    with Session(build_meta_engine(env)) as s:
        s.query(AppUser).filter(AppUser.username == ADMIN).update({"role": "Analyst"})
        s.commit()
    assert get(client, env, "/users", user=ADMIN).status_code == 403  # same token, role no longer Admin
    with Session(build_meta_engine(env)) as s:
        s.query(AppUser).filter(AppUser.username == ADMIN).update({"role": "Admin", "is_active": False})
        s.commit()
    assert get(client, env, "/users", user=ADMIN).status_code == 401  # deactivated


def test_an_admin_sees_the_full_explainable_breakdown_of_one_user(client, env):
    bulk = seed(env, ANALYST, "BULK_DATA_REQUEST")
    sens = seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    deny = [seed(env, ANALYST, "QUERY_DENIED", m) for m in (30, 25, 20)]
    seed(env, SUPPORT, "BULK_DATA_REQUEST")  # someone else
    r = get(client, env, f"/users/{uid(env, ANALYST)}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == set(RiskAssessmentAdminResponse.model_fields)
    assert (body["risk_score"], body["risk_level"], body["scoring_version"]) == (75, "HIGH", "risk-policy-v1")
    signals = {s["signal"]: s for s in body["signals"]}
    assert [s["signal"] for s in body["signals"]] == [
        "BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS", "REPEATED_QUERY_DENIED", "UNUSUAL_ACCESS_PATTERN",
        "UNUSUAL_ACCESS_TIME"]
    assert (signals["BULK_DATA_REQUEST"]["contribution"], signals["BULK_DATA_REQUEST"]["event_ids"]) == (30, [bulk])
    assert signals["SENSITIVE_DATA_ACCESS"]["event_ids"] == [sens] and signals["SENSITIVE_DATA_ACCESS"]["weight"] == 25
    assert set(signals["REPEATED_QUERY_DENIED"]["event_ids"]) == set(deny)
    for name in ("UNUSUAL_ACCESS_PATTERN", "UNUSUAL_ACCESS_TIME"):  # never fabricated
        assert (signals[name]["status"], signals[name]["contribution"], signals[name]["event_ids"]) == (
            "NOT_EVALUATED", 0, [])
    assert set(body["contributing_event_ids"]) == {bulk, sens, *deny}
    assert body["reasons"] and all(isinstance(x, str) for x in body["reasons"])
    assert sum(s["contribution"] for s in body["signals"]) == body["risk_score"]


def test_the_admin_view_of_a_user_with_no_events_is_a_zero_not_a_404(client, env):
    r = get(client, env, f"/users/{uid(env, SUPPORT)}")
    assert r.status_code == 200 and r.json()["risk_score"] == 0 and r.json()["username"] == SUPPORT


def test_an_unknown_user_is_404_and_bad_ids_are_422(client, env):
    r = get(client, env, "/users/99999")
    assert r.status_code == 404 and r.json()["error"]["code"] == "user_not_found"
    for bad in ("0", "-1", "abc", "1.5", "99999999999", "1;DROP"):
        assert get(client, env, f"/users/{bad}").status_code in (404, 422), bad
    for bad in ("0", "-1", "abc", "99999999999"):
        assert get(client, env, f"/users/{bad}").status_code == 422, bad


def test_an_actor_with_events_but_no_user_row_is_still_visible_to_admins(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    with raw(env.meta_db_path, foreign_keys=False) as c:
        c.execute("UPDATE app_users SET is_active = 0 WHERE username = ?", (ANALYST,))
        c.commit()
    r = get(client, env, f"/users/{uid(env, ANALYST)}")
    assert r.status_code == 200 and r.json()["risk_score"] == 30
    names = [i["username"] for i in get(client, env, "/users").json()["items"]]
    assert ANALYST in names  # inactive, but has recent events


def test_the_list_is_ordered_paginated_and_filterable(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")  # 55 MEDIUM
    seed(env, SUPPORT, "SENSITIVE_DATA_ACCESS")  # 25 LOW
    r = get(client, env, "/users")
    assert r.status_code == 200
    body = r.json()
    assert [(i["username"], i["risk_score"]) for i in body["items"]][:2] == [(ANALYST, 55), (SUPPORT, 25)]
    assert body["total"] == 3 and body["page"] == 1 and body["total_pages"] == 1  # Admin has score 0
    assert [i["risk_score"] for i in body["items"]] == sorted((i["risk_score"] for i in body["items"]), reverse=True)
    first = get(client, env, "/users", page=1, page_size=2).json()
    second = get(client, env, "/users", page=2, page_size=2).json()
    assert [i["username"] for i in first["items"]] == [ANALYST, SUPPORT]
    assert len(second["items"]) == 1 and first["total"] == second["total"] == 3 and first["total_pages"] == 2
    assert get(client, env, "/users", page=9, page_size=2).json()["items"] == []
    medium = get(client, env, "/users", risk_level="MEDIUM").json()
    assert [i["username"] for i in medium["items"]] == [ANALYST] and medium["total"] == 1
    assert get(client, env, "/users", risk_level="HIGH").json()["items"] == []
    assert {i["risk_level"] for i in get(client, env, "/users", risk_level="LOW").json()["items"]} == {"LOW"}


@pytest.mark.parametrize("params", [
    {"page": 0}, {"page": -1}, {"page": "x"}, {"page": 100_001}, {"page_size": 0}, {"page_size": 101},
    {"page_size": "x"}, {"risk_level": "CRITICAL"}, {"risk_level": "low"}, {"risk_level": ""},
])
def test_invalid_list_parameters_are_422(client, env, params):
    assert get(client, env, "/users", **params).status_code == 422


def test_users_are_isolated_in_the_list(client, env):
    seed(env, SUPPORT, "BULK_DATA_REQUEST")
    for m in (30, 20, 10):
        seed(env, ANALYST, "QUERY_DENIED", m)
    scores = {i["username"]: i["risk_score"] for i in get(client, env, "/users").json()["items"]}
    assert scores[SUPPORT] == 30 and scores[ANALYST] == 20 and scores[ADMIN] == 0


# ---------------------------------------------------------------------------------------------------------------
# failure handling, read-only behaviour, determinism, concurrency
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("path,user", [("/me", ANALYST), ("/users", ADMIN), ("/users/1", ADMIN)])
def test_a_missing_event_store_fails_safely_never_as_a_score(client, env, path, user, caplog):
    con = sqlite3.connect(env.meta_db_path)
    con.execute("DROP TABLE risk_events")  # e.g. a metadata database not yet upgraded to schema v5
    con.commit()
    con.close()
    caplog.set_level(logging.DEBUG)
    r = get(client, env, path, user=user)
    assert r.status_code == 503 and r.json()["error"]["code"] == "risk_assessment_unavailable"
    assert "risk_score" not in r.text and "LOW" not in r.text
    assert "risk_events" not in r.text and "no such table" not in r.text
    assert "RISK EVENT READ FAILED" in caplog.text and "no such table" not in caplog.text


def test_scoring_failures_never_become_a_default_score(env, factory, monkeypatch, caplog):
    import app.services.risk.assessment_service as svc

    def boom(*a, **k):
        raise RuntimeError("secret host=10.0.0.1")

    monkeypatch.setattr(svc, "compute_assessment", boom)
    caplog.set_level(logging.DEBUG)
    with factory() as session:
        service = RiskAssessmentService(session)
        with pytest.raises(RiskStoreUnavailableError):
            service.assess_current_user(CurrentUser(uid(env, ANALYST), ANALYST, "Analyst"))
        with pytest.raises(RiskStoreUnavailableError):
            service.assess_all(1, 10)
    assert "10.0.0.1" not in caplog.text and "secret" not in caplog.text and "RuntimeError" in caplog.text


def test_a_window_larger_than_the_read_cap_fails_instead_of_truncating(env, factory):
    for i in range(5):
        seed(env, ANALYST, "QUERY_SUCCESS", i)
    now = datetime.now(timezone.utc)
    with factory() as session:
        assert len(RiskEventReader(session, max_events=5).read(now - timedelta(hours=1), now)) == 5
        with pytest.raises(RiskStoreUnavailableError):
            RiskEventReader(session, max_events=4).read(now - timedelta(hours=1), now)


def test_the_reader_needs_aware_datetimes_and_never_selects_metadata(env, factory):
    seed(env, ANALYST, "QUERY_SUCCESS")
    with factory() as session:
        with pytest.raises(RiskStoreUnavailableError):
            RiskEventReader(session).read(datetime(2026, 1, 1), datetime(2026, 12, 31))
        rows = RiskEventReader(session).read(
            datetime.now(timezone.utc) - timedelta(hours=1), datetime.now(timezone.utc) + timedelta(minutes=1))
        # the metadata of a non-sensitive event is not selected at all; the only extra field is the closed exposure label
        assert len(rows) == 1 and set(rows[0].__dataclass_fields__) == {
            "event_id", "event_type", "occurred_at", "execution_id", "actor_id", "actor_username", "exposure"}
        assert rows[0].exposure is None


def test_assessments_are_read_only_and_leave_every_table_untouched(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    before = fingerprint(env.meta_db_path)
    for path, user in (("/me", ANALYST), ("/users", ADMIN), (f"/users/{uid(env, ANALYST)}", ADMIN), ("/users/99999", ADMIN)):
        get(client, env, path, user=user)
    assert fingerprint(env.meta_db_path) == before  # no score, no event, no audit row was written


def test_no_event_or_score_can_be_supplied_by_a_caller(client, env):
    for path in ("/me", "/users", "/users/1"):
        r = client.get(f"/api/risk{path}", headers=auth(env, ADMIN),
                       params={"risk_score": 0, "risk_level": "LOW", "events": "x", "score": 0})
        assert r.status_code in (200, 422)
    r = client.post("/api/risk/users", headers=auth(env, ADMIN), json={"events": [{"event_type": "BULK_DATA_REQUEST"}]})
    assert r.status_code == 405
    with raw(env.meta_db_path) as c:
        assert c.execute("SELECT count(*) FROM risk_events").fetchone()[0] == 0


def test_repeated_requests_return_identical_assessments(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")

    def stable(body):
        return {k: v for k, v in body.items() if k not in ("calculated_at", "window_start", "window_end")}

    first = stable(get(client, env, "/me", user=ANALYST).json())
    assert all(stable(get(client, env, "/me", user=ANALYST).json()) == first for _ in range(5))
    admin_first = stable(get(client, env, f"/users/{uid(env, ANALYST)}").json())
    assert all(stable(get(client, env, f"/users/{uid(env, ANALYST)}").json()) == admin_first for _ in range(5))


def test_concurrent_requests_all_see_a_consistent_score(client, env):
    for kind in ("BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS"):
        seed(env, ANALYST, kind)
    for m in (9, 8, 7):
        seed(env, ANALYST, "QUERY_DENIED", m)
    seed(env, SUPPORT, "SENSITIVE_DATA_ACCESS")
    barrier = threading.Barrier(8)

    def call(i: int):
        barrier.wait(timeout=10)
        user = ANALYST if i % 2 == 0 else SUPPORT
        r = get(client, env, "/me", user=user)
        return r.status_code, user, r.json()["risk_score"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(call, range(8)))
    assert all(status == 200 for status, _, _ in results)
    assert {(u, s) for _, u, s in results} == {(ANALYST, 75), (SUPPORT, 25)}  # never a mix of two states or two users


def test_a_new_event_is_visible_to_the_next_request_only_for_its_actor(client, env):
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 0
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 30
    assert get(client, env, "/me", user=SUPPORT).json()["risk_score"] == 0


def test_the_service_clock_and_policy_are_injectable_and_must_be_timezone_aware(env, factory):
    seed(env, ANALYST, "BULK_DATA_REQUEST", 5)
    user = CurrentUser(uid(env, ANALYST), ANALYST, "Analyst")
    with factory() as session:
        far_future = lambda: datetime.now(timezone.utc) + timedelta(days=2)  # noqa: E731
        assert RiskAssessmentService(session, clock=far_future).assess_current_user(user).score == 0  # aged out
        with pytest.raises(RiskStoreUnavailableError):
            RiskAssessmentService(session, clock=lambda: datetime(2026, 12, 14)).assess_current_user(user)  # naive
        ist = timezone(timedelta(hours=5, minutes=30))
        a = RiskAssessmentService(session, clock=lambda: datetime.now(ist)).assess_current_user(user)
        assert a.score == 30 and a.calculated_at.utcoffset() == timedelta(0) and a.policy_version == "risk-policy-v1"


def test_the_service_can_be_replaced_through_the_dependency_seam(client, env):
    from app.main import create_app

    seen = {}

    class Fixed(RiskAssessmentService):
        def assess_current_user(self, user):
            seen["user"] = user.username
            return super().assess_current_user(user)

    app = create_app()
    from fastapi.testclient import TestClient

    def provide():
        from app.core.database import get_meta_engine

        return Fixed(sessionmaker(bind=get_meta_engine())())

    app.dependency_overrides[get_risk_service] = provide
    with TestClient(app) as c:
        assert c.get("/api/risk/me", headers=auth(env, ANALYST)).status_code == 200
    assert seen["user"] == ANALYST


def test_risk_scores_do_not_change_permissions(client, env):
    """A HIGH score removes nothing and a LOW score grants nothing: this phase has no enforcement and RBAC is untouched."""
    assert get(client, env, "/users", user=ANALYST).status_code == 403  # LOW score (0) does not unlock the admin view
    seed(env, ADMIN, "BULK_DATA_REQUEST")
    seed(env, ADMIN, "SENSITIVE_DATA_ACCESS")
    for m in (9, 8, 7):
        seed(env, ADMIN, "QUERY_DENIED", m)
    assert get(client, env, "/me", user=ADMIN).json()["risk_level"] == "HIGH"
    assert get(client, env, "/users", user=ADMIN).status_code == 200  # a HIGH score takes nothing away (no 4C.3 yet)
    assert RiskLevel.HIGH.value == "HIGH" and DEFAULT_RISK_POLICY.version == "risk-policy-v1"


def test_the_responses_contain_no_sql_parameters_pii_or_credentials(client, env):
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    token = auth(env, ANALYST)["Authorization"].split()[1]
    texts = [get(client, env, "/me", user=ANALYST).text, get(client, env, "/users").text,
             get(client, env, f"/users/{uid(env, ANALYST)}").text]
    for text in texts:
        low = text.lower()
        for needle in ("select ", " from ", "password", "bearer", "traceback", token, "@example", "event_metadata",
                       "execution_id", "connection"):
            assert needle.lower() not in low, needle


# ---------------------------------------------------------------------------------------------------------------
# Phase 4C.2 final verification: what the live Analyst's two real events must (and must not) produce
# ---------------------------------------------------------------------------------------------------------------
LIVE_DENIED_METADATA = '{"denied_count":9,"error_code":"SQL_POLICY_DENIED","policy_denied_count":9,"predicate_denied_count":0}'
LIVE_SUCCESS_METADATA = '{"column_count":1,"masked_count":0,"row_count":1}'


def seed_live_shapes(env, user=ANALYST):
    seed(env, user, "QUERY_DENIED", 30, metadata=LIVE_DENIED_METADATA, connection="saffron_bank_postgresql")
    seed(env, user, "QUERY_SUCCESS", 5, metadata=LIVE_SUCCESS_METADATA, connection="saffron_bank_sqlite")


def test_one_denied_execution_with_many_denied_references_plus_a_plain_success_scores_zero(client, env):
    """The exact shape seen live: ONE denied execution (denied_count 9) and ONE harmless success. Not a repeated denial."""
    seed_live_shapes(env)
    body = get(client, env, "/me", user=ANALYST).json()
    assert (body["risk_score"], body["risk_level"]) == (0, "LOW")
    assert (body["total_eligible_events"], body["unique_event_count"]) == (2, 2)
    assert body["triggered_signals"] == []
    assert sorted(body["not_evaluated_signals"]) == ["UNUSUAL_ACCESS_PATTERN", "UNUSUAL_ACCESS_TIME"]
    admin = get(client, env, f"/users/{uid(env, ANALYST)}").json()
    signals = {s["signal"]: s for s in admin["signals"]}
    assert signals["REPEATED_QUERY_DENIED"]["status"] == "NOT_TRIGGERED" and signals["REPEATED_QUERY_DENIED"]["contribution"] == 0
    assert any("fewer than 3" in reason for reason in admin["reasons"])  # the explanation says why


@pytest.mark.parametrize("denied_count", [1, 9, 500, 100_000])
def test_the_denied_count_metadata_never_stands_in_for_distinct_denied_executions(client, env, denied_count):
    meta = json.dumps({"denied_count": denied_count, "error_code": "SQL_POLICY_DENIED",
                       "policy_denied_count": denied_count, "predicate_denied_count": 0})
    seed(env, ANALYST, "QUERY_DENIED", 10, metadata=meta)
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 0


def test_three_distinct_denied_executions_trigger_regardless_of_their_individual_denied_counts(client, env):
    for minutes in (30, 20, 10):
        seed(env, ANALYST, "QUERY_DENIED", minutes,
             metadata='{"denied_count":1,"error_code":"SQL_POLICY_DENIED","policy_denied_count":1,"predicate_denied_count":0}')
    body = get(client, env, "/me", user=ANALYST).json()
    assert (body["risk_score"], body["risk_level"], body["triggered_signals"]) == (20, "LOW", ["REPEATED_QUERY_DENIED"])


def test_the_live_shapes_plus_two_more_denied_executions_become_a_repeated_denial(client, env):
    seed_live_shapes(env)
    seed(env, ANALYST, "QUERY_DENIED", 20)
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 0  # two distinct denials: still not repeated
    seed(env, ANALYST, "QUERY_DENIED", 10)
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 20  # the third distinct execution


def test_the_scorer_never_reads_event_metadata_and_other_connections_do_not_matter(client, env):
    seed(env, ANALYST, "QUERY_DENIED", 30, metadata='{"denied_count":99999,"row_count":10000000}', connection="saffron_bank_postgresql")
    seed(env, ANALYST, "QUERY_DENIED", 20, connection="saffron_bank_sqlite")
    seed(env, ANALYST, "QUERY_DENIED", 10, connection="saffron_bank_postgresql")
    assert get(client, env, "/me", user=ANALYST).json()["risk_score"] == 20  # connection is irrelevant; metadata is unread
