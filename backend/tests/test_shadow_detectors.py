"""Phase 4C.6.1.2 - SHADOW-MODE detectors: unusual access time (Asia/Kolkata), unusual access pattern and authorization
failures. They must be visible to administrators and change NOTHING else: no score, no level, no enforcement decision,
no risk event, no policy weight or threshold, no blocked query.

Pure tests use hand-built ``ScoredEvent`` values; the API tests use disposable databases under tmp_path with the REAL
authentication, query pipeline, scoring and enforcement. The real metadata database and ``.env`` are never opened.
"""

from __future__ import annotations

import ast
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.core.security import CurrentUser
from app.services.risk.auth_failures import (
    AuthorizationFailure,
    AuthorizationFailureKind,
    AuthorizationFailureLog,
    authorization_failures,
)
from app.services.risk.enforcement import RiskEnforcer
from app.services.risk.scoring import ScoredEvent, compute_assessment
from app.services.risk.scoring_policy import DEFAULT_RISK_POLICY, RiskSignal
from app.services.risk.shadow_detectors import (
    DETECTOR_MODE,
    ORG_TIMEZONE,
    ORG_TIMEZONE_NAME,
    SHADOW_WINDOW,
    DetectorMode,
    ShadowDetector,
    evaluate_actor,
    evaluate_all,
    is_unusual_time,
    to_org_time,
)
from tests.policy_meta_helpers import raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged, target_engine  # noqa: F401
from tests.test_audit_logs_api import ADMIN, ANALYST, SUPPORT, auth  # noqa: F401
from tests.test_query_api import app_client, client, env, run  # noqa: F401  (fixtures and helpers)
from tests.test_risk_assessment_api import uid

APP = Path(__file__).resolve().parents[1] / "app"
UTC = timezone.utc
ACTOR = 11


def utc(*args) -> datetime:
    return datetime(*args, tzinfo=UTC)


def ist(*args) -> datetime:
    return datetime(*args, tzinfo=ORG_TIMEZONE)


_n = [0]


def ev(kind: str, at: datetime, *, actor=ACTOR, execution: str | None = None) -> ScoredEvent:
    _n[0] += 1
    return ScoredEvent(f"{_n[0]:032x}", kind, at, execution or f"{_n[0]:016x}", actor, "shadow_user")


def detection(report, detector: ShadowDetector):
    return next(d for d in report.detections if d.detector is detector)


def window_around(moment: datetime):
    end = moment + timedelta(minutes=1)
    return end - SHADOW_WINDOW, end


# ===================================================================================================================
# Asia/Kolkata
# ===================================================================================================================
def test_the_organisation_timezone_is_asia_kolkata_at_utc_plus_0530():
    assert ORG_TIMEZONE_NAME == "Asia/Kolkata"
    assert ORG_TIMEZONE.utcoffset(None) == timedelta(hours=5, minutes=30)
    assert to_org_time(utc(2026, 12, 17, 0, 0)).isoformat() == "2026-12-17T05:30:00+05:30"


def test_the_fixed_offset_matches_the_iana_zone_when_tzdata_is_available():
    zoneinfo = pytest.importorskip("zoneinfo")
    try:
        zone = zoneinfo.ZoneInfo("Asia/Kolkata")
    except zoneinfo.ZoneInfoNotFoundError:
        pytest.skip("tzdata is not installed on this machine; the fixed offset is used by design")
    for moment in (utc(1990, 1, 1), utc(2026, 3, 29, 1, 30), utc(2026, 10, 25, 1, 30), utc(2035, 6, 1, 12)):
        assert moment.astimezone(zone).utcoffset() == ORG_TIMEZONE.utcoffset(None)


def test_naive_stored_timestamps_are_utc_and_aware_ones_are_converted():
    assert to_org_time(datetime(2026, 12, 17, 2, 30)) == ist(2026, 12, 17, 8, 0)
    assert to_org_time(ist(2026, 12, 17, 8, 0)) == ist(2026, 12, 17, 8, 0)


@pytest.mark.parametrize("moment,unusual", [
    # Thursday 17 Dec 2026, business hours 08:00 <= t < 20:00 IST
    (utc(2026, 12, 17, 2, 29, 59), True),    # 07:59:59 IST
    (utc(2026, 12, 17, 2, 30, 0), False),    # 08:00:00 IST - first usual second
    (utc(2026, 12, 17, 14, 29, 59), False),  # 19:59:59 IST - last usual second
    (utc(2026, 12, 17, 14, 30, 0), True),    # 20:00:00 IST
    (utc(2026, 12, 16, 20, 0, 0), True),     # 01:30 IST on Thursday, although 20:00 UTC Wednesday looks "evening"
    (utc(2026, 12, 17, 23, 0, 0), True),     # 04:30 IST Friday
    (utc(2026, 12, 17, 6, 0, 0), False),     # 11:30 IST: midday
    # Saturday is a working day; Sunday (IST calendar day) is not
    (utc(2026, 12, 19, 6, 0, 0), False),     # Saturday 11:30 IST
    (utc(2026, 12, 19, 18, 29, 59), True),   # Saturday 23:59:59 IST (after hours)
    (utc(2026, 12, 19, 18, 30, 0), True),    # Sunday 00:00 IST, still Saturday 18:30 in UTC
    (utc(2026, 12, 20, 6, 0, 0), True),      # Sunday 11:30 IST
    (utc(2026, 12, 21, 2, 30, 0), False),    # Monday 08:00 IST
])
def test_business_hours_are_judged_on_the_ist_clock_and_calendar(moment, unusual):
    assert is_unusual_time(moment) is unusual
    assert is_unusual_time(moment.replace(tzinfo=None)) is unusual  # the naive (stored) form is the same moment


def test_the_unusual_time_detector_counts_executions_once_on_the_ist_clock():
    night = utc(2026, 12, 17, 20, 0)  # 01:30 IST
    day = utc(2026, 12, 17, 6, 0)  # 11:30 IST
    execution = "1" * 16
    events = [
        ev("QUERY_SUCCESS", night, execution=execution),
        ev("SENSITIVE_DATA_ACCESS", night, execution=execution),  # same execution: not a second occurrence
        ev("QUERY_DENIED", night + timedelta(minutes=5)),
        ev("QUERY_SUCCESS", day),
    ]
    start, end = window_around(night + timedelta(minutes=5))
    d = detection(evaluate_actor(ACTOR, "x", events, [], start, end), ShadowDetector.UNUSUAL_ACCESS_TIME)
    assert (d.detected, d.occurrences) == (True, 2)
    assert d.event_ids == (events[0].event_id, events[2].event_id)
    assert "Asia/Kolkata" in d.reason


def test_daytime_activity_is_not_unusual():
    day = utc(2026, 12, 17, 6, 0)
    events = [ev("QUERY_SUCCESS", day + timedelta(minutes=i)) for i in range(5)]
    report = evaluate_actor(ACTOR, "x", events, [], *window_around(day + timedelta(minutes=5)))
    assert report.detected == ()


# ===================================================================================================================
# Unusual access pattern
# ===================================================================================================================
def test_a_burst_of_executions_is_an_unusual_pattern_only_at_the_threshold():
    t0 = utc(2026, 12, 17, 6, 0)
    below = [ev("QUERY_SUCCESS", t0 + timedelta(seconds=10 * i)) for i in range(29)]
    window = window_around(t0 + timedelta(minutes=10))
    assert not detection(evaluate_actor(ACTOR, "x", below, [], *window), ShadowDetector.UNUSUAL_ACCESS_PATTERN).detected
    at = below + [ev("QUERY_DENIED", t0 + timedelta(minutes=9))]
    d = detection(evaluate_actor(ACTOR, "x", at, [], *window), ShadowDetector.UNUSUAL_ACCESS_PATTERN)
    assert d.detected and d.occurrences == 30 and "30 executions within 10 minutes" in d.reason


def test_thirty_executions_spread_over_more_than_ten_minutes_are_not_a_burst():
    t0 = utc(2026, 12, 17, 6, 0)
    spread = [ev("QUERY_SUCCESS", t0 + timedelta(seconds=21 * i)) for i in range(30)]  # 609 s > 600 s
    d = detection(evaluate_actor(ACTOR, "x", spread, [], *window_around(t0 + timedelta(minutes=11))),
                  ShadowDetector.UNUSUAL_ACCESS_PATTERN)
    assert not d.detected


def test_a_burst_of_sensitive_access_is_an_unusual_pattern():
    t0 = utc(2026, 12, 17, 6, 0)
    events = [ev("SENSITIVE_DATA_ACCESS", t0 + timedelta(minutes=6 * i)) for i in range(10)]  # 54 minutes
    d = detection(evaluate_actor(ACTOR, "x", events, [], *window_around(t0 + timedelta(hours=1))),
                  ShadowDetector.UNUSUAL_ACCESS_PATTERN)
    assert d.detected and "sensitive-output" in d.reason
    nine = detection(evaluate_actor(ACTOR, "x", events[:9], [], *window_around(t0 + timedelta(hours=1))),
                     ShadowDetector.UNUSUAL_ACCESS_PATTERN)
    assert not nine.detected


# ===================================================================================================================
# Authorization failures
# ===================================================================================================================
def failures(actor, at, n, spacing=timedelta(minutes=3), kind=AuthorizationFailureKind.ROLE_DENIED):
    return [AuthorizationFailure(actor, kind, at + spacing * i) for i in range(n)]


def test_five_authorization_failures_within_fifteen_minutes_are_detected():
    t0 = utc(2026, 12, 17, 6, 0)
    window = window_around(t0 + timedelta(minutes=30))
    four = failures(ACTOR, t0, 4)
    assert not detection(evaluate_actor(ACTOR, "x", [], four, *window), ShadowDetector.AUTHORIZATION_FAILURE).detected
    five = four + failures(ACTOR, t0 + timedelta(minutes=12), 1, kind=AuthorizationFailureKind.LOGIN_FAILED)
    d = detection(evaluate_actor(ACTOR, "x", [], five, *window), ShadowDetector.AUTHORIZATION_FAILURE)
    assert d.detected and d.occurrences == 5 and d.event_ids == ()
    slow = failures(ACTOR, t0, 5, spacing=timedelta(minutes=4))  # 16 minutes
    assert not detection(evaluate_actor(ACTOR, "x", [], slow, *window), ShadowDetector.AUTHORIZATION_FAILURE).detected


def test_failures_of_other_users_or_outside_the_window_are_ignored():
    t0 = utc(2026, 12, 17, 6, 0)
    others = failures(ACTOR + 1, t0, 10) + failures(ACTOR, t0 - timedelta(days=2), 10)
    d = detection(evaluate_actor(ACTOR, "x", [], others, *window_around(t0 + timedelta(minutes=40))),
                  ShadowDetector.AUTHORIZATION_FAILURE)
    assert not d.detected


def test_evaluate_all_reports_every_actor_with_activity_or_failures():
    t0 = utc(2026, 12, 17, 20, 0)  # 01:30 IST
    events = [ev("QUERY_SUCCESS", t0, actor=1), ev("QUERY_SUCCESS", t0, actor=2)]
    reports = evaluate_all(events, failures(3, t0, 5), {1: "a", 2: "b"}, *window_around(t0 + timedelta(minutes=20)))
    assert [r.actor_id for r in reports] == [1, 2, 3]
    assert [r.username for r in reports] == ["shadow_user", "shadow_user", "unknown"]
    assert reports[2].detected == (ShadowDetector.AUTHORIZATION_FAILURE,)
    assert all(r.mode is DetectorMode.SHADOW for r in reports)


# ===================================================================================================================
# The record of authorization failures (process-local, bounded, never identifying)
# ===================================================================================================================
def test_the_record_is_bounded_pruned_resettable_and_thread_safe():
    clock = [utc(2026, 12, 17, 6, 0)]
    log = AuthorizationFailureLog(clock=lambda: clock[0], max_entries=100)
    threads = [threading.Thread(target=lambda: [log.record(1, AuthorizationFailureKind.ROLE_DENIED) for _ in range(50)])
               for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(log.snapshot()) == 100  # bounded
    clock[0] += timedelta(hours=25)
    assert log.snapshot() == ()  # older than 24 hours: pruned
    log.record(1, AuthorizationFailureKind.LOGIN_FAILED)
    log.record_anonymous_login_failure()
    log.record_throttled_login()
    assert len(log.snapshot()) == 1 and log.anonymous_counts() == (1, 1)
    log.reset()
    assert log.snapshot() == () and log.anonymous_counts() == (0, 0) and log.started_at == clock[0]


@pytest.mark.parametrize("bad", [0, -1, "1", None, True, 1.0])
def test_the_record_ignores_anything_that_is_not_a_user_id_and_never_raises(bad):
    log = AuthorizationFailureLog()
    log.record(bad, AuthorizationFailureKind.ROLE_DENIED)
    log.record(1, "ROLE_DENIED")  # not the enum
    assert log.snapshot() == ()


def test_a_record_holds_an_id_a_kind_and_a_time_only():
    assert set(AuthorizationFailure.__dataclass_fields__) == {"actor_id", "kind", "occurred_at"}
    assert "actor" not in repr(AuthorizationFailure(5, AuthorizationFailureKind.ROLE_DENIED, utc(2026, 1, 1)))


@pytest.fixture
def fresh_failures():
    authorization_failures().reset()
    yield authorization_failures()
    authorization_failures().reset()


def test_a_role_denied_request_is_recorded_without_changing_the_403(client, env, fresh_failures):
    r = client.get("/api/risk/users", headers=auth(env, ANALYST))
    assert r.status_code == 403 and r.json()["error"]["code"]
    (entry,) = fresh_failures.snapshot()
    assert (entry.actor_id, entry.kind) == (uid(env, ANALYST), AuthorizationFailureKind.ROLE_DENIED)
    assert client.get("/api/risk/users", headers=auth(env, ADMIN)).status_code == 200
    assert len(fresh_failures.snapshot()) == 1  # a permitted request records nothing


def test_failed_sign_ins_are_recorded_by_account_id_or_anonymously(client, env, fresh_failures):
    r = client.post("/api/auth/login", json={"username": ANALYST, "password": "definitely-wrong-password"})
    assert r.status_code == 401
    r = client.post("/api/auth/login", json={"username": "no_such_person", "password": "definitely-wrong-password"})
    assert r.status_code == 401
    (entry,) = fresh_failures.snapshot()
    assert (entry.actor_id, entry.kind) == (uid(env, ANALYST), AuthorizationFailureKind.LOGIN_FAILED)
    assert fresh_failures.anonymous_counts() == (1, 0)
    text = repr(fresh_failures.snapshot()) + repr(fresh_failures)
    assert "no_such_person" not in text and "definitely-wrong" not in text and ANALYST not in text


# ===================================================================================================================
# Shadow mode: nothing but monitoring changes
# ===================================================================================================================
def test_there_is_exactly_one_mode_and_it_is_shadow():
    assert list(DetectorMode) == [DetectorMode.SHADOW] and DETECTOR_MODE is DetectorMode.SHADOW


def test_no_scoring_enforcement_query_or_writer_module_uses_the_detectors():
    users = set()
    for path in APP.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.endswith(("shadow_detectors", "auth_failures")):
                users.add(path.relative_to(APP).as_posix())
    assert users == {
        "services/risk/monitoring.py",  # the read-only monitoring view
        "api/risk_monitoring.py",  # its Admin-only route
        "services/risk/shadow_detectors.py",  # uses the failure record type
        "api/deps.py", "api/auth.py",  # record failures only (never read them)
    }


def test_the_detector_module_writes_nothing_and_reads_no_policy():
    source = (APP / "services/risk/shadow_detectors.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for banned in ("Session", "select", "commit", "insert", "RiskEventWriter", "RiskScoringPolicy", "weight",
                   "compute_assessment", "RiskEnforcer", "build_event"):
        assert banned not in names, banned


def test_detections_never_change_an_assessment_or_an_enforcement_decision():
    night = utc(2026, 12, 17, 20, 0)  # 01:30 IST
    events = [ev("QUERY_SUCCESS", night + timedelta(seconds=10 * i)) for i in range(40)]
    events += [ev("SENSITIVE_DATA_ACCESS", night + timedelta(minutes=i)) for i in range(12)]
    fails = failures(ACTOR, night, 8, spacing=timedelta(minutes=1))
    now = night + timedelta(minutes=30)
    report = evaluate_actor(ACTOR, "x", events, fails, now - SHADOW_WINDOW, now)
    assert set(report.detected) == set(ShadowDetector)  # every detector fires...

    before = compute_assessment(ACTOR, "x", events, DEFAULT_RISK_POLICY, now)
    evaluate_all(events, fails, {}, now - SHADOW_WINDOW, now)
    after = compute_assessment(ACTOR, "x", events, DEFAULT_RISK_POLICY, now)
    assert before == after  # ...and the assessment is identical
    for signal in (RiskSignal.UNUSUAL_ACCESS_TIME, RiskSignal.UNUSUAL_ACCESS_PATTERN):
        assert after.signal(signal).status.value == "NOT_EVALUATED" and after.signal(signal).contribution == 0
    user = CurrentUser(id=ACTOR, username="x", role="Analyst")
    decide = lambda: RiskEnforcer(lambda u: compute_assessment(u.id, "x", events, DEFAULT_RISK_POLICY, now)).decide(user)
    assert decide() == decide()
    assert DEFAULT_RISK_POLICY.evaluated_baseline_signals == frozenset()


def _risk_events(env):
    with raw(env.meta_db_path) as c:
        return c.execute("SELECT event_type, count(*) FROM risk_events GROUP BY event_type ORDER BY 1").fetchall()


def test_reading_shadow_detections_changes_no_score_no_event_and_blocks_no_query(client, env, fresh_failures):
    for _ in range(6):
        assert client.get("/api/risk/policies", headers=auth(env, ANALYST)).status_code == 403  # 6 role denials
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200
    events_before = _risk_events(env)
    score_before = client.get("/api/risk/me", headers=auth(env, ANALYST)).json()

    r = client.get("/api/risk/monitoring/shadow-detections", headers=auth(env, ADMIN))
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    body = r.json()
    assert (body["mode"], body["affects_score"], body["affects_enforcement"], body["timezone"]) == (
        "SHADOW", False, False, "Asia/Kolkata")
    mine = next(u for u in body["users"] if u["user_id"] == uid(env, ANALYST))
    assert "AUTHORIZATION_FAILURE" in {d["detector"] for d in mine["detections"]}

    assert _risk_events(env) == events_before  # nothing was written
    score_after = client.get("/api/risk/me", headers=auth(env, ANALYST)).json()
    strip = lambda b: {k: v for k, v in b.items() if k not in ("calculated_at", "window_start", "window_end")}
    assert strip(score_after) == strip(score_before)
    assert "AUTHORIZATION_FAILURE" not in score_after["triggered_signals"]
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200  # not blocked
