"""Phase 4C.2 - the pure risk scoring engine and its policy (no database, no HTTP).

Fixed clock everywhere: ``NOW`` is passed in, so every result is reproducible.
"""

from __future__ import annotations

import ast
import dataclasses
import itertools
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import app.services.risk as risk_package
from app.services.risk.scoring import (
    KNOWN_EVENT_TYPES,
    RiskAssessment,
    ScoredEvent,
    SignalStatus,
    compute_assessment,
    to_utc,
)
from app.services.risk.scoring_policy import (
    BASELINE_SIGNALS,
    DEFAULT_RISK_POLICY,
    InvalidRiskPolicyError,
    RiskLevel,
    RiskScoringPolicy,
    RiskSignal,
    StaticRiskPolicyProvider,
)

NOW = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
P = DEFAULT_RISK_POLICY
APP_DIR = Path(risk_package.__file__).resolve().parents[2]
_n = itertools.count(1)


def ev(kind: str, minutes_ago: float = 5, *, actor: int = 1, name: str = "alice", execution: str | None = "auto",
       event_id: str | None = None, at: datetime | None = None) -> ScoredEvent:
    n = next(_n)
    return ScoredEvent(
        event_id=event_id or f"{n:032x}",
        event_type=kind,
        occurred_at=at if at is not None else (NOW - timedelta(minutes=minutes_ago)).replace(tzinfo=None),
        execution_id=f"{n:016x}" if execution == "auto" else execution,
        actor_id=actor,
        actor_username=name,
    )


def score(events, policy=P, *, actor=1, now=NOW) -> RiskAssessment:
    return compute_assessment(actor, "alice", events, policy, now)


def denied(count: int, spacing_minutes: float = 1, start_minutes_ago: float = 30, **kw):
    return [ev("QUERY_DENIED", start_minutes_ago - i * spacing_minutes, **kw) for i in range(count)]


# ---- the policy -----------------------------------------------------------------------------------------------
def test_the_default_policy_has_the_specified_weights_levels_and_version():
    assert {s.value: P.weight(s) for s in RiskSignal} == {
        "BULK_DATA_REQUEST": 30, "SENSITIVE_DATA_ACCESS": 25, "REPEATED_QUERY_DENIED": 20,
        "UNUSUAL_ACCESS_PATTERN": 15, "UNUSUAL_ACCESS_TIME": 10,
    }
    assert sum(P.weights.values()) == 100  # the cap is only a safety net
    assert (P.medium_min, P.high_min) == (30, 60)
    assert P.version == "risk-policy-v1" and P.window == timedelta(hours=24)
    assert (P.denied_repeat_threshold, P.denied_repeat_span) == (3, timedelta(minutes=60))
    assert P.evaluated_baseline_signals == frozenset()
    assert BASELINE_SIGNALS == {RiskSignal.UNUSUAL_ACCESS_PATTERN, RiskSignal.UNUSUAL_ACCESS_TIME}


def test_the_policy_is_immutable_and_provider_returns_it():
    with pytest.raises(dataclasses.FrozenInstanceError):
        P.version = "x"  # type: ignore[misc]
    with pytest.raises(TypeError):
        P.weights[RiskSignal.BULK_DATA_REQUEST] = 0  # type: ignore[index]
    assert StaticRiskPolicyProvider().current() is DEFAULT_RISK_POLICY
    assert hash(P) == hash(P)


def _policy(**over):
    base = dict(
        version="risk-policy-v1", window=timedelta(hours=24), weights=dict(P.weights), denied_repeat_threshold=3,
        denied_repeat_span=timedelta(minutes=60), medium_min=30, high_min=60,
    )
    base.update(over)
    return RiskScoringPolicy(**base)


@pytest.mark.parametrize("bad", [
    dict(version="V1"), dict(version=""), dict(version=1), dict(window=timedelta(minutes=5)),
    dict(window=timedelta(days=31)), dict(window=24), dict(weights={RiskSignal.BULK_DATA_REQUEST: 30}),
    dict(weights={**P.weights, RiskSignal.BULK_DATA_REQUEST: 101}),
    dict(weights={**P.weights, RiskSignal.BULK_DATA_REQUEST: -1}),
    dict(weights={**P.weights, RiskSignal.BULK_DATA_REQUEST: True}),
    dict(weights={**P.weights, RiskSignal.BULK_DATA_REQUEST: 1.5}),
    dict(denied_repeat_threshold=1), dict(denied_repeat_threshold=0), dict(denied_repeat_threshold=True),
    dict(denied_repeat_span=timedelta(seconds=10)), dict(denied_repeat_span=timedelta(hours=48)),
    dict(medium_min=0), dict(medium_min=60), dict(high_min=101), dict(high_min=30),
    dict(evaluated_baseline_signals=frozenset({RiskSignal.BULK_DATA_REQUEST})),
    dict(evaluated_baseline_signals={RiskSignal.UNUSUAL_ACCESS_TIME}),
])
def test_an_invalid_policy_cannot_be_built(bad):
    with pytest.raises(InvalidRiskPolicyError):
        _policy(**bad)


# ---- scoring rules -------------------------------------------------------------------------------------------
def test_zero_events_score_zero_low():
    a = score([])
    assert (a.score, a.level) == (0, RiskLevel.LOW)
    assert (a.total_eligible_events, a.unique_event_count) == (0, 0)
    assert a.contributing_event_ids == () and all(s.contribution == 0 for s in a.signals)


def test_one_bulk_event_contributes_30():
    e = ev("BULK_DATA_REQUEST")
    a = score([e])
    assert (a.score, a.level) == (30, RiskLevel.MEDIUM)
    assert a.signal(RiskSignal.BULK_DATA_REQUEST).contribution == 30
    assert a.signal(RiskSignal.BULK_DATA_REQUEST).event_ids == (e.event_id,)
    assert a.contributing_event_ids == (e.event_id,)


def test_one_sensitive_event_contributes_25():
    e = ev("SENSITIVE_DATA_ACCESS")
    a = score([e])
    assert (a.score, a.level) == (25, RiskLevel.LOW)
    assert a.signal(RiskSignal.SENSITIVE_DATA_ACCESS).contribution == 25 and a.contributing_event_ids == (e.event_id,)


def test_query_success_is_never_a_penalty_but_is_counted_as_an_event():
    a = score([ev("QUERY_SUCCESS", i) for i in range(1, 200)])
    assert a.score == 0 and a.total_eligible_events == a.unique_event_count == 199
    assert a.contributing_event_ids == ()


def test_a_single_denied_event_is_not_repeated_denial():
    a = score([ev("QUERY_DENIED")])
    d = a.signal(RiskSignal.REPEATED_QUERY_DENIED)
    assert a.score == 0 and d.status is SignalStatus.NOT_TRIGGERED and d.contribution == 0 and d.event_ids == ()
    assert a.total_eligible_events == 1  # still an eligible event, just not a penalty
    assert any("fewer than 3" in r for r in a.reasons)  # and the explanation says why


def test_two_denied_events_are_still_not_repeated():
    assert score(denied(2)).score == 0


def test_three_denied_executions_within_the_span_are_repeated_denial():
    events = denied(3, spacing_minutes=10, start_minutes_ago=30)  # 20 minutes apart overall
    a = score(events)
    d = a.signal(RiskSignal.REPEATED_QUERY_DENIED)
    assert (a.score, d.status, d.contribution) == (20, SignalStatus.TRIGGERED, 20)
    assert set(d.event_ids) == {e.event_id for e in events}


def test_the_denial_span_is_inclusive_and_the_threshold_exact():
    inside = [ev("QUERY_DENIED", 90), ev("QUERY_DENIED", 60), ev("QUERY_DENIED", 30)]  # exactly 60 minutes first-to-last
    assert score(inside).score == 20
    outside = [ev("QUERY_DENIED", 91), ev("QUERY_DENIED", 60), ev("QUERY_DENIED", 30)]  # 61 minutes
    assert score(outside).score == 0


def test_denials_spread_over_the_day_are_not_a_burst():
    spread = [ev("QUERY_DENIED", m) for m in (1200, 600, 100, 5)]
    assert score(spread).score == 0 and score(spread).total_eligible_events == 4


def test_a_burst_is_found_anywhere_in_the_window_and_only_burst_members_contribute():
    old = [ev("QUERY_DENIED", m) for m in (1300, 900)]
    burst = [ev("QUERY_DENIED", m) for m in (200, 190, 185)]
    a = score(old + burst)
    assert a.score == 20
    assert set(a.signal(RiskSignal.REPEATED_QUERY_DENIED).event_ids) == {e.event_id for e in burst}


def test_two_events_for_one_execution_count_once_for_denial():
    twin = "e" * 16
    events = [ev("QUERY_DENIED", 20, execution=twin), ev("QUERY_DENIED", 19, execution=twin), ev("QUERY_DENIED", 18)]
    a = score(events)
    assert a.score == 0  # only 2 distinct executions
    assert a.total_eligible_events == a.unique_event_count == 3  # different event ids, same execution
    events.append(ev("QUERY_DENIED", 17))
    assert score(events).score == 20


def test_repeated_bulk_events_count_once_signals_add_up_and_the_score_is_capped():
    assert score([ev("BULK_DATA_REQUEST", i) for i in range(1, 30)]).score == 30
    a = score([ev("BULK_DATA_REQUEST"), ev("SENSITIVE_DATA_ACCESS"), *denied(3)])
    assert a.score == 75 and a.level is RiskLevel.HIGH
    everything = [ev("BULK_DATA_REQUEST"), ev("SENSITIVE_DATA_ACCESS"), ev("UNUSUAL_ACCESS_PATTERN"),
                  ev("UNUSUAL_ACCESS_TIME"), *denied(5)]
    assert score(everything).score == 100
    heavy = _policy(weights={s: 60 for s in RiskSignal})
    assert score([ev("BULK_DATA_REQUEST"), ev("SENSITIVE_DATA_ACCESS")], heavy).score == 100  # capped, never 120


def test_one_execution_may_legitimately_trigger_two_different_signals():
    shared = "d" * 16
    a = score([ev("BULK_DATA_REQUEST", execution=shared), ev("SENSITIVE_DATA_ACCESS", execution=shared),
               ev("QUERY_SUCCESS", execution=shared)])
    assert a.score == 55  # two independent signals; QUERY_SUCCESS of the same execution adds nothing
    assert a.total_eligible_events == 3


@pytest.mark.parametrize("points,level", [
    (0, RiskLevel.LOW), (29, RiskLevel.LOW), (30, RiskLevel.MEDIUM), (59, RiskLevel.MEDIUM),
    (60, RiskLevel.HIGH), (100, RiskLevel.HIGH),
])
def test_level_boundaries(points, level):
    assert P.level_for(points) is level


@pytest.mark.parametrize("bad", [-1, 101, 1.5, "30", None, True])
def test_level_for_rejects_out_of_range_scores(bad):
    with pytest.raises(ValueError):
        P.level_for(bad)


def test_levels_of_real_scores():
    assert score([ev("SENSITIVE_DATA_ACCESS")]).level is RiskLevel.LOW  # 25
    assert score([ev("BULK_DATA_REQUEST")]).level is RiskLevel.MEDIUM  # 30
    assert score([ev("BULK_DATA_REQUEST"), ev("SENSITIVE_DATA_ACCESS")]).level is RiskLevel.MEDIUM  # 55
    assert score([ev("BULK_DATA_REQUEST"), ev("SENSITIVE_DATA_ACCESS"), *denied(3)]).level is RiskLevel.HIGH  # 75
    assert score([ev("BULK_DATA_REQUEST"), *denied(3)]).level is RiskLevel.MEDIUM  # 50


# ---- baseline-dependent signals ------------------------------------------------------------------------------
def test_baseline_signals_are_not_evaluated_and_never_fabricated():
    a = score([ev("QUERY_SUCCESS"), ev("BULK_DATA_REQUEST")])
    for signal in BASELINE_SIGNALS:
        r = a.signal(signal)
        assert (r.status, r.contribution, r.event_ids) == (SignalStatus.NOT_EVALUATED, 0, ())
        assert "no baseline" in r.reason.lower()
    assert a.score == 30  # nothing was added for them
    assert sum(1 for r in a.reasons if "Not evaluated" in r) == 2


def test_persisted_baseline_events_are_evidence_when_they_exist():
    e1, e2 = ev("UNUSUAL_ACCESS_PATTERN"), ev("UNUSUAL_ACCESS_TIME")
    a = score([e1, e2])
    assert a.score == 25
    assert a.signal(RiskSignal.UNUSUAL_ACCESS_PATTERN).status is SignalStatus.TRIGGERED
    assert a.signal(RiskSignal.UNUSUAL_ACCESS_TIME).event_ids == (e2.event_id,)


def test_with_an_evaluating_policy_absence_is_not_triggered_rather_than_not_evaluated():
    policy = _policy(evaluated_baseline_signals=frozenset({RiskSignal.UNUSUAL_ACCESS_TIME}))
    a = score([], policy)
    assert a.signal(RiskSignal.UNUSUAL_ACCESS_TIME).status is SignalStatus.NOT_TRIGGERED
    assert a.signal(RiskSignal.UNUSUAL_ACCESS_PATTERN).status is SignalStatus.NOT_EVALUATED


# ---- deduplication ------------------------------------------------------------------------------------------
def test_the_same_event_id_is_never_counted_twice():
    e = ev("BULK_DATA_REQUEST", 10)
    a = score([e, e, dataclasses.replace(e), dataclasses.replace(e, occurred_at=e.occurred_at + timedelta(minutes=1))])
    assert a.total_eligible_events == 4 and a.unique_event_count == 1 and a.score == 30
    assert a.contributing_event_ids == (e.event_id,)


def test_duplicate_denied_events_do_not_fake_a_repeat():
    e = ev("QUERY_DENIED", 10)
    a = score([e, e, e, e])
    assert a.unique_event_count == 1 and a.score == 0


def test_the_earliest_copy_of_a_duplicate_wins():
    first = ev("QUERY_DENIED", 50, event_id="a" * 32, execution="1" * 16)
    later = dataclasses.replace(first, occurred_at=first.occurred_at + timedelta(minutes=30))
    a = score([later, first, ev("QUERY_DENIED", 45), ev("QUERY_DENIED", 40)])
    assert a.score == 20  # 50, 45, 40 minutes ago: a burst only if the earliest copy is the one kept


# ---- grouping, isolation, window, time ----------------------------------------------------------------------
def test_events_are_grouped_by_actor_id_and_actors_stay_isolated():
    mine = [ev("BULK_DATA_REQUEST", actor=1), ev("SENSITIVE_DATA_ACCESS", actor=1)]
    theirs = [ev("BULK_DATA_REQUEST", actor=2, name="bob"), *denied(3, actor=2, name="bob"),
              ev("SENSITIVE_DATA_ACCESS", actor=2, name="bob")]
    mixed = mine + theirs
    a1, a2 = score(mixed, actor=1), score(mixed, actor=2)
    assert a1.score == 55 and a1.unique_event_count == 2
    assert a2.score == 75 and a2.unique_event_count == 5
    assert set(a1.contributing_event_ids) == {e.event_id for e in mine}
    assert not set(a1.contributing_event_ids) & set(a2.contributing_event_ids)
    assert score(theirs, actor=1).score == 0  # another actor's events never touch this score
    assert score(mixed, actor=3).score == 0


def test_the_username_is_a_snapshot_never_the_grouping_key():
    renamed = [ev("BULK_DATA_REQUEST", 100, name="old_name"), ev("SENSITIVE_DATA_ACCESS", 10, name="new_name")]
    a = score(renamed)
    assert a.score == 55 and a.username == "new_name"  # same actor id, newest snapshot
    same_name_other_id = [ev("BULK_DATA_REQUEST", actor=99, name="alice")]
    assert score(same_name_other_id, actor=1).score == 0
    assert score([], actor=1).username == "alice"  # no events: the supplied (authenticated) name


def test_events_outside_the_window_or_from_the_future_are_ignored():
    a = score([ev("BULK_DATA_REQUEST", 24 * 60 + 1), ev("SENSITIVE_DATA_ACCESS", -5)])
    assert a.score == 0 and a.total_eligible_events == 0
    assert score([ev("BULK_DATA_REQUEST", 24 * 60)]).score == 30  # exactly on the start boundary: included
    assert score([ev("BULK_DATA_REQUEST", 0)]).score == 30  # exactly "now": included
    assert score([ev("BULK_DATA_REQUEST", -0.001)]).score == 0


def test_naive_events_are_utc_and_aware_ones_are_converted():
    ist = timezone(timedelta(hours=5, minutes=30))
    naive_utc = datetime(2026, 12, 14, 11, 0)
    aware_ist = datetime(2026, 12, 14, 16, 30, tzinfo=ist)  # the same instant
    assert to_utc(naive_utc) == to_utc(aware_ist) == datetime(2026, 12, 14, 11, 0, tzinfo=timezone.utc)
    a = score([ev("BULK_DATA_REQUEST", at=naive_utc), ev("SENSITIVE_DATA_ACCESS", at=aware_ist)])
    assert a.score == 55
    # a window evaluated in another zone is the same window
    in_ist = compute_assessment(1, "alice", [ev("BULK_DATA_REQUEST", at=naive_utc)], P, NOW.astimezone(ist))
    assert in_ist.score == 30 and in_ist.window_end == NOW and in_ist.window_end.utcoffset() == timedelta(0)


def test_a_naive_clock_is_refused():
    with pytest.raises(ValueError):
        compute_assessment(1, "alice", [], P, datetime(2026, 12, 14, 12, 0))
    with pytest.raises(ValueError):
        compute_assessment(1, "alice", [], P, "2026-12-14")  # type: ignore[arg-type]


def test_the_result_is_timezone_aware_and_documents_the_window():
    a = score([])
    assert a.window_end == NOW == a.calculated_at and a.window_start == NOW - timedelta(hours=24)
    assert all(d.tzinfo is not None and d.utcoffset() == timedelta(0) for d in (a.window_start, a.window_end, a.calculated_at))
    assert a.policy_version == "risk-policy-v1"


@pytest.mark.parametrize("actor,name", [(0, "a"), (-1, "a"), (True, "a"), ("1", "a"), (1, None), (1.0, "a")])
def test_invalid_actor_arguments_are_refused(actor, name):
    with pytest.raises(ValueError):
        compute_assessment(actor, name, [], P, NOW)  # type: ignore[arg-type]


def test_malformed_and_unknown_events_are_ignored_not_guessed_at():
    good = ev("BULK_DATA_REQUEST")
    junk = [
        None, "x", {"event_type": "BULK_DATA_REQUEST"}, ev("TOTALLY_NEW_TYPE"), ev("bulk_data_request"),
        dataclasses.replace(good, event_id=""), dataclasses.replace(good, event_id=5),
        dataclasses.replace(good, actor_id="1"), dataclasses.replace(good, actor_id=True),
        dataclasses.replace(good, occurred_at="2026-12-14"), dataclasses.replace(good, execution_id=7),
    ]
    a = score([good, *junk])
    assert a.score == 30 and a.unique_event_count == 1 and a.total_eligible_events == 1


def test_authorization_failure_events_are_counted_but_score_nothing():
    a = score([ev("AUTHORIZATION_FAILURE")])
    assert a.score == 0 and a.total_eligible_events == 1 and "AUTHORIZATION_FAILURE" in KNOWN_EVENT_TYPES


# ---- determinism and explainability --------------------------------------------------------------------------
def test_results_are_deterministic_for_identical_inputs_in_any_order():
    events = [ev("BULK_DATA_REQUEST"), ev("SENSITIVE_DATA_ACCESS"), *denied(4), ev("QUERY_SUCCESS"),
              ev("BULK_DATA_REQUEST", 3)]
    baseline = score(events)
    rng = random.Random(7)
    for _ in range(25):
        shuffled = events[:]
        rng.shuffle(shuffled)
        assert score(shuffled) == baseline
    assert score(list(events)) == score(tuple(events)) == baseline
    assert [e.event_id for e in events] and score(events + events) == dataclasses.replace(
        baseline, total_eligible_events=2 * baseline.total_eligible_events)


def test_the_scoring_version_is_preserved_and_is_the_policys():
    other = _policy(version="risk-policy-v2", weights={**P.weights, RiskSignal.BULK_DATA_REQUEST: 40})
    events = [ev("BULK_DATA_REQUEST")]
    v1, v2 = score(events), score(events, other)
    assert (v1.policy_version, v1.score) == ("risk-policy-v1", 30)
    assert (v2.policy_version, v2.score) == ("risk-policy-v2", 40)  # a new policy needs no engine change
    assert v1 == score(events)  # and the old version still reproduces its own result


def test_every_point_is_traceable_to_event_ids_and_a_reason():
    bulk, sens = ev("BULK_DATA_REQUEST"), ev("SENSITIVE_DATA_ACCESS")
    a = score([bulk, sens, ev("QUERY_SUCCESS")])
    assert a.score == sum(s.contribution for s in a.signals)
    assert a.contributing_event_ids == tuple(sorted({bulk.event_id, sens.event_id}, key=lambda i: (
        {bulk.event_id: bulk.occurred_at, sens.event_id: sens.occurred_at}[i], i)))
    for s in a.signals:
        assert s.contribution == 0 or (s.event_ids and s.reason)
    assert len(a.reasons) >= 2 and all(isinstance(r, str) and r for r in a.reasons)
    assert [s.signal for s in a.signals] == list(RiskSignal)


def test_assessments_contain_no_sql_values_or_metadata_fields():
    names = {f.name for f in dataclasses.fields(RiskAssessment)} | {f.name for f in dataclasses.fields(ScoredEvent)}
    assert not [n for n in names if re.search(r"sql|param|value|result|metadata|token|password|secret|email", n)]
    assert "alice" not in repr(score([ev("BULK_DATA_REQUEST")])) and "alice" not in repr(ev("BULK_DATA_REQUEST"))


# ---- structure: purity and independence from collection --------------------------------------------------------
def test_the_engine_is_pure():
    tree = ast.parse((APP_DIR / "services" / "risk" / "scoring.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0] + ("." + node.module.split(".")[1] if node.module.startswith("app") else ""))
    banned = {"sqlalchemy", "fastapi", "random", "secrets", "os", "sqlite3", "requests", "httpx", "logging"}
    assert not imported & banned, imported
    source = (APP_DIR / "services" / "risk" / "scoring.py").read_text(encoding="utf-8")
    assert "datetime.now" not in source and "utcnow" not in source  # no clock inside the engine


def test_event_collection_does_not_depend_on_scoring():
    for name in ("events.py", "event_store.py", "collector.py"):
        source = (APP_DIR / "services" / "risk" / name).read_text(encoding="utf-8")
        assert not re.search(r"scoring|assessment|event_reader", source), name
