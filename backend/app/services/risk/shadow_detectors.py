"""SHADOW-MODE detectors (Phase 4C.6.1.2): unusual access time, unusual access pattern and authorization failures.

Shadow mode means: the detectors are evaluated and their results are shown to administrators (Risk Monitoring), and
NOTHING else happens. They

* never write a risk event (in particular never an UNUSUAL_ACCESS_* event, which the scoring engine would count),
* are never called by the scoring engine, the assessment service or the adaptive enforcement - no score, level, mask,
  block or policy weight/threshold depends on them,
* have no activation switch: :data:`DETECTOR_MODE` is the only mode that exists. Moving a detector out of shadow mode is
  a future, explicit change (a policy version that marks the baseline signal evaluated), never a side effect.

Everything here is a PURE function of its inputs (no I/O, no clock): the persisted events of the scoring window as the
scoring reader returns them (closed :class:`ScoredEvent` fields only - never metadata, SQL or values) and the
process-local :mod:`authorization failure record <app.services.risk.auth_failures>`.

Organisation time. Time-of-day rules are evaluated in ``Asia/Kolkata`` (IST, UTC+05:30). India has observed no daylight
saving time since 1945, so the zone is the fixed offset :data:`ORG_TIMEZONE`; it is used instead of ``zoneinfo`` because
the IANA database (``tzdata``) is not guaranteed to be installed on the server (it is not on Windows by default), and a
detector must not silently fall back to UTC. Stored times are naive UTC (the metadata database convention).

Rules (initial, fixed values - documented for review; they are not policy settings and change nothing while shadowed):

    UNUSUAL_ACCESS_TIME      an execution at or after 20:00 or before 08:00 IST, or on a Sunday (IST calendar day)
    UNUSUAL_ACCESS_PATTERN   >= 30 executions within any 10 minutes, or
                             >= 10 executions returning sensitive outputs within any 60 minutes
    AUTHORIZATION_FAILURE    >= 5 authorization failures (role-denied API calls + failed sign-ins of the account)
                             within any 15 minutes (the same 5 / 15 min as the login throttle)

An "execution" is one QUERY_SUCCESS or QUERY_DENIED event (one per audited execution; counted once by execution id).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from enum import Enum
from typing import Iterable

from app.services.risk.auth_failures import AuthorizationFailure
from app.services.risk.scoring import ScoredEvent, to_utc

ORG_TIMEZONE_NAME = "Asia/Kolkata"
ORG_TIMEZONE = timezone(timedelta(hours=5, minutes=30), ORG_TIMEZONE_NAME)
BUSINESS_DAY_START = time(8, 0)  # inclusive
BUSINESS_DAY_END = time(20, 0)  # exclusive
NON_WORKING_WEEKDAYS = frozenset({6})  # Sunday (Monday = 0)

BURST_EXECUTIONS, BURST_SPAN = 30, timedelta(minutes=10)
SENSITIVE_BURST_EXECUTIONS, SENSITIVE_BURST_SPAN = 10, timedelta(minutes=60)
AUTH_FAILURES, AUTH_FAILURE_SPAN = 5, timedelta(minutes=15)
MAX_LISTED_IDS = 50  # event ids listed per detection (counts are never truncated)
SHADOW_WINDOW = timedelta(hours=24)  # the same trailing window as scoring; detectors never read a risk policy

_EXECUTION_TYPES = frozenset({"QUERY_SUCCESS", "QUERY_DENIED"})


class DetectorMode(str, Enum):
    SHADOW = "SHADOW"


DETECTOR_MODE = DetectorMode.SHADOW


class ShadowDetector(str, Enum):
    UNUSUAL_ACCESS_TIME = "UNUSUAL_ACCESS_TIME"
    UNUSUAL_ACCESS_PATTERN = "UNUSUAL_ACCESS_PATTERN"
    AUTHORIZATION_FAILURE = "AUTHORIZATION_FAILURE"


@dataclass(frozen=True)
class ShadowDetection:
    detector: ShadowDetector
    detected: bool
    occurrences: int  # executions / failures that match the rule (0 when nothing matched)
    event_ids: tuple[str, ...]  # persisted events behind the detection (none for authorization failures), oldest first
    first_at: datetime | None  # aware UTC
    last_at: datetime | None
    reason: str


@dataclass(frozen=True)
class ShadowReport:
    actor_id: int
    username: str
    window_start: datetime
    window_end: datetime
    detections: tuple[ShadowDetection, ...]  # one per detector, fixed order
    mode: DetectorMode = DETECTOR_MODE

    @property
    def detected(self) -> tuple[ShadowDetector, ...]:
        return tuple(d.detector for d in self.detections if d.detected)

    def __repr__(self) -> str:
        return f"ShadowReport(actor_id={self.actor_id}, detected={len(self.detected)})"


def to_org_time(moment: datetime) -> datetime:
    """The organisation's local time (IST) of a stored (naive UTC) or aware moment."""
    return to_utc(moment).astimezone(ORG_TIMEZONE)


def is_unusual_time(moment: datetime) -> bool:
    local = to_org_time(moment)
    return (
        local.weekday() in NON_WORKING_WEEKDAYS
        or local.time() < BUSINESS_DAY_START
        or local.time() >= BUSINESS_DAY_END
    )


def _covered(times: list[datetime], threshold: int, span: timedelta) -> set[int]:
    covered: set[int] = set()
    for i in range(0, len(times) - threshold + 1):
        if times[i + threshold - 1] - times[i] <= span:
            covered |= set(range(i, i + threshold))
    return covered


def _detection(detector: ShadowDetector, items: list[tuple[datetime, str | None]], reason: str) -> ShadowDetection:
    items = sorted(items, key=lambda p: (p[0], p[1] or ""))
    ids = tuple(i for _, i in items if i)[:MAX_LISTED_IDS]
    return ShadowDetection(
        detector, bool(items), len(items), ids, items[0][0] if items else None, items[-1][0] if items else None, reason,
    )


def _executions(events: Iterable[ScoredEvent], types: frozenset[str]) -> list[tuple[datetime, ScoredEvent]]:
    by_execution: dict[str, tuple[datetime, ScoredEvent]] = {}
    for e in events:
        if e.event_type in types:
            key = e.execution_id or f"event:{e.event_id}"
            when = to_utc(e.occurred_at)
            held = by_execution.get(key)
            if held is None or (when, e.event_id) < (held[0], held[1].event_id):
                by_execution[key] = (when, e)
    return sorted(by_execution.values(), key=lambda p: (p[0], p[1].event_id))


def evaluate_actor(
    actor_id: int,
    username: str,
    events: Iterable[ScoredEvent],
    failures: Iterable[AuthorizationFailure],
    window_start: datetime,
    window_end: datetime,
) -> ShadowReport:
    """The shadow detections of ONE actor inside ``[window_start, window_end]`` (aware datetimes)."""
    if window_start.tzinfo is None or window_end.tzinfo is None:
        raise ValueError("timezone-aware window required")
    start, end = to_utc(window_start), to_utc(window_end)
    mine = [e for e in events if type(e) is ScoredEvent and e.actor_id == actor_id and start <= to_utc(e.occurred_at) <= end]
    executions = _executions(mine, _EXECUTION_TYPES)

    off_hours = [(w, e.event_id) for w, e in executions if is_unusual_time(w)]
    time_reason = (
        f"{len(off_hours)} execution(s) outside 08:00-20:00 IST or on a Sunday ({ORG_TIMEZONE_NAME})."
        if off_hours else f"No execution outside 08:00-20:00 IST or on a Sunday ({ORG_TIMEZONE_NAME})."
    )

    times = [w for w, _ in executions]
    burst = _covered(times, BURST_EXECUTIONS, BURST_SPAN)
    sensitive = _executions(mine, frozenset({"SENSITIVE_DATA_ACCESS"}))
    sensitive_burst = _covered([w for w, _ in sensitive], SENSITIVE_BURST_EXECUTIONS, SENSITIVE_BURST_SPAN)
    pattern_items = [(executions[i][0], executions[i][1].event_id) for i in sorted(burst)]
    pattern_items += [(sensitive[i][0], sensitive[i][1].event_id) for i in sorted(sensitive_burst)]
    rules = []
    if burst:
        rules.append(f"at least {BURST_EXECUTIONS} executions within {int(BURST_SPAN.total_seconds() // 60)} minutes")
    if sensitive_burst:
        rules.append(f"at least {SENSITIVE_BURST_EXECUTIONS} sensitive-output executions within "
                     f"{int(SENSITIVE_BURST_SPAN.total_seconds() // 60)} minutes")
    pattern_reason = ("Matched: " + "; ".join(rules) + ".") if rules else "No burst of executions or sensitive access."

    own_failures = sorted(
        (to_utc(f.occurred_at), f) for f in failures
        if type(f) is AuthorizationFailure and f.actor_id == actor_id and start <= to_utc(f.occurred_at) <= end
    )
    failure_burst = _covered([w for w, _ in own_failures], AUTH_FAILURES, AUTH_FAILURE_SPAN)
    auth_items: list[tuple[datetime, str | None]] = [(own_failures[i][0], None) for i in sorted(failure_burst)]
    auth_reason = (
        f"{len(own_failures)} authorization failure(s) recorded; at least {AUTH_FAILURES} within "
        f"{int(AUTH_FAILURE_SPAN.total_seconds() // 60)} minutes."
        if failure_burst else f"{len(own_failures)} authorization failure(s) recorded; below {AUTH_FAILURES} within "
        f"{int(AUTH_FAILURE_SPAN.total_seconds() // 60)} minutes."
    )

    name = executions[-1][1].actor_username if executions else username
    return ShadowReport(
        actor_id=actor_id,
        username=name,
        window_start=start,
        window_end=end,
        detections=(
            _detection(ShadowDetector.UNUSUAL_ACCESS_TIME, off_hours, time_reason),
            _detection(ShadowDetector.UNUSUAL_ACCESS_PATTERN, pattern_items, pattern_reason),
            _detection(ShadowDetector.AUTHORIZATION_FAILURE, auth_items, auth_reason),
        ),
    )


def evaluate_all(
    events: Iterable[ScoredEvent],
    failures: Iterable[AuthorizationFailure],
    names: dict[int, str],
    window_start: datetime,
    window_end: datetime,
) -> list[ShadowReport]:
    """One report per actor that has events or failures in the window, ordered by actor id."""
    events = [e for e in events if type(e) is ScoredEvent]
    failures = [f for f in failures if type(f) is AuthorizationFailure]
    actors = sorted({e.actor_id for e in events} | {f.actor_id for f in failures})
    by_actor: dict[int, list[ScoredEvent]] = {}
    for e in events:
        by_actor.setdefault(e.actor_id, []).append(e)
    return [
        evaluate_actor(a, names.get(a, "unknown"), by_actor.get(a, []), failures, window_start, window_end)
        for a in actors if a >= 1
    ]


__all__ = [
    "AUTH_FAILURES",
    "AUTH_FAILURE_SPAN",
    "BURST_EXECUTIONS",
    "BURST_SPAN",
    "BUSINESS_DAY_END",
    "BUSINESS_DAY_START",
    "DETECTOR_MODE",
    "DetectorMode",
    "NON_WORKING_WEEKDAYS",
    "ORG_TIMEZONE",
    "ORG_TIMEZONE_NAME",
    "SENSITIVE_BURST_EXECUTIONS",
    "SENSITIVE_BURST_SPAN",
    "SHADOW_WINDOW",
    "ShadowDetection",
    "ShadowDetector",
    "ShadowReport",
    "evaluate_actor",
    "evaluate_all",
    "is_unusual_time",
    "to_org_time",
]
