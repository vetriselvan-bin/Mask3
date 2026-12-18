"""Read-only data access for the Risk Monitoring dashboard (Phase 4C.4).

Everything here is a ``SELECT`` over tables that already exist (``risk_events``, ``query_audit_log``, ``app_users``).
Nothing is written, nothing is scored here: every score, level and explanation comes from the Phase 4C.2
:class:`RiskAssessmentService` (the single source of truth, also used by the Phase 4C.3 enforcement). This module only
*arranges* those assessments (sorting, paging, counting) and reads the stored events and audit rows around them.

What is returned is limited to operational metadata: ids, usernames, roles, connection names, event types, severities,
counts and fixed vocabulary codes. The columns ``event_metadata`` (re-validated below: only integers and fixed codes
survive) and the audit table's own columns can never carry SQL text, parameters, result values, PII or credentials.
Every client-supplied value is a bound parameter (``LIKE`` wildcards are escaped); no client text becomes SQL.

Failures of the metadata database surface as :class:`MonitoringUnavailableError` (fixed text, no driver message).

Phase 4C.6.1.2 adds three read-only views (Admin only at the API):

* shadow detections - the shadow-mode detectors of ``shadow_detectors`` over the scoring window; never a score input;
* evidence health - SENSITIVE_DATA_ACCESS events whose exposure evidence is UNKNOWN (the events that make the signal
  NOT_EVALUATED under scoring semantics 2), counted as UNIQUE EVENTS from the store, next to the process-local count
  of classification READS (every assessment re-reads and re-classifies the same events, so reads >= events);
* audit reconciliation - audit rows versus the lifecycle risk events they should have produced. Visibility only:
  nothing is repaired, inserted, updated or deleted, and the append-only audit table is only ever SELECTed.

Process-local counters (classification reads, event/audit write failures, the authorization-failure record) start at
zero when the backend process starts and are lost on restart; they are per worker process. Everything counted from the
database (unique events, reconciliation) survives restarts.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from typing import Callable, Literal

from sqlalchemy import Select, case, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.errors import MaskxError
from app.models.meta import AppUser, QueryAuditLog, RiskEvent
from app.services.audit.query_audit import QueryAuditWriter
from app.services.risk.assessment_service import MAX_ROSTER, RiskAssessmentService, utc_now
from app.services.risk.auth_failures import AuthorizationFailureLog, authorization_failures
from app.services.risk.event_reader import RiskEventReader
from app.services.risk.event_store import RiskEventWriter
from app.services.risk.events import DENIAL_ERROR_CODES
from app.services.risk.exposure import SENSITIVE_EVENT_TYPE, SensitiveExposure, classify_exposure
from app.services.risk.policy_provider import RiskPolicyUnavailableError, load_active_policy
from app.services.risk.scoring import RiskAssessment
from app.services.risk.scoring_policy import RiskLevel
from app.services.risk.shadow_detectors import SHADOW_WINDOW, ShadowReport, evaluate_all

logger = logging.getLogger("maskx.risk_monitoring")

PROCESS_STARTED_AT = datetime.now(timezone.utc)  # when this backend process loaded the monitoring code
MAX_SAMPLE_IDS = 20
MAX_EVIDENCE_ROWS = 100_000
_LIFECYCLE_TYPES = ("QUERY_SUCCESS", "QUERY_DENIED")

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
MAX_PAGE = 100_000
MAX_SPAN_DAYS = 90
TOP_N = 5  # rows of the overview's "recent" lists

RANGES: dict[str, timedelta] = {
    "24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30), "90d": timedelta(days=90),
}
DEFAULT_RANGE = "7d"
HOURLY_UP_TO = timedelta(days=3)  # spans up to this are bucketed by hour, longer ones by day

SortField = Literal["score", "username", "last_activity", "events"]
SortOrder = Literal["asc", "desc"]

# Error codes written by Phase 4C.3 enforcement (see api/query.py); the decision level and score are encoded in
# ``risk_reason_code`` as ``RISK_<LEVEL>_S<score>``.
BLOCKED_CODE = "HIGH_RISK_BLOCKED"
REFUSED_CODES = ("RISK_ASSESSMENT_UNAVAILABLE", "RISK_ASSESSMENT_INVALID")
_REASON = re.compile(r"^RISK_(LOW|MEDIUM|HIGH)_S(\d{1,3})$")
_GLOBS = {level: f"RISK_{level}_S[0-9]*" for level in ("LOW", "MEDIUM", "HIGH")}

_EVENT_TEXT = {
    "QUERY_SUCCESS": "A query completed successfully.",
    "QUERY_DENIED": "A query was refused by the masking policy.",
    "SENSITIVE_DATA_ACCESS": "A query returned columns classified as sensitive.",
    "BULK_DATA_REQUEST": "A query returned an unusually large number of rows.",
    "UNUSUAL_ACCESS_TIME": "Access at an unusual time was recorded.",
    "UNUSUAL_ACCESS_PATTERN": "An unusual access pattern was recorded.",
    "AUTHORIZATION_FAILURE": "An authorization failure was recorded.",
}
_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,39}$")
MAX_METADATA_KEYS = 12
MAX_METADATA_ITEMS = 16
MAX_COUNT = 10_000_000


class MonitoringUnavailableError(MaskxError):
    status_code = 503
    code = "risk_monitoring_unavailable"

    def __init__(self) -> None:
        super().__init__("Risk monitoring data is temporarily unavailable.")


# ------------------------------------------------------------------------------------------------------------------
# Value types
# ------------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Period:
    """A resolved, UTC time range: ``start <= occurred_at <= end``."""

    start: datetime
    end: datetime
    range: str | None
    bucket: Literal["hour", "day"]


@dataclass(frozen=True)
class PeriodRequest:
    range: str = DEFAULT_RANGE
    start_date: date | None = None
    end_date: date | None = None


@dataclass(frozen=True)
class EventFilters:
    actor_id: int | None = None
    username: str | None = None
    event_type: str | None = None
    severity: str | None = None
    connection_name: str | None = None


@dataclass(frozen=True)
class EnforcementFilters:
    actor_id: int | None = None
    username: str | None = None
    connection_name: str | None = None
    risk_level: str | None = None
    action: str | None = None  # BLOCK | FULL_MASK_FLOOR | REFUSE


@dataclass(frozen=True)
class Page:
    items: list
    total: int
    page: int
    page_size: int

    @property
    def total_pages(self) -> int:
        return max(1, -(-self.total // self.page_size))


@dataclass(frozen=True)
class LeaderboardRow:
    assessment: RiskAssessment
    role: str | None
    last_activity_at: datetime | None


@dataclass(frozen=True)
class EventView:
    event_id: str
    event_type: str
    severity: str
    actor_id: int
    actor_username: str
    actor_role: str
    connection_name: str | None
    occurred_at: datetime
    execution_id: str | None
    description: str
    metadata: dict


@dataclass(frozen=True)
class EnforcementView:
    execution_id: str
    occurred_at: datetime
    actor_id: int
    actor_username: str
    actor_role: str
    connection_name: str | None
    action: str  # ALLOW | FULL_MASK_FLOOR | BLOCK | REFUSE
    outcome: str  # ALLOWED | BLOCKED | REFUSED
    risk_level: str | None
    risk_score: int | None
    reason: str
    query_outcome: str
    error_code: str | None


@dataclass(frozen=True)
class EnforcementCounts:
    blocked: int
    refused: int
    masked: int


@dataclass(frozen=True)
class ActivityBucket:
    bucket: datetime
    counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


@dataclass(frozen=True)
class Overview:
    period: Period
    assessments: list[RiskAssessment]
    roles: dict[int, str]
    last_activity: dict[int, datetime]
    event_total: int
    by_type: list[tuple[str, int]]
    by_severity: list[tuple[str, int]]
    activity: list[ActivityBucket]
    enforcement: EnforcementCounts
    recent_blocks: list[EnforcementView] = field(default_factory=list)


@dataclass(frozen=True)
class ShadowOverview:
    window_start: datetime
    window_end: datetime
    reports: list[ShadowReport]
    roles: dict[int, str]
    failures_recorded_since: datetime
    anonymous_login_failures: int
    throttled_logins: int


@dataclass(frozen=True)
class EvidenceHealth:
    scoring_semantics: int | None  # of the ACTIVE policy; None when it cannot be read
    sensitive_events: int  # unique SENSITIVE_DATA_ACCESS events in the period
    raw_events: int
    masked_only_events: int
    unknown_events: int  # unique events whose evidence is UNKNOWN (NOT_EVALUATED under semantics 2)
    affected_users: int  # distinct actors with at least one UNKNOWN event
    unknown_event_ids: list[str]  # newest first, at most MAX_SAMPLE_IDS
    unknown_classification_reads: int  # process-local: UNKNOWN classifications made by scoring reads since start


@dataclass(frozen=True)
class Reconciliation:
    audit_rows: int
    success_rows: int
    policy_denied_rows: int
    no_event_expected_rows: int  # other failures (enforcement blocks/refusals, errors): no lifecycle event by design
    expected_events: int
    matched_events: int
    missing_events: int
    missing_execution_ids: list[str]  # newest first, at most MAX_SAMPLE_IDS
    orphan_events: int  # lifecycle events whose execution has no audit row
    orphan_event_ids: list[str]
    event_write_failures: int  # process-local
    audit_write_failures: int  # process-local


@dataclass(frozen=True)
class DataQuality:
    period: Period
    evidence: EvidenceHealth
    reconciliation: Reconciliation
    process_started_at: datetime


# ------------------------------------------------------------------------------------------------------------------
# Pure helpers
# ------------------------------------------------------------------------------------------------------------------
def _naive(moment: datetime) -> datetime:
    return moment.astimezone(timezone.utc).replace(tzinfo=None)


def _utc_start_of(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=timezone.utc)


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def resolve_period(request: PeriodRequest, now: datetime) -> Period:
    """The preset ``range`` (trailing) or, when ``start_date`` is given, the explicit UTC days (inclusive). Never in the
    future: an end after ``now`` is clipped to ``now``; an empty range stays empty."""
    if request.start_date is not None:
        start = _utc_start_of(request.start_date)
        end = _utc_start_of(request.end_date + timedelta(days=1)) if request.end_date else now
        end = min(end, now)
        label = None
    else:
        start, end, label = now - RANGES[request.range], now, request.range
    if start > end:
        start = end
    bucket: Literal["hour", "day"] = "hour" if end - start <= HOURLY_UP_TO else "day"
    return Period(start, end, label, bucket)


def bucket_starts(period: Period) -> list[datetime]:
    """Every bucket start from the one containing ``period.start`` up to ``period.end`` (aware UTC)."""
    step = timedelta(hours=1) if period.bucket == "hour" else timedelta(days=1)
    first = period.start.replace(minute=0, second=0, microsecond=0)
    if period.bucket == "day":
        first = first.replace(hour=0)
    out: list[datetime] = []
    moment = first
    while moment <= period.end and len(out) < 200:
        out.append(moment)
        moment += step
    return out


def safe_metadata(text: str | None) -> dict:
    """The stored event metadata, re-validated on the way out: a flat object whose values are counts or fixed
    upper-case codes (or short lists of codes). Anything else is dropped - this is defence in depth, the writer already
    enforces the same allowlist."""
    try:
        raw = json.loads(text or "{}")
    except (TypeError, ValueError):
        return {}
    if type(raw) is not dict:
        return {}
    out: dict = {}
    for key, value in list(raw.items())[:MAX_METADATA_KEYS]:
        if type(key) is not str or not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", key):
            continue
        if type(value) is int and 0 <= value <= MAX_COUNT:
            out[key] = value
        elif type(value) is str and _CODE.match(value):
            out[key] = value
        elif type(value) is list and len(value) <= MAX_METADATA_ITEMS and all(
            type(v) is str and _CODE.match(v) for v in value
        ):
            out[key] = list(value)
    return out


def classify_enforcement(row: QueryAuditLog) -> EnforcementView | None:
    """Interpret one audit row as an enforcement decision, or ``None`` when it is not one."""
    match = _REASON.match(row.risk_reason_code or "")
    level = match.group(1) if match else None
    score = int(match.group(2)) if match and int(match.group(2)) <= 100 else None
    if row.error_code == BLOCKED_CODE:
        action, outcome, level = "BLOCK", "BLOCKED", level or "HIGH"
        reason = "Blocked before execution: the account's risk level was HIGH, so the query was not run."
    elif row.error_code in REFUSED_CODES:
        action, outcome, level, score = "REFUSE", "REFUSED", None, None
        reason = "Not run: the risk assessment was unavailable or invalid, so the query was refused (fail-closed)."
    elif level == "MEDIUM":
        action, outcome = "FULL_MASK_FLOOR", "ALLOWED"
        reason = "Allowed with every returned column fully masked: the account's risk level was MEDIUM."
    elif level == "LOW":
        action, outcome = "ALLOW", "ALLOWED"
        reason = "Allowed under the normal access and masking policies: the account's risk level was LOW."
    elif level == "HIGH":
        action, outcome = "BLOCK", "BLOCKED"
        reason = "Blocked before execution: the account's risk level was HIGH, so the query was not run."
    else:
        return None
    return EnforcementView(
        execution_id=row.execution_id, occurred_at=row.occurred_at, actor_id=row.actor_id,
        actor_username=row.actor_username, actor_role=row.actor_role, connection_name=row.connection_name,
        action=action, outcome=outcome, risk_level=level, risk_score=score, reason=reason,
        query_outcome=row.outcome, error_code=row.error_code,
    )


_ENFORCEMENT_BASE = or_(
    QueryAuditLog.error_code == BLOCKED_CODE,
    QueryAuditLog.error_code.in_(REFUSED_CODES),
    *[QueryAuditLog.risk_reason_code.op("GLOB")(g) for g in _GLOBS.values()],
)


def _enforcement_where(stmt: Select, period: Period, f: EnforcementFilters) -> Select:
    stmt = stmt.where(
        QueryAuditLog.occurred_at >= _naive(period.start), QueryAuditLog.occurred_at <= _naive(period.end),
        _ENFORCEMENT_BASE,
    )
    if f.actor_id is not None:
        stmt = stmt.where(QueryAuditLog.actor_id == f.actor_id)
    if f.username:
        stmt = stmt.where(func.lower(QueryAuditLog.actor_username).like(f"%{_escape_like(f.username.lower())}%", escape="\\"))
    if f.connection_name:
        stmt = stmt.where(QueryAuditLog.connection_name == f.connection_name)
    if f.risk_level:
        level_match = QueryAuditLog.risk_reason_code.op("GLOB")(_GLOBS[f.risk_level])
        stmt = stmt.where(or_(level_match, QueryAuditLog.error_code == BLOCKED_CODE) if f.risk_level == "HIGH" else level_match)
    if f.action == "BLOCK":
        stmt = stmt.where(or_(
            QueryAuditLog.error_code == BLOCKED_CODE, QueryAuditLog.risk_reason_code.op("GLOB")(_GLOBS["HIGH"])
        ))
    elif f.action == "REFUSE":
        stmt = stmt.where(QueryAuditLog.error_code.in_(REFUSED_CODES))
    elif f.action == "FULL_MASK_FLOOR":
        stmt = stmt.where(QueryAuditLog.risk_reason_code.op("GLOB")(_GLOBS["MEDIUM"]))
    elif f.action == "ALLOW":
        stmt = stmt.where(QueryAuditLog.risk_reason_code.op("GLOB")(_GLOBS["LOW"]))
    return stmt


def _event_where(stmt: Select, period: Period, f: EventFilters) -> Select:
    stmt = stmt.where(RiskEvent.occurred_at >= _naive(period.start), RiskEvent.occurred_at <= _naive(period.end))
    if f.actor_id is not None:
        stmt = stmt.where(RiskEvent.actor_id == f.actor_id)
    if f.username:
        stmt = stmt.where(func.lower(RiskEvent.actor_username).like(f"%{_escape_like(f.username.lower())}%", escape="\\"))
    if f.event_type:
        stmt = stmt.where(RiskEvent.event_type == f.event_type)
    if f.severity:
        stmt = stmt.where(RiskEvent.severity == f.severity)
    if f.connection_name:
        stmt = stmt.where(RiskEvent.connection_name == f.connection_name)
    return stmt


# ------------------------------------------------------------------------------------------------------------------
# Service
# ------------------------------------------------------------------------------------------------------------------
class RiskMonitoringService:
    def __init__(
        self,
        session: Session,
        assessments: RiskAssessmentService,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._session = session
        self._assessments = assessments
        self._clock = clock

    def __repr__(self) -> str:
        return "RiskMonitoringService()"

    def now(self) -> datetime:
        return self._clock()

    def period(self, request: PeriodRequest) -> Period:
        return resolve_period(request, self._clock())

    # -- scores (always from the 4C.2 service) -----------------------------------------------------------------
    def _all_assessments(self) -> list[RiskAssessment]:
        return self._assessments.assess_all(1, MAX_ROSTER).items

    def _roles(self) -> dict[int, str]:
        return {i: r for i, r in self._session.execute(select(AppUser.id, AppUser.role)).tuples().all()}

    def _last_activity(self, assessments: list[RiskAssessment]) -> dict[int, datetime]:
        """Newest event per actor inside the scoring window (the window the assessments were computed over)."""
        if not assessments:
            return {}
        start, end = assessments[0].window_start, assessments[0].window_end
        rows = self._session.execute(
            select(RiskEvent.actor_id, func.max(RiskEvent.occurred_at))
            .where(RiskEvent.occurred_at >= _naive(start), RiskEvent.occurred_at <= _naive(end))
            .group_by(RiskEvent.actor_id)
        ).tuples().all()
        return {actor: moment for actor, moment in rows}

    # -- overview ---------------------------------------------------------------------------------------------
    def overview(self, period: Period) -> Overview:
        try:
            assessments = self._all_assessments()
            roles = self._roles()
            last = self._last_activity(assessments)

            by_type = [
                (t, int(n)) for t, n in self._session.execute(_event_where(
                    select(RiskEvent.event_type, func.count()).group_by(RiskEvent.event_type), period, EventFilters()
                ).order_by(func.count().desc(), RiskEvent.event_type)).tuples().all()
            ]
            by_severity = [
                (s, int(n)) for s, n in self._session.execute(_event_where(
                    select(RiskEvent.severity, func.count()).group_by(RiskEvent.severity), period, EventFilters()
                ).order_by(func.count().desc(), RiskEvent.severity)).tuples().all()
            ]
            fmt = "%Y-%m-%d %H:00:00" if period.bucket == "hour" else "%Y-%m-%d 00:00:00"
            bucket_expr = func.strftime(fmt, RiskEvent.occurred_at)
            raw = self._session.execute(_event_where(
                select(bucket_expr, RiskEvent.event_type, func.count()).group_by(bucket_expr, RiskEvent.event_type),
                period, EventFilters(),
            )).tuples().all()
            cells: dict[str, dict[str, int]] = {}
            for stamp, event_type, n in raw:
                cells.setdefault(stamp, {})[event_type] = int(n)
            activity = [
                ActivityBucket(b, cells.get(b.strftime(fmt), {})) for b in bucket_starts(period)
            ]

            blocked, refused, masked = self._session.execute(_enforcement_where(
                select(
                    func.coalesce(func.sum(case((or_(
                        QueryAuditLog.error_code == BLOCKED_CODE,
                        QueryAuditLog.risk_reason_code.op("GLOB")(_GLOBS["HIGH"])), 1), else_=0)), 0),
                    func.coalesce(func.sum(case((QueryAuditLog.error_code.in_(REFUSED_CODES), 1), else_=0)), 0),
                    func.coalesce(func.sum(case(
                        (QueryAuditLog.risk_reason_code.op("GLOB")(_GLOBS["MEDIUM"]), 1), else_=0)), 0),
                ), period, EnforcementFilters(),
            )).one()
            recent = self.enforcement(period, EnforcementFilters(action="BLOCK"), 1, TOP_N, "desc").items
            return Overview(
                period=period, assessments=assessments, roles=roles, last_activity=last,
                event_total=sum(n for _, n in by_type), by_type=by_type, by_severity=by_severity, activity=activity,
                enforcement=EnforcementCounts(int(blocked), int(refused), int(masked)), recent_blocks=recent,
            )
        except SQLAlchemyError as exc:
            self._fail(exc)

    # -- leaderboard -------------------------------------------------------------------------------------------
    def leaderboard(
        self, page: int, page_size: int, *, level: RiskLevel | None, username: str | None, role: str | None,
        sort: SortField, order: SortOrder,
    ) -> Page:
        try:
            assessments = self._all_assessments()
            roles = self._roles()
            last = self._last_activity(assessments)
        except SQLAlchemyError as exc:
            self._fail(exc)
        rows = [LeaderboardRow(a, roles.get(a.actor_id), last.get(a.actor_id)) for a in assessments]
        if level is not None:
            rows = [r for r in rows if r.assessment.level is level]
        if role:
            rows = [r for r in rows if r.role == role]
        if username:
            needle = username.lower()
            rows = [r for r in rows if needle in r.assessment.username.lower()]
        reverse = order == "desc"
        epoch = datetime.min

        def key(r: LeaderboardRow):
            if sort == "username":
                return (r.assessment.username.lower(), r.assessment.actor_id)
            if sort == "last_activity":
                return (r.last_activity_at or epoch, r.assessment.actor_id)
            if sort == "events":
                return (r.assessment.total_eligible_events, r.assessment.actor_id)
            return (r.assessment.score, r.assessment.actor_id)

        rows.sort(key=key, reverse=reverse)
        start = (page - 1) * page_size
        return Page(rows[start:start + page_size], len(rows), page, page_size)

    # -- one user ----------------------------------------------------------------------------------------------
    def user_summary(self, user_id: int) -> tuple[str | None, bool | None, datetime | None]:
        """(role, is_active, newest event inside the scoring window) of a user; role/active ``None`` if unknown."""
        try:
            row = self._session.execute(
                select(AppUser.role, AppUser.is_active).where(AppUser.id == user_id)
            ).one_or_none()
            assessment = self._assessments.assess_user(user_id)
            last = None
            if assessment is not None:
                last = self._last_activity([assessment]).get(user_id)
            return (row[0] if row else None, bool(row[1]) if row else None, last)
        except SQLAlchemyError as exc:
            self._fail(exc)

    # -- event feed --------------------------------------------------------------------------------------------
    def events(self, period: Period, f: EventFilters, page: int, page_size: int, order: SortOrder) -> Page:
        try:
            total = self._session.scalar(_event_where(select(func.count()).select_from(RiskEvent), period, f)) or 0
            ordering = (RiskEvent.occurred_at.desc(), RiskEvent.id.desc()) if order == "desc" else (
                RiskEvent.occurred_at.asc(), RiskEvent.id.asc())
            rows = self._session.execute(
                _event_where(select(
                    RiskEvent.event_id, RiskEvent.event_type, RiskEvent.severity, RiskEvent.actor_id,
                    RiskEvent.actor_username, RiskEvent.actor_role, RiskEvent.connection_name, RiskEvent.occurred_at,
                    RiskEvent.execution_id, RiskEvent.event_metadata,
                ), period, f).order_by(*ordering).offset((page - 1) * page_size).limit(page_size)
            ).all()
        except SQLAlchemyError as exc:
            self._fail(exc)
        items = [
            EventView(
                r.event_id, r.event_type, r.severity, r.actor_id, r.actor_username, r.actor_role, r.connection_name,
                r.occurred_at, r.execution_id, _EVENT_TEXT.get(r.event_type, "A risk event was recorded."),
                safe_metadata(r.event_metadata),
            )
            for r in rows
        ]
        return Page(items, int(total), page, page_size)

    # -- enforcement history -----------------------------------------------------------------------------------
    def enforcement(self, period: Period, f: EnforcementFilters, page: int, page_size: int, order: SortOrder) -> Page:
        try:
            total = self._session.scalar(
                _enforcement_where(select(func.count()).select_from(QueryAuditLog), period, f)
            ) or 0
            ordering = (QueryAuditLog.occurred_at.desc(), QueryAuditLog.id.desc()) if order == "desc" else (
                QueryAuditLog.occurred_at.asc(), QueryAuditLog.id.asc())
            rows = self._session.scalars(
                _enforcement_where(select(QueryAuditLog), period, f)
                .order_by(*ordering).offset((page - 1) * page_size).limit(page_size)
            ).all()
        except SQLAlchemyError as exc:
            self._fail(exc)
        items = [v for v in (classify_enforcement(r) for r in rows) if v is not None]
        return Page(items, int(total), page, page_size)

    # -- shadow-mode detectors (Phase 4C.6.1.2) ----------------------------------------------------------------
    def shadow(self, failures: AuthorizationFailureLog | None = None) -> ShadowOverview:
        """The shadow detections over the fixed 24-hour window. Reads events with the scoring reader (one snapshot);
        never assesses, never writes, never changes a score or an enforcement decision."""
        log = failures or authorization_failures()
        end = self._clock()
        start = end - SHADOW_WINDOW
        try:
            events = RiskEventReader(self._session).read(start, end)
            users = self._session.execute(select(AppUser.id, AppUser.username, AppUser.role)).tuples().all()
        except SQLAlchemyError as exc:
            self._fail(exc)
        names = {i: n for i, n, _ in users}
        reports = [r for r in evaluate_all(events, log.snapshot(), names, start, end) if r.detected]
        anonymous, throttled = log.anonymous_counts()
        return ShadowOverview(start, end, reports, {i: r for i, _, r in users}, log.started_at, anonymous, throttled)

    # -- evidence health + audit reconciliation (Phase 4C.6.1.2) ------------------------------------------------
    def data_quality(self, period: Period) -> DataQuality:
        try:
            return DataQuality(period, self._evidence(period), self._reconciliation(period), PROCESS_STARTED_AT)
        except SQLAlchemyError as exc:
            self._fail(exc)

    def _evidence(self, period: Period) -> EvidenceHealth:
        try:
            semantics: int | None = load_active_policy(self._session).scoring_semantics
        except RiskPolicyUnavailableError:
            semantics = None
        rows = self._session.execute(
            select(RiskEvent.event_id, RiskEvent.actor_id, RiskEvent.event_metadata, RiskEvent.severity)
            .where(
                RiskEvent.event_type == SENSITIVE_EVENT_TYPE,
                RiskEvent.occurred_at >= _naive(period.start), RiskEvent.occurred_at <= _naive(period.end),
            )
            .order_by(RiskEvent.occurred_at.desc(), RiskEvent.id.desc())
            .limit(MAX_EVIDENCE_ROWS + 1)
        ).all()
        if len(rows) > MAX_EVIDENCE_ROWS:  # never a silently partial answer
            logger.error("RISK MONITORING READ FAILED: error=EvidenceWindowTooLarge")
            raise MonitoringUnavailableError()
        counts = {x: 0 for x in SensitiveExposure}
        unknown_ids: list[str] = []
        affected: set[int] = set()
        for event_id, actor_id, metadata, severity in rows:
            exposure = classify_exposure(metadata, severity)  # the metadata text goes no further than this call
            counts[exposure] += 1
            if exposure is SensitiveExposure.UNKNOWN:
                affected |= {actor_id}
                if len(unknown_ids) < MAX_SAMPLE_IDS:
                    unknown_ids.append(event_id)
        return EvidenceHealth(
            scoring_semantics=semantics, sensitive_events=len(rows), raw_events=counts[SensitiveExposure.RAW],
            masked_only_events=counts[SensitiveExposure.MASKED_ONLY], unknown_events=counts[SensitiveExposure.UNKNOWN],
            affected_users=len(affected), unknown_event_ids=unknown_ids,
            unknown_classification_reads=RiskEventReader.unknown_evidence_count(),
        )

    def _reconciliation(self, period: Period) -> Reconciliation:
        in_period = (QueryAuditLog.occurred_at >= _naive(period.start), QueryAuditLog.occurred_at <= _naive(period.end))
        is_success = QueryAuditLog.outcome == "success"
        is_denial = (QueryAuditLog.outcome == "failure") & QueryAuditLog.error_code.in_(sorted(DENIAL_ERROR_CODES))
        expected_type = case((is_success, "QUERY_SUCCESS"), (is_denial, "QUERY_DENIED"), else_=None)
        has_event = (
            select(RiskEvent.id)
            .where(RiskEvent.execution_id == QueryAuditLog.execution_id, RiskEvent.event_type == expected_type)
            .exists()
        )
        total, success, denied, matched = self._session.execute(
            select(
                func.count(),
                func.coalesce(func.sum(case((is_success, 1), else_=0)), 0),
                func.coalesce(func.sum(case((is_denial, 1), else_=0)), 0),
                func.coalesce(func.sum(case(((is_success | is_denial) & has_event, 1), else_=0)), 0),
            ).select_from(QueryAuditLog).where(*in_period)
        ).one()
        missing_ids = list(self._session.scalars(
            select(QueryAuditLog.execution_id)
            .where(*in_period, is_success | is_denial, ~has_event)
            .order_by(QueryAuditLog.occurred_at.desc(), QueryAuditLog.id.desc())
            .limit(MAX_SAMPLE_IDS)
        ))
        no_audit = ~select(QueryAuditLog.id).where(QueryAuditLog.execution_id == RiskEvent.execution_id).exists()
        orphan_where = (
            RiskEvent.event_type.in_(_LIFECYCLE_TYPES),
            RiskEvent.occurred_at >= _naive(period.start), RiskEvent.occurred_at <= _naive(period.end),
            no_audit,
        )
        orphans = self._session.scalar(select(func.count()).select_from(RiskEvent).where(*orphan_where)) or 0
        orphan_ids = list(self._session.scalars(
            select(RiskEvent.event_id).where(*orphan_where)
            .order_by(RiskEvent.occurred_at.desc(), RiskEvent.id.desc()).limit(MAX_SAMPLE_IDS)
        ))
        total, success, denied, matched = int(total), int(success), int(denied), int(matched)
        return Reconciliation(
            audit_rows=total, success_rows=success, policy_denied_rows=denied,
            no_event_expected_rows=total - success - denied, expected_events=success + denied,
            matched_events=matched, missing_events=success + denied - matched, missing_execution_ids=missing_ids,
            orphan_events=int(orphans), orphan_event_ids=orphan_ids,
            event_write_failures=RiskEventWriter.failure_count(),
            audit_write_failures=QueryAuditWriter.audit_failure_count(),
        )

    def _fail(self, exc: Exception) -> None:
        logger.error("RISK MONITORING READ FAILED: error=%s", type(exc).__name__)
        try:
            self._session.rollback()
        except SQLAlchemyError:
            pass
        raise MonitoringUnavailableError() from None


__all__ = [
    "DataQuality", "EvidenceHealth", "PROCESS_STARTED_AT", "Reconciliation", "SHADOW_WINDOW", "ShadowOverview",
    "ActivityBucket", "DEFAULT_PAGE_SIZE", "DEFAULT_RANGE", "EnforcementCounts", "EnforcementFilters",
    "EnforcementView", "EventFilters", "EventView", "LeaderboardRow", "MAX_PAGE", "MAX_PAGE_SIZE", "MAX_SPAN_DAYS",
    "MonitoringUnavailableError", "Overview", "Page", "Period", "PeriodRequest", "RANGES", "RiskMonitoringService",
    "bucket_starts", "classify_enforcement", "resolve_period", "safe_metadata",
]
