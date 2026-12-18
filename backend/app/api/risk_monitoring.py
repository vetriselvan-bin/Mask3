"""Read-only Risk Monitoring API (Phase 4C.4): the data behind the Risk Monitoring dashboard.

    Organisation-wide - Admin only (403 for everyone else, decided server-side from the role re-read from the metadata DB):
    GET /api/risk/monitoring/overview             user/level counts, event totals and charts, enforcement summary
    GET /api/risk/monitoring/leaderboard          every monitored user with score, level, last activity, event count
    GET /api/risk/monitoring/users/{user_id}      one user: identity (incl. role) + the full explainable assessment
    GET /api/risk/monitoring/events               risk-event feed (filters: type, severity, user, connection, period)
    GET /api/risk/monitoring/enforcement          Phase 4C.3 enforcement decisions (filters: level, action, user, ...)
    GET /api/risk/monitoring/shadow-detections    Phase 4C.6.1.2 shadow-mode detectors (never scored, never enforced)
    GET /api/risk/monitoring/data-quality         Phase 4C.6.1.2 NOT_EVALUATED evidence + audit reconciliation (read-only)

    Own data - any authenticated active user (the identity is the authenticated one; no endpoint takes a user here):
    GET /api/risk/monitoring/me/events            the caller's own risk events
    GET /api/risk/monitoring/me/enforcement       the enforcement decisions made about the caller's own queries
    (the caller's own score is the existing GET /api/risk/me)

Reused, not duplicated: scores/levels/explanations come from ``RiskAssessmentService`` (Phase 4C.2) and the per-user
breakdown is the existing ``RiskAssessmentAdminResponse``; the existing ``GET /api/risk/users`` and ``/me`` are unchanged.
There is no write path (GET only, no request body). Every response is ``Cache-Control: no-store``. Filters never widen
access: a non-admin route has no user/role parameter at all, and the admin routes require the role first. Failures of
the metadata store are a fixed 503 (no driver text). Nothing here logs request filters or payloads.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Path, Query, Response
from fastapi.exceptions import RequestValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_meta_db, require_admin, require_roles
from app.api.risk import UserNotFound, get_risk_service, to_admin_response
from app.core.security import CurrentUser
from app.schemas.policy import ErrorResponse
from app.schemas.risk import RiskAssessmentAdminResponse
from app.schemas.risk_monitoring import (
    ActivityPoint,
    CountItem,
    DataQualityResponse,
    EvidenceHealthInfo,
    ReconciliationInfo,
    ShadowDetectionEntry,
    ShadowDetectionsResponse,
    ShadowRule,
    ShadowUserEntry,
    EnforcementEntry,
    EnforcementListResponse,
    EnforcementSummary,
    EventEntry,
    EventListResponse,
    EventTotals,
    LeaderboardEntry,
    LeaderboardResponse,
    OverviewResponse,
    PeriodInfo,
    ScoringInfo,
    UserCounts,
    UserIdentity,
    UserRiskDetailResponse,
)
from app.services.risk.assessment_service import RiskAssessmentService
from app.services.risk.monitoring import (
    DEFAULT_PAGE_SIZE,
    DEFAULT_RANGE,
    MAX_PAGE,
    MAX_PAGE_SIZE,
    MAX_SPAN_DAYS,
    EnforcementFilters,
    EnforcementView,
    EventFilters,
    EventView,
    LeaderboardRow,
    Period,
    PeriodRequest,
    RiskMonitoringService,
    SortField,
    SortOrder,
)
from app.services.risk.scoring_policy import RiskLevel
from app.services.risk.shadow_detectors import (
    AUTH_FAILURE_SPAN,
    AUTH_FAILURES,
    BURST_EXECUTIONS,
    BURST_SPAN,
    DETECTOR_MODE,
    ORG_TIMEZONE_NAME,
    SENSITIVE_BURST_EXECUTIONS,
    SENSITIVE_BURST_SPAN,
    ShadowDetector,
)

router = APIRouter(prefix="/risk/monitoring", tags=["risk-monitoring"])

_ANY_ROLE = require_roles("Admin", "Support", "Analyst")
_TEXT = r"^[^\x00-\x1f\x7f-\x9f]+$"  # no control characters
_MIN_DATE = date(2000, 1, 1)
_MAX_DATE = date(2100, 12, 31)

PageNo = Annotated[int, Query(ge=1, le=MAX_PAGE, description="1-based page number")]
PageSizeQ = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE, description=f"Items per page (max {MAX_PAGE_SIZE})")]
OrderQ = Annotated[Literal["asc", "desc"], Query(description="Order by time")]
UsernameQ = Annotated[str | None, Query(min_length=1, max_length=64, pattern=_TEXT, description="Username contains")]
ConnectionQ = Annotated[str | None, Query(min_length=1, max_length=64, pattern=_TEXT, description="Exact connection name")]

_AUTH_ERRORS = {
    401: {"model": ErrorResponse, "description": "Missing, malformed, expired or invalid bearer token, or inactive user"},
    403: {"model": ErrorResponse, "description": "Authenticated but not allowed (organisation-wide views need Admin)"},
    503: {"model": ErrorResponse, "description": "Authentication or the monitoring data is unavailable"},
}
_INVALID = {422: {"model": ErrorResponse, "description": "Invalid filter, date range or pagination value"}}


def get_monitoring_service(
    session: Session = Depends(get_meta_db), assessments: RiskAssessmentService = Depends(get_risk_service),
) -> RiskMonitoringService:
    """One service per request; it shares the request's assessment service (and so any test clock/policy seam)."""
    return RiskMonitoringService(session, assessments)


def _invalid(name: str, msg: str) -> RequestValidationError:
    return RequestValidationError([{"type": "value_error", "loc": ("query", name), "msg": msg}])


def period_request(
    range_: Annotated[Literal["24h", "7d", "30d", "90d"], Query(alias="range", description="Trailing period")] = DEFAULT_RANGE,  # type: ignore[assignment]
    start_date: Annotated[date | None, Query(description="First UTC day, inclusive; overrides `range`")] = None,
    end_date: Annotated[date | None, Query(description="Last UTC day, inclusive (needs start_date)")] = None,
) -> PeriodRequest:
    for name, value in (("start_date", start_date), ("end_date", end_date)):
        if value is not None and not _MIN_DATE <= value <= _MAX_DATE:
            raise _invalid(name, "Date must be between 2000-01-01 and 2100-12-31.")
    if end_date is not None and start_date is None:
        raise _invalid("start_date", "start_date is required when end_date is given.")
    if start_date and end_date:
        if start_date > end_date:
            raise _invalid("start_date", "start_date must not be after end_date.")
        if (end_date - start_date).days + 1 > MAX_SPAN_DAYS:
            raise _invalid("end_date", f"The date range may not exceed {MAX_SPAN_DAYS} days.")
    return PeriodRequest(range=range_, start_date=start_date, end_date=end_date)


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _stamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"  # naive UTC from the store, or aware UTC


def _period(p: Period) -> PeriodInfo:
    return PeriodInfo(start=_stamp(p.start), end=_stamp(p.end), range=p.range, bucket=p.bucket)


def _enforcement(v: EnforcementView) -> EnforcementEntry:
    return EnforcementEntry(
        execution_id=v.execution_id, occurred_at=_stamp(v.occurred_at), actor_id=v.actor_id, username=v.actor_username,
        role=v.actor_role, connection_name=v.connection_name, action=v.action, outcome=v.outcome,
        risk_level=v.risk_level, risk_score=v.risk_score, reason=v.reason, query_outcome=v.query_outcome,
        error_code=v.error_code,
    )


def _event(v: EventView) -> EventEntry:
    return EventEntry(
        event_id=v.event_id, event_type=v.event_type, severity=v.severity, actor_id=v.actor_id,
        username=v.actor_username, role=v.actor_role, connection_name=v.connection_name,
        occurred_at=_stamp(v.occurred_at), execution_id=v.execution_id, description=v.description, metadata=v.metadata,
    )


def _leader(row: LeaderboardRow) -> LeaderboardEntry:
    a = row.assessment
    return LeaderboardEntry(
        user_id=a.actor_id, username=a.username, role=row.role, risk_score=a.score, risk_level=a.level.value,
        last_activity_at=_stamp(row.last_activity_at) if row.last_activity_at else None,
        eligible_events=a.total_eligible_events,
    )


def _scoring(assessments) -> ScoringInfo:
    if not assessments:
        return ScoringInfo(policy_version=None, window_start=None, window_end=None)
    first = assessments[0]
    return ScoringInfo(
        policy_version=first.policy_version, window_start=_stamp(first.window_start), window_end=_stamp(first.window_end),
        scoring_semantics=first.scoring_semantics,
    )


# ------------------------------------------------------------------------------------------------------------------
# Admin: organisation-wide
# ------------------------------------------------------------------------------------------------------------------
@router.get(
    "/overview", response_model=OverviewResponse, summary="Organisation risk overview (Admin)",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def overview(
    response: Response,
    request: Annotated[PeriodRequest, Depends(period_request)],
    _admin: CurrentUser = Depends(require_admin),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> OverviewResponse:
    """Current user/level counts (always the live scoring window), event and enforcement figures for the selected
    period. **Admin only.**"""
    _no_store(response)
    period = service.period(request)
    data = service.overview(period)
    levels = [a.level.value for a in data.assessments]
    scores = [a.score for a in data.assessments]
    rows = [
        LeaderboardRow(a, data.roles.get(a.actor_id), data.last_activity.get(a.actor_id))
        for a in data.assessments if a.level is RiskLevel.HIGH
    ]
    rows.sort(key=lambda r: (-r.assessment.score, r.assessment.actor_id))
    return OverviewResponse(
        generated_at=_stamp(service.now()),
        period=_period(period),
        scoring=_scoring(data.assessments),
        users=UserCounts(
            total_monitored=len(data.assessments), low=levels.count("LOW"), medium=levels.count("MEDIUM"),
            high=levels.count("HIGH"), average_score=round(sum(scores) / len(scores), 1) if scores else None,
        ),
        events=EventTotals(
            total=data.event_total,
            by_type=[CountItem(name=n, count=c) for n, c in data.by_type],
            by_severity=[CountItem(name=n, count=c) for n, c in data.by_severity],
            activity=[ActivityPoint(bucket=_stamp(b.bucket), total=b.total, counts=b.counts) for b in data.activity],
        ),
        high_risk_users=[_leader(r) for r in rows[:5]],
        enforcement=EnforcementSummary(
            blocked=data.enforcement.blocked, refused=data.enforcement.refused, full_mask=data.enforcement.masked,
            recent_blocks=[_enforcement(v) for v in data.recent_blocks],
        ),
    )


@router.get(
    "/leaderboard", response_model=LeaderboardResponse, summary="User risk leaderboard (Admin)",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def leaderboard(
    response: Response,
    risk_level: Annotated[RiskLevel | None, Query(description="Only users at this level")] = None,
    username: UsernameQ = None,
    role: Annotated[Literal["Admin", "Support", "Analyst"] | None, Query()] = None,
    sort: Annotated[SortField, Query()] = "score",
    order: Annotated[SortOrder, Query()] = "desc",
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _admin: CurrentUser = Depends(require_admin),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> LeaderboardResponse:
    """Every monitored user with current score and level (the 4C.2 assessment), role, last activity and event count.
    **Admin only.**"""
    _no_store(response)
    result = service.leaderboard(
        page, page_size, level=risk_level, username=username.strip() or None if username else None,
        role=role, sort=sort, order=order,
    )
    assessments = [r.assessment for r in result.items]
    return LeaderboardResponse(
        items=[_leader(r) for r in result.items], total=result.total, page=result.page, page_size=result.page_size,
        total_pages=result.total_pages, scoring=_scoring(assessments),
    )


@router.get(
    "/users/{user_id}", response_model=UserRiskDetailResponse, summary="One user's risk details (Admin)",
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such user"}},
)
def user_detail(
    response: Response,
    user_id: Annotated[int, Path(ge=1, le=2_147_483_647)],
    _admin: CurrentUser = Depends(require_admin),
    service: RiskMonitoringService = Depends(get_monitoring_service),
    assessments: RiskAssessmentService = Depends(get_risk_service),
) -> UserRiskDetailResponse:
    """Identity (username, role) plus the full explainable 4C.2 assessment of one user. **Admin only.**"""
    _no_store(response)
    assessment = assessments.assess_user(user_id)
    if assessment is None:
        raise UserNotFound()
    role, active, last = service.user_summary(user_id)
    admin_view: RiskAssessmentAdminResponse = to_admin_response(assessment)
    return UserRiskDetailResponse(
        user=UserIdentity(user_id=user_id, username=assessment.username, role=role, is_active=active),
        assessment=admin_view,
        last_activity_at=_stamp(last) if last else None,
    )


@router.get(
    "/events", response_model=EventListResponse, summary="Risk event feed (Admin)",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def events(
    response: Response,
    period: Annotated[PeriodRequest, Depends(period_request)],
    event_type: Annotated[
        Literal["QUERY_SUCCESS", "QUERY_DENIED", "SENSITIVE_DATA_ACCESS", "BULK_DATA_REQUEST", "UNUSUAL_ACCESS_TIME",
                "UNUSUAL_ACCESS_PATTERN", "AUTHORIZATION_FAILURE"] | None, Query()] = None,
    severity: Annotated[Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] | None, Query()] = None,
    user_id: Annotated[int | None, Query(ge=1, le=2_147_483_647)] = None,
    username: UsernameQ = None,
    connection_name: ConnectionQ = None,
    order: OrderQ = "desc",
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _admin: CurrentUser = Depends(require_admin),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> EventListResponse:
    """Persisted risk events in the period, newest first by default. **Admin only.** Event metadata is limited to
    counts and fixed codes."""
    _no_store(response)
    resolved = service.period(period)
    result = service.events(
        resolved,
        EventFilters(
            actor_id=user_id, username=username.strip() or None if username else None, event_type=event_type,
            severity=severity, connection_name=connection_name,
        ),
        page, page_size, order,
    )
    return EventListResponse(
        items=[_event(v) for v in result.items], total=result.total, page=result.page, page_size=result.page_size,
        total_pages=result.total_pages, period=_period(resolved),
    )


@router.get(
    "/enforcement", response_model=EnforcementListResponse, summary="Enforcement history (Admin)",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def enforcement(
    response: Response,
    period: Annotated[PeriodRequest, Depends(period_request)],
    risk_level: Annotated[RiskLevel | None, Query(description="Level at decision time")] = None,
    action: Annotated[Literal["ALLOW", "FULL_MASK_FLOOR", "BLOCK", "REFUSE"] | None, Query()] = None,
    user_id: Annotated[int | None, Query(ge=1, le=2_147_483_647)] = None,
    username: UsernameQ = None,
    connection_name: ConnectionQ = None,
    order: OrderQ = "desc",
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _admin: CurrentUser = Depends(require_admin),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> EnforcementListResponse:
    """Adaptive-enforcement decisions recorded in the audit log (blocks, full-mask floors, fail-closed refusals).
    **Admin only.** Decisions at LOW risk leave no marker in the audit row and so are not listed."""
    _no_store(response)
    resolved = service.period(period)
    result = service.enforcement(
        resolved,
        EnforcementFilters(
            actor_id=user_id, username=username.strip() or None if username else None, connection_name=connection_name,
            risk_level=risk_level.value if risk_level else None, action=action,
        ),
        page, page_size, order,
    )
    return EnforcementListResponse(
        items=[_enforcement(v) for v in result.items], total=result.total, page=result.page,
        page_size=result.page_size, total_pages=result.total_pages, period=_period(resolved),
    )


def _minutes(span) -> int:
    return int(span.total_seconds() // 60)


_SHADOW_RULES = [
    ShadowRule(detector="UNUSUAL_ACCESS_TIME",
               rule=f"An execution at or after 20:00 or before 08:00, or on a Sunday ({ORG_TIMEZONE_NAME})."),
    ShadowRule(detector="UNUSUAL_ACCESS_PATTERN",
               rule=f"At least {BURST_EXECUTIONS} executions within {_minutes(BURST_SPAN)} minutes, or at least "
                    f"{SENSITIVE_BURST_EXECUTIONS} sensitive-output executions within {_minutes(SENSITIVE_BURST_SPAN)} "
                    "minutes."),
    ShadowRule(detector="AUTHORIZATION_FAILURE",
               rule=f"At least {AUTH_FAILURES} authorization failures (role-denied requests and failed sign-ins of the "
                    f"account) within {_minutes(AUTH_FAILURE_SPAN)} minutes."),
]
_SHADOW_NOTES = [
    "Shadow mode: detections are shown for monitoring only. They add no risk points, change no risk level, mask or "
    "block nothing, and do not change any risk policy weight or threshold.",
    "Time rules are evaluated in Asia/Kolkata (IST, UTC+05:30); timestamps in this response are UTC.",
    "Authorization failures are recorded in the memory of this backend process only: the record starts empty when the "
    "process starts, is lost on restart and is not shared between worker processes. Query detections are computed "
    "from stored risk events and survive restarts.",
]
_QUALITY_NOTES = [
    "Read-only: no audit row or risk event is created, changed, repaired or deleted by this view.",
    "Unique counts come from the metadata database and survive restarts. Process-local counters (classification "
    "reads, write failures) start at zero when the backend process starts and reset on every restart.",
    "Under scoring semantics 2 an UNKNOWN sensitive event is NOT_EVALUATED: it adds no points and is never assumed "
    "safe, while a valid RAW event of the same user still scores. Under semantics 1 every sensitive event scores.",
    "Audit rows written before risk-event collection existed (Phase 4C.1), or while it was disabled, have no events "
    "by design and appear as missing.",
]


@router.get(
    "/shadow-detections", response_model=ShadowDetectionsResponse,
    summary="Shadow-mode detector results (Admin; never scored or enforced)", responses=_AUTH_ERRORS,
)
def shadow_detections(
    response: Response,
    _admin: CurrentUser = Depends(require_admin),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> ShadowDetectionsResponse:
    """Unusual access time (Asia/Kolkata), unusual access pattern and authorization-failure detections over the
    trailing 24-hour window. **Admin only.** Informational: nothing here feeds a score or an enforcement decision."""
    _no_store(response)
    data = service.shadow()
    users = [
        ShadowUserEntry(
            user_id=r.actor_id, username=r.username, role=data.roles.get(r.actor_id),
            detections=[
                ShadowDetectionEntry(
                    detector=d.detector.value, detected=True, occurrences=d.occurrences, event_ids=list(d.event_ids),
                    first_at=_stamp(d.first_at) if d.first_at else None,
                    last_at=_stamp(d.last_at) if d.last_at else None, reason=d.reason,
                )
                for d in r.detections if d.detected
            ],
        )
        for r in data.reports
    ]
    return ShadowDetectionsResponse(
        generated_at=_stamp(service.now()), mode=DETECTOR_MODE.value, affects_score=False, affects_enforcement=False,
        timezone=ORG_TIMEZONE_NAME, window_start=_stamp(data.window_start), window_end=_stamp(data.window_end),
        rules=_SHADOW_RULES, users=users,
        totals=[
            CountItem(name=d.value, count=sum(d in r.detected for r in data.reports)) for d in ShadowDetector
        ],
        authorization_failures_recorded_since=_stamp(data.failures_recorded_since),
        anonymous_login_failures=data.anonymous_login_failures, throttled_logins=data.throttled_logins,
        notes=_SHADOW_NOTES,
    )


@router.get(
    "/data-quality", response_model=DataQualityResponse,
    summary="NOT_EVALUATED evidence and audit reconciliation (Admin, read-only)", responses={**_AUTH_ERRORS, **_INVALID},
)
def data_quality(
    response: Response,
    period: Annotated[PeriodRequest, Depends(period_request)],
    _admin: CurrentUser = Depends(require_admin),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> DataQualityResponse:
    """Sensitive-exposure evidence that cannot be evaluated (unique events vs. classification reads) and audit rows
    versus the risk events they should have produced, for the selected period. **Admin only.** Ids and counts only."""
    _no_store(response)
    resolved = service.period(period)
    q = service.data_quality(resolved)
    e, r = q.evidence, q.reconciliation
    return DataQualityResponse(
        generated_at=_stamp(service.now()), period=_period(resolved),
        evidence=EvidenceHealthInfo(
            active_scoring_semantics=e.scoring_semantics, sensitive_events=e.sensitive_events, raw_events=e.raw_events,
            masked_only_events=e.masked_only_events, unknown_events=e.unknown_events, affected_users=e.affected_users,
            unknown_event_ids=e.unknown_event_ids, unknown_classification_reads=e.unknown_classification_reads,
        ),
        reconciliation=ReconciliationInfo(
            audit_rows=r.audit_rows, success_rows=r.success_rows, policy_denied_rows=r.policy_denied_rows,
            no_event_expected_rows=r.no_event_expected_rows, expected_events=r.expected_events,
            matched_events=r.matched_events, missing_events=r.missing_events,
            missing_execution_ids=r.missing_execution_ids, orphan_events=r.orphan_events,
            orphan_event_ids=r.orphan_event_ids, event_write_failures=r.event_write_failures,
            audit_write_failures=r.audit_write_failures,
        ),
        process_started_at=_stamp(q.process_started_at), read_only=True, notes=_QUALITY_NOTES,
    )


# ------------------------------------------------------------------------------------------------------------------
# Own data (any role)
# ------------------------------------------------------------------------------------------------------------------
@router.get(
    "/me/events", response_model=EventListResponse, summary="The caller's own risk events",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def my_events(
    response: Response,
    period: Annotated[PeriodRequest, Depends(period_request)],
    event_type: Annotated[
        Literal["QUERY_SUCCESS", "QUERY_DENIED", "SENSITIVE_DATA_ACCESS", "BULK_DATA_REQUEST", "UNUSUAL_ACCESS_TIME",
                "UNUSUAL_ACCESS_PATTERN", "AUTHORIZATION_FAILURE"] | None, Query()] = None,
    severity: Annotated[Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] | None, Query()] = None,
    connection_name: ConnectionQ = None,
    order: OrderQ = "desc",
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    user: CurrentUser = Depends(_ANY_ROLE),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> EventListResponse:
    """Only the authenticated user's own events. There is no parameter that selects another user."""
    _no_store(response)
    resolved = service.period(period)
    result = service.events(
        resolved,
        EventFilters(actor_id=user.id, event_type=event_type, severity=severity, connection_name=connection_name),
        page, page_size, order,
    )
    return EventListResponse(
        items=[_event(v) for v in result.items], total=result.total, page=result.page, page_size=result.page_size,
        total_pages=result.total_pages, period=_period(resolved),
    )


@router.get(
    "/me/enforcement", response_model=EnforcementListResponse, summary="Enforcement decisions about the caller's own queries",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def my_enforcement(
    response: Response,
    period: Annotated[PeriodRequest, Depends(period_request)],
    risk_level: Annotated[RiskLevel | None, Query(description="Level at decision time")] = None,
    action: Annotated[Literal["ALLOW", "FULL_MASK_FLOOR", "BLOCK", "REFUSE"] | None, Query()] = None,
    connection_name: ConnectionQ = None,
    order: OrderQ = "desc",
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    user: CurrentUser = Depends(_ANY_ROLE),
    service: RiskMonitoringService = Depends(get_monitoring_service),
) -> EnforcementListResponse:
    """Only decisions about the authenticated user's own queries."""
    _no_store(response)
    resolved = service.period(period)
    result = service.enforcement(
        resolved,
        EnforcementFilters(
            actor_id=user.id, connection_name=connection_name,
            risk_level=risk_level.value if risk_level else None, action=action,
        ),
        page, page_size, order,
    )
    return EnforcementListResponse(
        items=[_enforcement(v) for v in result.items], total=result.total, page=result.page,
        page_size=result.page_size, total_pages=result.total_pages, period=_period(resolved),
    )
