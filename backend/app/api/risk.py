"""Read-only Risk Assessment API (Phase 4C.2).

    GET /api/risk/me                 any authenticated, active user  - the caller's OWN assessment (limited detail)
    GET /api/risk/users              Admin only                      - paginated assessments of all users
    GET /api/risk/users/{user_id}    Admin only                      - one user's full, explainable assessment

Architecture: Bearer JWT -> authenticated ACTIVE user (role re-read from the metadata DB on every request, existing
dependency) -> role check -> ``RiskAssessmentService`` -> ``SELECT`` on ``risk_events``. There is no write path at all
(GET only, no request body), no endpoint accepts events or scores, ``/me`` takes no user parameter (the identity is the
authenticated one), and a non-Admin can never name another user. Scores are information: nothing here grants,
widens or removes a permission (Phase 4C.3 enforcement is NOT part of this phase). If the event store cannot be read the
answer is 503 - never a default score. Responses are ``Cache-Control: no-store``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import get_meta_db, require_admin, require_roles
from app.core.errors import MaskxError
from app.core.security import CurrentUser
from app.schemas.policy import ErrorResponse
from app.schemas.risk import (
    RiskAssessmentAdminResponse,
    RiskAssessmentListResponse,
    RiskAssessmentSelfResponse,
    RiskSignalDetail,
)
from app.services.risk.assessment_service import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE,
    MAX_PAGE_SIZE,
    RiskAssessmentService,
)
from app.services.risk.scoring import RiskAssessment, SignalStatus
from app.services.risk.scoring_policy import RiskLevel, RiskSignal

router = APIRouter(prefix="/risk", tags=["risk"])

_ANY_ROLE = require_roles("Admin", "Support", "Analyst")  # the existing roles; the check re-reads role + active flag

PageNo = Annotated[int, Query(ge=1, le=MAX_PAGE, description="1-based page number")]
PageSizeQ = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE, description=f"Items per page (max {MAX_PAGE_SIZE})")]

_AUTH_ERRORS = {
    401: {"model": ErrorResponse, "description": "Missing, malformed, expired or invalid bearer token, or the user is inactive"},
    403: {"model": ErrorResponse, "description": "Authenticated but not allowed (administrator views need the Admin role)"},
    503: {"model": ErrorResponse, "description": "Authentication or the risk event store is unavailable"},
}

# Generic, number-free explanations shown to the user about themselves.
_PUBLIC_REASONS = {
    RiskSignal.BULK_DATA_REQUEST: "Large data requests were recorded recently.",
    RiskSignal.SENSITIVE_DATA_ACCESS: "Access to sensitive data was recorded recently.",
    RiskSignal.REPEATED_QUERY_DENIED: "Several queries were refused by policy in a short period.",
    RiskSignal.UNUSUAL_ACCESS_PATTERN: "An unusual access pattern was recorded recently.",
    RiskSignal.UNUSUAL_ACCESS_TIME: "Access at an unusual time was recorded recently.",
}


class UserNotFound(MaskxError):
    status_code = 404
    code = "user_not_found"

    def __init__(self) -> None:
        super().__init__("User not found.")


def get_risk_service(session: Session = Depends(get_meta_db)) -> RiskAssessmentService:
    """One service per request on the request's metadata session. A seam for tests (clock / policy provider)."""
    return RiskAssessmentService(session)


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _stamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"  # aware UTC


def _common(a: RiskAssessment) -> dict:
    return dict(
        user_id=a.actor_id, username=a.username, risk_score=a.score, risk_level=a.level.value,
        window_start=_stamp(a.window_start), window_end=_stamp(a.window_end),
        total_eligible_events=a.total_eligible_events, unique_event_count=a.unique_event_count,
        scoring_version=a.policy_version, calculated_at=_stamp(a.calculated_at),
    )


def to_self_response(a: RiskAssessment) -> RiskAssessmentSelfResponse:
    triggered = [s.signal for s in a.signals if s.status is SignalStatus.TRIGGERED]
    return RiskAssessmentSelfResponse(
        **_common(a),
        triggered_signals=[s.value for s in triggered],
        not_evaluated_signals=[s.signal.value for s in a.signals if s.status is SignalStatus.NOT_EVALUATED],
        reasons=[_PUBLIC_REASONS[s] for s in triggered],
    )


def to_admin_response(a: RiskAssessment) -> RiskAssessmentAdminResponse:
    return RiskAssessmentAdminResponse(
        **_common(a),
        scoring_semantics=a.scoring_semantics,
        signals=[
            RiskSignalDetail(
                signal=s.signal.value, status=s.status.value, weight=s.weight, contribution=s.contribution,
                event_ids=list(s.event_ids), reason=s.reason,
            )
            for s in a.signals
        ],
        contributing_event_ids=list(a.contributing_event_ids),
        reasons=list(a.reasons),
    )


@router.get(
    "/me", response_model=RiskAssessmentSelfResponse, summary="The caller's own risk assessment",
    responses=_AUTH_ERRORS,
)
def my_risk(
    response: Response,
    user: CurrentUser = Depends(_ANY_ROLE),
    service: RiskAssessmentService = Depends(get_risk_service),
) -> RiskAssessmentSelfResponse:
    """The risk assessment of the authenticated user over the trailing scoring window. There is deliberately no way to
    ask for anyone else here. Informational only: it does not change what the user may do."""
    _no_store(response)
    return to_self_response(service.assess_current_user(user))


# The fixed list path is declared BEFORE the parameterised one.
@router.get(
    "/users", response_model=RiskAssessmentListResponse, summary="Risk assessments of all users (Admin)",
    responses=_AUTH_ERRORS,
)
def list_risk(
    response: Response,
    risk_level: Annotated[RiskLevel | None, Query(description="Only users at this level")] = None,
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _admin: CurrentUser = Depends(require_admin),
    service: RiskAssessmentService = Depends(get_risk_service),
) -> RiskAssessmentListResponse:
    """Every active user (and every actor with recent events), highest score first. **Admin only.**"""
    _no_store(response)
    result = service.assess_all(page, page_size, risk_level)
    return RiskAssessmentListResponse(
        items=[to_admin_response(a) for a in result.items], total=result.total, page=result.page,
        page_size=result.page_size, total_pages=result.total_pages,
    )


@router.get(
    "/users/{user_id}", response_model=RiskAssessmentAdminResponse, summary="One user's risk assessment (Admin)",
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such user"}},
)
def get_user_risk(
    response: Response,
    user_id: Annotated[int, Path(ge=1, le=2_147_483_647)],
    _admin: CurrentUser = Depends(require_admin),
    service: RiskAssessmentService = Depends(get_risk_service),
) -> RiskAssessmentAdminResponse:
    """The full, explainable assessment of one user. **Admin only.**"""
    _no_store(response)
    assessment = service.assess_user(user_id)
    if assessment is None:
        raise UserNotFound()
    return to_admin_response(assessment)
