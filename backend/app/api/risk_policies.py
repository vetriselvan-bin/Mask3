"""Admin Risk Policy API (Phase 4C.5): ``/api/risk/policies``.

    GET    /api/risk/policies                       list versions (filter by status, paginated)
    GET    /api/risk/policies/active                the policy scoring and adaptive enforcement use right now
    GET    /api/risk/policies/signals               the signal and scoring-semantics catalogues
    GET    /api/risk/policies/history               lifecycle trail: created / updated / cloned / activated / archived
    GET    /api/risk/policies/{id}                  one version
    POST   /api/risk/policies                       create a DRAFT
    PUT    /api/risk/policies/{id}                  edit a DRAFT (optimistic lock: expected_revision)
    GET    /api/risk/policies/{id}/validate         validate the stored version (what activation re-checks)
    POST   /api/risk/policies/{id}/preview          SIMULATE a hypothetical set of signals (writes nothing)
    POST   /api/risk/policies/{id}/activate         validate again, then atomically make it the single ACTIVE policy
    POST   /api/risk/policies/{id}/clone            copy any version into a new DRAFT

**Every route requires the Admin role** (Bearer JWT -> authenticated ACTIVE user, role re-read from the metadata
database on each request -> ``require_admin``): 401 without a valid token, 403 for Analyst and Support - they cannot even
read the organisation-wide policy. The acting user recorded in the lifecycle history is the authenticated user; no
request field can name an actor. All responses are ``Cache-Control: no-store`` and carry configuration only. Errors use
the shared envelope with fixed text (never SQL, a path, a credential or an internal exception message).

Scoring semantics (Phase 4C.6.1.3): creating a draft REQUIRES an explicit ``scoring_semantics`` of 1 or 2 (no default,
nothing coerced); a clone copies the source's semantics; an edit cannot change it. Existing versions keep their stored
value, and nothing here activates a policy except an explicit activation request.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.deps import get_meta_db, require_admin
from app.core.errors import error_response
from app.core.security import CurrentUser
from app.schemas.policy import ErrorResponse
from app.schemas.risk_policy import (
    ActionName,
    PolicyStatusName,
    RiskPolicyActivateRequest,
    RiskPolicyCloneRequest,
    RiskPolicyCreateRequest,
    RiskPolicyHistoryResponse,
    RiskPolicyListResponse,
    RiskPolicyPreviewRequest,
    RiskPolicyPreviewResponse,
    RiskPolicyResponse,
    RiskPolicyUpdateRequest,
    RiskPolicyValidationResponse,
    SignalCatalogueResponse,
    to_history_item,
    to_policy_response,
    to_preview_response,
    to_semantics_info,
    to_signal_info,
    to_validation_response,
)
from app.services.risk.policy_errors import RiskPolicyStoreError, RiskPolicyValidationError
from app.services.risk.policy_manager import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE,
    MAX_PAGE_SIZE,
    PolicyDefinition,
    RiskPolicyService,
    semantics_catalogue,
    signal_catalogue,
)
from app.services.risk.scoring_policy import MAX_SCORE

router = APIRouter(prefix="/risk/policies", tags=["risk-policies"])

PolicyId = Annotated[str, Path(pattern=r"^[1-9][0-9]{0,9}$", description="Numeric risk policy id", examples=["1"])]
PageNo = Annotated[int, Query(ge=1, le=MAX_PAGE, description="1-based page number")]
PageSizeQ = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE, description=f"Items per page (max {MAX_PAGE_SIZE})")]

_AUTH_ERRORS = {
    401: {"model": ErrorResponse, "description": "Missing, malformed, expired or invalid bearer token, or the user is inactive"},
    403: {"model": ErrorResponse, "description": "Authenticated but not an Admin"},
    503: {"model": ErrorResponse, "description": "Authentication or the risk policy store is unavailable"},
}
_NOT_FOUND = {404: {"model": ErrorResponse, "description": "Risk policy not found"}}
_INVALID = {422: {"model": ErrorResponse, "description": "Invalid request or invalid policy definition"}}
_CONFLICT = {409: {"model": ErrorResponse, "description": "Stale revision, not a draft, unchanged or limit reached"}}


def get_risk_policy_service(session: Session = Depends(get_meta_db)) -> RiskPolicyService:
    """One service per request on the request's metadata session (a seam for tests, e.g. the clock)."""
    return RiskPolicyService(lambda: session)


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _id(policy_id: str) -> int:
    return int(policy_id)  # the path pattern guarantees 1-10 digits


def _definition(body: RiskPolicyCreateRequest) -> PolicyDefinition:
    t = body.thresholds
    return PolicyDefinition(
        name=body.policy_name, description=body.description, weights=dict(body.weights), low_max=t.low_max,
        medium_min=t.medium_min, medium_max=t.medium_max, high_min=t.high_min, maximum_score=MAX_SCORE,
        scoring_semantics=body.scoring_semantics,
    )


# ---- reads --------------------------------------------------------------------------------------------------------
@router.get("", response_model=RiskPolicyListResponse, summary="List risk policy versions (newest first)",
            responses={**_AUTH_ERRORS, **_INVALID})
def list_policies(
    response: Response,
    status: Annotated[PolicyStatusName | None, Query(description="Filter by lifecycle status")] = None,
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyListResponse:
    _no_store(response)
    result = service.list_policies(status=status, page=page, page_size=page_size)
    return RiskPolicyListResponse(
        items=[to_policy_response(v) for v in result.items], total=result.total, page=result.page,
        page_size=result.page_size,
    )


@router.get("/active", response_model=RiskPolicyResponse, summary="The ACTIVE risk policy",
            responses={**_AUTH_ERRORS})
def get_active_policy(
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyResponse:
    """The version every new risk assessment - and therefore adaptive enforcement - uses right now."""
    _no_store(response)
    return to_policy_response(service.get_active())


@router.get("/signals", response_model=SignalCatalogueResponse, summary="Signals an administrator can weigh",
            responses={**_AUTH_ERRORS})
def get_signals(
    response: Response, _user: CurrentUser = Depends(require_admin),
) -> SignalCatalogueResponse:
    _no_store(response)
    return SignalCatalogueResponse(
        signals=[to_signal_info(s) for s in signal_catalogue()], maximum_score=MAX_SCORE,
        scoring_semantics=[to_semantics_info(s) for s in semantics_catalogue()],
    )


@router.get("/history", response_model=RiskPolicyHistoryResponse, summary="Risk policy lifecycle history",
            responses={**_AUTH_ERRORS, **_INVALID})
def get_history(
    response: Response,
    policy_id: Annotated[int | None, Query(ge=1, le=2**31 - 1, description="Only this policy version")] = None,
    action: Annotated[ActionName | None, Query()] = None,
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyHistoryResponse:
    """Append-only trail: who created, edited, cloned, activated or archived which version, when and why."""
    _no_store(response)
    result = service.list_history(policy_id=policy_id, action=action, page=page, page_size=page_size)
    return RiskPolicyHistoryResponse(
        items=[to_history_item(h) for h in result.items], total=result.total, page=result.page,
        page_size=result.page_size,
    )


@router.get("/{policy_id}", response_model=RiskPolicyResponse, summary="One risk policy version",
            responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID})
def get_policy(
    policy_id: PolicyId,
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyResponse:
    _no_store(response)
    return to_policy_response(service.get_policy(_id(policy_id)))


@router.get("/{policy_id}/validate", response_model=RiskPolicyValidationResponse,
            summary="Validate a stored version (read-only)", responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID})
def validate_policy(
    policy_id: PolicyId,
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyValidationResponse:
    """The same validation that runs before saving and again before activation. Changes nothing."""
    _no_store(response)
    return to_validation_response(service.validate_policy(_id(policy_id)))


@router.post("/{policy_id}/preview", response_model=RiskPolicyPreviewResponse,
             summary="SIMULATE a score under this version (writes nothing)",
             responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID})
def preview_policy(
    policy_id: PolicyId,
    body: RiskPolicyPreviewRequest,
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyPreviewResponse:
    """What score and level a hypothetical set of triggered signals would get. A pure calculation with the engine's
    own rules: no risk event is created, no audit row is written, no policy changes and no real user is affected."""
    _no_store(response)
    return to_preview_response(service.preview(_id(policy_id), list(body.triggered_signals)))


# ---- writes -------------------------------------------------------------------------------------------------------
@router.post("", response_model=RiskPolicyResponse, status_code=201, summary="Create a DRAFT risk policy",
             responses={**_AUTH_ERRORS, **_INVALID, **_CONFLICT})
def create_policy(
    body: RiskPolicyCreateRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyResponse:
    """Creates a new version as a DRAFT; the version name (``risk-policy-vN``) is assigned by the server. A draft has
    no effect on scoring until it is activated."""
    _no_store(response)
    return to_policy_response(service.create_draft(user.username, _definition(body), body.reason))


@router.put("/{policy_id}", response_model=RiskPolicyResponse, summary="Edit a DRAFT risk policy",
            responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID, **_CONFLICT})
def update_policy(
    policy_id: PolicyId,
    body: RiskPolicyUpdateRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyResponse:
    """Only a DRAFT can be edited (ACTIVE and ARCHIVED versions are immutable - clone them instead). A stale
    ``expected_revision`` is a 409: concurrent edits never overwrite each other silently."""
    _no_store(response)
    fields = body.model_fields_set
    changes: dict = {}
    if "policy_name" in fields:
        changes["policy_name"] = body.policy_name
    if "description" in fields:
        changes["description"] = body.description
    if "weights" in fields and body.weights is not None:
        changes["weights"] = dict(body.weights)
    if "thresholds" in fields and body.thresholds is not None:
        changes.update(body.thresholds.model_dump())
    return to_policy_response(
        service.update_draft(user.username, _id(policy_id), body.expected_revision, changes, body.reason)
    )


@router.post("/{policy_id}/activate", response_model=RiskPolicyResponse,
             summary="Activate a DRAFT (replaces the current ACTIVE policy)",
             responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID, **_CONFLICT})
def activate_policy(
    policy_id: PolicyId,
    body: RiskPolicyActivateRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyResponse:
    """Validates the draft again and, in ONE transaction, archives the current ACTIVE policy and activates this one.
    From the next risk assessment on, scoring and adaptive enforcement use the new weights and thresholds. Stored risk
    events, audit records and earlier decisions are never rewritten."""
    _no_store(response)
    return to_policy_response(service.activate(user.username, _id(policy_id), body.expected_revision, body.reason))


@router.post("/{policy_id}/clone", response_model=RiskPolicyResponse, status_code=201,
             summary="Clone any version into a new DRAFT", responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID, **_CONFLICT})
def clone_policy(
    policy_id: PolicyId,
    body: RiskPolicyCloneRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: RiskPolicyService = Depends(get_risk_policy_service),
) -> RiskPolicyResponse:
    _no_store(response)
    return to_policy_response(service.clone(user.username, _id(policy_id), body.policy_name, body.reason))


def register_risk_policy_error_handlers(app: FastAPI) -> None:
    """``invalid_risk_policy`` lists every fixed rule message that applied (never a submitted value)."""

    async def invalid_policy(request: Request, exc: RiskPolicyValidationError) -> JSONResponse:
        details = [{"loc": ["body"], "msg": problem} for problem in exc.problems]
        return error_response(request, 422, exc.code, exc.message, details)

    async def store_error(request: Request, exc: RiskPolicyStoreError) -> JSONResponse:
        return error_response(request, 503, exc.code, exc.message)

    app.add_exception_handler(RiskPolicyValidationError, invalid_policy)
    app.add_exception_handler(RiskPolicyStoreError, store_error)
