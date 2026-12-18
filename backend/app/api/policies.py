"""Masking-policy management API (Phase 4A.5). Every endpoint requires the ``Admin`` role.

Architecture: Bearer JWT -> authenticated active user -> ``require_admin`` (role re-read from the metadata DB) ->
``PolicyService`` -> store -> metadata DB. Routes never touch the policy tables and never see an ORM object; the
audit actor is ALWAYS the authenticated user's username (no request field can supply or override it); roles, versions
and the active state are never taken from the client except the explicit ``expected_version`` optimistic-lock token.

This phase manages policy DEFINITIONS only. Nothing here masks a query result, parses SQL or reads a target database.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request, Response
from fastapi.responses import JSONResponse

from app.api.deps import get_policy_service, require_admin
from app.core.errors import error_response
from app.core.security import CurrentUser
from app.schemas.policy import (
    ClassificationName,
    DecisionName,
    ErrorResponse,
    PolicyActionRequest,
    PolicyCreateRequest,
    PolicyListResponse,
    PolicyResponse,
    PolicyUpdateRequest,
    PolicyVersionListResponse,
    PolicyVersionResponse,
    RoleName,
    StrategyName,
)
from app.services.policy.errors import HmacNotConfiguredError, InvalidPolicyError, PolicyStoreError
from app.services.policy.serialization import PolicyVersionView, PolicyView
from app.services.policy.service import DEFAULT_PAGE_SIZE, MAX_PAGE, MAX_PAGE_SIZE, PolicyService

router = APIRouter(prefix="/policies", tags=["masking-policies"])

_TEXT = r"^[^\x00-\x1f\x7f-\x9f]+$"  # no control characters
PolicyId = Annotated[str, Path(pattern=r"^[1-9][0-9]{0,9}$", description="Numeric policy id", examples=["1"])]
VersionNo = Annotated[str, Path(pattern=r"^[1-9][0-9]{0,9}$", description="Version number (1 = creation)")]
PageNo = Annotated[int, Query(ge=1, le=MAX_PAGE, description="1-based page number")]
PageSizeQ = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE, description="Items per page (max 200)")]
BoolText = Literal["true", "false"]

_AUTH_ERRORS = {
    401: {"model": ErrorResponse, "description": "Missing, malformed, expired or invalid bearer token, or the user is inactive"},
    403: {"model": ErrorResponse, "description": "Authenticated but not an Admin"},
    503: {"model": ErrorResponse, "description": "Authentication or the policy store is unavailable"},
}
_NOT_FOUND = {404: {"model": ErrorResponse, "description": "Policy (or version) not found"}}
_INVALID = {422: {"model": ErrorResponse, "description": "Invalid request or invalid policy definition"}}
_CONFLICT = {409: {"model": ErrorResponse, "description": "Stale expected_version, duplicate name, unchanged state or limit reached"}}
_WRITE_ERRORS = {**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID, **_CONFLICT}


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _policy(view: PolicyView) -> PolicyResponse:
    return PolicyResponse(**view.to_dict())


def _version(view: PolicyVersionView) -> PolicyVersionResponse:
    return PolicyVersionResponse(**view.to_dict())


# ---- create ------------------------------------------------------------------------------------------------------
@router.post(
    "", response_model=PolicyResponse, status_code=201, summary="Create a masking policy (starts inactive)",
    responses={**_AUTH_ERRORS, **_INVALID, **_CONFLICT},
)
def create_policy(
    body: PolicyCreateRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyResponse:
    """Create a policy definition. **Admin only.** The policy is created inactive at version 1; activation is a
    separate explicit action. The creator recorded in the audit trail is the authenticated user."""
    _no_store(response)
    data = body.model_dump(exclude={"change_reason"}, exclude_unset=True)
    return _policy(service.create_policy(data, actor=user.username, change_reason=body.change_reason))


# ---- list --------------------------------------------------------------------------------------------------------
@router.get(
    "", response_model=PolicyListResponse, summary="List masking policies",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def list_policies(
    response: Response,
    is_active: Annotated[BoolText | None, Query(description="Filter by active state")] = None,
    connection_name: Annotated[str | None, Query(min_length=1, max_length=64, pattern=_TEXT)] = None,
    schema_name: Annotated[str | None, Query(min_length=1, max_length=128, pattern=_TEXT)] = None,
    table_name: Annotated[str | None, Query(min_length=1, max_length=128, pattern=_TEXT)] = None,
    column_name: Annotated[str | None, Query(min_length=1, max_length=128, pattern=_TEXT)] = None,
    role: Annotated[RoleName | None, Query()] = None,
    decision: Annotated[DecisionName | None, Query()] = None,
    detected_type: Annotated[str | None, Query(min_length=1, max_length=40, pattern=_TEXT)] = None,
    classification: Annotated[ClassificationName | None, Query()] = None,
    strategy: Annotated[StrategyName | None, Query()] = None,
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyListResponse:
    """Policies ordered by ``priority`` (highest first) then ``id``. All filters are exact matches and optional."""
    _no_store(response)
    result = service.list_policies(
        is_active=None if is_active is None else is_active == "true",
        connection_name=connection_name, schema_name=schema_name, table_name=table_name, column_name=column_name,
        role=role, decision=decision, detected_type=detected_type, classification=classification, strategy=strategy,
        page=page, page_size=page_size,
    )
    return PolicyListResponse(
        items=[_policy(v) for v in result.items], total=result.total, page=result.page, page_size=result.page_size
    )


# ---- read one ----------------------------------------------------------------------------------------------------
@router.get(
    "/{policy_id}", response_model=PolicyResponse, summary="Get one masking policy",
    responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID},
)
def get_policy(
    policy_id: PolicyId,
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyResponse:
    _no_store(response)
    return _policy(service.get_policy(int(policy_id)))


# ---- update ------------------------------------------------------------------------------------------------------
@router.patch(
    "/{policy_id}", response_model=PolicyResponse, summary="Edit a masking policy",
    responses=_WRITE_ERRORS,
)
def update_policy(
    policy_id: PolicyId,
    body: PolicyUpdateRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyResponse:
    """Change the explicitly listed fields. **Admin only.** Requires ``expected_version`` (optimistic lock: a stale
    value is a 409) and a ``change_reason``. It never activates or deactivates a policy; an active ALLOW policy must be
    deactivated before it can be edited. The new definition is validated as a whole by the policy service."""
    _no_store(response)
    return _policy(service.update_policy(
        int(policy_id), actor=user.username, expected_version=body.expected_version, changes=body.changes(),
        change_reason=body.change_reason,
    ))


# ---- activate / deactivate ---------------------------------------------------------------------------------------
@router.post(
    "/{policy_id}/activate", response_model=PolicyResponse, summary="Activate a masking policy",
    responses={**_WRITE_ERRORS, 503: {"model": ErrorResponse, "description": "Auth/store unavailable, or HASH_MASK without a configured HMAC secret"}},
)
def activate_policy(
    policy_id: PolicyId,
    body: PolicyActionRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyResponse:
    """Make a policy eligible for evaluation. **Admin only.** Requires ``expected_version`` and ``change_reason``.
    A ``HASH_MASK`` policy cannot be activated while the server has no usable HMAC secret (503, fail closed)."""
    _no_store(response)
    return _policy(service.activate_policy(
        int(policy_id), actor=user.username, expected_version=body.expected_version, change_reason=body.change_reason
    ))


@router.post(
    "/{policy_id}/deactivate", response_model=PolicyResponse, summary="Deactivate a masking policy",
    responses=_WRITE_ERRORS,
)
def deactivate_policy(
    policy_id: PolicyId,
    body: PolicyActionRequest,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyResponse:
    """Stop a policy from being evaluated. **Admin only.** Requires ``expected_version`` and ``change_reason``."""
    _no_store(response)
    return _policy(service.deactivate_policy(
        int(policy_id), actor=user.username, expected_version=body.expected_version, change_reason=body.change_reason
    ))


# ---- version history ---------------------------------------------------------------------------------------------
@router.get(
    "/{policy_id}/versions", response_model=PolicyVersionListResponse, summary="Version history of a policy",
    responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID},
)
def list_versions(
    policy_id: PolicyId,
    response: Response,
    newest_first: Annotated[BoolText, Query(description="Order by version, newest first (default true)")] = "true",
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyVersionListResponse:
    """Immutable, append-only snapshots of the policy, each with change type, reason, actor and time."""
    _no_store(response)
    result = service.list_versions(
        int(policy_id), page=page, page_size=page_size, newest_first=newest_first == "true"
    )
    return PolicyVersionListResponse(
        items=[_version(v) for v in result.items], total=result.total, page=result.page, page_size=result.page_size
    )


@router.get(
    "/{policy_id}/versions/{version}", response_model=PolicyVersionResponse, summary="One historical version",
    responses={**_AUTH_ERRORS, **_NOT_FOUND, **_INVALID},
)
def get_version(
    policy_id: PolicyId,
    version: VersionNo,
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    service: PolicyService = Depends(get_policy_service),
) -> PolicyVersionResponse:
    _no_store(response)
    return _version(service.get_version(int(policy_id), int(version)))


# ---- error mapping -----------------------------------------------------------------------------------------------
def register_policy_error_handlers(app: FastAPI) -> None:
    """Map the policy service's errors to the API contract. The classes keep their own status codes (pinned by earlier
    phases); the API answers 503 where the contract says the SERVER (not the request) is at fault. All bodies use the
    shared error envelope with fixed text - never an SQLAlchemy message, a path, a secret or a submitted value."""

    async def invalid_policy(request: Request, exc: InvalidPolicyError) -> JSONResponse:
        details = [{"loc": ["body"], "msg": problem} for problem in exc.problems]  # fixed rule messages only
        return error_response(request, 422, exc.code, exc.message, details)

    async def hmac_not_configured(request: Request, exc: HmacNotConfiguredError) -> JSONResponse:
        return error_response(request, 503, exc.code, exc.message)

    async def store_error(request: Request, exc: PolicyStoreError) -> JSONResponse:
        return error_response(request, 503, exc.code, exc.message)

    app.add_exception_handler(InvalidPolicyError, invalid_policy)
    app.add_exception_handler(HmacNotConfiguredError, hmac_not_configured)
    app.add_exception_handler(PolicyStoreError, store_error)
