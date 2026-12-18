"""Read-only Audit Logs API (Phase 4B.6). Every endpoint requires the ``Admin`` role.

Architecture: Bearer JWT -> authenticated ACTIVE user -> ``require_admin`` (role re-read from the metadata DB on every
request) -> ``AuditLogReader`` -> ``SELECT`` on ``query_audit_log``. The API has no write path at all: GET only, no
request body, nothing that adds, changes, deletes or replaces an audit record. Responses carry the operational columns
of the audit table only (never SQL text, parameters, result values, credentials or exception text, none of which the
table stores), and are marked ``Cache-Control: no-store``.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from fastapi.exceptions import RequestValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_meta_db, require_admin
from app.core.errors import MaskxError
from app.core.security import CurrentUser
from app.models.meta import QueryAuditLog
from app.schemas.audit import AuditFacetsResponse, AuditLogEntry, AuditLogListResponse, AuditStatsResponse
from app.schemas.policy import ErrorResponse
from app.services.audit.query_audit_reader import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE,
    MAX_PAGE_SIZE,
    AuditFilters,
    AuditLogReader,
)

router = APIRouter(prefix="/audit-logs", tags=["audit-logs"])

_TEXT = r"^[^\x00-\x1f\x7f-\x9f]+$"  # no control characters
_EXECUTION_ID = re.compile(r"^[0-9a-f]{16}$")
_MIN_DATE = date(2000, 1, 1)
_MAX_DATE = date(2100, 12, 31)

PageNo = Annotated[int, Query(ge=1, le=MAX_PAGE, description="1-based page number")]
PageSizeQ = Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE, description=f"Items per page (max {MAX_PAGE_SIZE})")]

_AUTH_ERRORS = {
    401: {"model": ErrorResponse, "description": "Missing, malformed, expired or invalid bearer token, or the user is inactive"},
    403: {"model": ErrorResponse, "description": "Authenticated but not an Admin"},
    503: {"model": ErrorResponse, "description": "Authentication or the audit log is unavailable"},
}
_INVALID = {422: {"model": ErrorResponse, "description": "Invalid filter or pagination value"}}
_NOT_FOUND = {404: {"model": ErrorResponse, "description": "No audit record with that execution id"}}


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def get_audit_reader(session: Session = Depends(get_meta_db)) -> AuditLogReader:
    return AuditLogReader(session)


def _stamp(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"  # stored as naive UTC


def _entry(row: QueryAuditLog) -> AuditLogEntry:
    return AuditLogEntry(
        execution_id=row.execution_id,
        request_id=row.request_id,
        occurred_at=_stamp(row.occurred_at),
        actor_id=row.actor_id,
        actor_username=row.actor_username,
        actor_role=row.actor_role,
        connection_name=row.connection_name,
        outcome=row.outcome,
        error_code=row.error_code,
        duration_ms=row.duration_ms,
        row_count=row.row_count,
        column_count=row.column_count,
        masked_count=row.masked_count,
        risk_floor=row.risk_floor,
        risk_reason_code=row.risk_reason_code,
    )


class AuditRecordNotFound(MaskxError):
    status_code = 404
    code = "audit_record_not_found"

    def __init__(self) -> None:
        super().__init__("Audit record not found.")


def _invalid(name: str, msg: str) -> RequestValidationError:
    """A cross-field problem, reported through the shared 422 handler (location + fixed text, never the value)."""
    return RequestValidationError([{"type": "value_error", "loc": ("query", name), "msg": msg}])


def audit_filters(
    search: Annotated[str | None, Query(min_length=1, max_length=64, pattern=_TEXT, description="Execution id (prefix) or username (contains)")] = None,
    outcome: Annotated[Literal["success", "failure"] | None, Query()] = None,
    connection_name: Annotated[str | None, Query(min_length=1, max_length=64, pattern=_TEXT)] = None,
    actor_role: Annotated[Literal["Admin", "Support", "Analyst"] | None, Query()] = None,
    error_code: Annotated[str | None, Query(pattern=r"^[A-Z][A-Z0-9_]{2,39}$", description="Exact error code")] = None,
    start_date: Annotated[date | None, Query(description="First UTC day, inclusive (YYYY-MM-DD)")] = None,
    end_date: Annotated[date | None, Query(description="Last UTC day, inclusive (YYYY-MM-DD)")] = None,
) -> AuditFilters:
    for name, value in (("start_date", start_date), ("end_date", end_date)):
        if value is not None and not _MIN_DATE <= value <= _MAX_DATE:
            raise _invalid(name, "Date must be between 2000-01-01 and 2100-12-31.")
    if start_date and end_date and start_date > end_date:
        raise _invalid("start_date", "start_date must not be after end_date.")
    return AuditFilters(
        search=search.strip() or None if search else None,
        outcome=outcome,
        connection_name=connection_name,
        actor_role=actor_role,
        error_code=error_code,
        start_date=start_date,
        end_date=end_date,
    )


@router.get(
    "", response_model=AuditLogListResponse, summary="List audit records (newest first)",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def list_audit_logs(
    response: Response,
    filters: Annotated[AuditFilters, Depends(audit_filters)],
    page: PageNo = 1,
    page_size: PageSizeQ = DEFAULT_PAGE_SIZE,
    _user: CurrentUser = Depends(require_admin),
    reader: AuditLogReader = Depends(get_audit_reader),
) -> AuditLogListResponse:
    """Audit records of executed (and rejected) SQL Playground requests, newest first (ties broken by insertion
    order). **Admin only.** Read-only; every filter is optional and applied by the database."""
    _no_store(response)
    result = reader.list(filters, page, page_size)
    return AuditLogListResponse(
        items=[_entry(r) for r in result.items], total=result.total, page=result.page,
        page_size=result.page_size, total_pages=result.total_pages,
    )


# Fixed paths are declared BEFORE /{execution_id} so that they are never read as an execution id.
@router.get(
    "/stats", response_model=AuditStatsResponse, summary="Aggregate statistics of the audit records",
    responses={**_AUTH_ERRORS, **_INVALID},
)
def audit_stats(
    response: Response,
    filters: Annotated[AuditFilters, Depends(audit_filters)],
    _user: CurrentUser = Depends(require_admin),
    reader: AuditLogReader = Depends(get_audit_reader),
) -> AuditStatsResponse:
    """Totals calculated from the stored records that match the (optional) filters. **Admin only.**"""
    _no_store(response)
    stats = reader.stats(filters)
    return AuditStatsResponse(
        total_executions=stats.total_executions, successful_executions=stats.successful_executions,
        failed_executions=stats.failed_executions, total_masked_columns=stats.total_masked_columns,
        average_duration_ms=stats.average_duration_ms,
    )


@router.get(
    "/facets", response_model=AuditFacetsResponse, summary="Connections and error codes present in the audit log",
    responses=_AUTH_ERRORS,
)
def audit_facets(
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    reader: AuditLogReader = Depends(get_audit_reader),
) -> AuditFacetsResponse:
    """Distinct values for the filter drop-downs. **Admin only.**"""
    _no_store(response)
    connections, codes = reader.facets()
    return AuditFacetsResponse(connections=connections, error_codes=codes)


@router.get(
    "/{execution_id}", response_model=AuditLogEntry, summary="One audit record",
    responses={**_AUTH_ERRORS, **_NOT_FOUND},
)
def get_audit_log(
    execution_id: str,
    response: Response,
    _user: CurrentUser = Depends(require_admin),
    reader: AuditLogReader = Depends(get_audit_reader),
) -> AuditLogEntry:
    """The safe metadata of one execution. **Admin only.** An id that is not a well-formed execution id cannot
    exist and answers 404 without a database lookup."""
    _no_store(response)
    row = reader.get(execution_id) if _EXECUTION_ID.fullmatch(execution_id) else None
    if row is None:
        raise AuditRecordNotFound()
    return _entry(row)
