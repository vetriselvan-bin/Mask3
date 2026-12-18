"""PII scanner APIs (Phase 3).

* ``POST /api/scans/{connection_name}`` (Admin) starts a scan of a REGISTERED connection and answers ``202``; the
  scan runs as a background job and its progress is read from ``GET /api/scans/{scan_id}``.
* Reads: scan history / status need any authenticated user; column-level results (which reveal the database
  structure and where sensitive data lives) need the Admin role, like ``GET /api/connections/{name}/schema``.

No endpoint accepts SQL, a URL, a path or credentials, and none returns a sampled value.
"""

from __future__ import annotations

import json
import logging
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Path, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import ConnectorResolver, get_connector_resolver, get_current_user, get_meta_db, require_admin
from app.core.database import meta_session_factory
from app.core.security import CurrentUser
from app.models.meta import ColumnTag, DbConnection, ScanRun
from app.schemas.database import DatabaseType
from app.schemas.scans import (
    ClassificationName,
    ColumnTagListResponse,
    ColumnTagResponse,
    ConfidenceLevelName,
    ScanListResponse,
    ScanRunResponse,
    ScanStartRequest,
    ScanStatus,
)
from app.services.database import ConnectionNotFoundError, InvalidIdentifierError
from app.services.scanner import store
from app.services.scanner.service import run_scan_job
from app.services.scanner.types import DEFAULT_SAMPLE_SIZE, DetectedType

logger = logging.getLogger("maskx.scans")

router = APIRouter(tags=["scans"])

ConnectionName = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", description="Registered connection name")]
ScanId = Annotated[str, Path(pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")]
_NAME_QUERY = {"min_length": 1, "max_length": 128, "pattern": r"^[^\x00-\x1f\x7f]+$"}
ConnectionFilter = Annotated[str | None, Query(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
NameFilter = Annotated[str | None, Query(**_NAME_QUERY)]
DetectedTypeName = Annotated[
    str | None, Query(pattern="^(" + "|".join([t.value for t in DetectedType] + ["NONE"]) + ")$")
]
Page = Annotated[int, Query(ge=1, le=100_000)]
PageSize = Annotated[int, Query(ge=1, le=200)]


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _run_response(run: ScanRun) -> ScanRunResponse:
    return ScanRunResponse(
        scan_id=run.scan_id, connection_name=run.connection_name, database_type=DatabaseType(run.database_type),
        schema_name=run.schema_name, status=run.status, started_by=run.started_by,  # type: ignore[arg-type]
        sample_size=run.sample_size, started_at=run.started_at, completed_at=run.completed_at,
        tables_total=run.tables_total, tables_scanned=run.tables_scanned, columns_scanned=run.columns_scanned,
        sensitive_columns_found=run.sensitive_columns_found, high_confidence_count=run.high_confidence_count,
        medium_confidence_count=run.medium_confidence_count, low_confidence_count=run.low_confidence_count,
        review_required_count=run.review_required_count, error_summary=run.error_summary,
    )


def _tag_response(tag: ColumnTag, database_type: str) -> ColumnTagResponse:
    return ColumnTagResponse(
        id=tag.id, connection_name=tag.connection_name, database_type=database_type, schema_name=tag.schema_name,
        table_name=tag.table_name, column_name=tag.column_name, detected_type=tag.detected_type,
        classification=tag.classification,  # type: ignore[arg-type]
        confidence_score=tag.confidence_score, confidence_level=tag.confidence_level,  # type: ignore[arg-type]
        detection_reasons=json.loads(tag.detection_reasons), scan_id=tag.scan_id, is_active=tag.is_active,
        created_at=tag.created_at, updated_at=tag.updated_at,
    )


def _filters(
    connection: str | None, schema_name: str | None, table: str | None, detected_type: str | None,
    classification: str | None, confidence_level: str | None, min_score: int | None = None,
) -> store.TagFilters:
    return store.TagFilters(connection, schema_name, table, detected_type, classification, confidence_level, min_score)


def _session_factory():
    return meta_session_factory()


@router.post("/scans/{connection_name}", response_model=ScanRunResponse, status_code=202)
def start_scan(
    connection_name: ConnectionName,
    response: Response,
    background: BackgroundTasks,
    body: ScanStartRequest | None = None,
    user: CurrentUser = Depends(require_admin),
    session: Session = Depends(get_meta_db),
    resolve: ConnectorResolver = Depends(get_connector_resolver),
) -> ScanRunResponse:
    """Start a scan of a registered, active connection. Returns immediately with the new scan in state ``running``."""
    _no_store(response)
    body = body or ScanStartRequest()
    descriptor = session.scalar(
        select(DbConnection).where(DbConnection.name.collate("NOCASE") == connection_name)
    )
    if descriptor is None or not descriptor.is_active:
        raise ConnectionNotFoundError("Unknown connection.")
    connector = resolve(descriptor.name, session)

    schema_name = body.schema_name if body.schema_name is not None else connector.default_schema
    if schema_name not in connector.list_schemas():
        raise InvalidIdentifierError("Unknown schema.")
    sample_size = body.sample_size if body.sample_size is not None else DEFAULT_SAMPLE_SIZE

    run = store.create_scan_run(
        session, connection_name=descriptor.name, database_type=connector.database_type.value,
        schema_name=schema_name, sample_size=sample_size, started_by=user.username,
    )
    background.add_task(run_scan_job, run.scan_id, connector, schema_name, sample_size, _session_factory())
    logger.info("Scan %s of '%s' requested by '%s'.", run.scan_id, descriptor.name, user.username)
    return _run_response(run)


@router.get("/scans", response_model=ScanListResponse)
def list_scans(
    response: Response,
    connection: ConnectionFilter = None,
    status: Annotated[ScanStatus | None, Query()] = None,
    page: Page = 1,
    page_size: PageSize = 20,
    _user: CurrentUser = Depends(get_current_user),
    session: Session = Depends(get_meta_db),
) -> ScanListResponse:
    """Scan history, newest first (counts and status only)."""
    _no_store(response)
    rows, total = store.list_scans(session, connection_name=connection, status=status, page=page, page_size=page_size)
    return ScanListResponse(items=[_run_response(r) for r in rows], total=total, page=page, page_size=page_size)


@router.get("/scans/{scan_id}", response_model=ScanRunResponse)
def get_scan(
    scan_id: ScanId,
    response: Response,
    _user: CurrentUser = Depends(get_current_user),
    session: Session = Depends(get_meta_db),
) -> ScanRunResponse:
    _no_store(response)
    return _run_response(store.get_scan(session, scan_id.lower()))


@router.get("/scans/{scan_id}/results", response_model=ColumnTagListResponse)
def get_scan_results(
    scan_id: ScanId,
    response: Response,
    table: NameFilter = None,
    detected_type: DetectedTypeName = None,
    classification: Annotated[ClassificationName | None, Query()] = None,
    confidence_level: Annotated[ConfidenceLevelName | None, Query()] = None,
    page: Page = 1,
    page_size: PageSize = 50,
    _user: CurrentUser = Depends(require_admin),
    session: Session = Depends(get_meta_db),
) -> ColumnTagListResponse:
    """Per-column classifications produced by one scan (all columns, including NON_SENSITIVE)."""
    _no_store(response)
    rows, total = store.list_scan_results(
        session, scan_id.lower(), _filters(None, None, table, detected_type, classification, confidence_level),
        page=page, page_size=page_size,
    )
    return ColumnTagListResponse(
        items=[_tag_response(t, db) for t, db in rows], total=total, page=page, page_size=page_size
    )


@router.get("/sensitive-columns", response_model=ColumnTagListResponse)
def list_sensitive_columns(
    response: Response,
    connection: ConnectionFilter = None,
    schema_name: Annotated[str | None, Query(alias="schema", **_NAME_QUERY)] = None,
    table: NameFilter = None,
    detected_type: DetectedTypeName = None,
    classification: Annotated[ClassificationName | None, Query()] = None,
    confidence_level: Annotated[ConfidenceLevelName | None, Query()] = None,
    page: Page = 1,
    page_size: PageSize = 50,
    _user: CurrentUser = Depends(require_admin),
    session: Session = Depends(get_meta_db),
) -> ColumnTagListResponse:
    """The current (latest completed scan) classification of every column that is not NON_SENSITIVE."""
    _no_store(response)
    rows, total = store.list_active_sensitive(
        session, _filters(connection, schema_name, table, detected_type, classification, confidence_level),
        page=page, page_size=page_size,
    )
    return ColumnTagListResponse(
        items=[_tag_response(t, db) for t, db in rows], total=total, page=page, page_size=page_size
    )
