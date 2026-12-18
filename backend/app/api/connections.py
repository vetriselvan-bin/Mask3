"""Metadata-only database APIs (Phase 2E).

Return connection descriptors, connectivity results and database STRUCTURE. Never row data: ``sample_rows`` is not
used here, no SQL is accepted, and no URL / host / path can be supplied by the client: a connection is chosen only
by its registered NAME and resolved through the Phase 2D factory (credentials come from Settings only).

Authorisation: listing needs any authenticated user; testing and schema inspection need the Admin role.
"""

from __future__ import annotations

import logging
import time
from pathlib import PurePosixPath
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import ConnectorResolver, get_connector_resolver, get_current_user, get_meta_db, require_admin
from app.core.security import CurrentUser
from app.models.meta import DbConnection
from app.schemas.connections import (
    ConnectionListResponse,
    ConnectionSchemaResponse,
    ConnectionSummary,
    ConnectionTestResponse,
    KnownConnectionStatus,
    TestErrorCategory,
)
from app.schemas.database import DatabaseType
from app.services.database import (
    ConnectionNotFoundError,
    ConnectorConfigurationError,
    DatabaseConnectorError,
    InvalidIdentifierError,
)
from app.services.database.status import get_status, record_status

logger = logging.getLogger("maskx.connections")

router = APIRouter(prefix="/connections", tags=["connections"])

MAX_TABLES_PER_RESPONSE = 500

ConnectionName = Annotated[
    str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", description="Registered connection name")
]
SchemaFilter = Annotated[
    str | None, Query(min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f]+$", description="Schema name")
]


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _database_name(row: DbConnection) -> str:
    if row.db_type == "sqlite":
        return PurePosixPath((row.sqlite_path or "").replace("\\", "/")).stem or "sqlite"  # file stem, never the path
    return row.database_name or ""


def _display_name(row: DbConnection) -> str:
    label = "SQLite" if row.db_type == "sqlite" else "PostgreSQL"
    return f"{_database_name(row).replace('_', ' ').title()} ({label})"


def _summary(row: DbConnection) -> ConnectionSummary:
    known = get_status(row.name)
    return ConnectionSummary(
        name=row.name,
        display_name=_display_name(row),
        database_type=DatabaseType(row.db_type),
        host=row.host if row.db_type == "postgresql" else None,
        port=row.port if row.db_type == "postgresql" else None,
        database_name=_database_name(row),
        is_active=row.is_active,
        status=None
        if known is None
        else KnownConnectionStatus(
            ok=known.ok,
            tested_at=known.tested_at,
            response_time_ms=known.response_time_ms,
            error_category=known.error_category,  # type: ignore[arg-type]
        ),
    )


@router.get("", response_model=ConnectionListResponse)
def list_connections(
    response: Response,
    _user: CurrentUser = Depends(get_current_user),
    session: Session = Depends(get_meta_db),
) -> ConnectionListResponse:
    """Registered ACTIVE connections (descriptors only)."""
    _no_store(response)
    rows = session.scalars(
        select(DbConnection).where(DbConnection.is_active.is_(True)).order_by(DbConnection.name)
    ).all()
    items = [_summary(r) for r in rows]
    return ConnectionListResponse(items=items, total=len(items))


@router.post("/{name}/test", response_model=ConnectionTestResponse)
def test_connection(
    name: ConnectionName,
    response: Response,
    user: CurrentUser = Depends(require_admin),
    session: Session = Depends(get_meta_db),
    resolve: ConnectorResolver = Depends(get_connector_resolver),
) -> ConnectionTestResponse:
    """Run the connector's read-only connectivity check. A failed check is a normal 200 result with ``ok=false``."""
    _no_store(response)
    started = time.perf_counter()
    category: TestErrorCategory | None = None
    message = "Connection successful (read-only verified)."
    result = None
    try:
        result = resolve(name, session).test_connection()
        if not result.ok:
            category = "connection_failed" if result.read_only is None else "safety_check_failed"
            message = result.error or "Connection check failed."
    except (ConnectionNotFoundError, InvalidIdentifierError):
        raise  # 404 / 400 with fixed messages
    except ConnectorConfigurationError as e:
        category, message = "configuration_error", e.message
    except DatabaseConnectorError as e:
        category, message = "connection_failed", e.message
    except Exception as e:  # never surface raw exceptions; the type name alone is logged
        logger.error("Unexpected %s while testing connection '%s'", type(e).__name__, name)
        category, message = "internal_error", "The connection test failed unexpectedly."

    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    ok = category is None
    status = record_status(name, ok, elapsed_ms, category)
    logger.info("Connection test '%s' by '%s': %s (%.1f ms)", name, user.username, "ok" if ok else category, elapsed_ms)
    return ConnectionTestResponse(
        name=name,
        ok=ok,
        database_type=result.database_type if result else None,
        database_name=result.database_name if result else None,
        server_version=result.server_version if (result and ok) else None,
        read_only=result.read_only if result else None,
        error_category=category,
        message=message,
        response_time_ms=elapsed_ms,
        tested_at=status.tested_at,
    )


@router.get("/{name}/schema", response_model=ConnectionSchemaResponse)
def get_connection_schema(
    name: ConnectionName,
    response: Response,
    schema: SchemaFilter = None,
    _user: CurrentUser = Depends(require_admin),
    session: Session = Depends(get_meta_db),
    resolve: ConnectorResolver = Depends(get_connector_resolver),
) -> ConnectionSchemaResponse:
    """Structure only: tables, columns, types, keys and indexes. No sample values, no row data, no SQL."""
    _no_store(response)
    connector = resolve(name, session)
    schema_name = schema if schema is not None else connector.default_schema
    available = connector.list_schemas()
    if schema_name not in available:
        raise InvalidIdentifierError("Unknown schema.")

    names = connector.list_tables(schema_name)
    truncated = len(names) > MAX_TABLES_PER_RESPONSE
    if truncated:
        tables = [connector.get_table_schema(n, schema_name) for n in names[:MAX_TABLES_PER_RESPONSE]]
    else:
        tables = connector.get_all_schemas(schema_name)
    return ConnectionSchemaResponse(
        connection=name,
        database_name=connector.database_name,
        database_type=connector.database_type,
        schema_name=schema_name,
        available_schemas=available,
        table_count=len(names),
        truncated=truncated,
        tables=tables,
    )
