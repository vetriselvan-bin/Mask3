"""Response models for the metadata-only connection APIs (Phase 2E).

These models contain connection DESCRIPTORS, test outcomes and database STRUCTURE only. There is deliberately no
field that could carry a password, connection string, URL, file path, SQL text or row value.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.schemas.database import DatabaseType, TableSchema

TestErrorCategory = Literal["connection_failed", "safety_check_failed", "configuration_error", "internal_error"]


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True)


class KnownConnectionStatus(_Response):
    """Outcome of the most recent test performed by this server process (never inferred, never persisted)."""

    ok: bool
    tested_at: datetime
    response_time_ms: float
    error_category: TestErrorCategory | None = None


class ConnectionSummary(_Response):
    name: str
    display_name: str
    database_type: DatabaseType
    host: str | None = None
    port: int | None = None
    database_name: str
    is_active: bool
    status: KnownConnectionStatus | None = None  # None = "not tested since the server started"


class ConnectionListResponse(_Response):
    items: list[ConnectionSummary]
    total: int


class ConnectionTestResponse(_Response):
    name: str
    ok: bool
    database_type: DatabaseType | None = None
    database_name: str | None = None
    server_version: str | None = None
    read_only: bool | None = None
    error_category: TestErrorCategory | None = None
    message: str
    response_time_ms: float
    tested_at: datetime


class ConnectionSchemaResponse(_Response):
    connection: str
    database_name: str
    database_type: DatabaseType
    schema_name: str
    available_schemas: list[str]
    table_count: int
    truncated: bool = False
    tables: list[TableSchema]
