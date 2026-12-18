"""Response models of the read-only Audit Logs API (Phase 4B.6).

Exactly the operational columns of ``query_audit_log`` - nothing else. The table has no column for SQL text, SQL
literals, parameter values, result values, credentials or exception text, so none of that can appear here; the response
models are strict (``extra="forbid"``) so that a column added to the table later is not exposed by accident.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AuditLogEntry(_Response):
    execution_id: str = Field(description="Correlation id returned to the caller of the query")
    request_id: str | None = Field(description="Id of the HTTP request (X-Request-ID)")
    occurred_at: str = Field(description="UTC timestamp, ISO-8601 with microseconds and a trailing Z")
    actor_id: int
    actor_username: str
    actor_role: Literal["Admin", "Support", "Analyst"]
    connection_name: str | None = Field(description="Registered connection (null when the request named an unknown one)")
    outcome: Literal["success", "failure"]
    error_code: str | None = Field(description="Fixed vocabulary code of a failure; null for a success")
    duration_ms: int
    row_count: int | None
    column_count: int | None
    masked_count: int | None
    risk_floor: Literal["ALLOW", "MASK", "DENY"] | None
    risk_reason_code: str | None


class AuditLogListResponse(_Response):
    items: list[AuditLogEntry]
    total: int = Field(description="Records matching the filters (not the size of the page)")
    page: int
    page_size: int
    total_pages: int


class AuditStatsResponse(_Response):
    """Aggregates over the records that match the same filters as the list (all records when none are given)."""

    total_executions: int
    successful_executions: int
    failed_executions: int
    total_masked_columns: int
    average_duration_ms: float | None = Field(description="null when there are no matching records")


class AuditFacetsResponse(_Response):
    """Values that actually occur in the audit log, for the filter drop-downs."""

    connections: list[str]
    error_codes: list[str]
