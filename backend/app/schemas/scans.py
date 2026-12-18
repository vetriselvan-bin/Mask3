"""Request / response models of the PII scanner APIs (Phase 3).

There is deliberately NO field that could carry a sampled value, a credential, a connection string or a file path:
results contain column coordinates, labels, scores and aggregate, value-free reasons only.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.database import DatabaseType

ScanStatus = Literal["running", "completed", "failed"]
ClassificationName = Literal["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "NON_SENSITIVE", "REVIEW_REQUIRED"]
ConfidenceLevelName = Literal["HIGH", "MEDIUM", "LOW"]


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True)


class ScanStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # no SQL, URL, path or any other field is accepted

    sample_size: int | None = Field(default=None, ge=1, le=500, description="Rows sampled per table (default 100)")
    schema_name: str | None = Field(
        default=None, min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f]+$", description="Schema to scan"
    )


class ScanRunResponse(_Response):
    scan_id: str
    connection_name: str
    database_type: DatabaseType
    schema_name: str
    status: ScanStatus
    started_by: str | None = None
    sample_size: int
    started_at: datetime
    completed_at: datetime | None = None
    tables_total: int | None = None
    tables_scanned: int
    columns_scanned: int
    sensitive_columns_found: int
    high_confidence_count: int
    medium_confidence_count: int
    low_confidence_count: int
    review_required_count: int
    error_summary: str | None = None


class ScanListResponse(_Response):
    items: list[ScanRunResponse]
    total: int
    page: int
    page_size: int


class ColumnTagResponse(_Response):
    id: int
    connection_name: str
    database_type: str
    schema_name: str
    table_name: str
    column_name: str
    detected_type: str
    classification: ClassificationName
    confidence_score: int
    confidence_level: ConfidenceLevelName
    detection_reasons: list[str]
    scan_id: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class ColumnTagListResponse(_Response):
    items: list[ColumnTagResponse]
    total: int
    page: int
    page_size: int
