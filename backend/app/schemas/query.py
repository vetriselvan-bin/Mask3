"""Request / response models of the SQL Playground API (Phase 4B.5).

The request carries ONLY what the client is allowed to decide: which registered connection, the SQL text and the bound
parameter values. Everything else - identity, role, classification, policy, strategy, risk, limits, plans, database
URLs, schema metadata - is decided by the server, and any such field is rejected (``extra="forbid"``).

The response carries only the processed (masked) result of the Phase 4B.4 service. Both models are strict.
"""

from __future__ import annotations

import math
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_SQL_CHARS = 10_000
MAX_PARAMETERS = 50
MAX_PARAMETER_TEXT_CHARS = 1_000
CONNECTION_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
_PARAMETER_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_INT64 = 2**63

ParameterScalar = str | int | float | bool | None


def _check_scalar(value: Any) -> None:
    kind = type(value)  # exact types: no subclasses, containers, bytes or objects
    if value is None or kind is bool:
        return
    if kind is int:
        if not -_INT64 <= value < _INT64:
            raise ValueError("Parameter numbers must fit in 64 bits.")
        return
    if kind is float:
        if not math.isfinite(value):
            raise ValueError("Parameter numbers must be finite.")
        return
    if kind is str:
        if len(value) > MAX_PARAMETER_TEXT_CHARS or "\x00" in value:
            raise ValueError("A parameter text is too long or contains an invalid character.")
        return
    raise ValueError("Parameters must be text, numbers, booleans or null.")


class QueryExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=False)

    connection_name: Annotated[str, Field(min_length=1, max_length=64, pattern=CONNECTION_NAME_PATTERN)]
    sql: Annotated[str, Field(min_length=1, max_length=MAX_SQL_CHARS)]
    parameters: dict[str, Any] | list[Any] | None = None

    @field_validator("sql")
    @classmethod
    def _sql_not_blank(cls, v: str) -> str:
        if v.strip() == "" or "\x00" in v:
            raise ValueError("The SQL text must not be empty.")
        return v

    @field_validator("parameters")
    @classmethod
    def _parameters_shape(cls, v: dict[str, Any] | list[Any] | None) -> dict[str, Any] | list[Any] | None:
        if v is None:
            return None
        if len(v) > MAX_PARAMETERS:
            raise ValueError("Too many parameters.")
        values = v.values() if isinstance(v, dict) else v
        if isinstance(v, dict):
            for key in v:
                if type(key) is not str or not _PARAMETER_NAME.match(key):
                    raise ValueError("Invalid parameter name.")
        for item in values:
            _check_scalar(item)
        return v


class ResultColumn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    position: int = Field(ge=0)
    name: str
    masked: bool


class QueryExecuteResponse(BaseModel):
    """Only fields of the processed ``QueryResult`` plus the same risk-floor metadata written to the audit row.
    ``rows`` contains already-masked (or explicitly permitted) values. No SQL, parameters, tokens or secrets."""

    model_config = ConfigDict(extra="forbid", strict=True)

    status: Literal["success"] = "success"
    execution_id: str = Field(min_length=16, max_length=16)
    connection_name: str
    columns: list[ResultColumn]
    rows: list[list[Any]]
    row_count: int = Field(ge=0)
    column_count: int = Field(ge=1)
    execution_time_ms: int = Field(ge=0)
    masked_column_count: int = Field(ge=0)
    masked_column_positions: list[int]
    # Same codes persisted on ``query_audit_log`` for this execution (Phase 4B.2 / 4C.3).
    risk_floor: Literal["ALLOW", "MASK", "DENY"] | None = None
    risk_reason_code: Annotated[str, Field(min_length=1, max_length=40)] | None = None
