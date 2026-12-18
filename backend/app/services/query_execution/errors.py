"""Fixed, sanitised error categories for query execution (Phase 4B.4).

Every error carries one :class:`ExecutionErrorCode` and the fixed message of that category. Nothing from the SQL text,
a bound parameter, a result value, the metadata, a driver / SQLAlchemy / SQLGlot exception or a secret is ever put
into an error. Errors are built OUTSIDE ``except`` blocks and raised ``from None`` so that no underlying exception is
kept as ``__cause__`` / ``__context__`` (a traceback printed by a careless caller therefore cannot quote a value).

``execution_id`` is a random correlation identifier (also written to the log line of the failure); it identifies
nothing about the query.
"""

from __future__ import annotations

from enum import Enum

from app.core.errors import MaskxError


class ExecutionErrorCode(str, Enum):
    QUERY_PLAN_INVALID = "QUERY_PLAN_INVALID"
    QUERY_PLAN_INTEGRITY_FAILED = "QUERY_PLAN_INTEGRITY_FAILED"
    QUERY_CONNECTION_UNAVAILABLE = "QUERY_CONNECTION_UNAVAILABLE"
    QUERY_READ_ONLY_REQUIRED = "QUERY_READ_ONLY_REQUIRED"
    QUERY_PARAMETER_INVALID = "QUERY_PARAMETER_INVALID"
    QUERY_EXECUTION_DENIED = "QUERY_EXECUTION_DENIED"
    QUERY_EXECUTION_FAILED = "QUERY_EXECUTION_FAILED"
    QUERY_TIMEOUT = "QUERY_TIMEOUT"
    QUERY_RESULT_LIMIT_EXCEEDED = "QUERY_RESULT_LIMIT_EXCEEDED"
    QUERY_RESULT_SCHEMA_MISMATCH = "QUERY_RESULT_SCHEMA_MISMATCH"
    QUERY_MASKING_FAILED = "QUERY_MASKING_FAILED"
    QUERY_RESULT_SERIALIZATION_FAILED = "QUERY_RESULT_SERIALIZATION_FAILED"


# (message, HTTP-style status for a future API layer)
_CATALOGUE: dict[ExecutionErrorCode, tuple[str, int]] = {
    ExecutionErrorCode.QUERY_PLAN_INVALID: ("The query plan is not valid.", 400),
    ExecutionErrorCode.QUERY_PLAN_INTEGRITY_FAILED: ("The integrity of the query plan could not be verified.", 400),
    ExecutionErrorCode.QUERY_CONNECTION_UNAVAILABLE: ("The database connection is not available.", 503),
    ExecutionErrorCode.QUERY_READ_ONLY_REQUIRED: ("Read-only execution could not be guaranteed.", 503),
    ExecutionErrorCode.QUERY_PARAMETER_INVALID: ("The query parameters are not valid.", 400),
    ExecutionErrorCode.QUERY_EXECUTION_DENIED: ("The query may not be executed in this context.", 403),
    ExecutionErrorCode.QUERY_EXECUTION_FAILED: ("The query could not be executed.", 500),
    ExecutionErrorCode.QUERY_TIMEOUT: ("The query exceeded the time limit.", 504),
    ExecutionErrorCode.QUERY_RESULT_LIMIT_EXCEEDED: ("The query result exceeds the allowed size.", 413),
    ExecutionErrorCode.QUERY_RESULT_SCHEMA_MISMATCH: ("The query result does not match the approved plan.", 500),
    ExecutionErrorCode.QUERY_MASKING_FAILED: ("The query result could not be masked.", 500),
    ExecutionErrorCode.QUERY_RESULT_SERIALIZATION_FAILED: ("The query result could not be prepared safely.", 500),
}


class QueryExecutionError(MaskxError):
    """Base: ``error_code`` is the stable category, the message the fixed text of that category."""

    def __init__(self, error_code: ExecutionErrorCode, execution_id: str | None = None) -> None:
        message, status = _CATALOGUE[error_code]
        super().__init__(message)
        self.error_code = error_code
        self.status_code = status
        self.code = error_code.value.lower()
        self.execution_id = execution_id

    def __repr__(self) -> str:
        return f"QueryExecutionError({self.error_code.value})"


def fail(code: ExecutionErrorCode, execution_id: str | None = None) -> QueryExecutionError:
    """Build (do not raise) a fixed error; callers ``raise fail(...) from None`` outside any ``except`` block."""
    return QueryExecutionError(code, execution_id)
