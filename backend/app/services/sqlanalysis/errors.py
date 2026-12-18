"""Fixed, sanitised error categories for SQL analysis (Phase 4B.3).

Every error carries one :class:`QueryErrorCode` and the fixed message of that category. Nothing from the SQL text
(literals, identifiers), a bound parameter, the metadata, an exception raised by SQLGlot / a driver, or a secret is ever
put into an error: callers (and logs) can show ``str(error)`` as is. Errors are raised with ``from None`` and always
OUTSIDE ``except`` blocks, so no underlying exception is kept as ``__cause__`` / ``__context__``.

``QueryDeniedError`` additionally carries :class:`DeniedOutput` records (output position + a fixed reason label, never
a name or a value) so a trusted caller can audit *why* a query was refused without the user-facing text changing.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from app.core.errors import MaskxError


class QueryErrorCode(str, Enum):
    SQL_PARSE_ERROR = "SQL_PARSE_ERROR"
    SQL_STATEMENT_NOT_ALLOWED = "SQL_STATEMENT_NOT_ALLOWED"
    SQL_UNSUPPORTED_FEATURE = "SQL_UNSUPPORTED_FEATURE"
    SQL_UNKNOWN_TABLE = "SQL_UNKNOWN_TABLE"
    SQL_UNKNOWN_COLUMN = "SQL_UNKNOWN_COLUMN"
    SQL_AMBIGUOUS_COLUMN = "SQL_AMBIGUOUS_COLUMN"
    SQL_LINEAGE_INCOMPLETE = "SQL_LINEAGE_INCOMPLETE"
    SQL_METADATA_UNAVAILABLE = "SQL_METADATA_UNAVAILABLE"
    SQL_POLICY_DENIED = "SQL_POLICY_DENIED"
    SQL_MASKING_PLAN_FAILED = "SQL_MASKING_PLAN_FAILED"


# (message, HTTP-style status for a future API layer)
_CATALOGUE: dict[QueryErrorCode, tuple[str, int]] = {
    QueryErrorCode.SQL_PARSE_ERROR: ("The query could not be parsed.", 400),
    QueryErrorCode.SQL_STATEMENT_NOT_ALLOWED: ("Only a single read-only SELECT statement is allowed.", 400),
    QueryErrorCode.SQL_UNSUPPORTED_FEATURE: ("The query uses a feature that is not supported.", 400),
    QueryErrorCode.SQL_UNKNOWN_TABLE: ("The query refers to a table that is not available.", 400),
    QueryErrorCode.SQL_UNKNOWN_COLUMN: ("The query refers to a column that is not available.", 400),
    QueryErrorCode.SQL_AMBIGUOUS_COLUMN: ("The query refers to a name that is ambiguous.", 400),
    QueryErrorCode.SQL_LINEAGE_INCOMPLETE: ("The source of every result column could not be established.", 400),
    QueryErrorCode.SQL_METADATA_UNAVAILABLE: ("Schema metadata is temporarily unavailable.", 503),
    QueryErrorCode.SQL_POLICY_DENIED: ("The query is not permitted by the masking policies.", 403),
    QueryErrorCode.SQL_MASKING_PLAN_FAILED: ("A masking plan could not be built for the query.", 500),
}


class DeniedReason(str, Enum):
    """Why one output (or referenced column) refused the query. Fixed vocabulary; never a name or a value."""

    POLICY_DENY = "POLICY_DENY"  # an explicit / default / risk DENY from the policy integration service
    PREDICATE_NOT_ALLOWED = "PREDICATE_NOT_ALLOWED"  # strict mode: a masked column used outside the result
    PLAN_MISSING = "PLAN_MISSING"  # a MASK decision without a plan (never expected)
    RESOLUTION_INVALID = "RESOLUTION_INVALID"  # the policy service returned something unusable


@dataclass(frozen=True)
class DeniedOutput:
    """One reason a query was refused. ``position`` is the 0-based output position, or ``None`` for a column that is
    referenced only in a predicate / join / ordering. ``policy_reason`` is the integration service's fixed label."""

    position: int | None
    reason: DeniedReason
    policy_reason: str | None = None


class QueryAnalysisError(MaskxError):
    """Base class. ``error_code`` is the stable category; the message is the fixed text of that category."""

    def __init__(self, error_code: QueryErrorCode) -> None:
        message, status = _CATALOGUE[error_code]
        super().__init__(message)
        self.error_code = error_code
        self.status_code = status
        self.code = error_code.value.lower()

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.error_code.value})"


class QueryDeniedError(QueryAnalysisError):
    """The query is refused as a whole: at least one output (or referenced column) is denied or could not be planned."""

    def __init__(self, denied: tuple[DeniedOutput, ...] = (), error_code: QueryErrorCode = QueryErrorCode.SQL_POLICY_DENIED) -> None:
        super().__init__(error_code)
        self.denied = tuple(denied)


def fail(code: QueryErrorCode) -> QueryAnalysisError:
    """Build (do not raise) a fixed error; callers ``raise fail(...)`` outside of any ``except`` block."""
    return QueryAnalysisError(code)
