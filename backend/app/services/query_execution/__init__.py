"""Secure query execution and result masking (Phase 4B.4).

Internal library: no route, no frontend, no scheduling, no cache, no export. ``RawResultSet`` (unmasked rows) is
deliberately not exported.
"""

from app.services.query_execution.errors import ExecutionErrorCode, QueryExecutionError
from app.services.query_execution.executor import QueryExecutor
from app.services.query_execution.result_masker import ResultMasker
from app.services.query_execution.service import QueryExecutionService, build_query_execution_service
from app.services.query_execution.trust import PlanIssuer, RegisteredConnectionResolver, TrustedConnection
from app.services.query_execution.types import ColumnMeta, ExecutionLimits, QueryResult

__all__ = [
    "ColumnMeta", "ExecutionErrorCode", "ExecutionLimits", "PlanIssuer", "QueryExecutionError", "QueryExecutionService",
    "QueryExecutor", "QueryResult", "RegisteredConnectionResolver", "ResultMasker", "TrustedConnection",
    "build_query_execution_service",
]
