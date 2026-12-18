"""The query executor (Phase 4B.4): runs ONE verified plan on a verified read-only connection and buffers the raw rows.

It does exactly this and nothing else
    1. refuses anything that is not a genuine, issued, untampered ``MaskingExecutionPlan`` for this principal and this
       trusted connection (``trust.PlanIssuer.verify`` / ``trust.check_plan``);
    2. binds the caller's parameter VALUES to the plan's declared parameter SPECIFICATION (never interpolated);
    3. opens a connection through ``DatabaseConnector.read_only_execution`` (database-level read-only mode and time limit,
       verified; otherwise refusal);
    4. executes ``plan.sql`` - the exact text, never parsed, regenerated, wrapped or amended - and fetches the rows in
       small batches into a bounded buffer; the first exceeded limit (rows, columns, cells, row bytes, total bytes,
       time) discards everything;
    5. rolls back and closes the cursor and the connection on every path.

What comes back is a ``RawResultSet`` (unmasked, inert, internal). It is not a response: only ``ResultMasker`` turns it
into something that may leave the layer. Nothing is logged except fixed codes, the connection name, a duration and a
random correlation id - never SQL, parameter values or rows.
"""

from __future__ import annotations

import logging
import math
import re
import time
import uuid
from datetime import date, datetime, time as dtime
from decimal import Decimal
from types import MappingProxyType
from typing import Any, Callable, Mapping

from sqlalchemy import exc as sa_exc

from app.services.database import ConnectionFailedError, DatabaseConnectorError, ReadOnlyVerificationError
from app.services.query_execution.errors import ExecutionErrorCode as C
from app.services.query_execution.errors import fail
from app.services.query_execution.trust import PlanIssuer, TrustedConnection, check_plan, is_trusted
from app.services.query_execution.types import ExecutionLimits, RawResultSet
from app.services.sqlanalysis.types import MaskingExecutionPlan, ParameterStyle

logger = logging.getLogger("maskx.query_execution")
# SQLAlchemy echoes bound parameter VALUES when its engine logger is at INFO/DEBUG: keep it quiet (as app.core.logging does).
logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_PG_PLACEHOLDER = re.compile(r"%\(([A-Za-z_][A-Za-z0-9_]*)\)s|%s")
MAX_PARAMETER_TEXT = 100_000
_INT64 = 2**63


def new_execution_id() -> str:
    return uuid.uuid4().hex[:16]


class _Abort(Exception):
    """Internal control flow: carries ONLY an error category."""

    def __init__(self, code: C) -> None:
        super().__init__(code.value)
        self.code = code


# ---------------------------------------------------------------------------------------------------------------
# parameters
# ---------------------------------------------------------------------------------------------------------------
def _valid_value(value: Any, dialect: str) -> bool:
    kind = type(value)
    if value is None or kind is bool:
        return True
    if kind is int:
        return -_INT64 <= value < _INT64
    if kind is float:
        return math.isfinite(value)
    if kind is str:
        if len(value) > MAX_PARAMETER_TEXT or "\x00" in value:
            return False
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate
            return False
        return True
    if kind is Decimal:
        return dialect == "postgres" and value.is_finite()  # sqlite3 cannot bind Decimal
    return False  # bytes, dates, containers, subclasses, arbitrary objects: refused


def bind_parameters(plan: MaskingExecutionPlan, values: Any) -> tuple[Any, bool]:
    """``(driver_arguments, has_parameters)`` for ``values`` against the plan's declared specification, or raises
    ``_Abort(QUERY_PARAMETER_INVALID)``. Values are only ever checked and passed to the driver - never formatted."""
    spec = plan.parameters
    dialect = plan.dialect
    if spec.style is ParameterStyle.NONE:
        if values is None or (type(values) in (list, tuple, dict) and len(values) == 0):
            return None, False
        raise _Abort(C.QUERY_PARAMETER_INVALID)  # values for a query that declares none
    if spec.style is ParameterStyle.NAMED:
        if not isinstance(values, Mapping) or type(values) not in (dict,):
            raise _Abort(C.QUERY_PARAMETER_INVALID)  # positional values for a named query (or anything else)
        keys = list(values.keys())
        if any(type(k) is not str or not _NAME.match(k) for k in keys) or set(keys) != set(spec.names) or len(keys) != len(spec.names):
            raise _Abort(C.QUERY_PARAMETER_INVALID)  # malformed, missing or extra names
        if not all(_valid_value(v, dialect) for v in values.values()):
            raise _Abort(C.QUERY_PARAMETER_INVALID)
        return {k: values[k] for k in spec.names}, True
    # POSITIONAL
    if type(values) not in (list, tuple) or len(values) != spec.positional_count:
        raise _Abort(C.QUERY_PARAMETER_INVALID)  # named values for a positional query, wrong count, a string ...
    if not all(_valid_value(v, dialect) for v in values):
        raise _Abort(C.QUERY_PARAMETER_INVALID)
    return tuple(values), True


def _check_driver_convention(plan: MaskingExecutionPlan) -> None:
    """psycopg2 treats every ``%`` of a statement that has parameters as a format character. A plan whose text has any
    ``%`` that is not one of its declared placeholders cannot be bound safely, so it is refused (never rewritten)."""
    if plan.dialect != "postgres" or plan.parameters.style is ParameterStyle.NONE:
        return
    sql = plan.sql
    found = _PG_PLACEHOLDER.findall(sql)  # named: the captured name; positional: ""
    if "%" in _PG_PLACEHOLDER.sub("", sql):
        raise _Abort(C.QUERY_PARAMETER_INVALID)
    spec = plan.parameters
    if spec.style is ParameterStyle.POSITIONAL:
        ok = all(n == "" for n in found) and len(found) == spec.positional_count
    else:
        ok = all(n != "" for n in found) and set(found) == set(spec.names)
    if not ok:
        raise _Abort(C.QUERY_PARAMETER_INVALID)


# ---------------------------------------------------------------------------------------------------------------
# size accounting
# ---------------------------------------------------------------------------------------------------------------
def estimate_size(value: Any, *, _depth: int = 0) -> int:
    """A cheap upper-ish estimate of the memory a value represents (bytes). Unknown types count as large."""
    kind = type(value)
    if value is None or kind is bool:
        return 1
    if kind is int:
        return 8 + value.bit_length() // 8
    if kind is float:
        return 8
    if kind is str:
        return len(value)
    if kind in (bytes, bytearray, memoryview):
        return len(value)
    if kind is Decimal:
        return 32
    if kind in (date, datetime, dtime):
        return 32
    if kind in (list, tuple) and _depth < 8:
        return 16 + sum(estimate_size(v, _depth=_depth + 1) for v in value)
    if kind in (dict, MappingProxyType) and _depth < 8:
        return 16 + sum(estimate_size(k, _depth=_depth + 1) + estimate_size(v, _depth=_depth + 1) for k, v in value.items())
    return 1 << 20  # unrecognised: assume it is big (it will be refused later anyway)


def _timed_out(exc: BaseException, expired: bool) -> bool:
    if expired:
        return True
    orig = getattr(exc, "orig", None)
    return type(orig).__name__ == "QueryCanceled"  # PostgreSQL statement_timeout (class name only; never the text)


# ---------------------------------------------------------------------------------------------------------------
# executor
# ---------------------------------------------------------------------------------------------------------------
class QueryExecutor:
    """``issuer`` vouches for plans; ``limits`` bound the buffer; ``clock`` is injectable for tests."""

    __slots__ = ("_issuer", "_limits", "_clock")

    def __init__(
        self, issuer: PlanIssuer, *, limits: ExecutionLimits | None = None, clock: Callable[[], float] = time.monotonic
    ) -> None:
        object.__setattr__(self, "_issuer", issuer)
        object.__setattr__(self, "_limits", limits or ExecutionLimits())
        object.__setattr__(self, "_clock", clock)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("QueryExecutor is immutable")

    def __repr__(self) -> str:
        return "QueryExecutor()"

    @property
    def limits(self) -> ExecutionLimits:
        return self._limits

    # ------------------------------------------------------------------------------------------------------------
    def execute(
        self,
        plan: Any,
        *,
        principal: Any,
        connection: Any,
        parameters: Any = None,
        execution_id: str | None = None,
    ) -> RawResultSet:
        """Run ``plan`` and return the buffered RAW rows, or raise a fixed ``QueryExecutionError`` (no rows)."""
        eid = execution_id if type(execution_id) is str and execution_id else new_execution_id()
        started = self._clock()
        name = getattr(connection, "name", None) if is_trusted(connection) else None
        rows: list[tuple[Any, ...]] = []
        code: C | None = None
        columns = 0
        try:
            columns = self._run(plan, principal, connection, parameters, rows)
        except _Abort as abort:
            code = abort.code
        except Exception:  # noqa: BLE001 - never forward driver / SQLAlchemy text
            code = C.QUERY_EXECUTION_FAILED
        if code is not None:
            rows.clear()  # whatever was fetched is dropped
            logger.warning(
                "Query execution refused: code=%s connection=%s execution_id=%s duration_ms=%d",
                code.value, name, eid, int((self._clock() - started) * 1000),
            )
            raise fail(code, eid)
        return RawResultSet(rows, columns, eid, plan.fingerprint)

    # ------------------------------------------------------------------------------------------------------------
    def _run(self, plan: Any, principal: Any, connection: Any, parameters: Any, rows: list) -> int:
        limits = self._limits
        # 1. trust: the plan, the principal, the connection ---------------------------------------------------------
        problem = check_plan(plan, max_columns=limits.max_columns)
        if problem is not None:
            raise _Abort(problem)
        if not is_trusted(connection):
            raise _Abort(C.QUERY_EXECUTION_DENIED)
        problem = self._issuer.verify(plan, principal, connection.name)
        if problem is not None:
            raise _Abort(problem)
        if plan.dialect != connection.dialect:
            raise _Abort(C.QUERY_EXECUTION_DENIED)
        # 2. parameters ----------------------------------------------------------------------------------------------
        _check_driver_convention(plan)
        args, has_args = bind_parameters(plan, parameters)
        options: dict[str, Any] = {}
        if not has_args:
            options["no_parameters"] = True  # the text is handed to the driver as is (a literal % needs no escaping)
        if plan.dialect == "postgres":
            options.update(stream_results=True, max_row_buffer=limits.fetch_batch_size)  # server-side cursor: bounded memory
        # 3. verified read-only execution ----------------------------------------------------------------------------
        deadline = self._clock() + limits.timeout_seconds
        columns = len(plan.outputs)
        opened = False
        try:
            with connection.connector.read_only_execution(timeout_seconds=limits.timeout_seconds) as conn:
                opened = True
                result = None
                try:
                    if has_args:
                        result = conn.exec_driver_sql(plan.sql, args, execution_options=options or None)
                    else:
                        result = conn.exec_driver_sql(plan.sql, execution_options=options or None)
                    self._fetch(result, columns, deadline, rows)
                finally:
                    if result is not None:
                        try:
                            result.close()
                        except Exception:  # noqa: BLE001
                            pass
        except _Abort:
            raise
        except ReadOnlyVerificationError:
            raise _Abort(C.QUERY_READ_ONLY_REQUIRED) from None
        except DatabaseConnectorError:  # ConnectionFailedError, configuration errors ...
            raise _Abort(C.QUERY_CONNECTION_UNAVAILABLE) from None
        except Exception as exc:  # noqa: BLE001
            if not opened:
                raise _Abort(C.QUERY_CONNECTION_UNAVAILABLE) from None
            expired = self._clock() > deadline
            raise _Abort(C.QUERY_TIMEOUT if _timed_out(exc, expired) else C.QUERY_EXECUTION_FAILED) from None
        return columns

    def _fetch(self, result: Any, columns: int, deadline: float, rows: list) -> None:
        limits = self._limits
        if not result.returns_rows:
            raise _Abort(C.QUERY_RESULT_SCHEMA_MISMATCH)
        reported = len(result.keys())
        if reported != columns:  # validated BEFORE any row is read
            raise _Abort(C.QUERY_RESULT_SCHEMA_MISMATCH)
        if reported > limits.max_columns:
            raise _Abort(C.QUERY_RESULT_LIMIT_EXCEEDED)
        total = 0
        while True:
            if self._clock() > deadline:
                raise _Abort(C.QUERY_TIMEOUT)
            size = min(limits.fetch_batch_size, limits.max_rows - len(rows) + 1)  # never fetch past the limit by more than 1
            batch = result.fetchmany(size)
            if not batch:
                break
            for raw_row in batch:
                row = tuple(raw_row)
                if len(row) != columns:
                    raise _Abort(C.QUERY_RESULT_SCHEMA_MISMATCH)
                row_bytes = sum(estimate_size(v) for v in row)
                total += row_bytes
                rows.append(row)
                if (
                    len(rows) > limits.max_rows
                    or len(rows) * columns > limits.max_cells
                    or row_bytes > limits.max_row_bytes
                    or total > limits.max_total_bytes
                ):
                    raise _Abort(C.QUERY_RESULT_LIMIT_EXCEEDED)
            batch = None  # noqa: F841 - release the driver rows of this batch
