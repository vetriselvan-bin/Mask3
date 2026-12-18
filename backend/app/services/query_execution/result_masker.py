"""The result masker (Phase 4B.4): the one place where raw database values become response values.

For every cell the rule is the plan's, applied BY POSITION::

    output i  decision ALLOW -> the value itself, but only if it is a safe, serialisable scalar (or a JSON structure)
    output i  decision MASK  -> ``outputs[i].plan.apply(value)`` - the exact ``MaskingPlan`` the Phase 4B.3 planner
                                attached to that position (for a derived output over a masked column: the FULL_MASK plan)

Nothing is inferred from names, nothing comes from the client and no strategy of another column is ever used.

All-or-nothing: the whole buffer is processed into a NEW structure; the first problem (wrong width, a missing / invalid
plan, an unsupported or non-finite value, a transformation error, an engine answer that is not text, an exceeded budget,
a value that could not be serialised) discards everything and raises a fixed ``QueryExecutionError``. There is no
skipping, no "mask what we can", no raw fallback, and the exception never carries a value.

Value types
    raw outputs   None, str, bool, int, finite float, finite Decimal, date, datetime, time, and JSON-like dict / list
                  (frozen). ``bytes`` / ``memoryview`` and any other object are refused (no binary data leaves this layer).
    masked outputs str, int, finite float, finite Decimal (the engine's own rule) and - converted to ISO text first, an
                  explicit, lossless step that exists only here - date / datetime / time. bool, bytes and containers are
                  refused (masking something the engine cannot read would risk passing it through).
"""

from __future__ import annotations

import json
import logging
import math
from datetime import date, datetime, time
from decimal import Decimal
from typing import Any, Callable

from app.services.masking.engine import MaskingPlan, MaskResult
from app.services.masking.errors import MaskingError
from app.services.policy.types import SENSITIVE_CLASSIFICATIONS, Decision
from app.services.query_execution.errors import ExecutionErrorCode as C
from app.services.query_execution.errors import fail
from app.services.query_execution.executor import estimate_size
from app.services.query_execution.trust import check_plan
from app.services.query_execution.types import (
    ColumnMeta,
    ExecutionLimits,
    QueryResult,
    RawResultSet,
    freeze_json,
    to_jsonable,
)
from app.services.sqlanalysis.types import MaskingExecutionPlan

logger = logging.getLogger("maskx.query_execution")
MAX_TEXT = 1_000_000  # characters in one raw text cell


class _Abort(Exception):
    def __init__(self, code: C) -> None:
        super().__init__(code.value)
        self.code = code


def _raw_value(value: Any) -> Any:
    """A raw value that is explicitly permitted by the plan: returned as is when it is a safe scalar."""
    kind = type(value)
    if value is None or kind in (bool, int):
        return value
    if kind is str:
        if len(value) > MAX_TEXT:
            raise _Abort(C.QUERY_RESULT_LIMIT_EXCEEDED)
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate would break serialisation later
            raise _Abort(C.QUERY_RESULT_SERIALIZATION_FAILED) from None
        return value
    if kind is float:
        if not math.isfinite(value):
            raise _Abort(C.QUERY_RESULT_SERIALIZATION_FAILED)
        return value
    if kind is Decimal:
        if not value.is_finite():
            raise _Abort(C.QUERY_RESULT_SERIALIZATION_FAILED)
        return value
    if kind in (date, datetime, time):
        return value
    if kind in (dict, list):
        try:
            frozen = freeze_json(value)
            json.dumps(to_jsonable(frozen), allow_nan=False)
        except Exception:  # noqa: BLE001
            raise _Abort(C.QUERY_RESULT_SERIALIZATION_FAILED) from None
        return frozen
    raise _Abort(C.QUERY_RESULT_SERIALIZATION_FAILED)  # bytes, memoryview, UUID, arbitrary objects, subclasses ...


def _masked_value(plan: MaskingPlan, value: Any) -> Any:
    kind = type(value)
    if kind in (date, datetime, time):
        value = value.isoformat()  # lossless text form; the plan then masks it like any text
    elif kind in (bool, bytes, bytearray, memoryview, dict, list, tuple):
        raise _Abort(C.QUERY_MASKING_FAILED)
    try:
        result = plan.apply(value)
    except MaskingError:
        raise _Abort(C.QUERY_MASKING_FAILED) from None
    except Exception:  # noqa: BLE001
        raise _Abort(C.QUERY_MASKING_FAILED) from None
    if type(result) is not MaskResult or (result.value is not None and type(result.value) is not str):
        raise _Abort(C.QUERY_MASKING_FAILED)  # the engine must answer with text (or NULL), never anything else
    out = result.value
    if out is not None:
        try:
            out.encode("utf-8")
        except UnicodeEncodeError:
            raise _Abort(C.QUERY_RESULT_SERIALIZATION_FAILED) from None
    return out


class ResultMasker:
    """Stateless apart from its limits; safe to share."""

    __slots__ = ("_limits",)

    def __init__(self, limits: ExecutionLimits | None = None) -> None:
        object.__setattr__(self, "_limits", limits or ExecutionLimits())

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("ResultMasker is immutable")

    def __repr__(self) -> str:
        return "ResultMasker()"

    def mask(
        self, plan: Any, raw: Any, *, connection_name: str, execution_id: str, duration_ms: Callable[[], int]
    ) -> QueryResult:
        """The processed result, or a fixed ``QueryExecutionError``. ``raw`` is consumed in every case."""
        code: C | None = None
        result: QueryResult | None = None
        try:
            result = self._mask(plan, raw, connection_name, execution_id, duration_ms)
        except _Abort as abort:
            code = abort.code
        except Exception:  # noqa: BLE001 - nothing may escape with a value in it
            code = C.QUERY_MASKING_FAILED
        finally:
            if type(raw) is RawResultSet:
                raw.discard()  # the buffer never outlives this call, success or not
        if code is not None or result is None:
            logger.warning(
                "Result masking refused: code=%s connection=%s execution_id=%s",
                (code or C.QUERY_MASKING_FAILED).value, connection_name, execution_id,
            )
            raise fail(code or C.QUERY_MASKING_FAILED, execution_id)
        return result

    # ------------------------------------------------------------------------------------------------------------
    def _mask(self, plan: Any, raw: Any, connection_name: str, execution_id: str, duration_ms: Callable[[], int]) -> QueryResult:
        limits = self._limits
        if type(raw) is not RawResultSet or raw.consumed:
            raise _Abort(C.QUERY_RESULT_SCHEMA_MISMATCH)
        problem = check_plan(plan, max_columns=limits.max_columns)
        if problem is not None:
            raise _Abort(problem)
        plan_: MaskingExecutionPlan = plan
        if raw.plan_fingerprint != plan_.fingerprint:  # these rows were fetched for a different plan
            raise _Abort(C.QUERY_PLAN_INTEGRITY_FAILED)
        outputs = plan_.outputs
        width = len(outputs)
        if raw.column_count != width:
            raise _Abort(C.QUERY_RESULT_SCHEMA_MISMATCH)
        # one transformation per position, built from the plan alone -----------------------------------------------
        transforms: list[Callable[[Any], Any]] = []
        for out in outputs:
            if out.decision is Decision.MASK:
                transforms.append(lambda v, p=out.plan: _masked_value(p, v))
            else:
                transforms.append(_raw_value)
        rows = raw.consume()
        masked_rows: list[tuple[Any, ...]] = []
        total = 0
        try:
            for row in rows:
                if type(row) is not tuple or len(row) != width:
                    raise _Abort(C.QUERY_RESULT_SCHEMA_MISMATCH)
                processed = tuple(transforms[i](row[i]) for i in range(width))
                size = sum(estimate_size(v) for v in processed)
                total += size
                if size > limits.max_row_bytes or total > limits.max_total_bytes:
                    raise _Abort(C.QUERY_RESULT_LIMIT_EXCEEDED)
                masked_rows.append(processed)
        finally:
            rows.clear()  # drop the raw rows as soon as they have been processed (or abandoned)
        columns = tuple(ColumnMeta(o.position, o.name, o.decision is Decision.MASK) for o in outputs)
        sensitive = [
            o for o in outputs if any(s.column.classification in SENSITIVE_CLASSIFICATIONS for s in o.sources)
        ]
        classes = tuple(sorted({
            s.column.classification for o in sensitive for s in o.sources
            if s.column.classification in SENSITIVE_CLASSIFICATIONS
        }))
        strategies = [
            getattr(o.plan, "strategy", None) for o in sensitive if o.decision is Decision.MASK
        ]  # the strategy that was ACTUALLY applied to the position (never the policy's intent)
        result = QueryResult(
            connection_name, execution_id, columns, tuple(masked_rows), duration_ms(),
            sensitive_count=len(sensitive),
            sensitive_raw_count=sum(o.decision is Decision.ALLOW for o in sensitive),
            sensitive_classes=classes,
            sensitive_full_mask_count=strategies.count("FULL_MASK"),
            sensitive_partial_mask_count=strategies.count("PARTIAL_MASK"),
            sensitive_email_mask_count=strategies.count("EMAIL_MASK"),
        )
        masked_rows.clear()
        try:  # prove NOW, while the failure can still discard everything, that the response serialises
            json.dumps(result.to_dict(), allow_nan=False)
        except Exception:  # noqa: BLE001
            raise _Abort(C.QUERY_RESULT_SERIALIZATION_FAILED) from None
        return result
