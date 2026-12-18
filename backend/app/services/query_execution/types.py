"""Immutable models of query execution (Phase 4B.4).

* ``ExecutionLimits``  - the bounded-buffer configuration (rows, columns, cells, bytes, time)
* ``RawResultSet``     - INTERNAL: fetched, still UNMASKED rows. It cannot be iterated, pickled, copied, serialised or
                         printed; the only way out is ``consume()``, which the result masker calls.
* ``ColumnMeta`` / ``QueryResult`` - the ONLY object that leaves the layer: fully processed values only.

A ``QueryResult`` holds output names, positions, masked flags and transformed values - never SQL text, parameter
values, raw values of masked columns, connection details or secrets. Its ``repr`` shows counts only.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import date, datetime, time
from decimal import Decimal
from types import MappingProxyType
from typing import Any


# ---------------------------------------------------------------------------------------------------------------
# limits
# ---------------------------------------------------------------------------------------------------------------
_CEILINGS = {  # absolute maxima that no configuration can exceed
    "max_rows": 10_000,
    "max_columns": 500,
    "max_cells": 500_000,
    "max_row_bytes": 4 * 1024 * 1024,
    "max_total_bytes": 64 * 1024 * 1024,
    "fetch_batch_size": 1_000,
}
MAX_TIMEOUT_SECONDS = 60.0


@dataclass(frozen=True)
class ExecutionLimits:
    """Every limit is checked while rows are fetched; exceeding one discards the WHOLE result (there is no truncation)."""

    max_rows: int = 1_000
    max_columns: int = 100
    max_cells: int = 50_000
    max_row_bytes: int = 256 * 1024  # estimated size of one row (values only)
    max_total_bytes: int = 4 * 1024 * 1024  # estimated size of all rows, raw and again after masking
    timeout_seconds: float = 10.0
    fetch_batch_size: int = 200

    def __post_init__(self) -> None:
        for name, ceiling in _CEILINGS.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ValueError(f"{name} must be an integer between 1 and {ceiling}.")
        t = self.timeout_seconds
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t) or not 0 < t <= MAX_TIMEOUT_SECONDS:
            raise ValueError(f"timeout_seconds must be between 0 and {MAX_TIMEOUT_SECONDS}.")


# ---------------------------------------------------------------------------------------------------------------
# raw (unmasked) buffer - internal
# ---------------------------------------------------------------------------------------------------------------
class RawResultSet:
    """Unmasked rows exactly as the driver returned them. INTERNAL to this package: the executor produces it, the
    result masker consumes it. Deliberately inert - no ``__iter__`` / ``__len__`` / ``__getitem__``, no ``__dict__``,
    a hidden ``repr`` and no pickling / copying - so that it cannot be serialised or returned by accident."""

    __slots__ = ("_rows", "_columns", "_consumed", "execution_id", "plan_fingerprint")

    def __init__(self, rows: list[tuple[Any, ...]], column_count: int, execution_id: str, plan_fingerprint: str) -> None:
        object.__setattr__(self, "_rows", rows)
        object.__setattr__(self, "_columns", column_count)
        object.__setattr__(self, "_consumed", False)
        object.__setattr__(self, "execution_id", execution_id)
        object.__setattr__(self, "plan_fingerprint", plan_fingerprint)  # the plan these rows were fetched for

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("RawResultSet is immutable")

    @property
    def column_count(self) -> int:
        return self._columns

    @property
    def row_count(self) -> int:
        return len(self._rows)

    @property
    def consumed(self) -> bool:
        return self._consumed

    def consume(self) -> list[tuple[Any, ...]]:
        """Hand the rows to the caller exactly once; this object keeps no reference afterwards."""
        if self._consumed:
            raise RuntimeError("already consumed")
        rows = self._rows
        object.__setattr__(self, "_rows", [])
        object.__setattr__(self, "_consumed", True)
        return rows

    def discard(self) -> None:
        """Drop the buffered rows (failure paths)."""
        try:
            self._rows.clear()
        finally:
            object.__setattr__(self, "_consumed", True)

    def __repr__(self) -> str:
        return f"RawResultSet(rows={len(self._rows)}, columns={self._columns}, values=<hidden>)"

    __str__ = __repr__

    def __reduce_ex__(self, protocol):  # noqa: D401 - pickle / copy
        raise TypeError("a raw result set cannot be serialised or copied")

    def __copy__(self):
        raise TypeError("a raw result set cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("a raw result set cannot be copied")


# ---------------------------------------------------------------------------------------------------------------
# safe response models
# ---------------------------------------------------------------------------------------------------------------
def to_jsonable(value: Any) -> Any:
    """The JSON form of a processed value. Raises ``TypeError`` / ``ValueError`` for anything not already safe."""
    kind = type(value)
    if value is None or kind in (str, bool, int):
        return value
    if kind is float:
        if not math.isfinite(value):
            raise ValueError("non-finite number")
        return value
    if kind is Decimal:
        if not value.is_finite():
            raise ValueError("non-finite number")
        return str(value)  # exact: JSON numbers would round
    if kind in (date, datetime, time):
        return value.isoformat()
    if kind is MappingProxyType:
        return {k: to_jsonable(v) for k, v in value.items()}
    if kind is tuple:
        return [to_jsonable(v) for v in value]
    raise TypeError("unsupported value")


@dataclass(frozen=True)
class ColumnMeta:
    position: int
    name: str
    masked: bool


@dataclass(frozen=True)
class QueryResult:
    """The fully processed result of one query. Rows are tuples of already-masked / explicitly-permitted raw values,
    in database order, aligned with ``columns``."""

    connection_name: str
    execution_id: str
    columns: tuple[ColumnMeta, ...]
    rows: tuple[tuple[Any, ...], ...] = field(repr=False)
    duration_ms: int
    # Risk-event facts (Phase 4C.1), taken from the trusted execution plan's column classifications. Counters and fixed
    # classification labels only; they never reach ``to_dict`` / the API response and change no value.
    sensitive_count: int = 0  # outputs derived from at least one sensitive column
    sensitive_raw_count: int = 0  # ... of which are returned UNMASKED (decision ALLOW)
    sensitive_classes: tuple[str, ...] = ()
    # Phase 4C.6.1: how the MASKED sensitive outputs were masked, by the strategy of the plan that was applied (a derived
    # output over a masked column carries the escalated FULL_MASK plan). Anything masked by another strategy (e.g.
    # HASH_MASK) is the remainder ``sensitive_count - sensitive_raw_count - full - partial - email``.
    sensitive_full_mask_count: int = 0
    sensitive_partial_mask_count: int = 0
    sensitive_email_mask_count: int = 0

    def __post_init__(self) -> None:
        if not self.columns or [c.position for c in self.columns] != list(range(len(self.columns))):
            raise ValueError("Column positions must be 0..n-1.")
        if type(self.rows) is not tuple or any(type(r) is not tuple or len(r) != len(self.columns) for r in self.rows):
            raise ValueError("Every row must match the columns.")

    @property
    def row_count(self) -> int:
        return len(self.rows)

    @property
    def column_count(self) -> int:
        return len(self.columns)

    @property
    def masked_positions(self) -> tuple[int, ...]:
        return tuple(c.position for c in self.columns if c.masked)

    @property
    def masked_count(self) -> int:
        return len(self.masked_positions)

    def to_dict(self) -> dict[str, Any]:
        """A JSON-ready dictionary (``json.dumps(..., allow_nan=False)`` cannot fail: every value was validated)."""
        return {
            "execution_id": self.execution_id,
            "connection": self.connection_name,
            "columns": [{"position": c.position, "name": c.name, "masked": c.masked} for c in self.columns],
            "rows": [[to_jsonable(v) for v in row] for row in self.rows],
            "row_count": self.row_count,
            "column_count": self.column_count,
            "masked_positions": list(self.masked_positions),
            "duration_ms": self.duration_ms,
        }

    def __repr__(self) -> str:
        return (f"QueryResult(connection={self.connection_name!r}, execution_id={self.execution_id!r}, "
                f"rows={self.row_count}, columns={self.column_count}, masked={self.masked_count}, values=<hidden>)")

    __str__ = __repr__


def freeze_json(value: Any, *, depth: int = 0, budget: list[int] | None = None) -> Any:
    """An immutable copy of a JSON-like value (dict / list of JSON scalars), or ``TypeError``/``ValueError``."""
    if budget is None:
        budget = [10_000]
    budget[0] -= 1
    if budget[0] < 0 or depth > 16:
        raise ValueError("too large")
    kind = type(value)
    if value is None or kind in (str, bool, int):
        return value
    if kind is float:
        if not math.isfinite(value):
            raise ValueError("non-finite number")
        return value
    if kind is dict:
        out = {}
        for k, v in value.items():
            if type(k) is not str:
                raise TypeError("non-string key")
            out[k] = freeze_json(v, depth=depth + 1, budget=budget)
        return MappingProxyType(out)
    if kind is list:
        return tuple(freeze_json(v, depth=depth + 1, budget=budget) for v in value)
    raise TypeError("unsupported value")
