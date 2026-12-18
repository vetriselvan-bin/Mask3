"""Immutable domain models of the SQL analysis layer (Phase 4B.3).

None of these models can hold a data value: they carry identifiers, labels (detected type / classification), decisions
and masking plans only. The SQL text (which may contain literals) is hidden from ``repr`` / ``str``; only a SHA-256
fingerprint is shown.

* ``ParsedQuery``            - a validated single SELECT (the AST) and its bound-parameter specification
* ``ResolvedTable``          - a real table of the connected database
* ``ResolvedColumn``         - a real column with the scanner's trusted labels
* ``ColumnLineage``          - the real columns one output column depends on, and how
* ``OutputColumn``           - one result column: position, name, lineage
* ``ReferencedColumn``       - a real column used only OUTSIDE the result (WHERE / JOIN / GROUP / HAVING / ORDER / subquery)
* ``QueryAnalysis``          - the complete, trusted lineage of a query (no policy decisions yet)
* ``OutputTransform``        - per output: ALLOW (raw) or MASK (a ``MaskingPlan``), with the decisions behind it
* ``MaskingExecutionPlan``   - the trusted plan: the analysed SQL, its parameters and one transform per output column
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from app.services.masking.engine import MaskingPlan
from app.services.policy.types import Decision


class ParameterStyle(str, Enum):
    NONE = "NONE"
    NAMED = "NAMED"  # :name
    POSITIONAL = "POSITIONAL"  # ?


class OutputKind(str, Enum):
    DIRECT = "DIRECT"  # a bare reference to one real column (through any number of aliases / CTEs / subqueries)
    DERIVED = "DERIVED"  # an expression over one or more real columns (function, CASE, aggregate, arithmetic, subquery ...)
    CONSTANT = "CONSTANT"  # depends on no real column (a literal, a parameter, COUNT(*))


class LineageStatus(str, Enum):
    COMPLETE = "COMPLETE"
    AMBIGUOUS = "AMBIGUOUS"
    INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True)
class QueryParameters:
    """Which bound parameters the SQL declares. Values are never part of the model - they are bound by the executor."""

    style: ParameterStyle = ParameterStyle.NONE
    names: tuple[str, ...] = ()  # NAMED: the distinct names, sorted
    positional_count: int = 0  # POSITIONAL: the number of ? markers


@dataclass(frozen=True)
class ParsedQuery:
    """A syntactically valid, allow-list-checked single SELECT. ``canonical_sql`` is the SQL regenerated from the
    validated AST (comments removed): the only text this layer vouches for. The AST must be treated as read-only."""

    dialect: str
    parameters: QueryParameters
    canonical_sql: str = field(repr=False)
    expression: Any = field(repr=False, compare=False)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", hashlib.sha256(self.canonical_sql.encode("utf-8")).hexdigest())

    def __str__(self) -> str:
        return f"ParsedQuery(dialect={self.dialect}, sha256={self.fingerprint[:12]})"

    __repr__ = __str__


@dataclass(frozen=True)
class ResolvedTable:
    connection_name: str
    schema_name: str
    table_name: str


@dataclass(frozen=True)
class ResolvedColumn:
    """A real column of the connected database. The labels are the scanner's active tag for it (``None``: untagged)."""

    connection_name: str
    schema_name: str
    table_name: str
    column_name: str
    ordinal_position: int
    normalized_type: str = "UNKNOWN"
    detected_type: str | None = None
    classification: str | None = None

    @property
    def table(self) -> ResolvedTable:
        return ResolvedTable(self.connection_name, self.schema_name, self.table_name)

    @property
    def sort_key(self) -> tuple[str, str, str, str]:
        return (self.connection_name, self.schema_name, self.table_name, self.column_name)


@dataclass(frozen=True)
class ColumnLineage:
    """The real columns an output depends on (sorted, de-duplicated). ``status`` is COMPLETE for every analysis that
    exists: an ambiguous or unresolved reference never produces a lineage, it fails the whole analysis."""

    kind: OutputKind
    sources: tuple[ResolvedColumn, ...]
    status: LineageStatus = LineageStatus.COMPLETE

    def __post_init__(self) -> None:
        if self.kind is OutputKind.DIRECT and len(self.sources) != 1:
            raise ValueError("A direct output has exactly one source column.")
        if self.kind is OutputKind.CONSTANT and self.sources:
            raise ValueError("A constant output has no source columns.")
        if self.kind is OutputKind.DERIVED and not self.sources:
            raise ValueError("A derived output has at least one source column.")


@dataclass(frozen=True)
class OutputColumn:
    position: int  # 0-based position in the result
    name: str  # the result-column name (display only; duplicates are possible - address columns by position)
    lineage: ColumnLineage


@dataclass(frozen=True)
class ReferencedColumn:
    column: ResolvedColumn
    clauses: tuple[str, ...]  # e.g. ("WHERE", "JOIN")


@dataclass(frozen=True)
class QueryAnalysis:
    """The complete lineage of a query. Contains no policy decision and no value."""

    query: ParsedQuery
    connection_name: str
    tables: tuple[ResolvedTable, ...]
    outputs: tuple[OutputColumn, ...]
    referenced: tuple[ReferencedColumn, ...]

    def __post_init__(self) -> None:
        if not self.outputs:
            raise ValueError("A query analysis has at least one output column.")
        if [o.position for o in self.outputs] != list(range(len(self.outputs))):
            raise ValueError("Output positions must be 0..n-1.")
        if any(o.lineage.status is not LineageStatus.COMPLETE for o in self.outputs):
            raise ValueError("Every output needs complete lineage.")

    @property
    def output_names_unique(self) -> bool:
        names = [o.name.casefold() for o in self.outputs]
        return len(set(names)) == len(names)

    @property
    def source_columns(self) -> tuple[ResolvedColumn, ...]:
        """Every real column the result or the query's predicates depend on, sorted and de-duplicated."""
        seen = {c for o in self.outputs for c in o.lineage.sources} | {r.column for r in self.referenced}
        return tuple(sorted(seen, key=lambda c: c.sort_key))


@dataclass(frozen=True)
class SourceDecision:
    """The policy outcome for one real column (labels only)."""

    column: ResolvedColumn
    decision: Decision
    reason: str  # the integration service's fixed ResolutionReason value
    policy_id: int | None = None
    strategy: str | None = None


@dataclass(frozen=True)
class OutputTransform:
    """What happens to one result column: raw (ALLOW) or masked by ``plan`` (MASK). Never DENY - a denial refuses the
    whole query before a plan exists."""

    position: int
    name: str
    kind: OutputKind
    decision: Decision
    plan: MaskingPlan | None
    sources: tuple[SourceDecision, ...] = ()
    escalated: bool = False  # a derived output masked more strictly than any single source's own strategy

    def __post_init__(self) -> None:
        if self.decision is Decision.DENY or not isinstance(self.decision, Decision):
            raise ValueError("A transform is ALLOW or MASK.")
        if (self.decision is Decision.MASK) != (self.plan is not None):
            raise ValueError("A masking plan exists exactly when the output is masked.")


_TOKEN = object()


@dataclass(frozen=True)
class MaskingExecutionPlan:
    """The trusted plan for a permitted query. Only ``planner.QueryMaskingPlanner`` creates it (a private token is
    required); consumers must execute ``sql`` (the analysed, canonical text) with the declared ``parameters`` and apply
    ``outputs[i].plan`` to result column ``i``. There is no wildcard left: every result column is explicit."""

    connection_name: str
    dialect: str
    sql: str = field(repr=False)
    fingerprint: str
    parameters: QueryParameters
    outputs: tuple[OutputTransform, ...]
    referenced: tuple[ReferencedColumn, ...] = ()
    _token: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _TOKEN:
            raise TypeError("A MaskingExecutionPlan can only be created by the query masking planner.")
        if not self.outputs or [o.position for o in self.outputs] != list(range(len(self.outputs))):
            raise ValueError("Output positions must be 0..n-1.")
        if hashlib.sha256(self.sql.encode("utf-8")).hexdigest() != self.fingerprint:
            raise ValueError("The plan's SQL does not match its fingerprint.")

    @property
    def masked_positions(self) -> tuple[int, ...]:
        return tuple(o.position for o in self.outputs if o.decision is Decision.MASK)

    def __str__(self) -> str:
        return (f"MaskingExecutionPlan(connection={self.connection_name!r}, outputs={len(self.outputs)}, "
                f"masked={len(self.masked_positions)}, sha256={self.fingerprint[:12]})")

    __repr__ = __str__
