"""Domain vocabulary of the masking-policy engine (Phase 4A).

Frozen value objects only - standard library imports, no database, no clock, no randomness, no risk input.
Nothing in here can hold a sampled data value: a column is identified by its *coordinates* (connection, schema,
table, column) plus the scanner's detected type and classification labels.

Rules about the shape of a rule (``PolicyRule.violations``) live here so the persistence layer, the API service and
the evaluator all agree on them. ``violations`` reports and never raises, because the evaluator must treat a
malformed rule as "deny", not crash.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from types import MappingProxyType
from typing import Any, Mapping

WILDCARD_ROLE = "*"
MIN_PRIORITY = 0
MAX_PRIORITY = 1000
DEFAULT_PRIORITY = 100
MIN_ALLOW_JUSTIFICATION_LENGTH = 10  # also enforced by a CHECK constraint in the metadata schema (Phase 4A.3)

ROLE_FORMAT = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
# Applies to *detected_type* values (scanner DetectedType members are UPPER_SNAKE_CASE).
DETECTED_TYPE_FORMAT = re.compile(r"^[A-Z][A-Z0-9_]{0,39}$")

# Mirrors ``app.services.scanner.types.Classification``; a unit test keeps the two in step. They are repeated here so
# this module stays free of any import outside the standard library.
CLASSIFICATIONS: tuple[str, ...] = (
    "PII_HIGH",
    "FINANCIAL_CONFIDENTIAL",
    "REVIEW_REQUIRED",
    "NON_SENSITIVE",
)
NON_SENSITIVE = "NON_SENSITIVE"
SENSITIVE_CLASSIFICATIONS: frozenset[str] = frozenset(c for c in CLASSIFICATIONS if c != NON_SENSITIVE)


class Decision(str, Enum):
    ALLOW = "ALLOW"
    MASK = "MASK"
    DENY = "DENY"

    @property
    def severity(self) -> int:
        """How restrictive the decision is: ``DENY`` 2 > ``MASK`` 1 > ``ALLOW`` 0."""
        return _SEVERITY[self]


_SEVERITY = {Decision.ALLOW: 0, Decision.MASK: 1, Decision.DENY: 2}


class LocationTier(IntEnum):
    """How narrowly a rule is scoped by location. A larger value is more specific."""

    GLOBAL = 0
    CONNECTION = 1
    SCHEMA = 2
    TABLE = 3
    COLUMN = 4


class DecisionSource(str, Enum):
    """Where a decision came from."""

    POLICY = "POLICY"  # an explicit, active policy matched
    DEFAULT = "DEFAULT"  # no policy matched: the fail-closed / non-sensitive default applied
    ERROR = "ERROR"  # something was malformed or unavailable: fail closed


class ReasonCode(str, Enum):
    POLICY_MATCH = "POLICY_MATCH"
    NO_POLICY_DENY = "NO_POLICY_DENY"
    UNCLASSIFIED_DENY = "UNCLASSIFIED_DENY"
    CLASSIFICATION_UNAVAILABLE_DENY = "CLASSIFICATION_UNAVAILABLE_DENY"
    CLASSIFICATION_UNKNOWN_DENY = "CLASSIFICATION_UNKNOWN_DENY"
    NON_SENSITIVE_DEFAULT_ALLOW = "NON_SENSITIVE_DEFAULT_ALLOW"
    EVALUATION_ERROR_DENY = "EVALUATION_ERROR_DENY"


# Fixed, value-free descriptions of every way a rule can be malformed (never echo user input).
V_NAME = "The policy name is empty."
V_ROLE = "The role is not a valid role name or '*'."
V_DECISION = "The decision must be ALLOW, MASK or DENY."
V_STRATEGY_REQUIRED = "A MASK policy requires a masking strategy."
V_STRATEGY_FORBIDDEN = "Only a MASK policy may carry a masking strategy."
V_ALLOW_WILDCARD = "An ALLOW policy must name an exact role; '*' is not permitted."
V_ALLOW_JUSTIFICATION = "An ALLOW policy requires a justification of at least 10 characters."
V_ALLOW_CONNECTION = "An ALLOW policy must be scoped to a connection."
V_SCOPE_HIERARCHY = "The scope is not hierarchical: a schema needs a connection, a table a schema, a column a table."
V_PRIORITY = "The priority must be an integer between 0 and 1000."
V_CLASSIFICATION = "The classification is not a recognised value."
V_DETECTED_TYPE = "The detected type is not a valid type name."


def _has_text(value: str | None) -> bool:
    return isinstance(value, str) and value.strip() != ""


@dataclass(frozen=True)
class PolicyRule:
    """One masking policy as the evaluator sees it. ``None`` in a scope field means "any"."""

    id: int
    name: str
    role: str  # an application role or WILDCARD_ROLE
    decision: Decision
    connection_name: str | None = None
    schema_name: str | None = None
    table_name: str | None = None
    column_name: str | None = None
    detected_type: str | None = None
    classification: str | None = None
    strategy: str | None = None
    strategy_params: Mapping[str, Any] = field(default_factory=dict, hash=False)
    priority: int = DEFAULT_PRIORITY
    justification: str | None = None
    is_active: bool = True
    version: int = 1

    def __post_init__(self) -> None:
        # Defensive copy so a caller can neither mutate the rule through its dict nor change the rule's identity.
        object.__setattr__(self, "strategy_params", MappingProxyType(dict(self.strategy_params or {})))

    @property
    def tier(self) -> LocationTier:
        """The most specific location level this rule names (hierarchy is enforced by ``violations``)."""
        if self.column_name is not None:
            return LocationTier.COLUMN
        if self.table_name is not None:
            return LocationTier.TABLE
        if self.schema_name is not None:
            return LocationTier.SCHEMA
        if self.connection_name is not None:
            return LocationTier.CONNECTION
        return LocationTier.GLOBAL

    @property
    def selector_count(self) -> int:
        """Number of type/classification selectors set (0-2)."""
        return (self.detected_type is not None) + (self.classification is not None)

    @property
    def has_exact_role(self) -> bool:
        return self.role != WILDCARD_ROLE

    def violations(self) -> tuple[str, ...]:
        """Fixed, value-free messages for every invariant this rule breaks (empty = well-formed)."""
        problems: list[str] = []
        if not _has_text(self.name):
            problems.append(V_NAME)
        if not isinstance(self.role, str) or not (self.role == WILDCARD_ROLE or ROLE_FORMAT.match(self.role)):
            problems.append(V_ROLE)
        if not isinstance(self.decision, Decision):
            problems.append(V_DECISION)
        else:
            if self.decision is Decision.MASK and not _has_text(self.strategy):
                problems.append(V_STRATEGY_REQUIRED)
            if self.decision is not Decision.MASK and self.strategy is not None:
                problems.append(V_STRATEGY_FORBIDDEN)
            if self.decision is Decision.ALLOW:
                if self.role == WILDCARD_ROLE:
                    problems.append(V_ALLOW_WILDCARD)
                if len((self.justification or "").strip()) < MIN_ALLOW_JUSTIFICATION_LENGTH:
                    problems.append(V_ALLOW_JUSTIFICATION)
                if not _has_text(self.connection_name):
                    problems.append(V_ALLOW_CONNECTION)
        if (
            (self.schema_name is not None and self.connection_name is None)
            or (self.table_name is not None and self.schema_name is None)
            or (self.column_name is not None and self.table_name is None)
        ):
            problems.append(V_SCOPE_HIERARCHY)
        if (
            not isinstance(self.priority, int)
            or isinstance(self.priority, bool)
            or not MIN_PRIORITY <= self.priority <= MAX_PRIORITY
        ):
            problems.append(V_PRIORITY)
        if self.classification is not None and self.classification not in CLASSIFICATIONS:
            problems.append(V_CLASSIFICATION)
        if self.detected_type is not None and not (
            isinstance(self.detected_type, str) and DETECTED_TYPE_FORMAT.match(self.detected_type)
        ):
            problems.append(V_DETECTED_TYPE)
        return tuple(problems)


@dataclass(frozen=True)
class ColumnContext:
    """Identifies a column and carries the scanner's labels for it - never a value.

    ``detected_type`` / ``classification`` are ``None`` when the column has no active scan tag (or the lookup could
    not be completed); the evaluator treats that as unclassified and fails closed.
    """

    connection_name: str
    schema_name: str
    table_name: str
    column_name: str
    detected_type: str | None = None
    classification: str | None = None


@dataclass(frozen=True)
class PolicyDecision:
    """The outcome of evaluating one (role, column) pair."""

    decision: Decision
    source: DecisionSource
    reason_code: ReasonCode
    strategy: str | None = None
    strategy_params: Mapping[str, Any] = field(default_factory=dict, hash=False)
    policy_id: int | None = None
    policy_version: int | None = None
    candidate_count: int = 0
    ambiguous: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "strategy_params", MappingProxyType(dict(self.strategy_params or {})))


@dataclass(frozen=True)
class Candidate:
    """One applicable rule with the ranking keys the evaluator used (for explain output)."""

    policy_id: int
    policy_version: int
    tier: LocationTier
    selector_count: int
    exact_role: bool
    decision: Decision
    priority: int
    protection_rank: int


@dataclass(frozen=True)
class Explanation:
    """A decision plus the ranked candidates behind it (best first). Carries no data values."""

    decision: PolicyDecision
    candidates: tuple[Candidate, ...] = ()
