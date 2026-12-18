"""The risk scoring policy (Phase 4C.2): every number the scoring engine uses, in one frozen, versioned object.

The engine (``scoring.py``) contains NO weight, threshold, window or level boundary of its own - it only reads a
:class:`RiskScoringPolicy`. Today the single policy is the built-in :data:`DEFAULT_RISK_POLICY` (version
``risk-policy-v1``). Phase 4C.5 (Admin-managed risk policies) will supply other policies through a
:class:`RiskPolicyProvider`; the engine, the API and the stored/returned ``scoring_version`` do not change. A policy can
only be constructed in a valid shape (``__post_init__`` refuses anything else), so a bad configuration fails loudly
instead of producing a quietly wrong score.

Default policy ``risk-policy-v1``
    score = min(100, sum of the weights of the TRIGGERED signals); every signal counts AT MOST ONCE per window.

    ============================== ======= ==========================================================================
    signal                          weight  triggered when (inside the scoring window, for ONE actor)
    ============================== ======= ==========================================================================
    BULK_DATA_REQUEST                  +30  at least one persisted BULK_DATA_REQUEST event
    SENSITIVE_DATA_ACCESS              +25  at least one persisted SENSITIVE_DATA_ACCESS event
    REPEATED_QUERY_DENIED              +20  at least 3 denied EXECUTIONS within any 60-minute span
    UNUSUAL_ACCESS_PATTERN             +15  at least one persisted UNUSUAL_ACCESS_PATTERN event (none exist yet)
    UNUSUAL_ACCESS_TIME                +10  at least one persisted UNUSUAL_ACCESS_TIME event (none exist yet)
    ============================== ======= ==========================================================================

    The weights add up to exactly 100, so the cap is only a safety net. QUERY_SUCCESS is never a penalty.
    Levels: LOW 0-29, MEDIUM 30-59, HIGH 60-100. Scoring window: the trailing 24 hours.

The score is information only. Nothing in this module (or its callers in this phase) grants, widens or removes a
permission; a LOW score never bypasses RBAC or the masking policies.

Scoring semantics (Phase 4C.6.1, ``risk_policies.scoring_semantics``) decide what SENSITIVE_DATA_ACCESS means:

    1  legacy (every policy stored before 4C.6.1): any persisted SENSITIVE_DATA_ACCESS event triggers the signal.
    2  raw exposure: only an event whose evidence is RAW (raw, partially / e-mail / hash masked, mixed) triggers it;
       FULL_MASK-only access adds nothing; UNKNOWN evidence makes the signal NOT_EVALUATED (0 points) unless a valid RAW
       event exists as well. Every other signal, the window, the thresholds and the levels are identical.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from enum import Enum
from types import MappingProxyType
from typing import Mapping, Protocol


class RiskSignal(str, Enum):
    BULK_DATA_REQUEST = "BULK_DATA_REQUEST"
    SENSITIVE_DATA_ACCESS = "SENSITIVE_DATA_ACCESS"
    REPEATED_QUERY_DENIED = "REPEATED_QUERY_DENIED"
    UNUSUAL_ACCESS_PATTERN = "UNUSUAL_ACCESS_PATTERN"
    UNUSUAL_ACCESS_TIME = "UNUSUAL_ACCESS_TIME"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


# Signals that can only be judged against a per-user baseline. No baseline detection exists in this phase, so they are
# reported as NOT_EVALUATED unless a persisted event of that type is present as evidence.
BASELINE_SIGNALS: frozenset[RiskSignal] = frozenset({RiskSignal.UNUSUAL_ACCESS_PATTERN, RiskSignal.UNUSUAL_ACCESS_TIME})

MAX_SCORE = 100
_VERSION = re.compile(r"^[a-z][a-z0-9._-]{2,39}$")

SCORING_SEMANTICS_LEGACY = 1
SCORING_SEMANTICS_RAW_EXPOSURE = 2
SCORING_SEMANTICS = (SCORING_SEMANTICS_LEGACY, SCORING_SEMANTICS_RAW_EXPOSURE)


class InvalidRiskPolicyError(ValueError):
    """A policy was built with values outside the allowed shape (fixed text; carries no configuration value)."""

    def __init__(self) -> None:
        super().__init__("invalid risk scoring policy")


@dataclass(frozen=True)
class RiskScoringPolicy:
    version: str
    window: timedelta
    weights: Mapping[RiskSignal, int]
    denied_repeat_threshold: int  # denied EXECUTIONS needed ...
    denied_repeat_span: timedelta  # ... within any span of this length
    medium_min: int  # first score of the MEDIUM level
    high_min: int  # first score of the HIGH level
    evaluated_baseline_signals: frozenset[RiskSignal] = field(default_factory=frozenset)  # baseline detection available
    scoring_semantics: int = SCORING_SEMANTICS_LEGACY

    def __post_init__(self) -> None:
        ok = (
            type(self.version) is str and _VERSION.match(self.version) is not None
            and type(self.window) is timedelta and timedelta(hours=1) <= self.window <= timedelta(days=30)
            and set(self.weights) == set(RiskSignal)
            and all(type(w) is int and 0 <= w <= MAX_SCORE for w in self.weights.values())
            and type(self.denied_repeat_threshold) is int and 2 <= self.denied_repeat_threshold <= 1000  # 1 is never "repeated"
            and type(self.denied_repeat_span) is timedelta
            and timedelta(minutes=1) <= self.denied_repeat_span <= self.window
            and type(self.medium_min) is int and type(self.high_min) is int
            and 0 < self.medium_min < self.high_min <= MAX_SCORE
            and isinstance(self.evaluated_baseline_signals, frozenset)
            and self.evaluated_baseline_signals <= BASELINE_SIGNALS
            and type(self.scoring_semantics) is int and self.scoring_semantics in SCORING_SEMANTICS
        )
        if not ok:
            raise InvalidRiskPolicyError()
        object.__setattr__(self, "weights", MappingProxyType(dict(self.weights)))  # immutable copy

    def weight(self, signal: RiskSignal) -> int:
        return self.weights[signal]

    def level_for(self, score: int) -> RiskLevel:
        if type(score) is not int or not 0 <= score <= MAX_SCORE:
            raise ValueError("score out of range")
        if score >= self.high_min:
            return RiskLevel.HIGH
        if score >= self.medium_min:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    def __hash__(self) -> int:  # the mapping proxy is not hashable by itself
        return hash((
            self.version, self.window, tuple(sorted((k.value, v) for k, v in self.weights.items())), self.scoring_semantics,
        ))


DEFAULT_RISK_POLICY = RiskScoringPolicy(
    version="risk-policy-v1",
    window=timedelta(hours=24),
    weights={
        RiskSignal.BULK_DATA_REQUEST: 30,
        RiskSignal.SENSITIVE_DATA_ACCESS: 25,
        RiskSignal.REPEATED_QUERY_DENIED: 20,
        RiskSignal.UNUSUAL_ACCESS_PATTERN: 15,
        RiskSignal.UNUSUAL_ACCESS_TIME: 10,
    },
    denied_repeat_threshold=3,
    denied_repeat_span=timedelta(minutes=60),
    medium_min=30,
    high_min=60,
)


class RiskPolicyProvider(Protocol):
    """Seam for Phase 4C.5: anything that can hand the engine the policy currently in force."""

    def current(self) -> RiskScoringPolicy: ...


class StaticRiskPolicyProvider:
    """Always the same, built-in policy (the only provider in this phase)."""

    def __init__(self, policy: RiskScoringPolicy = DEFAULT_RISK_POLICY) -> None:
        self._policy = policy

    def current(self) -> RiskScoringPolicy:
        return self._policy

    def __repr__(self) -> str:
        return f"StaticRiskPolicyProvider(version={self._policy.version})"


__all__ = [
    "BASELINE_SIGNALS",
    "DEFAULT_RISK_POLICY",
    "InvalidRiskPolicyError",
    "MAX_SCORE",
    "RiskLevel",
    "RiskPolicyProvider",
    "RiskScoringPolicy",
    "RiskSignal",
    "SCORING_SEMANTICS",
    "SCORING_SEMANTICS_LEGACY",
    "SCORING_SEMANTICS_RAW_EXPOSURE",
    "StaticRiskPolicyProvider",
]
