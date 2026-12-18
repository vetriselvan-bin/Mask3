"""Masking-policy engine (Phase 4A).

Phase 4A.1 provides the domain types, the strategy registry (definitions and parameter validation only - no masking
algorithm) and the API error types. The evaluator, persistence and API arrive in later 4A steps.

Only the pure modules are re-exported here, so importing the package never pulls in FastAPI or SQLAlchemy. The API
error classes live in ``app.services.policy.errors`` and are imported from there explicitly.
"""

from app.services.policy.strategies import (
    REGISTRY,
    STRATEGIES,
    STRATEGY_NAMES,
    RegistryFrozenError,
    StrategyDefinition,
    StrategyParamError,
    StrategyRegistry,
    validate_params,
)
from app.services.policy.types import (
    ColumnContext,
    Decision,
    DecisionSource,
    LocationTier,
    PolicyDecision,
    PolicyRule,
    ReasonCode,
)

__all__ = [
    "REGISTRY", "STRATEGIES", "STRATEGY_NAMES", "ColumnContext", "Decision", "DecisionSource", "LocationTier",
    "PolicyDecision", "PolicyRule", "ReasonCode", "RegistryFrozenError", "StrategyDefinition",
    "StrategyParamError", "StrategyRegistry", "validate_params",
]
