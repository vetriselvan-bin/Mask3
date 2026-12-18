"""Risk restriction (Phase 4A.2): the only sanctioned way for a later component to influence a policy decision.

``most_restrictive(policy_decision, floor)`` combines a policy decision with a **floor** - a minimum restriction some
later component (the risk engine, Phase 5+) wants applied. The floor can only *tighten*:

    DENY  >  MASK  >  ALLOW        (the result is never less restrictive than either input)

This module computes no risk score, reads no risk event and knows nothing about how a floor is derived. It accepts a
``Restriction`` - a decision, an optional strategy and a short reason *code* - and nothing else. It is independent of
``evaluator.py`` (neither imports the other) and has no database, clock, randomness or masking-algorithm dependency.

Fail closed: a missing (``None``), malformed or unavailable floor never leaves a decision unchanged. Unless the policy
decision is already ``DENY``, it becomes ``DENY``. A caller that genuinely has "no restriction" says so explicitly
with ``Restriction(Decision.ALLOW)``; absence of information is never read as permission.

Semantics (policy decision x floor):

* policy ``DENY``                     -> ``DENY`` (whatever the floor, valid or not)
* floor missing / malformed           -> ``DENY``
* floor ``ALLOW``                     -> policy decision unchanged
* floor ``DENY``                      -> ``DENY``
* policy ``ALLOW`` + floor ``MASK``   -> that ``MASK`` (strategy defaults to ``FULL_MASK``)
* policy ``MASK``  + floor ``MASK``   -> the strategy with the higher protection rank; equal rank keeps the policy's
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from app.services.policy.strategies import REGISTRY, StrategyParamError
from app.services.policy.types import Decision, DecisionSource, PolicyDecision, ReasonCode

DEFAULT_FLOOR_STRATEGY = "FULL_MASK"
# A floor's reason is a short code chosen by the (later) risk component, never free text that could carry data.
REASON_CODE_FORMAT = re.compile(r"^[A-Z][A-Z0-9_]{0,39}$")


@dataclass(frozen=True)
class Restriction:
    """A minimum restriction. ``Restriction(Decision.ALLOW)`` means "no additional restriction"."""

    decision: Decision
    strategy: str | None = None  # only for MASK; None means FULL_MASK
    reason_code: str | None = None  # optional short code such as "RISK_ELEVATED"


class RestrictionReason(str, Enum):
    """Why ``most_restrictive`` ended where it did (fixed vocabulary)."""

    NO_TIGHTENING = "NO_TIGHTENING"
    POLICY_ALREADY_DENY = "POLICY_ALREADY_DENY"
    TIGHTENED_TO_MASK = "TIGHTENED_TO_MASK"
    TIGHTENED_TO_DENY = "TIGHTENED_TO_DENY"
    MASK_STRENGTHENED = "MASK_STRENGTHENED"
    FLOOR_MISSING_DENY = "FLOOR_MISSING_DENY"
    FLOOR_INVALID_DENY = "FLOOR_INVALID_DENY"
    POLICY_DECISION_INVALID_DENY = "POLICY_DECISION_INVALID_DENY"


@dataclass(frozen=True)
class RestrictedDecision:
    """The combined result. ``original`` is always the policy decision exactly as it came in."""

    decision: PolicyDecision  # the final decision
    original: PolicyDecision | None  # the policy decision supplied (None only if it was not a decision at all)
    tightened: bool
    restriction: RestrictionReason
    floor_reason_code: str | None = None  # the floor's own code, when it was valid


def _protection_of(decision: PolicyDecision) -> int:
    custom_id = decision.strategy_params.get("custom_id") if decision.strategy == "CUSTOM_MASK" else None
    return REGISTRY.protection_rank(decision.strategy, custom_id)


def _policy_decision_problem(decision: Any) -> bool:
    """True if ``decision`` cannot be trusted as a policy decision."""
    if not isinstance(decision, PolicyDecision) or not isinstance(decision.decision, Decision):
        return True
    if decision.decision is Decision.MASK:
        if not isinstance(decision.strategy, str):
            return True
        try:
            _protection_of(decision)
        except (StrategyParamError, TypeError, AttributeError):
            return True
    elif decision.strategy is not None:
        return True
    return False


def _floor_problem(floor: Any) -> bool:
    """True if ``floor`` is malformed (wrong type, inconsistent decision/strategy, unknown strategy, bad code)."""
    if not isinstance(floor, Restriction) or not isinstance(floor.decision, Decision):
        return True
    if floor.reason_code is not None and (
        not isinstance(floor.reason_code, str) or not REASON_CODE_FORMAT.match(floor.reason_code)
    ):
        return True
    if floor.decision is Decision.MASK:
        if floor.strategy is None:
            return False
        if not isinstance(floor.strategy, str):
            return True
        try:
            REGISTRY.validate_params(floor.strategy, {})
        except StrategyParamError:
            return True  # unknown strategy, or one (CUSTOM_MASK) that needs parameters a floor cannot carry
        return False
    return floor.strategy is not None  # ALLOW / DENY floors carry no strategy


def _fail_closed(original: PolicyDecision | None, reason: RestrictionReason) -> RestrictedDecision:
    final = PolicyDecision(
        Decision.DENY,
        DecisionSource.ERROR,
        ReasonCode.EVALUATION_ERROR_DENY,
        policy_id=original.policy_id if isinstance(original, PolicyDecision) else None,
        policy_version=original.policy_version if isinstance(original, PolicyDecision) else None,
        candidate_count=original.candidate_count if isinstance(original, PolicyDecision) else 0,
        ambiguous=original.ambiguous if isinstance(original, PolicyDecision) else False,
    )
    return RestrictedDecision(
        final, original if isinstance(original, PolicyDecision) else None, True, reason
    )


def _with(original: PolicyDecision, decision: Decision, strategy: str | None, params: dict) -> PolicyDecision:
    """A copy of ``original`` with a tightened outcome; policy provenance (id, version, source) is preserved."""
    return PolicyDecision(
        decision,
        original.source,
        original.reason_code,
        strategy=strategy,
        strategy_params=params,
        policy_id=original.policy_id,
        policy_version=original.policy_version,
        candidate_count=original.candidate_count,
        ambiguous=original.ambiguous,
    )


def most_restrictive(policy_decision: PolicyDecision, floor: Restriction | None) -> RestrictedDecision:
    """Combine ``policy_decision`` with ``floor``; the result is never less restrictive than either. Never raises."""
    try:
        return _most_restrictive(policy_decision, floor)
    except Exception:  # fail closed on anything unforeseen
        original = policy_decision if isinstance(policy_decision, PolicyDecision) else None
        return _fail_closed(original, RestrictionReason.FLOOR_INVALID_DENY)


def _most_restrictive(policy: Any, floor: Any) -> RestrictedDecision:
    if _policy_decision_problem(policy):
        return _fail_closed(None, RestrictionReason.POLICY_DECISION_INVALID_DENY)

    if policy.decision is Decision.DENY:  # nothing can loosen a DENY, and nothing needs to be checked
        return RestrictedDecision(policy, policy, False, RestrictionReason.POLICY_ALREADY_DENY)

    if floor is None:
        return _fail_closed(policy, RestrictionReason.FLOOR_MISSING_DENY)
    if _floor_problem(floor):
        return _fail_closed(policy, RestrictionReason.FLOOR_INVALID_DENY)

    code = floor.reason_code
    if floor.decision is Decision.ALLOW:
        return RestrictedDecision(policy, policy, False, RestrictionReason.NO_TIGHTENING, code)
    if floor.decision is Decision.DENY:
        return RestrictedDecision(
            _with(policy, Decision.DENY, None, {}), policy, True, RestrictionReason.TIGHTENED_TO_DENY, code
        )

    # floor is MASK
    strategy = floor.strategy or DEFAULT_FLOOR_STRATEGY
    params = REGISTRY.validate_params(strategy, {})
    if policy.decision is Decision.ALLOW:
        return RestrictedDecision(
            _with(policy, Decision.MASK, strategy, params), policy, True, RestrictionReason.TIGHTENED_TO_MASK, code
        )
    # policy MASK + floor MASK: the more protective strategy wins; equal rank keeps the policy's
    if REGISTRY.protection_rank(strategy) > _protection_of(policy):
        return RestrictedDecision(
            _with(policy, Decision.MASK, strategy, params), policy, True, RestrictionReason.MASK_STRENGTHENED, code
        )
    return RestrictedDecision(policy, policy, False, RestrictionReason.NO_TIGHTENING, code)
