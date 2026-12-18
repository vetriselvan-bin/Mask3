"""Adaptive risk-based enforcement (Phase 4C.3): turns the CURRENT risk assessment of the authenticated user into an
enforcement decision for one SQL execution.

This module does not score anything. It asks the existing assessor (``RiskAssessmentService`` - the Phase 4C.2 engine -
over the persisted risk events) for the caller's assessment on EVERY execution (nothing is cached, so a score can never be
stale), validates it, and maps the level:

    LOW     -> ``ALLOW``  : no additional restriction; the configured floor, RBAC, masking policies and default-deny apply
                            exactly as before.
    MEDIUM  -> ``MASK``   : an additional ``FULL_MASK`` floor (can only tighten; a policy ``DENY`` stays ``DENY`` because
                            the floor is combined through ``most_restrictive``).
    HIGH    -> ``BLOCK``  : the request is refused BEFORE any target database is touched.

It fails closed: an assessor that raises, returns something that is not a ``RiskAssessment``, an assessment of another
user, a score outside 0..100, a level that does not match the thresholds of the policy the assessment was computed with
(the ACTIVE, administrator-configured policy at that moment), or a policy version that differs from that policy's, all raise ``RiskEnforcementError`` and the query is NOT run. There is no Admin bypass: the decision
depends only on the authenticated user's assessment, never on role, and a risk level never grants anything.

Nothing a client sends reaches this module: it receives the server-authenticated ``CurrentUser`` only. Nothing here logs
or returns SQL text, parameters, results, PII or tokens.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Protocol

from sqlalchemy.orm import Session

from app.core.security import CurrentUser
from app.services.policy.restrict import DEFAULT_FLOOR_STRATEGY, Restriction
from app.services.policy.strategies import REGISTRY
from app.services.policy.types import Decision
from app.services.risk.assessment_service import RiskAssessmentService
from app.services.risk.scoring import RiskAssessment
from app.services.risk.scoring_policy import (
    DEFAULT_RISK_POLICY,
    MAX_SCORE,
    RiskLevel,
    RiskPolicyProvider,
    RiskScoringPolicy,
    StaticRiskPolicyProvider,
)

logger = logging.getLogger("maskx.risk_enforcement")

MEDIUM_FLOOR_STRATEGY = DEFAULT_FLOOR_STRATEGY  # FULL_MASK


class EnforcementAction(str, Enum):
    ALLOW = "ALLOW"  # LOW: nothing added
    FULL_MASK_FLOOR = "FULL_MASK_FLOOR"  # MEDIUM
    BLOCK = "BLOCK"  # HIGH


class AssessmentFailure(str, Enum):
    UNAVAILABLE = "UNAVAILABLE"  # the assessor failed or the event store could not be read
    INVALID = "INVALID"  # the assessor answered, but not with a trustworthy assessment


class RiskEnforcementError(Exception):
    """No trustworthy assessment: the caller must not run the query. Carries a fixed kind, never a cause."""

    def __init__(self, kind: AssessmentFailure) -> None:
        super().__init__(f"risk assessment {kind.value.lower()}")
        self.kind = kind


@dataclass(frozen=True)
class EnforcementDecision:
    action: EnforcementAction
    level: RiskLevel
    score: int
    policy_version: str
    floor: Restriction  # the ADDITIONAL floor (ALLOW = none; DENY for BLOCK)
    reason_code: str  # short audit code, e.g. RISK_MEDIUM_S45

    @property
    def blocked(self) -> bool:
        return self.action is EnforcementAction.BLOCK


class RiskAssessor(Protocol):
    def __call__(self, user: CurrentUser) -> RiskAssessment: ...


def service_assessor(session_factory: Callable[[], Session]) -> RiskAssessor:
    """The production assessor: a fresh session and a fresh computation per call (the existing 4C.2 service)."""

    def assess(user: CurrentUser) -> RiskAssessment:
        with session_factory() as session:
            return RiskAssessmentService(session).assess_current_user(user)

    return assess


def reason_code_for(level: RiskLevel, score: int) -> str:
    return f"RISK_{level.value}_S{score}"  # <= 40 chars, [A-Z0-9_], accepted by the audit vocabulary


class RiskEnforcer:
    def __init__(self, assessor: RiskAssessor, policies: RiskPolicyProvider | None = None) -> None:
        self._assessor = assessor
        self._policies = policies or StaticRiskPolicyProvider(DEFAULT_RISK_POLICY)

    def __repr__(self) -> str:
        return "RiskEnforcer()"

    def decide(self, user: CurrentUser) -> EnforcementDecision:
        """The enforcement decision for ``user`` NOW. Raises ``RiskEnforcementError`` rather than guess."""
        try:
            assessment = self._assessor(user)
        except Exception:  # noqa: BLE001 - any failure of the assessor is "no assessment": fail closed
            logger.error("Risk assessment failed during enforcement")
            raise RiskEnforcementError(AssessmentFailure.UNAVAILABLE) from None
        try:
            return self._decision_from(user, assessment)
        except RiskEnforcementError:
            raise
        except Exception:  # noqa: BLE001
            raise RiskEnforcementError(AssessmentFailure.INVALID) from None

    def _decision_from(self, user: CurrentUser, a: object) -> EnforcementDecision:
        # Phase 4C.5: the policy is administrator-configured and can change at any moment, so the assessment is
        # validated against the policy SNAPSHOT IT WAS COMPUTED WITH (carried by the assessment itself). Asking the store
        # again would race an activation and could reject a perfectly good assessment. An assessment that carries no
        # snapshot (a hand-built one) is validated against the configured provider instead - never trusted blindly.
        carried = getattr(a, "policy", None)
        policy = carried if type(carried) is RiskScoringPolicy else self._policies.current()
        score = getattr(a, "score", None)
        level = getattr(a, "level", None)
        version = getattr(a, "policy_version", None)
        valid = (
            type(a) is RiskAssessment
            and type(user) is CurrentUser and type(user.id) is int
            and a.actor_id == user.id  # never act on somebody else's assessment
            and type(score) is int and 0 <= score <= MAX_SCORE
            and isinstance(level, RiskLevel)
            and version == policy.version
            and policy.level_for(score) is level  # the level must be the one the configured thresholds give
        )
        if not valid:
            raise RiskEnforcementError(AssessmentFailure.INVALID)
        code = reason_code_for(level, score)
        if level is RiskLevel.HIGH:
            deny = Restriction(Decision.DENY, reason_code=code)
            return EnforcementDecision(EnforcementAction.BLOCK, level, score, version, deny, code)
        if level is RiskLevel.MEDIUM:
            floor = Restriction(Decision.MASK, strategy=MEDIUM_FLOOR_STRATEGY, reason_code=code)
            return EnforcementDecision(EnforcementAction.FULL_MASK_FLOOR, level, score, version, floor, code)
        return EnforcementDecision(EnforcementAction.ALLOW, level, score, version, Restriction(Decision.ALLOW), code)


_ORDER = {Decision.ALLOW: 0, Decision.MASK: 1, Decision.DENY: 2}


def combine_floors(configured: Restriction, adaptive: Restriction, *, label_with_adaptive: bool) -> Restriction:
    """The tighter of the operator-configured floor and the risk floor (the result is never looser than either).

    With ``label_with_adaptive`` (MEDIUM) the audit reason code names the risk level, unless the configured floor is a
    ``DENY`` (then nothing risk-related changed the outcome and the configured code is kept)."""
    c, a = configured.decision, adaptive.decision
    if _ORDER[c] > _ORDER[a] or (c is Decision.DENY and a is Decision.DENY):
        return configured
    if _ORDER[a] > _ORDER[c]:
        return adaptive
    if c is Decision.MASK:  # both MASK: the more protective strategy wins, ties keep the configured strategy
        strategy_c = configured.strategy or DEFAULT_FLOOR_STRATEGY
        strategy_a = adaptive.strategy or DEFAULT_FLOOR_STRATEGY
        wins = REGISTRY.protection_rank(strategy_a) > REGISTRY.protection_rank(strategy_c)
        reason = adaptive.reason_code if label_with_adaptive else configured.reason_code
        return Restriction(Decision.MASK, strategy=strategy_a if wins else strategy_c, reason_code=reason)
    return configured  # both ALLOW


__all__ = [
    "AssessmentFailure",
    "EnforcementAction",
    "EnforcementDecision",
    "RiskAssessor",
    "RiskEnforcementError",
    "RiskEnforcer",
    "combine_floors",
    "reason_code_for",
    "service_assessor",
]
