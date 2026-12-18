"""The database-backed risk policy provider (Phase 4C.5): the ACTIVE ``risk_policies`` row IS the scoring policy.

``RiskAssessmentService`` asks its provider for the policy ONCE per assessment call and uses that single, immutable
:class:`RiskScoringPolicy` for the whole computation, so every score in one response (and the level the adaptive
enforcement acts on) comes from one consistent snapshot. There is deliberately NO cache: one indexed single-row read per
assessment (never per event) means an activation is visible to the very next assessment, with nothing stale to
invalidate.

Fail closed: if the store cannot be read, holds no ACTIVE policy, holds more than one, or holds a row that is not a valid
scoring policy, :class:`RiskPolicyUnavailableError` is raised - there is no fallback to built-in weights. (The built-in
default only ever reaches the engine through the database seed written by the explicit v5 -> v6 migration.) The exception
carries a fixed message; it never contains SQL, a path, a value or the underlying error text.

The scoring window (24 h) and the repeated-denial rule (3 denied executions within 60 minutes) are not administrator
settings in this phase; they are taken from the built-in default so they stay exactly as in Phase 4C.2.

Phase 4C.6.1.2: the row's ``scoring_semantics`` (schema v7) travels in the snapshot. A value other than 1 or 2 is not a
policy (fail closed). On a database that has not been migrated to v7 the column does not exist and the read fails, which
is the same 503 - legacy behaviour is never assumed for a store whose semantics cannot be read.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable, ContextManager

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.meta import RiskPolicy
from app.services.risk.event_reader import RiskStoreUnavailableError
from app.services.risk.scoring_policy import (
    DEFAULT_RISK_POLICY,
    MAX_SCORE,
    SCORING_SEMANTICS_LEGACY,
    RiskScoringPolicy,
    RiskSignal,
)

logger = logging.getLogger("maskx.risk_policy")

_COLUMNS = (
    RiskPolicy.id, RiskPolicy.policy_version, RiskPolicy.scoring_weights, RiskPolicy.low_max, RiskPolicy.medium_min,
    RiskPolicy.medium_max, RiskPolicy.high_min, RiskPolicy.maximum_score, RiskPolicy.scoring_semantics,
)


class RiskPolicyUnavailableError(RiskStoreUnavailableError):
    """No trustworthy active policy: the caller must not score (HTTP 503, same envelope as an unreadable event store)."""


def scoring_policy_from_values(
    version: Any, weights_json: Any, low_max: Any, medium_min: Any, medium_max: Any, high_min: Any, maximum_score: Any,
    scoring_semantics: Any = SCORING_SEMANTICS_LEGACY,
) -> RiskScoringPolicy:
    """Build the engine's frozen policy from stored values, re-validating everything (``RiskScoringPolicy`` refuses any
    invalid shape, including a ``scoring_semantics`` other than 1 or 2). Raises ``ValueError`` /
    ``InvalidRiskPolicyError`` for anything that is not a valid policy."""
    weights = json.loads(weights_json) if isinstance(weights_json, str) else None
    if not isinstance(weights, dict) or set(weights) != {s.value for s in RiskSignal}:
        raise ValueError("invalid stored weights")
    ints = (low_max, medium_min, medium_max, high_min, maximum_score)
    if any(type(v) is not int for v in ints) or maximum_score != MAX_SCORE:
        raise ValueError("invalid stored thresholds")
    if not (low_max >= 0 and medium_min == low_max + 1 and medium_max >= medium_min and high_min == medium_max + 1
            and high_min <= maximum_score):
        raise ValueError("invalid stored thresholds")
    return RiskScoringPolicy(
        version=version,
        window=DEFAULT_RISK_POLICY.window,
        weights={RiskSignal(name): value for name, value in weights.items()},
        denied_repeat_threshold=DEFAULT_RISK_POLICY.denied_repeat_threshold,
        denied_repeat_span=DEFAULT_RISK_POLICY.denied_repeat_span,
        medium_min=medium_min,
        high_min=high_min,
        evaluated_baseline_signals=DEFAULT_RISK_POLICY.evaluated_baseline_signals,
        scoring_semantics=scoring_semantics,
    )


def load_active_policy(session: Session) -> RiskScoringPolicy:
    """The one ACTIVE policy as an engine policy. Plain column reads (no ORM identity map), so a long-lived session can
    never hand back a stale copy. Raises ``RiskPolicyUnavailableError`` on any problem."""
    try:
        rows = session.execute(select(*_COLUMNS).where(RiskPolicy.status == "ACTIVE")).all()
        if len(rows) != 1:
            logger.error("RISK POLICY UNAVAILABLE: active_policies=%d", len(rows))
            raise RiskPolicyUnavailableError()
        _, version, weights, low_max, medium_min, medium_max, high_min, maximum_score, semantics = rows[0]
        return scoring_policy_from_values(
            version, weights, low_max, medium_min, medium_max, high_min, maximum_score, semantics,
        )
    except RiskPolicyUnavailableError:
        raise
    except SQLAlchemyError as exc:
        try:
            session.rollback()  # leave a shared session usable; the failure itself is still reported
        except Exception:  # noqa: BLE001
            pass
        logger.error("RISK POLICY UNAVAILABLE: error=%s", type(exc).__name__)
        raise RiskPolicyUnavailableError() from None
    except Exception as exc:  # noqa: BLE001 - a stored row that is not a valid policy is not a policy
        logger.error("RISK POLICY UNAVAILABLE: error=%s", type(exc).__name__)
        raise RiskPolicyUnavailableError() from None


class DbRiskPolicyProvider:
    """The active policy read through an existing session (the request's metadata session)."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def current(self) -> RiskScoringPolicy:
        return load_active_policy(self._session)

    def __repr__(self) -> str:
        return "DbRiskPolicyProvider()"


class SessionFactoryRiskPolicyProvider:
    """The active policy read through a fresh short-lived session per call (used where no request session is at hand,
    e.g. the enforcement layer's own validation)."""

    def __init__(self, session_factory: Callable[[], ContextManager[Session]]) -> None:
        self._factory = session_factory

    def current(self) -> RiskScoringPolicy:
        try:
            with self._factory() as session:
                return load_active_policy(session)
        except RiskPolicyUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error("RISK POLICY UNAVAILABLE: error=%s", type(exc).__name__)
            raise RiskPolicyUnavailableError() from None

    def __repr__(self) -> str:
        return "SessionFactoryRiskPolicyProvider()"


__all__ = [
    "DbRiskPolicyProvider",
    "RiskPolicyUnavailableError",
    "SessionFactoryRiskPolicyProvider",
    "load_active_policy",
    "scoring_policy_from_values",
]
