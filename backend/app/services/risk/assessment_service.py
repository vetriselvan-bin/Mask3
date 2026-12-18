"""Risk assessment orchestration (Phase 4C.2): persisted events -> explainable assessments. Read-only.

The service never writes anything (no score is persisted in this phase: a score is a pure, deterministic function of the
stored events and the policy version, so a stored copy could only ever be stale or inconsistent - see the 4C.2 report).
It never accepts events or scores from callers; the only inputs are an authenticated actor id and the server clock.

Failure contract: a storage problem raises ``RiskStoreUnavailableError`` (HTTP 503) and an unexpected scoring problem is
reported the same way, logged by exception type only. An assessment is never replaced by a default score.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import CurrentUser
from app.models.meta import AppUser
from app.services.risk.event_reader import RiskEventReader, RiskStoreUnavailableError
from app.services.risk.policy_provider import DbRiskPolicyProvider
from app.services.risk.scoring import RiskAssessment, ScoredEvent, compute_assessment
from app.services.risk.scoring_policy import RiskLevel, RiskPolicyProvider, RiskScoringPolicy

logger = logging.getLogger("maskx.risk_scoring")

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
MAX_PAGE = 100_000
MAX_ROSTER = 20_000


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class AssessmentPage:
    items: list[RiskAssessment]
    total: int
    page: int
    page_size: int

    @property
    def total_pages(self) -> int:
        return max(1, -(-self.total // self.page_size))


class RiskAssessmentService:
    def __init__(
        self,
        session: Session,
        policies: RiskPolicyProvider | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._session = session
        # Phase 4C.5: the ACTIVE policy in the metadata database is the source of truth (read once per assessment).
        # There is no silent fallback to built-in numbers: if the store cannot supply a valid policy, assessment fails.
        self._policies = policies or DbRiskPolicyProvider(session)
        self._clock = clock

    def __repr__(self) -> str:
        return "RiskAssessmentService()"

    # ------------------------------------------------------------------------------------------------------------
    def _context(self) -> tuple[RiskScoringPolicy, datetime]:
        policy = self._policies.current()
        now = self._clock()
        if type(now) is not datetime or now.tzinfo is None:
            raise ValueError("the clock must return a timezone-aware datetime")
        return policy, now

    def assess_current_user(self, user: CurrentUser) -> RiskAssessment:
        """The assessment of the AUTHENTICATED user - the identity comes from ``CurrentUser``, never from a request."""
        try:
            policy, now = self._context()
            events = RiskEventReader(self._session).read(now - policy.window, now, actor_id=user.id)
            return compute_assessment(user.id, user.username, events, policy, now)
        except RiskStoreUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001 - never a default score, never a message with values
            logger.error("RISK ASSESSMENT FAILED: error=%s", type(exc).__name__)
            raise RiskStoreUnavailableError() from None

    def assess_user(self, user_id: int) -> RiskAssessment | None:
        """Admin view of one user; ``None`` when the id is neither a known user nor an actor with events in the window."""
        try:
            policy, now = self._context()
            events = RiskEventReader(self._session).read(now - policy.window, now, actor_id=user_id)
            current = self._session.scalar(select(AppUser.username).where(AppUser.id == user_id))
            if current is None and not events:
                return None
            return compute_assessment(user_id, current or "unknown", events, policy, now)
        except RiskStoreUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error("RISK ASSESSMENT FAILED: error=%s", type(exc).__name__)
            raise RiskStoreUnavailableError() from None

    def assess_all(
        self, page: int, page_size: int, level: RiskLevel | None = None
    ) -> AssessmentPage:
        """Admin organisation view: every active user plus every actor with events in the window, highest score first
        (ties by user id, so pages are stable). All users are scored from ONE read of the event table."""
        try:
            policy, now = self._context()
            events = RiskEventReader(self._session).read(now - policy.window, now)
            names = dict(self._session.execute(
                select(AppUser.id, AppUser.username).where(AppUser.is_active.is_(True)).limit(MAX_ROSTER)
            ).tuples().all())
            grouped: dict[int, list[ScoredEvent]] = {}
            for e in events:
                grouped.setdefault(e.actor_id, []).append(e)
            for actor_id in grouped:
                names.setdefault(actor_id, "unknown")
            assessments = [
                compute_assessment(i, names[i], grouped.get(i, []), policy, now) for i in sorted(names) if i >= 1
            ]
            if level is not None:
                assessments = [a for a in assessments if a.level is level]
            assessments.sort(key=lambda a: (-a.score, a.actor_id))
            start = (page - 1) * page_size
            return AssessmentPage(assessments[start:start + page_size], len(assessments), page, page_size)
        except RiskStoreUnavailableError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error("RISK ASSESSMENT FAILED: error=%s", type(exc).__name__)
            raise RiskStoreUnavailableError() from None


__all__ = [
    "AssessmentPage",
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE",
    "MAX_PAGE_SIZE",
    "RiskAssessmentService",
    "utc_now",
]
