"""Read-only access to ``risk_events`` for scoring (Phase 4C.2).

Only ever builds ``SELECT`` statements, only over the SIX columns the scoring engine may use (event id, type,
timestamp, execution id, actor id, username snapshot) - plus, since Phase 4C.6.1.0, the metadata and severity of
SENSITIVE_DATA_ACCESS rows ONLY (a ``CASE`` in the statement makes every other event's metadata NULL before it leaves the
database). That evidence is classified immediately by :func:`~app.services.risk.exposure.classify_exposure` into a
closed :class:`SensitiveExposure` member and discarded: the metadata text itself never reaches a ``ScoredEvent``, a score,
a response or a log. Every bound value is a parameter; nothing client-supplied is part of a statement.

The rows of one assessment come from ONE statement, i.e. one consistent snapshot of the table (SQLite gives a single
statement a stable view), so an assessment can never mix two states of the store. The row count is capped: when a
window holds more events than the cap the read FAILS (it is never silently truncated - a truncated read could hide
the very events that make a score high). Any database problem becomes :class:`RiskStoreUnavailableError`: fixed text,
no driver message, no path, no SQL, raised ``from None``; callers must treat it as "unknown", never as "score 0".
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

from sqlalchemy import case, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.errors import MaskxError
from app.models.meta import RiskEvent
from app.services.risk.exposure import SENSITIVE_EVENT_TYPE, SensitiveExposure, classify_exposure
from app.services.risk.scoring import ScoredEvent

logger = logging.getLogger("maskx.risk_scoring")

MAX_EVENTS_PER_READ = 100_000
_UNKNOWN_LOG_INTERVAL_SECONDS = 60.0  # the warning below is rate limited; the counter is not


class RiskStoreUnavailableError(MaskxError):
    status_code = 503
    code = "risk_assessment_unavailable"

    def __init__(self) -> None:
        super().__init__("Risk assessment is temporarily unavailable.")


def _naive_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise ValueError("timezone-aware datetime required")
    return moment.astimezone(timezone.utc).replace(tzinfo=None)


class RiskEventReader:
    # Process-wide operational counter (like ``RiskEventWriter.failure_count``): how many SENSITIVE_DATA_ACCESS events
    # were read whose exposure could not be established. A number only - never an id, a name or a value.
    _lock = threading.Lock()
    _unknown_evidence = 0
    _last_unknown_log = -_UNKNOWN_LOG_INTERVAL_SECONDS

    def __init__(self, session: Session, max_events: int = MAX_EVENTS_PER_READ) -> None:
        self._session = session
        self._max = max_events

    def __repr__(self) -> str:
        return "RiskEventReader()"

    @classmethod
    def unknown_evidence_count(cls) -> int:
        """SENSITIVE_DATA_ACCESS events read in this process whose exposure was ``UNKNOWN`` (monitoring counter)."""
        with cls._lock:
            return cls._unknown_evidence

    @classmethod
    def reset_unknown_evidence_count(cls) -> None:  # tests
        with cls._lock:
            cls._unknown_evidence = 0
            cls._last_unknown_log = -_UNKNOWN_LOG_INTERVAL_SECONDS

    @classmethod
    def _note_unknown_evidence(cls, count: int) -> None:
        if count <= 0:
            return
        with cls._lock:
            cls._unknown_evidence += count
            now = time.monotonic()
            quiet = now - cls._last_unknown_log < _UNKNOWN_LOG_INTERVAL_SECONDS
            if not quiet:
                cls._last_unknown_log = now
        if not quiet:  # number only: no event id, no metadata, no actor
            logger.warning("SENSITIVE EXPOSURE EVIDENCE UNKNOWN: events=%d (signal cannot be evaluated for them)", count)

    def read(self, start: datetime, end: datetime, actor_id: int | None = None) -> list[ScoredEvent]:
        """Persisted events with ``start <= occurred_at <= end`` (aware datetimes), oldest first; optionally only one
        actor's. Raises :class:`RiskStoreUnavailableError` on any storage problem or when the cap would be exceeded."""
        failure = ""
        try:
            is_sensitive = RiskEvent.event_type == SENSITIVE_EVENT_TYPE
            stmt = (
                select(
                    RiskEvent.event_id, RiskEvent.event_type, RiskEvent.occurred_at, RiskEvent.execution_id,
                    RiskEvent.actor_id, RiskEvent.actor_username,
                    # evidence for SENSITIVE_DATA_ACCESS rows only; NULL (decided inside the database) for every other
                    case((is_sensitive, RiskEvent.event_metadata), else_=None).label("evidence"),
                    case((is_sensitive, RiskEvent.severity), else_=None).label("evidence_severity"),
                )
                .where(RiskEvent.occurred_at >= _naive_utc(start), RiskEvent.occurred_at <= _naive_utc(end))
            )
            if actor_id is not None:
                stmt = stmt.where(RiskEvent.actor_id == actor_id)
            rows = self._session.execute(
                stmt.order_by(RiskEvent.occurred_at, RiskEvent.id).limit(self._max + 1)
            ).all()
            if len(rows) > self._max:
                failure = "WindowTooLarge"
            else:
                events = [
                    ScoredEvent(
                        r.event_id, r.event_type, r.occurred_at, r.execution_id, r.actor_id, r.actor_username,
                        classify_exposure(r.evidence, r.evidence_severity) if r.event_type == SENSITIVE_EVENT_TYPE else None,
                    )
                    for r in rows
                ]
                self._note_unknown_evidence(sum(e.exposure is SensitiveExposure.UNKNOWN for e in events))
                return events
        except (SQLAlchemyError, ValueError, TypeError) as exc:
            failure = type(exc).__name__
        try:
            self._session.rollback()  # leave the shared request session usable
        except SQLAlchemyError:
            pass
        logger.error("RISK EVENT READ FAILED: error=%s", failure)
        raise RiskStoreUnavailableError() from None


__all__ = ["MAX_EVENTS_PER_READ", "RiskEventReader", "RiskStoreUnavailableError"]
