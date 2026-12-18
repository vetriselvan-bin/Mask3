"""Persistence of risk events (Phase 4C.1): the ONLY writer of ``risk_events``.

Contract
    * Input is a :class:`RiskEventDraft` made by ``events.build_event``; it is re-validated here (exact types, enabled
      event types only, allowlisted metadata, derived severity and event id). Nothing is stored from a dict, a string
      or an unvalidated object, and there is no HTTP route that reaches this class.
    * The draft is also cross-checked against the AUTHORITATIVE audit row it points at (same actor, same connection,
      matching outcome and counts). An event that does not agree with the audit trail is refused, so an event cannot be
      fabricated for someone else's or a non-existent execution (the foreign key additionally guarantees existence).
    * One short transaction of its own (never the request's session). Idempotent: an event whose ``event_id`` already
      exists is reported as ``DUPLICATE`` and left untouched (the table is append-only; no update, no replace). A race
      with a concurrent writer is resolved by re-checking after the unique constraint fires.
    * Failure contract: any database problem raises :class:`RiskEventWriteError` (fixed text, no cause attached) after
      rolling back, incrementing an in-process counter and logging the exception TYPE only. Exceptions never carry
      values, SQL, paths or credentials into logs or into the caller.
"""

from __future__ import annotations

import json
import logging
import threading
from enum import Enum
from typing import Callable, Sequence

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.meta import QueryAuditLog, RiskEvent
from app.services.risk.events import (
    InvalidRiskEventError,
    RiskEventDraft,
    RiskEventType,
    ValidatedRiskEvent,
    validate_draft,
)

logger = logging.getLogger("maskx.risk_events")

_MAX_BATCH = 8


class RiskEventWriteError(Exception):
    """The event(s) could not be persisted. Fixed text; the cause is deliberately not chained."""

    def __init__(self) -> None:
        super().__init__("The risk event could not be recorded.")


class WriteOutcome(str, Enum):
    INSERTED = "INSERTED"
    DUPLICATE = "DUPLICATE"


class _Retry(Exception):
    pass


def _agrees_with_audit(event: ValidatedRiskEvent, audit: tuple | None) -> bool:
    """``audit`` = (actor_id, connection_name, outcome, error_code, row_count, column_count, masked_count)."""
    if audit is None:
        return False
    actor_id, connection, outcome, error_code, row_count, column_count, masked_count = audit
    if actor_id != event.actor_id or connection != event.connection_name:
        return False
    meta = json.loads(event.event_metadata)
    kind = RiskEventType(event.event_type)
    if kind is RiskEventType.QUERY_DENIED:
        return outcome == "failure" and error_code == meta["error_code"]
    if outcome != "success":
        return False
    if kind is RiskEventType.QUERY_SUCCESS:
        return (row_count, column_count, masked_count) == (
            meta["row_count"], meta["column_count"], meta["masked_count"],
        )
    if kind is RiskEventType.BULK_DATA_REQUEST:
        return row_count == meta["row_count"]
    if kind is RiskEventType.SENSITIVE_DATA_ACCESS:
        return (
            column_count is not None and masked_count is not None
            and meta["masked_sensitive_column_count"] <= masked_count
            and meta["raw_sensitive_column_count"] <= column_count - masked_count
        )
    return False


class RiskEventWriter:
    """Writes validated events through its own short session and transaction."""

    _lock = threading.Lock()  # shared: writers are cheap and built per request, the signal must outlive them
    _failures = 0

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def __repr__(self) -> str:
        return "RiskEventWriter()"

    @classmethod
    def failure_count(cls) -> int:
        """How many write attempts failed in this process (an operational signal, not a security log)."""
        with cls._lock:
            return cls._failures

    @classmethod
    def reset_failure_count(cls) -> None:
        with cls._lock:
            cls._failures = 0

    @classmethod
    def _count_failure(cls) -> None:
        with cls._lock:
            cls._failures += 1

    # ------------------------------------------------------------------------------------------------------------
    def record(self, draft: RiskEventDraft) -> WriteOutcome:
        return self.record_many([draft])[0]

    def record_many(self, drafts: Sequence[RiskEventDraft]) -> tuple[WriteOutcome, ...]:
        """All-or-nothing: either every event is stored (or already present) or none is."""
        try:
            if not isinstance(drafts, (list, tuple)) or not 1 <= len(drafts) <= _MAX_BATCH:
                raise InvalidRiskEventError("invalid risk event batch")
            events = [validate_draft(d) for d in drafts]
            if len({e.event_id for e in events}) != len(events):
                raise InvalidRiskEventError("duplicate event in one batch")
        except InvalidRiskEventError:
            self._count_failure()
            logger.error("RISK EVENT REJECTED (invalid event)")
            raise
        failure_type = ""
        for attempt in (1, 2):  # the 2nd attempt only happens after losing an insert race
            try:
                return self._write(events)
            except _Retry:
                continue
            except InvalidRiskEventError:
                self._count_failure()
                logger.error("RISK EVENT REJECTED (does not match its audit record)")
                raise
            except Exception as exc:  # noqa: BLE001 - the type name is the only thing that may be logged
                failure_type = type(exc).__name__
                break
        else:
            failure_type = "InsertRace"
        self._count_failure()
        logger.error(
            "RISK EVENT PERSISTENCE FAILED: events=%d error=%s", len(events), failure_type
        )  # ids / values never logged
        raise RiskEventWriteError()

    # ------------------------------------------------------------------------------------------------------------
    def _write(self, events: list[ValidatedRiskEvent]) -> tuple[WriteOutcome, ...]:
        session = self._session_factory()
        try:
            outcomes: list[WriteOutcome] = []
            for ev in events:
                exists = session.execute(select(RiskEvent.id).where(RiskEvent.event_id == ev.event_id)).first()
                if exists is not None:
                    outcomes.append(WriteOutcome.DUPLICATE)
                    continue
                audit = session.execute(
                    select(
                        QueryAuditLog.actor_id, QueryAuditLog.connection_name, QueryAuditLog.outcome,
                        QueryAuditLog.error_code, QueryAuditLog.row_count, QueryAuditLog.column_count,
                        QueryAuditLog.masked_count,
                    ).where(QueryAuditLog.execution_id == ev.execution_id)
                ).first()
                if not _agrees_with_audit(ev, tuple(audit) if audit is not None else None):
                    raise InvalidRiskEventError("risk event does not match its audit record")
                session.add(
                    RiskEvent(
                        event_id=ev.event_id,
                        actor_id=ev.actor_id,
                        actor_username=ev.actor_username,
                        actor_role=ev.actor_role,
                        connection_name=ev.connection_name,
                        event_type=ev.event_type,
                        severity=ev.severity,
                        occurred_at=ev.occurred_at,
                        execution_id=ev.execution_id,
                        event_metadata=ev.event_metadata,
                        source=ev.source,
                    )
                )
                session.flush()
                outcomes.append(WriteOutcome.INSERTED)
            session.commit()
            return tuple(outcomes)
        except IntegrityError:
            session.rollback()
            raise _Retry() from None  # most likely a concurrent insert of the same event_id: re-check once
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


__all__ = ["RiskEventWriteError", "RiskEventWriter", "WriteOutcome"]
