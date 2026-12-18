"""Append-only audit of SQL Playground executions (Phase 4B.5).

One row per attempted execution, written ONCE after the outcome is known, into ``query_audit_log`` (schema version 4).
The structure of the table, and this writer, can only carry operational metadata: who (id, username and role AT THAT
MOMENT), which registered connection, when, the correlation ids, success / failure with a code from a FIXED vocabulary,
duration, counts and the server risk floor. There is no field for SQL text, literals, parameter values, result values,
URLs, credentials or exception text, so none can be stored by mistake.

Failure contract: ``record`` raises :class:`AuditWriteError` (fixed message, no cause attached) when the row could not be
persisted and, before raising, reports the failure through two safe operational channels - an ERROR log line (ids and
exception TYPE only) and an in-process counter (``audit_failure_count``). The caller decides what the user sees; the
query API refuses to return a result whose audit row is missing.
"""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import CurrentUser
from app.models.meta import QueryAuditLog
from app.services.policy.evaluator import KNOWN_ROLES
from app.services.query_execution.errors import ExecutionErrorCode
from app.services.sqlanalysis.errors import QueryErrorCode

logger = logging.getLogger("maskx.audit")

# Codes the API layer itself may record (everything else comes from the two service vocabularies).
API_ERROR_CODES = frozenset({
    "RISK_UNAVAILABLE", "CONNECTION_NOT_FOUND", "RESPONSE_INVALID",
    # Phase 4C.3 adaptive enforcement (the query was refused before any target database was touched)
    "HIGH_RISK_BLOCKED", "RISK_ASSESSMENT_UNAVAILABLE", "RISK_ASSESSMENT_INVALID",
})
ERROR_CODE_VOCABULARY = frozenset(
    {c.value for c in ExecutionErrorCode} | {c.value for c in QueryErrorCode} | API_ERROR_CODES
)
_EXECUTION_ID = re.compile(r"^[0-9a-f]{16}$")
_REQUEST_ID = re.compile(r"^[0-9a-f]{1,32}$")
_CONNECTION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_REASON = re.compile(r"^[A-Z][A-Z0-9_]{0,39}$")


class AuditWriteError(Exception):
    """The audit row could not be persisted. Fixed text; the cause is deliberately not chained."""

    def __init__(self) -> None:
        super().__init__("The query audit event could not be recorded.")


@dataclass(frozen=True)
class QueryAuditEvent:
    execution_id: str
    actor: CurrentUser
    success: bool
    duration_ms: int
    connection_name: str | None = None  # only a REGISTERED connection's canonical name, never a client string
    request_id: str | None = None
    error_code: str | None = None
    row_count: int | None = None
    column_count: int | None = None
    masked_count: int | None = None
    risk_floor: str | None = None
    risk_reason_code: str | None = None


def validate_event(event: QueryAuditEvent) -> None:
    """Raise ``ValueError`` (no value in the message) unless every field is inside its fixed shape."""
    a = event.actor
    ok = (
        type(event.execution_id) is str and _EXECUTION_ID.match(event.execution_id)
        and type(a) is CurrentUser and type(a.id) is int and a.id >= 1 and type(a.username) is str
        and 1 <= len(a.username.strip()) and len(a.username) <= 64 and a.role in KNOWN_ROLES
        and type(event.success) is bool and type(event.duration_ms) is int and event.duration_ms >= 0
        and (event.request_id is None or (type(event.request_id) is str and _REQUEST_ID.match(event.request_id)))
        and (event.connection_name is None
             or (type(event.connection_name) is str and _CONNECTION.match(event.connection_name)))
        and (event.risk_floor is None or event.risk_floor in ("ALLOW", "MASK", "DENY"))
        and (event.risk_reason_code is None
             or (type(event.risk_reason_code) is str and _REASON.match(event.risk_reason_code)))
    )
    if ok and event.success:
        ok = (
            event.error_code is None
            and all(type(v) is int for v in (event.row_count, event.column_count, event.masked_count))
            and event.row_count >= 0 and event.column_count >= 1 and 0 <= event.masked_count <= event.column_count
        )
    elif ok:
        ok = (
            event.error_code in ERROR_CODE_VOCABULARY
            and event.row_count is None and event.column_count is None and event.masked_count is None
        )
    if not ok:
        raise ValueError("invalid audit event")


class QueryAuditWriter:
    """Writes events through its own short session and transaction (never the request's session)."""

    _lock = threading.Lock()  # shared: writers are cheap and built per request, the signal must outlive them
    _failures = 0

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def __repr__(self) -> str:
        return "QueryAuditWriter()"

    @classmethod
    def audit_failure_count(cls) -> int:
        """How many events could not be persisted in this process (an operational signal, not a security log)."""
        with cls._lock:
            return cls._failures

    @classmethod
    def reset_failure_count(cls) -> None:
        with cls._lock:
            cls._failures = 0

    def check_available(self) -> None:
        """Raise :class:`AuditWriteError` unless the audit table can be read now (e.g. the metadata database was not
        upgraded to schema version 4). Called BEFORE a query runs, so that a query is never executed when its audit
        row could not possibly be written. Writes nothing."""
        try:
            session = self._session_factory()
            try:
                session.execute(select(QueryAuditLog.id).limit(1)).first()
            finally:
                try:
                    session.rollback()
                finally:
                    session.close()
            return
        except Exception as exc:  # noqa: BLE001
            failure_type = type(exc).__name__
        with QueryAuditWriter._lock:
            QueryAuditWriter._failures += 1
        logger.error("AUDIT STORE UNAVAILABLE (no query was run): error=%s", failure_type)
        raise AuditWriteError()

    def record(self, event: QueryAuditEvent) -> None:
        failure_type = ""
        try:
            validate_event(event)
            session = self._session_factory()
            try:
                session.add(QueryAuditLog(
                    execution_id=event.execution_id,
                    request_id=event.request_id,
                    actor_id=event.actor.id,
                    actor_username=event.actor.username,
                    actor_role=event.actor.role,
                    connection_name=event.connection_name,
                    outcome="success" if event.success else "failure",
                    error_code=event.error_code,
                    duration_ms=event.duration_ms,
                    row_count=event.row_count,
                    column_count=event.column_count,
                    masked_count=event.masked_count,
                    risk_floor=event.risk_floor,
                    risk_reason_code=event.risk_reason_code,
                ))
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()
            return
        except Exception as exc:  # noqa: BLE001 - the type name is the only thing that may be logged
            failure_type = type(exc).__name__
        with QueryAuditWriter._lock:
            QueryAuditWriter._failures += 1
        # Ids and the exception TYPE only: never the SQL, parameters, values or the exception message.
        logger.error(
            "AUDIT PERSISTENCE FAILED: execution_id=%s request_id=%s actor_id=%s outcome=%s error=%s",
            event.execution_id if isinstance(event.execution_id, str) and _EXECUTION_ID.match(event.execution_id) else "?",
            event.request_id if isinstance(event.request_id, str) and _REQUEST_ID.match(event.request_id) else "?",
            getattr(event.actor, "id", "?") if type(getattr(event.actor, "id", None)) is int else "?",
            "success" if event.success is True else "failure",
            failure_type,
        )
        raise AuditWriteError()


__all__ = ["API_ERROR_CODES", "AuditWriteError", "ERROR_CODE_VOCABULARY", "QueryAuditEvent", "QueryAuditWriter"]
