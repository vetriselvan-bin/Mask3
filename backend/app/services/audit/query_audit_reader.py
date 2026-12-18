"""Read-only access to ``query_audit_log`` (Phase 4B.6).

This module only ever builds ``SELECT`` statements. It never adds, changes, deletes or replaces an audit row (the
database triggers would refuse it anyway), never opens a transaction that writes and never touches any other table.
Every value that comes from a client is bound as a parameter (``LIKE`` wildcards in a search term are escaped), so no
client text is ever part of a statement.

Failures of the metadata database are reported as :class:`AuditReadError` with a fixed message (no driver text, no
path, no SQL) raised ``from None``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Literal

from sqlalchemy import Select, case, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.errors import MaskxError
from app.models.meta import QueryAuditLog

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
MAX_PAGE = 100_000
MAX_FACET_VALUES = 200


class AuditReadError(MaskxError):
    status_code = 503
    code = "audit_store_unavailable"

    def __init__(self) -> None:
        super().__init__("The audit log is temporarily unavailable.")


@dataclass(frozen=True)
class AuditFilters:
    """Already-validated filters. ``start_date`` / ``end_date`` are inclusive UTC calendar days."""

    search: str | None = None
    outcome: Literal["success", "failure"] | None = None
    connection_name: str | None = None
    actor_role: str | None = None
    error_code: str | None = None
    start_date: date | None = None
    end_date: date | None = None


@dataclass(frozen=True)
class AuditPage:
    items: list[QueryAuditLog]
    total: int
    page: int
    page_size: int

    @property
    def total_pages(self) -> int:
        return max(1, -(-self.total // self.page_size))


@dataclass(frozen=True)
class AuditStats:
    total_executions: int
    successful_executions: int
    failed_executions: int
    total_masked_columns: int
    average_duration_ms: float | None


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _apply(stmt: Select, f: AuditFilters) -> Select:
    if f.search:
        needle = _escape_like(f.search.lower())
        stmt = stmt.where(or_(
            func.lower(QueryAuditLog.execution_id).like(f"{needle}%", escape="\\"),
            func.lower(QueryAuditLog.actor_username).like(f"%{needle}%", escape="\\"),
        ))
    if f.outcome:
        stmt = stmt.where(QueryAuditLog.outcome == f.outcome)
    if f.connection_name:
        stmt = stmt.where(QueryAuditLog.connection_name == f.connection_name)
    if f.actor_role:
        stmt = stmt.where(QueryAuditLog.actor_role == f.actor_role)
    if f.error_code:
        stmt = stmt.where(QueryAuditLog.error_code == f.error_code)
    if f.start_date:
        stmt = stmt.where(QueryAuditLog.occurred_at >= datetime.combine(f.start_date, datetime.min.time()))
    if f.end_date:
        stmt = stmt.where(QueryAuditLog.occurred_at < datetime.combine(f.end_date + timedelta(days=1), datetime.min.time()))
    return stmt


class AuditLogReader:
    def __init__(self, session: Session) -> None:
        self._session = session

    def __repr__(self) -> str:
        return "AuditLogReader()"

    def list(self, filters: AuditFilters, page: int, page_size: int) -> AuditPage:
        try:
            total = self._session.scalar(_apply(select(func.count()).select_from(QueryAuditLog), filters)) or 0
            rows = self._session.scalars(
                _apply(select(QueryAuditLog), filters)
                .order_by(QueryAuditLog.occurred_at.desc(), QueryAuditLog.id.desc())  # newest first, stable tie-break
                .offset((page - 1) * page_size)
                .limit(page_size)
            ).all()
            return AuditPage(list(rows), int(total), page, page_size)
        except SQLAlchemyError:
            raise AuditReadError() from None

    def get(self, execution_id: str) -> QueryAuditLog | None:
        try:
            return self._session.scalar(select(QueryAuditLog).where(QueryAuditLog.execution_id == execution_id))
        except SQLAlchemyError:
            raise AuditReadError() from None

    def stats(self, filters: AuditFilters) -> AuditStats:
        try:
            row = self._session.execute(_apply(
                select(
                    func.count(),
                    func.coalesce(func.sum(case((QueryAuditLog.outcome == "success", 1), else_=0)), 0),
                    func.coalesce(func.sum(case((QueryAuditLog.outcome == "failure", 1), else_=0)), 0),
                    func.coalesce(func.sum(QueryAuditLog.masked_count), 0),
                    func.avg(QueryAuditLog.duration_ms),
                ).select_from(QueryAuditLog),
                filters,
            )).one()
            total, ok, bad, masked, avg = row
            return AuditStats(int(total), int(ok), int(bad), int(masked), None if avg is None else round(float(avg), 1))
        except SQLAlchemyError:
            raise AuditReadError() from None

    def facets(self) -> tuple[list[str], list[str]]:
        """Distinct connection names and error codes that occur in the log (bounded)."""
        try:
            connections = self._session.scalars(
                select(QueryAuditLog.connection_name)
                .where(QueryAuditLog.connection_name.is_not(None))
                .distinct().order_by(QueryAuditLog.connection_name).limit(MAX_FACET_VALUES)
            ).all()
            codes = self._session.scalars(
                select(QueryAuditLog.error_code)
                .where(QueryAuditLog.error_code.is_not(None))
                .distinct().order_by(QueryAuditLog.error_code).limit(MAX_FACET_VALUES)
            ).all()
            return list(connections), list(codes)
        except SQLAlchemyError:
            raise AuditReadError() from None


__all__ = [
    "AuditFilters", "AuditLogReader", "AuditPage", "AuditReadError", "AuditStats",
    "DEFAULT_PAGE_SIZE", "MAX_PAGE", "MAX_PAGE_SIZE",
]
