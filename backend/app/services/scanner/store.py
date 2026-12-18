"""Persistence of scans and column classifications in the metadata database (never the banking databases).

Rules enforced here and by database constraints:

* every scan keeps its own ``scan_runs`` row and its own ``column_tags`` rows (history is never overwritten);
* exactly one ``column_tags`` row per (connection, schema, table, column) is ``is_active`` (partial unique index);
* a scan becomes ``completed`` in the SAME transaction that stores its results and activates them, so a half-written
  or failed scan can never look complete;
* error summaries are fixed, secret-free category strings.
"""

from __future__ import annotations

import json
import logging
import threading
import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import MaskxError
from app.models.meta import ColumnTag, ScanRun, utcnow
from app.services.scanner.types import Classification, ScanOutcome

logger = logging.getLogger("maskx.scanner")

STALE_AFTER = timedelta(minutes=30)
MAX_ERROR_SUMMARY = 300


class ScanConflictError(MaskxError):
    status_code = 409
    code = "scan_in_progress"


class ScanNotFoundError(MaskxError):
    status_code = 404
    code = "scan_not_found"


# Scans whose job is executing IN THIS PROCESS right now. A scan can legitimately run longer than STALE_AFTER (a big
# schema, a slow database); such a scan must never be declared dead. "Stale" therefore means: still ``running``
# after STALE_AFTER AND no job of this process is working on it (the server restarted or the job was lost).
# Limitation: a scan owned by ANOTHER process that runs longer than STALE_AFTER cannot be told apart from a dead one.
_live_scans: set[str] = set()
_live_lock = threading.Lock()


def mark_live(scan_id: str) -> None:
    with _live_lock:
        _live_scans.add(scan_id)


def mark_finished(scan_id: str) -> None:
    with _live_lock:
        _live_scans.discard(scan_id)


def live_scan_ids() -> frozenset[str]:
    with _live_lock:
        return frozenset(_live_scans)


def _fail_stale(session: Session, connection_name: str) -> None:
    cutoff = utcnow() - STALE_AFTER
    stmt = update(ScanRun).where(
        ScanRun.connection_name == connection_name, ScanRun.status == "running", ScanRun.started_at < cutoff
    )
    live = live_scan_ids()
    if live:
        stmt = stmt.where(ScanRun.scan_id.not_in(live))
    result = session.execute(
        stmt.values(status="failed", completed_at=utcnow(), error_summary="The scan did not finish and was marked failed.")
    )
    if result.rowcount:
        logger.warning("Marked %d stale scan(s) of '%s' as failed.", result.rowcount, connection_name)
    session.commit()
    session.expire_all()


def create_scan_run(
    session: Session, *, connection_name: str, database_type: str, schema_name: str, sample_size: int,
    started_by: str | None,
) -> ScanRun:
    _fail_stale(session, connection_name)
    run = ScanRun(
        scan_id=str(uuid.uuid4()), connection_name=connection_name, database_type=database_type,
        schema_name=schema_name, status="running", started_by=started_by, sample_size=sample_size,
    )
    session.add(run)
    try:
        session.commit()
    except IntegrityError:  # the partial unique index: another scan of this connection is running
        session.rollback()
        raise ScanConflictError("A scan of this connection is already in progress.") from None
    return run


def update_progress(session: Session, scan_id: str, *, tables_total: int | None, tables_scanned: int, columns_scanned: int) -> None:
    values: dict[str, int] = {"tables_scanned": tables_scanned, "columns_scanned": columns_scanned}
    if tables_total is not None:
        values["tables_total"] = tables_total
    session.execute(update(ScanRun).where(ScanRun.scan_id == scan_id, ScanRun.status == "running").values(**values))
    session.commit()
    session.expire_all()


def complete_scan(session: Session, scan_id: str, outcome: ScanOutcome) -> None:
    """Store results, retire the previous active classifications of this connection+schema and mark completed,
    atomically. Any failure rolls everything back."""
    run = session.get(ScanRun, scan_id)
    if run is None or run.status != "running":
        raise ScanNotFoundError("Scan not found.")
    now = utcnow()
    try:
        session.execute(
            update(ColumnTag)
            .where(
                ColumnTag.connection_name == run.connection_name,
                ColumnTag.schema_name == run.schema_name,
                ColumnTag.is_active.is_(True),
            )
            .values(is_active=False)
        )
        session.add_all(
            ColumnTag(
                connection_name=run.connection_name, schema_name=f.schema_name, table_name=f.table_name,
                column_name=f.column_name, detected_type=f.detected_type, classification=f.classification.value,
                confidence_score=f.confidence_score, confidence_level=f.confidence_level.value,
                detection_reasons=json.dumps(list(f.reasons)), scan_id=scan_id, is_active=True,
                created_at=now, updated_at=now,
            )
            for f in outcome.findings
        )
        counts = outcome.counts()
        run.status = "completed"
        run.completed_at = now
        for key, value in counts.items():
            setattr(run, key, value)
        run.tables_total = outcome.tables_scanned
        session.commit()
    except Exception:
        session.rollback()
        raise


def fail_scan(session: Session, scan_id: str, summary: str) -> None:
    session.rollback()
    session.execute(
        update(ScanRun)
        .where(ScanRun.scan_id == scan_id, ScanRun.status == "running")
        .values(status="failed", completed_at=utcnow(), error_summary=summary[:MAX_ERROR_SUMMARY] or "The scan failed.")
    )
    session.commit()
    session.expire_all()  # Core UPDATE: drop stale in-session copies of the run


# --------------------------------------------------------------------------- reads
@dataclass(frozen=True)
class TagFilters:
    connection_name: str | None = None
    schema_name: str | None = None
    table_name: str | None = None
    detected_type: str | None = None
    classification: str | None = None
    confidence_level: str | None = None
    min_score: int | None = None


def _apply(stmt, f: TagFilters):
    if f.connection_name:
        stmt = stmt.where(func.lower(ColumnTag.connection_name) == f.connection_name.lower())
    if f.schema_name:
        stmt = stmt.where(ColumnTag.schema_name == f.schema_name)
    if f.table_name:
        stmt = stmt.where(ColumnTag.table_name == f.table_name)
    if f.detected_type:
        stmt = stmt.where(ColumnTag.detected_type == f.detected_type)
    if f.classification:
        stmt = stmt.where(ColumnTag.classification == f.classification)
    if f.confidence_level:
        stmt = stmt.where(ColumnTag.confidence_level == f.confidence_level)
    if f.min_score is not None:
        stmt = stmt.where(ColumnTag.confidence_score >= f.min_score)
    return stmt


def get_scan(session: Session, scan_id: str) -> ScanRun:
    run = session.get(ScanRun, scan_id)
    if run is None:
        raise ScanNotFoundError("Scan not found.")
    return run


def list_scans(
    session: Session, *, connection_name: str | None, status: str | None, page: int, page_size: int
) -> tuple[list[ScanRun], int]:
    stmt = select(ScanRun)
    if connection_name:
        stmt = stmt.where(func.lower(ScanRun.connection_name) == connection_name.lower())
    if status:
        stmt = stmt.where(ScanRun.status == status)
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = session.scalars(
        stmt.order_by(ScanRun.started_at.desc(), ScanRun.scan_id).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return list(rows), total


_ORDER = (ColumnTag.connection_name, ColumnTag.schema_name, ColumnTag.table_name, ColumnTag.column_name)


def list_scan_results(
    session: Session, scan_id: str, filters: TagFilters, *, page: int, page_size: int
) -> tuple[list[tuple[ColumnTag, str]], int]:
    get_scan(session, scan_id)
    stmt = _apply(select(ColumnTag).where(ColumnTag.scan_id == scan_id), filters)
    return _page(session, stmt, page, page_size)


def list_active_sensitive(
    session: Session, filters: TagFilters, *, page: int, page_size: int
) -> tuple[list[tuple[ColumnTag, str]], int]:
    stmt = select(ColumnTag).where(ColumnTag.is_active.is_(True))
    if not filters.classification:  # default: only columns that are not NON_SENSITIVE
        stmt = stmt.where(ColumnTag.classification != Classification.NON_SENSITIVE.value)
    return _page(session, _apply(stmt, filters), page, page_size)


def _page(session: Session, stmt, page: int, page_size: int) -> tuple[list[tuple[ColumnTag, str]], int]:
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    tags = session.scalars(stmt.order_by(*_ORDER).offset((page - 1) * page_size).limit(page_size)).all()
    types = {
        r.scan_id: r.database_type
        for r in session.scalars(select(ScanRun).where(ScanRun.scan_id.in_({t.scan_id for t in tags})))
    } if tags else {}
    return [(t, types.get(t.scan_id, "")) for t in tags], total


__all__ = [
    "ScanConflictError", "ScanNotFoundError", "TagFilters", "complete_scan", "create_scan_run", "fail_scan",
    "get_scan", "list_active_sensitive", "list_scan_results", "list_scans", "live_scan_ids", "mark_finished",
    "mark_live", "update_progress",
]
