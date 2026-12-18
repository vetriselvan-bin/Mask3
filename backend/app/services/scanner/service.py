"""Scan orchestration: connector -> engine -> metadata store. Runs as a background job after the API answered 202.

A scan either completes (results stored and activated atomically) or is marked failed with a fixed, secret-free
category. Exception TEXT is never stored or logged (it could contain connection details or data values).
"""

from __future__ import annotations

import logging
from typing import Callable

from sqlalchemy.orm import Session

from app.services.database.base import DatabaseConnector
from app.services.database.errors import error_category
from app.services.scanner import store
from app.services.scanner.engine import scan_schema

logger = logging.getLogger("maskx.scanner")

SessionFactory = Callable[[], Session]


def run_scan_job(
    scan_id: str,
    connector: DatabaseConnector,
    schema_name: str,
    sample_size: int,
    session_factory: SessionFactory,
) -> None:
    """Execute one scan. Never raises: every outcome is recorded in ``scan_runs``."""
    logger.info("Scan %s started (schema=%s, sample_size=%d).", scan_id, schema_name, sample_size)
    store.mark_live(scan_id)  # a long-running but alive scan must never be declared stale by a later scan request
    try:
        with session_factory() as session:
            try:
                total = len(connector.list_tables(schema_name))
                store.update_progress(session, scan_id, tables_total=total, tables_scanned=0, columns_scanned=0)
                outcome = scan_schema(
                    connector, schema_name, sample_size,
                    progress=lambda t, c: store.update_progress(
                        session, scan_id, tables_total=None, tables_scanned=t, columns_scanned=c
                    ),
                )
                store.complete_scan(session, scan_id, outcome)
                counts = outcome.counts()
                logger.info(
                    "Scan %s completed: %d table(s), %d column(s), %d sensitive.", scan_id,
                    counts["tables_scanned"], counts["columns_scanned"], counts["sensitive_columns_found"],
                )
            except Exception as exc:  # noqa: BLE001 - recorded, never re-raised into the worker
                summary = f"Scan failed: {error_category(exc)}."
                logger.error("Scan %s failed (%s).", scan_id, type(exc).__name__)
                store.fail_scan(session, scan_id, summary)
    except Exception as exc:  # the metadata database itself is unavailable
        logger.error("Scan %s could not record its outcome (%s).", scan_id, type(exc).__name__)
    finally:
        store.mark_finished(scan_id)
