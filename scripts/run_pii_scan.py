#!/usr/bin/env python
"""MASKX Phase 3 - run one PII scan from the command line (operator tool; the API does the same in the background).

Scans a REGISTERED connection through the Phase 2D connector (read-only SQLite / ``maskx_reader`` PostgreSQL) and
stores the result in a metadata database. Banking data is never modified and sampled values are never printed: the
output lists column names, detected types, classifications, scores and value-free reasons only.

    backend\\.venv\\Scripts\\python scripts\\run_pii_scan.py --connection saffron_bank_sqlite --meta-db <scratch.db>

``--meta-db`` is the metadata database that receives the result. Without it the configured ``META_DB_PATH`` is used,
which must already exist at schema version 2 (``scripts/init_meta_db.py``). A scratch path that does not exist yet is
created (tables + connection descriptors only; no users).

Exit codes: 0 scan completed | 1 refused or scan failed
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.database import build_meta_engine  # noqa: E402
from app.models.meta import ColumnTag, ScanRun, SchemaVersion  # noqa: E402
from app.services.database import get_connector  # noqa: E402
from app.services.metadata.bootstrap import initialize_meta_database  # noqa: E402
from app.services.metadata.paths import MetaDatabaseError  # noqa: E402
from app.services.metadata.seed import default_connection_descriptors, seed_connection_descriptors  # noqa: E402
from app.services.scanner import store  # noqa: E402
from app.services.scanner.service import run_scan_job  # noqa: E402
from app.services.scanner.types import DEFAULT_SAMPLE_SIZE, MAX_SAMPLE_SIZE  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run one PII scan of a registered connection (read-only).")
    p.add_argument("--connection", required=True, help="registered connection name, e.g. saffron_bank_sqlite")
    p.add_argument("--meta-db", help="metadata database that stores the result (default: META_DB_PATH)")
    p.add_argument("--schema", help="schema to scan (default: the connection's default schema)")
    p.add_argument("--sample-size", type=int, default=DEFAULT_SAMPLE_SIZE, help=f"rows per table, 1-{MAX_SAMPLE_SIZE}")
    p.add_argument("--reasons", action="store_true", help="also print the (value-free) detection reasons")
    p.add_argument("--all", action="store_true", help="also list NON_SENSITIVE columns")
    return p


def main(argv: list[str] | None = None, out=print) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    explicit = args.meta_db is not None
    if explicit:
        settings = settings.model_copy(update={"meta_db_path": Path(args.meta_db).resolve()})
    try:
        if explicit and not settings.meta_db_path.exists():
            initialize_meta_database(settings)
            engine = build_meta_engine(settings)
            with Session(engine) as s, s.begin():
                seed_connection_descriptors(s, default_connection_descriptors(settings))
            engine.dispose()
            out("[OK  ] created a scratch metadata database (tables + connection descriptors)")
        else:
            report = initialize_meta_database(settings, check_only=True)
            if not report.existing_tables:
                out("[FAIL] the metadata database does not exist; run scripts/init_meta_db.py first")
                return 1
    except MetaDatabaseError as exc:
        out(f"[FAIL] metadata database refused: {exc}")
        return 1

    engine = build_meta_engine(settings)
    try:
        with Session(engine) as session:
            newest = session.scalar(select(SchemaVersion.version).order_by(SchemaVersion.version.desc()).limit(1))
            if (newest or 0) < 2:
                out("[FAIL] the metadata database is at schema version %s; run scripts/init_meta_db.py to upgrade it" % newest)
                return 1
            connector = get_connector(args.connection, session, settings)
            schema = args.schema or connector.default_schema
            run = store.create_scan_run(
                session, connection_name=args.connection, database_type=connector.database_type.value,
                schema_name=schema, sample_size=args.sample_size, started_by="cli",
            )
            scan_id = run.scan_id
        run_scan_job(scan_id, connector, schema, args.sample_size, lambda: Session(engine))

        with Session(engine) as session:
            run = session.get(ScanRun, scan_id)
            out(f"scan {run.scan_id}: {run.status} ({run.connection_name}, {run.database_type}, schema {run.schema_name})")
            if run.status != "completed":
                out(f"[FAIL] {run.error_summary}")
                return 1
            out(f"tables={run.tables_scanned} columns={run.columns_scanned} detected={run.sensitive_columns_found} "
                f"high={run.high_confidence_count} medium={run.medium_confidence_count} low={run.low_confidence_count} "
                f"review_required={run.review_required_count}")
            tags = session.scalars(
                select(ColumnTag).where(ColumnTag.scan_id == scan_id).order_by(
                    ColumnTag.table_name, ColumnTag.column_name)
            ).all()
            import json

            for t in tags:
                if t.classification == "NON_SENSITIVE" and not args.all:
                    continue
                out(f"{t.table_name}.{t.column_name:<22} {t.detected_type:<22} {t.classification:<24} "
                    f"{t.confidence_score:>3} {t.confidence_level}")
                if args.reasons:
                    for r in json.loads(t.detection_reasons):
                        out(f"      - {r}")
        return 0
    except Exception as exc:  # noqa: BLE001 - fixed message only (the text could carry connection details)
        out(f"[FAIL] {type(exc).__name__}")
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
