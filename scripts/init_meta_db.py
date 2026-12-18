#!/usr/bin/env python
"""MASKX Phase 2C - explicitly create/verify the internal metadata database (data/maskx_meta.db).

Safe to run repeatedly: only MISSING tables/rows are created; nothing is dropped, altered or overwritten.
The FastAPI application never does this by itself.

What it does (in this order, failing closed at every step):
  1. Validates META_DB_PATH (not the banking SQLite file, not inside Dataset/, plain *.db/.sqlite file).
  2. Inspects an already existing file READ-ONLY and refuses banking tables / unknown tables / non-SQLite files.
  3. Creates missing tables (schema_version, app_users, app_credentials, db_connections and, from schema
     version 2, the Phase 3 scan_runs and column_tags) with foreign keys on. Existing tables are never altered,
     so a version-1 database is upgraded additively by simply re-running this script.
  4. Records the current schema version (7) if absent (older version rows are kept as history).
  5. Seeds users (username/role/...) from users.csv and DB connection descriptors (insert-if-missing).

It never reads or writes passwords. Credentials are created separately with scripts/set_user_password.py.
Schema version 3 (Phase 4A.3) adds the masking_policies and masking_policy_versions tables plus three triggers that
make the version table append-only. A recorded version-2 database is upgraded by an explicit, additive, atomic
(single transaction) v2 -> v3 migration that ONLY this script runs - never the API at start-up. It refuses any other
starting state. BACK UP data/maskx_meta.db FIRST: there is no downgrade; rolling back means restoring that verified
backup. Use --check beforehand: it reports a pending upgrade and writes nothing.
Schema version 4 (Phase 4B.5) adds the append-only query_audit_log table (operational metadata only: no SQL text, no
parameter or result values) by the same kind of explicit, additive, atomic v3 -> v4 migration. Nothing runs it except
this script.
Schema version 5 (Phase 4C.1) adds the append-only risk_events table (sanitised security-event metadata only: no SQL
text, parameters, results or PII) by the same kind of explicit, additive, atomic v4 -> v5 migration.
Schema version 6 (Phase 4C.5) adds risk_policies and risk_policy_history (administrator-managed risk scoring policies,
versioned; ACTIVE/ARCHIVED rows are immutable and nothing is ever deleted) and seeds the single ACTIVE policy
risk-policy-v1 with the Phase 4C.2 weights and thresholds, by the same kind of explicit, atomic v5 -> v6 migration.
Schema version 7 (Phase 4C.6.1) adds risk_policies.scoring_semantics (1 = legacy scoring, 2 = raw-exposure scoring) and
puts it under the frozen-content trigger of activated policies. Every existing policy - the ACTIVE one, the archived ones,
drafts - becomes semantics 1 with all of its weights, thresholds, status and history untouched. It is the first migration
that ALTERS an existing table (one ADD COLUMN, one re-created trigger) instead of only adding tables; it runs in one
transaction, verifies the result before committing, and has no downgrade: BACK UP data/maskx_meta.db FIRST (restoring the
backup is the rollback). Back up and migrate BEFORE starting a backend that contains the version-7 code: the Admin Risk
Policy Manager reads the new column. Nothing but this script runs the migration.

It never connects to PostgreSQL and never opens the banking databases.

    backend\\.venv\\Scripts\\python scripts\\init_meta_db.py --check     # validate only, create nothing
    backend\\.venv\\Scripts\\python scripts\\init_meta_db.py

Exit codes: 0 ok | 1 refused or failed (nothing unsafe was done)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.database import build_meta_engine  # noqa: E402
from app.services.metadata.bootstrap import initialize_meta_database  # noqa: E402
from app.services.metadata.paths import MetaDatabaseError  # noqa: E402
from app.services.metadata.seed import (  # noqa: E402
    DEFAULT_USERS_CSV,
    default_connection_descriptors,
    read_users_csv,
    seed_connection_descriptors,
    seed_users,
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Create/verify the MASKX metadata database (never overwrites data).")
    p.add_argument("--check", action="store_true", help="validate the path and any existing file; create nothing")
    p.add_argument("--users-csv", default=str(DEFAULT_USERS_CSV), help="seed users (username, role, ...); no passwords")
    p.add_argument("--skip-users", action="store_true", help="do not seed users")
    p.add_argument("--skip-connections", action="store_true", help="do not seed connection descriptors")
    return p


def run(args: argparse.Namespace, settings: Settings | None = None, out=print) -> int:
    settings = settings or get_settings()
    # Parse the CSV BEFORE touching the filesystem: a bad seed file must not leave a half-initialised database.
    csv_result = None
    if not args.skip_users:
        csv_result = read_users_csv(Path(args.users_csv))
        out(f"[OK  ] users CSV valid: {len(csv_result.users)} users")
        if csv_result.ignored_columns:
            out(f"[INFO] ignored CSV column(s) (never read): {', '.join(csv_result.ignored_columns)}")
        if csv_result.sensitive_looking_columns:
            out("[WARN] the CSV has password-like column(s); their values were NOT read or stored: "
                + ", ".join(csv_result.sensitive_looking_columns))

    report = initialize_meta_database(settings, check_only=args.check)
    out(f"[OK  ] metadata path is acceptable: {report.db_path}")
    if args.check:
        state = "exists" if report.existing_tables else "does not exist yet (or is empty)"
        out(f"[OK  ] --check: database {state}; nothing was created or changed")
        if report.existing_tables and report.recorded_version is not None and report.recorded_version < 7:
            steps = [
                s for v, s in ((3, "v2 -> v3"), (4, "v3 -> v4"), (5, "v4 -> v5"), (6, "v5 -> v6"), (7, "v6 -> v7"))
                if report.recorded_version < v
            ]
            out(f"[INFO] --check: recorded schema version {report.recorded_version}; running this script without "
                f"--check will apply the additive {' and '.join(steps)} migration(s) (back up the file first; "
                "no downgrade exists)")
        return 0

    out(f"[OK  ] database file {'created' if report.created_file else 'already existed (kept)'}")
    out(f"[OK  ] tables created: {', '.join(report.created_tables) or 'none (all already present)'}")
    if report.migrated:
        out(f"[OK  ] migrated schema v{report.recorded_version} -> v{report.schema_version} (one transaction per step); "
            f"triggers created: {', '.join(report.created_triggers) or 'none'}"
            + (f"; altered in place: {', '.join(report.altered_objects)}" if report.altered_objects else ""))
    out(f"[OK  ] schema version {report.schema_version} "
        f"({'recorded' if report.version_row_created else 'already recorded'}); foreign keys enforced; integrity ok")

    engine = build_meta_engine(settings)
    try:
        with Session(engine) as session, session.begin():
            if csv_result is not None:
                r = seed_users(session, csv_result.users)
                out(f"[OK  ] users: {r.created} created, {r.unchanged} already present, "
                    f"{r.differing} present with different values (left unchanged)")
            if not args.skip_connections:
                created, present = seed_connection_descriptors(session, default_connection_descriptors(settings))
                out(f"[OK  ] connection descriptors: {created} created, {present} already present")
    finally:
        engine.dispose()
    out("[OK  ] done. No passwords were created. Next: scripts/set_user_password.py --username <user>")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except MetaDatabaseError as e:
        print(f"[FAIL] {e}")
        return 1
    except Exception as e:  # never print raw exception text
        print(f"[FAIL] unexpected error ({type(e).__name__}). Nothing unsafe was done; re-run with --check.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
