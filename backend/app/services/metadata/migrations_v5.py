"""Explicit metadata schema migration 4 -> 5 (Phase 4C.1): the append-only ``risk_events`` table.

Same contract as the previous (version 3 to 4) migration in ``migrations_v4``: explicit (never called from FastAPI start-up), strictly versioned
(it accepts a version-4 database and nothing else), additive (it creates exactly one table, its declared indexes and
three append-only triggers, plus one ``schema_version`` row) and atomic (one ``BEGIN IMMEDIATE`` transaction; any
failure rolls the database back to exactly its previous state). Nothing is dropped, altered or rewritten - users,
credentials, connections, scan data, policies, policy versions and query audit records are all preserved (their row
counts are verified) - and there is no downgrade (rollback = restore a verified pre-migration backup).

Fail-closed refusals (nothing is written): wrong or missing schema version, a version-5 row already present, missing
or unexpected tables, any existing table / trigger whose structure differs from the models, stray views, objects that
collide with the new names, or any verification failure after the DDL (which rolls the transaction back).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from sqlalchemy.engine import Connection

from app.core.config import Settings
from app.models.meta import (
    AUDIT_TABLE_NAMES,
    POLICY_TABLE_NAMES,
    RISK_EVENT_TRIGGERS,
    RISK_TABLE_NAMES,
    RiskEvent,
)
from app.services.metadata.migrations import (
    LEGACY_TABLE_NAMES,
    MigrationError,
    MigrationReport,
    _build_migration_engine,
)
from app.services.metadata.paths import (
    MetaDatabaseStateError,
    inspect_existing_database,
    validate_meta_db_path,
)
from app.services.metadata.schema_check import (
    _master,
    _rows,
    audit_schema_problems,
    v5_layer_problems,
    legacy_schema_problems,
    unexpected_object_problems,
)

SOURCE_VERSION = 4
TARGET_VERSION = 5
TARGET_DESCRIPTION = (
    "Phase 4C.1 risk events: risk_events (+ append-only triggers); additive, no existing table changed"
)
V4_TABLE_NAMES = frozenset(LEGACY_TABLE_NAMES | POLICY_TABLE_NAMES | AUDIT_TABLE_NAMES)


def v5_schema_problems(path: Path) -> list[str]:
    """Everything wrong with an existing version-5 database file (opened READ-ONLY): policy, audit and risk tables,
    every append-only trigger and any version-1/2 table that exists. Nothing is created or repaired."""
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            return v5_layer_problems(con) + legacy_schema_problems(con, require_present=False)
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MetaDatabaseStateError(f"The metadata schema could not be inspected ({type(e).__name__}).") from e


def preflight_v4_to_v5(path: Path) -> None:
    """Run every migration precondition against the file READ-ONLY (used by ``--check``); raises if it would refuse."""
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            _check_preconditions(con)
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MigrationError(f"The metadata schema could not be inspected ({type(e).__name__}).") from e


def _check_preconditions(conn: Any) -> None:
    master = _master(conn)
    tables = {name for kind, name, _, _ in master if kind == "table"}
    if "schema_version" not in tables:
        raise MigrationError("Refusing to migrate: the database has no schema_version table.")
    versions = sorted(int(r[0]) for r in _rows(conn, "SELECT version FROM schema_version"))
    if TARGET_VERSION in versions or (versions and versions[-1] >= TARGET_VERSION):
        raise MigrationError(
            f"Refusing to migrate: the database already records schema version {versions[-1]} "
            f"(this migration only upgrades version {SOURCE_VERSION} to {TARGET_VERSION})."
        )
    if not versions or versions[-1] != SOURCE_VERSION:
        found = versions[-1] if versions else "none"
        raise MigrationError(
            f"Refusing to migrate: expected schema version {SOURCE_VERSION} but found {found}. "
            "Only a version-4 database can be upgraded to version 5."
        )
    missing = sorted(V4_TABLE_NAMES - tables)
    unexpected = sorted(tables - V4_TABLE_NAMES)
    if missing or unexpected:
        raise MigrationError(
            "Refusing to migrate: the database does not have exactly the version-4 tables "
            f"(missing: {missing}, unexpected: {unexpected})."
        )
    new_names = set(RISK_TABLE_NAMES) | set(RISK_EVENT_TRIGGERS) | {i.name for i in RiskEvent.__table__.indexes}
    clash = sorted({name for _, name, _, _ in master} & new_names)
    if clash:
        raise MigrationError(f"Refusing to migrate: objects with the new names already exist ({', '.join(clash)}).")
    problems = audit_schema_problems(conn) + legacy_schema_problems(conn) + unexpected_object_problems(conn)
    if problems:
        raise MigrationError(
            "Refusing to migrate: the existing version-4 schema does not match the expected schema ("
            + "; ".join(problems)
            + "). Nothing was modified."
        )


def _verify_after(conn: Connection, before: list[tuple], counts_before: dict[str, int], report: MigrationReport) -> None:
    after = _master(conn)
    after_set = set(after)
    if [o for o in before if o not in after_set]:
        raise MigrationError("Verification failed: an existing schema object was changed or removed.")
    added = [o for o in after if o not in set(before)]
    added_tables = sorted(n for k, n, _, _ in added if k == "table")
    added_triggers = sorted(n for k, n, _, _ in added if k == "trigger")
    if added_tables != sorted(RISK_TABLE_NAMES):
        raise MigrationError("Verification failed: the set of new tables is not exactly the risk events table.")
    if added_triggers != sorted(RISK_EVENT_TRIGGERS):
        raise MigrationError("Verification failed: the set of new triggers is not the expected append-only triggers.")
    if [o for o in added if o[0] not in ("table", "trigger", "index")] or any(
        o[0] == "index" and o[2] not in RISK_TABLE_NAMES for o in added
    ):
        raise MigrationError("Verification failed: unexpected schema objects were created.")
    problems = v5_layer_problems(conn)
    if problems:
        raise MigrationError("Verification failed: " + "; ".join(problems))
    for table, n in counts_before.items():
        now = conn.exec_driver_sql(f'SELECT count(*) FROM "{table}"').scalar()
        if now != (n + 1 if table == "schema_version" else n):
            raise MigrationError(f"Verification failed: row count of existing table '{table}' changed.")
    for table in RISK_TABLE_NAMES:
        if conn.exec_driver_sql(f'SELECT count(*) FROM "{table}"').scalar() != 0:
            raise MigrationError("Verification failed: a new table is not empty.")
    if conn.exec_driver_sql("PRAGMA foreign_keys").scalar() != 1:
        raise MigrationError("Verification failed: foreign key enforcement is not on.")
    if conn.exec_driver_sql("PRAGMA foreign_key_check").first() is not None:
        raise MigrationError("Verification failed: foreign key violations were found.")
    if conn.exec_driver_sql("PRAGMA integrity_check").scalar() != "ok":
        raise MigrationError("Verification failed: the SQLite integrity check did not pass.")
    report.created_tables = added_tables
    report.created_triggers = added_triggers
    report.created_indexes = sorted(n for k, n, _, _ in added if k == "index" and not n.startswith("sqlite_"))
    report.preserved_row_counts = dict(counts_before)


def migrate_v4_to_v5(settings: Settings) -> MigrationReport:
    """Upgrade the configured metadata database from schema version 4 to 5, atomically. See the module docstring."""
    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)  # read-only; refuses banking/unknown tables and non-SQLite files
    if not state.exists or state.empty or not state.tables:
        raise MigrationError("Refusing to migrate: there is no existing version-4 metadata database at META_DB_PATH.")

    engine = _build_migration_engine(settings)
    report = MigrationReport(from_version=SOURCE_VERSION, to_version=TARGET_VERSION)
    try:
        with engine.begin() as conn:  # BEGIN IMMEDIATE ... COMMIT, or ROLLBACK if anything below raises
            _check_preconditions(conn)
            before = _master(conn)
            counts_before = {
                t: conn.exec_driver_sql(f'SELECT count(*) FROM "{t}"').scalar() for t in sorted(V4_TABLE_NAMES)
            }
            RiskEvent.__table__.create(bind=conn, checkfirst=False)  # + indexes + triggers (after_create)
            conn.exec_driver_sql(
                "INSERT INTO schema_version (version, description) VALUES (?, ?)", (TARGET_VERSION, TARGET_DESCRIPTION)
            )
            _verify_after(conn, before, counts_before, report)
    finally:
        engine.dispose()
    return report
