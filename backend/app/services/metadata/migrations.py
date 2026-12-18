"""Explicit metadata schema migrations (Phase 4A.3). Never called from FastAPI start-up.

``migrate_v2_to_v3`` is the **only** supported way to add the masking-policy tables to an existing version-2 metadata
database. It is strictly versioned (it accepts a version-2 database and nothing else), additive (it creates exactly
two tables, their declared indexes and three triggers, plus one ``schema_version`` row) and transactional: everything
happens inside one ``BEGIN IMMEDIATE`` transaction - SQLite DDL is transactional - so a failure at any point rolls the
database back to exactly its previous state. Nothing is dropped, altered or rewritten, and there is no downgrade
(rollback = restore a verified pre-migration backup).

Fail-closed refusals (nothing is written): wrong/missing schema version, a version-3 row already present, missing or
unexpected tables, any existing table whose structure differs from the models (columns, CHECK constraints, foreign
keys and their ON DELETE behaviour, indexes - see ``schema_check``), stray views, pre-existing triggers or objects
that collide with the new names, or any verification failure after the DDL (which rolls the transaction back).
All of these checks are read-only and happen before the first object is created.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Connection, Engine

from app.core.config import Settings
from app.core.database import build_meta_url
from app.models.meta import (
    AUDIT_TABLE_NAMES,
    META_TABLE_NAMES,
    POLICY_TABLE_NAMES,
    POLICY_VERSION_TRIGGERS,
    RISK_POLICY_TABLE_NAMES,
    RISK_TABLE_NAMES,
    MaskingPolicy,
    MaskingPolicyVersion,
)
from app.services.metadata.paths import (
    MetaDatabaseStateError,
    inspect_existing_database,
    validate_meta_db_path,
)
from app.services.metadata.schema_check import (
    _master,
    _rows,
    legacy_schema_problems,
    policy_schema_problems,
    unexpected_object_problems,
)

SOURCE_VERSION = 2
TARGET_VERSION = 3
TARGET_DESCRIPTION = (
    "Phase 4A masking policies: masking_policies, masking_policy_versions (+ append-only triggers); "
    "additive, no existing table changed"
)

# Tables of schema versions 1 and 2 (everything except the policy tables).
LEGACY_TABLE_NAMES = frozenset(
    META_TABLE_NAMES - POLICY_TABLE_NAMES - AUDIT_TABLE_NAMES - RISK_TABLE_NAMES - RISK_POLICY_TABLE_NAMES
)
EXPECTED_TRIGGER_NAMES = frozenset(POLICY_VERSION_TRIGGERS)


class MigrationError(MetaDatabaseStateError):
    """The migration was refused or failed. Messages never contain secrets or row data."""


@dataclass
class MigrationReport:
    from_version: int = SOURCE_VERSION
    to_version: int = TARGET_VERSION
    created_tables: list[str] = field(default_factory=list)
    created_indexes: list[str] = field(default_factory=list)
    created_triggers: list[str] = field(default_factory=list)
    altered_objects: list[str] = field(default_factory=list)  # existing objects changed in place (version 7 onwards)
    preserved_row_counts: dict[str, int] = field(default_factory=dict)


# ---------------------------------------------------------------------------------------------------------------
# read-only helpers
# ---------------------------------------------------------------------------------------------------------------
def read_schema_versions(path: Path) -> tuple[int, ...]:
    """Recorded schema versions of an existing database, opened READ-ONLY (``()`` if there is no version table)."""
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            has = con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'").fetchone()
            if not has:
                return ()
            return tuple(sorted(int(r[0]) for r in con.execute("SELECT version FROM schema_version")))
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MetaDatabaseStateError(f"The schema version could not be read ({type(e).__name__}).") from e


def v3_schema_problems(path: Path) -> list[str]:
    """Everything wrong with an existing version-3 database file. The file is opened READ-ONLY (``mode=ro``).

    The policy tables must be present and exact (columns, CHECKs, foreign keys, indexes, append-only triggers); any
    version-1/2 table that exists must be exact too. Nothing is created or repaired here.
    """
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            return (
                policy_schema_problems(con)
                + legacy_schema_problems(con, require_present=False)
            )
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MetaDatabaseStateError(f"The metadata schema could not be inspected ({type(e).__name__}).") from e


def preflight_v2_to_v3(path: Path) -> None:
    """Run every migration precondition against the file READ-ONLY (used by ``--check``); raises if it would refuse."""
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            _check_preconditions(con)
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MigrationError(f"The metadata schema could not be inspected ({type(e).__name__}).") from e


# ---------------------------------------------------------------------------------------------------------------
# the migration
# ---------------------------------------------------------------------------------------------------------------
def _build_migration_engine(settings: Settings) -> Engine:
    """A dedicated engine whose transactions are explicit (``BEGIN IMMEDIATE``) so that DDL is atomic in SQLite."""
    engine = create_engine(build_meta_url(settings), future=True)

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _record):  # noqa: ANN001
        dbapi_conn.isolation_level = None  # the driver must not open/close transactions behind our back
        cur = dbapi_conn.cursor()
        try:
            cur.execute("PRAGMA foreign_keys = ON")
        finally:
            cur.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn):  # noqa: ANN001
        conn.exec_driver_sql("BEGIN IMMEDIATE")  # take the write lock now; fail fast if the file is busy

    return engine


def _check_preconditions(conn: Any) -> None:
    """Every reason to refuse, evaluated against a SQLAlchemy connection or a read-only sqlite3 one. Writes nothing."""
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
            "Only a version-2 database can be upgraded to version 3."
        )
    missing = sorted(LEGACY_TABLE_NAMES - tables)
    unexpected = sorted(tables - LEGACY_TABLE_NAMES)
    if missing or unexpected:
        raise MigrationError(
            "Refusing to migrate: the database does not have exactly the version-2 tables "
            f"(missing: {missing}, unexpected: {unexpected})."
        )
    new_names = set(POLICY_TABLE_NAMES) | set(EXPECTED_TRIGGER_NAMES)
    for model in (MaskingPolicy, MaskingPolicyVersion):
        new_names |= {i.name for i in model.__table__.indexes}
    clash = sorted({name for _, name, _, _ in master} & new_names)
    if clash:
        raise MigrationError(f"Refusing to migrate: objects with the new names already exist ({', '.join(clash)}).")
    if any(kind == "trigger" for kind, _, _, _ in master):
        raise MigrationError("Refusing to migrate: the version-2 database unexpectedly contains triggers.")
    # Deep structural comparison of every existing table (columns, CHECKs, foreign keys, indexes) with the models,
    # plus stray objects such as views. Done last so the specific refusals above keep their precise messages.
    problems = legacy_schema_problems(conn) + unexpected_object_problems(conn)
    if problems:
        raise MigrationError(
            "Refusing to migrate: the existing version-2 schema does not match the expected schema ("
            + "; ".join(problems)
            + "). Nothing was modified."
        )


def _create_v3_schema(conn: Connection) -> None:
    """Create the two tables (each with its indexes) and, through the table's ``after_create`` events, the triggers."""
    for model in (MaskingPolicy, MaskingPolicyVersion):  # parent first
        model.__table__.create(bind=conn, checkfirst=False)


def _record_version(conn: Connection) -> None:
    conn.exec_driver_sql(
        "INSERT INTO schema_version (version, description) VALUES (?, ?)", (TARGET_VERSION, TARGET_DESCRIPTION)
    )


def _verify_after(conn: Connection, before: list[tuple], counts_before: dict[str, int], report: MigrationReport) -> None:
    """Prove the migration was purely additive and the result is sound; raising here rolls everything back."""
    after = _master(conn)
    after_set = set(after)
    missing = [o for o in before if o not in after_set]
    if missing:
        raise MigrationError("Verification failed: an existing schema object was changed or removed.")

    added = [o for o in after if o not in set(before)]
    added_tables = sorted(n for k, n, _, _ in added if k == "table")
    added_triggers = sorted(n for k, n, _, _ in added if k == "trigger")
    if added_tables != sorted(POLICY_TABLE_NAMES):
        raise MigrationError("Verification failed: the set of new tables is not exactly the two policy tables.")
    if added_triggers != sorted(EXPECTED_TRIGGER_NAMES):
        raise MigrationError("Verification failed: the set of new triggers is not the expected append-only triggers.")
    other = [o for o in added if o[0] not in ("table", "trigger", "index")]
    if other or any(o[0] == "index" and o[2] not in POLICY_TABLE_NAMES for o in added):
        raise MigrationError("Verification failed: unexpected schema objects were created.")

    problems = policy_schema_problems(conn)
    if problems:
        raise MigrationError("Verification failed: " + "; ".join(problems))

    for table, n in counts_before.items():
        now = conn.exec_driver_sql(f'SELECT count(*) FROM "{table}"').scalar()
        expected = n + 1 if table == "schema_version" else n
        if now != expected:
            raise MigrationError(f"Verification failed: row count of existing table '{table}' changed.")
    for table in POLICY_TABLE_NAMES:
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


def migrate_v2_to_v3(settings: Settings) -> MigrationReport:
    """Upgrade the configured metadata database from schema version 2 to 3, atomically. See the module docstring."""
    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)  # read-only; refuses banking/unknown tables and non-SQLite files
    if not state.exists or state.empty or not state.tables:
        raise MigrationError("Refusing to migrate: there is no existing version-2 metadata database at META_DB_PATH.")

    engine = _build_migration_engine(settings)
    report = MigrationReport()
    try:
        with engine.begin() as conn:  # BEGIN IMMEDIATE ... COMMIT, or ROLLBACK if anything below raises
            _check_preconditions(conn)
            before = _master(conn)
            counts_before = {
                t: conn.exec_driver_sql(f'SELECT count(*) FROM "{t}"').scalar() for t in sorted(LEGACY_TABLE_NAMES)
            }
            _create_v3_schema(conn)
            _record_version(conn)
            _verify_after(conn, before, counts_before, report)
    finally:
        engine.dispose()
    return report
