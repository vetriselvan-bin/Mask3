"""Explicit metadata schema migration 6 -> 7 (Phase 4C.6.1.1): ``risk_policies.scoring_semantics``.

Same contract as the earlier migrations: explicit (never called from FastAPI start-up), strictly versioned (it accepts a
version-6 database and nothing else), atomic (one ``BEGIN IMMEDIATE`` transaction; any failure rolls the database back
to exactly its previous state) and verified before it commits.

What it changes - exactly two schema objects, no table is created, copied or dropped:

1. ``ALTER TABLE risk_policies ADD COLUMN scoring_semantics INTEGER NOT NULL DEFAULT 1`` with the named CHECK
   ``ck_rp_scoring_semantics`` (1 = legacy scoring, 2 = raw-exposure scoring). SQLite applies the DEFAULT to the existing
   rows without rewriting or UPDATE-ing them, so every existing policy - the ACTIVE one, the ARCHIVED ones, drafts - is
   semantics 1, with its weights, thresholds, status, ids, revision, creator and timestamps untouched. The seeded
   ``risk-policy-v1`` is therefore semantics 1 as well.
2. ``trg_rp_frozen_content`` is dropped and re-created with ``scoring_semantics`` added to the frozen definition, so
   an ACTIVE or ARCHIVED policy can no longer change its semantics (a DRAFT still can). The new trigger text is exactly
   the one in the models.

Plus one ``schema_version`` row. ``risk_policy_history`` and every other table, index and trigger are not touched, no
policy is created or activated, no event is written, and nothing is rescored: scores are computed at read time and
this migration changes no scoring behaviour. There is NO downgrade (dropping the column would lose which semantics an
activated policy had been using); rollback = restore the verified pre-migration backup.

Fail-closed refusals (nothing is written): wrong or missing schema version (a database that already records 7, or
newer, is refused - re-running is a safe no-op for the file), missing or unexpected tables, any existing table / trigger
whose structure differs from the version-6 schema (that includes an already existing ``scoring_semantics`` column or
check), stray views, a risk policy store that does not hold exactly one ACTIVE policy, or any verification failure after
the DDL (which rolls the transaction back).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from sqlalchemy.engine import Connection

from app.core.config import Settings
from app.models.meta import (
    LEGACY_SCORING_SEMANTICS,
    RISK_POLICY_TABLE_NAMES,
    RISK_POLICY_TRIGGERS,
    RISK_SCORING_SEMANTICS,
    RISK_TABLE_NAMES,
)
from app.services.metadata.migrations import (
    MigrationError,
    MigrationReport,
    _build_migration_engine,
)
from app.services.metadata.migrations_v5 import V4_TABLE_NAMES
from app.services.metadata.paths import (
    MetaDatabaseStateError,
    inspect_existing_database,
    validate_meta_db_path,
)
from app.services.metadata.schema_check import (
    SCORING_SEMANTICS_CHECK,
    SCORING_SEMANTICS_COLUMN,
    _master,
    _rows,
    current_schema_problems,
    legacy_schema_problems,
    unexpected_object_problems,
)

SOURCE_VERSION = 6
TARGET_VERSION = 7
TARGET_DESCRIPTION = (
    "Phase 4C.6.1 scoring semantics: risk_policies.scoring_semantics (1 legacy, 2 raw exposure; existing policies = 1; "
    "included in the frozen policy content); additive, no table created or dropped"
)
V6_TABLE_NAMES = frozenset(V4_TABLE_NAMES | RISK_TABLE_NAMES | RISK_POLICY_TABLE_NAMES)
TABLE = "risk_policies"
FROZEN_TRIGGER = "trg_rp_frozen_content"
# the only two schema objects this migration may change (sqlite_master type, name)
CHANGED_OBJECTS = frozenset({("table", TABLE), ("trigger", FROZEN_TRIGGER)})

ADD_COLUMN_SQL = (
    f"ALTER TABLE {TABLE} ADD COLUMN {SCORING_SEMANTICS_COLUMN} INTEGER NOT NULL DEFAULT {LEGACY_SCORING_SEMANTICS} "
    f"CONSTRAINT {SCORING_SEMANTICS_CHECK} CHECK ({SCORING_SEMANTICS_COLUMN} IN "
    f"({', '.join(str(v) for v in RISK_SCORING_SEMANTICS)}))"
)
# every column of risk_policies as version 6 had them, in a fixed order (used to prove nothing else changed)
V6_COLUMNS = (
    "id", "policy_version", "policy_name", "description", "scoring_weights", "low_max", "medium_min", "medium_max",
    "high_min", "maximum_score", "status", "revision", "change_reason", "cloned_from_id", "created_by", "created_at",
    "updated_by", "updated_at", "activated_by", "activated_at", "archived_at",
)


def v7_schema_problems(path: Path) -> list[str]:
    """Everything wrong with an existing version-7 database file (opened READ-ONLY): every table, every trigger (the
    version-7 frozen-content trigger included) and any version-1/2 table that exists, plus the risk policy store itself
    (exactly one ACTIVE policy, every ``scoring_semantics`` a legal value). Nothing is repaired."""
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            return (
                current_schema_problems(con)
                + legacy_schema_problems(con, require_present=False)
                + _store_problems(con)
            )
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MetaDatabaseStateError(f"The metadata schema could not be inspected ({type(e).__name__}).") from e


def _store_problems(conn: Any) -> list[str]:
    try:
        active = _rows(conn, f"SELECT count(*) FROM {TABLE} WHERE status = 'ACTIVE'")[0][0]
    except sqlite3.DatabaseError:
        return []  # a missing table is reported by the shape checks
    problems = [] if active == 1 else [f"risk_policies must hold exactly one ACTIVE policy (found {active})"]
    try:
        bad = _rows(
            conn,
            f"SELECT count(*) FROM {TABLE} WHERE {SCORING_SEMANTICS_COLUMN} IS NULL OR typeof({SCORING_SEMANTICS_COLUMN}) "
            f"<> 'integer' OR {SCORING_SEMANTICS_COLUMN} NOT IN ({', '.join(str(v) for v in RISK_SCORING_SEMANTICS)})",
        )[0][0]
    except sqlite3.DatabaseError:
        return problems  # the column is missing: reported by the shape checks
    if bad:
        problems.append("risk_policies holds a policy with an invalid scoring_semantics")
    return problems


def preflight_v6_to_v7(path: Path) -> None:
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
            "Only a version-6 database can be upgraded to version 7."
        )
    missing = sorted(V6_TABLE_NAMES - tables)
    unexpected = sorted(tables - V6_TABLE_NAMES)
    if missing or unexpected:
        raise MigrationError(
            "Refusing to migrate: the database does not have exactly the version-6 tables "
            f"(missing: {missing}, unexpected: {unexpected})."
        )
    # the strict version-6 shape: that also refuses a risk_policies table that already has the new column / check, and
    # a frozen-content trigger that is not exactly the version-6 one
    problems = (
        current_schema_problems(conn, version=6) + legacy_schema_problems(conn) + unexpected_object_problems(conn)
        + _active_policy_problems(conn)
    )
    if problems:
        raise MigrationError(
            "Refusing to migrate: the existing version-6 schema does not match the expected schema ("
            + "; ".join(problems)
            + "). Nothing was modified."
        )


def _active_policy_problems(conn: Any) -> list[str]:
    active = _rows(conn, f"SELECT count(*) FROM {TABLE} WHERE status = 'ACTIVE'")[0][0]
    return [] if active == 1 else [f"risk_policies must hold exactly one ACTIVE policy (found {active})"]


def _policy_snapshot(conn: Any) -> list[tuple]:
    """Every version-6 column of every policy row and every history row, in a fixed order (the 'before' evidence)."""
    cols = ", ".join(V6_COLUMNS)
    return [tuple(r) for r in _rows(conn, f"SELECT {cols} FROM {TABLE} ORDER BY id")]


def _history_snapshot(conn: Any) -> list[tuple]:
    return [tuple(r) for r in _rows(conn, "SELECT * FROM risk_policy_history ORDER BY id")]


def _verify_after(
    conn: Connection,
    before: list[tuple],
    counts_before: dict[str, int],
    policies_before: list[tuple],
    history_before: list[tuple],
    report: MigrationReport,
) -> None:
    after = _master(conn)
    before_set = set(before)
    # no schema object may be added or removed, and exactly the policy table and the frozen-content trigger may differ
    if {(k, n) for k, n, _, _ in after} != {(k, n) for k, n, _, _ in before}:
        raise MigrationError("Verification failed: the set of schema objects changed.")
    changed = {(k, n) for k, n, tbl, sql in after if (k, n, tbl, sql) not in before_set}
    if changed != set(CHANGED_OBJECTS):
        raise MigrationError("Verification failed: the migration did not change exactly the expected schema objects.")
    problems = current_schema_problems(conn)  # the version-7 shape, exact column / CHECK / trigger text
    if problems:
        raise MigrationError("Verification failed: " + "; ".join(problems))
    # the one trigger is exactly the model's text and now covers the new column
    trigger_sql = _sql(after, "trigger", FROZEN_TRIGGER) or ""
    if " ".join(trigger_sql.split()) != " ".join(RISK_POLICY_TRIGGERS[FROZEN_TRIGGER].split()) or (
        f"NEW.{SCORING_SEMANTICS_COLUMN} IS NOT OLD.{SCORING_SEMANTICS_COLUMN}" not in trigger_sql
    ):
        raise MigrationError("Verification failed: the frozen-content trigger does not protect scoring_semantics.")
    for table, n in counts_before.items():
        now = conn.exec_driver_sql(f'SELECT count(*) FROM "{table}"').scalar()
        if now != (n + 1 if table == "schema_version" else n):
            raise MigrationError(f"Verification failed: row count of table '{table}' changed.")
    # every policy keeps every version-6 value; every one of them is semantics 1; nothing else about them changed
    if _policy_snapshot(conn) != policies_before:
        raise MigrationError("Verification failed: an existing policy row was changed.")
    semantics = conn.exec_driver_sql(
        f"SELECT id, {SCORING_SEMANTICS_COLUMN}, typeof({SCORING_SEMANTICS_COLUMN}) FROM {TABLE} ORDER BY id"
    ).fetchall()
    if [tuple(r) for r in semantics] != [(row[0], LEGACY_SCORING_SEMANTICS, "integer") for row in policies_before]:
        raise MigrationError("Verification failed: an existing policy is not scoring semantics 1.")
    if _history_snapshot(conn) != history_before:
        raise MigrationError("Verification failed: the policy history changed.")
    if conn.exec_driver_sql(f"SELECT count(*) FROM {TABLE} WHERE status = 'ACTIVE'").scalar() != 1:
        raise MigrationError("Verification failed: the risk policy store does not hold exactly one ACTIVE policy.")
    if conn.exec_driver_sql("PRAGMA foreign_keys").scalar() != 1:
        raise MigrationError("Verification failed: foreign key enforcement is not on.")
    if conn.exec_driver_sql("PRAGMA foreign_key_check").first() is not None:
        raise MigrationError("Verification failed: foreign key violations were found.")
    if conn.exec_driver_sql("PRAGMA integrity_check").scalar() != "ok":
        raise MigrationError("Verification failed: the SQLite integrity check did not pass.")
    report.created_tables = []
    report.created_triggers = []
    report.created_indexes = []
    report.altered_objects = sorted(f"{k} {n}" for k, n in changed)
    report.preserved_row_counts = dict(counts_before)


def _sql(master: list[tuple], kind: str, name: str) -> str | None:
    return next((s for k, n, _, s in master if (k, n) == (kind, name)), None)


def migrate_v6_to_v7(settings: Settings) -> MigrationReport:
    """Upgrade the configured metadata database from schema version 6 to 7, atomically. See the module docstring."""
    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)  # read-only; refuses banking/unknown tables and non-SQLite files
    if not state.exists or state.empty or not state.tables:
        raise MigrationError("Refusing to migrate: there is no existing version-6 metadata database at META_DB_PATH.")

    engine = _build_migration_engine(settings)
    report = MigrationReport(from_version=SOURCE_VERSION, to_version=TARGET_VERSION)
    try:
        with engine.begin() as conn:  # BEGIN IMMEDIATE ... COMMIT, or ROLLBACK if anything below raises
            _check_preconditions(conn)
            before = _master(conn)
            counts_before = {
                t: conn.exec_driver_sql(f'SELECT count(*) FROM "{t}"').scalar() for t in sorted(V6_TABLE_NAMES)
            }
            policies_before = _policy_snapshot(conn)
            history_before = _history_snapshot(conn)
            conn.exec_driver_sql(ADD_COLUMN_SQL)
            conn.exec_driver_sql(f"DROP TRIGGER {FROZEN_TRIGGER}")
            conn.exec_driver_sql(RISK_POLICY_TRIGGERS[FROZEN_TRIGGER])
            conn.exec_driver_sql(
                "INSERT INTO schema_version (version, description) VALUES (?, ?)", (TARGET_VERSION, TARGET_DESCRIPTION)
            )
            _verify_after(conn, before, counts_before, policies_before, history_before, report)
    finally:
        engine.dispose()
    return report
