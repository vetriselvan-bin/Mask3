"""Explicit metadata schema migration 5 -> 6 (Phase 4C.5): administrator-managed risk policies.

Same contract as the previous (version 4 to 5) migration in ``migrations_v5``: explicit (never called from FastAPI
start-up), strictly versioned (it accepts a version-5 database and nothing else), additive (it creates exactly two
tables - ``risk_policies`` and ``risk_policy_history`` - their declared indexes and immutability / append-only
triggers, and one ``schema_version`` row) and atomic (one ``BEGIN IMMEDIATE`` transaction; any failure rolls the
database back to exactly its previous state). Nothing is dropped, altered or rewritten: users, credentials,
connections, scan data, masking policies, query audit records and risk events are all preserved (their row counts are
verified), and there is no downgrade (rollback = restore a verified pre-migration backup).

The migration seeds exactly one ACTIVE policy, ``risk-policy-v1``, holding the Phase 4C.2 weights and thresholds
(30/25/20/15/10 and LOW 0-29, MEDIUM 30-59, HIGH 60-100), so scoring and enforcement behave exactly as before until an
administrator activates a different version. Without the seed (or with a damaged store) the application refuses to
assess risk and fails closed.

Fail-closed refusals (nothing is written): wrong or missing schema version, a version-6 row already present, missing or
unexpected tables, any existing table / trigger whose structure differs from the models, stray views, objects that
collide with the new names, or any verification failure after the DDL (which rolls the transaction back).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from sqlalchemy.engine import Connection

from app.core.config import Settings
from app.models.meta import (
    DEFAULT_RISK_POLICY_SEED,
    RISK_POLICY_HISTORY_TRIGGERS,
    RISK_POLICY_TABLE_NAMES,
    RISK_POLICY_TRIGGERS_V6,
    RISK_TABLE_NAMES,
    RiskPolicy,
    RiskPolicyHistory,
    default_risk_policy_insert_sql,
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
    _master,
    _rows,
    current_schema_problems,
    legacy_schema_problems,
    unexpected_object_problems,
    v5_layer_problems,
)

SOURCE_VERSION = 5
TARGET_VERSION = 6
TARGET_DESCRIPTION = (
    "Phase 4C.5 risk policies: risk_policies, risk_policy_history (+ immutability triggers; seeds risk-policy-v1); "
    "additive, no existing table changed"
)
V5_TABLE_NAMES = frozenset(V4_TABLE_NAMES | RISK_TABLE_NAMES)
NEW_TRIGGERS = frozenset(RISK_POLICY_TRIGGERS_V6) | frozenset(RISK_POLICY_HISTORY_TRIGGERS)

# ``risk_policies`` exactly as schema version 6 defined it. It is written out here (instead of being generated from the
# current model) because the model describes the CURRENT schema: since version 7 it carries one more column, and a
# migration must keep producing the schema of ITS version. ``v6_schema_problems`` compares the result with the model
# (minus exactly ``scoring_semantics``), so this text cannot drift from it unnoticed.
V6_RISK_POLICIES_DDL = (
    "CREATE TABLE risk_policies ("
    "id INTEGER NOT NULL, policy_version VARCHAR(40) NOT NULL, policy_name VARCHAR(120) NOT NULL, "
    "description VARCHAR(500), scoring_weights TEXT NOT NULL, low_max INTEGER NOT NULL, medium_min INTEGER NOT NULL, "
    "medium_max INTEGER NOT NULL, high_min INTEGER NOT NULL, maximum_score INTEGER DEFAULT '100' NOT NULL, "
    "status VARCHAR(8) DEFAULT 'DRAFT' NOT NULL, revision INTEGER DEFAULT '1' NOT NULL, "
    "change_reason VARCHAR(300) NOT NULL, cloned_from_id INTEGER, created_by VARCHAR(64) NOT NULL, "
    "created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, updated_by VARCHAR(64) NOT NULL, "
    "updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL, activated_by VARCHAR(64), activated_at DATETIME, "
    "archived_at DATETIME, PRIMARY KEY (id), "
    "CONSTRAINT uq_rp_policy_version UNIQUE (policy_version), "
    "CONSTRAINT ck_rp_policy_version CHECK (length(policy_version) BETWEEN 3 AND 40 AND policy_version GLOB "
    "'risk-policy-v[0-9]*' AND policy_version NOT GLOB '*[^a-z0-9.-]*'), "
    "CONSTRAINT ck_rp_policy_name CHECK (length(trim(policy_name)) BETWEEN 1 AND 120), "
    "CONSTRAINT ck_rp_description CHECK (description IS NULL OR length(description) <= 500), "
    "CONSTRAINT ck_rp_scoring_weights CHECK (json_valid(scoring_weights) AND json_type(scoring_weights) = 'object' "
    "AND length(scoring_weights) <= 512), "
    "CONSTRAINT ck_rp_thresholds CHECK (maximum_score = 100 AND low_max >= 0 AND medium_min = low_max + 1 "
    "AND medium_max >= medium_min AND high_min = medium_max + 1 AND high_min <= maximum_score), "
    "CONSTRAINT ck_rp_status CHECK (status IN ('DRAFT', 'ACTIVE', 'ARCHIVED')), "
    "CONSTRAINT ck_rp_revision CHECK (revision >= 1), "
    "CONSTRAINT ck_rp_change_reason CHECK (length(trim(change_reason)) BETWEEN 1 AND 300), "
    "CONSTRAINT ck_rp_created_by CHECK (length(trim(created_by)) BETWEEN 1 AND 64), "
    "CONSTRAINT ck_rp_updated_by CHECK (length(trim(updated_by)) BETWEEN 1 AND 64), "
    "CONSTRAINT ck_rp_lifecycle CHECK ((status = 'DRAFT' AND activated_by IS NULL AND activated_at IS NULL "
    "AND archived_at IS NULL) OR (status = 'ACTIVE' AND activated_by IS NOT NULL AND activated_at IS NOT NULL "
    "AND archived_at IS NULL) OR (status = 'ARCHIVED' AND activated_by IS NOT NULL AND activated_at IS NOT NULL "
    "AND archived_at IS NOT NULL)), "
    "FOREIGN KEY(cloned_from_id) REFERENCES risk_policies (id) ON DELETE RESTRICT)"
)
V6_RISK_POLICIES_INDEXES = (
    "CREATE INDEX ix_rp_status ON risk_policies (status)",
    "CREATE UNIQUE INDEX ux_rp_single_active ON risk_policies (status) WHERE status = 'ACTIVE'",
)


def v6_schema_problems(path: Path) -> list[str]:
    """Everything wrong with an existing version-6 database file (opened READ-ONLY): every table, every trigger and any
    version-1/2 table that exists, plus the risk policy store itself (exactly one ACTIVE policy). Nothing is repaired.
    This is the VERSION-6 shape (no ``scoring_semantics``); a version-7 database is checked by ``v7_schema_problems``."""
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            return (
                current_schema_problems(con, version=6)
                + legacy_schema_problems(con, require_present=False)
                + _store_problems(con)
            )
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MetaDatabaseStateError(f"The metadata schema could not be inspected ({type(e).__name__}).") from e


def _store_problems(conn: Any) -> list[str]:
    try:
        active = _rows(conn, "SELECT count(*) FROM risk_policies WHERE status = 'ACTIVE'")[0][0]
    except sqlite3.DatabaseError:
        return []  # a missing table is reported by the shape checks
    return [] if active == 1 else [f"risk_policies must hold exactly one ACTIVE policy (found {active})"]


def preflight_v5_to_v6(path: Path) -> None:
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
            "Only a version-5 database can be upgraded to version 6."
        )
    missing = sorted(V5_TABLE_NAMES - tables)
    unexpected = sorted(tables - V5_TABLE_NAMES)
    if missing or unexpected:
        raise MigrationError(
            "Refusing to migrate: the database does not have exactly the version-5 tables "
            f"(missing: {missing}, unexpected: {unexpected})."
        )
    new_names = (
        set(RISK_POLICY_TABLE_NAMES)
        | set(NEW_TRIGGERS)
        | {i.name for i in RiskPolicy.__table__.indexes}
        | {i.name for i in RiskPolicyHistory.__table__.indexes}
    )
    clash = sorted({name for _, name, _, _ in master} & new_names)
    if clash:
        raise MigrationError(f"Refusing to migrate: objects with the new names already exist ({', '.join(clash)}).")
    problems = v5_layer_problems(conn) + legacy_schema_problems(conn) + unexpected_object_problems(conn)
    if problems:
        raise MigrationError(
            "Refusing to migrate: the existing version-5 schema does not match the expected schema ("
            + "; ".join(problems)
            + "). Nothing was modified."
        )


def _verify_seed(conn: Connection) -> None:
    s = DEFAULT_RISK_POLICY_SEED
    rows = conn.exec_driver_sql(
        "SELECT policy_version, scoring_weights, low_max, medium_min, medium_max, high_min, maximum_score, status, "
        "revision, created_by, activated_by FROM risk_policies"
    ).fetchall()
    if len(rows) != 1:
        raise MigrationError("Verification failed: the risk policy store does not hold exactly the seeded policy.")
    version, weights, low, med_min, med_max, high, maximum, status, revision, created_by, activated_by = rows[0]
    ok = (
        version == s["policy_version"] and json.loads(weights) == s["scoring_weights"]
        and (low, med_min, med_max, high, maximum) == (s["low_max"], s["medium_min"], s["medium_max"], s["high_min"], s["maximum_score"])
        and status == "ACTIVE" and revision == 1 and created_by == s["actor"] and activated_by == s["actor"]
    )
    if not ok:
        raise MigrationError("Verification failed: the seeded default risk policy is not the expected one.")
    if conn.exec_driver_sql("SELECT count(*) FROM risk_policy_history").scalar() != 2:
        raise MigrationError("Verification failed: the seeded policy history is not the expected one.")


def _verify_after(conn: Connection, before: list[tuple], counts_before: dict[str, int], report: MigrationReport) -> None:
    after = _master(conn)
    after_set = set(after)
    if [o for o in before if o not in after_set]:
        raise MigrationError("Verification failed: an existing schema object was changed or removed.")
    added = [o for o in after if o not in set(before)]
    added_tables = sorted(n for k, n, _, _ in added if k == "table")
    added_triggers = sorted(n for k, n, _, _ in added if k == "trigger")
    if added_tables != sorted(RISK_POLICY_TABLE_NAMES):
        raise MigrationError("Verification failed: the set of new tables is not exactly the risk policy tables.")
    if added_triggers != sorted(NEW_TRIGGERS):
        raise MigrationError("Verification failed: the set of new triggers is not the expected policy triggers.")
    if [o for o in added if o[0] not in ("table", "trigger", "index")] or any(
        o[0] == "index" and o[2] not in RISK_POLICY_TABLE_NAMES for o in added
    ):
        raise MigrationError("Verification failed: unexpected schema objects were created.")
    problems = current_schema_problems(conn, version=6)
    if problems:
        raise MigrationError("Verification failed: " + "; ".join(problems))
    for table, n in counts_before.items():
        now = conn.exec_driver_sql(f'SELECT count(*) FROM "{table}"').scalar()
        if now != (n + 1 if table == "schema_version" else n):
            raise MigrationError(f"Verification failed: row count of existing table '{table}' changed.")
    _verify_seed(conn)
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


def migrate_v5_to_v6(settings: Settings) -> MigrationReport:
    """Upgrade the configured metadata database from schema version 5 to 6, atomically. See the module docstring."""
    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)  # read-only; refuses banking/unknown tables and non-SQLite files
    if not state.exists or state.empty or not state.tables:
        raise MigrationError("Refusing to migrate: there is no existing version-5 metadata database at META_DB_PATH.")

    engine = _build_migration_engine(settings)
    report = MigrationReport(from_version=SOURCE_VERSION, to_version=TARGET_VERSION)
    try:
        with engine.begin() as conn:  # BEGIN IMMEDIATE ... COMMIT, or ROLLBACK if anything below raises
            _check_preconditions(conn)
            before = _master(conn)
            counts_before = {
                t: conn.exec_driver_sql(f'SELECT count(*) FROM "{t}"').scalar() for t in sorted(V5_TABLE_NAMES)
            }
            # risk_policies as version 6 defined it: the table, its indexes, the version-6 triggers and the seed row.
            conn.exec_driver_sql(V6_RISK_POLICIES_DDL)
            for statement in V6_RISK_POLICIES_INDEXES:
                conn.exec_driver_sql(statement)
            for statement in RISK_POLICY_TRIGGERS_V6.values():
                conn.exec_driver_sql(statement)
            conn.exec_driver_sql(default_risk_policy_insert_sql()[0])
            # The history table is unchanged since version 6: creating it fires its triggers and the seed history rows.
            RiskPolicyHistory.__table__.create(bind=conn, checkfirst=False)
            conn.exec_driver_sql(
                "INSERT INTO schema_version (version, description) VALUES (?, ?)", (TARGET_VERSION, TARGET_DESCRIPTION)
            )
            _verify_after(conn, before, counts_before, report)
    finally:
        engine.dispose()
    return report
