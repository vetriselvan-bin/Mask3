"""Explicit, idempotent initialisation of the metadata database. Never called from FastAPI start-up.

What happens depends on what is already there (decided read-only, before anything is written):

=========================================  =========================================================================
state                                      action
=========================================  =========================================================================
no file / empty file / no tables           fresh install: create every table (policy triggers included), record
                                           the current schema version
recorded version == current (7)            FIRST validate the whole schema read-only (policy, audit, risk and risk-policy tables:
                                           columns, CHECKs, foreign keys, indexes, every append-only trigger; existing
                                           legacy tables likewise) and refuse - never repair - any damage; only a missing
                                           version-1/2 table may be created; writes nothing otherwise
recorded version == 6                      the strict, atomic v6 -> v7 migration (``migrations_v7``): adds
                                           ``risk_policies.scoring_semantics`` (existing policies = 1) and extends the
                                           frozen-content trigger; every older version is carried on through v7 first
recorded version == 2                      the strict, atomic v2 -> v3 migration (``migrations.migrate_v2_to_v3``)
recorded version 1 / unversioned           the historical additive step to version 2 (create the missing Phase 3
                                           tables, record version 2), then the v2 -> v3 migration
newer than this code, or inconsistent      refused; nothing is modified
=========================================  =========================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import inspect, select, text
from sqlalchemy.engine import Engine

from app.core.config import Settings
from app.core.database import MetaBase, build_meta_engine
from app.models.meta import (
    AUDIT_TABLE_NAMES,
    CURRENT_SCHEMA_VERSION,
    META_TABLE_NAMES,
    POLICY_TABLE_NAMES,
    RISK_POLICY_TABLE_NAMES,
    RISK_TABLE_NAMES,
    SchemaVersion,
)
from app.services.metadata.migrations import (
    LEGACY_TABLE_NAMES,
    MigrationError,
    migrate_v2_to_v3,
    preflight_v2_to_v3,
    read_schema_versions,
)
from app.services.metadata.migrations_v4 import (
    migrate_v3_to_v4,
    preflight_v3_to_v4,
)
from app.services.metadata.migrations_v5 import (
    migrate_v4_to_v5,
    preflight_v4_to_v5,
)
from app.services.metadata.migrations_v6 import (
    migrate_v5_to_v6,
    preflight_v5_to_v6,
)
from app.services.metadata.migrations_v7 import (
    TARGET_DESCRIPTION as V7_DESCRIPTION,
    migrate_v6_to_v7,
    preflight_v6_to_v7,
    v7_schema_problems,
)
from app.services.metadata.paths import (
    MetaDatabaseStateError,
    inspect_existing_database,
    validate_meta_db_path,
)
from app.services.metadata.schema_check import current_schema_problems

SCHEMA_DESCRIPTIONS = {
    1: "Initial metadata schema: schema_version, app_users, app_credentials, db_connections",
    2: "Phase 3 PII scanner: scan_runs, column_tags (additive; no existing table changed)",
    3: "Phase 4A masking policies: masking_policies, masking_policy_versions (+ append-only triggers); "
    "additive, no existing table changed",
    4: "Phase 4B.5 query audit log: query_audit_log (+ append-only triggers); additive, no existing table changed",
    5: "Phase 4C.1 risk events: risk_events (+ append-only triggers); additive, no existing table changed",
    6: "Phase 4C.5 risk policies: risk_policies, risk_policy_history (+ immutability triggers; seeds risk-policy-v1); "
    "additive, no existing table changed",
    7: V7_DESCRIPTION,
}


@dataclass
class InitReport:
    db_path: Path
    created_file: bool = False
    created_tables: list[str] = field(default_factory=list)
    existing_tables: list[str] = field(default_factory=list)
    schema_version: int | None = None
    version_row_created: bool = False
    check_only: bool = False
    recorded_version: int | None = None  # newest version recorded before this run (None: none / no database)
    migrated: bool = False  # the atomic v2 -> v3 migration ran
    created_triggers: list[str] = field(default_factory=list)
    altered_objects: list[str] = field(default_factory=list)  # existing objects changed in place by the v6 -> v7 step


def _verify_columns(engine: Engine) -> None:
    """Existing tables must have exactly the modelled columns. There is no automatic migration: fail closed."""
    insp = inspect(engine)
    for name, table in MetaBase.metadata.tables.items():
        if name not in META_TABLE_NAMES or not insp.has_table(name):
            continue
        expected = {c.name for c in table.columns}
        actual = {c["name"] for c in insp.get_columns(name)}
        if expected != actual:
            raise MetaDatabaseStateError(
                f"Existing table '{name}' does not match the expected schema "
                f"(missing: {sorted(expected - actual)}, unexpected: {sorted(actual - expected)}). "
                "No automatic migration is performed."
            )


def _legacy_tables():
    """Model tables of schema versions 1 and 2 (everything except the policy tables)."""
    return [MetaBase.metadata.tables[n] for n in sorted(LEGACY_TABLE_NAMES)]


def _record_version(engine: Engine, version: int, report: InitReport) -> None:
    with engine.begin() as conn:
        has = conn.execute(select(SchemaVersion.id).where(SchemaVersion.version == version)).first()
        if has is None:
            conn.execute(SchemaVersion.__table__.insert().values(version=version, description=SCHEMA_DESCRIPTIONS[version]))
            report.version_row_created = True


def _final_checks(engine: Engine) -> None:
    with engine.begin() as conn:
        if conn.execute(text("PRAGMA foreign_keys")).scalar() != 1:
            raise MetaDatabaseStateError("SQLite foreign key enforcement could not be enabled; refusing.")
        if conn.execute(text("PRAGMA foreign_key_check")).first() is not None:
            raise MetaDatabaseStateError("Foreign key violations found in the existing metadata database.")
        if conn.execute(text("PRAGMA quick_check")).scalar() != "ok":
            raise MetaDatabaseStateError("SQLite integrity check failed for the metadata database.")


def _damaged_message(problems: list[str]) -> str:
    return (
        "The metadata schema is damaged or does not match the expected schema: " + "; ".join(problems)
        + ". Nothing was modified (no table, index or trigger is ever repaired automatically); "
        "restore a verified backup or repair it manually."
    )


def _verify_policy_schema(engine: Engine) -> None:
    with engine.connect() as conn:
        problems = current_schema_problems(conn)  # policy + audit + risk tables + every append-only trigger
    if problems:
        raise MetaDatabaseStateError(_damaged_message(problems))


def _migrate_scoring_semantics(settings: Settings, report: InitReport) -> None:
    """The atomic v6 -> v7 step (explicit, run only from here and only by the initialiser script)."""
    outcome = migrate_v6_to_v7(settings)
    report.altered_objects += list(outcome.altered_objects)


def initialize_meta_database(settings: Settings, *, check_only: bool = False) -> InitReport:
    """Create or upgrade the metadata database, explicitly. Never drops, alters or overwrites anything.

    All checks that can refuse (path validation, inspection of an existing file, schema version, table set) run
    read-only before anything is written. See the module docstring for the state table.
    """
    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)
    report = InitReport(db_path=path, check_only=check_only, existing_tables=list(state.tables))

    versions = read_schema_versions(path) if state.tables else ()
    newest = versions[-1] if versions else None
    report.recorded_version = newest
    if newest is not None and newest > CURRENT_SCHEMA_VERSION:
        raise MetaDatabaseStateError(
            f"The metadata database is at schema version {newest}, newer than this code "
            f"({CURRENT_SCHEMA_VERSION}). Refusing to modify it."
        )
    has_policy_tables = bool(POLICY_TABLE_NAMES & set(state.tables))
    has_audit_tables = bool(AUDIT_TABLE_NAMES & set(state.tables))
    has_risk_tables = bool(RISK_TABLE_NAMES & set(state.tables))
    has_risk_policy_tables = bool(RISK_POLICY_TABLE_NAMES & set(state.tables))

    if not state.tables:
        mode = "fresh"
    elif newest == CURRENT_SCHEMA_VERSION:
        mode = "current"
    elif newest == 6 and has_policy_tables and has_audit_tables and has_risk_tables and has_risk_policy_tables:
        mode = "migrate_scoring_semantics"  # the strict, atomic v6 -> v7 migration
    elif newest == 5 and has_policy_tables and has_audit_tables and has_risk_tables and not has_risk_policy_tables:
        mode = "migrate_risk_policy"  # the strict, atomic v5 -> v6 migration
    elif newest == 4 and has_policy_tables and has_audit_tables and not has_risk_tables and not has_risk_policy_tables:
        mode = "migrate_risk"  # the strict, atomic v4 -> v5 migration (then v5 -> v6)
    elif newest == 3 and has_policy_tables and not has_audit_tables and not has_risk_tables and not has_risk_policy_tables:
        mode = "migrate_audit"  # the strict, atomic v3 -> v4 migration (then v4 -> v5 -> v6)
    elif newest == 2 and not (has_policy_tables or has_audit_tables or has_risk_tables or has_risk_policy_tables):
        mode = "migrate"
    elif newest in (None, 1) and not (has_policy_tables or has_audit_tables or has_risk_tables or has_risk_policy_tables):
        mode = "legacy"
    else:
        raise MetaDatabaseStateError(
            f"The metadata database is in an unexpected state (schema version {newest}, "
            f"policy tables {'present' if has_policy_tables else 'absent'}, "
            f"audit table {'present' if has_audit_tables else 'absent'}, "
            f"risk table {'present' if has_risk_tables else 'absent'}, "
            f"risk policy tables {'present' if has_risk_policy_tables else 'absent'}). Refusing to modify it."
        )

    # Read-only structural validation BEFORE anything can be written (also what ``--check`` runs). A damaged policy
    # table, a weakened constraint or an altered/missing append-only trigger is refused - never repaired.
    if mode == "migrate":
        preflight_v2_to_v3(path)
    elif mode == "migrate_audit":
        preflight_v3_to_v4(path)
    elif mode == "migrate_risk":
        preflight_v4_to_v5(path)
    elif mode == "migrate_risk_policy":
        preflight_v5_to_v6(path)
    elif mode == "migrate_scoring_semantics":
        preflight_v6_to_v7(path)
    elif mode == "current":
        problems = v7_schema_problems(path)
        if problems:
            raise MetaDatabaseStateError(_damaged_message(problems))
    if check_only:
        return report

    report.created_file = not state.exists
    path.parent.mkdir(parents=True, exist_ok=True)
    tables_before = set(state.tables)

    if mode == "migrate":
        outcome = migrate_v2_to_v3(settings)  # atomic; verifies tables, triggers, foreign keys and integrity itself
        report.migrated = True
        report.created_tables = list(outcome.created_tables)
        report.created_triggers = list(outcome.created_triggers)
        outcome = migrate_v3_to_v4(settings)  # atomic as well; every step is verified before the next one starts
        report.created_tables += list(outcome.created_tables)
        report.created_triggers += list(outcome.created_triggers)
        outcome = migrate_v4_to_v5(settings)
        report.created_tables += list(outcome.created_tables)
        report.created_triggers += list(outcome.created_triggers)
        outcome = migrate_v5_to_v6(settings)
        report.created_tables += list(outcome.created_tables)
        report.created_triggers += list(outcome.created_triggers)
        _migrate_scoring_semantics(settings, report)
        report.version_row_created = True
        report.schema_version = CURRENT_SCHEMA_VERSION
        engine = build_meta_engine(settings)
        try:
            _verify_columns(engine)
            _final_checks(engine)
        finally:
            engine.dispose()
        return report

    if mode == "migrate_audit":
        outcome = migrate_v3_to_v4(settings)  # atomic; verifies the new table, triggers, foreign keys and integrity
        report.migrated = True
        report.created_tables = list(outcome.created_tables)
        report.created_triggers = list(outcome.created_triggers)
        outcome = migrate_v4_to_v5(settings)
        report.created_tables += list(outcome.created_tables)
        report.created_triggers += list(outcome.created_triggers)
        outcome = migrate_v5_to_v6(settings)
        report.created_tables += list(outcome.created_tables)
        report.created_triggers += list(outcome.created_triggers)
        _migrate_scoring_semantics(settings, report)
        report.version_row_created = True
        report.schema_version = CURRENT_SCHEMA_VERSION
        engine = build_meta_engine(settings)
        try:
            _verify_columns(engine)
            _final_checks(engine)
        finally:
            engine.dispose()
        return report

    if mode == "migrate_scoring_semantics":
        report.migrated = True
        _migrate_scoring_semantics(settings, report)  # atomic; adds the column, extends the trigger, verifies everything
        report.version_row_created = True
        report.schema_version = CURRENT_SCHEMA_VERSION
        engine = build_meta_engine(settings)
        try:
            _verify_columns(engine)
            _final_checks(engine)
        finally:
            engine.dispose()
        return report

    if mode == "migrate_risk_policy":
        outcome = migrate_v5_to_v6(settings)  # atomic; verifies the new tables, seed, triggers, foreign keys, integrity
        report.migrated = True
        report.created_tables = list(outcome.created_tables)
        report.created_triggers = list(outcome.created_triggers)
        _migrate_scoring_semantics(settings, report)
        report.version_row_created = True
        report.schema_version = CURRENT_SCHEMA_VERSION
        engine = build_meta_engine(settings)
        try:
            _verify_columns(engine)
            _final_checks(engine)
        finally:
            engine.dispose()
        return report

    if mode == "migrate_risk":
        outcome = migrate_v4_to_v5(settings)  # atomic; verifies the new table, triggers, foreign keys and integrity
        report.migrated = True
        report.created_tables = list(outcome.created_tables)
        report.created_triggers = list(outcome.created_triggers)
        outcome = migrate_v5_to_v6(settings)
        report.created_tables += list(outcome.created_tables)
        report.created_triggers += list(outcome.created_triggers)
        _migrate_scoring_semantics(settings, report)
        report.version_row_created = True
        report.schema_version = CURRENT_SCHEMA_VERSION
        engine = build_meta_engine(settings)
        try:
            _verify_columns(engine)
            _final_checks(engine)
        finally:
            engine.dispose()
        return report

    engine = build_meta_engine(settings)
    try:
        if mode == "legacy":
            # historical additive step to version 2, then the strict migration to version 3
            MetaBase.metadata.create_all(engine, tables=_legacy_tables(), checkfirst=True)
            _verify_columns(engine)
            _record_version(engine, 2, report)
            _final_checks(engine)
            engine.dispose()
            outcome = migrate_v2_to_v3(settings)
            report.migrated = True
            report.created_triggers = list(outcome.created_triggers)
            outcome = migrate_v3_to_v4(settings)
            report.created_triggers += list(outcome.created_triggers)
            outcome = migrate_v4_to_v5(settings)
            report.created_triggers += list(outcome.created_triggers)
            outcome = migrate_v5_to_v6(settings)
            report.created_triggers += list(outcome.created_triggers)
            _migrate_scoring_semantics(settings, report)
            engine = build_meta_engine(settings)
        elif mode == "current":
            # The policy tables and triggers were just verified present and exact: never (re)create them here. Only a
            # missing version-1/2 table may be created (historical behaviour).
            MetaBase.metadata.create_all(engine, tables=_legacy_tables(), checkfirst=True)
        else:  # fresh: nothing exists yet
            MetaBase.metadata.create_all(engine, checkfirst=True)

        report.created_tables = sorted(set(inspect(engine).get_table_names()) - tables_before)
        _verify_columns(engine)
        if mode != "legacy":
            _verify_policy_schema(engine)
            _record_version(engine, CURRENT_SCHEMA_VERSION, report)
        else:
            report.version_row_created = True
        report.schema_version = CURRENT_SCHEMA_VERSION
        if mode == "fresh":
            with engine.connect() as conn:
                report.created_triggers = sorted(
                    r[0] for r in conn.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'trigger'")
                )
        _final_checks(engine)
    finally:
        engine.dispose()
    return report


__all__ = ["InitReport", "MigrationError", "SCHEMA_DESCRIPTIONS", "initialize_meta_database"]
