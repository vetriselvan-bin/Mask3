"""MASKX metadata database models (``data/maskx_meta.db``).

Metadata ONLY: application users, their password hashes, schema version, and connection *descriptors*.
Banking tables are never modelled here, and no database credential of any kind is stored in this schema
(there is intentionally no password/secret/token column on ``db_connections``; PostgreSQL credentials
stay in the git-ignored ``.env``).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import (
    DDL,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import MetaBase

# 7 = Phase 4C.6.1 scoring semantics (risk_policies.scoring_semantics: 1 legacy, 2 raw exposure; frozen once activated).
# 6 = Phase 4C.5 risk policies (risk_policies, risk_policy_history + immutability triggers; seeds risk-policy-v1).
# 5 = Phase 4C.1 risk events (risk_events + append-only triggers).
# 4 = Phase 4B.5 query audit log (query_audit_log + append-only triggers).
# 3 = Phase 4A masking policies (masking_policies, masking_policy_versions + append-only triggers).
# 2 = Phase 3 (scan_runs, column_tags). Every step is additive; upgrades are explicit (scripts/init_meta_db.py).
CURRENT_SCHEMA_VERSION = 7
ROLES: tuple[str, ...] = ("Admin", "Support", "Analyst")
DB_TYPES: tuple[str, ...] = ("sqlite", "postgresql")
SCAN_STATUSES: tuple[str, ...] = ("running", "completed", "failed")
CLASSIFICATIONS: tuple[str, ...] = ("PII_HIGH", "FINANCIAL_CONFIDENTIAL", "NON_SENSITIVE", "REVIEW_REQUIRED")
CONFIDENCE_LEVELS: tuple[str, ...] = ("HIGH", "MEDIUM", "LOW")
MAX_SCAN_SAMPLE_SIZE = 500
BCRYPT_HASH_LENGTH = 60


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite has no time zone type; every stored timestamp is UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


_NOW = text("CURRENT_TIMESTAMP")  # also applied to rows inserted by plain SQL


class SchemaVersion(MetaBase):
    """One row per applied metadata schema version (explicit migrations only, never automatic)."""

    __tablename__ = "schema_version"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    applied_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)

    __table_args__ = (
        UniqueConstraint("version", name="uq_schema_version_version"),
        CheckConstraint("version >= 1", name="ck_schema_version_positive"),
    )


class AppUser(MetaBase):
    """An application user (identity + role). Contains NO credential material."""

    __tablename__ = "app_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, onupdate=utcnow, server_default=_NOW
    )

    credential: Mapped["AppCredential | None"] = relationship(
        back_populates="user", uselist=False, cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        UniqueConstraint("username", name="uq_app_users_username"),
        UniqueConstraint("email", name="uq_app_users_email"),
        CheckConstraint(
            "username = lower(username) AND length(username) BETWEEN 3 AND 64", name="ck_app_users_username"
        ),
        CheckConstraint("length(trim(display_name)) > 0", name="ck_app_users_display_name"),
        CheckConstraint(f"role IN ({_in(ROLES)})", name="ck_app_users_role"),
        CheckConstraint("email IS NULL OR (email = lower(email) AND instr(email, '@') > 1)", name="ck_app_users_email"),
        CheckConstraint("is_active IN (0, 1)", name="ck_app_users_is_active"),
        Index("ix_app_users_role", "role"),
        Index("ix_app_users_is_active", "is_active"),
    )


class AppCredential(MetaBase):
    """Password hash for an application user, kept apart from the identity table.

    Only a bcrypt hash is ever stored (the CHECK constraints reject anything that does not look like one,
    so a plaintext password cannot be inserted by mistake). At most one credential per user.
    """

    __tablename__ = "app_credentials"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("app_users.id", ondelete="CASCADE", name="fk_app_credentials_user"), nullable=False
    )
    password_hash: Mapped[str] = mapped_column(String(BCRYPT_HASH_LENGTH), nullable=False)
    hash_algorithm: Mapped[str] = mapped_column(String(16), nullable=False, default="bcrypt", server_default="bcrypt")
    password_changed_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=_NOW
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, onupdate=utcnow, server_default=_NOW
    )

    user: Mapped[AppUser] = relationship(back_populates="credential")

    __table_args__ = (
        UniqueConstraint("user_id", name="uq_app_credentials_user_id"),
        CheckConstraint("hash_algorithm = 'bcrypt'", name="ck_app_credentials_algorithm"),
        CheckConstraint(
            f"length(password_hash) = {BCRYPT_HASH_LENGTH} AND substr(password_hash, 1, 4) IN ('$2a$', '$2b$', '$2y$')",
            name="ck_app_credentials_bcrypt_hash",
        ),
    )


class DbConnection(MetaBase):
    """Descriptor of a database MASKX may target. Descriptor ONLY: never a password, token or connection string."""

    __tablename__ = "db_connections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    db_type: Mapped[str] = mapped_column(String(16), nullable=False)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    database_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sqlite_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, onupdate=utcnow, server_default=_NOW
    )

    __table_args__ = (
        UniqueConstraint("name", name="uq_db_connections_name"),
        Index("uq_db_connections_name_lower", text("lower(name)"), unique=True),  # names are case-insensitive
        CheckConstraint("length(trim(name)) > 0", name="ck_db_connections_name"),
        CheckConstraint(f"db_type IN ({_in(DB_TYPES)})", name="ck_db_connections_type"),
        CheckConstraint("is_active IN (0, 1)", name="ck_db_connections_is_active"),
        CheckConstraint("port IS NULL OR port BETWEEN 1 AND 65535", name="ck_db_connections_port"),
        CheckConstraint(
            "(db_type = 'sqlite' AND sqlite_path IS NOT NULL AND length(trim(sqlite_path)) > 0 "
            " AND host IS NULL AND port IS NULL AND database_name IS NULL) "
            "OR (db_type = 'postgresql' AND host IS NOT NULL AND port IS NOT NULL AND database_name IS NOT NULL "
            " AND sqlite_path IS NULL)",
            name="ck_db_connections_shape",
        ),
        Index("ix_db_connections_db_type", "db_type"),
        Index("ix_db_connections_is_active", "is_active"),
    )


class ScanRun(MetaBase):
    """One PII scan of one registered connection. History is never overwritten.

    ``status`` is 'running' while in progress, 'completed' only after every result was stored, and 'failed' (with a
    fixed, secret-free ``error_summary``) otherwise. Counters hold aggregate numbers only, never data values.
    """

    __tablename__ = "scan_runs"

    scan_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    connection_name: Mapped[str] = mapped_column(
        String(64), ForeignKey("db_connections.name", ondelete="RESTRICT", name="fk_scan_runs_connection"), nullable=False
    )
    database_type: Mapped[str] = mapped_column(String(16), nullable=False)
    schema_name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    started_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sample_size: Mapped[int] = mapped_column(Integer, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    tables_total: Mapped[int | None] = mapped_column(Integer, nullable=True)  # known once the schema was listed
    tables_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    columns_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    sensitive_columns_found: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    high_confidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    medium_confidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    low_confidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    review_required_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint(f"status IN ({_in(SCAN_STATUSES)})", name="ck_scan_runs_status"),
        CheckConstraint(f"database_type IN ({_in(DB_TYPES)})", name="ck_scan_runs_database_type"),
        CheckConstraint(f"sample_size BETWEEN 1 AND {MAX_SCAN_SAMPLE_SIZE}", name="ck_scan_runs_sample_size"),
        CheckConstraint("length(scan_id) = 36", name="ck_scan_runs_scan_id"),
        CheckConstraint(
            "(status = 'running' AND completed_at IS NULL) OR (status <> 'running' AND completed_at IS NOT NULL)",
            name="ck_scan_runs_completed_at",
        ),
        CheckConstraint("status <> 'failed' OR error_summary IS NOT NULL", name="ck_scan_runs_failed_has_summary"),
        CheckConstraint("status = 'failed' OR error_summary IS NULL", name="ck_scan_runs_summary_only_when_failed"),
        CheckConstraint(
            "tables_scanned >= 0 AND columns_scanned >= 0 AND sensitive_columns_found >= 0 AND "
            "high_confidence_count >= 0 AND medium_confidence_count >= 0 AND low_confidence_count >= 0 AND "
            "review_required_count >= 0",
            name="ck_scan_runs_counts",
        ),
        Index("ix_scan_runs_connection_started", "connection_name", "started_at"),
        Index("ix_scan_runs_status", "status"),
        # at most one scan in progress per connection (enforced by the database, not only by the application)
        Index("uq_scan_runs_one_running", "connection_name", unique=True, sqlite_where=text("status = 'running'")),
    )


class ColumnTag(MetaBase):
    """Classification of one column produced by one scan.

    Every scan inserts its own rows (history is kept). Exactly one row per (connection, schema, table, column) is
    ``is_active`` - the latest completed scan's view - which a partial unique index guarantees.
    Stores structure, labels and explanations only: never sampled values.
    """

    __tablename__ = "column_tags"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    connection_name: Mapped[str] = mapped_column(
        String(64), ForeignKey("db_connections.name", ondelete="RESTRICT", name="fk_column_tags_connection"), nullable=False
    )
    schema_name: Mapped[str] = mapped_column(String(128), nullable=False)
    table_name: Mapped[str] = mapped_column(String(128), nullable=False)
    column_name: Mapped[str] = mapped_column(String(128), nullable=False)
    detected_type: Mapped[str] = mapped_column(String(40), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence_score: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence_level: Mapped[str] = mapped_column(String(8), nullable=False)
    detection_reasons: Mapped[str] = mapped_column(Text, nullable=False)  # JSON array of human-readable strings
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_runs.scan_id", ondelete="RESTRICT", name="fk_column_tags_scan"), nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, onupdate=utcnow, server_default=_NOW
    )

    __table_args__ = (
        UniqueConstraint("scan_id", "schema_name", "table_name", "column_name", name="uq_column_tags_scan_column"),
        Index(
            "uq_column_tags_active_column",
            "connection_name", "schema_name", "table_name", "column_name",
            unique=True,
            sqlite_where=text("is_active = 1"),
        ),
        CheckConstraint(f"classification IN ({_in(CLASSIFICATIONS)})", name="ck_column_tags_classification"),
        CheckConstraint(f"confidence_level IN ({_in(CONFIDENCE_LEVELS)})", name="ck_column_tags_level"),
        CheckConstraint("confidence_score BETWEEN 0 AND 100", name="ck_column_tags_score"),
        CheckConstraint(
            "(confidence_level = 'HIGH' AND confidence_score >= 90) OR "
            "(confidence_level = 'MEDIUM' AND confidence_score BETWEEN 70 AND 89) OR "
            "(confidence_level = 'LOW' AND confidence_score < 70)",
            name="ck_column_tags_level_matches_score",
        ),
        CheckConstraint("is_active IN (0, 1)", name="ck_column_tags_is_active"),
        CheckConstraint("json_valid(detection_reasons)", name="ck_column_tags_reasons_json"),
        Index("ix_column_tags_scan_id", "scan_id"),
        Index("ix_column_tags_connection_table", "connection_name", "table_name"),
        Index("ix_column_tags_classification", "classification"),
        Index("ix_column_tags_detected_type", "detected_type"),
    )


# =====================================================================================================================
# Phase 4A.3 - masking policies (schema version 3)
# =====================================================================================================================
POLICY_DECISIONS: tuple[str, ...] = ("ALLOW", "MASK", "DENY")
POLICY_CHANGE_TYPES: tuple[str, ...] = ("create", "update", "activate", "deactivate")
MAX_POLICY_PARAMS_LENGTH = 1000
MIN_ALLOW_JUSTIFICATION_LENGTH = 10


def _policy_shape_checks(prefix: str) -> list[CheckConstraint]:
    """CHECKs shared by a policy and by every version snapshot of it (``prefix`` keeps constraint names distinct).

    Together they make an invalid or self-contradictory policy impossible to persist, whatever wrote it.
    """
    c = CheckConstraint
    return [
        c(f"decision IN ({_in(POLICY_DECISIONS)})", name=f"ck_{prefix}_decision"),
        # a strategy exists exactly when the decision is MASK, and only a MASK carries parameters
        c("(decision = 'MASK') = (strategy IS NOT NULL)", name=f"ck_{prefix}_decision_strategy"),
        c("decision = 'MASK' OR strategy_params = '{}'", name=f"ck_{prefix}_params_only_for_mask"),
        # raw access must be explicit: an exact role (no wildcard), a stated reason, and a connection scope
        c(
            "decision <> 'ALLOW' OR (role <> '*' AND connection_name IS NOT NULL AND justification IS NOT NULL "
            f"AND length(trim(justification)) >= {MIN_ALLOW_JUSTIFICATION_LENGTH})",
            name=f"ck_{prefix}_allow_guard",
        ),
        c(
            "(column_name IS NULL OR table_name IS NOT NULL) AND (table_name IS NULL OR schema_name IS NOT NULL) "
            "AND (schema_name IS NULL OR connection_name IS NOT NULL)",
            name=f"ck_{prefix}_scope_hierarchy",
        ),
        c(
            "(connection_name IS NULL OR length(trim(connection_name)) BETWEEN 1 AND 64) "
            "AND (schema_name IS NULL OR length(trim(schema_name)) BETWEEN 1 AND 128) "
            "AND (table_name IS NULL OR length(trim(table_name)) BETWEEN 1 AND 128) "
            "AND (column_name IS NULL OR length(trim(column_name)) BETWEEN 1 AND 128)",
            name=f"ck_{prefix}_scope_text",
        ),
        c(
            "role = '*' OR (length(role) BETWEEN 1 AND 32 AND role GLOB '[A-Za-z]*' "
            "AND role NOT GLOB '*[^A-Za-z0-9_-]*')",
            name=f"ck_{prefix}_role_format",
        ),
        c(f"classification IS NULL OR classification IN ({_in(CLASSIFICATIONS)})", name=f"ck_{prefix}_classification"),
        c(
            "detected_type IS NULL OR (length(detected_type) BETWEEN 1 AND 40 AND detected_type GLOB '[A-Z]*' "
            "AND detected_type NOT GLOB '*[^A-Z0-9_]*')",
            name=f"ck_{prefix}_detected_type",
        ),
        c(
            "strategy IS NULL OR (length(strategy) BETWEEN 1 AND 32 AND strategy GLOB '[A-Z]*' "
            "AND strategy NOT GLOB '*[^A-Z0-9_]*')",
            name=f"ck_{prefix}_strategy_format",
        ),
        # parameters: a compact JSON object of bounded size (compact = one canonical spelling, deterministic storage)
        c(
            "CASE WHEN json_valid(strategy_params) THEN json_type(strategy_params) = 'object' "
            "AND strategy_params = json(strategy_params) ELSE 0 END "
            f"AND length(strategy_params) <= {MAX_POLICY_PARAMS_LENGTH}",
            name=f"ck_{prefix}_params_json",
        ),
        c("priority BETWEEN 0 AND 1000", name=f"ck_{prefix}_priority"),
        c("justification IS NULL OR length(justification) <= 500", name=f"ck_{prefix}_justification_length"),
        c("length(trim(name)) BETWEEN 1 AND 120 AND name = trim(name)", name=f"ck_{prefix}_name"),
        c("is_active IN (0, 1)", name=f"ck_{prefix}_is_active"),
        c("version >= 1", name=f"ck_{prefix}_version"),
        # version 1 is the creation; a policy is never born active - activation is a later, audited version
        c("version >= 2 OR is_active = 0", name=f"ck_{prefix}_new_inactive"),
    ]


class MaskingPolicy(MetaBase):
    """The current state of one masking policy (one row per policy; history lives in ``MaskingPolicyVersion``).

    Holds configuration only - a scope (connection/schema/table/column plus optional detected type and
    classification), a role, a decision, a strategy *name* with bounded parameters - never a data value.
    ``is_active`` defaults to false: creation and activation are separate, audited steps.
    """

    __tablename__ = "masking_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    connection_name: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("db_connections.name", ondelete="RESTRICT", name="fk_masking_policies_connection"),
        nullable=True,
    )
    schema_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    table_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    column_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    detected_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    classification: Mapped[str | None] = mapped_column(String(32), nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    decision: Mapped[str] = mapped_column(String(8), nullable=False)
    strategy: Mapped[str | None] = mapped_column(String(32), nullable=True)
    strategy_params: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default=text("'{}'"))
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100, server_default=text("100"))
    justification: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("0"))
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    activated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    deactivated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    deactivated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        *_policy_shape_checks("mp"),
        CheckConstraint("description IS NULL OR length(description) <= 500", name="ck_mp_description_length"),
        CheckConstraint(
            "length(trim(created_by)) BETWEEN 1 AND 64 AND length(trim(updated_by)) BETWEEN 1 AND 64 "
            "AND (activated_by IS NULL OR length(trim(activated_by)) BETWEEN 1 AND 64) "
            "AND (deactivated_by IS NULL OR length(trim(deactivated_by)) BETWEEN 1 AND 64)",
            name="ck_mp_actors",
        ),
        CheckConstraint(
            "((activated_by IS NULL) = (activated_at IS NULL)) AND ((deactivated_by IS NULL) = (deactivated_at IS NULL)) "
            "AND (is_active = 0 OR activated_by IS NOT NULL)",
            name="ck_mp_activation_audit",
        ),
        Index("uq_mp_name_lower", text("lower(name)"), unique=True),  # names are case-insensitive
        Index("ix_mp_active_scope", "is_active", "connection_name", "schema_name", "table_name", "column_name"),
        Index("ix_mp_role", "role"),
        Index("ix_mp_detected_type", "detected_type"),
    )


class MaskingPolicyVersion(MetaBase):
    """An immutable snapshot of a policy after one change. Rows are only ever INSERTed.

    Immutability is enforced by the database itself (see ``POLICY_VERSION_TRIGGERS``): UPDATE and DELETE are
    rejected, and so is any INSERT that would replace an existing row. The snapshot copies the structured policy
    configuration (no free-text ``description``); ``justification`` (ALLOW) and ``change_reason`` are the only
    free-text fields, both length-bounded, and neither is ever a data value.
    """

    __tablename__ = "masking_policy_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    policy_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("masking_policies.id", ondelete="RESTRICT", name="fk_mpv_policy"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    change_type: Mapped[str] = mapped_column(String(16), nullable=False)
    change_reason: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # ---- snapshot of the policy after this change
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    connection_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    schema_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    table_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    column_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    detected_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    classification: Mapped[str | None] = mapped_column(String(32), nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    decision: Mapped[str] = mapped_column(String(8), nullable=False)
    strategy: Mapped[str | None] = mapped_column(String(32), nullable=True)
    strategy_params: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default=text("'{}'"))
    priority: Mapped[int] = mapped_column(Integer, nullable=False)
    justification: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False)
    # ---- who / when
    changed_by: Mapped[str] = mapped_column(String(64), nullable=False)
    changed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)

    __table_args__ = (
        *_policy_shape_checks("mpv"),
        UniqueConstraint("policy_id", "version", name="uq_mpv_policy_version"),
        CheckConstraint(f"change_type IN ({_in(POLICY_CHANGE_TYPES)})", name="ck_mpv_change_type"),
        # version 1 is the creation and nothing else is
        CheckConstraint("(change_type = 'create') = (version = 1)", name="ck_mpv_create_is_version_1"),
        CheckConstraint(
            "change_type = 'create' OR (change_reason IS NOT NULL AND length(trim(change_reason)) BETWEEN 5 AND 300)",
            name="ck_mpv_change_reason_required",
        ),
        CheckConstraint(
            "change_reason IS NULL OR length(trim(change_reason)) BETWEEN 5 AND 300", name="ck_mpv_change_reason_length"
        ),
        CheckConstraint("change_type <> 'activate' OR is_active = 1", name="ck_mpv_activate_is_active"),
        CheckConstraint("change_type <> 'deactivate' OR is_active = 0", name="ck_mpv_deactivate_is_inactive"),
        CheckConstraint("length(trim(changed_by)) BETWEEN 1 AND 64", name="ck_mpv_changed_by"),
        Index("ix_mpv_changed_at", "changed_at"),
    )


# ---- append-only enforcement for masking_policy_versions ---------------------------------------------------------
# Three triggers, created together with the table (by ``create_all`` on a fresh database or by the explicit v2 -> v3
# migration) and verified by the bootstrap:
#   * BEFORE UPDATE  - a snapshot can never be edited
#   * BEFORE DELETE  - a snapshot can never be removed
#   * BEFORE INSERT  - no INSERT may collide with an existing snapshot. Without this, ``INSERT OR REPLACE`` silently
#     deletes the conflicting row WITHOUT firing the DELETE trigger (SQLite default), which would let a snapshot be
#     overwritten; a normal insert of a new (policy_id, version) is unaffected.
# Single-line statements so the stored SQL can be compared exactly with the expected text.
_VERSIONS_TABLE = "masking_policy_versions"
POLICY_VERSION_TRIGGERS: dict[str, str] = {
    "trg_mpv_no_update": (
        "CREATE TRIGGER trg_mpv_no_update BEFORE UPDATE ON masking_policy_versions "
        "BEGIN SELECT RAISE(ABORT, 'masking_policy_versions is append-only: UPDATE is not permitted'); END"
    ),
    "trg_mpv_no_delete": (
        "CREATE TRIGGER trg_mpv_no_delete BEFORE DELETE ON masking_policy_versions "
        "BEGIN SELECT RAISE(ABORT, 'masking_policy_versions is append-only: DELETE is not permitted'); END"
    ),
    "trg_mpv_no_replace": (
        "CREATE TRIGGER trg_mpv_no_replace BEFORE INSERT ON masking_policy_versions "
        "WHEN EXISTS (SELECT 1 FROM masking_policy_versions WHERE id = NEW.id "
        "OR (policy_id = NEW.policy_id AND version = NEW.version)) "
        "BEGIN SELECT RAISE(ABORT, 'masking_policy_versions is append-only: an existing version cannot be replaced'); END"
    ),
}

for _trigger_sql in POLICY_VERSION_TRIGGERS.values():
    event.listen(
        MaskingPolicyVersion.__table__, "after_create", DDL(_trigger_sql).execute_if(dialect="sqlite")
    )

POLICY_TABLE_NAMES = frozenset({MaskingPolicy.__tablename__, MaskingPolicyVersion.__tablename__})


# ---- query audit log (schema version 4, Phase 4B.5) ---------------------------------------------------------------
QUERY_OUTCOMES: tuple[str, ...] = ("success", "failure")


class QueryAuditLog(MetaBase):
    """One row per attempted SQL Playground execution. Operational metadata ONLY, and append-only.

    There is deliberately no column for SQL text, SQL literals, parameter values, result values, URLs, credentials,
    free-form exception text or any client-supplied string other than the registered connection name: the structure
    itself cannot carry such data. ``actor_*`` snapshot who ran the query and in which role at that moment (no foreign
    key: the audit trail outlives any change to the user row). ``execution_id`` is the correlation id returned to the
    caller. ``error_code`` is a fixed vocabulary code. Immutability is enforced by the database
    (see ``QUERY_AUDIT_TRIGGERS``).
    """

    __tablename__ = "query_audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    execution_id: Mapped[str] = mapped_column(String(16), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    actor_id: Mapped[int] = mapped_column(Integer, nullable=False)
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    connection_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(8), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(40), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    row_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    column_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    masked_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    risk_floor: Mapped[str | None] = mapped_column(String(8), nullable=True)
    risk_reason_code: Mapped[str | None] = mapped_column(String(40), nullable=True)

    __table_args__ = (
        UniqueConstraint("execution_id", name="uq_qal_execution_id"),
        CheckConstraint("length(execution_id) = 16", name="ck_qal_execution_id"),
        CheckConstraint("request_id IS NULL OR length(request_id) BETWEEN 1 AND 32", name="ck_qal_request_id"),
        CheckConstraint("length(trim(actor_username)) BETWEEN 1 AND 64", name="ck_qal_actor_username"),
        CheckConstraint(f"actor_role IN ({_in(ROLES)})", name="ck_qal_actor_role"),
        CheckConstraint(
            "connection_name IS NULL OR length(trim(connection_name)) BETWEEN 1 AND 64", name="ck_qal_connection_name"
        ),
        CheckConstraint(f"outcome IN ({_in(QUERY_OUTCOMES)})", name="ck_qal_outcome"),
        CheckConstraint(
            "(outcome = 'success' AND error_code IS NULL) "
            "OR (outcome = 'failure' AND error_code IS NOT NULL AND length(error_code) BETWEEN 3 AND 40)",
            name="ck_qal_error_code",
        ),
        CheckConstraint("duration_ms >= 0", name="ck_qal_duration"),
        CheckConstraint(
            "(outcome = 'success' AND row_count >= 0 AND column_count >= 1 AND masked_count BETWEEN 0 AND column_count) "
            "OR (outcome = 'failure' AND row_count IS NULL AND column_count IS NULL AND masked_count IS NULL)",
            name="ck_qal_counts",
        ),
        CheckConstraint("risk_floor IS NULL OR risk_floor IN ('ALLOW', 'MASK', 'DENY')", name="ck_qal_risk_floor"),
        CheckConstraint(
            "risk_reason_code IS NULL OR length(risk_reason_code) BETWEEN 1 AND 40", name="ck_qal_risk_reason"
        ),
        Index("ix_qal_occurred_at", "occurred_at"),
        Index("ix_qal_actor_id", "actor_id"),
    )


_AUDIT_TABLE = "query_audit_log"
QUERY_AUDIT_TRIGGERS: dict[str, str] = {
    "trg_qal_no_update": (
        "CREATE TRIGGER trg_qal_no_update BEFORE UPDATE ON query_audit_log "
        "BEGIN SELECT RAISE(ABORT, 'query_audit_log is append-only: UPDATE is not permitted'); END"
    ),
    "trg_qal_no_delete": (
        "CREATE TRIGGER trg_qal_no_delete BEFORE DELETE ON query_audit_log "
        "BEGIN SELECT RAISE(ABORT, 'query_audit_log is append-only: DELETE is not permitted'); END"
    ),
    "trg_qal_no_replace": (
        "CREATE TRIGGER trg_qal_no_replace BEFORE INSERT ON query_audit_log "
        "WHEN EXISTS (SELECT 1 FROM query_audit_log WHERE id = NEW.id OR execution_id = NEW.execution_id) "
        "BEGIN SELECT RAISE(ABORT, 'query_audit_log is append-only: an existing entry cannot be replaced'); END"
    ),
}

for _trigger_sql in QUERY_AUDIT_TRIGGERS.values():
    event.listen(QueryAuditLog.__table__, "after_create", DDL(_trigger_sql).execute_if(dialect="sqlite"))

AUDIT_TABLE_NAMES = frozenset({QueryAuditLog.__tablename__})


# ---- risk events (schema version 5, Phase 4C.1) -------------------------------------------------------------------
# The full taxonomy is part of the schema (so that enabling a later event type never needs a table rebuild); which
# types the application actually WRITES is decided in app/services/risk/events.py (ENABLED_EVENT_TYPES).
RISK_EVENT_TYPES: tuple[str, ...] = (
    "QUERY_SUCCESS",
    "QUERY_DENIED",
    "SENSITIVE_DATA_ACCESS",
    "BULK_DATA_REQUEST",
    "UNUSUAL_ACCESS_TIME",
    "UNUSUAL_ACCESS_PATTERN",
    "AUTHORIZATION_FAILURE",
)
# Events that describe one query execution and therefore must point at its audit row.
RISK_QUERY_EVENT_TYPES: tuple[str, ...] = (
    "QUERY_SUCCESS", "QUERY_DENIED", "SENSITIVE_DATA_ACCESS", "BULK_DATA_REQUEST",
)
RISK_SEVERITIES: tuple[str, ...] = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
RISK_EVENT_SOURCES: tuple[str, ...] = ("query_api",)


class RiskEvent(MetaBase):
    """One security SIGNAL for the future risk engine. Immutable, and strictly separate from the audit trail.

    ``query_audit_log`` stays the authoritative record of what was executed; a risk event only says that something
    risk-relevant was observed about an execution and links to it through ``execution_id`` (a foreign key to the audit
    row, so a query event cannot exist without the audited execution; NULL for later, non-query events). ``actor_*``
    snapshot who and in which role at that moment (no foreign key to ``app_users``, same convention as the audit log:
    history outlives any change to the user row). ``event_metadata`` is a small JSON object whose keys and value shapes
    are an allowlist enforced by the application (see ``app/services/risk/events.py``): counts and fixed vocabulary
    codes only - never SQL text, parameters, result values, PII, credentials or tokens. The database enforces that it
    is a JSON object of at most 1024 characters. ``event_id`` is the unique idempotency key. All timestamps are UTC.
    Immutability is enforced by the database (see ``RISK_EVENT_TRIGGERS``).
    """

    __tablename__ = "risk_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[int] = mapped_column(Integer, nullable=False)
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    connection_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(8), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    execution_id: Mapped[str | None] = mapped_column(
        String(16), ForeignKey("query_audit_log.execution_id", ondelete="RESTRICT"), nullable=True
    )
    event_metadata: Mapped[str] = mapped_column(Text, nullable=False, default="{}", server_default="{}")
    source: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)

    __table_args__ = (
        UniqueConstraint("event_id", name="uq_re_event_id"),
        CheckConstraint("length(event_id) = 32 AND event_id NOT GLOB '*[^0-9a-f]*'", name="ck_re_event_id"),
        CheckConstraint("length(trim(actor_username)) BETWEEN 1 AND 64", name="ck_re_actor_username"),
        CheckConstraint(f"actor_role IN ({_in(ROLES)})", name="ck_re_actor_role"),
        CheckConstraint(
            "connection_name IS NULL OR length(trim(connection_name)) BETWEEN 1 AND 64", name="ck_re_connection_name"
        ),
        CheckConstraint(f"event_type IN ({_in(RISK_EVENT_TYPES)})", name="ck_re_event_type"),
        CheckConstraint(f"severity IN ({_in(RISK_SEVERITIES)})", name="ck_re_severity"),
        CheckConstraint("execution_id IS NULL OR length(execution_id) = 16", name="ck_re_execution_id"),
        CheckConstraint(
            f"event_type NOT IN ({_in(RISK_QUERY_EVENT_TYPES)}) OR execution_id IS NOT NULL",
            name="ck_re_query_event_has_execution",
        ),
        CheckConstraint(
            "json_valid(event_metadata) AND json_type(event_metadata) = 'object' AND length(event_metadata) <= 1024",
            name="ck_re_event_metadata",
        ),
        CheckConstraint(f"source IN ({_in(RISK_EVENT_SOURCES)})", name="ck_re_source"),
        Index("ix_re_actor_occurred", "actor_id", "occurred_at"),
        Index("ix_re_type_occurred", "event_type", "occurred_at"),
        Index("ix_re_execution_id", "execution_id"),
    )


RISK_EVENT_TRIGGERS: dict[str, str] = {
    "trg_re_no_update": (
        "CREATE TRIGGER trg_re_no_update BEFORE UPDATE ON risk_events "
        "BEGIN SELECT RAISE(ABORT, 'risk_events is append-only: UPDATE is not permitted'); END"
    ),
    "trg_re_no_delete": (
        "CREATE TRIGGER trg_re_no_delete BEFORE DELETE ON risk_events "
        "BEGIN SELECT RAISE(ABORT, 'risk_events is append-only: DELETE is not permitted'); END"
    ),
    "trg_re_no_replace": (
        "CREATE TRIGGER trg_re_no_replace BEFORE INSERT ON risk_events "
        "WHEN EXISTS (SELECT 1 FROM risk_events WHERE id = NEW.id OR event_id = NEW.event_id) "
        "BEGIN SELECT RAISE(ABORT, 'risk_events is append-only: an existing event cannot be replaced'); END"
    ),
}

for _trigger_sql in RISK_EVENT_TRIGGERS.values():
    event.listen(RiskEvent.__table__, "after_create", DDL(_trigger_sql).execute_if(dialect="sqlite"))

RISK_TABLE_NAMES = frozenset({RiskEvent.__tablename__})

# ---- Phase 4C.5: administrator-managed risk scoring policies ---------------------------------------------------------
RISK_POLICY_STATUSES: tuple[str, ...] = ("DRAFT", "ACTIVE", "ARCHIVED")
RISK_POLICY_ACTIONS: tuple[str, ...] = ("CREATED", "UPDATED", "CLONED", "ACTIVATED", "ARCHIVED")
# Phase 4C.6.1 (schema v7): what a policy's SENSITIVE_DATA_ACCESS signal MEANS. 1 = legacy (any sensitive-access event
# scores), 2 = raw exposure (only events that exposed part of a sensitive value score). Every pre-v7 policy is 1.
RISK_SCORING_SEMANTICS: tuple[int, ...] = (1, 2)
LEGACY_SCORING_SEMANTICS = 1

# The built-in Phase 4C.2 policy, stored as the first ACTIVE row by the explicit v5 -> v6 migration (and by
# ``create_all`` for freshly created databases). These literals are the single source of the seed; a test pins them to
# ``DEFAULT_RISK_POLICY`` so the two can never drift apart silently.
DEFAULT_RISK_POLICY_SEED: dict[str, object] = {
    "policy_version": "risk-policy-v1",
    "policy_name": "Default risk policy",
    "description": "Built-in scoring policy of Phase 4C.2 (weights add up to 100).",
    "scoring_weights": {
        "BULK_DATA_REQUEST": 30,
        "SENSITIVE_DATA_ACCESS": 25,
        "REPEATED_QUERY_DENIED": 20,
        "UNUSUAL_ACCESS_PATTERN": 15,
        "UNUSUAL_ACCESS_TIME": 10,
    },
    "low_max": 29,
    "medium_min": 30,
    "medium_max": 59,
    "high_min": 60,
    "maximum_score": 100,
    "change_reason": "Initial default policy (Phase 4C.2 weights and thresholds)",
    "actor": "system",
}


class RiskPolicy(MetaBase):
    """One version of the risk scoring policy. Exactly one row is ACTIVE; it is the policy the scoring engine and the
    adaptive enforcement use for every FUTURE assessment.

    Lifecycle: DRAFT (editable) -> ACTIVE (frozen) -> ARCHIVED (frozen, final). Rows are never deleted, and once a row
    leaves DRAFT its definition (name, weights, thresholds, reason, creator, activator) can never change - the database
    enforces this (see ``RISK_POLICY_TRIGGERS``), so history cannot be rewritten even by a faulty code path. ``revision``
    is the optimistic-concurrency token. ``scoring_weights`` is a JSON object signal -> integer weight; the application
    validates the signal names and ranges, the database validates the shape and the thresholds' contiguity.
    All timestamps are UTC.
    """

    __tablename__ = "risk_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    policy_version: Mapped[str] = mapped_column(String(40), nullable=False)
    policy_name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    scoring_weights: Mapped[str] = mapped_column(Text, nullable=False)
    low_max: Mapped[int] = mapped_column(Integer, nullable=False)
    medium_min: Mapped[int] = mapped_column(Integer, nullable=False)
    medium_max: Mapped[int] = mapped_column(Integer, nullable=False)
    high_min: Mapped[int] = mapped_column(Integer, nullable=False)
    maximum_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100, server_default="100")
    status: Mapped[str] = mapped_column(String(8), nullable=False, default="DRAFT", server_default="DRAFT")
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    change_reason: Mapped[str] = mapped_column(String(300), nullable=False)
    cloned_from_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("risk_policies.id", ondelete="RESTRICT"), nullable=True
    )
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    activated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Schema v7 (Phase 4C.6.1). Declared LAST on purpose: an upgraded database gets it through ``ALTER TABLE ... ADD
    # COLUMN`` (which always appends), so a fresh and an upgraded table have the same column order. Part of the frozen
    # content: it cannot change once the policy has left DRAFT.
    scoring_semantics: Mapped[int] = mapped_column(
        Integer, nullable=False, default=LEGACY_SCORING_SEMANTICS, server_default=text(str(LEGACY_SCORING_SEMANTICS))
    )

    __table_args__ = (
        UniqueConstraint("policy_version", name="uq_rp_policy_version"),
        CheckConstraint(
            "length(policy_version) BETWEEN 3 AND 40 AND policy_version GLOB 'risk-policy-v[0-9]*' "
            "AND policy_version NOT GLOB '*[^a-z0-9.-]*'",
            name="ck_rp_policy_version",
        ),
        CheckConstraint("length(trim(policy_name)) BETWEEN 1 AND 120", name="ck_rp_policy_name"),
        CheckConstraint("description IS NULL OR length(description) <= 500", name="ck_rp_description"),
        CheckConstraint(
            "json_valid(scoring_weights) AND json_type(scoring_weights) = 'object' AND length(scoring_weights) <= 512",
            name="ck_rp_scoring_weights",
        ),
        CheckConstraint(
            "maximum_score = 100 AND low_max >= 0 AND medium_min = low_max + 1 AND medium_max >= medium_min "
            "AND high_min = medium_max + 1 AND high_min <= maximum_score",
            name="ck_rp_thresholds",
        ),
        CheckConstraint(f"status IN ({_in(RISK_POLICY_STATUSES)})", name="ck_rp_status"),
        CheckConstraint("revision >= 1", name="ck_rp_revision"),
        CheckConstraint(
            f"scoring_semantics IN ({', '.join(str(v) for v in RISK_SCORING_SEMANTICS)})", name="ck_rp_scoring_semantics"
        ),
        CheckConstraint("length(trim(change_reason)) BETWEEN 1 AND 300", name="ck_rp_change_reason"),
        CheckConstraint("length(trim(created_by)) BETWEEN 1 AND 64", name="ck_rp_created_by"),
        CheckConstraint("length(trim(updated_by)) BETWEEN 1 AND 64", name="ck_rp_updated_by"),
        CheckConstraint(
            "(status = 'DRAFT' AND activated_by IS NULL AND activated_at IS NULL AND archived_at IS NULL) "
            "OR (status = 'ACTIVE' AND activated_by IS NOT NULL AND activated_at IS NOT NULL AND archived_at IS NULL) "
            "OR (status = 'ARCHIVED' AND activated_by IS NOT NULL AND activated_at IS NOT NULL "
            "AND archived_at IS NOT NULL)",
            name="ck_rp_lifecycle",
        ),
        # At most one ACTIVE policy, enforced by the database itself (partial unique index).
        Index("ux_rp_single_active", "status", unique=True, sqlite_where=text("status = 'ACTIVE'")),
        Index("ix_rp_status", "status"),
    )


class RiskPolicyHistory(MetaBase):
    """Append-only lifecycle trail of the risk policies: who created / edited / cloned / activated / archived which
    version, when, why, and a SAFE summary of what changed (signal names, integers and status words only - never free
    text beyond the administrator's reason). Separate from ``query_audit_log``, which this phase never touches."""

    __tablename__ = "risk_policy_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    policy_id: Mapped[int] = mapped_column(Integer, ForeignKey("risk_policies.id", ondelete="RESTRICT"), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(40), nullable=False)
    action: Mapped[str] = mapped_column(String(12), nullable=False)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, server_default=_NOW)
    from_status: Mapped[str | None] = mapped_column(String(8), nullable=True)
    to_status: Mapped[str] = mapped_column(String(8), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    reason: Mapped[str] = mapped_column(String(300), nullable=False)
    summary: Mapped[str] = mapped_column(String(1000), nullable=False)

    __table_args__ = (
        CheckConstraint(f"action IN ({_in(RISK_POLICY_ACTIONS)})", name="ck_rph_action"),
        CheckConstraint("length(trim(actor)) BETWEEN 1 AND 64", name="ck_rph_actor"),
        CheckConstraint(
            f"(from_status IS NULL OR from_status IN ({_in(RISK_POLICY_STATUSES)})) "
            f"AND to_status IN ({_in(RISK_POLICY_STATUSES)})",
            name="ck_rph_status",
        ),
        CheckConstraint("revision >= 1", name="ck_rph_revision"),
        CheckConstraint("length(trim(reason)) BETWEEN 1 AND 300", name="ck_rph_reason"),
        CheckConstraint("length(summary) <= 1000", name="ck_rph_summary"),
        Index("ix_rph_policy", "policy_id", "id"),
        Index("ix_rph_occurred", "occurred_at"),
    )


# The definition of a policy: frozen once it leaves DRAFT. Schema v6 froze the first fifteen columns; v7 adds
# ``scoring_semantics`` (the column list of the v6 trigger is kept, because the v5 -> v6 migration and the v6 schema
# check must keep producing / expecting exactly the version-6 trigger).
_RP_CONTENT_COLUMNS_V6 = (
    "policy_version", "policy_name", "description", "scoring_weights", "low_max", "medium_min", "medium_max",
    "high_min", "maximum_score", "change_reason", "cloned_from_id", "created_by", "created_at", "activated_by",
    "activated_at",
)
_RP_CONTENT_COLUMNS = _RP_CONTENT_COLUMNS_V6 + ("scoring_semantics",)


def _frozen_content_trigger(columns: tuple[str, ...]) -> str:
    when = " OR ".join(f"NEW.{c} IS NOT OLD.{c}" for c in columns)
    return (
        "CREATE TRIGGER trg_rp_frozen_content BEFORE UPDATE ON risk_policies "
        f"WHEN OLD.status <> 'DRAFT' AND ({when}) "
        "BEGIN SELECT RAISE(ABORT, 'risk_policies: an activated policy is immutable'); END"
    )


_RP_IDENTITY_WHEN = " OR ".join(
    f"NEW.{c} IS NOT OLD.{c}" for c in ("id", "policy_version", "created_by", "created_at", "cloned_from_id")
)

RISK_POLICY_TRIGGERS: dict[str, str] = {
    "trg_rp_no_delete": (
        "CREATE TRIGGER trg_rp_no_delete BEFORE DELETE ON risk_policies "
        "BEGIN SELECT RAISE(ABORT, 'risk_policies keeps its history: DELETE is not permitted'); END"
    ),
    "trg_rp_no_replace": (
        "CREATE TRIGGER trg_rp_no_replace BEFORE INSERT ON risk_policies "
        "WHEN EXISTS (SELECT 1 FROM risk_policies WHERE id = NEW.id OR policy_version = NEW.policy_version) "
        "BEGIN SELECT RAISE(ABORT, 'risk_policies keeps its history: an existing policy cannot be replaced'); END"
    ),
    "trg_rp_fixed_identity": (
        "CREATE TRIGGER trg_rp_fixed_identity BEFORE UPDATE ON risk_policies "
        f"WHEN {_RP_IDENTITY_WHEN} "
        "BEGIN SELECT RAISE(ABORT, 'risk_policies: identity and creator of a policy cannot change'); END"
    ),
    "trg_rp_frozen_content": _frozen_content_trigger(_RP_CONTENT_COLUMNS),
    "trg_rp_status_flow": (
        "CREATE TRIGGER trg_rp_status_flow BEFORE UPDATE ON risk_policies "
        "WHEN NEW.status IS NOT OLD.status AND NOT ("
        "(OLD.status = 'DRAFT' AND NEW.status = 'ACTIVE') OR (OLD.status = 'ACTIVE' AND NEW.status = 'ARCHIVED')) "
        "BEGIN SELECT RAISE(ABORT, 'risk_policies: invalid status transition'); END"
    ),
    "trg_rp_archived_final": (
        "CREATE TRIGGER trg_rp_archived_final BEFORE UPDATE ON risk_policies "
        "WHEN OLD.status = 'ARCHIVED' "
        "BEGIN SELECT RAISE(ABORT, 'risk_policies: an archived policy is final'); END"
    ),
}

# The triggers exactly as schema version 6 had them (only the frozen-content trigger differs from the current ones).
# Used by the v5 -> v6 migration and by the version-6 schema check - never by a new database.
RISK_POLICY_TRIGGERS_V6: dict[str, str] = {
    **RISK_POLICY_TRIGGERS,
    "trg_rp_frozen_content": _frozen_content_trigger(_RP_CONTENT_COLUMNS_V6),
}

RISK_POLICY_HISTORY_TRIGGERS: dict[str, str] = {
    "trg_rph_no_update": (
        "CREATE TRIGGER trg_rph_no_update BEFORE UPDATE ON risk_policy_history "
        "BEGIN SELECT RAISE(ABORT, 'risk_policy_history is append-only: UPDATE is not permitted'); END"
    ),
    "trg_rph_no_delete": (
        "CREATE TRIGGER trg_rph_no_delete BEFORE DELETE ON risk_policy_history "
        "BEGIN SELECT RAISE(ABORT, 'risk_policy_history is append-only: DELETE is not permitted'); END"
    ),
    "trg_rph_no_replace": (
        "CREATE TRIGGER trg_rph_no_replace BEFORE INSERT ON risk_policy_history "
        "WHEN EXISTS (SELECT 1 FROM risk_policy_history WHERE id = NEW.id) "
        "BEGIN SELECT RAISE(ABORT, 'risk_policy_history is append-only: an existing row cannot be replaced'); END"
    ),
}

for _trigger_sql in RISK_POLICY_TRIGGERS.values():
    event.listen(RiskPolicy.__table__, "after_create", DDL(_trigger_sql).execute_if(dialect="sqlite"))
for _trigger_sql in RISK_POLICY_HISTORY_TRIGGERS.values():
    event.listen(RiskPolicyHistory.__table__, "after_create", DDL(_trigger_sql).execute_if(dialect="sqlite"))


def _sql_literal(value: object) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, int):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def default_risk_policy_insert_sql() -> tuple[str, str]:
    """The two plain INSERT statements that seed ``risk-policy-v1`` (policy row, then its two history rows)."""
    s = DEFAULT_RISK_POLICY_SEED
    weights = json.dumps(s["scoring_weights"], separators=(",", ":"))
    values = (
        s["policy_version"], s["policy_name"], s["description"], weights, s["low_max"], s["medium_min"],
        s["medium_max"], s["high_min"], s["maximum_score"], "ACTIVE", 1, s["change_reason"], s["actor"],
    )
    actor = _sql_literal(s["actor"])
    policy = (
        "INSERT INTO risk_policies (policy_version, policy_name, description, scoring_weights, low_max, medium_min, "
        "medium_max, high_min, maximum_score, status, revision, change_reason, created_by, created_at, updated_by, "
        "updated_at, activated_by, activated_at) VALUES ("
        + ", ".join(_sql_literal(v) for v in values)
        + f", CURRENT_TIMESTAMP, {actor}, CURRENT_TIMESTAMP, {actor}, CURRENT_TIMESTAMP)"
    )
    shown = ", ".join(f"{k}={v}" for k, v in s["scoring_weights"].items())  # type: ignore[union-attr]
    summary = (
        f"Seeded default policy: weights {shown}; LOW 0-{s['low_max']}, MEDIUM {s['medium_min']}-{s['medium_max']}, "
        f"HIGH {s['high_min']}-{s['maximum_score']}"
    )
    version = _sql_literal(s["policy_version"])
    rows = []
    for action, frm, to in (("CREATED", None, "DRAFT"), ("ACTIVATED", "DRAFT", "ACTIVE")):
        parts = [
            f"(SELECT id FROM risk_policies WHERE policy_version = {version})", version, _sql_literal(action), actor,
            "CURRENT_TIMESTAMP", _sql_literal(frm), _sql_literal(to), "1", _sql_literal(s["change_reason"]),
            _sql_literal(summary),
        ]
        rows.append("(" + ", ".join(parts) + ")")
    history = (
        "INSERT INTO risk_policy_history (policy_id, policy_version, action, actor, occurred_at, from_status, "
        "to_status, revision, reason, summary) VALUES " + ", ".join(rows)
    )
    return policy, history


_SEED_POLICY_SQL, _SEED_HISTORY_SQL = default_risk_policy_insert_sql()
# Seeding runs right after the tables are created: by ``create_all`` (new databases, test databases) and by the
# explicit v5 -> v6 migration. It is never executed against an existing risk_policies table.
event.listen(RiskPolicy.__table__, "after_create", DDL(_SEED_POLICY_SQL).execute_if(dialect="sqlite"))
event.listen(RiskPolicyHistory.__table__, "after_create", DDL(_SEED_HISTORY_SQL).execute_if(dialect="sqlite"))

RISK_POLICY_TABLE_NAMES = frozenset({RiskPolicy.__tablename__, RiskPolicyHistory.__tablename__})

META_TABLE_NAMES = frozenset(
    m.__tablename__
    for m in (
        SchemaVersion, AppUser, AppCredential, DbConnection, ScanRun, ColumnTag, MaskingPolicy, MaskingPolicyVersion,
        QueryAuditLog, RiskEvent, RiskPolicy, RiskPolicyHistory,
    )
)
