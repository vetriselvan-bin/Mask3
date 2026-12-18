"""SQLAlchemy ORM models for the MASKX *metadata* database (maskx_meta.db) only.

Phase 2C: ``schema_version``, ``app_users``, ``app_credentials`` (bcrypt hashes, separate from users.csv) and
``db_connections`` (descriptors only, never database passwords).
Phase 3: ``scan_runs``, ``column_tags``. Phase 4A: ``masking_policies``, ``masking_policy_versions``.
Phase 4B.5: `query_audit_log` (append-only). Phase 4C.1: `risk_events` (append-only).
Banking tables are never modelled here.

Importing this package registers the models on ``MetaBase``. Nothing is created until the explicit
``scripts/init_meta_db.py`` is run; the FastAPI application never creates or migrates the database.
"""

from app.models.meta import (  # noqa: F401
    CURRENT_SCHEMA_VERSION,
    DB_TYPES,
    META_TABLE_NAMES,
    ROLES,
    AUDIT_TABLE_NAMES,
    QUERY_AUDIT_TRIGGERS,
    QueryAuditLog,
    RISK_EVENT_TRIGGERS,
    RISK_TABLE_NAMES,
    RiskEvent,
    DEFAULT_RISK_POLICY_SEED,
    RISK_POLICY_HISTORY_TRIGGERS,
    RISK_POLICY_TABLE_NAMES,
    RISK_POLICY_TRIGGERS,
    RiskPolicy,
    RiskPolicyHistory,
    AppCredential,
    AppUser,
    POLICY_TABLE_NAMES,
    POLICY_VERSION_TRIGGERS,
    ColumnTag,
    DbConnection,
    MaskingPolicy,
    MaskingPolicyVersion,
    ScanRun,
    SchemaVersion,
)
