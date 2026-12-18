"""Select a connector by REGISTERED connection name (Phase 2C ``db_connections`` descriptors).

The descriptor only says WHICH target to use. Credentials never come from the metadata database: they come from
``Settings`` through the existing cached ``get_target_engine``; no second engine or session factory is created.
A descriptor that does not match the configured target (path / host / port / database) is rejected, so a row in
the metadata database can never redirect the application to an unrelated database.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Callable

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.core.config import PROJECT_ROOT, Settings, get_settings
from app.core.database import TargetDialect, get_target_engine
from app.models.meta import DbConnection
from app.schemas.database import NormalizedType
from app.services.database.base import DatabaseConnector, check_identifier_shape
from app.services.database.errors import ConnectionNotFoundError, ConnectorConfigurationError
from app.services.database.postgres import PostgresConnector
from app.services.database.sqlite import SqliteConnector

logger = logging.getLogger("maskx.database")

# SQLite has no JSON type: this column holds JSON text (PostgreSQL declares it JSONB).
BANKING_SQLITE_TYPE_OVERRIDES: dict[tuple[str, str], NormalizedType] = {
    ("kyc_records", "kyc_meta"): NormalizedType.JSON,
}

EngineProvider = Callable[[TargetDialect], Engine]


def _resolve_descriptor_path(sqlite_path: str) -> Path:
    p = Path(sqlite_path)
    return (p if p.is_absolute() else PROJECT_ROOT / p).resolve()


def connector_for_descriptor(
    descriptor: DbConnection,
    settings: Settings | None = None,
    engine_provider: EngineProvider = get_target_engine,
) -> DatabaseConnector:
    settings = settings or get_settings()
    if not descriptor.is_active:
        raise ConnectionNotFoundError("Connection is not active.")

    if descriptor.db_type == "sqlite":
        if not descriptor.sqlite_path or _resolve_descriptor_path(descriptor.sqlite_path) != settings.sqlite_target_path.resolve():
            raise ConnectorConfigurationError("Connection does not match the configured SQLite target.")
        return SqliteConnector(
            engine_provider(TargetDialect.SQLITE), type_overrides=BANKING_SQLITE_TYPE_OVERRIDES
        )

    if descriptor.db_type == "postgresql":
        if (descriptor.host, descriptor.port, descriptor.database_name) != (
            settings.pg_host, settings.pg_port, settings.pg_database,
        ):
            raise ConnectorConfigurationError("Connection does not match the configured PostgreSQL target.")
        return PostgresConnector(engine_provider(TargetDialect.POSTGRESQL))

    raise ConnectorConfigurationError("Unsupported database type.")


def get_connector(
    connection_name: str,
    session: Session,
    settings: Settings | None = None,
    engine_provider: EngineProvider = get_target_engine,
) -> DatabaseConnector:
    """Connector for a registered connection name (case-insensitive). ``session`` is a METADATA session."""
    check_identifier_shape(connection_name, "connection name")
    descriptor = session.scalar(
        select(DbConnection).where(DbConnection.name.collate("NOCASE") == connection_name)
    )
    if descriptor is None:
        raise ConnectionNotFoundError("Unknown connection.")
    return connector_for_descriptor(descriptor, settings, engine_provider)
