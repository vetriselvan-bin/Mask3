"""Database connector abstraction (Phase 2D): read-only SQLite / PostgreSQL access to target banking databases."""

from app.services.database.base import DatabaseConnector, SampleBatch, SqlAlchemyConnector
from app.services.database.errors import (
    ConnectionFailedError,
    ConnectionNotFoundError,
    ConnectorConfigurationError,
    DatabaseConnectorError,
    InvalidIdentifierError,
    InvalidSampleRequestError,
    NormalizationError,
    ReadOnlyVerificationError,
)
from app.services.database.factory import connector_for_descriptor, get_connector
from app.services.database.postgres import PostgresConnector
from app.services.database.sqlite import SqliteConnector
from app.services.database.types import normalize_type, normalize_value

__all__ = [
    "ConnectionFailedError", "ConnectionNotFoundError", "ConnectorConfigurationError", "DatabaseConnector",
    "DatabaseConnectorError", "InvalidIdentifierError", "InvalidSampleRequestError", "NormalizationError",
    "PostgresConnector", "SampleBatch", "SqlAlchemyConnector", "SqliteConnector", "connector_for_descriptor",
    "get_connector", "normalize_type", "normalize_value", "ReadOnlyVerificationError",
]
