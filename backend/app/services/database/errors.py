"""Connector errors. Messages are fixed or built from metadata names only: never connection strings,
driver error text, credentials or data values."""

from __future__ import annotations

from sqlalchemy import exc as sa_exc

from app.core.errors import MaskxError


class DatabaseConnectorError(MaskxError):
    status_code = 400
    code = "database_connector_error"


class InvalidIdentifierError(DatabaseConnectorError):
    code = "invalid_identifier"


class InvalidSampleRequestError(DatabaseConnectorError):
    code = "invalid_sample_request"


class ConnectorConfigurationError(DatabaseConnectorError):
    status_code = 500
    code = "connector_configuration_error"


class ConnectionNotFoundError(DatabaseConnectorError):
    status_code = 404
    code = "connection_not_found"


class ConnectionFailedError(DatabaseConnectorError):
    status_code = 503
    code = "database_unavailable"


class ReadOnlyVerificationError(DatabaseConnectorError):
    """A database-level read-only / timeout guarantee could not be established (Phase 4B.4). Fixed text only."""

    status_code = 503
    code = "read_only_verification_failed"


class NormalizationError(DatabaseConnectorError):
    code = "normalization_error"


def error_category(exc: BaseException) -> str:
    """Map any exception to a fixed, secret-free description. The exception TEXT is never used."""
    if isinstance(exc, DatabaseConnectorError):
        return exc.message
    if isinstance(exc, sa_exc.OperationalError):
        return "could not connect to or query the database (operational error)"
    if isinstance(exc, sa_exc.InterfaceError):
        return "database driver interface error"
    if isinstance(exc, sa_exc.ProgrammingError):
        return "the database rejected the request (insufficient privileges or invalid object)"
    if isinstance(exc, sa_exc.DatabaseError):
        return "database error"
    if isinstance(exc, sa_exc.SQLAlchemyError):
        return "database access error"
    return "unexpected error"
