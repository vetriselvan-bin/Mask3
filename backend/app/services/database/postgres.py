"""PostgreSQL connector (least-privilege role ``maskx_reader`` only, read-only sessions).

The engine comes from ``app.core.database.get_target_engine`` and keeps ``default_transaction_read_only=on``.
The connector refuses any engine whose user is not ``maskx_reader`` (never ``saffron`` / ``postgres`` / a
superuser). Schemas are supported and identifiers are always quoted; system schemas are not exposed.
"""

from __future__ import annotations

from sqlalchemy import exc as sa_exc
from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.engine.reflection import Inspector

from app.schemas.database import ConnectionTestResult, DatabaseType
from app.services.database.base import SqlAlchemyConnector, check_identifier_shape
from app.services.database.errors import (
    ConnectionFailedError,
    ConnectorConfigurationError,
    DatabaseConnectorError,
    InvalidIdentifierError,
    ReadOnlyVerificationError,
    error_category,
)

REQUIRED_PG_USER = "maskx_reader"
PG_DEFAULT_SCHEMA = "public"

_TEST_SQL = text(
    "SELECT current_user, current_setting('transaction_read_only'), "
    "COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false), "
    "current_setting('server_version')"
)


LOCK_TIMEOUT_MS = 3_000  # the role's configured limits (scripts/setup_postgres_reader.py); we never go above them
IDLE_IN_TRANSACTION_MS = 30_000
_TIMEOUT_NAMES = ("statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout")
_TIMEOUTS_SQL = text(
    "SELECT name, setting FROM pg_settings WHERE name IN "
    "('statement_timeout', 'lock_timeout', 'idle_in_transaction_session_timeout')"
)
_SET_CONFIG = text("SELECT set_config(:name, :value, true)")  # true: this transaction only; values are bound
_READ_ONLY_SQL = text("SELECT current_setting('transaction_read_only')")


def _is_system_schema(name: str) -> bool:
    lowered = name.lower()
    return lowered.startswith("pg_") or lowered == "information_schema"


class PostgresConnector(SqlAlchemyConnector):
    database_type = DatabaseType.POSTGRESQL

    def __init__(self, engine: Engine, *, database_name: str | None = None, type_overrides=None) -> None:
        if engine.dialect.name != "postgresql":
            raise ConnectorConfigurationError("PostgresConnector requires a PostgreSQL engine.")
        if engine.url.username != REQUIRED_PG_USER:
            raise ConnectorConfigurationError(f"PostgreSQL connections must use the '{REQUIRED_PG_USER}' role.")
        super().__init__(engine, database_name=database_name or engine.url.database or "postgresql",
                         type_overrides=type_overrides)

    @property
    def default_schema(self) -> str:
        return PG_DEFAULT_SCHEMA

    # ---- hooks --------------------------------------------------------------------------------
    def _visible_schemas(self, insp: Inspector) -> list[str]:
        return [s for s in insp.get_schema_names() if not _is_system_schema(s)]

    def _effective_schema(self, insp: Inspector, schema: str | None) -> str:
        name = PG_DEFAULT_SCHEMA if schema is None else check_identifier_shape(schema, "schema name")
        if _is_system_schema(name):
            raise InvalidIdentifierError("Unknown schema.")  # system schemas are never exposed
        if name not in insp.get_schema_names():  # exact, case-sensitive
            raise InvalidIdentifierError("Unknown schema.")
        return name

    # ---- verified read-only execution (Phase 4B.4) -----------------------------------------------
    def _open_read_only(self, timeout_seconds: float) -> Connection:
        """A READ ONLY transaction as ``maskx_reader`` (never a superuser) with statement / lock / idle-in-transaction
        timeouts that are all non-zero. Existing (role-level) limits are kept when they are stricter than ours -
        they are never loosened. Everything is read back from the server before the connection is handed out."""
        conn: Connection | None = None
        failure: type[DatabaseConnectorError] | None = None
        try:
            conn = self._engine.connect().execution_options(postgresql_readonly=True)
            user, ro_setting, is_super, _version = conn.execute(_TEST_SQL).one()
            if user != REQUIRED_PG_USER or is_super or str(ro_setting).lower() != "on":
                failure = ReadOnlyVerificationError
            else:
                current = self._timeouts(conn)
                wanted = {
                    "statement_timeout": max(1, int(timeout_seconds * 1000)),
                    "lock_timeout": LOCK_TIMEOUT_MS,
                    "idle_in_transaction_session_timeout": IDLE_IN_TRANSACTION_MS,
                }
                for name, cap in wanted.items():
                    existing = current.get(name, 0)
                    value = existing if 0 < existing <= cap else cap  # never looser than the role's own limit
                    conn.execute(_SET_CONFIG, {"name": name, "value": str(value)})
                effective = self._timeouts(conn)
                if any(not 0 < effective.get(name, 0) <= cap for name, cap in wanted.items()):
                    failure = ReadOnlyVerificationError
                elif conn.execute(_READ_ONLY_SQL).scalar() != "on":
                    failure = ReadOnlyVerificationError
        except (sa_exc.OperationalError, sa_exc.InterfaceError):
            failure = ConnectionFailedError
        except Exception:  # noqa: BLE001 - driver text can quote SQL, hosts or roles
            failure = ReadOnlyVerificationError
        if failure is not None:
            if conn is not None:
                self._close_read_only(conn)
            raise failure("Read-only execution could not be established.")
        assert conn is not None
        return conn

    @staticmethod
    def _timeouts(conn: Connection) -> dict[str, int]:
        """The effective value of each timeout in milliseconds (``pg_settings`` reports time settings in ms)."""
        rows = conn.execute(_TIMEOUTS_SQL).all()
        found = {str(name): int(setting) for name, setting in rows}
        if set(found) != set(_TIMEOUT_NAMES):
            raise ValueError("timeouts unavailable")
        return found

    # ---- connection test ----------------------------------------------------------------------
    def test_connection(self) -> ConnectionTestResult:
        base = dict(database_type=self.database_type, database_name=self.database_name)
        try:
            with self._engine.connect() as conn:
                user, ro_setting, is_super, version = conn.execute(_TEST_SQL).one()
        except (DatabaseConnectorError, sa_exc.SQLAlchemyError) as e:
            return ConnectionTestResult(ok=False, error=error_category(e), **base)
        read_only = str(ro_setting).lower() == "on"
        problem = None
        if user != REQUIRED_PG_USER:
            problem = f"connected as an unexpected role (expected '{REQUIRED_PG_USER}')"
        elif is_super:
            problem = "the connected role is a superuser"
        elif not read_only:
            problem = "the session is not read-only"
        return ConnectionTestResult(
            ok=problem is None,
            server_version=str(version),
            read_only=read_only,
            current_user=str(user),
            error=problem,
            **base,
        )
