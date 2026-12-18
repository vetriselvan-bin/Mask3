"""SQLite connector (the original banking database, opened read-only by the existing target engine).

Preserved guarantees (set by ``app.core.database.build_sqlite_target_engine``): URI ``mode=ro`` and
``PRAGMA query_only = ON`` on every connection. This connector refuses an engine that is not read-only and
only executes SELECT / read-only PRAGMA statements.
"""

from __future__ import annotations

import time
from pathlib import PurePosixPath

from sqlalchemy.engine import Connection, Engine
from sqlalchemy.engine.reflection import Inspector

from app.schemas.database import ConnectionTestResult, DatabaseType, IndexInfo
from app.services.database.base import SqlAlchemyConnector, quote_literal_identifier
from app.services.database.errors import (
    ConnectionFailedError,
    ConnectorConfigurationError,
    DatabaseConnectorError,
    InvalidIdentifierError,
    ReadOnlyVerificationError,
    error_category,
)
from sqlalchemy import exc as sa_exc

SQLITE_SCHEMA = "main"


def _database_label(engine: Engine) -> str:
    """File stem only (never the directory path)."""
    raw = engine.url.database or "sqlite"
    if raw.startswith("file:"):
        raw = raw[5:]
    return PurePosixPath(raw.replace("\\", "/")).stem or "sqlite"


class SqliteConnector(SqlAlchemyConnector):
    database_type = DatabaseType.SQLITE

    def __init__(self, engine: Engine, *, database_name: str | None = None, type_overrides=None) -> None:
        if engine.dialect.name != "sqlite":
            raise ConnectorConfigurationError("SqliteConnector requires a SQLite engine.")
        query = engine.url.query
        if query.get("mode") != "ro":  # fail closed: never wrap a writable engine (e.g. the metadata DB)
            raise ConnectorConfigurationError("SQLite target engine must be opened read-only (mode=ro).")
        super().__init__(engine, database_name=database_name or _database_label(engine), type_overrides=type_overrides)

    @property
    def default_schema(self) -> str:
        return SQLITE_SCHEMA

    # ---- hooks --------------------------------------------------------------------------------
    def _effective_schema(self, insp: Inspector, schema: str | None) -> str:
        if schema is None or schema == SQLITE_SCHEMA:
            return SQLITE_SCHEMA
        raise InvalidIdentifierError("Unknown schema.")  # SQLite exposes only 'main' here

    def _inspector_schema(self, schema_name: str) -> str | None:
        return None

    def _declared_types(self, conn: Connection, schema_name: str, table_name: str) -> dict[str, str]:
        """PRAGMA table_info keeps the type text exactly as declared (e.g. 'DECIMAL(15,2)', 'TIMESTAMP').

        ``table_name`` is already validated against sqlite_master via the inspector, then quoted.
        """
        rows = conn.exec_driver_sql(f"PRAGMA table_info({quote_literal_identifier(table_name)})").fetchall()
        return {r[1]: (r[2] or "") for r in rows}

    def _indexes(self, insp: Inspector, schema_name: str, tbl: str) -> list[IndexInfo]:
        """PRAGMA index_list / index_info: unlike SQLAlchemy reflection this also reports the implicit indexes
        behind inline UNIQUE constraints and expression indexes. Primary-key indexes are reported via PKs."""
        conn = insp.bind
        quoted = quote_literal_identifier(tbl)  # validated against inspected metadata by the caller
        result: list[IndexInfo] = []
        for row in conn.exec_driver_sql(f"PRAGMA index_list({quoted})").fetchall():
            name, unique, origin = row[1], bool(row[2]), row[3]
            if origin == "pk":
                continue
            info = conn.exec_driver_sql(f"PRAGMA index_info({quote_literal_identifier(name)})").fetchall()
            names = [r[2] for r in sorted(info, key=lambda r: r[0])]
            result.append(
                IndexInfo(
                    name=name,
                    columns=[n for n in names if n is not None],
                    unique=unique,
                    includes_expression=any(n is None for n in names),
                    source="unique_constraint" if origin == "u" else "index",
                )
            )
        return result

    # ---- verified read-only execution (Phase 4B.4) -----------------------------------------------
    def _open_read_only(self, timeout_seconds: float) -> Connection:
        """``mode=ro`` is checked in the constructor; here ``PRAGMA query_only`` must read back as ON and the driver
        must support a progress handler, which is what enforces the time limit (SQLite has no statement timeout)."""
        conn: Connection | None = None
        failure: type[DatabaseConnectorError] | None = None
        try:
            conn = self._engine.connect()
            query_only = conn.exec_driver_sql("PRAGMA query_only").scalar()
            driver = conn.connection.driver_connection
            install = getattr(driver, "set_progress_handler", None)
            if query_only != 1 or install is None:
                failure = ReadOnlyVerificationError
            else:
                deadline = time.monotonic() + timeout_seconds
                install(lambda: 1 if time.monotonic() > deadline else 0, 1000)  # non-zero aborts the statement
        except (sa_exc.OperationalError, sa_exc.InterfaceError):
            failure = ConnectionFailedError
        except Exception:  # noqa: BLE001 - driver text can quote paths / SQL
            failure = ReadOnlyVerificationError
        if failure is not None:
            if conn is not None:
                self._close_read_only(conn)
            raise failure("Read-only execution could not be established.")
        assert conn is not None
        return conn

    def _close_read_only(self, conn: Connection) -> None:
        try:
            handler = getattr(conn.connection.driver_connection, "set_progress_handler", None)
            if handler is not None:
                handler(None, 0)  # the pooled connection must not keep this query's deadline
        except Exception:  # noqa: BLE001
            pass
        super()._close_read_only(conn)

    # ---- connection test ----------------------------------------------------------------------
    def test_connection(self) -> ConnectionTestResult:
        base = dict(database_type=self.database_type, database_name=self.database_name)
        try:
            with self._engine.connect() as conn:
                version = conn.exec_driver_sql("select sqlite_version()").scalar_one()
                query_only = conn.exec_driver_sql("PRAGMA query_only").scalar_one()
        except (DatabaseConnectorError, sa_exc.SQLAlchemyError) as e:
            return ConnectionTestResult(ok=False, error=error_category(e), **base)
        read_only = bool(query_only)
        return ConnectionTestResult(
            ok=read_only,
            server_version=str(version),
            read_only=read_only,
            error=None if read_only else "read-only guard (PRAGMA query_only) is not active",
            **base,
        )
