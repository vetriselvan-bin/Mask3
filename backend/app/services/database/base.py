"""Database-agnostic connector interface plus the shared SQLAlchemy implementation.

* ``DatabaseConnector`` is the interface future services (PII scanner, masking) depend on.
* ``SqlAlchemyConnector`` implements it once on top of an EXISTING engine (``get_target_engine``); the
  SQLite and PostgreSQL connectors only add dialect specifics. No engine or session factory is created here.

Everything is read-only: only SELECT statements built from inspected metadata are ever executed, identifiers
are validated against the inspected schema (exact, case-sensitive match) and quoted by SQLAlchemy.
Error messages never contain connection strings, credentials, driver text or data values.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping, Sequence

from sqlalchemy import column, func, inspect, select, table
from sqlalchemy import exc as sa_exc
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.engine.reflection import Inspector
from sqlalchemy.sql.elements import quoted_name

from app.schemas.database import (
    ColumnSchema,
    ConnectionTestResult,
    DatabaseType,
    ForeignKeyInfo,
    IndexInfo,
    NormalizedType,
    TableSchema,
)
from app.services.database.errors import (
    ConnectionFailedError,
    ConnectorConfigurationError,
    DatabaseConnectorError,
    InvalidIdentifierError,
    InvalidSampleRequestError,
    error_category,
)
from app.services.database.types import normalize_type, normalize_value, parse_type_params

logger = logging.getLogger("maskx.database")

MAX_IDENTIFIER_LENGTH = 128
MAX_SAMPLE_ROWS = 1000
DEFAULT_SAMPLE_ROWS = 10
MAX_EXECUTION_SECONDS = 60.0


@dataclass(frozen=True)
class SampleBatch:
    """Rows sampled for INTERNAL use (future PII scanning). Values are hidden from repr/str so that a stray
    log statement or traceback cannot leak them. Never serialise this object into an API response."""

    table_name: str
    schema_name: str
    columns: tuple[str, ...]
    rows: list[dict[str, Any]] = field(repr=False)

    @property
    def row_count(self) -> int:
        return len(self.rows)

    def __repr__(self) -> str:
        return (f"SampleBatch(table={self.schema_name}.{self.table_name}, columns={len(self.columns)}, "
                f"rows={len(self.rows)}, values=<hidden>)")

    __str__ = __repr__


class DatabaseConnector(ABC):
    """Common interface implemented by every supported database."""

    database_type: DatabaseType

    @property
    @abstractmethod
    def database_name(self) -> str: ...

    @property
    @abstractmethod
    def default_schema(self) -> str: ...

    @abstractmethod
    def test_connection(self) -> ConnectionTestResult: ...

    @abstractmethod
    def list_schemas(self) -> list[str]:
        """User-visible schema names (SQLite: ['main']; PostgreSQL: without system schemas)."""

    @abstractmethod
    def list_tables(self, schema: str | None = None) -> list[str]: ...

    @abstractmethod
    def get_table_schema(self, table_name: str, schema: str | None = None) -> TableSchema: ...

    @abstractmethod
    def get_all_schemas(self, schema: str | None = None) -> list[TableSchema]: ...

    @abstractmethod
    def get_row_count(self, table_name: str, schema: str | None = None) -> int: ...

    @abstractmethod
    def get_primary_keys(self, table_name: str, schema: str | None = None) -> list[str]: ...

    @abstractmethod
    def get_foreign_keys(self, table_name: str, schema: str | None = None) -> list[ForeignKeyInfo]: ...

    @abstractmethod
    def get_indexes(self, table_name: str, schema: str | None = None) -> list[IndexInfo]: ...

    @abstractmethod
    def sample_rows(
        self,
        table_name: str,
        *,
        columns: Sequence[str] | None = None,
        limit: int = DEFAULT_SAMPLE_ROWS,
        schema: str | None = None,
        normalize: bool = True,
    ) -> SampleBatch:
        """INTERNAL: strictly limited sample for future PII scanning. Never expose through an API."""

    @contextmanager
    def read_only_execution(self, *, timeout_seconds: float) -> Iterator[Connection]:
        """INTERNAL (Phase 4B.4): a verified read-only connection for executing one validated, already-analysed query.

        Not abstract: a connector that cannot guarantee read-only execution simply does not support it."""
        raise ConnectorConfigurationError("This connector does not support query execution.")
        yield  # pragma: no cover - makes this a generator function


def check_identifier_shape(value: object, what: str) -> str:
    """Cheap structural checks BEFORE the (authoritative) comparison with inspected metadata."""
    if not isinstance(value, str) or not value:
        raise InvalidIdentifierError(f"Invalid {what}.")
    if len(value) > MAX_IDENTIFIER_LENGTH or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise InvalidIdentifierError(f"Invalid {what}.")
    return value


def quote_literal_identifier(name: str) -> str:
    """Double-quote an identifier (only used for names that were already validated against inspected metadata)."""
    return '"' + name.replace('"', '""') + '"'


class SqlAlchemyConnector(DatabaseConnector):
    def __init__(
        self,
        engine: Engine,
        *,
        database_name: str,
        type_overrides: Mapping[tuple[str, str], NormalizedType] | None = None,
    ) -> None:
        self._engine = engine
        self._database_name = database_name
        # (table, column) -> NormalizedType, for columns whose meaning the declared type cannot express
        # (e.g. JSON stored in a SQLite TEXT column)
        self._type_overrides = dict(type_overrides or {})

    def __repr__(self) -> str:  # never include the engine / URL
        return f"<{type(self).__name__} database={self._database_name!r}>"

    @property
    def database_name(self) -> str:
        return self._database_name

    # ---- dialect hooks ------------------------------------------------------------------------
    @abstractmethod
    def _effective_schema(self, insp: Inspector, schema: str | None) -> str:
        """Validated schema name (display name)."""

    def _inspector_schema(self, schema_name: str) -> str | None:
        """Value passed to the Inspector (SQLite has no schemas, so it passes None)."""
        return schema_name

    def _declared_types(self, conn: Connection, schema_name: str, table_name: str) -> dict[str, str] | None:
        """Raw declared column types, when the dialect can provide them more faithfully than reflection."""
        return None

    # ---- plumbing -----------------------------------------------------------------------------
    @contextmanager
    def _connection(self) -> Iterator[Connection]:
        try:
            with self._engine.connect() as conn:
                yield conn
        except DatabaseConnectorError:
            raise
        except (sa_exc.OperationalError, sa_exc.InterfaceError) as e:
            raise ConnectionFailedError(f"Database unavailable: {error_category(e)}.") from None
        except sa_exc.SQLAlchemyError as e:
            raise DatabaseConnectorError(f"Database request failed: {error_category(e)}.") from None

    def _resolve_table(self, insp: Inspector, table_name: str, schema: str | None) -> tuple[str, str]:
        check_identifier_shape(table_name, "table name")
        schema_name = self._effective_schema(insp, schema)
        known = insp.get_table_names(schema=self._inspector_schema(schema_name))
        if table_name not in known:  # exact, case-sensitive: ambiguous or unknown names fail closed
            raise InvalidIdentifierError("Unknown table.")
        return schema_name, table_name

    def _table_clause(self, schema_name: str, table_name: str):
        schema = quoted_name(schema_name, True) if self._inspector_schema(schema_name) is not None else None
        return table(quoted_name(table_name, True), schema=schema)

    def _compile_type(self, sa_type: Any) -> str:
        try:
            return str(sa_type.compile(dialect=self._engine.dialect))
        except Exception:  # unknown / exotic types
            return type(sa_type).__name__

    # ---- verified read-only execution (internal; Phase 4B.4) ------------------------------------
    @abstractmethod
    def _open_read_only(self, timeout_seconds: float) -> Connection:
        """A connection on which read-only mode AND a statement time limit are VERIFIED, or an exception.

        Implementations must release the connection themselves when verification fails."""

    def _close_read_only(self, conn: Connection) -> None:
        """Roll back (nothing is ever committed), then release the connection. Never raises."""
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass

    @contextmanager
    def read_only_execution(self, *, timeout_seconds: float) -> Iterator[Connection]:
        """Yield a verified read-only connection; always rolled back and closed afterwards.

        Errors raised by the caller's body propagate untouched (they are not re-mapped to connector errors).
        Raises ``ReadOnlyVerificationError`` when read-only mode or the time limit cannot be established and
        ``ConnectionFailedError`` when the database cannot be reached - both with fixed text."""
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not 0 < timeout_seconds <= MAX_EXECUTION_SECONDS
        ):
            raise ConnectorConfigurationError("Invalid execution timeout.")
        conn = self._open_read_only(float(timeout_seconds))
        try:
            yield conn
        finally:
            self._close_read_only(conn)

    # ---- structure ----------------------------------------------------------------------------
    def _visible_schemas(self, insp: Inspector) -> list[str]:
        return [self.default_schema]

    def list_schemas(self) -> list[str]:
        with self._connection() as conn:
            return sorted(self._visible_schemas(inspect(conn)))

    def list_tables(self, schema: str | None = None) -> list[str]:
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name = self._effective_schema(insp, schema)
            return sorted(insp.get_table_names(schema=self._inspector_schema(schema_name)))

    def get_table_schema(self, table_name: str, schema: str | None = None) -> TableSchema:
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name, tbl = self._resolve_table(insp, table_name, schema)
            return self._build_table_schema(conn, insp, schema_name, tbl)

    def get_all_schemas(self, schema: str | None = None) -> list[TableSchema]:
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name = self._effective_schema(insp, schema)
            names = sorted(insp.get_table_names(schema=self._inspector_schema(schema_name)))
            return [self._build_table_schema(conn, insp, schema_name, n) for n in names]

    def get_primary_keys(self, table_name: str, schema: str | None = None) -> list[str]:
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name, tbl = self._resolve_table(insp, table_name, schema)
            return self._primary_keys(insp, schema_name, tbl)

    def get_foreign_keys(self, table_name: str, schema: str | None = None) -> list[ForeignKeyInfo]:
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name, tbl = self._resolve_table(insp, table_name, schema)
            return self._foreign_keys(insp, schema_name, tbl)

    def get_indexes(self, table_name: str, schema: str | None = None) -> list[IndexInfo]:
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name, tbl = self._resolve_table(insp, table_name, schema)
            return self._indexes(insp, schema_name, tbl)

    def get_row_count(self, table_name: str, schema: str | None = None) -> int:
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name, tbl = self._resolve_table(insp, table_name, schema)
            stmt = select(func.count()).select_from(self._table_clause(schema_name, tbl))
            return int(conn.execute(stmt).scalar_one())

    # ---- builders -----------------------------------------------------------------------------
    def _primary_keys(self, insp: Inspector, schema_name: str, tbl: str) -> list[str]:
        pk = insp.get_pk_constraint(tbl, schema=self._inspector_schema(schema_name)) or {}
        return list(pk.get("constrained_columns") or [])

    def _foreign_keys(self, insp: Inspector, schema_name: str, tbl: str) -> list[ForeignKeyInfo]:
        result = []
        for fk in insp.get_foreign_keys(tbl, schema=self._inspector_schema(schema_name)):
            result.append(
                ForeignKeyInfo(
                    name=fk.get("name"),
                    constrained_columns=list(fk.get("constrained_columns") or []),
                    referred_schema=fk.get("referred_schema"),
                    referred_table=fk["referred_table"],
                    referred_columns=list(fk.get("referred_columns") or []),
                )
            )
        return result

    def _indexes(self, insp: Inspector, schema_name: str, tbl: str) -> list[IndexInfo]:
        isch = self._inspector_schema(schema_name)
        result: list[IndexInfo] = []
        for ix in insp.get_indexes(tbl, schema=isch):
            names = list(ix.get("column_names") or [])
            result.append(
                IndexInfo(
                    name=ix.get("name"),
                    columns=[c for c in names if c is not None],
                    unique=bool(ix.get("unique")),
                    includes_expression=any(c is None for c in names) or bool(ix.get("expressions")),
                )
            )
        try:
            uniques = insp.get_unique_constraints(tbl, schema=isch)
        except NotImplementedError:
            uniques = []
        seen = {(tuple(i.columns), i.unique) for i in result}
        for uc in uniques:
            cols = tuple(uc.get("column_names") or ())
            if (cols, True) in seen:
                continue  # already reported as the unique index that enforces it
            result.append(IndexInfo(name=uc.get("name"), columns=list(cols), unique=True, source="unique_constraint"))
        return result

    def _build_table_schema(self, conn: Connection, insp: Inspector, schema_name: str, tbl: str) -> TableSchema:
        isch = self._inspector_schema(schema_name)
        declared = self._declared_types(conn, schema_name, tbl) or {}
        pk_info = insp.get_pk_constraint(tbl, schema=isch) or {}
        pk_cols = list(pk_info.get("constrained_columns") or [])
        fks = self._foreign_keys(insp, schema_name, tbl)
        indexes = self._indexes(insp, schema_name, tbl)

        columns: list[ColumnSchema] = []
        for col in insp.get_columns(tbl, schema=isch):
            name = col["name"]
            original = declared.get(name) or self._compile_type(col["type"])
            normalized = self._type_overrides.get((tbl, name)) or normalize_type(original, self.database_type)
            first, second = parse_type_params(original)
            is_numeric = normalized is NormalizedType.DECIMAL
            default = col.get("default")
            columns.append(
                ColumnSchema(
                    name=name,
                    original_type=original,
                    normalized_type=normalized,
                    nullable=bool(col.get("nullable", True)),
                    primary_key=name in pk_cols,
                    primary_key_position=(pk_cols.index(name) + 1) if name in pk_cols else None,
                    default=None if default is None else str(default),
                    length=first if normalized is NormalizedType.TEXT else None,
                    precision=first if is_numeric else None,
                    scale=second if is_numeric else None,
                    foreign_keys=[fk for fk in fks if name in fk.constrained_columns],
                    indexes=[ix.name for ix in indexes if name in ix.columns and ix.name],
                )
            )
        return TableSchema(
            database_name=self.database_name,
            database_type=self.database_type,
            schema_name=schema_name,
            table_name=tbl,
            columns=columns,
            primary_keys=pk_cols,
            foreign_keys=fks,
            indexes=indexes,
        )

    # ---- safe sampling (internal) -----------------------------------------------------------------
    def sample_rows(
        self,
        table_name: str,
        *,
        columns: Sequence[str] | None = None,
        limit: int = DEFAULT_SAMPLE_ROWS,
        schema: str | None = None,
        normalize: bool = True,
    ) -> SampleBatch:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_SAMPLE_ROWS:
            raise InvalidSampleRequestError(f"Sample size must be an integer between 1 and {MAX_SAMPLE_ROWS}.")
        with self._connection() as conn:
            insp = inspect(conn)
            schema_name, tbl = self._resolve_table(insp, table_name, schema)
            schema_info = self._build_table_schema(conn, insp, schema_name, tbl)
            by_name = {c.name: c for c in schema_info.columns}

            if columns is None:
                selected = [c.name for c in schema_info.columns]
            else:
                if isinstance(columns, str) or not columns:
                    raise InvalidSampleRequestError("Columns must be a non-empty list of column names.")
                selected = [check_identifier_shape(c, "column name") for c in columns]
                if len(set(selected)) != len(selected):
                    raise InvalidIdentifierError("Duplicate column names are not allowed.")
                if any(c not in by_name for c in selected):  # exact match against inspected columns
                    raise InvalidIdentifierError("Unknown column.")

            clause = self._table_clause(schema_name, tbl)
            stmt = select(*[column(quoted_name(c, True)) for c in selected]).select_from(clause)
            if schema_info.primary_keys:  # deterministic sample (and cheap: ordered by an indexed key)
                stmt = stmt.order_by(*[column(quoted_name(c, True)) for c in schema_info.primary_keys])
            stmt = stmt.limit(limit)  # bound parameter

            result = conn.execute(stmt)
            rows = []
            for raw in result.fetchmany(limit):  # hard cap even if the driver ignored LIMIT
                values = list(raw)
                if normalize:
                    values = [
                        normalize_value(v, by_name[c].normalized_type, scale=by_name[c].scale)
                        for c, v in zip(selected, values)
                    ]
                rows.append(dict(zip(selected, values)))
        # counts and names only: sampled values are never logged
        logger.info("Sampled %d row(s) / %d column(s) from %s.%s", len(rows), len(selected), schema_name, tbl)
        return SampleBatch(table_name=tbl, schema_name=schema_name, columns=tuple(selected), rows=rows)
