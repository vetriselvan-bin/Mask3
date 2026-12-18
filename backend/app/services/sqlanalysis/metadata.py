"""The trusted metadata source for SQL analysis: existing database connector + the scanner's active column tags.

* STRUCTURE (which tables / columns exist, in what order) comes from the registered connection's
  ``DatabaseConnector`` (``list_schemas`` / ``list_tables`` / ``get_table_schema``): metadata queries only - no sample
  rows, no row counts, no SELECT on data.
* LABELS (detected type, classification) come from the metadata database: the ONE active ``column_tags`` row per column
  (the scanner guarantees at most one with a partial unique index). Only the label columns are selected - not the
  detection reasons.
    - no active tag   -> labels ``None`` (the policy layer fails closed: unclassified)
    - several active tags for one column (contradictory) -> classification ``UNAVAILABLE`` (the policy layer denies)
    - the tag store cannot be read -> ``CatalogUnavailableError`` (the analysis fails closed)
  A tag of a column that no longer exists is simply never looked up; a column that appeared after the last scan has no
  tag. Nothing the client sends is consulted.

An instance caches what it has read, so create one per request / analysis (never share one across requests).
Everything raised is ``CatalogUnavailableError`` without detail: driver and SQLAlchemy text may quote SQL or paths.
"""

from __future__ import annotations

from typing import Callable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.meta import ColumnTag
from app.schemas.database import DatabaseType
from app.services.database.base import DatabaseConnector
from app.services.policy.evaluator import CLASSIFICATION_UNAVAILABLE
from app.services.sqlanalysis.catalog import (
    POSTGRES,
    SQLITE,
    CatalogColumn,
    CatalogTable,
    CatalogUnavailableError,
)

_DIALECTS = {DatabaseType.SQLITE: SQLITE, DatabaseType.POSTGRESQL: POSTGRES}


class ConnectorCatalog:
    def __init__(
        self, connector: DatabaseConnector, session_factory: Callable[[], Session], connection_name: str
    ) -> None:
        dialect = _DIALECTS.get(connector.database_type)
        if dialect is None or not isinstance(connection_name, str) or not connection_name:
            raise ValueError("unsupported connector or connection name")
        self._connector = connector
        self._session_factory = session_factory
        self._connection_name = connection_name
        self._dialect = dialect
        self._schemas: list[str] | None = None
        self._tables: dict[str, list[str]] = {}
        self._tags: dict[str, dict[tuple[str, str], tuple[str | None, str | None]]] = {}
        self._loaded: dict[tuple[str, str], CatalogTable] = {}

    def __repr__(self) -> str:
        return f"ConnectorCatalog(connection={self._connection_name!r}, dialect={self._dialect})"

    @property
    def connection_name(self) -> str:
        return self._connection_name

    @property
    def dialect(self) -> str:
        return self._dialect

    @property
    def default_schema(self) -> str:
        return self._connector.default_schema

    def schema_names(self) -> list[str]:
        if self._schemas is None:
            self._schemas = self._guard(self._connector.list_schemas)
        return list(self._schemas)

    def table_names(self, schema_name: str) -> list[str]:
        if schema_name not in self._tables:
            self._tables[schema_name] = self._guard(self._connector.list_tables, schema_name)
        return list(self._tables[schema_name])

    def get_table(self, schema_name: str, table_name: str) -> CatalogTable:
        cached = self._loaded.get((schema_name, table_name))
        if cached is not None:
            return cached
        structure = self._guard(self._connector.get_table_schema, table_name, schema_name)
        tags = self._tags_for(schema_name)
        columns = []
        for c in structure.columns:
            detected, classification = tags.get((table_name, c.name), (None, None))
            columns.append(CatalogColumn(c.name, c.normalized_type.value, detected, classification))
        table = CatalogTable(schema_name, table_name, tuple(columns))
        self._loaded[(schema_name, table_name)] = table
        return table

    # ---- internals ---------------------------------------------------------------------------------------------
    @staticmethod
    def _guard(fn, *args):
        ok, value = False, None
        try:
            value = fn(*args)
            ok = True
        except Exception:  # noqa: BLE001 - connector / driver text may quote SQL, paths or credentials
            ok = False
        if not ok:
            raise CatalogUnavailableError()
        return value

    def _tags_for(self, schema_name: str) -> dict[tuple[str, str], tuple[str | None, str | None]]:
        if schema_name in self._tags:
            return self._tags[schema_name]
        rows = self._guard(self._read_tags, schema_name)
        grouped: dict[tuple[str, str], list[tuple[str, str]]] = {}
        for table, column, detected, classification in rows:
            grouped.setdefault((table, column), []).append((detected, classification))
        tags: dict[tuple[str, str], tuple[str | None, str | None]] = {}
        for key, found in grouped.items():
            tags[key] = found[0] if len(found) == 1 else (None, CLASSIFICATION_UNAVAILABLE)  # contradictory: fail closed
        self._tags[schema_name] = tags
        return tags

    def _read_tags(self, schema_name: str) -> list[tuple[str, str, str, str]]:
        session = self._session_factory()
        try:
            stmt = select(
                ColumnTag.table_name, ColumnTag.column_name, ColumnTag.detected_type, ColumnTag.classification
            ).where(
                func.lower(ColumnTag.connection_name) == self._connection_name.lower(),
                ColumnTag.schema_name == schema_name,
                ColumnTag.is_active.is_(True),
            )
            return [tuple(r) for r in session.execute(stmt).all()]
        finally:
            try:
                session.rollback()  # ends the read transaction; nothing was written
            finally:
                session.close()
