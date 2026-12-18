"""The trusted schema metadata interface of the SQL analyser, plus identifier-matching rules.

``SchemaCatalog`` is what the (pure) lineage analyser sees: the tables and columns that EXIST in the connected database
(structure only - never a row) together with the scanner's trusted labels for each column. It is injected, so the
analyser has no database dependency. ``metadata.ConnectorCatalog`` implements it over the existing database connector and
the active ``column_tags`` of the metadata database; ``StaticCatalog`` is an in-memory implementation for tests and tools.

Nothing in a query is ever trusted to name a table or column: every identifier is matched against the catalog.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping, Protocol, Sequence, runtime_checkable

SQLITE = "sqlite"
POSTGRES = "postgres"
SUPPORTED_DIALECTS = (SQLITE, POSTGRES)


class CatalogUnavailableError(Exception):
    """The metadata could not be read (store or database outage, a table that vanished). Carries no detail."""


@dataclass(frozen=True)
class CatalogColumn:
    """One real column. ``detected_type`` / ``classification`` are the scanner's active tag, or ``None`` when the column
    has none (the policy layer then fails closed). They are labels, never values."""

    name: str
    normalized_type: str = "UNKNOWN"
    detected_type: str | None = None
    classification: str | None = None


@dataclass(frozen=True)
class CatalogTable:
    """A real table; ``columns`` are in the database-defined order (wildcards expand in this order)."""

    schema_name: str
    table_name: str
    columns: tuple[CatalogColumn, ...]


@runtime_checkable
class SchemaCatalog(Protocol):
    """Trusted metadata for ONE registered connection. Implementations raise ``CatalogUnavailableError`` on outages."""

    @property
    def connection_name(self) -> str: ...

    @property
    def dialect(self) -> str:
        """The SQLGlot dialect name: ``"sqlite"`` or ``"postgres"``."""

    @property
    def default_schema(self) -> str: ...

    def schema_names(self) -> Sequence[str]: ...

    def table_names(self, schema_name: str) -> Sequence[str]: ...

    def get_table(self, schema_name: str, table_name: str) -> CatalogTable: ...


@dataclass(frozen=True)
class StaticCatalog:
    """An in-memory catalog: ``tables[schema][table] = [CatalogColumn, ...]``."""

    connection_name: str
    dialect: str
    default_schema: str
    tables: Mapping[str, Mapping[str, Sequence[CatalogColumn]]] = field(repr=False)

    def schema_names(self) -> Sequence[str]:
        return tuple(self.tables)

    def table_names(self, schema_name: str) -> Sequence[str]:
        return tuple(self.tables.get(schema_name, {}))

    def get_table(self, schema_name: str, table_name: str) -> CatalogTable:
        try:
            columns = tuple(self.tables[schema_name][table_name])
        except KeyError:
            raise CatalogUnavailableError() from None
        return CatalogTable(schema_name, table_name, columns)


class IdentifierRules:
    """How a dialect compares identifiers. Matching is exact where the dialect is exact and never guesses where it is not.

    * PostgreSQL: an unquoted identifier is folded to lower case; a quoted one is compared exactly.
    * SQLite: identifiers are case-insensitive whether quoted or not (a catalog holding two names that differ only in
      case therefore makes the name *ambiguous*, which the analyser refuses).
    """

    def __init__(self, dialect: str) -> None:
        if dialect not in SUPPORTED_DIALECTS:
            raise ValueError("unsupported dialect")
        self.dialect = dialect

    def written_key(self, name: str, quoted: bool) -> str:
        """The comparison key of an identifier as written in a query."""
        if self.dialect == SQLITE:
            return name.casefold()
        return name if quoted else name.lower()

    def stored_key(self, name: str) -> str:
        """The comparison key of a name stored in the catalog (already the final, case-exact spelling)."""
        return name.casefold() if self.dialect == SQLITE else name

    def display(self, name: str, quoted: bool) -> str:
        """The result-column name a database would report for an identifier written in a query."""
        if self.dialect == SQLITE:
            return name
        return name if quoted else name.lower()

    def match(self, name: str, quoted: bool, candidates: Iterable[str]) -> tuple[str | None, bool]:
        """``(match, ambiguous)``: the single catalog name ``name`` denotes, or ``(None, True)`` if several do."""
        key = self.written_key(name, quoted)
        hits = [c for c in candidates if self.stored_key(c) == key]
        if len(hits) == 1:
            return hits[0], False
        if len(hits) > 1:
            return None, True
        return None, False
