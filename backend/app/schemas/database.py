"""Typed, database-agnostic schema metadata returned by the database connectors (Phase 2D).

These models describe STRUCTURE only (names, types, keys, indexes). They never contain row data.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class DatabaseType(str, Enum):
    SQLITE = "sqlite"
    POSTGRESQL = "postgresql"


class NormalizedType(str, Enum):
    """Engine-independent column type families used by the scanner and masking layers."""

    INTEGER = "INTEGER"
    BIGINT = "BIGINT"
    FLOAT = "FLOAT"
    DECIMAL = "DECIMAL"
    BOOLEAN = "BOOLEAN"
    DATE = "DATE"
    TIMESTAMP = "TIMESTAMP"
    TEXT = "TEXT"
    JSON = "JSON"
    BINARY = "BINARY"
    UNKNOWN = "UNKNOWN"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class ForeignKeyInfo(_Frozen):
    name: str | None = None
    constrained_columns: list[str]
    referred_schema: str | None = None
    referred_table: str
    referred_columns: list[str]


class IndexInfo(_Frozen):
    name: str | None = None
    columns: list[str]
    unique: bool = False
    includes_expression: bool = False  # True when part of the index is an expression, not a plain column
    source: str = "index"  # "index" | "unique_constraint"


class ColumnSchema(_Frozen):
    name: str
    original_type: str = Field(description="Type exactly as the database declares it, e.g. 'DECIMAL(15,2)'")
    normalized_type: NormalizedType
    nullable: bool
    primary_key: bool = False
    primary_key_position: int | None = None
    default: str | None = None
    length: int | None = None
    precision: int | None = None
    scale: int | None = None
    foreign_keys: list[ForeignKeyInfo] = Field(default_factory=list)
    indexes: list[str] = Field(default_factory=list, description="Names of the indexes that include this column")


class TableSchema(_Frozen):
    database_name: str
    database_type: DatabaseType
    schema_name: str
    table_name: str
    columns: list[ColumnSchema]
    primary_keys: list[str] = Field(default_factory=list)
    foreign_keys: list[ForeignKeyInfo] = Field(default_factory=list)
    indexes: list[IndexInfo] = Field(default_factory=list)


class ConnectionTestResult(_Frozen):
    """Outcome of ``test_connection()``. ``error`` is a fixed, sanitised category, never driver text."""

    ok: bool
    database_type: DatabaseType
    database_name: str
    server_version: str | None = None
    read_only: bool | None = None
    current_user: str | None = None
    error: str | None = None
