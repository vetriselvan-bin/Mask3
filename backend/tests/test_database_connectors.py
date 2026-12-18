"""Phase 2D tests: database connector abstraction.

* Unit / SQLite tests use temporary SQLite files created inside ``tmp_path`` (writes only to those temp files).
* A few SQLite tests open the supplied banking database strictly READ-ONLY (``mode=ro``), and verify afterwards
  that its SHA-256 is unchanged. No write probe is ever run against it.
* PostgreSQL unit tests use fakes: no PostgreSQL connection is made.
* Optional PostgreSQL integration tests run ONLY when ``MASKX_RUN_PG_INTEGRATION=1`` is set explicitly.
"""

from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy import exc as sa_exc
from sqlalchemy.dialects import postgresql
from sqlalchemy.engine import Engine
from sqlalchemy.sql import sqltypes

from app.core.config import Settings
from app.core.database import (
    TargetDialect,
    build_meta_engine,
    build_sqlite_target_engine,
)
from app.models.meta import DbConnection
from app.schemas.database import ConnectionTestResult, DatabaseType, NormalizedType, TableSchema
from app.services.database import base as base_module
from app.services.database import (
    ConnectionFailedError,
    ConnectionNotFoundError,
    ConnectorConfigurationError,
    DatabaseConnector,
    DatabaseConnectorError,
    InvalidIdentifierError,
    InvalidSampleRequestError,
    NormalizationError,
    PostgresConnector,
    SampleBatch,
    SqliteConnector,
    connector_for_descriptor,
    get_connector,
    normalize_type,
    normalize_value,
)
from app.services.database.base import MAX_SAMPLE_ROWS
from app.services.database.errors import error_category
from app.services.database.types import parse_type_params, type_base_name
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.seed import default_connection_descriptors, seed_connection_descriptors
from sqlalchemy.orm import Session

PG_PASSWORD = "S3cret-Pw!-must-never-leak"
SECRET_MARKERS = (PG_PASSWORD, "hunter2")


# --------------------------------------------------------------------------- helpers
def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sqlite_settings(monkeypatch, path: Path, meta: Path | None = None) -> Settings:
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(path))
    monkeypatch.setenv("META_DB_PATH", str(meta or path.parent / "meta" / "maskx_meta.db"))
    return Settings(_env_file=None)


@pytest.fixture
def bank_path(tmp_path) -> Path:
    """Small bank-like SQLite file (temporary) with the tricky shapes the real DB has."""
    path = tmp_path / "bank" / "mini_bank.db"
    path.parent.mkdir()
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE customers (
            customer_id VARCHAR(16) PRIMARY KEY,
            full_name   VARCHAR(80) NOT NULL,
            dob_dt      DATE,
            last_login  TIMESTAMP,
            email       VARCHAR(120) UNIQUE
        );
        CREATE TABLE accounts (
            account_no  VARCHAR(16) PRIMARY KEY,
            customer_id VARCHAR(16) NOT NULL REFERENCES customers(customer_id),
            balance     DECIMAL(15,2),
            active      BOOLEAN DEFAULT 1,
            payload     TEXT,
            raw         BLOB,
            score       REAL,
            big         BIGINT
        );
        CREATE INDEX ix_accounts_customer ON accounts(customer_id);
        CREATE TABLE cards (
            "CARD_REF"    VARCHAR(16) PRIMARY KEY,
            "Customer ID" VARCHAR(16),
            "we""ird"     TEXT,
            FOREIGN KEY ("Customer ID") REFERENCES customers(customer_id)
        );
        CREATE TABLE lines (
            order_no INTEGER NOT NULL,
            line_no  INTEGER NOT NULL,
            note     TEXT,
            PRIMARY KEY (order_no, line_no)
        );
        CREATE TABLE "Mixed Case" (id INTEGER PRIMARY KEY, v TEXT);
        """
    )
    con.executemany(
        "INSERT INTO customers VALUES (?,?,?,?,?)",
        [("C002", "Beta Person", "1990-05-17", "2024-03-01 10:20:30", "b@example.test"),
         ("C001", "Alpha Person", "1985-01-02", None, "a@example.test")],
    )
    con.executemany(
        "INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?)",
        [("A001", "C001", 1234.5, 1, '{"score": 7.25, "tags": ["x"]}', b"\x00\x01", 1.5, 9007199254740993),
         ("A002", "C001", 0.1, 0, "[1, 2]", None, None, None),
         ("A003", "C002", None, None, None, None, None, None)],
    )
    con.executemany('INSERT INTO cards VALUES (?,?,?)', [("K1", "C001", "x"), ("K2", "C002", "y")])
    con.executemany("INSERT INTO lines VALUES (?,?,?)", [(1, 1, "a"), (1, 2, "b"), (2, 1, "c")])
    con.executemany('INSERT INTO "Mixed Case" VALUES (?,?)', [(i, f"v{i}") for i in range(1, 6)])
    con.commit()
    con.close()
    return path


@pytest.fixture
def sqlite_engine(monkeypatch, bank_path) -> Engine:
    engine = build_sqlite_target_engine(sqlite_settings(monkeypatch, bank_path))
    yield engine
    engine.dispose()


@pytest.fixture
def connector(sqlite_engine) -> SqliteConnector:
    return SqliteConnector(sqlite_engine, type_overrides={("accounts", "payload"): NormalizedType.JSON})


def pg_engine(user: str = "maskx_reader", password: str = PG_PASSWORD) -> Engine:
    # lazy engine: constructing it never connects
    return create_engine(f"postgresql+psycopg2://{user}:{password}@127.0.0.1:1/saffron_bank", future=True)


# ---- a tiny fake PostgreSQL (no network) ---------------------------------------------------------
class FakeInspector:
    def __init__(self, tables):
        self.tables = tables  # {schema: {table: spec}}

    def get_schema_names(self):
        return list(self.tables) + ["pg_catalog", "information_schema"]

    def get_table_names(self, schema=None):
        return list(self.tables.get(schema, {}))

    def _spec(self, table, schema):
        return self.tables[schema][table]

    def get_columns(self, table, schema=None):
        return self._spec(table, schema)["columns"]

    def get_pk_constraint(self, table, schema=None):
        return {"constrained_columns": self._spec(table, schema).get("pk", []), "name": None}

    def get_foreign_keys(self, table, schema=None):
        return self._spec(table, schema).get("fks", [])

    def get_indexes(self, table, schema=None):
        return self._spec(table, schema).get("indexes", [])

    def get_unique_constraints(self, table, schema=None):
        return self._spec(table, schema).get("uniques", [])


class FakeResult:
    def __init__(self, rows):
        self.rows = rows

    def fetchmany(self, n):
        return self.rows[:n]


class FakeConn:
    def __init__(self, rows=None):
        self.rows = rows or []
        self.statements = []

    def execute(self, stmt, *a, **k):
        self.statements.append(stmt)
        return FakeResult(self.rows)


PG_COLUMNS = [
    {"name": "id", "type": sqltypes.INTEGER(), "nullable": False, "default": "nextval('x')"},
    {"name": "Big", "type": sqltypes.BIGINT(), "nullable": True, "default": None},
    {"name": "amount", "type": sqltypes.NUMERIC(15, 2), "nullable": True, "default": None},
    {"name": "ratio", "type": sqltypes.REAL(), "nullable": True, "default": None},
    {"name": "flag", "type": sqltypes.BOOLEAN(), "nullable": True, "default": None},
    {"name": "born", "type": sqltypes.DATE(), "nullable": True, "default": None},
    {"name": "seen", "type": sqltypes.TIMESTAMP(), "nullable": True, "default": None},
    {"name": "name", "type": sqltypes.VARCHAR(80), "nullable": True, "default": None},
    {"name": "kyc_meta", "type": postgresql.JSONB(), "nullable": True, "default": None},
    {"name": "doc", "type": postgresql.BYTEA(), "nullable": True, "default": None},
]


@pytest.fixture
def fake_pg(monkeypatch):
    spec = {
        "public": {
            "customers": {
                "columns": PG_COLUMNS,
                "pk": ["id"],
                "fks": [{"name": "fk_x", "constrained_columns": ["Big"], "referred_schema": None,
                         "referred_table": "accounts", "referred_columns": ["id"]}],
                "indexes": [{"name": "ix_name", "column_names": ["name"], "unique": False}],
                "uniques": [{"name": "uq_born", "column_names": ["born"]}],
            },
            "CARDS": {"columns": [{"name": "CARD_REF", "type": sqltypes.VARCHAR(16), "nullable": False,
                                   "default": None}], "pk": ["CARD_REF"]},
        },
        "audit": {"events": {"columns": [{"name": "id", "type": sqltypes.INTEGER(), "nullable": False,
                                          "default": None}], "pk": ["id"]}},
    }
    connector = PostgresConnector(pg_engine())
    conn = FakeConn()
    insp = FakeInspector(spec)

    @contextmanager
    def fake_connection():
        yield conn

    connector._connection = fake_connection
    monkeypatch.setattr(base_module, "inspect", lambda c: insp)
    return connector, conn


# =========================================================================== interface
REQUIRED_METHODS = [
    "test_connection", "list_tables", "get_table_schema", "get_all_schemas",
    "get_row_count", "get_primary_keys", "get_foreign_keys", "get_indexes",
]


def test_interface_cannot_be_instantiated_and_requires_all_methods():
    with pytest.raises(TypeError):
        DatabaseConnector()  # type: ignore[abstract]
    for name in REQUIRED_METHODS:
        assert name in DatabaseConnector.__abstractmethods__


def test_both_connectors_implement_the_interface(connector):
    pg = PostgresConnector(pg_engine())
    for c in (connector, pg):
        assert isinstance(c, DatabaseConnector)
        for name in REQUIRED_METHODS:
            assert callable(getattr(c, name))
    assert connector.database_type is DatabaseType.SQLITE and pg.database_type is DatabaseType.POSTGRESQL
    assert connector.default_schema == "main" and pg.default_schema == "public"


# =========================================================================== SQLite connection
def test_sqlite_test_connection_reports_read_only(connector):
    result = connector.test_connection()
    assert isinstance(result, ConnectionTestResult)
    assert result.ok and result.read_only is True and result.error is None
    assert result.database_name == "mini_bank" and result.database_type is DatabaseType.SQLITE
    assert result.server_version and "/" not in result.database_name  # no directory path


def test_sqlite_connector_rejects_writable_or_wrong_engines(monkeypatch, tmp_path):
    settings = sqlite_settings(monkeypatch, tmp_path / "t.db")
    meta_engine = build_meta_engine(settings)  # writable engine: must be refused
    with pytest.raises(ConnectorConfigurationError):
        SqliteConnector(meta_engine)
    with pytest.raises(ConnectorConfigurationError):
        SqliteConnector(pg_engine())
    with pytest.raises(ConnectorConfigurationError):
        PostgresConnector(create_engine("sqlite://"))
    meta_engine.dispose()


def test_sqlite_connection_failure_is_sanitised(monkeypatch, tmp_path):
    missing = tmp_path / "secret_dir_name" / "nope.db"
    engine = build_sqlite_target_engine(sqlite_settings(monkeypatch, missing))
    c = SqliteConnector(engine)
    result = c.test_connection()
    assert result.ok is False and result.error
    assert "secret_dir_name" not in result.error and "nope.db" not in result.error
    with pytest.raises(ConnectionFailedError) as exc:
        c.list_tables()
    assert "secret_dir_name" not in str(exc.value) and exc.value.__cause__ is None
    assert exc.value.__suppress_context__ is True
    assert exc.value.status_code == 503
    engine.dispose()


# =========================================================================== SQLite schema inspection
def test_list_tables(connector):
    assert connector.list_tables() == ["Mixed Case", "accounts", "cards", "customers", "lines"]
    assert connector.list_tables(schema="main") == connector.list_tables()
    with pytest.raises(InvalidIdentifierError):
        connector.list_tables(schema="other")


def test_list_schemas(connector, fake_pg):
    assert connector.list_schemas() == ["main"]
    assert fake_pg[0].list_schemas() == ["audit", "public"]  # system schemas are filtered out


def test_table_schema_columns_types_and_metadata(connector):
    t = connector.get_table_schema("accounts")
    assert isinstance(t, TableSchema)
    assert (t.database_name, t.database_type, t.schema_name, t.table_name) == (
        "mini_bank", DatabaseType.SQLITE, "main", "accounts")
    cols = {c.name: c for c in t.columns}
    assert [c.name for c in t.columns][:3] == ["account_no", "customer_id", "balance"]
    bal = cols["balance"]
    assert bal.original_type == "DECIMAL(15,2)" and bal.normalized_type is NormalizedType.DECIMAL
    assert (bal.precision, bal.scale) == (15, 2) and bal.nullable is True
    assert cols["account_no"].primary_key and cols["account_no"].primary_key_position == 1
    assert cols["customer_id"].nullable is False
    assert cols["active"].normalized_type is NormalizedType.BOOLEAN and cols["active"].default == "1"
    assert cols["raw"].normalized_type is NormalizedType.BINARY
    assert cols["score"].normalized_type is NormalizedType.FLOAT
    assert cols["big"].normalized_type is NormalizedType.BIGINT
    assert cols["payload"].original_type == "TEXT" and cols["payload"].normalized_type is NormalizedType.JSON
    assert cols["customer_id"].foreign_keys[0].referred_table == "customers"
    assert "ix_accounts_customer" in cols["customer_id"].indexes
    assert t.primary_keys == ["account_no"]


def test_original_type_preserved_next_to_normalized(connector):
    t = connector.get_table_schema("customers")
    cols = {c.name: c for c in t.columns}
    assert cols["customer_id"].original_type == "VARCHAR(16)" and cols["customer_id"].length == 16
    assert cols["dob_dt"].original_type == "DATE" and cols["dob_dt"].normalized_type is NormalizedType.DATE
    assert cols["last_login"].original_type == "TIMESTAMP"
    assert cols["last_login"].normalized_type is NormalizedType.TIMESTAMP


def test_primary_foreign_keys_and_indexes(connector):
    assert connector.get_primary_keys("lines") == ["order_no", "line_no"]  # composite, ordered
    fks = connector.get_foreign_keys("accounts")
    assert len(fks) == 1 and fks[0].constrained_columns == ["customer_id"]
    assert fks[0].referred_table == "customers" and fks[0].referred_columns == ["customer_id"]
    idx = {i.name: i for i in connector.get_indexes("accounts")}
    assert idx["ix_accounts_customer"].columns == ["customer_id"] and not idx["ix_accounts_customer"].unique
    cust = connector.get_indexes("customers")
    assert any(i.unique and i.columns == ["email"] for i in cust)


def test_get_all_schemas(connector):
    schemas = connector.get_all_schemas()
    assert [s.table_name for s in schemas] == connector.list_tables()
    assert all(isinstance(s, TableSchema) for s in schemas)


def test_row_counts(connector):
    assert connector.get_row_count("accounts") == 3
    assert connector.get_row_count("lines") == 3
    assert connector.get_row_count("Mixed Case") == 5


def test_uppercase_and_quoted_identifiers(connector):
    t = connector.get_table_schema("cards")
    assert [c.name for c in t.columns] == ["CARD_REF", "Customer ID", 'we"ird']
    assert t.primary_keys == ["CARD_REF"]
    assert t.foreign_keys[0].constrained_columns == ["Customer ID"]
    batch = connector.sample_rows("cards", columns=["CARD_REF", "Customer ID", 'we"ird'], limit=5)
    assert batch.rows[0] == {"CARD_REF": "K1", "Customer ID": "C001", 'we"ird': "x"}
    assert connector.get_row_count("Mixed Case") == 5  # table name with a space


# =========================================================================== identifier validation
@pytest.mark.parametrize("bad", [
    "nope", "ACCOUNTS", "Accounts", "accounts ", " accounts", "accounts;", "accounts--",
    'accounts"; DROP TABLE accounts; --', "accounts; DROP TABLE accounts", "sqlite_master", "main.accounts",
    "a" * 500, "", "acc\x00ounts", "acc\nounts", "*", "accounts) UNION SELECT 1 --",
])
def test_invalid_table_names_fail_closed(connector, bad):
    for call in (connector.get_table_schema, connector.get_row_count, connector.get_primary_keys,
                 connector.get_foreign_keys, connector.get_indexes, connector.sample_rows):
        with pytest.raises(InvalidIdentifierError):
            call(bad)


@pytest.mark.parametrize("bad", [None, 5, ["accounts"], b"accounts"])
def test_non_string_table_names_are_rejected(connector, bad):
    with pytest.raises(InvalidIdentifierError):
        connector.get_row_count(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("columns", [
    ["nope"], ["ACCOUNT_NO"], ["account_no "], ['account_no" FROM accounts; --'], ["account_no, balance"],
    ["*"], ["account_no", "nope"], [""], ["a\x00"],
])
def test_invalid_column_names_fail_closed(connector, columns):
    with pytest.raises(InvalidIdentifierError):
        connector.sample_rows("accounts", columns=columns)


def test_duplicate_and_empty_column_requests(connector):
    with pytest.raises(InvalidIdentifierError):
        connector.sample_rows("accounts", columns=["account_no", "account_no"])
    for bad in ([], "account_no"):
        with pytest.raises(InvalidSampleRequestError):
            connector.sample_rows("accounts", columns=bad)  # type: ignore[arg-type]


def test_a_table_that_would_only_match_case_insensitively_is_rejected(connector):
    # SQLite itself would accept 'ACCOUNTS'; the connector must not (ambiguity => fail closed)
    with pytest.raises(InvalidIdentifierError):
        connector.get_row_count("ACCOUNTS")


# =========================================================================== safe sampling
@pytest.mark.parametrize("bad", [0, -1, MAX_SAMPLE_ROWS + 1, 10**9, True, False, "5", 1.5, None])
def test_invalid_limits_rejected(connector, bad):
    with pytest.raises(InvalidSampleRequestError):
        connector.sample_rows("accounts", limit=bad)  # type: ignore[arg-type]


def test_sample_limit_is_enforced(connector):
    assert connector.sample_rows("Mixed Case", limit=2).row_count == 2
    assert connector.sample_rows("Mixed Case", limit=1).row_count == 1
    assert connector.sample_rows("Mixed Case", limit=MAX_SAMPLE_ROWS).row_count == 5
    assert connector.sample_rows("Mixed Case").row_count == 5  # default (10) caps at available rows


def test_sample_is_ordered_by_primary_key_and_subsettable(connector):
    batch = connector.sample_rows("customers", columns=["customer_id", "full_name"], limit=5)
    assert [r["customer_id"] for r in batch.rows] == ["C001", "C002"]  # inserted C002 first
    assert batch.columns == ("customer_id", "full_name")
    assert set(batch.rows[0]) == {"customer_id", "full_name"}


def test_sample_values_are_normalised_and_decimal_exact(connector):
    rows = {r["account_no"]: r for r in connector.sample_rows("accounts", limit=10).rows}
    assert rows["A001"]["balance"] == Decimal("1234.50") and isinstance(rows["A001"]["balance"], Decimal)
    assert rows["A001"]["balance"].as_tuple().exponent == -2  # declared scale applied (nothing lost)
    assert rows["A002"]["balance"] == Decimal("0.1")  # float 0.1 -> exact '0.1', not 0.1000000000000000055...
    assert rows["A003"]["balance"] is None
    assert rows["A001"]["active"] is True and rows["A002"]["active"] is False and rows["A003"]["active"] is None
    assert rows["A001"]["big"] == 9007199254740993 and isinstance(rows["A001"]["big"], int)
    assert rows["A001"]["raw"] == b"\x00\x01"
    assert rows["A001"]["payload"] == {"score": Decimal("7.25"), "tags": ["x"]}  # JSON floats stay exact


def test_sample_dates_and_timestamps_become_python_types(connector):
    rows = {r["customer_id"]: r for r in connector.sample_rows("customers").rows}
    assert rows["C001"]["dob_dt"] == date(1985, 1, 2) and type(rows["C001"]["dob_dt"]) is date
    assert rows["C002"]["last_login"] == datetime(2024, 3, 1, 10, 20, 30)
    assert rows["C001"]["last_login"] is None


def test_sample_normalization_can_be_disabled(connector):
    rows = connector.sample_rows("customers", columns=["dob_dt"], limit=2, normalize=False).rows
    assert all(isinstance(r["dob_dt"], str) for r in rows)


def test_non_json_text_in_a_json_column_raises_without_leaking_the_value(sqlite_engine):
    c = SqliteConnector(sqlite_engine, type_overrides={("customers", "full_name"): NormalizedType.JSON})
    with pytest.raises(NormalizationError) as exc:
        c.sample_rows("customers", columns=["full_name"], limit=10)
    assert "Person" not in str(exc.value) and exc.value.__cause__ is None


def test_sample_batch_hides_values(connector):
    batch = connector.sample_rows("customers", columns=["full_name"], limit=2)
    assert isinstance(batch, SampleBatch)
    for rendered in (repr(batch), str(batch), f"{batch}", f"{batch!r}"):
        assert "Alpha Person" not in rendered and "Beta Person" not in rendered
    assert "values=<hidden>" in repr(batch)


def test_sampling_never_logs_values(connector, caplog):
    caplog.set_level(logging.DEBUG)
    connector.sample_rows("customers", columns=["full_name", "email"], limit=5)
    connector.get_table_schema("customers")
    connector.test_connection()
    for needle in ("Alpha Person", "Beta Person", "a@example.test", "b@example.test"):
        assert needle not in caplog.text
    assert "Sampled 2 row(s)" in caplog.text


def test_only_select_statements_are_executed(connector, sqlite_engine):
    seen: list[str] = []

    @event.listens_for(sqlite_engine, "before_cursor_execute")
    def _capture(conn, cursor, statement, params, context, executemany):
        seen.append(statement)

    connector.list_tables()
    connector.get_table_schema("accounts")
    connector.get_all_schemas()
    connector.get_row_count("accounts")
    connector.sample_rows("accounts", limit=2)
    connector.test_connection()
    assert seen
    for stmt in seen:
        head = stmt.lstrip().split(None, 1)[0].upper()
        assert head in {"SELECT", "PRAGMA"}, head
        assert not any(w in stmt.upper().split() for w in ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE"))


def test_sample_statement_is_quoted_ordered_and_limit_is_bound(fake_pg):
    connector, conn = fake_pg
    connector.sample_rows("CARDS", columns=["CARD_REF"], limit=7)
    stmt = conn.statements[-1]
    sql = str(stmt.compile(dialect=postgresql.dialect()))
    assert sql.startswith("SELECT")
    assert '"CARD_REF"' in sql and '"public"."CARDS"' in sql and "ORDER BY" in sql
    compiled = stmt.compile(dialect=postgresql.dialect())
    assert 7 not in [] and "7" not in sql  # LIMIT is a bound parameter, not text
    assert 7 in compiled.params.values()


# =========================================================================== read-only behaviour
def test_engine_is_read_only_on_a_temp_copy(sqlite_engine, bank_path):
    before = sha256(bank_path)
    with sqlite_engine.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA query_only").scalar_one() == 1
        with pytest.raises(sa_exc.OperationalError):
            conn.exec_driver_sql("INSERT INTO lines VALUES (9, 9, 'x')")
    assert sha256(bank_path) == before


def test_connector_operations_do_not_modify_the_file(connector, bank_path):
    before = sha256(bank_path)
    connector.get_all_schemas()
    connector.sample_rows("accounts", columns=["balance"], limit=3)
    assert connector.get_row_count("accounts") == 3
    assert sha256(bank_path) == before


# =========================================================================== type normalisation
@pytest.mark.parametrize("declared,expected", [
    ("INTEGER", NormalizedType.INTEGER), ("INT", NormalizedType.INTEGER), ("SMALLINT", NormalizedType.INTEGER),
    ("BIGINT", NormalizedType.BIGINT), ("bigint", NormalizedType.BIGINT),
    ("FLOAT", NormalizedType.FLOAT), ("REAL", NormalizedType.FLOAT), ("DOUBLE PRECISION", NormalizedType.FLOAT),
    ("DECIMAL(15,2)", NormalizedType.DECIMAL), ("NUMERIC(15, 2)", NormalizedType.DECIMAL),
    ("NUMERIC", NormalizedType.DECIMAL),
    ("BOOLEAN", NormalizedType.BOOLEAN),
    ("DATE", NormalizedType.DATE),
    ("TIMESTAMP", NormalizedType.TIMESTAMP), ("DATETIME", NormalizedType.TIMESTAMP),
    ("TIMESTAMP WITHOUT TIME ZONE", NormalizedType.TIMESTAMP),
    ("TIMESTAMP WITH TIME ZONE", NormalizedType.TIMESTAMP),
    ("TEXT", NormalizedType.TEXT), ("VARCHAR(80)", NormalizedType.TEXT), ("CHARACTER VARYING(10)", NormalizedType.TEXT),
    ("JSON", NormalizedType.JSON), ("JSONB", NormalizedType.JSON),
    ("BLOB", NormalizedType.BINARY), ("BYTEA", NormalizedType.BINARY),
    ("GEOMETRY", NormalizedType.UNKNOWN), ("INTEGER[]", NormalizedType.UNKNOWN), ("", NormalizedType.UNKNOWN),
    (None, NormalizedType.UNKNOWN),
])
def test_type_normalization_mapping(declared, expected):
    assert normalize_type(declared) is expected


def test_sqlite_affinity_fallback_only_for_sqlite():
    assert normalize_type("UNSIGNED BIG INT", DatabaseType.SQLITE) is NormalizedType.BIGINT
    assert normalize_type("MYINTTYPE", DatabaseType.SQLITE) is NormalizedType.INTEGER
    assert normalize_type("NATIVE CHARACTER(70)", DatabaseType.SQLITE) is NormalizedType.TEXT
    assert normalize_type("MYINTTYPE", DatabaseType.POSTGRESQL) is NormalizedType.UNKNOWN
    assert normalize_type("MYINTTYPE") is NormalizedType.UNKNOWN


def test_type_parameter_parsing():
    assert parse_type_params("DECIMAL(15,2)") == (15, 2)
    assert parse_type_params("NUMERIC(15, 2)") == (15, 2)
    assert parse_type_params("VARCHAR(80)") == (80, None)
    assert parse_type_params("TEXT") == (None, None) and parse_type_params(None) == (None, None)
    assert type_base_name("timestamp (3) without time zone") == "TIMESTAMP"


def test_decimal_precision_is_never_silently_lost():
    big = Decimal("1234567890123.45")
    assert normalize_value(big, NormalizedType.DECIMAL) == big
    assert normalize_value(Decimal("0.1") + Decimal("0.2"), NormalizedType.DECIMAL) == Decimal("0.3")
    assert normalize_value(0.1, NormalizedType.DECIMAL) == Decimal("0.1")
    assert normalize_value("12345678901234567890.12345", NormalizedType.DECIMAL) == Decimal("12345678901234567890.12345")
    assert normalize_value(5, NormalizedType.DECIMAL) == Decimal(5)
    # scale applied only when no digit is lost
    assert normalize_value(Decimal("1.5"), NormalizedType.DECIMAL, scale=2) == Decimal("1.50")
    assert str(normalize_value(Decimal("1.5"), NormalizedType.DECIMAL, scale=2)) == "1.50"
    assert str(normalize_value(Decimal("1.234"), NormalizedType.DECIMAL, scale=2)) == "1.234"
    for bad in (float("nan"), float("inf"), "abc", True, b"1", Decimal("NaN")):
        with pytest.raises(NormalizationError):
            normalize_value(bad, NormalizedType.DECIMAL)


def test_sqlite_float_and_postgres_decimal_normalise_to_equal_values():
    assert normalize_value(1234.5, NormalizedType.DECIMAL, scale=2) == normalize_value(
        Decimal("1234.50"), NormalizedType.DECIMAL, scale=2)


def test_date_and_timestamp_normalisation():
    assert normalize_value("2024-03-01", NormalizedType.DATE) == date(2024, 3, 1)
    assert normalize_value(date(2024, 3, 1), NormalizedType.DATE) == date(2024, 3, 1)
    assert normalize_value(datetime(2024, 3, 1, 5), NormalizedType.DATE) == date(2024, 3, 1)
    assert type(normalize_value("2024-03-01 10:20:30", NormalizedType.DATE)) is date
    assert normalize_value("2024-03-01 10:20:30", NormalizedType.TIMESTAMP) == datetime(2024, 3, 1, 10, 20, 30)
    assert normalize_value("2024-03-01T10:20:30.123456", NormalizedType.TIMESTAMP).microsecond == 123456
    assert normalize_value(datetime(2024, 3, 1, 10), NormalizedType.TIMESTAMP) == datetime(2024, 3, 1, 10)
    assert normalize_value(date(2024, 3, 1), NormalizedType.TIMESTAMP) == datetime(2024, 3, 1)
    for kind in (NormalizedType.DATE, NormalizedType.TIMESTAMP):
        for bad in ("not a date", "2024-13-45", 12, b"x"):
            with pytest.raises(NormalizationError):
                normalize_value(bad, kind)


def test_json_and_jsonb_normalisation():
    assert normalize_value('{"a": [1, 2, {"b": null}]}', NormalizedType.JSON) == {"a": [1, 2, {"b": None}]}
    assert normalize_value({"a": 1}, NormalizedType.JSON) == {"a": 1}  # JSONB already parsed by psycopg2
    assert normalize_value([1, 2], NormalizedType.JSON) == [1, 2]
    assert normalize_value(b'{"a": 1}', NormalizedType.JSON) == {"a": 1}
    assert normalize_value('{"x": 0.1}', NormalizedType.JSON) == {"x": Decimal("0.1")}
    assert normalize_value("null", NormalizedType.JSON) is None
    with pytest.raises(NormalizationError):
        normalize_value("{broken", NormalizedType.JSON)


def test_other_value_normalisation():
    assert normalize_value(None, NormalizedType.DECIMAL) is None
    assert normalize_value(1, NormalizedType.BOOLEAN) is True and normalize_value("false", NormalizedType.BOOLEAN) is False
    assert normalize_value(7.0, NormalizedType.INTEGER) == 7 and normalize_value("7", NormalizedType.BIGINT) == 7
    assert normalize_value(Decimal("3"), NormalizedType.INTEGER) == 3
    assert normalize_value(3, NormalizedType.FLOAT) == 3.0 and isinstance(normalize_value(3, NormalizedType.FLOAT), float)
    assert normalize_value(b"ab", NormalizedType.TEXT) == "ab"
    assert normalize_value(memoryview(b"ab"), NormalizedType.BINARY) == b"ab"
    assert normalize_value(object, NormalizedType.UNKNOWN) is object
    for bad, kind in ((7.5, NormalizedType.INTEGER), ("x", NormalizedType.INTEGER), (2, NormalizedType.BOOLEAN),
                      ("maybe", NormalizedType.BOOLEAN), ("x", NormalizedType.BINARY), ("x", NormalizedType.FLOAT)):
        with pytest.raises(NormalizationError):
            normalize_value(bad, kind)


def test_normalisation_errors_never_contain_the_value():
    secret = "SECRET-PII-VALUE-123"
    for kind in (NormalizedType.DECIMAL, NormalizedType.DATE, NormalizedType.TIMESTAMP, NormalizedType.JSON,
                 NormalizedType.INTEGER, NormalizedType.BOOLEAN, NormalizedType.FLOAT):
        with pytest.raises(NormalizationError) as exc:
            normalize_value(secret, kind)
        assert secret not in str(exc.value) and secret not in repr(exc.value)
        assert exc.value.__cause__ is None


# =========================================================================== PostgreSQL (fakes only)
def test_pg_connector_requires_maskx_reader():
    PostgresConnector(pg_engine("maskx_reader"))
    for user in ("saffron", "postgres", "admin", "MASKX_READER"):
        with pytest.raises(ConnectorConfigurationError):
            PostgresConnector(pg_engine(user))


def test_pg_connector_repr_never_shows_credentials():
    c = PostgresConnector(pg_engine())
    for rendered in (repr(c), str(c)):
        assert PG_PASSWORD not in rendered and "postgresql+psycopg2" not in rendered and "127.0.0.1" not in rendered


def test_pg_list_tables_and_schemas(fake_pg):
    c, _ = fake_pg
    assert c.list_tables() == sorted(["customers", "CARDS"])
    assert c.list_tables(schema="audit") == ["events"]
    for bad in ("nope", "Public", "pg_catalog", "information_schema", "PG_CATALOG", 'public"; --'):
        with pytest.raises(InvalidIdentifierError):
            c.list_tables(schema=bad)


def test_pg_table_schema_type_mapping_and_metadata(fake_pg):
    c, _ = fake_pg
    t = c.get_table_schema("customers")
    assert (t.database_type, t.schema_name, t.database_name) == (DatabaseType.POSTGRESQL, "public", "saffron_bank")
    cols = {x.name: x for x in t.columns}
    assert cols["id"].normalized_type is NormalizedType.INTEGER and cols["id"].primary_key
    assert cols["id"].default == "nextval('x')" and cols["id"].nullable is False
    assert cols["Big"].normalized_type is NormalizedType.BIGINT  # mixed-case column preserved exactly
    assert cols["amount"].normalized_type is NormalizedType.DECIMAL
    assert cols["amount"].original_type.replace(" ", "") == "NUMERIC(15,2)"
    assert (cols["amount"].precision, cols["amount"].scale) == (15, 2)
    assert cols["ratio"].normalized_type is NormalizedType.FLOAT
    assert cols["flag"].normalized_type is NormalizedType.BOOLEAN
    assert cols["born"].normalized_type is NormalizedType.DATE
    assert cols["seen"].normalized_type is NormalizedType.TIMESTAMP and "TIMESTAMP" in cols["seen"].original_type
    assert cols["name"].normalized_type is NormalizedType.TEXT and cols["name"].length == 80
    assert cols["kyc_meta"].original_type == "JSONB" and cols["kyc_meta"].normalized_type is NormalizedType.JSON
    assert cols["doc"].normalized_type is NormalizedType.BINARY
    assert t.foreign_keys[0].referred_table == "accounts" and cols["Big"].foreign_keys
    names = {i.name: i for i in t.indexes}
    assert names["ix_name"].source == "index" and names["uq_born"].unique and names["uq_born"].source == "unique_constraint"


def test_pg_other_schema_and_uppercase_table(fake_pg):
    c, _ = fake_pg
    assert c.get_table_schema("events", schema="audit").schema_name == "audit"
    assert c.get_primary_keys("CARDS") == ["CARD_REF"]
    with pytest.raises(InvalidIdentifierError):
        c.get_table_schema("cards")  # lower-case spelling does not match "CARDS"
    with pytest.raises(InvalidIdentifierError):
        c.get_table_schema("events")  # exists only in 'audit'
    assert [s.table_name for s in c.get_all_schemas()] == ["CARDS", "customers"]


def test_pg_row_count_statement_is_quoted_select_count(fake_pg):
    c, conn = fake_pg

    class R:
        def scalar_one(self):
            return 42

    conn.execute = lambda stmt, *a, **k: (conn.statements.append(stmt), R())[1]
    assert c.get_row_count("CARDS") == 42
    sql = str(conn.statements[-1].compile(dialect=postgresql.dialect()))
    assert sql.startswith("SELECT count(*)") and '"public"."CARDS"' in sql


def test_pg_sample_normalises_values_like_sqlite(fake_pg):
    c, conn = fake_pg
    conn.rows = [(1, 5, Decimal("100.50"), 0.5, True, date(2024, 1, 1), datetime(2024, 1, 1, 9), "x",
                  {"k": [1]}, b"\x01")]
    batch = c.sample_rows("customers", limit=3)
    row = batch.rows[0]
    assert row["amount"] == Decimal("100.50") and isinstance(row["amount"], Decimal)
    assert row["born"] == date(2024, 1, 1) and row["seen"] == datetime(2024, 1, 1, 9)
    assert row["kyc_meta"] == {"k": [1]} and row["doc"] == b"\x01"
    sql = str(conn.statements[-1].compile(dialect=postgresql.dialect()))
    assert '"Big"' in sql and "ORDER BY" in sql and '"public".customers' in sql.replace('"customers"', "customers")


def test_pg_sample_is_hard_capped_even_if_driver_returns_more(fake_pg):
    c, conn = fake_pg
    conn.rows = [(i, None, None, None, None, None, None, None, None, None) for i in range(50)]
    assert c.sample_rows("customers", limit=4).row_count == 4


def test_pg_rejects_invalid_identifiers(fake_pg):
    c, _ = fake_pg
    for bad in ("customers; DROP TABLE customers", 'customers"', "Customers", "public.customers", ""):
        with pytest.raises(InvalidIdentifierError):
            c.get_row_count(bad)
    with pytest.raises(InvalidIdentifierError):
        c.sample_rows("customers", columns=["NAME"])  # column names are case-sensitive
    with pytest.raises(InvalidSampleRequestError):
        c.sample_rows("customers", limit=MAX_SAMPLE_ROWS + 1)


def _fake_connect(monkeypatch, engine, rows=None, exc=None):
    class Conn:
        def __enter__(self):
            if exc:
                raise exc
            return self

        def __exit__(self, *a):
            return False

        def execute(self, stmt, *a, **k):
            class R:
                def one(_self):
                    return rows

            return R()

    monkeypatch.setattr(engine, "connect", lambda: Conn())


def test_pg_test_connection_ok(monkeypatch):
    engine = pg_engine()
    _fake_connect(monkeypatch, engine, rows=("maskx_reader", "on", False, "16.4"))
    r = PostgresConnector(engine).test_connection()
    assert r.ok and r.read_only is True and r.current_user == "maskx_reader" and r.server_version == "16.4"
    assert r.error is None and r.database_name == "saffron_bank"


@pytest.mark.parametrize("row,fragment", [
    (("saffron", "on", False, "16"), "unexpected role"),
    (("maskx_reader", "on", True, "16"), "superuser"),
    (("maskx_reader", "off", False, "16"), "not read-only"),
])
def test_pg_test_connection_fails_closed(monkeypatch, row, fragment):
    engine = pg_engine()
    _fake_connect(monkeypatch, engine, rows=row)
    r = PostgresConnector(engine).test_connection()
    assert r.ok is False and fragment in r.error


def test_pg_connection_failure_and_credential_redaction(monkeypatch):
    engine = pg_engine()
    leaky = sa_exc.OperationalError(
        "SELECT 1", {}, Exception(f'FATAL: password authentication failed for user "maskx_reader" '
                                  f'password={PG_PASSWORD} host=127.0.0.1 hunter2 postgresql://u:{PG_PASSWORD}@h/db'))
    _fake_connect(monkeypatch, engine, exc=leaky)
    c = PostgresConnector(engine)

    result = c.test_connection()
    assert result.ok is False
    blob = repr(result) + str(result.error)
    assert not any(s in blob for s in SECRET_MARKERS)

    with pytest.raises(ConnectionFailedError) as exc:
        c.list_tables()
    blob = f"{exc.value!s} {exc.value!r} {exc.value.message} {exc.value.args}"
    assert not any(s in blob for s in SECRET_MARKERS) and "127.0.0.1" not in blob
    assert exc.value.__cause__ is None and exc.value.__suppress_context__ is True


def test_error_category_never_uses_exception_text():
    secret = "postgresql://user:pw@host/db password=hunter2"
    for e in (sa_exc.OperationalError("s", {}, Exception(secret)), sa_exc.InterfaceError("s", {}, Exception(secret)),
              sa_exc.ProgrammingError("s", {}, Exception(secret)), sa_exc.DatabaseError("s", {}, Exception(secret)),
              sa_exc.SQLAlchemyError(secret), RuntimeError(secret)):
        assert secret not in error_category(e) and "hunter2" not in error_category(e)


def test_other_sqlalchemy_errors_are_wrapped_sanitised(monkeypatch):
    engine = pg_engine()
    err = sa_exc.ProgrammingError("SELECT secret_col", {"p": "hunter2"}, Exception("permission denied hunter2"))
    _fake_connect(monkeypatch, engine, exc=err)
    with pytest.raises(DatabaseConnectorError) as exc:
        PostgresConnector(engine).get_row_count("x")
    assert "hunter2" not in str(exc.value) and "secret_col" not in str(exc.value)


# =========================================================================== factory (Phase 2C descriptors)
@pytest.fixture
def registry(monkeypatch, tmp_path, bank_path):
    settings = sqlite_settings(monkeypatch, bank_path, tmp_path / "meta" / "maskx_meta.db")
    initialize_meta_database(settings)
    meta = build_meta_engine(settings)
    with Session(meta) as s:
        seed_connection_descriptors(s, default_connection_descriptors(settings))
        s.commit()
    session = Session(meta)
    yield settings, session
    session.close()
    meta.dispose()


def test_factory_selects_sqlite_connector_by_registered_name(registry, sqlite_engine):
    settings, session = registry
    seen = []

    def provider(dialect: TargetDialect):
        seen.append(dialect)
        return sqlite_engine

    c = get_connector("saffron_bank_sqlite", session, settings, provider)
    assert isinstance(c, SqliteConnector) and seen == [TargetDialect.SQLITE]
    assert c.list_tables()
    assert get_connector("SAFFRON_BANK_SQLITE", session, settings, provider).database_type is DatabaseType.SQLITE


def test_factory_selects_pg_connector_without_connecting(registry):
    settings, session = registry
    engine = pg_engine()
    c = get_connector("saffron_bank_postgresql", session, settings, lambda d: engine)
    assert isinstance(c, PostgresConnector)


def test_factory_unknown_inactive_and_invalid_names(registry, sqlite_engine):
    settings, session = registry
    provider = lambda d: sqlite_engine  # noqa: E731
    for bad in ("nope", "saffron_bank_sqlite; DROP TABLE db_connections", "' OR 1=1 --"):
        with pytest.raises(ConnectionNotFoundError):
            get_connector(bad, session, settings, provider)
    for bad in ("", None, "a\x00b"):
        with pytest.raises(InvalidIdentifierError):
            get_connector(bad, session, settings, provider)  # type: ignore[arg-type]
    row = session.query(DbConnection).filter_by(name="saffron_bank_sqlite").one()
    row.is_active = False
    session.flush()
    with pytest.raises(ConnectionNotFoundError):
        get_connector("saffron_bank_sqlite", session, settings, provider)


def test_factory_rejects_descriptors_that_do_not_match_configured_targets(registry, sqlite_engine):
    settings, session = registry
    provider = lambda d: sqlite_engine  # noqa: E731
    sqlite_row = session.query(DbConnection).filter_by(name="saffron_bank_sqlite").one()
    sqlite_row.sqlite_path = "some/other.db"
    pg_row = session.query(DbConnection).filter_by(name="saffron_bank_postgresql").one()
    for field, value in (("host", "evil.example"), ("port", 5432), ("database_name", "postgres")):
        original = getattr(pg_row, field)
        setattr(pg_row, field, value)
        with pytest.raises(ConnectorConfigurationError):
            connector_for_descriptor(pg_row, settings, provider)
        setattr(pg_row, field, original)
    with pytest.raises(ConnectorConfigurationError):
        connector_for_descriptor(sqlite_row, settings, provider)


def test_factory_never_creates_its_own_engine(registry, monkeypatch):
    settings, session = registry
    import app.services.database.factory as factory_module
    import app.services.database.base as b
    import app.services.database.postgres as p
    import app.services.database.sqlite as s

    for module in (factory_module, b, p, s):
        assert not hasattr(module, "create_engine") and not hasattr(module, "sessionmaker")


def test_factory_default_provider_is_the_existing_target_engine():
    import inspect as pyinspect
    from app.core.database import get_target_engine

    assert pyinspect.signature(get_connector).parameters["engine_provider"].default is get_target_engine


def test_descriptors_hold_no_credentials(registry):
    _, session = registry
    columns = {c.name for c in DbConnection.__table__.columns}
    assert not any("pass" in c or "secret" in c or "token" in c or "dsn" in c or "url" in c for c in columns)


# =========================================================================== supplied banking DB (READ-ONLY)
BANK_DB = Settings(_env_file=None).sqlite_target_path


@pytest.mark.skipif(not BANK_DB.exists(), reason="banking SQLite database not present")
class TestRealBankingSqliteReadOnly:
    @pytest.fixture
    def real(self, monkeypatch):
        before = sha256(BANK_DB)
        engine = build_sqlite_target_engine(Settings(_env_file=None))
        connector = SqliteConnector(engine, type_overrides={("kyc_records", "kyc_meta"): NormalizedType.JSON})
        yield connector
        engine.dispose()
        assert sha256(BANK_DB) == before, "banking database changed!"

    def test_connection_and_tables(self, real):
        assert real.test_connection().ok
        assert real.list_tables() == ["accounts", "branches", "cards", "customers", "international_customers",
                                      "kyc_records", "loan_applications", "support_tickets", "transactions"]

    def test_all_tables_inspect_with_known_types(self, real):
        schemas = {s.table_name: s for s in real.get_all_schemas()}
        assert len(schemas) == 9
        acct = {c.name: c for c in schemas["accounts"].columns}
        assert acct["curr_bal"].original_type == "DECIMAL(15,2)" and acct["curr_bal"].normalized_type is NormalizedType.DECIMAL
        assert acct["open_dt"].normalized_type is NormalizedType.DATE
        assert {c.name: c for c in schemas["customers"].columns}["last_login_ts"].normalized_type is NormalizedType.TIMESTAMP
        assert {c.name: c for c in schemas["kyc_records"].columns}["kyc_meta"].normalized_type is NormalizedType.JSON
        assert all(s.primary_keys for s in schemas.values() if s.table_name != "x")

    def test_uppercase_cards_columns(self, real):
        cards = real.get_table_schema("cards")
        assert cards.primary_keys == ["CARD_REF"]
        names = {c.name for c in cards.columns}
        assert {"CARD_REF", "CUSTOMER_ID", "LINKED_ACCT", "CARD_NO", "CREDIT_LIMIT"} <= names
        assert {fk.referred_table for fk in cards.foreign_keys} == {"customers", "accounts"}
        batch = real.sample_rows("cards", columns=["CARD_REF", "CREDIT_LIMIT"], limit=3)
        assert batch.row_count == 3 and all(r["CREDIT_LIMIT"] is None or isinstance(r["CREDIT_LIMIT"], Decimal) for r in batch.rows)

    def test_counts_and_sampling(self, real):
        assert real.get_row_count("accounts") == 8000 and real.get_row_count("cards") == 6000
        batch = real.sample_rows("accounts", limit=5)
        assert batch.row_count == 5
        for r in batch.rows:
            assert isinstance(r["curr_bal"], Decimal) and r["curr_bal"].as_tuple().exponent == -2
            assert type(r["open_dt"]) is date

    def test_kyc_meta_parses_as_json(self, real):
        rows = real.sample_rows("kyc_records", columns=["kyc_meta"], limit=20).rows
        assert any(isinstance(r["kyc_meta"], (dict, list)) for r in rows)

    def test_write_is_impossible_through_the_connector_engine(self, real):
        """The read-only guard is verified with the connector's PRAGMA, never with a write probe on this DB."""
        assert real.test_connection().read_only is True
        assert real._engine.url.query["mode"] == "ro"


# =========================================================================== optional PostgreSQL integration
RUN_PG = os.environ.get("MASKX_RUN_PG_INTEGRATION") == "1"


@pytest.mark.skipif(not RUN_PG, reason="set MASKX_RUN_PG_INTEGRATION=1 to run against the local PostgreSQL")
class TestPostgresIntegration:
    """READ-ONLY checks against the configured local PostgreSQL as maskx_reader. Never runs by default."""

    @pytest.fixture
    def pg(self):
        from app.core.database import get_target_engine

        settings = Settings()  # reads .env (read-only use); the role is validated by PostgresConnector
        assert settings.pg_user == "maskx_reader"
        c = PostgresConnector(get_target_engine(TargetDialect.POSTGRESQL))
        yield c
        get_target_engine(TargetDialect.POSTGRESQL).dispose()

    def test_connection(self, pg):
        r = pg.test_connection()
        assert r.ok and r.current_user == "maskx_reader" and r.read_only is True

    def test_tables_and_types(self, pg):
        assert "customers" in pg.list_tables()
        cust = {c.name: c for c in pg.get_table_schema("customers").columns}
        assert cust["kyc_meta"].normalized_type is NormalizedType.JSON if "kyc_meta" in cust else True
        kyc = {c.name: c for c in pg.get_table_schema("kyc_records").columns}
        assert kyc["kyc_meta"].original_type == "JSONB" and kyc["kyc_meta"].normalized_type is NormalizedType.JSON
        acct = {c.name: c for c in pg.get_table_schema("accounts").columns}
        assert acct["curr_bal"].normalized_type is NormalizedType.DECIMAL

    def test_counts_and_sampling(self, pg):
        assert pg.get_row_count("accounts") == 8000
        batch = pg.sample_rows("accounts", columns=["account_no", "curr_bal", "open_dt"], limit=3)
        assert batch.row_count == 3
        assert all(isinstance(r["curr_bal"], Decimal) and type(r["open_dt"]) is date for r in batch.rows)
        assert pg.get_table_schema("cards").primary_keys == ["CARD_REF"]
