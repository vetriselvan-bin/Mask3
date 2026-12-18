"""Phase 4B.4 - the database-level read-only boundary (independent of SQL parsing), the timeout, and connection resolution.

SQLite: a disposable temp database through the real read-only connector. PostgreSQL: NO server - a scripted fake
connection stands in for ``engine.connect()`` so every verification step is exercised without any network access.
"""

from __future__ import annotations

import logging
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy import exc as sa_exc

from app.core.database import build_meta_engine
from app.schemas.database import DatabaseType
from app.services.database import (
    ConnectionFailedError,
    ConnectorConfigurationError,
    PostgresConnector,
    ReadOnlyVerificationError,
    SqliteConnector,
)
from app.services.database import postgres as pg_module
from app.services.query_execution import ExecutionErrorCode as C
from app.services.query_execution import (
    ExecutionLimits,
    QueryExecutionError,
    QueryExecutor,
    RegisteredConnectionResolver,
)
from tests.qe_fixtures import CONN, INACTIVE, factory, meta_engine, settings, sha, target_engine  # noqa: F401
from tests.qe_stubs import DRIVER_TEXT, NAMED, POSITIONAL, USER, issue, make_plan, trusted


# ---- SQLite: the real read-only connector ------------------------------------------------------------------------------------
@pytest.fixture
def connector(target_engine) -> SqliteConnector:
    return SqliteConnector(target_engine)


def sqlite_run(connector, sql, *, limits=None, outputs=("raw",), params=None, parameters=None):
    plan = make_plan(outputs, sql=sql, parameters=parameters)
    executor = QueryExecutor(issue(plan), limits=limits)
    return executor.execute(plan, principal=USER, connection=trusted(connector), parameters=params)


def test_a_select_runs_through_the_verified_connection(connector, settings):
    raw = sqlite_run(connector, "SELECT customer_id FROM customers ORDER BY customer_id")
    assert raw.row_count == 4 and raw.column_count == 1


def test_sqlite_is_read_only_at_the_database_boundary(connector, settings):
    before = sha(settings.sqlite_target_path)
    with connector.read_only_execution(timeout_seconds=5) as conn:
        assert conn.exec_driver_sql("PRAGMA query_only").scalar() == 1
        for statement in (
            "DELETE FROM customers",
            "UPDATE customers SET city = 'x'",
            "INSERT INTO customers (customer_id) VALUES (99)",
            "CREATE TABLE evil (a INTEGER)",
            "DROP TABLE customers",
        ):
            with pytest.raises(sa_exc.OperationalError):
                conn.exec_driver_sql(statement)
        conn.exec_driver_sql("PRAGMA query_only = OFF")  # even switching the guard off cannot write: the file is mode=ro
        with pytest.raises(sa_exc.OperationalError):
            conn.exec_driver_sql("DELETE FROM customers")
    assert sha(settings.sqlite_target_path) == before


@pytest.mark.parametrize(
    "sql",
    [
        "WITH x AS (SELECT 1) DELETE FROM customers",
        "WITH x AS (SELECT 1) UPDATE customers SET city = 'x'",
        "WITH x AS (SELECT 1) INSERT INTO customers (customer_id) VALUES (99)",
        "WITH x AS (SELECT 1) INSERT OR REPLACE INTO customers (customer_id) VALUES (1)",
    ],
)
def test_dml_that_passes_the_shape_check_is_still_stopped_by_the_database(connector, settings, sql):
    before = sha(settings.sqlite_target_path)
    with pytest.raises(QueryExecutionError) as caught:
        sqlite_run(connector, sql)
    assert caught.value.error_code in (C.QUERY_EXECUTION_FAILED, C.QUERY_RESULT_SCHEMA_MISMATCH)
    assert sha(settings.sqlite_target_path) == before
    assert sqlite_run(connector, "SELECT customer_id FROM customers").row_count == 4  # nothing changed


def test_multi_statements_never_reach_the_database(connector, settings):
    before = sha(settings.sqlite_target_path)
    for sql in ("SELECT 1; DELETE FROM customers", "SELECT 1;"):
        with pytest.raises(QueryExecutionError) as caught:
            sqlite_run(connector, sql)
        assert caught.value.error_code is C.QUERY_PLAN_INVALID
    assert sha(settings.sqlite_target_path) == before


def test_the_connection_is_released_on_every_path(connector, target_engine):
    pool = target_engine.pool
    sqlite_run(connector, "SELECT customer_id FROM customers")
    assert pool.checkedout() == 0
    with pytest.raises(QueryExecutionError):
        sqlite_run(connector, "SELECT nonexistent_column FROM customers")
    assert pool.checkedout() == 0
    with pytest.raises(QueryExecutionError):
        sqlite_run(connector, "SELECT customer_id FROM customers", limits=ExecutionLimits(max_rows=1))
    assert pool.checkedout() == 0


def test_a_failed_statement_does_not_poison_the_next_one(connector):
    with pytest.raises(QueryExecutionError):
        sqlite_run(connector, "SELECT nonexistent_column FROM customers")
    assert sqlite_run(connector, "SELECT customer_id FROM customers").row_count == 4


def test_the_sql_text_and_driver_text_never_appear_in_the_error(connector, caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(QueryExecutionError) as caught:
        sqlite_run(connector, "SELECT secret_column_name FROM customers")
    err = caught.value
    assert "secret_column_name" not in str(err) and "secret_column_name" not in repr(err.args)
    assert "secret_column_name" not in caplog.text and "no such column" not in caplog.text
    assert err.__cause__ is None and err.__context__ is None


@pytest.mark.parametrize("bad", [0, -1, 61, float("nan"), float("inf"), True, "5", None, 10**6])
def test_the_connector_requires_a_sane_timeout(connector, bad):
    with pytest.raises(ConnectorConfigurationError):
        with connector.read_only_execution(timeout_seconds=bad):
            pytest.fail("must not open")


def test_an_unbounded_result_is_cut_off_by_the_row_limit(connector):
    runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c"
    started = time.monotonic()
    with pytest.raises(QueryExecutionError) as caught:
        sqlite_run(connector, runaway, limits=ExecutionLimits(timeout_seconds=5, max_rows=500))
    assert caught.value.error_code is C.QUERY_RESULT_LIMIT_EXCEEDED
    assert time.monotonic() - started < 10


def test_a_slow_query_without_rows_times_out_in_the_engine(connector):
    slow = "SELECT count(*) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c)"
    started = time.monotonic()
    with pytest.raises(QueryExecutionError) as caught:
        sqlite_run(connector, slow, limits=ExecutionLimits(timeout_seconds=0.3))
    assert caught.value.error_code is C.QUERY_TIMEOUT
    assert time.monotonic() - started < 10


def test_the_time_limit_does_not_outlive_its_query(connector):
    with pytest.raises(QueryExecutionError):
        sqlite_run(connector, "SELECT count(*) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c)",
                   limits=ExecutionLimits(timeout_seconds=0.2))
    long_but_finite = (
        "SELECT count(*) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 400000) SELECT x FROM c)"
    )
    raw = sqlite_run(connector, long_but_finite, limits=ExecutionLimits(timeout_seconds=30))
    assert raw.consume() == [(400000,)]  # the pooled connection no longer carries the previous deadline


def test_sqlite_parameters_are_bound_by_the_driver(connector, settings):
    before = sha(settings.sqlite_target_path)
    plan_sql = "SELECT customer_id FROM customers WHERE city = :c"
    for value, expected in (("Pune", 2), ("Delhi", 1), ("x' OR '1'='1", 0), ("Pune'; DROP TABLE customers; --", 0)):
        raw = sqlite_run(connector, plan_sql, parameters=NAMED("c"), params={"c": value})
        assert raw.row_count == expected
    positional = sqlite_run(connector, "SELECT customer_id FROM customers WHERE city = ? AND branch_code = ?",
                            parameters=POSITIONAL(2), params=["Pune", "B01"])
    assert positional.row_count == 2
    assert sha(settings.sqlite_target_path) == before
    assert sqlite_run(connector, "SELECT customer_id FROM customers").row_count == 4


def test_writable_or_foreign_engines_are_never_wrapped(settings, meta_engine):
    with pytest.raises(ConnectorConfigurationError):
        SqliteConnector(meta_engine)  # the writable metadata database
    with pytest.raises(ConnectorConfigurationError):
        SqliteConnector(create_engine(f"sqlite:///{settings.sqlite_target_path}"))  # no mode=ro
    with pytest.raises(ConnectorConfigurationError):
        PostgresConnector(create_engine("sqlite://"))
    with pytest.raises(ConnectorConfigurationError):
        PostgresConnector(create_engine("postgresql+psycopg2://saffron:pw@127.0.0.1:1/saffron_bank"))
    with pytest.raises(ConnectorConfigurationError):
        PostgresConnector(create_engine("postgresql+psycopg2://postgres:pw@127.0.0.1:1/saffron_bank"))


def test_missing_query_only_makes_the_connector_refuse_to_execute(settings):
    """``mode=ro`` alone is accepted by the constructor; execution additionally needs ``PRAGMA query_only`` ON."""
    engine = create_engine(f"sqlite:///file:{settings.sqlite_target_path.as_posix()}?mode=ro&uri=true")  # no pragma hook
    try:
        connector = SqliteConnector(engine)
        with pytest.raises(ReadOnlyVerificationError):
            with connector.read_only_execution(timeout_seconds=5):
                pytest.fail("must not open")
        with pytest.raises(QueryExecutionError) as caught:
            sqlite_run(connector, "SELECT customer_id FROM customers")
        assert caught.value.error_code is C.QUERY_READ_ONLY_REQUIRED
        assert engine.pool.checkedout() == 0
    finally:
        engine.dispose()


def test_a_missing_database_file_is_never_created(settings, tmp_path):
    ghost = tmp_path / "ghost" / "none.db"
    engine = create_engine(f"sqlite:///file:{ghost.as_posix()}?mode=ro&uri=true")
    try:
        connector = SqliteConnector(engine)
        with pytest.raises(ConnectionFailedError):
            with connector.read_only_execution(timeout_seconds=5):
                pytest.fail("must not open")
        assert not ghost.exists() and not ghost.parent.exists()
    finally:
        engine.dispose()


# ---- PostgreSQL: scripted fake connection (no server) -------------------------------------------------------------------------
class PgScript:
    """A fake SQLAlchemy connection that answers exactly the verification statements of ``PostgresConnector``."""

    def __init__(self, *, user="maskx_reader", read_only="on", superuser=False, timeouts=None, apply_set_config=True,
                 read_only_after="on", fail_on=None):
        self.user, self.read_only, self.superuser = user, read_only, superuser
        self.settings = dict(timeouts or {"statement_timeout": 15000, "lock_timeout": 3000,
                                          "idle_in_transaction_session_timeout": 30000})
        self.apply_set_config = apply_set_config
        self.read_only_after = read_only_after
        self.fail_on = fail_on
        self.options: dict = {}
        self.set_calls: list[dict] = []
        self.rolled_back = 0
        self.closed = False
        self.sql_calls: list = []
        self.result = None

    def execution_options(self, **options):
        self.options.update(options)
        return self

    def _out(self, value=None, rows=None):
        class R:
            def one(self_inner):
                return value

            def all(self_inner):
                return rows

            def scalar(self_inner):
                return value

        return R()

    def execute(self, statement, parameters=None):
        if self.fail_on is not None and statement is self.fail_on:
            raise RuntimeError(DRIVER_TEXT)
        if statement is pg_module._TEST_SQL:
            return self._out((self.user, self.read_only, self.superuser, "16.0"))
        if statement is pg_module._TIMEOUTS_SQL:
            return self._out(rows=[(k, str(v)) for k, v in self.settings.items()])
        if statement is pg_module._SET_CONFIG:
            self.set_calls.append(dict(parameters))
            if self.apply_set_config:
                self.settings[parameters["name"]] = int(parameters["value"])
            return self._out()
        if statement is pg_module._READ_ONLY_SQL:
            return self._out(self.read_only_after)
        raise AssertionError("unexpected statement")

    def exec_driver_sql(self, sql, parameters=None, execution_options=None):
        self.sql_calls.append((sql, parameters, execution_options))
        return self.result

    def rollback(self):
        self.rolled_back += 1

    def close(self):
        self.closed = True


def pg_connector(script: PgScript | Exception) -> PostgresConnector:
    engine = create_engine("postgresql+psycopg2://maskx_reader:synthetic-password@127.0.0.1:1/synthetic_db")

    def connect():
        if isinstance(script, Exception):
            raise script
        return script

    engine.connect = connect  # type: ignore[method-assign]
    return PostgresConnector(engine)


def open_pg(script, timeout=10):
    with pg_connector(script).read_only_execution(timeout_seconds=timeout):
        pass


def test_postgres_read_only_is_verified_and_timeouts_are_applied():
    script = PgScript()
    with pg_connector(script).read_only_execution(timeout_seconds=10) as conn:
        assert conn is script
    assert script.options == {"postgresql_readonly": True}  # a READ ONLY transaction
    assert {c["name"]: c["value"] for c in script.set_calls} == {
        "statement_timeout": "10000",  # tighter than the role's 15 s
        "lock_timeout": "3000",
        "idle_in_transaction_session_timeout": "30000",
    }
    assert script.rolled_back == 1 and script.closed  # nothing is ever committed


def test_postgres_never_loosens_a_stricter_role_limit():
    script = PgScript(timeouts={"statement_timeout": 2000, "lock_timeout": 500, "idle_in_transaction_session_timeout": 1000})
    open_pg(script, timeout=10)
    assert {c["name"]: c["value"] for c in script.set_calls} == {
        "statement_timeout": "2000", "lock_timeout": "500", "idle_in_transaction_session_timeout": "1000"}


def test_postgres_disabled_limits_are_replaced_by_ours():
    script = PgScript(timeouts={"statement_timeout": 0, "lock_timeout": 0, "idle_in_transaction_session_timeout": 0})
    open_pg(script, timeout=4)
    assert script.settings == {"statement_timeout": 4000, "lock_timeout": 3000, "idle_in_transaction_session_timeout": 30000}


def test_postgres_timeout_values_are_bound_not_interpolated():
    script = PgScript()
    open_pg(script)
    assert all(set(c) == {"name", "value"} for c in script.set_calls)
    assert "set_config(:name, :value, true)" in str(pg_module._SET_CONFIG)  # transaction-local, bound parameters


@pytest.mark.parametrize(
    "script",
    [
        PgScript(user="saffron"),
        PgScript(user="postgres", superuser=True),
        PgScript(superuser=True),
        PgScript(read_only="off"),
        PgScript(timeouts={"statement_timeout": 1000}),  # the others are not reported
        PgScript(apply_set_config=False, timeouts={"statement_timeout": 0, "lock_timeout": 0,
                                                    "idle_in_transaction_session_timeout": 0}),  # could not be set
        PgScript(read_only_after="off"),
        PgScript(fail_on=pg_module._TIMEOUTS_SQL),
        PgScript(fail_on=pg_module._SET_CONFIG),
        PgScript(fail_on=pg_module._READ_ONLY_SQL),
    ],
)
def test_postgres_refuses_when_any_safety_property_cannot_be_verified(script):
    connector = pg_connector(script)
    with pytest.raises(ReadOnlyVerificationError) as caught:
        with connector.read_only_execution(timeout_seconds=10):
            pytest.fail("must not open")
    assert DRIVER_TEXT not in str(caught.value) and "hunter2" not in str(caught.value)
    assert script.closed and script.rolled_back == 1  # the half-opened connection was released


def test_postgres_connection_failures_are_reported_without_driver_text():
    for error in (sa_exc.OperationalError("SELECT 1", {}, Exception(DRIVER_TEXT)), sa_exc.InterfaceError("x", {}, Exception(DRIVER_TEXT))):
        with pytest.raises(ConnectionFailedError) as caught:
            open_pg(error)
        assert DRIVER_TEXT not in str(caught.value)


def test_the_executor_runs_postgres_plans_only_in_the_verified_read_only_session():
    script = PgScript()
    script.result = type("R", (), {"returns_rows": True, "keys": lambda s: ["a"], "fetchmany": lambda s, n, _r=[[("x",)]]: _r.pop() if _r else [],
                                   "close": lambda s: None})()
    plan = make_plan(sql="SELECT a FROM t WHERE b = %(b)s", dialect="postgres", parameters=NAMED("b"))
    executor = QueryExecutor(issue(plan))
    connection = trusted(pg_connector(script), plan.connection_name, "postgres")
    raw = executor.execute(plan, principal=USER, connection=connection, parameters={"b": "value"})
    assert raw.row_count == 1
    sql, params, options = script.sql_calls[0]
    assert sql == plan.sql and params == {"b": "value"} and options["stream_results"] is True
    assert script.options == {"postgresql_readonly": True} and script.rolled_back == 1 and script.closed


def test_the_executor_never_reaches_postgres_when_verification_fails():
    script = PgScript(read_only="off")
    plan = make_plan(dialect="postgres")
    executor = QueryExecutor(issue(plan))
    with pytest.raises(QueryExecutionError) as caught:
        executor.execute(plan, principal=USER, connection=trusted(pg_connector(script), plan.connection_name, "postgres"))
    assert caught.value.error_code is C.QUERY_READ_ONLY_REQUIRED
    assert script.sql_calls == [] and script.closed


# ---- connection resolution ----------------------------------------------------------------------------------------------------
@pytest.fixture
def resolver(settings, factory, target_engine):
    return RegisteredConnectionResolver(factory, settings, lambda dialect: target_engine)


def test_a_registered_active_connection_is_resolved(resolver, target_engine):
    connection = resolver.resolve(CONN)
    assert connection.name == CONN and connection.dialect == "sqlite" and connection.connector.database_type is DatabaseType.SQLITE
    assert resolver.resolve(CONN.upper()).name == CONN  # the registered spelling is used
    assert "saffron_bank" not in repr(connection) and ".db" not in repr(connection)


@pytest.mark.parametrize("name", [INACTIVE, "unknown", "", None, 5, "a\x00b", "x" * 300, "synthetic_conn; DROP TABLE x", ["synthetic_conn"]])
def test_unknown_inactive_or_malformed_connections_are_unavailable(resolver, name):
    with pytest.raises(QueryExecutionError) as caught:
        resolver.resolve(name)
    assert caught.value.error_code is C.QUERY_CONNECTION_UNAVAILABLE


def test_a_descriptor_that_does_not_match_the_configured_target_is_unavailable(settings, factory, target_engine):
    from tests.policy_meta_helpers import insert, raw

    with raw(settings.meta_db_path) as con:
        insert(con, "db_connections", dict(name="elsewhere", db_type="sqlite", sqlite_path="Dataset/x/other.db"))
        con.commit()
    resolver = RegisteredConnectionResolver(factory, settings, lambda dialect: target_engine)
    with pytest.raises(QueryExecutionError) as caught:
        resolver.resolve("elsewhere")
    assert caught.value.error_code is C.QUERY_CONNECTION_UNAVAILABLE


def test_the_resolver_never_accepts_a_url_or_credentials(resolver):
    for hostile in ("sqlite:///x.db", "postgresql://u:p@h/db", "C:/Windows/x.db", "../data/saffron_bank.db"):
        with pytest.raises(QueryExecutionError):
            resolver.resolve(hostile)


def test_the_connector_error_for_read_only_failures_is_fixed():
    from app.services.database import DatabaseConnectorError

    error = ReadOnlyVerificationError("Read-only execution could not be established.")
    assert isinstance(error, DatabaseConnectorError) and error.status_code == 503
    assert error.code == "read_only_verification_failed"


def test_a_connector_without_the_hook_cannot_execute(connector):
    from app.services.database.base import DatabaseConnector

    class Plain(DatabaseConnector):  # pragma: no cover - only the inherited default is exercised
        database_type = DatabaseType.SQLITE
        database_name = default_schema = "x"

        def __getattr__(self, name):
            raise NotImplementedError

    Plain.__abstractmethods__ = frozenset()
    with pytest.raises(ConnectorConfigurationError):
        with Plain().read_only_execution(timeout_seconds=5):
            pytest.fail("must not open")
