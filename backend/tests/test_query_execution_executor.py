"""Phase 4B.4 - the executor: plan trust, parameter binding, limits and resource handling.

Everything uses stubs (``tests/qe_stubs.py``): no database is opened here. The real read-only SQLite behaviour is in
``test_query_execution_readonly.py`` and the end-to-end flow in ``test_query_execution_service.py``.
"""

from __future__ import annotations

import logging
from datetime import date
from decimal import Decimal
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app.schemas.database import DatabaseType
from app.services.policy.types import Decision
from app.services.query_execution import ExecutionErrorCode as C
from app.services.query_execution import ExecutionLimits, QueryExecutionError, QueryExecutor
from app.services.query_execution.trust import PlanIssuer, fingerprint_of
from app.services.sqlanalysis import QueryAnalysisError
from app.services.sqlanalysis.types import _TOKEN, MaskingExecutionPlan
from tests.qe_stubs import (
    DRIVER_TEXT,
    NAMED,
    OTHER_USER,
    POSITIONAL,
    USER,
    FakeConn,
    FakeResult,
    StubConnector,
    issue,
    make_plan,
    rig,
    trusted,
)


def refused(executor, plan, connection, *, params=None, principal=USER) -> QueryExecutionError:
    with pytest.raises(QueryExecutionError) as caught:
        executor.execute(plan, principal=principal, connection=connection, parameters=params)
    err = caught.value
    assert err.__cause__ is None and err.__context__ is None  # nothing chained to it (driver text, tracebacks)
    assert DRIVER_TEXT not in str(err) and "SELECT" not in str(err)
    return err


def run(executor, plan, connection, *, params=None, principal=USER):
    return executor.execute(plan, principal=principal, connection=connection, parameters=params)


# ---- a valid plan ------------------------------------------------------------------------------------------------------
def test_valid_plan_executes_exact_sql_and_cleans_up():
    executor, plan, conn_t, connector, conn = rig(make_plan(sql="SELECT  c0   FROM t"))
    raw = run(executor, plan, conn_t)
    assert raw.row_count == 1 and raw.column_count == 1 and raw.plan_fingerprint == plan.fingerprint
    assert conn.calls == [("SELECT  c0   FROM t", None, {"no_parameters": True})]  # exactly the analysed text, untouched
    assert conn.result.closed and conn.rolled_back == 1 and conn.closed
    assert connector.opened == 1 and connector.timeouts == [ExecutionLimits().timeout_seconds]


# ---- not a genuine plan --------------------------------------------------------------------------------------------------
class _Sub(MaskingExecutionPlan):
    pass


def _forms(plan):
    return [
        "SELECT c0 FROM t",
        text("SELECT c0 FROM t"),
        {"sql": plan.sql, "outputs": []},
        None,
        42,
        SimpleNamespace(**{k: getattr(plan, k) for k in ("connection_name", "dialect", "sql", "fingerprint", "parameters", "outputs")}),
        _Sub(plan.connection_name, plan.dialect, plan.sql, plan.fingerprint, plan.parameters, plan.outputs, (), _TOKEN),
    ]


@pytest.mark.parametrize("index", range(7))
def test_only_a_genuine_plan_object_is_accepted(index):
    executor, plan, conn_t, connector, _ = rig()
    err = refused(executor, _forms(plan)[index], conn_t)
    assert err.error_code is C.QUERY_PLAN_INVALID
    assert connector.opened == 0


def test_a_real_but_never_issued_plan_is_rejected():
    executor, plan, conn_t, connector, _ = rig()
    stranger = make_plan(sql="SELECT c0 FROM t2")  # genuine token, but this executor's issuer never issued it
    assert refused(executor, stranger, conn_t).error_code is C.QUERY_PLAN_INTEGRITY_FAILED
    assert connector.opened == 0


def test_a_plan_issued_by_another_issuer_is_rejected():
    plan = make_plan()
    issue(plan)  # a different issuer vouches for it
    connector = StubConnector(FakeConn(FakeResult([("x",)])))
    executor = QueryExecutor(issue(make_plan(sql="SELECT c0 FROM other")))
    assert refused(executor, plan, trusted(connector)).error_code is C.QUERY_PLAN_INTEGRITY_FAILED


def test_modified_sql_is_rejected_even_with_a_recomputed_fingerprint():
    executor, plan, conn_t, connector, _ = rig()
    object.__setattr__(plan, "sql", "SELECT c0 FROM secrets")
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INTEGRITY_FAILED  # fingerprint mismatch
    object.__setattr__(plan, "fingerprint", fingerprint_of(plan.sql))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INTEGRITY_FAILED  # differs from what was issued
    assert connector.opened == 0


def test_bad_fingerprint_type_or_value_is_rejected():
    executor, plan, conn_t, connector, _ = rig()
    object.__setattr__(plan, "fingerprint", "0" * 64)
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INTEGRITY_FAILED
    object.__setattr__(plan, "fingerprint", None)
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INVALID
    assert connector.opened == 0


def test_replaced_outputs_are_rejected():
    executor, plan, conn_t, connector, _ = rig(make_plan(("FULL_MASK",)))
    lax = make_plan(("raw",))
    object.__setattr__(plan, "outputs", lax.outputs)  # the masked output silently became a raw one
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INTEGRITY_FAILED
    assert connector.opened == 0


def test_decision_edits_on_an_output_are_rejected():
    executor, plan, conn_t, connector, _ = rig(make_plan(("FULL_MASK",)))
    object.__setattr__(plan.outputs[0], "decision", Decision.ALLOW)  # ALLOW but still carrying a plan
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INVALID
    object.__setattr__(plan.outputs[0], "decision", Decision.DENY)
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INVALID
    assert connector.opened == 0


def test_masked_output_without_a_masking_plan_is_rejected():
    executor, plan, conn_t, connector, _ = rig(make_plan(("FULL_MASK",)))
    object.__setattr__(plan.outputs[0], "plan", None)
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INVALID
    object.__setattr__(plan.outputs[0], "plan", object())  # not a MaskingPlan
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INVALID
    assert connector.opened == 0


def test_escalated_output_must_carry_full_mask():
    executor, plan, conn_t, connector, _ = rig(make_plan((("derived", "FULL_MASK"),)))
    partial = make_plan(("PARTIAL_MASK",)).outputs[0].plan
    object.__setattr__(plan.outputs[0], "plan", partial)  # a weaker strategy on an escalated derived output
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INVALID
    assert connector.opened == 0


def test_output_positions_must_be_contiguous():
    executor, plan, conn_t, connector, _ = rig(make_plan(("raw", "raw")))
    object.__setattr__(plan.outputs[1], "position", 5)
    assert refused(executor, plan, conn_t).error_code is C.QUERY_PLAN_INVALID
    assert connector.opened == 0


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM t",
        "UPDATE t SET c0 = 1",
        "INSERT INTO t VALUES (1)",
        "DROP TABLE t",
        "PRAGMA query_only = OFF",
        "EXPLAIN SELECT 1",
        "SELECT 1; DROP TABLE t",
        "SELECT c0 FROM t -- ;",
        "SELECT 'a;b' FROM t",
        "SELECT 1\x00",
        "",
        "SELECT " + "1," * 60000 + "1",
    ],
)
def test_the_executor_refuses_anything_but_one_select_statement(sql):
    executor, plan, conn_t, connector, _ = rig()
    object.__setattr__(plan, "sql", sql)
    object.__setattr__(plan, "fingerprint", fingerprint_of(sql))
    assert refused(executor, plan, conn_t).error_code in (C.QUERY_PLAN_INVALID, C.QUERY_PLAN_INTEGRITY_FAILED)
    assert connector.opened == 0


@pytest.mark.parametrize("sql", ["DELETE FROM t", "SELECT 1; SELECT 2", "UPDATE t SET a = 1"])
def test_the_issuer_will_not_issue_a_non_select_plan(sql):
    plan = make_plan()
    object.__setattr__(plan, "sql", sql)
    object.__setattr__(plan, "fingerprint", fingerprint_of(sql))
    issuer = PlanIssuer(SimpleNamespace(plan=lambda *a, **k: plan))
    with pytest.raises(QueryExecutionError) as caught:
        issuer.issue("x", SimpleNamespace(connection_name=plan.connection_name), USER, risk=None)
    assert caught.value.error_code is C.QUERY_PLAN_INVALID


def test_the_issuer_propagates_analysis_refusals_unchanged():
    def boom(*a, **k):
        raise QueryAnalysisError.__new__(QueryAnalysisError)

    issuer = PlanIssuer(SimpleNamespace(plan=boom))
    with pytest.raises(QueryAnalysisError):
        issuer.issue("x", SimpleNamespace(connection_name="c"), USER, risk=None)


# ---- principal and connection context -----------------------------------------------------------------------------------
def test_a_different_user_may_not_execute_the_plan():
    executor, plan, conn_t, connector, _ = rig()
    assert refused(executor, plan, conn_t, principal=OTHER_USER).error_code is C.QUERY_EXECUTION_DENIED
    same_id_other_role = type(USER)(id=USER.id, username=USER.username, role="Admin")
    assert refused(executor, plan, conn_t, principal=same_id_other_role).error_code is C.QUERY_EXECUTION_DENIED
    assert connector.opened == 0


@pytest.mark.parametrize(
    "principal",
    [None, "Support", {"id": 1, "username": "synthetic_user", "role": "Support"},
     SimpleNamespace(id=1, username="synthetic_user", role="Support")],
)
def test_an_unverifiable_principal_is_refused(principal):
    executor, plan, conn_t, connector, _ = rig()
    assert refused(executor, plan, conn_t, principal=principal).error_code is C.QUERY_EXECUTION_DENIED
    assert connector.opened == 0


def test_a_connection_with_a_different_name_is_refused():
    executor, plan, _, connector, conn = rig()
    elsewhere = trusted(connector, "another_connection")
    assert refused(executor, plan, elsewhere).error_code is C.QUERY_EXECUTION_DENIED
    assert connector.opened == 0 and conn.calls == []


@pytest.mark.parametrize("kind", ["string", "connector", "namespace", "dialect"])
def test_only_a_resolver_made_connection_is_accepted(kind):
    executor, plan, conn_t, connector, _ = rig()
    candidate = {
        "string": plan.connection_name,
        "connector": connector,  # a bare connector is not a trusted connection
        "namespace": SimpleNamespace(name=plan.connection_name, dialect="sqlite", connector=connector),
        "dialect": trusted(StubConnector(FakeConn(), DatabaseType.POSTGRESQL), plan.connection_name, "postgres"),
    }[kind]
    assert refused(executor, plan, candidate).error_code is C.QUERY_EXECUTION_DENIED
    assert connector.opened == 0


def test_a_connection_cannot_be_built_by_hand():
    from app.services.query_execution import TrustedConnection

    with pytest.raises(TypeError):
        TrustedConnection("synthetic_conn", "sqlite", StubConnector(FakeConn()))


# ---- parameters ------------------------------------------------------------------------------------------------------------
SENTINEL = "SENTINEL_PARAM_VALUE_4B4"


def test_positional_parameters_keep_their_order_and_are_never_in_the_sql():
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = ? AND b = ?", parameters=POSITIONAL(2))
    executor, plan, conn_t, _, conn = rig(plan)
    run(executor, plan, conn_t, params=[SENTINEL, 7])
    sql, args, options = conn.calls[0]
    assert sql == plan.sql and SENTINEL not in sql
    assert args == (SENTINEL, 7) and isinstance(args, tuple)
    assert not options  # no execution options: the driver binds the values


def test_named_parameters_keep_their_names():
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = :a AND b = :b", parameters=NAMED("a", "b"))
    executor, plan, conn_t, _, conn = rig(plan)
    run(executor, plan, conn_t, params={"b": 7, "a": SENTINEL})
    sql, args, _ = conn.calls[0]
    assert sql == plan.sql and SENTINEL not in sql
    assert args == {"a": SENTINEL, "b": 7} and isinstance(args, dict)


@pytest.mark.parametrize(
    "params",
    [None, (), [SENTINEL], [SENTINEL, 1, 2], (SENTINEL,), SENTINEL, {"a": SENTINEL, "b": 1}, {}, 5, b"ab", {SENTINEL, 1}],
)
def test_positional_parameter_mistakes(params):
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = ? AND b = ?", parameters=POSITIONAL(2))
    executor, plan, conn_t, connector, _ = rig(plan)
    assert refused(executor, plan, conn_t, params=params).error_code is C.QUERY_PARAMETER_INVALID
    assert connector.opened == 0


@pytest.mark.parametrize(
    "params",
    [
        None, {}, {"a": 1}, {"b": 1}, {"a": 1, "b": 2, "c": 3}, {"a": 1, "c": 2}, {"A": 1, "B": 2},
        [1, 2], (1, 2), "a", {"a": 1, "b": 2, 3: 4},
        {"a": 1, "1b": 2}, {"a": 1, "b ": 2}, {"a": 1, "b;": 2}, {"a": 1, "": 2},
    ],
)
def test_named_parameter_mistakes(params):
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = :a AND b = :b", parameters=NAMED("a", "b"))
    executor, plan, conn_t, connector, _ = rig(plan)
    assert refused(executor, plan, conn_t, params=params).error_code is C.QUERY_PARAMETER_INVALID
    assert connector.opened == 0


@pytest.mark.parametrize("params", [{"x": 1}, [1], (1,), "x", 0, {"a": 1}])
def test_values_for_a_query_without_parameters_are_refused(params):
    executor, plan, conn_t, connector, _ = rig()
    assert refused(executor, plan, conn_t, params=params).error_code is C.QUERY_PARAMETER_INVALID
    assert connector.opened == 0


@pytest.mark.parametrize("empty", [None, [], (), {}])
def test_empty_parameters_are_fine_without_placeholders(empty):
    executor, plan, conn_t, _, conn = rig()
    run(executor, plan, conn_t, params=empty)
    assert conn.calls[0][2] == {"no_parameters": True}  # the text goes to the driver as is


@pytest.mark.parametrize(
    "value",
    [b"x", bytearray(b"x"), {1}, object(), float("nan"), float("inf"), 2**63, -(2**63) - 1, "a\x00b", "x" * 100_001,
     date(2026, 1, 1), {"k": 1}, [1], (1,), Decimal("1.5"), "\ud800", type("S", (str,), {})("x")],
)
def test_parameter_values_of_unsupported_types_are_refused(value):
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = ?", parameters=POSITIONAL(1))
    executor, plan, conn_t, connector, _ = rig(plan)  # sqlite cannot bind Decimal either
    assert refused(executor, plan, conn_t, params=[value]).error_code is C.QUERY_PARAMETER_INVALID
    assert connector.opened == 0


@pytest.mark.parametrize("value", [None, True, 0, -(2**63), 2**63 - 1, 1.5, "", "text ' OR '1'='1", "ü" * 10])
def test_plain_parameter_values_are_bound(value):
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = ?", parameters=POSITIONAL(1))
    executor, plan, conn_t, _, conn = rig(plan)
    run(executor, plan, conn_t, params=[value])
    assert conn.calls[0][1] == (value,)


# PostgreSQL (psycopg2 "pyformat") mapping -- no database: the stub connector records what would be handed to the driver
def test_postgres_named_parameters_use_the_pyformat_style_unchanged():
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = %(a)s AND b = %(b)s", dialect="postgres", parameters=NAMED("a", "b"))
    executor, plan, conn_t, _, conn = rig(plan, dialect="postgres")
    run(executor, plan, conn_t, params={"b": Decimal("2.50"), "a": SENTINEL})
    sql, args, options = conn.calls[0]
    assert sql == plan.sql and SENTINEL not in sql
    assert args == {"a": SENTINEL, "b": Decimal("2.50")}
    assert options == {"stream_results": True, "max_row_buffer": ExecutionLimits().fetch_batch_size}


def test_postgres_positional_parameters_stay_positional():
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = %s AND b = %s", dialect="postgres", parameters=POSITIONAL(2))
    executor, plan, conn_t, _, conn = rig(plan, dialect="postgres")
    run(executor, plan, conn_t, params=[1, SENTINEL])
    assert conn.calls[0][1] == (1, SENTINEL)


@pytest.mark.parametrize(
    "sql, parameters",
    [
        ("SELECT c0 FROM t WHERE a = :a", NAMED("a")),  # a SQLite marker in a PostgreSQL plan
        ("SELECT c0 FROM t WHERE a = ?", POSITIONAL(1)),
        ("SELECT c0 FROM t WHERE a = %s", NAMED("a")),  # style / placeholder mismatch
        ("SELECT c0 FROM t WHERE a = %(a)s", POSITIONAL(1)),
        ("SELECT c0 FROM t WHERE a = %(a)s AND b LIKE 'x%'", NAMED("a")),  # a stray % would be a format character
        ("SELECT c0 FROM t WHERE a = %(a)s AND b = %(zz)s", NAMED("a")),
        ("SELECT c0 FROM t WHERE a = %s AND b = %s", POSITIONAL(1)),
    ],
)
def test_postgres_plans_whose_placeholders_do_not_match_are_refused(sql, parameters):
    plan = make_plan(sql=sql, dialect="postgres", parameters=parameters)
    executor, plan, conn_t, connector, _ = rig(plan, dialect="postgres")
    values = {"a": 1} if parameters.style.value == "NAMED" else [1] * parameters.positional_count
    assert refused(executor, plan, conn_t, params=values).error_code is C.QUERY_PARAMETER_INVALID
    assert connector.opened == 0


def test_postgres_percent_literals_are_fine_when_there_are_no_parameters():
    plan = make_plan(sql="SELECT c0 FROM t WHERE b LIKE 'x%'", dialect="postgres")
    executor, plan, conn_t, _, conn = rig(plan, dialect="postgres")
    run(executor, plan, conn_t)
    assert conn.calls[0][2]["no_parameters"] is True and conn.calls[0][0] == plan.sql


def test_parameter_values_never_reach_logs_or_errors(caplog):
    caplog.set_level(logging.DEBUG)
    plan = make_plan(sql="SELECT c0 FROM t WHERE a = ?", parameters=POSITIONAL(1))
    executor, plan, conn_t, _, conn = rig(plan, FakeConn(FakeResult([("x",)], fail_after=0)))
    err = refused(executor, plan, conn_t, params=[SENTINEL])
    assert err.error_code is C.QUERY_EXECUTION_FAILED
    assert SENTINEL not in caplog.text and SENTINEL not in str(err) and SENTINEL not in repr(err)
    refused(executor, plan, conn_t, params=[SENTINEL, SENTINEL])  # a parameter error
    assert SENTINEL not in caplog.text


# ---- database failures --------------------------------------------------------------------------------------------------------
def test_driver_errors_become_a_fixed_error_and_discard_everything(caplog):
    caplog.set_level(logging.DEBUG)
    result = FakeResult([("a",), ("b",), ("c",)], fail_after=2)
    executor, plan, conn_t, _, conn = rig(conn=FakeConn(result), limits=ExecutionLimits(fetch_batch_size=1))
    err = refused(executor, plan, conn_t)
    assert err.error_code is C.QUERY_EXECUTION_FAILED and err.execution_id
    assert result.fetched == 2  # rows existed in the buffer ...
    assert DRIVER_TEXT not in caplog.text and "hunter2" not in caplog.text  # ... but nothing was returned or logged
    assert result.closed and conn.rolled_back == 1 and conn.closed


def test_exception_on_execute_is_sanitised():
    executor, plan, conn_t, _, conn = rig(conn=FakeConn(execute_error=RuntimeError(DRIVER_TEXT)))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_EXECUTION_FAILED
    assert conn.rolled_back == 1 and conn.closed


def test_timeout_after_partial_fetch_discards_everything():
    ticks = iter(range(0, 1000))
    result = FakeResult([(i,) for i in range(50)])
    executor, plan, conn_t, _, conn = rig(
        conn=FakeConn(result), limits=ExecutionLimits(fetch_batch_size=5, timeout_seconds=3.5), clock=lambda: next(ticks) / 1.0
    )
    err = refused(executor, plan, conn_t)
    assert err.error_code is C.QUERY_TIMEOUT
    assert 0 < result.fetched < 50 and result.closed and conn.closed


def test_a_server_side_cancellation_is_reported_as_a_timeout():
    class QueryCanceled(Exception):
        pass

    error = RuntimeError("x")
    error.orig = QueryCanceled(DRIVER_TEXT)
    executor, plan, conn_t, _, _ = rig(conn=FakeConn(FakeResult([("x",)], fail_after=0, error=error)))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_TIMEOUT


def test_a_statement_that_returns_no_rows_is_refused():
    executor, plan, conn_t, _, conn = rig(conn=FakeConn(FakeResult([], returns_rows=False)))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_RESULT_SCHEMA_MISMATCH
    assert conn.closed


@pytest.mark.parametrize("columns", [0, 2, 5])
def test_the_column_count_is_checked_before_any_row_is_read(columns):
    result = FakeResult([("a", "b")] * 3, columns=columns)
    executor, plan, conn_t, _, _ = rig(conn=FakeConn(result))  # the plan has 1 output
    assert refused(executor, plan, conn_t).error_code is C.QUERY_RESULT_SCHEMA_MISMATCH
    assert result.fetched == 0


def test_a_row_of_the_wrong_width_is_a_schema_mismatch():
    result = FakeResult([("a",), ("b", "c")], columns=1)
    executor, plan, conn_t, _, _ = rig(conn=FakeConn(result))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_RESULT_SCHEMA_MISMATCH


# ---- limits -------------------------------------------------------------------------------------------------------------------
def test_row_limit_stops_fetching_immediately():
    result = FakeResult([(i,) for i in range(10_000)])
    executor, plan, conn_t, _, conn = rig(conn=FakeConn(result), limits=ExecutionLimits(max_rows=3, fetch_batch_size=2))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_RESULT_LIMIT_EXCEEDED
    assert result.fetched <= 4  # one past the limit at most: the remaining 9,996 rows were never fetched
    assert result.closed and conn.closed and conn.rolled_back == 1


def test_exactly_the_row_limit_is_allowed():
    result = FakeResult([(i,) for i in range(3)])
    executor, plan, conn_t, _, _ = rig(conn=FakeConn(result), limits=ExecutionLimits(max_rows=3))
    assert run(executor, plan, conn_t).row_count == 3


def test_column_limit():
    plan = make_plan(("raw", "raw", "raw"))
    result = FakeResult([(1, 2, 3)], columns=3)
    executor, plan, conn_t, connector, _ = rig(plan, FakeConn(result), limits=ExecutionLimits(max_columns=2))
    # the plan itself is too wide for the configured limit: it is refused before the database is touched
    assert refused(executor, plan, conn_t).error_code in (C.QUERY_PLAN_INVALID, C.QUERY_RESULT_LIMIT_EXCEEDED)
    assert connector.opened == 0


def test_cell_limit():
    plan = make_plan(("raw", "raw"))
    result = FakeResult([(i, i) for i in range(100)], columns=2)
    executor, plan, conn_t, _, _ = rig(plan, FakeConn(result), limits=ExecutionLimits(max_cells=10, fetch_batch_size=3))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_RESULT_LIMIT_EXCEEDED
    assert result.fetched <= 6


def test_one_oversized_row_discards_everything():
    result = FakeResult([("ok",), ("x" * 5000,), ("never",)])
    executor, plan, conn_t, _, _ = rig(conn=FakeConn(result), limits=ExecutionLimits(max_row_bytes=1000, fetch_batch_size=1))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_RESULT_LIMIT_EXCEEDED
    assert result.fetched == 2


def test_total_size_limit():
    result = FakeResult([("x" * 400,)] * 100)
    executor, plan, conn_t, _, _ = rig(conn=FakeConn(result), limits=ExecutionLimits(max_total_bytes=2000, fetch_batch_size=2))
    assert refused(executor, plan, conn_t).error_code is C.QUERY_RESULT_LIMIT_EXCEEDED
    assert result.fetched < 100


@pytest.mark.parametrize(
    "kwargs",
    [dict(max_rows=0), dict(max_rows=10**9), dict(max_columns=-1), dict(max_cells=True), dict(timeout_seconds=0),
     dict(timeout_seconds=float("nan")), dict(timeout_seconds=3600), dict(fetch_batch_size=10**6), dict(max_total_bytes=1.5)],
)
def test_limits_are_validated(kwargs):
    with pytest.raises(ValueError):
        ExecutionLimits(**kwargs)


# ---- connection availability --------------------------------------------------------------------------------------------------
def test_open_failures_are_reported_without_driver_text():
    from app.services.database import ConnectionFailedError, ReadOnlyVerificationError

    for error, code in (
        (ReadOnlyVerificationError("x"), C.QUERY_READ_ONLY_REQUIRED),
        (ConnectionFailedError("x"), C.QUERY_CONNECTION_UNAVAILABLE),
        (RuntimeError(DRIVER_TEXT), C.QUERY_CONNECTION_UNAVAILABLE),
    ):
        executor, plan, conn_t, connector, conn = rig(open_error=error)
        assert refused(executor, plan, conn_t).error_code is code
        assert conn.calls == []  # nothing was executed


def test_a_connector_that_cannot_prove_read_only_never_executes():
    class NoGuarantee(StubConnector):
        def read_only_execution(self, *, timeout_seconds):  # the ABC default: unsupported
            from app.services.database.base import DatabaseConnector

            return DatabaseConnector.read_only_execution(self, timeout_seconds=timeout_seconds)

    conn = FakeConn(FakeResult([("x",)]))
    connector = NoGuarantee(conn)
    plan = make_plan()
    executor = QueryExecutor(issue(plan))
    assert refused(executor, plan, trusted(connector)).error_code is C.QUERY_CONNECTION_UNAVAILABLE
    assert conn.calls == []


def test_the_execution_id_is_a_correlation_id_only():
    executor, plan, conn_t, _, _ = rig()
    assert run(executor, plan, conn_t).execution_id and len(run(executor, plan, conn_t).execution_id) == 16
    executor.execute(plan, principal=USER, connection=conn_t, execution_id="abc")
