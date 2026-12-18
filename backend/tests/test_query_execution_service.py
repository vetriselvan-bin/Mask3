"""Phase 4B.4 - the whole trusted flow on disposable synthetic data (real read-only SQLite, real policies and masking engine)
plus static guarantees (no route, no frontend, no SQL assembled from text, no write path)."""

from __future__ import annotations

import ast
import json
import logging
import re
from pathlib import Path

import pytest
from sqlalchemy import event

import app.services.query_execution as package
from app.services.masking.engine import MaskingPlan
from app.services.query_execution import ExecutionErrorCode as C
from app.services.query_execution import ExecutionLimits, QueryExecutionError, QueryResult
from app.services.sqlanalysis import QueryAnalysisError
from tests.qe_fixtures import (  # noqa: F401  (fixtures)
    AADHAAR,
    CONN,
    EMAILS,
    INACTIVE,
    NAMES,
    NO_RISK,
    engine,
    factory,
    make_service,
    meta_engine,
    rules,
    service,
    settings,
    sha,
    tagged,
    target_engine,
    user,
)

PKG = Path(package.__file__).parent
APP = PKG.parent.parent
CUSTOMERS = "SELECT customer_id, full_name, email, aadhaar_no, city FROM customers ORDER BY customer_id"


def run(service, sql, *, role="Support", params=None, connection=CONN, principal=None, risk=NO_RISK) -> QueryResult:
    return service.run(principal or user(role), connection, sql, params, risk=risk)


def dump(result: QueryResult) -> str:
    return json.dumps(result.to_dict(), allow_nan=False)


# ---- the main flow ---------------------------------------------------------------------------------------------------------
def test_support_gets_hashed_emails_partial_aadhaar_and_plain_names(service, settings):
    before = sha(settings.sqlite_target_path)
    result = run(service, CUSTOMERS)
    assert [c.name for c in result.columns] == ["customer_id", "full_name", "email", "aadhaar_no", "city"]
    assert [c.masked for c in result.columns] == [False, False, True, True, False]
    assert result.masked_positions == (2, 3) and result.masked_count == 2 and result.row_count == 4
    assert [r[0] for r in result.rows] == [1, 2, 3, 4]  # database order
    assert [r[1] for r in result.rows] == [*NAMES, ""] and [r[4] for r in result.rows] == ["Pune", "Delhi", "Pune", None]
    assert result.rows[2][2] is None and result.rows[3][2] == ""  # NULL and empty keep their shape
    assert result.rows[0][2] != EMAILS[0] and result.rows[0][3] != AADHAAR[0]
    text = dump(result)
    assert not any(v in text for v in (*EMAILS, *AADHAAR))
    assert sha(settings.sqlite_target_path) == before


def test_analyst_gets_masked_names_and_emails(service):
    result = run(service, "SELECT full_name, email, city FROM customers ORDER BY customer_id", role="Analyst")
    assert result.masked_positions == (0, 1)
    assert not any(n in dump(result) for n in (*NAMES, *EMAILS))
    assert [r[2] for r in result.rows] == ["Pune", "Delhi", "Pune", None]


def test_a_denied_column_never_reaches_the_database(service, target_engine):
    statements: list[str] = []

    @event.listens_for(target_engine, "before_cursor_execute")
    def spy(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    with pytest.raises(QueryAnalysisError):
        run(service, CUSTOMERS, role="Analyst")  # AADHAAR is DENY for Analyst
    assert not [s for s in statements if "aadhaar_no" in s and s.lstrip().upper().startswith("SELECT customer_id")]
    with pytest.raises(QueryAnalysisError):  # ... nor as a filter or sort key of an otherwise harmless query
        run(service, "SELECT customer_id FROM customers WHERE aadhaar_no = :a", role="Analyst", params={"a": AADHAAR[0]})


def test_wildcards_are_expanded_by_the_plan_and_masked_by_position(service):
    result = run(service, "SELECT * FROM customers ORDER BY customer_id")
    assert [c.name for c in result.columns] == ["customer_id", "full_name", "email", "aadhaar_no", "branch_code", "city"]
    assert result.masked_positions == (2, 3)
    assert not any(v in dump(result) for v in (*EMAILS, *AADHAAR))


def test_derived_outputs_over_masked_columns_are_fully_masked(service):
    result = run(service, "SELECT email || '|' || city AS label, upper(city) AS shout, count(*) AS n, count(email) AS emails "
                          "FROM customers GROUP BY customer_id ORDER BY customer_id")
    assert [c.masked for c in result.columns] == [True, False, False, True]  # derived-over-MASK escalates; ALLOW stays raw
    assert result.rows[0][1] == "PUNE" and result.rows[0][2] == 1
    assert not any(v in dump(result) for v in EMAILS)
    assert type(result.rows[0][3]) is str  # even a count over a masked column is masked text, never the number


def test_constants_and_allowed_columns_are_returned_raw(service):
    result = run(service, "SELECT 1 AS one, city FROM customers WHERE customer_id = 1")
    assert result.rows == ((1, "Pune"),) and result.masked_count == 0


def test_numbers_decimals_are_processed_by_the_plan(service):
    allowed = run(service, "SELECT account_id, balance FROM accounts ORDER BY account_id")  # Support: ALLOW
    assert allowed.rows == ((10, 1234.5), (11, 99.99)) and allowed.masked_count == 0
    masked = run(service, "SELECT account_id, balance FROM accounts ORDER BY account_id", role="Analyst")  # PARTIAL_MASK
    assert masked.masked_positions == (1,) and all(type(r[1]) is str for r in masked.rows)
    assert "1234" not in dump(masked)


def test_joins_and_subqueries_keep_each_columns_own_plan(service):
    result = run(service, "SELECT c.email, a.balance, c.city FROM customers c JOIN accounts a ON a.customer_id = c.customer_id "
                          "ORDER BY c.customer_id", role="Analyst")
    assert [c.masked for c in result.columns] == [True, True, False]
    assert not any(e in dump(result) for e in EMAILS)


def test_the_result_carries_only_safe_metadata(service):
    result = run(service, CUSTOMERS)
    assert result.connection_name == CONN and result.execution_id and result.duration_ms >= 0
    assert set(result.to_dict()) == {"execution_id", "connection", "columns", "rows", "row_count", "column_count",
                                     "masked_positions", "duration_ms"}
    text = dump(result) + repr(result)
    assert "customers" not in text and "SELECT" not in text and "sqlite" not in text.lower()


# ---- parameters, end to end -----------------------------------------------------------------------------------------------------
def test_named_and_positional_parameters(service, settings):
    before = sha(settings.sqlite_target_path)
    assert run(service, "SELECT customer_id FROM customers WHERE city = :c", params={"c": "Pune"}).row_count == 2
    assert run(service, "SELECT customer_id FROM customers WHERE city = ? AND branch_code = ?", params=["Pune", "B01"]).row_count == 2
    for hostile in ("x' OR '1'='1", "Pune'; DROP TABLE customers; --", "%", "' UNION SELECT aadhaar_no FROM customers --"):
        assert run(service, "SELECT customer_id FROM customers WHERE city = :c", params={"c": hostile}).row_count == 0
    assert run(service, "SELECT customer_id FROM customers").row_count == 4
    assert sha(settings.sqlite_target_path) == before


@pytest.mark.parametrize("params", [None, {}, {"d": "x"}, {"c": "x", "d": "y"}, ["x"], "x"])
def test_parameter_mistakes_end_to_end(service, params):
    with pytest.raises(QueryExecutionError) as caught:
        run(service, "SELECT customer_id FROM customers WHERE city = :c", params=params)
    assert caught.value.error_code is C.QUERY_PARAMETER_INVALID


def test_a_parameter_cannot_unmask_anything(service):
    # a value that looks like SQL or like a column name changes nothing about what is selected or masked
    result = run(service, "SELECT email FROM customers WHERE city = :c", params={"c": "email"})
    assert result.row_count == 0
    with pytest.raises(QueryAnalysisError):  # filtering on a masked column (an oracle for its raw values) stays refused
        run(service, "SELECT city FROM customers WHERE email = :e", params={"e": EMAILS[0]})


# ---- refusals --------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "sql",
    ["DELETE FROM customers", "UPDATE customers SET city = 'x'", "INSERT INTO customers (customer_id) VALUES (9)",
     "DROP TABLE customers", "SELECT 1; DELETE FROM customers", "PRAGMA query_only = OFF", "ATTACH DATABASE 'x' AS y"],
)
def test_no_write_or_ddl_ever_reaches_the_database(service, settings, sql):
    before = sha(settings.sqlite_target_path)
    with pytest.raises((QueryAnalysisError, QueryExecutionError)):
        run(service, sql)
    assert sha(settings.sqlite_target_path) == before
    assert run(service, "SELECT customer_id FROM customers").row_count == 4


@pytest.mark.parametrize("connection", [INACTIVE, "unknown", "", None, "saffron_bank_sqlite", "synthetic_conn'--"])
def test_unknown_or_inactive_connections(service, connection):
    with pytest.raises(QueryExecutionError) as caught:
        run(service, CUSTOMERS, connection=connection)
    assert caught.value.error_code is C.QUERY_CONNECTION_UNAVAILABLE


@pytest.mark.parametrize("principal", [None, "Support", {"id": 1, "username": "u", "role": "Admin"}])
def test_the_principal_must_be_the_server_side_user(service, principal):
    with pytest.raises(QueryExecutionError) as caught:
        service.run(principal, CONN, CUSTOMERS, None, risk=NO_RISK)
    assert caught.value.error_code is C.QUERY_EXECUTION_DENIED


def test_a_missing_or_invalid_risk_never_executes(service, target_engine):
    statements: list[str] = []

    @event.listens_for(target_engine, "before_cursor_execute")
    def spy(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    for risk in (None, "ALLOW", object()):
        with pytest.raises((QueryAnalysisError, QueryExecutionError)):
            run(service, CUSTOMERS, risk=risk)
    assert not [s for s in statements if s.lstrip().upper().startswith("SELECT customer_id")]


def test_masking_failure_in_a_late_row_returns_nothing(service, monkeypatch):
    original = MaskingPlan.apply
    calls = {"n": 0}

    def flaky(self, value):
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("boom " + str(value))
        return original(self, value)

    monkeypatch.setattr(MaskingPlan, "apply", flaky)
    with pytest.raises(QueryExecutionError) as caught:
        run(service, CUSTOMERS)
    err = caught.value
    assert err.error_code is C.QUERY_MASKING_FAILED and not any(e in str(err) + repr(err) for e in EMAILS)


def test_the_row_limit_discards_the_whole_result(make_service):
    limited = make_service(ExecutionLimits(max_rows=2))
    with pytest.raises(QueryExecutionError) as caught:
        run(limited, CUSTOMERS)
    assert caught.value.error_code is C.QUERY_RESULT_LIMIT_EXCEEDED
    assert run(limited, "SELECT customer_id FROM customers WHERE customer_id <= 2").row_count == 2  # exactly at the limit


def test_nothing_sensitive_is_logged(service, caplog):
    caplog.set_level(logging.DEBUG)
    secret_param = "SENTINEL_PARAM_E2E"
    run(service, "SELECT full_name, email, aadhaar_no FROM customers WHERE city = :c", params={"c": secret_param})
    run(service, "SELECT full_name, email, aadhaar_no FROM customers WHERE city = :c", params={"c": "Pune"})
    with pytest.raises(QueryExecutionError):
        run(service, "SELECT email FROM customers WHERE city = :c", params={"c": secret_param, "d": 1})
    with pytest.raises(QueryAnalysisError):
        run(service, "SELECT aadhaar_no FROM customers", role="Analyst")
    text = caplog.text
    for forbidden in (secret_param, *EMAILS, *AADHAAR, *NAMES, "Pune", "SELECT", "FROM customers", "hunter2"):
        assert forbidden not in text, forbidden
    assert "Query executed" in text and "execution_id=" in text


def test_the_service_is_immutable_and_hides_its_parts(service):
    with pytest.raises(AttributeError):
        service._executor = None
    with pytest.raises(AttributeError):
        service.anything = 1
    assert repr(service) == "QueryExecutionService()"


# ---- static guarantees ----------------------------------------------------------------------------------------------------------
def _sources():
    return {p: p.read_text(encoding="utf-8") for p in PKG.glob("*.py")}


# Phase 4B.5: exactly two modules outside the package may refer to it - the authenticated API adapter (the only
# caller of the service) and the audit writer (which only reads the fixed error-code vocabulary).
SANCTIONED_IMPORTERS = {"api/query.py", "services/audit/query_audit.py"}


def test_the_package_has_no_route_and_nothing_else_imports_it():
    importers = set()
    for path in APP.rglob("*.py"):
        if PKG in path.parents:
            continue
        if "query_execution" in path.read_text(encoding="utf-8"):
            importers.add(path.relative_to(APP).as_posix())
    assert importers == SANCTIONED_IMPORTERS, importers
    names = {m.split(".")[-1] for m in _sources_modules()}
    assert not {"fastapi", "starlette"} & {i for s in _sources().values() for i in _imports(s)}
    assert names  # the package exists


def _sources_modules():
    return [p.stem for p in PKG.glob("*.py")]


def _imports(source: str) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    return found


def test_no_sql_is_assembled_from_text_anywhere_in_the_package():
    sql_words = re.compile(r"\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|PRAGMA|ATTACH|TRUNCATE)\b", re.I)
    for path, source in _sources().items():
        tree = ast.parse(source)
        docstrings = {
            id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef)) and n.body and isinstance(n.body[0], ast.Expr)
            and isinstance(n.body[0].value, ast.Constant)
        }
        for node in ast.walk(tree):
            if path.name == "executor.py":  # the module that hands SQL to the driver builds no string at all
                assert not isinstance(node, ast.JoinedStr), "f-strings are not allowed in the executor"
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                read_prefix = node.value in ("SELECT ", "SELECT\n", "SELECT\t", "SELECT(")  # trust.py's accepted shapes
                if id(node) not in docstrings and not read_prefix:
                    assert not sql_words.match(node.value), (path.name, node.value)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                receiver = getattr(node.func.value, "attr", None)
                if not (node.func.attr == "execute" and receiver == "_executor"):  # QueryExecutor.execute, not a DB cursor
                    assert node.func.attr not in {"execute", "executescript", "executemany", "format"}, (path.name, node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "compile", "text", "__import__"}, (path.name, node.func.id)
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
                assert not isinstance(node.left.value, str), f"{path.name}: %-formatting of a string"
        assert "literal_binds" not in source and "literal_execute" not in source


def test_the_only_statement_the_executor_runs_is_the_plans_own_sql():
    source = (PKG / "executor.py").read_text(encoding="utf-8")
    calls = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr == "exec_driver_sql"]
    assert len(calls) == 2  # with and without bound values
    for call in calls:
        first = call.args[0]
        assert isinstance(first, ast.Attribute) and first.attr == "sql" and isinstance(first.value, ast.Name) and first.value.id == "plan"
    assert "sqlalchemy.orm" not in source and "sessionmaker" not in source and "create_engine" not in source
    assert ".commit(" not in source and "begin(" not in source


def test_no_module_of_the_package_can_open_a_writable_engine_or_commit():
    for path, source in _sources().items():
        assert "create_engine" not in source and "get_meta_engine" not in source, path.name
        assert ".commit(" not in source, path.name
        assert ".env" not in source and "os.environ" not in source and "getenv" not in source, path.name


def test_the_planning_package_was_not_weakened_by_this_phase():
    plan_source = (APP / "services" / "sqlanalysis" / "types.py").read_text(encoding="utf-8")
    assert "A MaskingExecutionPlan can only be created by the query masking planner." in plan_source
    assert "_TOKEN = object()" in plan_source


def test_there_is_no_route_for_query_execution_in_the_application():
    from app.main import app

    paths = {getattr(route, "path", "") for route in app.routes}
    assert not any("execute" in p or "playground" in p or "run-query" in p for p in paths), paths
