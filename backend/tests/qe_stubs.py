"""Fault-injection stubs for the Phase 4B.4 tests: a fake driver connection / result, a stub connector and builders of
genuine (token-issued) but hand-made execution plans. No database is touched by anything in here."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

from app.core.security import CurrentUser
from app.schemas.database import DatabaseType
from app.services.database.base import SqlAlchemyConnector
from app.services.masking import MaskingEngine, StaticHmacKeyProvider
from app.services.policy.types import Decision
from app.services.query_execution import ExecutionLimits, PlanIssuer, QueryExecutor, ResultMasker
from app.services.query_execution.trust import _CONNECTION_TOKEN, TrustedConnection
from app.services.sqlanalysis.types import (
    _TOKEN,
    MaskingExecutionPlan,
    OutputKind,
    OutputTransform,
    ParameterStyle,
    QueryParameters,
)

SECRET = "SENTINEL-HMAC-synthetic-secret-0123456789-abcdef"
DRIVER_TEXT = "SENTINEL_DRIVER_TEXT password=hunter2 host=db.internal"
ENGINE = MaskingEngine(StaticHmacKeyProvider(SECRET))
USER = CurrentUser(id=1, username="synthetic_user", role="Support")
OTHER_USER = CurrentUser(id=2, username="someone_else", role="Support")


class FakeResult:
    def __init__(self, rows, columns=None, *, fail_after=None, returns_rows=True, error=None, on_fetch=None):
        self._rows = list(rows)
        self._columns = columns if columns is not None else (len(rows[0]) if rows else 1)
        self._fail_after = fail_after
        self._error = error or RuntimeError(DRIVER_TEXT)
        self._on_fetch = on_fetch
        self.returns_rows = returns_rows
        self.fetched = 0
        self.closed = False

    def keys(self):
        return [f"c{i}" for i in range(self._columns)]

    def fetchmany(self, size):
        if self._on_fetch is not None:
            self._on_fetch(self.fetched)
        if self._fail_after is not None and self.fetched >= self._fail_after:
            raise self._error
        batch, self._rows = self._rows[:size], self._rows[size:]
        self.fetched += len(batch)
        return batch

    def close(self):
        self.closed = True


class FakeConn:
    def __init__(self, result: FakeResult | None = None, *, execute_error: Exception | None = None):
        self.result = result
        self.execute_error = execute_error
        self.calls: list[tuple[str, Any, Any]] = []
        self.rolled_back = 0
        self.closed = False

    def exec_driver_sql(self, sql, parameters=None, execution_options=None):
        self.calls.append((sql, parameters, execution_options))
        if self.execute_error is not None:
            raise self.execute_error
        return self.result

    def rollback(self):
        self.rolled_back += 1

    def close(self):
        self.closed = True


class StubConnector(SqlAlchemyConnector):
    """A connector whose 'verified read-only connection' is whatever the test provides."""

    def __init__(self, conn: FakeConn | None, database_type=DatabaseType.SQLITE, *, open_error: Exception | None = None):
        self._engine = None
        self._database_name = "stub"
        self._type_overrides = {}
        self.database_type = database_type
        self.conn = conn
        self.open_error = open_error
        self.opened = 0
        self.timeouts: list[float] = []

    @property
    def default_schema(self) -> str:
        return "main"

    def test_connection(self):  # pragma: no cover
        raise NotImplementedError

    def _effective_schema(self, insp, schema):  # pragma: no cover
        return "main"

    def _open_read_only(self, timeout_seconds):
        self.opened += 1
        self.timeouts.append(timeout_seconds)
        if self.open_error is not None:
            raise self.open_error
        return self.conn


def trusted(connector: SqlAlchemyConnector, name="synthetic_conn", dialect="sqlite") -> TrustedConnection:
    return TrustedConnection(name, dialect, connector, _CONNECTION_TOKEN)


def make_plan(
    outputs=("raw",),
    *,
    sql="SELECT c0 FROM t",
    dialect="sqlite",
    parameters: QueryParameters | None = None,
    connection="synthetic_conn",
    engine: MaskingEngine = ENGINE,
) -> MaskingExecutionPlan:
    """``outputs``: ``"raw"`` or a strategy name (``"FULL_MASK"``, ...) or ``("derived", "FULL_MASK")``."""
    built = []
    for i, spec in enumerate(outputs):
        if spec == "raw":
            built.append(OutputTransform(i, f"c{i}", OutputKind.DIRECT, Decision.ALLOW, None))
        elif isinstance(spec, tuple):
            built.append(OutputTransform(i, f"c{i}", OutputKind.DERIVED, Decision.MASK, engine.plan(spec[1]), escalated=True))
        else:
            built.append(OutputTransform(i, f"c{i}", OutputKind.DIRECT, Decision.MASK, engine.plan(spec)))
    return MaskingExecutionPlan(
        connection, dialect, sql, hashlib.sha256(sql.encode()).hexdigest(), parameters or QueryParameters(),
        tuple(built), (), _TOKEN,
    )


class _Analyzer:
    def __init__(self, plan):
        self._plan = plan

    def plan(self, sql, catalog, principal, *, risk):
        return self._plan


def issue(plan: MaskingExecutionPlan, principal=USER, *, max_columns=500) -> PlanIssuer:
    """An issuer that has genuinely issued ``plan`` to ``principal``."""
    issuer = PlanIssuer(_Analyzer(plan), max_columns=max_columns)
    issuer.issue("ignored", SimpleNamespace(connection_name=plan.connection_name), principal, risk=None)
    return issuer


def rig(
    plan: MaskingExecutionPlan | None = None,
    conn: FakeConn | None = None,
    *,
    limits: ExecutionLimits | None = None,
    dialect="sqlite",
    clock=None,
    **connector_kwargs,
):
    """``(executor, plan, trusted_connection, connector, conn)`` for one stubbed execution."""
    plan = plan or make_plan(dialect=dialect)
    conn = conn or FakeConn(FakeResult([("x",)]))
    kind = DatabaseType.SQLITE if dialect == "sqlite" else DatabaseType.POSTGRESQL
    connector = StubConnector(conn, kind, **connector_kwargs)
    kwargs = {"limits": limits}
    if clock is not None:
        kwargs["clock"] = clock
    executor = QueryExecutor(issue(plan), **kwargs)
    return executor, plan, trusted(connector, plan.connection_name, dialect), connector, conn


def masker(limits: ExecutionLimits | None = None) -> ResultMasker:
    return ResultMasker(limits)


NAMED = lambda *names: QueryParameters(ParameterStyle.NAMED, tuple(sorted(names)), 0)  # noqa: E731
POSITIONAL = lambda n: QueryParameters(ParameterStyle.POSITIONAL, (), n)  # noqa: E731
