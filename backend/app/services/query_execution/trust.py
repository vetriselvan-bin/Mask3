"""The trust boundary of query execution (Phase 4B.4): who may run which plan on which connection.

* ``check_plan`` re-verifies a ``MaskingExecutionPlan`` WITHOUT touching its SQL: exact type, the private construction
  token of Phase 4B.3, the SHA-256 fingerprint of ``plan.sql``, the shape of every output transform and a few
  structural properties of the text. It never parses, regenerates or modifies SQL.
* ``PlanIssuer`` is the only way a plan becomes executable. It calls the Phase 4B.3 analyzer for an authenticated
  server-side ``CurrentUser`` and remembers - by object identity, weakly - which plan was issued to whom, for which
  connection and with which fingerprint. The executor asks it to verify every plan, so a plan that was not issued
  through it (even a structurally perfect one), that was issued to somebody else, for another connection, or whose text
  changed afterwards, is refused.
* ``TrustedConnection`` is what a registered connection resolves to (private token); the executor never accepts a URL,
  path, credential, engine or connector from a caller.
"""

from __future__ import annotations

import hashlib
import threading
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import get_target_engine
from app.core.security import CurrentUser
from app.models.meta import DbConnection
from app.schemas.database import DatabaseType
from app.services.database import DatabaseConnector, DatabaseConnectorError, SqlAlchemyConnector
from app.services.database.base import check_identifier_shape
from app.services.database.factory import EngineProvider, connector_for_descriptor
from app.services.masking.engine import MaskingPlan
from app.services.policy.evaluator import KNOWN_ROLES
from app.services.policy.types import Decision
from app.services.sqlanalysis.types import (
    _TOKEN,
    MaskingExecutionPlan,
    OutputTransform,
    ParameterStyle,
    QueryParameters,
)
from app.services.query_execution.errors import ExecutionErrorCode as C
from app.services.query_execution.errors import fail

DIALECTS = {DatabaseType.SQLITE: "sqlite", DatabaseType.POSTGRESQL: "postgres"}
MAX_SQL_LENGTH = 100_000
_STARTS = ("SELECT ", "SELECT\n", "SELECT\t", "SELECT(", "WITH ", "WITH\n", "WITH\t")


# ---------------------------------------------------------------------------------------------------------------
# principal
# ---------------------------------------------------------------------------------------------------------------
def principal_key(principal: Any) -> tuple[int, str, str] | None:
    """``(id, username, role)`` of a genuine, server-built ``CurrentUser`` with a known role, else ``None``.
    Exact type only: a look-alike or subclass is refused."""
    if type(principal) is not CurrentUser:
        return None
    if type(principal.id) is not int or type(principal.username) is not str or type(principal.role) is not str:
        return None
    if principal.username.strip() == "" or principal.role not in KNOWN_ROLES:
        return None
    return (principal.id, principal.username, principal.role)


# ---------------------------------------------------------------------------------------------------------------
# plan structure and integrity
# ---------------------------------------------------------------------------------------------------------------
def fingerprint_of(sql: str) -> str:
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def outputs_signature(plan: MaskingExecutionPlan) -> tuple:
    """What must not change between issue and execution: per output its position, decision and plan object."""
    return tuple((o.position, o.decision, id(o.plan) if o.plan is not None else None) for o in plan.outputs)


def check_plan(plan: Any, *, max_columns: int) -> C | None:
    """``None`` when ``plan`` is a structurally sound, untampered Phase 4B.3 plan; else the error category.
    The SQL is only inspected for shape (single statement, starts with SELECT / WITH) - never parsed or changed."""
    if type(plan) is not MaskingExecutionPlan:
        return C.QUERY_PLAN_INVALID
    try:
        if plan._token is not _TOKEN:
            return C.QUERY_PLAN_INTEGRITY_FAILED
        sql = plan.sql
        if type(sql) is not str or type(plan.fingerprint) is not str or not sql:
            return C.QUERY_PLAN_INVALID
        if fingerprint_of(sql) != plan.fingerprint:
            return C.QUERY_PLAN_INTEGRITY_FAILED
        if len(sql) > MAX_SQL_LENGTH or "\x00" in sql or ";" in sql:  # one statement; a ';' (even in a literal) is refused
            return C.QUERY_PLAN_INVALID
        if not sql.lstrip().upper().startswith(_STARTS):
            return C.QUERY_PLAN_INVALID
        if plan.dialect not in ("sqlite", "postgres") or type(plan.connection_name) is not str or not plan.connection_name:
            return C.QUERY_PLAN_INVALID
        params = plan.parameters
        if type(params) is not QueryParameters or type(params.style) is not ParameterStyle:
            return C.QUERY_PLAN_INVALID
        outputs = plan.outputs
        if type(outputs) is not tuple or not outputs or len(outputs) > max_columns:
            return C.QUERY_PLAN_INVALID
        for index, out in enumerate(outputs):
            if type(out) is not OutputTransform or out.position != index or type(out.name) is not str:
                return C.QUERY_PLAN_INVALID
            if out.decision is Decision.ALLOW:
                if out.plan is not None:
                    return C.QUERY_PLAN_INVALID
            elif out.decision is Decision.MASK:
                if type(out.plan) is not MaskingPlan:
                    return C.QUERY_PLAN_INVALID
                if out.escalated and out.plan.strategy != "FULL_MASK":
                    return C.QUERY_PLAN_INVALID
            else:  # DENY (or anything else) can never be part of an executable plan
                return C.QUERY_PLAN_INVALID
    except Exception:  # noqa: BLE001 - a hostile / malformed object: refuse
        return C.QUERY_PLAN_INVALID
    return None


# ---------------------------------------------------------------------------------------------------------------
# issuing
# ---------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class _Issued:
    ref: Any
    principal: tuple[int, str, str]
    connection_name: str
    fingerprint: str
    signature: tuple


class PlanIssuer:
    """Creates executable plans (through the Phase 4B.3 analyzer) and later vouches for them.

    ``analyzer`` is a ``SqlMaskingAnalyzer`` (anything with ``plan(sql, catalog, principal, risk=...)``)."""

    def __init__(self, analyzer: Any, *, max_columns: int = 500) -> None:
        self._analyzer = analyzer
        self._max_columns = max_columns
        self._issued: dict[int, _Issued] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "PlanIssuer()"

    def issue(self, sql: object, catalog: Any, principal: Any, *, risk: Any) -> MaskingExecutionPlan:
        """The plan for ``sql`` as ``principal``. Analysis / policy refusals propagate as ``QueryAnalysisError``."""
        key = principal_key(principal)
        if key is None:
            raise fail(C.QUERY_EXECUTION_DENIED)
        plan = self._analyzer.plan(sql, catalog, principal, risk=risk)
        problem = check_plan(plan, max_columns=self._max_columns)
        if problem is not None:
            raise fail(problem)
        if plan.connection_name != getattr(catalog, "connection_name", None):
            raise fail(C.QUERY_EXECUTION_DENIED)
        record = _Issued(
            weakref.ref(plan, self._forget(id(plan))), key, plan.connection_name, plan.fingerprint, outputs_signature(plan)
        )
        with self._lock:
            self._issued[id(plan)] = record
        return plan

    def _forget(self, plan_id: int) -> Callable[[Any], None]:
        def callback(_ref: Any) -> None:
            with self._lock:
                record = self._issued.get(plan_id)
                if record is not None and record.ref is _ref:
                    del self._issued[plan_id]

        return callback

    def verify(self, plan: Any, principal: Any, connection_name: str) -> C | None:
        """``None`` when ``plan`` was issued here to exactly ``principal`` for ``connection_name`` and is unchanged."""
        key = principal_key(principal)
        if key is None:
            return C.QUERY_EXECUTION_DENIED
        with self._lock:
            record = self._issued.get(id(plan))
        if record is None or record.ref() is not plan:
            return C.QUERY_PLAN_INTEGRITY_FAILED  # not issued by this issuer (or a recycled object id)
        problem = check_plan(plan, max_columns=self._max_columns)
        if problem is not None:
            return problem
        if fingerprint_of(plan.sql) != record.fingerprint or outputs_signature(plan) != record.signature:
            return C.QUERY_PLAN_INTEGRITY_FAILED
        if record.principal != key or record.connection_name != connection_name or plan.connection_name != connection_name:
            return C.QUERY_EXECUTION_DENIED
        return None


# ---------------------------------------------------------------------------------------------------------------
# trusted connection
# ---------------------------------------------------------------------------------------------------------------
_CONNECTION_TOKEN = object()


@dataclass(frozen=True)
class TrustedConnection:
    """A registered, active connection. Only :class:`RegisteredConnectionResolver` creates one."""

    name: str
    dialect: str
    connector: DatabaseConnector = field(repr=False)
    _token: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _CONNECTION_TOKEN:
            raise TypeError("A TrustedConnection can only be created by the connection resolver.")

    def __repr__(self) -> str:
        return f"TrustedConnection(name={self.name!r}, dialect={self.dialect})"


def is_trusted(connection: Any) -> bool:
    return (
        type(connection) is TrustedConnection
        and connection._token is _CONNECTION_TOKEN
        and isinstance(connection.connector, SqlAlchemyConnector)
        and DIALECTS.get(connection.connector.database_type) == connection.dialect
    )


class RegisteredConnectionResolver:
    """``connection name -> TrustedConnection`` through the registered ``db_connections`` descriptors and the existing
    connector factory (which verifies the descriptor against the configured target, refuses inactive connections and
    builds the read-only SQLite / ``maskx_reader`` PostgreSQL connectors). Credentials never pass through here."""

    def __init__(
        self,
        session_factory: Callable[[], Session],
        settings: Settings | None = None,
        engine_provider: EngineProvider = get_target_engine,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._engine_provider = engine_provider

    def __repr__(self) -> str:
        return "RegisteredConnectionResolver()"

    def resolve(self, connection_name: object) -> TrustedConnection:
        connection: TrustedConnection | None = None
        try:
            check_identifier_shape(connection_name, "connection name")
            session = self._session_factory()
            try:
                descriptor = session.scalar(
                    select(DbConnection).where(DbConnection.name.collate("NOCASE") == connection_name)
                )
                if descriptor is not None and descriptor.is_active:
                    connector = connector_for_descriptor(descriptor, self._settings, self._engine_provider)
                    dialect = DIALECTS.get(connector.database_type)
                    if dialect is not None and isinstance(connector, SqlAlchemyConnector):
                        connection = TrustedConnection(descriptor.name, dialect, connector, _CONNECTION_TOKEN)
            finally:
                try:
                    session.rollback()
                finally:
                    session.close()
        except Exception:  # noqa: BLE001 - descriptor / driver text is never forwarded
            connection = None
        if connection is None:
            raise fail(C.QUERY_CONNECTION_UNAVAILABLE)
        return connection
