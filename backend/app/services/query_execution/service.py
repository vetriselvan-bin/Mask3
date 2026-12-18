"""Orchestration of the trusted flow (Phase 4B.4)::

    authenticated server-side CurrentUser
      -> registered, active connection          (RegisteredConnectionResolver -> TrustedConnection)
      -> SQL analysis + policy decisions        (Phase 4B.3 SqlMaskingAnalyzer via PlanIssuer -> MaskingExecutionPlan)
      -> verified read-only execution           (QueryExecutor -> RawResultSet, bounded)
      -> positional result transformation       (ResultMasker -> QueryResult)

INTERNAL and dependency-injected: no route, no global state, no background work, no cache. Whatever fails, the caller
gets a fixed error (a Phase 4B.3 ``QueryAnalysisError`` for refusals of the analysis / policy step, a
``QueryExecutionError`` otherwise) and never a row.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import get_target_engine
from app.services.database.factory import EngineProvider
from app.services.masking.engine import MaskingEngine
from app.services.masking.policy_integration import PolicyMaskingService
from app.services.query_execution.errors import ExecutionErrorCode as C
from app.services.query_execution.errors import QueryExecutionError, fail
from app.services.query_execution.executor import QueryExecutor, new_execution_id
from app.services.query_execution.result_masker import ResultMasker
from app.services.query_execution.trust import (
    PlanIssuer,
    RegisteredConnectionResolver,
    TrustedConnection,
    principal_key,
)
from app.services.query_execution.types import ExecutionLimits, QueryResult
from app.services.sqlanalysis import QueryAnalysisError, QueryMaskingPlanner, SqlMaskingAnalyzer
from app.services.sqlanalysis.catalog import SchemaCatalog
from app.services.sqlanalysis.metadata import ConnectorCatalog

logger = logging.getLogger("maskx.query_execution")

CatalogFactory = Callable[[TrustedConnection], SchemaCatalog]


class QueryExecutionService:
    __slots__ = ("_resolver", "_issuer", "_executor", "_masker", "_catalog_factory", "_clock")

    def __init__(
        self,
        resolver: RegisteredConnectionResolver,
        issuer: PlanIssuer,
        executor: QueryExecutor,
        masker: ResultMasker,
        catalog_factory: CatalogFactory,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        for name, value in (("_resolver", resolver), ("_issuer", issuer), ("_executor", executor),
                            ("_masker", masker), ("_catalog_factory", catalog_factory), ("_clock", clock)):
            object.__setattr__(self, name, value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("QueryExecutionService is immutable")

    def __repr__(self) -> str:
        return "QueryExecutionService()"

    def run(
        self, principal: Any, connection_name: str, sql: str, parameters: Any = None, *, risk: Any
    ) -> QueryResult:
        """Analyse, execute and mask ``sql`` for ``principal`` on the registered connection ``connection_name``.

        ``principal`` must be the server-built ``CurrentUser`` and ``risk`` the server-made ``Restriction``; ``sql`` and
        ``parameters`` are the only client-controlled inputs, and parameter VALUES never reach the SQL text."""
        eid = new_execution_id()
        started = self._clock()
        failure: QueryExecutionError | QueryAnalysisError | None = None
        result: QueryResult | None = None
        name: str | None = None
        try:
            if principal_key(principal) is None:
                raise fail(C.QUERY_EXECUTION_DENIED, eid)
            trusted = self._resolver.resolve(connection_name)
            name = trusted.name
            try:
                catalog = self._catalog_factory(trusted)
            except Exception:  # noqa: BLE001
                raise fail(C.QUERY_CONNECTION_UNAVAILABLE, eid) from None
            plan = self._issuer.issue(sql, catalog, principal, risk=risk)  # QueryAnalysisError: parse / lineage / policy
            raw = self._executor.execute(
                plan, principal=principal, connection=trusted, parameters=parameters, execution_id=eid
            )
            result = self._masker.mask(
                plan, raw, connection_name=trusted.name, execution_id=eid,
                duration_ms=lambda: int((self._clock() - started) * 1000),
            )
        except QueryExecutionError as e:
            failure = e if e.execution_id else fail(e.error_code, eid)
        except QueryAnalysisError as e:  # already fixed and sanitised (Phase 4B.3)
            failure = e
        except Exception:  # noqa: BLE001 - nothing else may leave this layer
            failure = fail(C.QUERY_EXECUTION_FAILED, eid)
        if failure is not None or result is None:
            code = failure.error_code.value if failure is not None else C.QUERY_EXECUTION_FAILED.value
            logger.warning(
                "Query refused: code=%s connection=%s execution_id=%s duration_ms=%d",
                code, name, eid, int((self._clock() - started) * 1000),
            )
            raise failure if failure is not None else fail(C.QUERY_EXECUTION_FAILED, eid)
        logger.info(
            "Query executed: connection=%s execution_id=%s rows=%d columns=%d masked=%d duration_ms=%d",
            result.connection_name, eid, result.row_count, result.column_count, result.masked_count, result.duration_ms,
        )
        return result


def build_query_execution_service(
    meta_session_factory: Callable[[], Session],
    policy_service: PolicyMaskingService,
    masking_engine: MaskingEngine,
    *,
    settings: Settings | None = None,
    engine_provider: EngineProvider = get_target_engine,
    limits: ExecutionLimits | None = None,
    allow_masked_predicates: bool = False,
) -> QueryExecutionService:
    """Wire the whole chain from the existing building blocks (metadata session factory, the Phase 4B.2 policy service
    and the Phase 4B.1 engine). Nothing here opens a connection."""
    limits = limits or ExecutionLimits()
    analyzer = SqlMaskingAnalyzer(
        QueryMaskingPlanner(policy_service, masking_engine, allow_masked_predicates=allow_masked_predicates)
    )
    issuer = PlanIssuer(analyzer, max_columns=limits.max_columns)
    return QueryExecutionService(
        RegisteredConnectionResolver(meta_session_factory, settings, engine_provider),
        issuer,
        QueryExecutor(issuer, limits=limits),
        ResultMasker(limits),
        lambda trusted: ConnectorCatalog(trusted.connector, meta_session_factory, trusted.name),
    )
