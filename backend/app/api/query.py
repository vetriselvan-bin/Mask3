"""SQL Playground API (Phase 4B.5): ``POST /api/query/execute``.

This module is a thin, authenticated adapter. It NEVER runs SQL, never uses SQLAlchemy for user SQL and never masks
anything itself - it hands the server-authenticated user, a registered connection name, the SQL text, the bound
parameters and a server-made risk ``Restriction`` to the Phase 4B.4 ``QueryExecutionService`` and returns only the
processed ``QueryResult``. Pipeline (every failure ends in a fixed error and NO rows)::

    Bearer JWT -> user + role re-read from the metadata DB (existing dependency)
      -> body read with a hard size cap, strict model (unknown fields refused)
      -> per-user / global concurrency slot
      -> registered ACTIVE connection (unknown and inactive are indistinguishable: 404)
      -> ADAPTIVE RISK ENFORCEMENT (Phase 4C.3): the caller's CURRENT risk assessment is computed from the persisted
         risk events on every execution; HIGH is refused here, before any target database is touched (audited as
         HIGH_RISK_BLOCKED); MEDIUM adds a FULL_MASK floor; no/invalid assessment = refused (fail closed)
      -> server-made risk floor (RiskRestrictionProvider; unavailable = DENY), combined with the adaptive floor (the tighter wins)
      -> QueryExecutionService.run  (4B.3 analysis + 4B.2 policy + 4B.4 read-only execution + result masking)
      -> response validation -> append-only audit row -> risk events (Phase 4C.1, best effort) -> response

If the audit row cannot be written the result is discarded and a sanitised error carrying the execution id is returned.
There is no Admin bypass: every role goes through the same policy / masking pipeline.

Not provided (documented limitations): no rate limiter (there is no shared store to make one reliable; only the
process-local concurrency bound below), no history endpoint, no export.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterator

from fastapi import APIRouter, Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import require_roles
from app.core.config import Settings, get_settings
from app.core.database import get_meta_engine
from app.core.errors import MaskxError, error_response
from app.core.security import CurrentUser
from app.schemas.query import QueryExecuteRequest, QueryExecuteResponse
from app.services.audit import AuditWriteError, QueryAuditEvent, QueryAuditWriter
from app.services.masking import MaskingEngine
from app.services.masking.keys import SettingsHmacKeyProvider
from app.services.masking.policy_integration import PolicyMaskingService
from app.services.metadata.registry import active_connection_name
from app.services.policy.restrict import Restriction
from app.services.policy.types import Decision
from app.services.query_execution import (
    ExecutionErrorCode,
    ExecutionLimits,
    QueryExecutionError,
    QueryExecutionService,
    build_query_execution_service,
)
from app.services.query_execution.executor import new_execution_id
from app.services.risk.collector import QueryLifecycleFacts, RiskEventCollector
from app.services.risk.enforcement import (
    AssessmentFailure,
    EnforcementAction,
    RiskEnforcementError,
    RiskEnforcer,
    combine_floors,
    service_assessor,
)
from app.services.risk.event_store import RiskEventWriter
from app.services.risk.policy_provider import SessionFactoryRiskPolicyProvider
from app.services.risk.provider import ConfiguredFloorProvider, RiskRestrictionProvider
from app.services.sqlanalysis import DeniedReason, QueryAnalysisError, QueryDeniedError, QueryErrorCode

logger = logging.getLogger("maskx.query_api")

router = APIRouter(prefix="/query", tags=["query"])

QUERY_ROLES = ("Admin", "Support", "Analyst")  # the existing roles; none of them can bypass masking
_query_user = require_roles(*QUERY_ROLES)

# HTTP status of each fixed code. Anything not listed uses the status the service itself declares for it.
_STATUS_OVERRIDES = {
    ExecutionErrorCode.QUERY_PARAMETER_INVALID.value: 422,  # invalid parameters are an input problem
    ExecutionErrorCode.QUERY_PLAN_INTEGRITY_FAILED.value: 500,  # never caused by the client
}
RISK_UNAVAILABLE_REASON = "RISK_UNAVAILABLE"
HIGH_RISK_BLOCKED = "HIGH_RISK_BLOCKED"
RISK_ASSESSMENT_UNAVAILABLE = "RISK_ASSESSMENT_UNAVAILABLE"
RISK_ASSESSMENT_INVALID = "RISK_ASSESSMENT_INVALID"


# ---------------------------------------------------------------------------------------------------------------
# errors owned by this layer (fixed code + fixed message)
# ---------------------------------------------------------------------------------------------------------------
class QueryBusyError(MaskxError):
    status_code = 429
    code = "query_busy"

    def __init__(self) -> None:
        super().__init__("Too many queries are running. Please try again shortly.")


class RequestTooLargeError(MaskxError):
    status_code = 413
    code = "request_too_large"

    def __init__(self) -> None:
        super().__init__("The request is too large.")


class QueryUnavailableError(MaskxError):
    status_code = 503
    code = "query_unavailable"

    def __init__(self) -> None:
        super().__init__("Query execution is temporarily unavailable.")


# ---------------------------------------------------------------------------------------------------------------
# concurrency bound (process-local: it protects THIS worker; it is not a distributed limit and not a rate limit)
# ---------------------------------------------------------------------------------------------------------------
class QueryConcurrencyLimiter:
    def __init__(self, per_user: int, total: int) -> None:
        self.per_user, self.total = per_user, total
        self._lock = threading.Lock()
        self._by_user: dict[int, int] = defaultdict(int)
        self._in_flight = 0

    @contextmanager
    def slot(self, user_id: int) -> Iterator[None]:
        with self._lock:
            if self._in_flight >= self.total or self._by_user[user_id] >= self.per_user:
                raise QueryBusyError()
            self._in_flight += 1
            self._by_user[user_id] += 1
        try:
            yield
        finally:
            with self._lock:
                self._in_flight -= 1
                self._by_user[user_id] -= 1
                if self._by_user[user_id] <= 0:
                    del self._by_user[user_id]

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight


_limiter_lock = threading.Lock()
_limiter: QueryConcurrencyLimiter | None = None


def get_query_limiter(settings: Settings = Depends(get_settings)) -> QueryConcurrencyLimiter:
    global _limiter
    with _limiter_lock:
        wanted = (settings.query_max_concurrent_per_user, settings.query_max_concurrent_total)
        if _limiter is None or (_limiter.per_user, _limiter.total) != wanted:
            _limiter = QueryConcurrencyLimiter(*wanted)
        return _limiter


def reset_query_limiter() -> None:
    global _limiter
    with _limiter_lock:
        _limiter = None


# ---------------------------------------------------------------------------------------------------------------
# runtime wiring (a seam for tests; production builds everything from trusted configuration)
# ---------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class QueryRuntime:
    service: QueryExecutionService
    auditor: QueryAuditWriter
    risk: RiskRestrictionProvider
    session_factory: Callable[[], Session]
    collector: RiskEventCollector | None = None  # Phase 4C.1 risk events (best effort; never affects the response)
    enforcer: RiskEnforcer | None = None  # Phase 4C.3 adaptive enforcement; None = no assessment = queries are refused


def get_query_runtime(settings: Settings = Depends(get_settings)) -> QueryRuntime:
    """One runtime (and therefore one ``PlanIssuer``) per request: plans are never shared across users or requests."""
    try:
        factory = sessionmaker(bind=get_meta_engine(), autoflush=False, expire_on_commit=False)
        engine = MaskingEngine(SettingsHmacKeyProvider(settings))
        limits = ExecutionLimits(max_rows=settings.query_max_rows, timeout_seconds=settings.query_timeout_seconds)
        service = build_query_execution_service(
            factory, PolicyMaskingService(factory, engine), engine, settings=settings, limits=limits
        )
        collector = RiskEventCollector(
            RiskEventWriter(factory), settings.risk_bulk_row_threshold, settings.risk_events_enabled
        )
        enforcer = RiskEnforcer(service_assessor(factory), SessionFactoryRiskPolicyProvider(factory))
        return QueryRuntime(
            service, QueryAuditWriter(factory), ConfiguredFloorProvider(settings), factory, collector, enforcer
        )
    except Exception as exc:  # noqa: BLE001 - the type name only; configuration text could be sensitive
        logger.error("Query runtime could not be built: %s", type(exc).__name__)
        raise QueryUnavailableError() from None


# ---------------------------------------------------------------------------------------------------------------
# request reading
# ---------------------------------------------------------------------------------------------------------------
def _reject_constant(_name: str) -> Any:
    raise ValueError("NaN / Infinity are not valid JSON")


def _invalid(msg: str, loc: tuple = ("body",), kind: str = "value_error") -> RequestValidationError:
    return RequestValidationError([{"loc": loc, "msg": msg, "type": kind}])


async def read_query_request(
    request: Request,
    _user: CurrentUser = Depends(_query_user),  # authenticate + authorise BEFORE a single body byte is read
    settings: Settings = Depends(get_settings),
) -> QueryExecuteRequest:
    limit = settings.query_max_body_bytes
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise RequestTooLargeError()
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise RequestTooLargeError()
        chunks.append(chunk)
    try:
        document = json.loads(b"".join(chunks).decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):  # includes UnicodeDecodeError and json.JSONDecodeError
        raise _invalid("The request body is not valid JSON.", kind="json_invalid") from None
    if type(document) is not dict:
        raise _invalid("The request body must be a JSON object.", kind="model_type")
    try:
        return QueryExecuteRequest.model_validate(document)
    except ValidationError as exc:
        errors = [{"loc": tuple(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "value_error")}
                  for e in exc.errors()]
        raise RequestValidationError(errors) from None


# ---------------------------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------------------------
def _fail(
    request: Request, status: int, code: str, message: str, execution_id: str | None
) -> JSONResponse:
    details = {"execution_id": execution_id} if execution_id else None
    return error_response(request, status, code, message, details)


def _risk_floor(runtime: QueryRuntime, user: CurrentUser, connection: str) -> Restriction:
    """The server-made floor. Unavailable, invalid or unexpected means DENY (the existing fail-closed behaviour)."""
    try:
        floor = runtime.risk.restriction_for(user, connection)
        if type(floor) is Restriction:
            return floor
    except Exception:  # noqa: BLE001
        pass
    return Restriction(Decision.DENY, reason_code=RISK_UNAVAILABLE_REASON)


def _enforcement(runtime: QueryRuntime, user: CurrentUser):
    """``(decision, None)`` or ``(None, failure kind)``. No enforcer, an assessor error or an untrustworthy assessment
    all mean "refuse": a query never runs without a valid assessment of the authenticated caller."""
    enforcer = runtime.enforcer
    if enforcer is None:
        return None, AssessmentFailure.UNAVAILABLE
    try:
        return enforcer.decide(user), None
    except RiskEnforcementError as exc:
        return None, exc.kind
    except Exception:  # noqa: BLE001
        return None, AssessmentFailure.INVALID


def _floor_fields(floor: Restriction) -> tuple[str | None, str | None]:
    decision = floor.decision.value if isinstance(floor.decision, Decision) else None
    code = floor.reason_code if isinstance(floor.reason_code, str) else None
    return decision, code


def _record(
    runtime: QueryRuntime, request: Request, user: CurrentUser, started: float, execution_id: str, **fields: Any
) -> bool:
    """Write the audit row; ``False`` when it could not be persisted (already reported operationally)."""
    event = QueryAuditEvent(
        execution_id=execution_id,
        actor=user,
        duration_ms=max(0, int((time.perf_counter() - started) * 1000)),
        request_id=getattr(request.state, "request_id", None),
        **fields,
    )
    try:
        runtime.auditor.record(event)
    except AuditWriteError:
        return False
    except Exception:  # noqa: BLE001 - a misbehaving auditor is still an audit failure
        logger.error("AUDIT PERSISTENCE FAILED: execution_id=%s (unexpected auditor error)", execution_id)
        return False
    return True


def _collect_risk_events(runtime: QueryRuntime, make_facts: Callable[[], QueryLifecycleFacts]) -> None:
    """Record risk events AFTER the audit row exists. Best effort: nothing in here may change the response, delay a
    refusal into an error, or raise; the facts are plain counters taken from objects the pipeline itself produced."""
    collector = runtime.collector
    if collector is None:
        return
    try:
        collector.record_query(make_facts())
    except Exception:  # noqa: BLE001 - never let event collection touch the request outcome
        logger.error("Risk event collection failed unexpectedly")


# ---------------------------------------------------------------------------------------------------------------
# the endpoint
# ---------------------------------------------------------------------------------------------------------------
@router.post("/execute", response_model=QueryExecuteResponse, responses={"default": {"description": "Error envelope"}})
def execute_query(
    request: Request,
    user: CurrentUser = Depends(_query_user),
    payload: QueryExecuteRequest = Depends(read_query_request),
    runtime: QueryRuntime = Depends(get_query_runtime),
    limiter: QueryConcurrencyLimiter = Depends(get_query_limiter),
) -> Any:
    """Execute one read-only SELECT through the masking pipeline. The client chooses ONLY the connection, the SQL text
    and the bound parameters; identity, role, policy, risk and limits are decided on the server."""
    started = time.perf_counter()
    with limiter.slot(user.id):
        return _execute(request, user, payload, runtime, started)


def _execute(
    request: Request, user: CurrentUser, payload: QueryExecuteRequest, runtime: QueryRuntime, started: float
) -> Any:
    rid = getattr(request.state, "request_id", None)

    # 1. registered, active connection (unknown and inactive are the same answer)
    eid = new_execution_id()
    try:
        connection = active_connection_name(runtime.session_factory, payload.connection_name)
        lookup_failed = False
    except Exception:  # noqa: BLE001
        connection, lookup_failed = None, True
    if connection is None:
        code = ExecutionErrorCode.QUERY_CONNECTION_UNAVAILABLE.value if lookup_failed else "CONNECTION_NOT_FOUND"
        _record(runtime, request, user, started, eid, success=False, error_code=code)
        if lookup_failed:
            return _fail(request, 503, "query_connection_unavailable", "The database connection is not available.", eid)
        return _fail(request, 404, "connection_not_found", "The connection was not found.", eid)

    # 1b. never run a query whose audit row could not be written (e.g. the metadata schema was not upgraded)
    try:
        runtime.auditor.check_available()
    except Exception:  # noqa: BLE001
        return _fail(request, 503, "audit_store_unavailable",
                     "Query auditing is not available, so queries cannot be run right now.", None)

    # 1c. adaptive risk enforcement (Phase 4C.3): BEFORE the target database is touched, on the authenticated user only
    enforcement, assessment_failure = _enforcement(runtime, user)
    if enforcement is None:
        code = RISK_ASSESSMENT_INVALID if assessment_failure is AssessmentFailure.INVALID else RISK_ASSESSMENT_UNAVAILABLE
        _record(runtime, request, user, started, eid, connection_name=connection, success=False, error_code=code,
                risk_floor="DENY", risk_reason_code=RISK_UNAVAILABLE_REASON)
        logger.warning("Risk enforcement failed closed: request_id=%s user_id=%s execution_id=%s code=%s action=REFUSED "
                       "executed=false", rid, user.id, eid, code)
        if assessment_failure is AssessmentFailure.INVALID:
            return _fail(request, 503, "risk_assessment_invalid",
                         "The risk assessment could not be validated, so the query was not run.", eid)
        return _fail(request, 503, "risk_assessment_unavailable",
                     "Risk assessment is temporarily unavailable, so the query was not run.", eid)
    logger.info(
        "Risk enforcement: request_id=%s user_id=%s execution_id=%s level=%s score=%d policy_version=%s action=%s "
        "executed=%s", rid, user.id, eid, enforcement.level.value, enforcement.score, enforcement.policy_version,
        enforcement.action.value, "false" if enforcement.blocked else "pending",
    )
    if enforcement.blocked:
        _record(runtime, request, user, started, eid, connection_name=connection, success=False,
                error_code=HIGH_RISK_BLOCKED, risk_floor="DENY", risk_reason_code=enforcement.reason_code)
        return _fail(
            request, 403, "high_risk_blocked",
            "Queries are temporarily blocked for this account because of recent activity. The query was not run.", eid,
        )

    # 2. the server-made risk floor (operator configuration) tightened by the adaptive floor; the tighter one wins
    floor = combine_floors(
        _risk_floor(runtime, user, connection), enforcement.floor,
        label_with_adaptive=enforcement.action is EnforcementAction.FULL_MASK_FLOOR,
    )
    floor_decision, floor_reason = _floor_fields(floor)

    def audit(execution_id: str, **fields: Any) -> bool:
        return _record(
            runtime, request, user, started, execution_id, connection_name=connection,
            risk_floor=floor_decision, risk_reason_code=floor_reason, **fields,
        )

    # 3. the existing, already-hardened pipeline
    failure: QueryAnalysisError | QueryExecutionError | None = None
    result = None
    try:
        result = runtime.service.run(user, connection, payload.sql, payload.parameters, risk=floor)
    except (QueryAnalysisError, QueryExecutionError) as exc:
        failure = exc
    except Exception:  # noqa: BLE001 - nothing else may leave this layer
        failure = QueryExecutionError(ExecutionErrorCode.QUERY_EXECUTION_FAILED, eid)
    if failure is not None:
        execution_id = getattr(failure, "execution_id", None) or eid
        code = failure.error_code.value
        denial_saved = audit(execution_id, success=False, error_code=code)  # a failed audit write is logged; the refusal stands
        if denial_saved and isinstance(failure, QueryDeniedError) and failure.error_code is QueryErrorCode.SQL_POLICY_DENIED:
            _collect_risk_events(runtime, lambda: QueryLifecycleFacts(
                actor=user, connection_name=connection, execution_id=execution_id, success=False, error_code=code,
                denied_count=len(failure.denied),
                policy_denied_count=sum(d.reason is DeniedReason.POLICY_DENY for d in failure.denied),
                predicate_denied_count=sum(d.reason is DeniedReason.PREDICATE_NOT_ALLOWED for d in failure.denied),
            ))
        status = _STATUS_OVERRIDES.get(code, failure.status_code)
        logger.info("Query refused: request_id=%s user_id=%s connection=%s execution_id=%s code=%s",
                    rid, user.id, connection, execution_id, code)
        return _fail(request, status, failure.code, failure.message, execution_id)

    # 4. validate and render the processed result; any problem discards it
    execution_id = result.execution_id
    try:
        body = QueryExecuteResponse(
            execution_id=result.execution_id,
            connection_name=result.connection_name,
            columns=[{"position": c.position, "name": c.name, "masked": c.masked} for c in result.columns],
            rows=result.to_dict()["rows"],
            row_count=result.row_count,
            column_count=result.column_count,
            execution_time_ms=result.duration_ms,
            masked_column_count=result.masked_count,
            masked_column_positions=list(result.masked_positions),
            risk_floor=floor_decision,  # type: ignore[arg-type]
            risk_reason_code=floor_reason,
        )
        response = JSONResponse(content=body.model_dump(mode="json"))
    except Exception:  # noqa: BLE001
        code = ExecutionErrorCode.QUERY_RESULT_SERIALIZATION_FAILED.value
        audit(execution_id, success=False, error_code=code)
        return _fail(request, 500, code.lower(), "The query result could not be prepared safely.", execution_id)

    # 5. no audit row, no result
    saved = audit(
        execution_id, success=True, row_count=result.row_count, column_count=result.column_count,
        masked_count=result.masked_count,
    )
    if not saved:
        return _fail(
            request, 500, "audit_unavailable",
            "The query ran, but its audit record could not be saved, so no result is returned.", execution_id,
        )
    _collect_risk_events(runtime, lambda: QueryLifecycleFacts(
        actor=user, connection_name=connection, execution_id=execution_id, success=True,
        row_count=result.row_count, column_count=result.column_count, masked_count=result.masked_count,
        sensitive_count=result.sensitive_count, sensitive_raw_count=result.sensitive_raw_count,
        sensitive_classes=result.sensitive_classes,
        sensitive_full_mask_count=result.sensitive_full_mask_count,
        sensitive_partial_mask_count=result.sensitive_partial_mask_count,
        sensitive_email_mask_count=result.sensitive_email_mask_count,
    ))
    logger.info(
        "Query ok: request_id=%s user_id=%s connection=%s execution_id=%s rows=%d masked=%d",
        rid, user.id, connection, execution_id, result.row_count, result.masked_count,
    )
    return response
