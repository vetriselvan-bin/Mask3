"""Plan builder (Phase 4B.3): ``QueryAnalysis`` + principal + risk floor -> trusted ``MaskingExecutionPlan``.

Every decision comes from the Phase 4B.2 ``PolicyMaskingService`` (which wraps the Phase 4A evaluator and
``most_restrictive``); this module adds NO policy rule of its own. One ``resolve_many`` call covers every distinct real
column the query depends on, so the policy store is read once per query.

Rules
-----
* **Any DENY refuses the whole query.** A denied source of an output column, a denied column used only in a predicate /
  join / ordering, an unknown principal, a missing or malformed risk restriction, a policy-store failure and a failed
  masking plan all end in ``QueryDeniedError`` (``SQL_POLICY_DENIED``) or ``SQL_MASKING_PLAN_FAILED``. A denied column is
  never dropped from the result: there is no plan at all unless every output is permitted.
* **DIRECT output** (a bare pass-through of one real column): ALLOW stays raw, MASK carries that column's own plan.
* **CONSTANT output** (no real-column dependency): raw.
* **DERIVED output** (function, CASE, CAST, arithmetic, aggregate, scalar subquery ...): if every source is ALLOW it is raw;
  if any source is MASK the *result* is masked with FULL_MASK - obtained by feeding that source's decision through the
  existing ``most_restrictive`` with a FULL_MASK floor - because a partial or format-preserving strategy applied to a
  transformed value (``SUBSTR(card, 1, 12)`` under "keep the last 4") could reveal digits the column's own masking hides.
  A DENY source anywhere refuses the query. FULL_MASK is the strictest strategy and reveals nothing.
* **Columns used outside the result** (WHERE / JOIN / GROUP BY / HAVING / ORDER BY / predicate subqueries) can reveal data
  (``WHERE aadhaar LIKE '1%'`` is an oracle). By default a referenced column must be ALLOW; with
  ``allow_masked_predicates=True`` a MASK is tolerated there (DENY never is).
* The plan's SQL is the analysed canonical text (never the raw input) and its parameters are only declared, never bound.
* A query that depends on NO real column (``SELECT 1``, ``SELECT COUNT(*) FROM t``) needs no policy decision and no
  principal check here; the caller authenticates the request.
"""

from __future__ import annotations

from typing import Any

from app.services.masking.engine import MaskingEngine
from app.services.masking.policy_integration import MaskingResolution, PolicyMaskingService
from app.services.policy.restrict import Restriction, most_restrictive
from app.services.policy.types import ColumnContext, Decision
from app.services.sqlanalysis.errors import DeniedOutput, DeniedReason, QueryDeniedError, QueryErrorCode, fail
from app.services.sqlanalysis.types import (
    _TOKEN,
    MaskingExecutionPlan,
    OutputKind,
    OutputTransform,
    QueryAnalysis,
    ResolvedColumn,
    SourceDecision,
)

ESCALATION_STRATEGY = "FULL_MASK"


class QueryMaskingPlanner:
    """Stateless apart from its two injected collaborators; safe to share between requests."""

    __slots__ = ("_service", "_engine", "_allow_masked_predicates")

    def __init__(
        self, policy_service: PolicyMaskingService, engine: MaskingEngine, *, allow_masked_predicates: bool = False
    ) -> None:
        object.__setattr__(self, "_service", policy_service)
        object.__setattr__(self, "_engine", engine)
        object.__setattr__(self, "_allow_masked_predicates", bool(allow_masked_predicates))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("QueryMaskingPlanner is immutable")

    def __repr__(self) -> str:
        return "QueryMaskingPlanner()"

    # ------------------------------------------------------------------------------------------------------------
    def plan(self, principal: Any, analysis: QueryAnalysis, *, risk: Restriction | None) -> MaskingExecutionPlan:
        """The trusted plan, or a fixed ``QueryAnalysisError`` (``QueryDeniedError`` for a refusal). Never a partial plan."""
        if not isinstance(analysis, QueryAnalysis):
            raise fail(QueryErrorCode.SQL_MASKING_PLAN_FAILED)
        resolutions = self._resolve(principal, analysis, risk)
        self._refuse_if_denied(analysis, resolutions)
        transforms = tuple(self._transform(o, resolutions) for o in analysis.outputs)
        return MaskingExecutionPlan(
            connection_name=analysis.connection_name,
            dialect=analysis.query.dialect,
            sql=analysis.query.canonical_sql,
            fingerprint=analysis.query.fingerprint,
            parameters=analysis.query.parameters,
            outputs=transforms,
            referenced=analysis.referenced,
            _token=_TOKEN,
        )

    # ------------------------------------------------------------------------------------------------------------
    def _resolve(
        self, principal: Any, analysis: QueryAnalysis, risk: Any
    ) -> dict[ResolvedColumn, MaskingResolution]:
        columns = analysis.source_columns
        if not columns:
            return {}
        contexts = [
            ColumnContext(c.connection_name, c.schema_name, c.table_name, c.column_name, c.detected_type, c.classification)
            for c in columns
        ]
        results: Any = None
        try:
            results = self._service.resolve_many(principal, contexts, risk=risk)
        except Exception:  # noqa: BLE001 - the service never raises; anything else is a failure to plan
            results = None
        if (
            not isinstance(results, tuple)
            or len(results) != len(columns)
            or not all(isinstance(r, MaskingResolution) for r in results)
        ):
            raise fail(QueryErrorCode.SQL_MASKING_PLAN_FAILED)
        return dict(zip(columns, results))

    def _refuse_if_denied(self, analysis: QueryAnalysis, res: dict[ResolvedColumn, MaskingResolution]) -> None:
        denied: list[DeniedOutput] = []
        for out in analysis.outputs:
            for source in out.lineage.sources:
                r = res[source]
                if r.is_deny:
                    denied.append(DeniedOutput(out.position, DeniedReason.POLICY_DENY, r.reason.value))
        for ref in analysis.referenced:
            r = res[ref.column]
            if r.is_deny:
                denied.append(DeniedOutput(None, DeniedReason.POLICY_DENY, r.reason.value))
            elif not r.is_allow and not self._allow_masked_predicates:
                denied.append(DeniedOutput(None, DeniedReason.PREDICATE_NOT_ALLOWED, r.reason.value))
        if denied:
            raise QueryDeniedError(tuple(denied))

    def _transform(self, out: Any, res: dict[ResolvedColumn, MaskingResolution]) -> OutputTransform:
        sources = tuple(_source_decision(s, res[s]) for s in out.lineage.sources)
        kind = out.lineage.kind
        resolved = [res[s] for s in out.lineage.sources]
        masked = [r for r in resolved if r.is_mask]
        if not masked:  # CONSTANT, or every source is ALLOW
            return OutputTransform(out.position, out.name, kind, Decision.ALLOW, None, sources)
        if kind is OutputKind.DIRECT:
            r = masked[0]
            if r.plan is None:  # a MaskingResolution cannot be built like this; checked anyway
                raise QueryDeniedError((DeniedOutput(out.position, DeniedReason.PLAN_MISSING),),
                                       QueryErrorCode.SQL_MASKING_PLAN_FAILED)
            return OutputTransform(out.position, out.name, kind, Decision.MASK, r.plan, sources)
        # DERIVED with at least one masked source: the strictest strategy, applied to the derived value
        plan = None
        try:
            restricted = most_restrictive(masked[0].decision, Restriction(Decision.MASK, ESCALATION_STRATEGY))
            final = restricted.decision
            if final.decision is Decision.MASK and final.strategy == ESCALATION_STRATEGY:
                plan = self._engine.plan_for_decision(final)
        except Exception:  # noqa: BLE001 - a MaskingError or anything else: fixed category
            plan = None
        if plan is None:
            raise fail(QueryErrorCode.SQL_MASKING_PLAN_FAILED)
        return OutputTransform(out.position, out.name, kind, Decision.MASK, plan, sources, escalated=True)


def _source_decision(column: ResolvedColumn, r: MaskingResolution) -> SourceDecision:
    return SourceDecision(column, r.decision.decision, r.reason.value, r.decision.policy_id, r.decision.strategy)
