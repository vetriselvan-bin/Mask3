"""The facade of SQL analysis (Phase 4B.3): ``sql`` + trusted catalog (+ principal + risk) -> analysis / trusted plan.

This is an internal service. It executes nothing, opens no database and is not registered as an API route.
"""

from __future__ import annotations

from typing import Any

from app.services.policy.restrict import Restriction
from app.services.sqlanalysis.catalog import SchemaCatalog
from app.services.sqlanalysis.lineage import analyze_query
from app.services.sqlanalysis.planner import QueryMaskingPlanner
from app.services.sqlanalysis.types import MaskingExecutionPlan, QueryAnalysis


class SqlMaskingAnalyzer:
    __slots__ = ("_planner",)

    def __init__(self, planner: QueryMaskingPlanner) -> None:
        object.__setattr__(self, "_planner", planner)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("SqlMaskingAnalyzer is immutable")

    def __repr__(self) -> str:
        return "SqlMaskingAnalyzer()"

    @staticmethod
    def analyze(sql: object, catalog: SchemaCatalog) -> QueryAnalysis:
        """Parse, validate and trace the lineage of ``sql``. No policy is consulted."""
        return analyze_query(sql, catalog)

    def plan(self, sql: object, catalog: SchemaCatalog, principal: Any, *, risk: Restriction | None) -> MaskingExecutionPlan:
        """The trusted execution plan for ``sql`` as ``principal`` (a server-derived ``CurrentUser``) under the
        server-made ``risk`` restriction. Raises a fixed ``QueryAnalysisError`` otherwise - there is no partial plan."""
        return self._planner.plan(principal, analyze_query(sql, catalog), risk=risk)
