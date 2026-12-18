"""SQL query analysis (Phase 4B.3): SELECT-only parsing, column lineage and trusted masking plans.

Internal library: it executes no SQL and exposes no route. The metadata-backed catalog lives in ``metadata`` and is not
imported here, so the parser / lineage modules stay free of database and session dependencies.
"""

from app.services.sqlanalysis.catalog import (
    CatalogColumn,
    CatalogTable,
    CatalogUnavailableError,
    IdentifierRules,
    SchemaCatalog,
    StaticCatalog,
)
from app.services.sqlanalysis.errors import (
    DeniedOutput,
    DeniedReason,
    QueryAnalysisError,
    QueryDeniedError,
    QueryErrorCode,
)
from app.services.sqlanalysis.lineage import analyze_parsed, analyze_query
from app.services.sqlanalysis.parser import parse_query
from app.services.sqlanalysis.planner import QueryMaskingPlanner
from app.services.sqlanalysis.service import SqlMaskingAnalyzer
from app.services.sqlanalysis.types import (
    ColumnLineage,
    LineageStatus,
    MaskingExecutionPlan,
    OutputColumn,
    OutputKind,
    OutputTransform,
    ParameterStyle,
    ParsedQuery,
    QueryAnalysis,
    QueryParameters,
    ReferencedColumn,
    ResolvedColumn,
    ResolvedTable,
    SourceDecision,
)

__all__ = [
    "CatalogColumn", "CatalogTable", "CatalogUnavailableError", "ColumnLineage", "DeniedOutput", "DeniedReason",
    "IdentifierRules", "LineageStatus", "MaskingExecutionPlan", "OutputColumn", "OutputKind", "OutputTransform",
    "ParameterStyle", "ParsedQuery", "QueryAnalysis", "QueryAnalysisError", "QueryDeniedError", "QueryErrorCode",
    "QueryMaskingPlanner", "QueryParameters", "ReferencedColumn", "ResolvedColumn", "ResolvedTable", "SchemaCatalog",
    "SourceDecision", "SqlMaskingAnalyzer", "StaticCatalog", "analyze_parsed", "analyze_query", "parse_query",
]
