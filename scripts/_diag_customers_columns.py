"""Read-only diagnosis: PG customers columns vs column_tags vs masking policies. No secrets printed."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import build_meta_engine
from app.models.meta import ColumnTag, MaskingPolicy
from app.services.database.factory import get_connector
from app.services.sqlanalysis.catalog import IdentifierRules, StaticCatalog, CatalogColumn
from app.services.sqlanalysis.lineage import analyze_query
from app.services.sqlanalysis.errors import QueryAnalysisError
from app.services.sqlanalysis.metadata import ConnectorCatalog


def main() -> int:
    settings = get_settings()
    engine = build_meta_engine(settings)
    try:
        with Session(engine) as session:
            connector = get_connector("saffron_bank_postgresql", session, settings)
            structure = connector.get_table_schema("customers", "public")
            print("PG_SCHEMA", structure.schema_name)
            print("PG_TABLE", structure.table_name)
            print("PG_COL_COUNT", len(structure.columns))
            print("PG_COLUMNS", ",".join(c.name for c in structure.columns))

            catalog = ConnectorCatalog(connector, lambda: Session(engine), "saffron_bank_postgresql")
            cat_table = catalog.get_table("public", "customers")
            print("CATALOG_COL_COUNT", len(cat_table.columns))
            print("CATALOG_COLUMNS", ",".join(c.name for c in cat_table.columns))
            print("CATALOG_KEYS", ",".join(IdentifierRules("postgres").stored_key(c.name) for c in cat_table.columns))

            tags = session.execute(
                select(
                    ColumnTag.schema_name,
                    ColumnTag.table_name,
                    ColumnTag.column_name,
                    ColumnTag.classification,
                    ColumnTag.detected_type,
                    ColumnTag.is_active,
                )
                .where(
                    ColumnTag.connection_name == "saffron_bank_postgresql",
                    ColumnTag.table_name == "customers",
                )
                .order_by(ColumnTag.column_name, ColumnTag.is_active.desc())
            ).all()
            print("TAG_ROWS", len(tags))
            for t in tags:
                print(
                    f"TAG|{t.schema_name}|{t.table_name}|{t.column_name}|"
                    f"{t.classification}|{t.detected_type}|active={int(t.is_active)}"
                )

            pols = session.execute(
                select(
                    MaskingPolicy.id,
                    MaskingPolicy.name,
                    MaskingPolicy.connection_name,
                    MaskingPolicy.schema_name,
                    MaskingPolicy.table_name,
                    MaskingPolicy.column_name,
                    MaskingPolicy.role,
                    MaskingPolicy.decision,
                    MaskingPolicy.is_active,
                    MaskingPolicy.priority,
                )
                .where(MaskingPolicy.table_name == "customers")
                .order_by(MaskingPolicy.priority.desc(), MaskingPolicy.id)
            ).all()
            print("POLICY_ROWS", len(pols))
            for p in pols:
                print(
                    f"POL|{p.id}|{p.name}|conn={p.connection_name}|{p.schema_name}|{p.table_name}|"
                    f"col={p.column_name}|role={p.role}|{p.decision}|active={int(p.is_active)}|pri={p.priority}"
                )

            # Reproduce lineage failure without touching policies / live execute
            for sql in (
                "SELECT customer_name FROM customers LIMIT 5",
                "SELECT customer_name, aadhaar_no FROM customers LIMIT 5",
                "SELECT * FROM customers LIMIT 1",
            ):
                try:
                    analysis = analyze_query(sql, catalog)
                    outs = [o.name for o in analysis.outputs]
                    print(f"ANALYZE_OK|{sql}|outputs={outs}")
                except QueryAnalysisError as e:
                    print(f"ANALYZE_FAIL|{sql}|code={e.code.value}")
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
