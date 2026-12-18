"""Phase 4B.3 - the trusted metadata source (connector structure + scanner tags) and static safety checks.

Everything runs on disposable files under pytest's tmp_path: a tiny synthetic SQLite "target" and a schema-v3 metadata
database. The banking databases, PostgreSQL and ``.env`` are never opened. No row of the synthetic target is ever read.
"""

from __future__ import annotations

import ast
import logging
import re
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker

import app.services.sqlanalysis as package
from app.core.database import build_meta_engine, build_sqlite_target_engine
from app.core.security import CurrentUser
from app.models.meta import ColumnTag, ScanRun, utcnow
from app.schemas.database import DatabaseType
from app.services.database import SqliteConnector
from app.services.masking import MaskingEngine, StaticHmacKeyProvider
from app.services.masking.policy_integration import PolicyMaskingService
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.policy.restrict import Restriction
from app.services.policy.service import PolicyService
from app.services.policy.types import Decision
from app.services.sqlanalysis import (
    QueryAnalysisError,
    QueryErrorCode,
    QueryMaskingPlanner,
    SqlMaskingAnalyzer,
    analyze_query,
)
from app.services.sqlanalysis.catalog import CatalogUnavailableError
from app.services.sqlanalysis.metadata import ConnectorCatalog
from tests.policy_meta_helpers import insert, make_settings, raw

E = QueryErrorCode
CONN = "synthetic_conn"
SCAN = "11111111-1111-4111-8111-111111111111"
SENTINEL = "SENTINEL_PATH_TEXT_4B3"
PKG = Path(package.__file__).parent
NO_RISK = Restriction(Decision.ALLOW)


# ---- fixtures ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def settings(monkeypatch, tmp_path):
    s = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(s)
    with raw(s.meta_db_path) as con:
        insert(con, "db_connections", dict(name=CONN, db_type="sqlite", sqlite_path="Dataset/x/synthetic.db"))
        insert(con, "db_connections", dict(name="other_conn", db_type="sqlite", sqlite_path="Dataset/x/other.db"))
        con.commit()
    return s


@pytest.fixture
def target_path(tmp_path) -> Path:
    path = tmp_path / "bank" / "saffron_bank.db"  # the location make_settings points SQLITE_TARGET_PATH at (a temp file)
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE customers (customer_id INTEGER PRIMARY KEY, full_name TEXT, email TEXT, notes TEXT, city TEXT);
        CREATE TABLE accounts (account_id INTEGER PRIMARY KEY, customer_id INTEGER, balance DECIMAL(15,2));
        """
    )
    con.commit()
    con.close()
    return path


@pytest.fixture
def target_engine(settings, target_path):
    engine = build_sqlite_target_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def connector(target_engine) -> SqliteConnector:
    return SqliteConnector(target_engine)


@pytest.fixture
def meta_engine(settings):
    engine = build_meta_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def factory(meta_engine):
    return sessionmaker(bind=meta_engine, autoflush=False, expire_on_commit=False)


SCAN_OLD = "22222222-2222-4222-8222-222222222222"
SCAN_OTHER = "33333333-3333-4333-8333-333333333333"
SCAN_SCHEMA = "44444444-4444-4444-8444-444444444444"


def tag(session, scan, table, column, detected, classification, *, connection=CONN, schema="main", active=True):
    session.add(ColumnTag(
        connection_name=connection, schema_name=schema, table_name=table, column_name=column, detected_type=detected,
        classification=classification, confidence_score=95 if classification != "NON_SENSITIVE" else 10,
        confidence_level="HIGH" if classification != "NON_SENSITIVE" else "LOW", detection_reasons="[]",
        scan_id=scan, is_active=active,
    ))


def scan(session, scan_id, connection=CONN, schema="main"):
    session.add(ScanRun(scan_id=scan_id, connection_name=connection, database_type="sqlite", schema_name=schema,
                        status="completed", sample_size=10, completed_at=utcnow(), tables_scanned=1, columns_scanned=1))
    session.flush()


@pytest.fixture
def tagged(factory):
    with Session(factory.kw["bind"]) as s, s.begin():
        for sid, conn, schema in ((SCAN, CONN, "main"), (SCAN_OLD, CONN, "main"), (SCAN_OTHER, "other_conn", "main"),
                                  (SCAN_SCHEMA, CONN, "other_schema")):
            scan(s, sid, conn, schema)
        tag(s, SCAN, "customers", "customer_id", "NONE", "NON_SENSITIVE")
        tag(s, SCAN, "customers", "full_name", "PERSON_NAME", "PII_HIGH")
        tag(s, SCAN, "customers", "email", "EMAIL", "PII_HIGH")
        tag(s, SCAN, "customers", "city", "NONE", "NON_SENSITIVE")
        tag(s, SCAN, "accounts", "balance", "BANK_BALANCE", "FINANCIAL_CONFIDENTIAL")
        # none of these may ever be used for CONN / main / active:
        tag(s, SCAN_OLD, "customers", "notes", "AADHAAR", "PII_HIGH", active=False)  # stale (superseded) tag
        tag(s, SCAN_OTHER, "customers", "notes", "EMAIL", "PII_HIGH", connection="other_conn")
        tag(s, SCAN_SCHEMA, "customers", "notes", "EMAIL", "PII_HIGH", schema="other_schema")
    return factory


def catalog(connector, factory, name=CONN) -> ConnectorCatalog:
    return ConnectorCatalog(connector, factory, name)


def labels(cat, table="customers"):
    t = cat.get_table("main", table)
    return {c.name: (c.detected_type, c.classification) for c in t.columns}


# ---- structure and labels ------------------------------------------------------------------------------------------------
def test_structure_comes_from_the_connector_in_database_order(connector, tagged):
    cat = catalog(connector, tagged)
    assert (cat.connection_name, cat.dialect, cat.default_schema) == (CONN, "sqlite", "main")
    assert cat.schema_names() == ["main"] and cat.table_names("main") == ["accounts", "customers"]
    assert [c.name for c in cat.get_table("main", "customers").columns] == ["customer_id", "full_name", "email", "notes", "city"]


def test_labels_come_only_from_the_active_tag_of_this_connection_and_schema(connector, tagged):
    got = labels(catalog(connector, tagged))
    assert got["email"] == ("EMAIL", "PII_HIGH") and got["full_name"] == ("PERSON_NAME", "PII_HIGH")
    assert got["city"] == ("NONE", "NON_SENSITIVE")
    assert got["notes"] == (None, None)  # only stale / foreign tags exist: unlabelled, so the policy layer denies
    assert labels(catalog(connector, tagged), "accounts")["balance"] == ("BANK_BALANCE", "FINANCIAL_CONFIDENTIAL")


def test_connection_name_match_is_case_insensitive_like_the_scanner_store(connector, tagged):
    assert labels(catalog(connector, tagged, "SYNTHETIC_CONN"))["email"] == ("EMAIL", "PII_HIGH")


def test_a_column_added_after_the_scan_is_unlabelled(connector, tagged, target_path):
    con = sqlite3.connect(target_path)
    con.execute("ALTER TABLE customers ADD COLUMN aadhaar_no TEXT")
    con.commit()
    con.close()
    assert labels(catalog(connector, tagged))["aadhaar_no"] == (None, None)


def test_contradictory_active_tags_fail_closed(connector, tagged, meta_engine):
    with sqlite3.connect(meta_engine.url.database) as con:
        con.execute("DROP INDEX uq_column_tags_active_column")  # the invariant the scanner relies on, removed on purpose
        con.execute(
            "INSERT INTO column_tags (connection_name, schema_name, table_name, column_name, detected_type, "
            "classification, confidence_score, confidence_level, detection_reasons, scan_id, is_active) "
            "VALUES (?, 'main', 'customers', 'email', 'NONE', 'NON_SENSITIVE', 10, 'LOW', '[]', ?, 1)", (CONN, SCAN_OLD))
        con.commit()
    assert labels(catalog(connector, tagged))["email"] == (None, "UNAVAILABLE")


def test_labels_are_read_once_per_schema_and_never_the_detection_reasons(connector, tagged, meta_engine):
    seen: list[str] = []

    @event.listens_for(meta_engine, "before_cursor_execute")
    def spy(conn, cursor, statement, parameters, context, executemany):  # noqa: ARG001
        seen.append(statement)

    cat = catalog(connector, tagged)
    cat.get_table("main", "customers")
    cat.get_table("main", "accounts")
    cat.get_table("main", "customers")
    assert len(seen) == 1 and "column_tags" in seen[0]
    assert "detection_reasons" not in seen[0] and "confidence" not in seen[0]


def test_no_data_row_of_the_target_is_ever_read(connector, tagged, target_engine):
    seen: list[str] = []

    @event.listens_for(target_engine, "before_cursor_execute")
    def spy(conn, cursor, statement, parameters, context, executemany):  # noqa: ARG001
        seen.append(statement)

    cat = catalog(connector, tagged)
    analyze_query("SELECT * FROM customers", cat)
    analyze_query("SELECT c.email, a.balance FROM customers c JOIN accounts a ON a.customer_id = c.customer_id", cat)
    assert seen, "the connector should have asked for metadata"
    for statement in seen:
        lowered = statement.lower()
        assert lowered.startswith("pragma") or "sqlite_master" in lowered or "sqlite_schema" in lowered, statement
        assert not re.search(r'select\s+.*\s+from\s+"?(customers|accounts)"?', lowered), statement


def test_the_analysis_uses_the_trusted_labels(connector, tagged):
    a = analyze_query("SELECT * FROM customers", catalog(connector, tagged))
    by_name = {o.name: o.lineage.sources[0] for o in a.outputs}
    assert by_name["email"].detected_type == "EMAIL" and by_name["notes"].classification is None
    assert by_name["customer_id"].classification == "NON_SENSITIVE" and by_name["customer_id"].ordinal_position == 1  # 1-based, as in the schema


# ---- failure ------------------------------------------------------------------------------------------------------------
def test_tag_store_failure_is_a_fixed_metadata_error(connector, tagged, caplog):
    def broken():
        raise sqlite3.OperationalError(f"{SENTINEL} SELECT secret FROM column_tags")

    caplog.set_level(logging.DEBUG)
    with pytest.raises(QueryAnalysisError) as info:
        analyze_query("SELECT email FROM customers", ConnectorCatalog(connector, broken, CONN))
    assert info.value.error_code is E.SQL_METADATA_UNAVAILABLE and info.value.status_code == 503
    assert SENTINEL not in str(info.value) + repr(info.value) + caplog.text and info.value.__cause__ is None


def test_connector_failure_is_a_fixed_metadata_error(tagged, tmp_path, monkeypatch, settings):
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(tmp_path / f"{SENTINEL}_missing" / "gone.db"))
    from app.core.config import Settings

    engine = build_sqlite_target_engine(Settings(_env_file=None))
    try:
        cat = ConnectorCatalog(SqliteConnector(engine), tagged, CONN)
        with pytest.raises(QueryAnalysisError) as info:
            analyze_query("SELECT email FROM customers", cat)
        assert info.value.error_code is E.SQL_METADATA_UNAVAILABLE
        assert SENTINEL not in str(info.value) + repr(info.value) and info.value.__cause__ is None
    finally:
        engine.dispose()


def test_table_that_is_not_in_the_connected_database_is_unknown(connector, tagged):
    with pytest.raises(QueryAnalysisError) as info:
        analyze_query("SELECT * FROM sqlite_master", catalog(connector, tagged))
    assert info.value.error_code in (E.SQL_UNKNOWN_TABLE, E.SQL_METADATA_UNAVAILABLE)


def test_catalog_errors_carry_no_detail():
    err = CatalogUnavailableError()
    assert not err.args and err.__cause__ is None


def test_unsupported_connector_or_name_is_rejected():
    class Odd:
        database_type = "oracle"

    with pytest.raises(ValueError):
        ConnectorCatalog(Odd(), lambda: None, CONN)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ConnectorCatalog(SimpleNamespace(database_type=DatabaseType.SQLITE), lambda: None, "")  # type: ignore[arg-type]
    pg = ConnectorCatalog(SimpleNamespace(database_type=DatabaseType.POSTGRESQL, default_schema="public"), lambda: None, CONN)  # type: ignore[arg-type]
    assert pg.dialect == "postgres" and pg.default_schema == "public"


# ---- the whole chain on real (temporary) metadata ---------------------------------------------------------------------------
def test_end_to_end_connector_tags_policies_and_masking_plan(connector, tagged, factory):
    policies = PolicyService(factory, hmac_configured=lambda: True)
    for n, (role, detected, decision, strategy) in enumerate((
        ("Analyst", "EMAIL", "MASK", "EMAIL_MASK"), ("Analyst", "PERSON_NAME", "MASK", "FULL_MASK"),
        ("Support", "EMAIL", "MASK", "HASH_MASK"), ("Support", "PERSON_NAME", "ALLOW", None),
    )):
        d = dict(name=f"p{n}", role=role, decision=decision, connection_name=CONN, detected_type=detected)
        if strategy:
            d["strategy"] = strategy
        if decision == "ALLOW":
            d["justification"] = "Approved by the data protection officer"
        v = policies.create_policy(d, actor="admin_anita")
        policies.activate_policy(v.id, actor="admin_anita", expected_version=v.version, change_reason="Reviewed")
    engine = MaskingEngine(StaticHmacKeyProvider("SENTINEL-HMAC-synthetic-secret-0123456789-abcdef"))
    analyzer = SqlMaskingAnalyzer(QueryMaskingPlanner(PolicyMaskingService(factory, engine), engine))
    cat = catalog(connector, tagged)

    plan = analyzer.plan("SELECT customer_id, full_name, email, city FROM customers", cat,
                         CurrentUser(1, "u", "Analyst"), risk=NO_RISK)
    assert [o.plan.strategy if o.plan else None for o in plan.outputs] == [None, "FULL_MASK", "EMAIL_MASK", None]

    # SELECT * includes the untagged "notes" column -> no policy applies and it is unclassified -> the whole query is denied
    with pytest.raises(QueryAnalysisError) as info:
        analyzer.plan("SELECT * FROM customers", cat, CurrentUser(1, "u", "Support"), risk=NO_RISK)
    assert info.value.error_code is E.SQL_POLICY_DENIED

    with pytest.raises(QueryAnalysisError) as info:
        analyzer.plan("SELECT balance FROM accounts", catalog(connector, tagged), CurrentUser(1, "u", "Support"), risk=NO_RISK)
    assert info.value.error_code is E.SQL_POLICY_DENIED  # FINANCIAL, no policy for the role

    with pytest.raises(QueryAnalysisError) as info:
        analyzer.plan("DELETE FROM customers", cat, CurrentUser(1, "u", "Admin"), risk=NO_RISK)
    assert info.value.error_code is E.SQL_STATEMENT_NOT_ALLOWED


# ---- static properties of the package -------------------------------------------------------------------------------------
PURE = ("parser.py", "lineage.py", "catalog.py", "types.py", "errors.py")
FORBIDDEN_IN_PURE = (
    "sqlalchemy", "sqlite3", "psycopg2", "app.models", "app.services.database", "app.core.database",
    "app.services.metadata", "app.services.policy.store", "app.services.policy.service", "app.services.scanner",
    "app.api",
)


def _imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append(node.module)
    return found


@pytest.mark.parametrize("name", PURE)
def test_parsing_and_lineage_modules_do_not_depend_on_databases_or_sessions(name):
    for module in _imports(PKG / name):
        assert not any(module == f or module.startswith(f + ".") for f in FORBIDDEN_IN_PURE), (name, module)


def test_no_dynamic_code_or_process_execution_in_the_package():
    banned_names = {"eval", "exec", "compile", "__import__"}  # builtins
    banned_attributes = {"system", "popen", "Popen", "run", "check_output", "loads", "load"}
    for path in PKG.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name):
                    assert fn.id not in banned_names, (path.name, fn.id)
                elif isinstance(fn, ast.Attribute):
                    assert fn.attr not in banned_attributes, (path.name, fn.attr)
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mods = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
                assert not {"subprocess", "os", "pickle", "marshal", "ctypes"} & set(mods), (path.name, mods)


def test_the_package_never_executes_sql():
    for path in PKG.glob("*.py"):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        if path.name == "metadata.py":
            assert calls & {"execute"} == {"execute"} and not calls & {"executemany", "executescript", "commit", "add", "delete", "flush"}
            assert not re.search(r"(?<![A-Za-z_])text\(", source)  # no hand-written SQL: a typed select over column_tags
        else:
            assert not calls & {"execute", "executemany", "executescript", "cursor", "connect", "commit", "begin"}, path.name
            assert not re.search(r"(?<![A-Za-z_])text\(", source) and "sessionmaker" not in source


def test_the_parser_uses_no_regular_expression_to_read_sql():
    assert not [p.name for p in PKG.glob("*.py") if p.name != "parser.py" and re.search(r"^\s*import re\b|from re import", p.read_text(), re.M)]
    parser = (PKG / "parser.py").read_text(encoding="utf-8")
    patterns = re.findall(r"re\.compile\((.*)\)", parser)
    assert len(patterns) == 2  # only the parameter-name and bare-identifier shape checks; no SQL text is ever matched


def test_no_route_exposes_sql_analysis_or_execution():
    from app.main import app

    # Phase 4B.5: the only route about SQL is the authenticated SQL Playground endpoint, and the only API module
    # that refers to the analysis layer is its adapter (it needs the layer's fixed error type to map refusals).
    paths = list(app.openapi()["paths"]) + [getattr(r, "path", "") for r in app.routes]
    assert {p for p in paths if re.search(r"sql|query|execute|analy[sz]e", p, re.I)} == {"/api/query/execute"}, paths
    api_dir = Path(package.__file__).resolve().parents[2] / "api"
    referring = {p.name for p in api_dir.rglob("*.py") if "sqlanalysis" in p.read_text(encoding="utf-8")}
    assert referring == {"query.py"}, referring


def test_policy_and_masking_packages_do_not_depend_on_the_sql_layer():
    services = Path(package.__file__).resolve().parents[1]
    for sub in ("policy", "masking", "scanner", "database"):
        for path in (services / sub).rglob("*.py"):
            assert "sqlanalysis" not in path.read_text(encoding="utf-8"), path
