"""Helpers for the Phase 4A.3 metadata tests. Everything works on disposable databases under pytest's tmp_path:
the real ``data/maskx_meta.db`` and the banking databases are never opened."""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from sqlalchemy.orm import Session

from app.core.config import Settings, clear_settings_cache
from app.core.database import MetaBase, build_meta_engine
from app.models.meta import (
    AppCredential,
    AppUser,
    ColumnTag,
    DbConnection,
    ScanRun,
    SchemaVersion,
    utcnow,
)
from app.services.metadata.migrations import LEGACY_TABLE_NAMES

CONN = "saffron_bank_sqlite"


def make_settings(monkeypatch, tmp_path: Path) -> Settings:
    monkeypatch.setenv("META_DB_PATH", str(tmp_path / "data" / "maskx_meta.db"))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(tmp_path / "bank" / "saffron_bank.db"))
    clear_settings_cache()
    return Settings(_env_file=None)  # never reads the real .env


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_v2_database(settings: Settings, *, versions: tuple[int, ...] = (1, 2), with_data: bool = True) -> Path:
    """A genuine schema-version-2 metadata database (the six legacy tables, no policy objects) in a temp dir."""
    path = settings.meta_db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    engine = build_meta_engine(settings)
    try:
        MetaBase.metadata.create_all(
            engine, tables=[MetaBase.metadata.tables[n] for n in sorted(LEGACY_TABLE_NAMES)]
        )
        with Session(engine) as s, s.begin():
            for v in versions:
                s.add(SchemaVersion(version=v, description=f"test schema version {v}"))
            if with_data:
                user = AppUser(username="alice_admin", display_name="Alice Admin", role="Admin", email="a@example.test")
                s.add_all([user, AppUser(username="bob_support", display_name="Bob", role="Support")])
                s.flush()
                s.add(AppCredential(user_id=user.id, password_hash="$2b$04$" + "a" * 53))
                s.add_all([
                    DbConnection(name=CONN, db_type="sqlite", sqlite_path="Dataset/x/saffron_bank.db"),
                    DbConnection(name="saffron_bank_pg", db_type="postgresql", host="localhost", port=5432,
                                 database_name="saffron_bank"),
                ])
                s.flush()
                scan_id = "0" * 8 + "-0000-4000-8000-" + "0" * 12
                s.add(ScanRun(scan_id=scan_id, connection_name=CONN, database_type="sqlite", schema_name="main",
                              status="completed", sample_size=10, completed_at=utcnow(), tables_scanned=1,
                              columns_scanned=2))
                s.flush()
                for col, typ, cls in (("emailid", "EMAIL", "PII_HIGH"), ("branch_code", "NONE", "NON_SENSITIVE")):
                    s.add(ColumnTag(connection_name=CONN, schema_name="main", table_name="customers", column_name=col,
                                    detected_type=typ, classification=cls, confidence_score=95 if cls == "PII_HIGH" else 10,
                                    confidence_level="HIGH" if cls == "PII_HIGH" else "LOW", detection_reasons="[]",
                                    scan_id=scan_id, is_active=True))
    finally:
        engine.dispose()
    return path


@contextmanager
def raw(path: Path, *, foreign_keys: bool = True) -> Iterator[sqlite3.Connection]:
    con = sqlite3.connect(path)
    try:
        con.execute(f"PRAGMA foreign_keys = {'ON' if foreign_keys else 'OFF'}")
        yield con
    finally:
        con.close()


def fingerprint(path: Path, *, exclude_tables: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Schema objects and every row of every table, read-only - used to prove "nothing changed"."""
    con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    try:
        master = con.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' "
            "ORDER BY type, name"
        ).fetchall()
        tables = [r[1] for r in master if r[0] == "table" and r[1] not in exclude_tables]
        rows = {t: con.execute(f'SELECT * FROM "{t}" ORDER BY rowid').fetchall() for t in tables}
        return {"master": [m for m in master if m[2] not in exclude_tables], "rows": rows}
    finally:
        con.close()


def table_names(path: Path) -> set[str]:
    with raw(path) as con:
        return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def trigger_names(path: Path) -> set[str]:
    with raw(path) as con:
        return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")}


# ---- row builders for raw INSERTs -------------------------------------------------------------------------------
def policy_values(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = dict(
        name="policy one", role="Support", decision="DENY", created_by="alice_admin", updated_by="alice_admin",
    )
    base.update(overrides)
    return base


def allow_values(**overrides: Any) -> dict[str, Any]:
    base = policy_values(
        name="admin raw access", role="Admin", decision="ALLOW", connection_name=CONN,
        justification="Approved by the data protection officer",
    )
    base.update(overrides)
    return base


def insert(con: sqlite3.Connection, table: str, values: dict[str, Any]) -> int:
    cols = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    cur = con.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", list(values.values()))
    return int(cur.lastrowid)


def insert_policy(con: sqlite3.Connection, **overrides: Any) -> int:
    return insert(con, "masking_policies", policy_values(**overrides))


def version_values(policy_id: int, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = dict(
        policy_id=policy_id, version=1, change_type="create", name="policy one", role="Support", decision="DENY",
        priority=100, is_active=0, strategy_params="{}", changed_by="alice_admin",
    )
    base.update(overrides)
    return base


def insert_version(con: sqlite3.Connection, policy_id: int, **overrides: Any) -> int:
    return insert(con, "masking_policy_versions", version_values(policy_id, **overrides))
