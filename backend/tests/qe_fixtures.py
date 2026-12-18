"""Shared fixtures for the Phase 4B.4 tests. Synthetic data only, on disposable files under pytest's tmp_path: a tiny
SQLite "banking" database, a schema-v3 metadata database (connections, scanner tags, policies). The real databases,
PostgreSQL and ``.env`` are never involved (``Settings(_env_file=None)``)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.core.database import build_meta_engine, build_sqlite_target_engine
from app.core.security import CurrentUser
from app.models.meta import ColumnTag, ScanRun, utcnow
from app.services.masking import MaskingEngine, StaticHmacKeyProvider
from app.services.masking.policy_integration import PolicyMaskingService
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.policy.restrict import Restriction
from app.services.policy.service import PolicyService
from app.services.policy.types import Decision
from app.services.query_execution import ExecutionLimits, build_query_execution_service
from tests.policy_meta_helpers import insert, make_settings, raw

CONN = "synthetic_conn"
INACTIVE = "inactive_conn"
SECRET = "SENTINEL-HMAC-synthetic-secret-0123456789-abcdef"
SCAN = "11111111-1111-4111-8111-111111111111"
NO_RISK = Restriction(Decision.ALLOW)

EMAILS = ("alpha.sentinel@example.test", "beta.sentinel@example.test")
NAMES = ("Sentinel Alpha", "Sentinel Beta", "Sentinel Gamma")
AADHAAR = ("111122223333", "444455556666", "777788889999")
ROWS = [
    (1, "Sentinel Alpha", EMAILS[0], AADHAAR[0], "B01", "Pune"),
    (2, "Sentinel Beta", EMAILS[1], AADHAAR[1], "B02", "Delhi"),
    (3, "Sentinel Gamma", None, AADHAAR[2], "B01", "Pune"),
    (4, "", "", "000000000000", "B03", None),
]


def user(role="Support") -> CurrentUser:
    return CurrentUser(id=1, username="synthetic_user", role=role)


def build_target(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE customers (customer_id INTEGER PRIMARY KEY, full_name TEXT, email TEXT, aadhaar_no TEXT,
                                branch_code TEXT, city TEXT);
        CREATE TABLE accounts (account_id INTEGER PRIMARY KEY, customer_id INTEGER, account_type TEXT,
                               balance DECIMAL(15,2));
        """
    )
    con.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?)", ROWS)
    con.executemany("INSERT INTO accounts VALUES (?,?,?,?)", [(10, 1, "SAVINGS", 1234.5), (11, 2, "CURRENT", 99.99)])
    con.commit()
    con.close()


@pytest.fixture
def settings(monkeypatch, tmp_path):
    s = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(s)
    build_target(s.sqlite_target_path)
    with raw(s.meta_db_path) as con:
        insert(con, "db_connections", dict(name=CONN, db_type="sqlite", sqlite_path=str(s.sqlite_target_path)))
        insert(con, "db_connections", dict(name=INACTIVE, db_type="sqlite", sqlite_path=str(s.sqlite_target_path),
                                           is_active=0))
        con.commit()
    return s


@pytest.fixture
def target_engine(settings):
    engine = build_sqlite_target_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def meta_engine(settings):
    engine = build_meta_engine(settings)
    yield engine
    engine.dispose()


@pytest.fixture
def factory(meta_engine):
    return sessionmaker(bind=meta_engine, autoflush=False, expire_on_commit=False)


def _tag(s, table, column, detected, classification):
    s.add(ColumnTag(
        connection_name=CONN, schema_name="main", table_name=table, column_name=column, detected_type=detected,
        classification=classification, confidence_score=95 if classification != "NON_SENSITIVE" else 10,
        confidence_level="HIGH" if classification != "NON_SENSITIVE" else "LOW", detection_reasons="[]",
        scan_id=SCAN, is_active=True))


@pytest.fixture
def tagged(factory):
    with Session(factory.kw["bind"]) as s, s.begin():
        s.add(ScanRun(scan_id=SCAN, connection_name=CONN, database_type="sqlite", schema_name="main",
                      status="completed", sample_size=10, completed_at=utcnow(), tables_scanned=2, columns_scanned=10))
        s.flush()
        for table, column, detected, cls in (
            ("customers", "customer_id", "NONE", "NON_SENSITIVE"), ("customers", "full_name", "PERSON_NAME", "PII_HIGH"),
            ("customers", "email", "EMAIL", "PII_HIGH"), ("customers", "aadhaar_no", "AADHAAR", "PII_HIGH"),
            ("customers", "branch_code", "NONE", "NON_SENSITIVE"), ("customers", "city", "NONE", "NON_SENSITIVE"),
            ("accounts", "account_id", "NONE", "NON_SENSITIVE"), ("accounts", "customer_id", "NONE", "NON_SENSITIVE"),
            ("accounts", "account_type", "NONE", "NON_SENSITIVE"),
            ("accounts", "balance", "BANK_BALANCE", "FINANCIAL_CONFIDENTIAL"),
        ):
            _tag(s, table, column, detected, cls)
    return factory


_n = 0


def add_policy(policies: PolicyService, *, role, detected, decision="MASK", strategy=None, **extra):
    global _n
    _n += 1
    d = dict(name=f"synthetic policy {_n}", role=role, decision=decision, connection_name=CONN, detected_type=detected)
    if decision == "MASK":
        d["strategy"] = strategy
    if decision == "ALLOW":
        d["justification"] = "Approved by the data protection officer"
    d.update(extra)
    view = policies.create_policy(d, actor="admin_anita")
    policies.activate_policy(view.id, actor="admin_anita", expected_version=view.version, change_reason="Reviewed")


@pytest.fixture
def rules(factory):
    policies = PolicyService(factory, hmac_configured=lambda: True)
    add_policy(policies, role="Analyst", detected="EMAIL", strategy="EMAIL_MASK")
    add_policy(policies, role="Analyst", detected="AADHAAR", decision="DENY")
    add_policy(policies, role="Analyst", detected="PERSON_NAME", strategy="FULL_MASK")
    add_policy(policies, role="Analyst", detected="BANK_BALANCE", strategy="PARTIAL_MASK")
    add_policy(policies, role="Support", detected="EMAIL", strategy="HASH_MASK")
    add_policy(policies, role="Support", detected="AADHAAR", strategy="PARTIAL_MASK")
    add_policy(policies, role="Support", detected="PERSON_NAME", decision="ALLOW")
    add_policy(policies, role="Support", detected="BANK_BALANCE", decision="ALLOW")
    return policies


@pytest.fixture
def engine() -> MaskingEngine:
    return MaskingEngine(StaticHmacKeyProvider(SECRET))


@pytest.fixture
def make_service(settings, factory, target_engine, tagged, rules, engine):
    def build(limits: ExecutionLimits | None = None, **kwargs):
        return build_query_execution_service(
            factory, PolicyMaskingService(factory, engine), engine, settings=settings,
            engine_provider=lambda dialect: target_engine, limits=limits, **kwargs,
        )

    return build


@pytest.fixture
def service(make_service):
    return make_service()


def sha(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()
