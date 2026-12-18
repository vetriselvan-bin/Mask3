"""Phase 3 tests: scan APIs - authentication, authorisation, behaviour, pagination, and zero value leakage.

Temporary databases only: a bank-like SQLite file (opened through the real read-only Phase 2D factory) holding
SENTINEL values, a temporary metadata DB, and a fake connector standing in for PostgreSQL.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.api.deps import get_connector_resolver
from app.core.config import Settings, clear_settings_cache
from app.core.database import build_meta_engine, reset_engine_caches
from app.core.security import create_access_token
from app.models.meta import AppUser
from app.schemas.database import DatabaseType
from app.services.database import get_connector
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.seed import default_connection_descriptors, seed_connection_descriptors
from app.services.scanner import store
from tests.test_pii_detection import AADHAAR_OK, CARD_OK, FakeConnector, _col
from tests.test_pii_scan_store import new_run

JWT_SECRET = "unit-test-jwt-secret-0123456789-abcdefghijklmnop"
PG_MARKER = "PgPassword-MUST-NOT-LEAK-12345"
SQLITE_CONN, PG_CONN = "saffron_bank_sqlite", "saffron_bank_postgresql"

S_EMAIL = "sentinel.zed.quill@example.test"
S_MOBILE = "9876543299"
S_PAN = "SENTP4321Z"
S_NAME = "Sentinel Zed Quill"
S_AADHAAR = AADHAAR_OK
S_CARD = CARD_OK
S_NOTE = "SENTINEL-NOTE please call 9876543277 or mail note.leak@example.test"
SENTINELS = [S_EMAIL, S_MOBILE, S_PAN, S_NAME, S_AADHAAR, S_CARD, S_NOTE, "note.leak", "9876543277", "SENTINEL"]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PgFake(FakeConnector):
    database_type = DatabaseType.POSTGRESQL
    default_schema = property(lambda self: "public")

    def list_schemas(self):
        return ["public"]


@pytest.fixture
def env(monkeypatch, tmp_path):
    bank = tmp_path / "bank" / "mini_bank.db"
    bank.parent.mkdir()
    con = sqlite3.connect(bank)
    con.executescript(
        """
        CREATE TABLE customers (customer_id VARCHAR(16) PRIMARY KEY, cust_nm VARCHAR(80), emailid VARCHAR(80),
                                mob_no VARCHAR(20), pan_no VARCHAR(10), city VARCHAR(40));
        CREATE TABLE kyc_records (kyc_id VARCHAR(16) PRIMARY KEY, aadhaar_no VARCHAR(16), notes TEXT);
        CREATE TABLE cards (card_ref VARCHAR(16) PRIMARY KEY, card_no VARCHAR(19));
        CREATE TABLE transactions (txn_id VARCHAR(16) PRIMARY KEY, rrn VARCHAR(12), amount_inr DECIMAL(15,2));
        CREATE TABLE empty_table (id INTEGER PRIMARY KEY, emailid VARCHAR(80));
        """
    )
    for i in range(30):
        con.execute("INSERT INTO customers VALUES (?,?,?,?,?,?)", (f"C{i}", S_NAME, S_EMAIL, S_MOBILE, S_PAN, "Pune"))
        con.execute("INSERT INTO kyc_records VALUES (?,?,?)", (f"K{i}", S_AADHAAR, S_NOTE))
        con.execute("INSERT INTO cards VALUES (?,?)", (f"R{i}", S_CARD))
        con.execute("INSERT INTO transactions VALUES (?,?,?)", (f"T{i}", AADHAAR_OK, 100.5))
    con.commit()
    con.close()

    meta = tmp_path / "data" / "maskx_meta.db"
    monkeypatch.setenv("META_DB_PATH", str(meta))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(bank))
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("PG_PASSWORD", PG_MARKER)
    clear_settings_cache()
    reset_engine_caches()
    settings = Settings(_env_file=None)
    initialize_meta_database(settings)
    engine = build_meta_engine(settings)
    with Session(engine) as s:
        for username, role in [("admin_anita", "Admin"), ("support_sam", "Support"), ("analyst_ana", "Analyst")]:
            s.add(AppUser(username=username, display_name=username.title(), role=role, is_active=True))
        seed_connection_descriptors(s, default_connection_descriptors(settings))
        s.commit()
    engine.dispose()
    yield settings


@pytest.fixture
def pg():
    rows = [{"cust_nm": "Pg Person", "emailid": "pg.person@example.test"}] * 20
    return PgFake({"customers": ([_col("cust_nm"), _col("emailid")], rows)})


@pytest.fixture
def client(env, pg):
    from app.main import create_app

    app = create_app()

    def resolver(name, session):
        return pg if name == PG_CONN else get_connector(name, session)

    app.dependency_overrides[get_connector_resolver] = lambda: resolver
    with TestClient(app) as c:
        yield c


def auth(env, username="admin_anita"):
    return {"Authorization": f"Bearer {create_access_token(username, env)}"}


@pytest.fixture
def admin(env):
    return auth(env)


def run_scan(client, admin, name=SQLITE_CONN, body=None):
    r = client.post(f"/api/scans/{name}", headers=admin, json=body) if body is not None else client.post(
        f"/api/scans/{name}", headers=admin)
    assert r.status_code == 202, r.text
    return r.json()


def all_results(client, admin, scan_id, **params):
    r = client.get(f"/api/scans/{scan_id}/results", headers=admin, params={"page_size": 200, **params})
    assert r.status_code == 200, r.text
    return r.json()


# =========================================================================== authentication / authorisation
ENDPOINTS = [
    ("post", f"/api/scans/{SQLITE_CONN}"), ("get", "/api/scans"), ("get", "/api/scans/" + "a" * 8 + "-" + "b" * 4 + "-" +
     "c" * 4 + "-" + "d" * 4 + "-" + "e" * 12), ("get", "/api/scans/" + "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4 + "-" +
     "d" * 4 + "-" + "e" * 12 + "/results"), ("get", "/api/sensitive-columns"),
]


@pytest.mark.parametrize("method,url", ENDPOINTS)
def test_unauthenticated_requests_are_rejected(client, method, url):
    r = getattr(client, method)(url)
    assert r.status_code == 401 and r.json()["error"]["code"] == "not_authenticated"


@pytest.mark.parametrize("user", ["support_sam", "analyst_ana"])
def test_only_admins_may_start_scans(client, env, user):
    r = client.post(f"/api/scans/{SQLITE_CONN}", headers=auth(env, user))
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert client.get("/api/scans", headers=auth(env, "admin_anita")).json()["total"] == 0  # nothing was started


@pytest.mark.parametrize("user", ["support_sam", "analyst_ana"])
def test_non_admins_can_see_history_but_not_column_level_results(client, env, admin, user):
    scan = run_scan(client, admin)
    h = auth(env, user)
    assert client.get("/api/scans", headers=h).status_code == 200
    assert client.get(f"/api/scans/{scan['scan_id']}", headers=h).status_code == 200
    assert client.get(f"/api/scans/{scan['scan_id']}/results", headers=h).status_code == 403
    assert client.get("/api/sensitive-columns", headers=h).status_code == 403


def test_meta_database_missing_fails_closed(env, client, admin, tmp_path):
    Path(env.meta_db_path).unlink()
    assert client.get("/api/scans", headers=admin).status_code == 503
    assert not Path(env.meta_db_path).exists()


# =========================================================================== starting scans
def test_admin_starts_a_scan_and_it_completes_in_the_background(client, admin):
    started = run_scan(client, admin)
    assert started["status"] == "running" and started["connection_name"] == SQLITE_CONN
    assert started["database_type"] == "sqlite" and started["schema_name"] == "main"
    assert started["sample_size"] == 100 and started["started_by"] == "admin_anita"
    done = client.get(f"/api/scans/{started['scan_id']}", headers=admin).json()
    assert done["status"] == "completed" and done["completed_at"] is not None and done["error_summary"] is None
    assert done["tables_scanned"] == 5 and done["tables_total"] == 5
    assert done["columns_scanned"] == 6 + 3 + 2 + 3 + 2
    assert done["sensitive_columns_found"] == done["high_confidence_count"] + done["medium_confidence_count"] + done["low_confidence_count"]
    assert done["sensitive_columns_found"] >= 8


def test_scan_results_for_the_bank_like_database(client, admin):
    scan = run_scan(client, admin)
    body = all_results(client, admin, scan["scan_id"])
    by = {(i["table_name"], i["column_name"]): i for i in body["items"]}
    assert body["total"] == len(body["items"]) == 16
    assert by[("customers", "emailid")]["detected_type"] == "EMAIL"
    assert by[("customers", "emailid")]["classification"] == "PII_HIGH"
    assert by[("customers", "emailid")]["confidence_level"] == "HIGH"
    assert by[("customers", "mob_no")]["detected_type"] == "MOBILE_NUMBER"
    assert by[("customers", "pan_no")]["detected_type"] == "PAN"
    assert by[("customers", "cust_nm")]["detected_type"] == "PERSON_NAME"
    assert by[("kyc_records", "aadhaar_no")]["detected_type"] == "AADHAAR"
    assert by[("cards", "card_no")]["classification"] == "FINANCIAL_CONFIDENTIAL"
    assert by[("kyc_records", "notes")]["detected_type"] == "FREE_TEXT"
    assert by[("kyc_records", "notes")]["classification"] == "REVIEW_REQUIRED"
    # the 12-digit RRN holds Aadhaar-valid digits yet must not be classified as Aadhaar or card
    assert by[("transactions", "rrn")]["detected_type"] == "TRANSACTION_REFERENCE"
    assert by[("customers", "city")]["classification"] == "NON_SENSITIVE"
    assert by[("empty_table", "emailid")]["detected_type"] == "EMAIL"  # empty table: name evidence only
    item = by[("customers", "emailid")]
    assert item["detection_reasons"] and all(isinstance(r, str) for r in item["detection_reasons"])
    assert set(item) == {"id", "connection_name", "database_type", "schema_name", "table_name", "column_name",
                         "detected_type", "classification", "confidence_score", "confidence_level",
                         "detection_reasons", "scan_id", "is_active", "created_at", "updated_at"}


def test_pg_connection_is_scanned_through_the_same_service(client, admin):
    scan = run_scan(client, admin, PG_CONN)
    assert scan["database_type"] == "postgresql" and scan["schema_name"] == "public"
    got = client.get(f"/api/scans/{scan['scan_id']}", headers=admin).json()
    assert got["status"] == "completed" and got["columns_scanned"] == 2
    items = all_results(client, admin, scan["scan_id"])["items"]
    assert {i["detected_type"] for i in items} == {"PERSON_NAME", "EMAIL"} and all(i["database_type"] == "postgresql" for i in items)


@pytest.mark.parametrize("body", [{"sample_size": 0}, {"sample_size": 501}, {"sample_size": -5}, {"sample_size": "many"},
                                  {"sql": "SELECT * FROM customers"}, {"url": "sqlite:///x.db"}, {"schema_name": ""},
                                  {"schema_name": "a\x00b"}, {"sample_size": 1.5}])
def test_invalid_start_bodies_are_rejected(client, admin, body):
    r = client.post(f"/api/scans/{SQLITE_CONN}", headers=admin, json=body)
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert client.get("/api/scans", headers=admin).json()["total"] == 0


def test_sample_size_is_applied_and_capped(client, admin):
    assert run_scan(client, admin, body={"sample_size": 7})["sample_size"] == 7
    assert run_scan(client, admin, body={"sample_size": 500})["sample_size"] == 500


@pytest.mark.parametrize("name,code", [("no_such_connection", 404), ("legacy_unregistered", 404)])
def test_unknown_connections_are_404(client, admin, name, code):
    r = client.post(f"/api/scans/{name}", headers=admin)
    assert r.status_code == code and r.json()["error"]["code"] == "connection_not_found"


@pytest.mark.parametrize("name", ["bad name", "../etc/passwd", "a" * 70, "-x", "x;drop"])
def test_invalid_connection_names_are_rejected(client, admin, name):
    assert client.post(f"/api/scans/{name}", headers=admin).status_code in (404, 422)


def test_unknown_schema_is_rejected(client, admin):
    r = client.post(f"/api/scans/{SQLITE_CONN}", headers=admin, json={"schema_name": "secret"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_identifier"
    assert client.get("/api/scans", headers=admin).json()["total"] == 0


def test_a_second_scan_while_one_is_running_is_a_409(client, env, admin):
    engine = build_meta_engine(env)
    with Session(engine) as s:
        new_run(s, SQLITE_CONN)
    engine.dispose()
    r = client.post(f"/api/scans/{SQLITE_CONN}", headers=admin)
    assert r.status_code == 409 and r.json()["error"]["code"] == "scan_in_progress"


def test_bad_scan_ids_are_rejected(client, admin):
    for bad in ["1", "not-a-uuid", "z" * 36]:
        assert client.get(f"/api/scans/{bad}", headers=admin).status_code == 422
    # an encoded traversal decodes to extra path segments: it matches no scan route at all (never a 200)
    for traversal in ["%2e%2e%2fx", "..%2f..%2fetc%2fpasswd"]:
        assert client.get(f"/api/scans/{traversal}", headers=admin).status_code in (404, 422)
    unknown = "00000000-0000-0000-0000-000000000000"
    r = client.get(f"/api/scans/{unknown}", headers=admin)
    assert r.status_code == 404 and r.json()["error"]["code"] == "scan_not_found"
    assert client.get(f"/api/scans/{unknown}/results", headers=admin).status_code == 404


# =========================================================================== failures
def test_a_failing_scan_is_reported_failed_with_a_sanitised_message(client, env, admin, pg, caplog):
    caplog.set_level(logging.DEBUG)
    pg.fail_on = "customers"
    scan = run_scan(client, admin, PG_CONN)
    got = client.get(f"/api/scans/{scan['scan_id']}", headers=admin).json()
    assert got["status"] == "failed" and got["completed_at"] and got["error_summary"] == "Scan failed: unexpected error."
    assert got["sensitive_columns_found"] == 0
    assert all_results(client, admin, scan["scan_id"])["total"] == 0
    blob = json.dumps(got) + caplog.text
    for needle in ("SECRETPW", "driver exploded", "postgresql://", PG_MARKER):
        assert needle not in blob
    # a failed scan neither blocks the next one nor hides earlier results
    pg.fail_on = None
    assert client.get(f"/api/scans/{run_scan(client, admin, PG_CONN)['scan_id']}", headers=admin).json()["status"] == "completed"


# =========================================================================== history, filters, pagination
def test_scan_history_is_paginated_filtered_and_newest_first(client, admin):
    ids = [run_scan(client, admin)["scan_id"] for _ in range(3)] + [run_scan(client, admin, PG_CONN)["scan_id"]]
    body = client.get("/api/scans", headers=admin, params={"page_size": 2}).json()
    assert body["total"] == 4 and len(body["items"]) == 2 and body["page"] == 1 and body["page_size"] == 2
    assert body["items"][0]["scan_id"] == ids[-1]
    second = client.get("/api/scans", headers=admin, params={"page_size": 2, "page": 2}).json()
    assert [i["scan_id"] for i in second["items"]] == [ids[1], ids[0]]
    only_pg = client.get("/api/scans", headers=admin, params={"connection": PG_CONN}).json()
    assert only_pg["total"] == 1 and only_pg["items"][0]["connection_name"] == PG_CONN
    assert client.get("/api/scans", headers=admin, params={"status": "completed"}).json()["total"] == 4
    assert client.get("/api/scans", headers=admin, params={"status": "failed"}).json()["total"] == 0
    for bad in [{"page": 0}, {"page_size": 0}, {"page_size": 201}, {"status": "weird"}, {"connection": "bad name"}]:
        assert client.get("/api/scans", headers=admin, params=bad).status_code == 422


def test_results_filters_and_pagination(client, admin):
    scan = run_scan(client, admin)["scan_id"]
    total = all_results(client, admin, scan)["total"]
    pages = [client.get(f"/api/scans/{scan}/results", headers=admin, params={"page": p, "page_size": 5}).json() for p in (1, 2, 3, 4)]
    assert [len(p["items"]) for p in pages] == [5, 5, 5, 1] and all(p["total"] == total for p in pages)
    ids = [i["id"] for p in pages for i in p["items"]]
    assert len(ids) == len(set(ids)) == total

    pii = all_results(client, admin, scan, classification="PII_HIGH")
    assert pii["total"] >= 4 and all(i["classification"] == "PII_HIGH" for i in pii["items"])
    assert all_results(client, admin, scan, table="cards")["total"] == 2
    emails = all_results(client, admin, scan, detected_type="EMAIL")
    assert {i["column_name"] for i in emails["items"]} == {"emailid"}
    high = all_results(client, admin, scan, confidence_level="HIGH")
    assert high["total"] and all(i["confidence_level"] == "HIGH" for i in high["items"])
    assert all_results(client, admin, scan, classification="NON_SENSITIVE", table="customers")["total"] >= 1
    combo = all_results(client, admin, scan, classification="PII_HIGH", table="customers", detected_type="PAN")
    assert [i["column_name"] for i in combo["items"]] == ["pan_no"]
    for bad in [{"classification": "TOP_SECRET"}, {"confidence_level": "EXTREME"}, {"detected_type": "SECRET"},
                {"page_size": 500}, {"table": "x\x00y"}]:
        assert client.get(f"/api/scans/{scan}/results", headers=admin, params=bad).status_code == 422


def test_sensitive_columns_returns_only_the_latest_active_classification(client, admin):
    first = run_scan(client, admin)["scan_id"]
    run_scan(client, admin, PG_CONN)
    second = run_scan(client, admin)["scan_id"]
    body = client.get("/api/sensitive-columns", headers=admin, params={"page_size": 200}).json()
    assert body["total"] == len(body["items"]) and all(i["is_active"] for i in body["items"])
    assert all(i["classification"] != "NON_SENSITIVE" for i in body["items"])  # default view
    sqlite_rows = [i for i in body["items"] if i["connection_name"] == SQLITE_CONN]
    assert {i["scan_id"] for i in sqlite_rows} == {second} and first not in {i["scan_id"] for i in body["items"]}
    keys = [(i["connection_name"], i["schema_name"], i["table_name"], i["column_name"]) for i in body["items"]]
    assert len(keys) == len(set(keys))  # no duplicate active classification

    only = client.get("/api/sensitive-columns", headers=admin, params={"connection": PG_CONN}).json()
    assert {i["connection_name"] for i in only["items"]} == {PG_CONN}
    by_type = client.get("/api/sensitive-columns", headers=admin, params={"detected_type": "PAN", "schema": "main"}).json()
    assert [i["column_name"] for i in by_type["items"]] == ["pan_no"]
    explicit = client.get("/api/sensitive-columns", headers=admin, params={"classification": "NON_SENSITIVE", "connection": SQLITE_CONN}).json()
    assert explicit["total"] >= 1 and all(i["classification"] == "NON_SENSITIVE" for i in explicit["items"])


# =========================================================================== data protection
def test_no_sampled_value_reaches_any_response_the_logs_or_the_metadata_database(client, env, admin, caplog):
    caplog.set_level(logging.DEBUG)
    bank_before = sha256(env.sqlite_target_path)
    scan = run_scan(client, admin)
    bodies = [
        client.get("/api/scans", headers=admin),
        client.get(f"/api/scans/{scan['scan_id']}", headers=admin),
        client.get(f"/api/scans/{scan['scan_id']}/results", headers=admin, params={"page_size": 200}),
        client.get("/api/sensitive-columns", headers=admin, params={"page_size": 200}),
    ]
    text = json.dumps(scan) + "".join(b.text for b in bodies)
    for s in SENTINELS:
        assert s not in text, f"value leaked into a response: {s[:12]}"
        assert s not in caplog.text, f"value leaked into logs: {s[:12]}"
    raw = Path(env.meta_db_path).read_bytes()
    for s in SENTINELS:
        assert s.encode() not in raw, f"value stored in the metadata database: {s[:12]}"
    for secret in (PG_MARKER, JWT_SECRET, str(env.sqlite_target_path), "mode=ro"):
        assert secret not in text and secret not in caplog.text
    assert sha256(env.sqlite_target_path) == bank_before  # the banking database was never written


def test_responses_are_not_cacheable(client, admin):
    scan = run_scan(client, admin)
    urls = ["/api/scans", f"/api/scans/{scan['scan_id']}", f"/api/scans/{scan['scan_id']}/results", "/api/sensitive-columns"]
    for url in urls:
        assert client.get(url, headers=admin).headers["cache-control"] == "no-store"
    assert client.post(f"/api/scans/{PG_CONN}", headers=admin).headers["cache-control"] == "no-store"


def test_scans_do_not_use_row_counts_or_write_anything_to_the_target(client, admin, pg):
    run_scan(client, admin, PG_CONN)  # the fake raises if get_row_count is ever called
    assert {c["limit"] for c in pg.calls} == {100}


def test_error_envelope_for_scan_errors_is_the_standard_one(client, admin):
    r = client.get("/api/scans/00000000-0000-0000-0000-000000000000", headers=admin)
    assert set(r.json()["error"]) == {"code", "message", "request_id"}


def test_store_helpers_ignore_connection_name_case(client, admin):
    run_scan(client, admin)
    assert client.get("/api/scans", headers=admin, params={"connection": SQLITE_CONN.upper()}).json()["total"] == 1
    assert client.post(f"/api/scans/{SQLITE_CONN.upper()}", headers=admin).status_code == 202
    assert store  # module imported for the helpers above
