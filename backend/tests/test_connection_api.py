"""Phase 2E tests: metadata-only database APIs, authentication and RBAC.

All databases are temporary files. SQLite flows go through the REAL Phase 2D factory against a temporary bank-like
file (read-only engine); PostgreSQL is a stub connector (no PostgreSQL connection, no real database, no .env use
for credentials). The supplied banking database and the real metadata database are never opened.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.api.deps import get_connector_resolver
from app.core.config import PROJECT_ROOT, Settings, clear_settings_cache
from app.core.database import build_meta_engine, reset_engine_caches
from app.core.security import (
    AuthenticationError,
    AuthUnavailableError,
    authenticate_token,
    create_access_token,
)
from app.models.meta import AppCredential, AppUser, DbConnection
from app.schemas.database import (
    ColumnSchema,
    ConnectionTestResult,
    DatabaseType,
    ForeignKeyInfo,
    IndexInfo,
    NormalizedType,
    TableSchema,
)
from app.services.database import (
    ConnectionFailedError,
    DatabaseConnector,
    SqliteConnector,
    get_connector,
)
from app.services.database.status import clear_statuses
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.credentials import hash_password
from app.services.metadata.seed import default_connection_descriptors, seed_connection_descriptors

JWT_SECRET = "unit-test-jwt-secret-0123456789-abcdefghijklmnop"
PG_MARKER = "PgPassword-MUST-NOT-LEAK-12345"
SENTINELS = ("SENTINEL-NAME-Zed Quill", "SENTINEL-EMAIL-zed@example.test", "SENTINEL-PAN-ABCDE1234F")
PG_CONN = "saffron_bank_postgresql"
SQLITE_CONN = "saffron_bank_sqlite"


# --------------------------------------------------------------------------- stub PostgreSQL connector
def _table(name: str, schema: str = "public", db: str = "saffron_bank") -> TableSchema:
    fk = ForeignKeyInfo(name="fk_owner", constrained_columns=["owner_id"], referred_table="owners",
                        referred_columns=["id"])
    return TableSchema(
        database_name=db, database_type=DatabaseType.POSTGRESQL, schema_name=schema, table_name=name,
        columns=[
            ColumnSchema(name="id", original_type="INTEGER", normalized_type=NormalizedType.INTEGER, nullable=False,
                         primary_key=True, primary_key_position=1),
            ColumnSchema(name="owner_id", original_type="INTEGER", normalized_type=NormalizedType.INTEGER,
                         nullable=True, foreign_keys=[fk]),
        ],
        primary_keys=["id"], foreign_keys=[fk],
        indexes=[IndexInfo(name="ix_owner", columns=["owner_id"])],
    )


class StubConnector(DatabaseConnector):
    database_type = DatabaseType.POSTGRESQL

    def __init__(self, *, tables=("a", "b"), test_result=None, test_exc=None, list_exc=None):
        self.tables = list(tables)
        self.test_result = test_result or ConnectionTestResult(
            ok=True, database_type=DatabaseType.POSTGRESQL, database_name="saffron_bank",
            server_version="16.4", read_only=True, current_user="maskx_reader")
        self.test_exc, self.list_exc = test_exc, list_exc
        self.sample_calls = 0

    database_name = property(lambda self: "saffron_bank")
    default_schema = property(lambda self: "public")

    def test_connection(self):
        if self.test_exc:
            raise self.test_exc
        return self.test_result

    def list_schemas(self):
        return ["audit", "public"]

    def list_tables(self, schema=None):
        if self.list_exc:
            raise self.list_exc
        return sorted(self.tables)

    def get_table_schema(self, table_name, schema=None):
        return _table(table_name, schema or "public")

    def get_all_schemas(self, schema=None):
        return [_table(t, schema or "public") for t in sorted(self.tables)]

    def get_row_count(self, table_name, schema=None):  # pragma: no cover
        raise AssertionError("row counts must not be used by the metadata APIs")

    def get_primary_keys(self, table_name, schema=None):  # pragma: no cover
        return ["id"]

    def get_foreign_keys(self, table_name, schema=None):  # pragma: no cover
        return []

    def get_indexes(self, table_name, schema=None):  # pragma: no cover
        return []

    def sample_rows(self, *a, **k):  # pragma: no cover
        self.sample_calls += 1
        raise AssertionError("sample_rows must never be used by the metadata APIs")


# --------------------------------------------------------------------------- environment
@pytest.fixture
def env(monkeypatch, tmp_path):
    bank = tmp_path / "bank" / "mini_bank.db"
    bank.parent.mkdir()
    con = sqlite3.connect(bank)
    con.executescript(
        """
        CREATE TABLE customers (customer_id VARCHAR(16) PRIMARY KEY, full_name VARCHAR(80) NOT NULL,
                                email VARCHAR(120) UNIQUE, pan VARCHAR(10), dob DATE);
        CREATE TABLE accounts (account_no VARCHAR(16) PRIMARY KEY,
                               customer_id VARCHAR(16) NOT NULL REFERENCES customers(customer_id),
                               balance DECIMAL(15,2));
        CREATE INDEX ix_accounts_customer ON accounts(customer_id);
        CREATE TABLE cards ("CARD_REF" VARCHAR(16) PRIMARY KEY, "Customer ID" TEXT);
        """
    )
    con.execute("INSERT INTO customers VALUES ('C1', 'SENTINEL-NAME-Zed Quill', 'SENTINEL-EMAIL-zed@example.test', "
                "'SENTINEL-PAN-ABCDE1234F', '1990-01-01')")
    con.execute("INSERT INTO accounts VALUES ('A1', 'C1', 98765.43)")
    con.execute("INSERT INTO cards VALUES ('K1', 'C1')")
    con.commit()
    con.close()

    meta = tmp_path / "data" / "maskx_meta.db"
    monkeypatch.setenv("META_DB_PATH", str(meta))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(bank))
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("PG_PASSWORD", PG_MARKER)
    clear_settings_cache()
    reset_engine_caches()
    clear_statuses()
    settings = Settings(_env_file=None)
    initialize_meta_database(settings)
    engine = build_meta_engine(settings)
    with Session(engine) as s:
        for username, role, active in [
            ("admin_anita", "Admin", True),
            ("support_sam", "Support", True),
            ("analyst_ana", "Analyst", True),
            ("admin_gone", "Admin", False),
        ]:
            s.add(AppUser(username=username, display_name=username.title(), role=role, is_active=active))
        seed_connection_descriptors(s, default_connection_descriptors(settings))
        s.add(DbConnection(name="legacy_sqlite", db_type="sqlite", sqlite_path="data/legacy.db", is_active=False))
        s.commit()
    engine.dispose()
    yield settings
    clear_statuses()


@pytest.fixture
def stub():
    return StubConnector()


@pytest.fixture
def client(env, stub):
    from app.main import create_app

    app = create_app()

    def resolver(name, session):
        return stub if name == PG_CONN else get_connector(name, session)

    app.dependency_overrides[get_connector_resolver] = lambda: resolver
    with TestClient(app) as c:
        yield c


def token_for(env, username: str, **kw) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(username, env, **kw)}"}


@pytest.fixture
def admin(env):
    return token_for(env, "admin_anita")


def walk(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk(v)


# =========================================================================== authentication
PROTECTED = [("get", "/api/connections"), ("post", f"/api/connections/{SQLITE_CONN}/test"),
             ("get", f"/api/connections/{SQLITE_CONN}/schema")]


@pytest.mark.parametrize("method,url", PROTECTED)
def test_unauthenticated_requests_are_denied(client, method, url):
    r = getattr(client, method)(url)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"
    assert r.json()["error"]["code"] == "not_authenticated"


@pytest.mark.parametrize("method,url", PROTECTED)
def test_bad_tokens_are_denied_identically(client, env, method, url):
    now = datetime.now(timezone.utc)
    good = {"sub": "admin_anita", "iat": now, "exp": now + timedelta(minutes=5)}
    candidates = {
        "garbage": "not-a-jwt",
        "wrong_secret": jwt.encode(good, "x" * 40, algorithm="HS256"),
        "expired": jwt.encode({**good, "exp": now - timedelta(minutes=1)}, JWT_SECRET, algorithm="HS256"),
        "no_exp": jwt.encode({"sub": "admin_anita", "iat": now}, JWT_SECRET, algorithm="HS256"),
        "no_sub": jwt.encode({"iat": now, "exp": now + timedelta(minutes=5)}, JWT_SECRET, algorithm="HS256"),
        "other_alg": jwt.encode(good, JWT_SECRET, algorithm="HS512"),
        "alg_none": jwt.encode(good, None, algorithm="none"),
        "unknown_user": jwt.encode({**good, "sub": "nobody_here"}, JWT_SECRET, algorithm="HS256"),
        "inactive_user": jwt.encode({**good, "sub": "admin_gone"}, JWT_SECRET, algorithm="HS256"),
        "numeric_sub": jwt.encode({**good, "sub": 5}, JWT_SECRET, algorithm="HS256"),
        "huge": "a" * 10_000,
    }
    bodies = set()
    for label, tok in candidates.items():
        r = getattr(client, method)(url, headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 401, label
        bodies.add(r.json()["error"]["message"])
    assert len(bodies) == 1  # no oracle: every failure looks the same


def test_wrong_scheme_and_empty_bearer_are_denied(client):
    assert client.get("/api/connections", headers={"Authorization": "Basic YWRtaW46YWRtaW4="}).status_code == 401
    assert client.get("/api/connections", headers={"Authorization": "Bearer "}).status_code == 401
    assert client.get("/api/connections", headers={"Authorization": "Bearer"}).status_code == 401


def test_query_string_tokens_are_not_accepted(client, env):
    tok = create_access_token("admin_anita", env)
    assert client.get(f"/api/connections?token={tok}&access_token={tok}").status_code == 401


@pytest.mark.parametrize("secret", ["", "short-secret"])
def test_fails_closed_when_jwt_secret_missing_or_weak(env, monkeypatch, stub, secret):
    token = create_access_token("admin_anita", env)  # signed with the strong secret first
    monkeypatch.setenv("JWT_SECRET", secret)
    clear_settings_cache()
    from app.main import create_app

    c = TestClient(create_app())
    r = c.get("/api/connections", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "auth_unavailable"
    assert secret not in r.text or secret == ""


def test_fails_closed_when_metadata_db_missing_and_does_not_create_it(env, monkeypatch, tmp_path):
    missing = tmp_path / "nowhere" / "maskx_meta.db"
    token = create_access_token("admin_anita", env)
    monkeypatch.setenv("META_DB_PATH", str(missing))
    clear_settings_cache()
    reset_engine_caches()
    from app.main import create_app

    c = TestClient(create_app())
    r = c.get("/api/connections", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "auth_unavailable"
    assert not missing.exists() and not missing.parent.exists()


def test_authenticate_token_unit(env):
    engine = build_meta_engine(env)
    with Session(engine) as s:
        user = authenticate_token(create_access_token("support_sam", env), env, s)
        assert (user.username, user.role) == ("support_sam", "Support")
        with pytest.raises(AuthenticationError):
            authenticate_token("", env, s)
    engine.dispose()
    weak = Settings(_env_file=None, jwt_secret="short")
    with pytest.raises(AuthUnavailableError):
        create_access_token("x", weak)


# =========================================================================== authorization (RBAC)
def test_any_authenticated_role_can_list(client, env):
    for user in ("admin_anita", "support_sam", "analyst_ana"):
        assert client.get("/api/connections", headers=token_for(env, user)).status_code == 200


@pytest.mark.parametrize("user", ["support_sam", "analyst_ana"])
@pytest.mark.parametrize("method,url", PROTECTED[1:])
def test_non_admins_cannot_test_or_inspect(client, env, stub, user, method, url):
    r = getattr(client, method)(url, headers=token_for(env, user))
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    r = getattr(client, method)(url.replace(SQLITE_CONN, PG_CONN), headers=token_for(env, user))
    assert r.status_code == 403
    assert stub.sample_calls == 0


def test_admin_can_test_and_inspect(client, admin):
    assert client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin).status_code == 200
    assert client.get(f"/api/connections/{SQLITE_CONN}/schema", headers=admin).status_code == 200


def test_role_is_read_from_the_database_not_the_token(client, env):
    headers = token_for(env, "admin_anita")
    assert client.post(f"/api/connections/{SQLITE_CONN}/test", headers=headers).status_code == 200
    engine = build_meta_engine(env)
    with Session(engine) as s:
        s.query(AppUser).filter_by(username="admin_anita").one().role = "Analyst"
        s.commit()
    assert client.post(f"/api/connections/{SQLITE_CONN}/test", headers=headers).status_code == 403
    with Session(engine) as s:
        s.query(AppUser).filter_by(username="admin_anita").one().is_active = False
        s.commit()
    assert client.get("/api/connections", headers=headers).status_code == 401
    engine.dispose()


def test_a_token_claiming_a_role_gains_nothing(client, env):
    now = datetime.now(timezone.utc)
    tok = jwt.encode({"sub": "analyst_ana", "role": "Admin", "iat": now, "exp": now + timedelta(minutes=5)},
                     JWT_SECRET, algorithm="HS256")
    r = client.post(f"/api/connections/{SQLITE_CONN}/test", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403


# =========================================================================== GET /api/connections
def test_list_connections(client, admin):
    r = client.get("/api/connections", headers=admin)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 2 and r.headers["cache-control"] == "no-store"
    by_name = {c["name"]: c for c in body["items"]}
    assert set(by_name) == {SQLITE_CONN, PG_CONN}  # inactive 'legacy_sqlite' is excluded
    sq, pg = by_name[SQLITE_CONN], by_name[PG_CONN]
    assert sq["database_type"] == "sqlite" and sq["database_name"] == "mini_bank"
    assert sq["display_name"] == "Mini Bank (SQLite)" and sq["host"] is None and sq["port"] is None
    assert pg["database_type"] == "postgresql" and pg["database_name"] == "saffron_bank"
    assert pg["host"] and isinstance(pg["port"], int) and pg["is_active"] is True
    assert sq["status"] is None and pg["status"] is None  # nothing tested yet: nothing is claimed


def test_list_never_leaks_paths_or_credentials(client, admin, env):
    text = client.get("/api/connections", headers=admin).text
    for needle in (PG_MARKER, JWT_SECRET, str(env.sqlite_target_path), str(env.meta_db_path), "sqlite_path",
                   "password", "postgresql+psycopg2", "://", "maskx_reader", "data/legacy.db"):
        assert needle not in text


def test_list_response_fields_are_whitelisted(client, admin):
    item = client.get("/api/connections", headers=admin).json()["items"][0]
    assert set(item) == {"name", "display_name", "database_type", "host", "port", "database_name", "is_active",
                         "status"}


def test_known_status_appears_after_a_test(client, admin):
    client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin)
    items = {c["name"]: c for c in client.get("/api/connections", headers=admin).json()["items"]}
    status = items[SQLITE_CONN]["status"]
    assert status["ok"] is True and status["response_time_ms"] >= 0 and status["tested_at"]
    assert status["error_category"] is None and items[PG_CONN]["status"] is None


def test_known_failed_status_is_recorded(client, admin, stub):
    stub.test_result = ConnectionTestResult(ok=False, database_type=DatabaseType.POSTGRESQL, database_name="x",
                                            error="could not connect to or query the database (operational error)")
    client.post(f"/api/connections/{PG_CONN}/test", headers=admin)
    items = {c["name"]: c for c in client.get("/api/connections", headers=admin).json()["items"]}
    assert items[PG_CONN]["status"]["ok"] is False
    assert items[PG_CONN]["status"]["error_category"] == "connection_failed"


# =========================================================================== name / identifier validation
@pytest.mark.parametrize("bad", ["bad name", "a;b", "a'b", "-leading", ".dot", "x" * 65, "a%00b", "a%0Ab"])
def test_invalid_connection_names_are_rejected(client, admin, bad):
    for method, suffix in (("post", "/test"), ("get", "/schema")):
        r = getattr(client, method)(f"/api/connections/{bad}{suffix}", headers=admin)
        assert r.status_code in (404, 422), (bad, r.status_code)
        assert r.status_code != 500
    assert client.post(f"/api/connections/{'x' * 65}/test", headers=admin).status_code == 422
    assert client.post("/api/connections/bad%20name/test", headers=admin).status_code == 422


def test_path_traversal_and_urls_are_not_connection_names(client, admin):
    for bad in ("..%2f..%2fetc%2fpasswd", "postgresql%3A%2F%2Fevil%2Fdb", "file%3A%2Fetc%2Fpasswd"):
        r = client.get(f"/api/connections/{bad}/schema", headers=admin)
        assert r.status_code in (404, 422)


def test_unknown_connection_is_404_and_does_not_echo_input(client, admin):
    for method, suffix in (("post", "/test"), ("get", "/schema")):
        r = getattr(client, method)(f"/api/connections/ghost_db{suffix}", headers=admin)
        assert r.status_code == 404 and r.json()["error"]["code"] == "connection_not_found"
        assert "ghost_db" not in r.text


def test_inactive_connection_is_404(client, admin):
    for method, suffix in (("post", "/test"), ("get", "/schema")):
        r = getattr(client, method)(f"/api/connections/legacy_sqlite{suffix}", headers=admin)
        assert r.status_code == 404 and r.json()["error"]["code"] == "connection_not_found"


def test_connection_names_are_case_insensitive(client, admin):
    assert client.post("/api/connections/SAFFRON_BANK_SQLITE/test", headers=admin).json()["ok"] is True


def test_no_route_accepts_urls_hosts_or_bodies(client, admin):
    paths = client.get("/api/openapi.json").json()["paths"]
    conn_routes = {(p, m) for p, ops in paths.items() if p.startswith("/api/connections") for m in ops}
    assert conn_routes == {("/api/connections", "get"), ("/api/connections/{name}/test", "post"),
                           ("/api/connections/{name}/schema", "get")}
    assert "requestBody" not in paths["/api/connections/{name}/test"]["post"]
    schema_params = {p["name"] for p in paths["/api/connections/{name}/schema"]["get"]["parameters"]}
    assert schema_params == {"name", "schema"}
    # no query / sample / sql endpoint exists on the connections API, and (Phase 4B.5) the ONLY such route anywhere
    # is the authenticated SQL Playground endpoint
    assert not any(w in p for p in paths if p.startswith("/api/connections") for w in ("query", "sql", "sample", "rows", "execute"))
    assert {p for p in paths if any(w in p for w in ("query", "sql", "sample", "rows", "execute"))} == {"/api/query/execute"}
    # a body is ignored: the target can only be chosen by registered name
    r = client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin,
                    json={"url": "postgresql://saffron:x@evil/db", "host": "evil", "sqlite_path": "/etc/passwd"})
    assert r.status_code == 200 and "evil" not in r.text


# =========================================================================== POST /test
def test_sqlite_connection_test_success(client, admin):
    r = client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["ok"] is True and body["database_type"] == "sqlite" and body["database_name"] == "mini_bank"
    assert body["read_only"] is True and body["server_version"] and body["error_category"] is None
    assert body["response_time_ms"] >= 0 and body["tested_at"] and "read-only" in body["message"]
    assert set(body) == {"name", "ok", "database_type", "database_name", "server_version", "read_only",
                         "error_category", "message", "response_time_ms", "tested_at"}


def test_postgres_connection_test_success_via_stub(client, admin):
    body = client.post(f"/api/connections/{PG_CONN}/test", headers=admin).json()
    assert body["ok"] and body["database_type"] == "postgresql" and body["server_version"] == "16.4"
    assert "maskx_reader" not in json.dumps(body)  # role name is not part of the response


@pytest.mark.parametrize("result,category", [
    (ConnectionTestResult(ok=False, database_type=DatabaseType.POSTGRESQL, database_name="saffron_bank",
                          error="could not connect to or query the database (operational error)"),
     "connection_failed"),
    (ConnectionTestResult(ok=False, database_type=DatabaseType.POSTGRESQL, database_name="saffron_bank",
                          server_version="16.4", read_only=False, current_user="saffron",
                          error="connected as an unexpected role (expected 'maskx_reader')"),
     "safety_check_failed"),
])
def test_failed_connection_test_is_a_200_with_category(client, admin, stub, result, category):
    stub.test_result = result
    r = client.post(f"/api/connections/{PG_CONN}/test", headers=admin)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False and body["error_category"] == category and body["message"]
    assert body["server_version"] is None  # nothing about a failed/unsafe session is reported
    assert "saffron\"" not in r.text.replace("saffron_bank", "")


def test_unexpected_exception_is_sanitised_and_not_logged_with_secrets(client, admin, stub, caplog):
    caplog.set_level(logging.DEBUG)
    stub.test_exc = RuntimeError(f"boom postgresql://saffron:{PG_MARKER}@127.0.0.1/db password={PG_MARKER}")
    r = client.post(f"/api/connections/{PG_CONN}/test", headers=admin)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False and body["error_category"] == "internal_error"
    assert PG_MARKER not in r.text and "boom" not in r.text and "Traceback" not in r.text
    assert PG_MARKER not in caplog.text and "boom" not in caplog.text


def test_configuration_error_is_reported(client, admin, env):
    engine = build_meta_engine(env)
    with Session(engine) as s:
        s.query(DbConnection).filter_by(name=SQLITE_CONN).one().sqlite_path = "elsewhere/other.db"
        s.commit()
    engine.dispose()
    body = client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin).json()
    assert body["ok"] is False and body["error_category"] == "configuration_error"
    assert "elsewhere" not in json.dumps(body)


def test_real_connection_failure_is_sanitised(client, admin, env, tmp_path):
    env.sqlite_target_path.unlink()  # the file disappears: a real OperationalError inside the connector
    r = client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False and body["error_category"] == "connection_failed"
    assert "mini_bank.db" not in r.text and str(tmp_path) not in r.text and "unable to open" not in r.text


def test_connection_test_does_not_modify_the_target(client, admin, env):
    before = env.sqlite_target_path.read_bytes()
    client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin)
    client.get(f"/api/connections/{SQLITE_CONN}/schema", headers=admin)
    assert env.sqlite_target_path.read_bytes() == before


# =========================================================================== GET /schema
def test_sqlite_schema_inspection(client, admin, monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("sample_rows must not be called by the schema API")

    monkeypatch.setattr(SqliteConnector, "sample_rows", forbidden)
    monkeypatch.setattr(SqliteConnector, "get_row_count", forbidden)
    r = client.get(f"/api/connections/{SQLITE_CONN}/schema", headers=admin)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert (body["database_name"], body["database_type"], body["schema_name"]) == ("mini_bank", "sqlite", "main")
    assert body["available_schemas"] == ["main"] and body["table_count"] == 3 and body["truncated"] is False
    tables = {t["table_name"]: t for t in body["tables"]}
    assert set(tables) == {"accounts", "cards", "customers"}
    acct = tables["accounts"]
    cols = {c["name"]: c for c in acct["columns"]}
    assert cols["balance"]["original_type"] == "DECIMAL(15,2)" and cols["balance"]["normalized_type"] == "DECIMAL"
    assert cols["account_no"]["primary_key"] is True and cols["customer_id"]["nullable"] is False
    assert acct["primary_keys"] == ["account_no"]
    assert acct["foreign_keys"][0]["referred_table"] == "customers"
    assert any(i["name"] == "ix_accounts_customer" for i in acct["indexes"])
    assert [c["name"] for c in tables["cards"]["columns"]] == ["CARD_REF", "Customer ID"]  # quoted/uppercase


def test_schema_filter(client, admin):
    assert client.get(f"/api/connections/{SQLITE_CONN}/schema?schema=main", headers=admin).status_code == 200
    for bad in ("other", "MAIN", "main;drop", "x" * 129, "a%00b"):
        r = client.get(f"/api/connections/{SQLITE_CONN}/schema?schema={bad}", headers=admin)
        assert r.status_code in (400, 422), bad
    r = client.get(f"/api/connections/{SQLITE_CONN}/schema?schema=other", headers=admin)
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_identifier"
    assert client.get(f"/api/connections/{SQLITE_CONN}/schema?schema=", headers=admin).status_code == 422


def test_postgres_schema_with_schema_selection(client, admin):
    body = client.get(f"/api/connections/{PG_CONN}/schema", headers=admin).json()
    assert body["schema_name"] == "public" and body["available_schemas"] == ["audit", "public"]
    audit = client.get(f"/api/connections/{PG_CONN}/schema?schema=audit", headers=admin).json()
    assert audit["schema_name"] == "audit" and {t["schema_name"] for t in audit["tables"]} == {"audit"}
    assert client.get(f"/api/connections/{PG_CONN}/schema?schema=nope", headers=admin).status_code == 400


def test_schema_response_is_truncated_safely(client, admin, stub):
    stub.tables = [f"t{i:04d}" for i in range(501)]
    body = client.get(f"/api/connections/{PG_CONN}/schema", headers=admin).json()
    assert body["truncated"] is True and body["table_count"] == 501 and len(body["tables"]) == 500


def test_schema_response_has_no_row_data_or_sql(client, admin, stub):
    for conn in (SQLITE_CONN, PG_CONN):
        r = client.get(f"/api/connections/{conn}/schema", headers=admin)
        for s in SENTINELS + ("98765.43",):
            assert s not in r.text
        keys = set(walk(r.json()))
        assert not keys & {"rows", "sample", "samples", "values", "sql", "query", "data", "records"}
        assert keys <= {"connection", "database_name", "database_type", "schema_name", "available_schemas",
                        "table_count", "truncated", "tables", "table_name", "columns", "primary_keys",
                        "foreign_keys", "indexes", "name", "original_type", "normalized_type", "nullable",
                        "primary_key", "primary_key_position", "default", "length", "precision", "scale",
                        "constrained_columns", "referred_schema", "referred_table", "referred_columns",
                        "unique", "includes_expression", "source"}
    assert stub.sample_calls == 0


def test_connector_errors_are_sanitised(client, admin, stub):
    stub.list_exc = ConnectionFailedError("Database unavailable: could not connect or query (operational error).")
    r = client.get(f"/api/connections/{PG_CONN}/schema", headers=admin)
    assert r.status_code == 503 and r.json()["error"]["code"] == "database_unavailable"
    assert PG_MARKER not in r.text and "Traceback" not in r.text and "127.0.0.1" not in r.text
    assert r.json()["error"]["request_id"]


def test_unexpected_server_error_has_no_details(env, stub, admin):
    from app.main import create_app

    app = create_app()
    stub.list_exc = RuntimeError(f"postgresql://saffron:{PG_MARKER}@host/db")
    app.dependency_overrides[get_connector_resolver] = lambda: (lambda n, s: stub)
    r = TestClient(app, raise_server_exceptions=False).get(f"/api/connections/{PG_CONN}/schema", headers=admin)
    assert r.status_code == 500 and PG_MARKER not in r.text and "RuntimeError" not in r.text
    assert r.json()["error"]["code"] == "internal_error"


# =========================================================================== redaction across every response
def test_no_secret_appears_in_any_response(client, admin, stub, env):
    texts = []
    for method, url in [("get", "/api/connections"), ("post", f"/api/connections/{SQLITE_CONN}/test"),
                        ("post", f"/api/connections/{PG_CONN}/test"), ("get", f"/api/connections/{SQLITE_CONN}/schema"),
                        ("get", f"/api/connections/{PG_CONN}/schema"), ("get", "/api/connections/ghost/schema"),
                        ("get", "/api/health")]:
        r = getattr(client, method)(url, headers=admin)
        texts.append(r.text + json.dumps(dict(r.headers)))
    texts.append(client.get("/api/connections").text)
    blob = "\n".join(texts)
    token = admin["Authorization"].split()[1]
    for secret in (PG_MARKER, JWT_SECRET, token, "$2b$"):
        assert secret not in blob


def test_credentials_never_reach_the_logs(client, admin, caplog):
    caplog.set_level(logging.DEBUG)
    token = admin["Authorization"].split()[1]
    client.post(f"/api/connections/{SQLITE_CONN}/test", headers=admin)
    client.get(f"/api/connections/{SQLITE_CONN}/schema", headers=admin)
    client.get("/api/connections", headers={"Authorization": "Bearer bad.token.value"})
    for secret in (PG_MARKER, JWT_SECRET, token):
        assert secret not in caplog.text


# =========================================================================== operator token script
def load_script():
    path = PROJECT_ROOT / "scripts" / "issue_access_token.py"
    spec = importlib.util.spec_from_file_location("issue_access_token_under_test", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def credentials(env):
    engine = build_meta_engine(env)
    with Session(engine) as s:
        for u in s.query(AppUser).all():
            s.add(AppCredential(user_id=u.id, password_hash=hash_password("Correct-Horse-Battery-9", rounds=4)))
        s.commit()
    engine.dispose()


def run_script(env, username, password, minutes=None, interactive=True):
    script = load_script()
    out: list[str] = []
    args = script.build_parser().parse_args(["--username", username] + (["--minutes", str(minutes)] if minutes else []))
    code = script.run(args, settings=env, prompt=lambda _: password, interactive=interactive, out=out.append)
    return code, out


def test_token_script_issues_a_working_token(env, credentials, client):
    code, out = run_script(env, "admin_anita", "Correct-Horse-Battery-9", minutes=5)
    assert code == 0 and len(out) == 1
    claims = jwt.decode(out[0], JWT_SECRET, algorithms=["HS256"])
    assert claims["sub"] == "admin_anita" and "role" not in claims
    assert 0 < claims["exp"] - claims["iat"] <= 300
    assert client.get("/api/connections", headers={"Authorization": f"Bearer {out[0]}"}).status_code == 200


@pytest.mark.parametrize("username,password", [
    ("admin_anita", "wrong-password-123"), ("nobody_here", "Correct-Horse-Battery-9"),
    ("admin_gone", "Correct-Horse-Battery-9"),
])
def test_token_script_refuses_without_revealing_why(env, credentials, username, password):
    script = load_script()
    with pytest.raises(Exception) as exc:
        run_script(env, username, password)
    assert "Authentication failed" in str(exc.value) and password not in str(exc.value)
    assert script  # module loaded


def test_token_script_requires_interactive_terminal_and_sane_lifetime(env, credentials):
    with pytest.raises(Exception, match="interactive"):
        run_script(env, "admin_anita", "x", interactive=False)
    with pytest.raises(Exception, match="--minutes"):
        run_script(env, "admin_anita", "Correct-Horse-Battery-9", minutes=100000)


def test_token_script_refuses_without_a_strong_secret(env, credentials, monkeypatch):
    weak = Settings(_env_file=None, jwt_secret="short")
    with pytest.raises(AuthUnavailableError):
        run_script(weak, "admin_anita", "Correct-Horse-Battery-9")


def test_token_script_does_not_create_a_missing_metadata_db(env, tmp_path):
    missing = Settings(_env_file=None, meta_db_path=tmp_path / "zzz" / "maskx_meta.db", jwt_secret=JWT_SECRET)
    with pytest.raises(Exception):
        run_script(missing, "admin_anita", "Correct-Horse-Battery-9")
    assert not (tmp_path / "zzz").exists()


# =========================================================================== regression: `scale` field name (PG vs SQLite)
COLUMN_FIELDS = set(ColumnSchema.model_fields)
SCALE_NOTES = "precision/scale are null for non-numeric types; scale is null for NUMERIC(p) without a scale"


def _real_postgres_connector(monkeypatch, tables):
    """The REAL PostgresConnector / Inspector-based pipeline with a fake inspector (no PostgreSQL connection)."""
    from contextlib import contextmanager

    from sqlalchemy import create_engine
    from sqlalchemy.sql import sqltypes

    from app.services.database import PostgresConnector
    from app.services.database import base as base_module

    class Insp:
        def get_schema_names(self):
            return ["public"]

        def get_table_names(self, schema=None):
            return list(tables)

        def get_columns(self, table, schema=None):
            return tables[table]

        def get_pk_constraint(self, table, schema=None):
            return {"constrained_columns": ["txn_id"]}

        def get_foreign_keys(self, table, schema=None):
            return []

        def get_indexes(self, table, schema=None):
            return []

        def get_unique_constraints(self, table, schema=None):
            return []

    connector = PostgresConnector(create_engine("postgresql+psycopg2://maskx_reader:x@127.0.0.1:1/saffron_bank"))

    sentinel = object()
    real_inspect = base_module.inspect

    @contextmanager
    def fake_connection():
        yield sentinel

    connector._connection = fake_connection
    # only the fake PostgreSQL connection gets the fake inspector; SQLite connections keep the real one
    monkeypatch.setattr(base_module, "inspect", lambda c: Insp() if c is sentinel else real_inspect(c))
    return connector, sqltypes


def _col(name, sa_type, nullable=True):
    return {"name": name, "type": sa_type, "nullable": nullable, "default": None}


@pytest.fixture
def pg_transactions_client(env, monkeypatch):
    from sqlalchemy.sql import sqltypes

    from app.main import create_app

    tables = {
        "transactions": [
            _col("txn_id", sqltypes.VARCHAR(16), False),
            _col("amount_inr", sqltypes.NUMERIC(15, 2)),      # precision + scale
            _col("bal_after", sqltypes.NUMERIC(10)),            # precision, no scale
            _col("rrn", sqltypes.VARCHAR(12)),                  # non-numeric: precision/scale null
            _col("txn_ts", sqltypes.TIMESTAMP()),
        ]
    }
    connector, _ = _real_postgres_connector(monkeypatch, tables)
    app = create_app()
    app.dependency_overrides[get_connector_resolver] = lambda: (lambda n, s: connector if n == PG_CONN else get_connector(n, s))
    return TestClient(app)


def _columns(body, table):
    return {c["name"]: c for t in body["tables"] if t["table_name"] == table for c in t["columns"]}


def test_postgres_schema_response_uses_scale_and_never_sccale(pg_transactions_client, admin):
    r = pg_transactions_client.get(f"/api/connections/{PG_CONN}/schema", headers=admin)
    assert r.status_code == 200
    assert "sccale" not in r.text.lower()
    cols = _columns(r.json(), "transactions")

    rrn = cols["rrn"]  # the column named in the bug report
    assert "scale" in rrn and "sccale" not in rrn
    assert rrn["original_type"] == "VARCHAR(12)" and rrn["length"] == 12
    assert rrn["precision"] is None and rrn["scale"] is None  # null scale

    amount = cols["amount_inr"]  # non-null scale
    assert (amount["precision"], amount["scale"]) == (15, 2)
    assert cols["bal_after"]["precision"] == 10 and cols["bal_after"]["scale"] is None

    for name, col in cols.items():  # exact, unchanged response structure; no duplicate / misspelled keys
        assert set(col) == COLUMN_FIELDS, name


def test_sqlite_schema_response_still_returns_scale(client, env, admin):
    import sqlite3

    con = sqlite3.connect(env.sqlite_target_path)  # temp copy created by the fixture, never the banking file
    con.execute('CREATE TABLE transactions (txn_id VARCHAR(16) PRIMARY KEY, amount_inr DECIMAL(15,2), '
                'bal_after DECIMAL(10), "rrn" VARCHAR(12))')
    con.commit()
    con.close()
    r = client.get(f"/api/connections/{SQLITE_CONN}/schema", headers=admin)
    assert r.status_code == 200 and "sccale" not in r.text.lower()
    cols = _columns(r.json(), "transactions")
    assert (cols["amount_inr"]["precision"], cols["amount_inr"]["scale"]) == (15, 2)
    assert cols["bal_after"]["precision"] == 10 and cols["bal_after"]["scale"] is None
    assert cols["rrn"]["scale"] is None and "scale" in cols["rrn"] and "sccale" not in cols["rrn"]
    assert all(set(c) == COLUMN_FIELDS for c in cols.values())


def test_postgres_and_sqlite_column_payloads_have_identical_keys(pg_transactions_client, client, admin, env):
    import sqlite3

    con = sqlite3.connect(env.sqlite_target_path)
    con.execute('CREATE TABLE transactions (txn_id VARCHAR(16) PRIMARY KEY, "rrn" VARCHAR(12))')
    con.commit()
    con.close()
    pg = _columns(pg_transactions_client.get(f"/api/connections/{PG_CONN}/schema", headers=admin).json(),
                  "transactions")
    sq = _columns(client.get(f"/api/connections/{SQLITE_CONN}/schema", headers=admin).json(), "transactions")
    assert set(pg["rrn"]) == set(sq["rrn"]) == COLUMN_FIELDS
    assert pg["rrn"]["scale"] == sq["rrn"]["scale"] is None


def test_openapi_schema_declares_scale_only(client):
    spec = client.get("/api/openapi.json").json()
    props = spec["components"]["schemas"]["ColumnSchema"]["properties"]
    assert "scale" in props and "sccale" not in props and set(props) == COLUMN_FIELDS


def test_no_misspelled_scale_anywhere_in_backend_sources():
    root = PROJECT_ROOT / "backend" / "app"
    needle = "sc" + "cale"  # built dynamically so this file does not match itself
    offenders = [str(p) for p in root.rglob("*.py")
                 if ".venv" not in p.parts and "__pycache__" not in p.parts and needle in p.read_text(encoding="utf-8")]
    assert offenders == []
