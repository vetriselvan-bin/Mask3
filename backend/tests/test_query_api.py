"""Phase 4B.5 tests: ``POST /api/query/execute`` (the secure SQL Playground API).

Everything is synthetic and disposable: a tiny SQLite "banking" file, a schema-v4 metadata database and a fixed JWT
secret, all under pytest's tmp_path, driven through FastAPI's TestClient with the REAL authentication code, the REAL
Phase 4B.2-4B.4 pipeline and the REAL audit writer. The real databases, PostgreSQL and ``.env`` are never opened.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
import sqlite3
from datetime import datetime, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.api.query as query_api
from app.api.query import QueryRuntime, get_query_runtime, reset_query_limiter
from app.core.config import Settings, clear_settings_cache
from app.core.database import get_meta_engine, reset_engine_caches
from app.core.security import create_access_token
from app.models.meta import AppUser
from app.services.audit import QueryAuditWriter
from app.services.query_execution import ExecutionErrorCode, QueryExecutionError
from app.services.query_execution.types import ColumnMeta, QueryResult
from tests.qe_fixtures import (  # noqa: F401  (fixtures)
    AADHAAR,
    CONN,
    EMAILS,
    INACTIVE,
    NAMES,
    SECRET,
    factory,
    meta_engine,
    rules,
    settings,
    tagged,
    target_engine,
)

JWT_SECRET = "unit-test-jwt-secret-0123456789-abcdefghijklmnop"
PG_MARKER = "PgPassword-MUST-NOT-LEAK-12345"
ADMIN, SUPPORT, ANALYST, RETIRED = "admin_anita", "support_sam", "analyst_ana", "retired_rita"
PARAM_SENTINEL = "B-SENTINEL-PARAM-77"
SQL_SENTINEL = "sentinel_table_zz"
URL = "/api/query/execute"
ALL_RAW = [*EMAILS, *NAMES, *AADHAAR]


# ---------------------------------------------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------------------------------------------
@pytest.fixture
def env(settings, tagged, rules, meta_engine, monkeypatch):
    monkeypatch.setitem(Settings.model_config, "env_file", None)  # never read the real .env
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("HMAC_SECRET", SECRET)
    monkeypatch.setenv("PG_PASSWORD", PG_MARKER)
    monkeypatch.setenv("QUERY_RISK_FLOOR", "ALLOW")  # policy-driven by default; floor tests override it
    clear_settings_cache()
    reset_engine_caches()
    reset_query_limiter()
    QueryAuditWriter.reset_failure_count()
    with Session(meta_engine) as s:
        for username, role, active in [
            (ADMIN, "Admin", True), (SUPPORT, "Support", True), (ANALYST, "Analyst", True), (RETIRED, "Support", False),
        ]:
            s.add(AppUser(username=username, display_name=username.title(), role=role, is_active=active))
        s.commit()
    return Settings(_env_file=None)


def set_floor(monkeypatch, floor, strategy=None, reason=None):
    monkeypatch.setenv("QUERY_RISK_FLOOR", floor)
    if strategy is not None:
        monkeypatch.setenv("QUERY_RISK_FLOOR_STRATEGY", strategy)
    if reason is not None:
        monkeypatch.setenv("QUERY_RISK_FLOOR_REASON", reason)
    clear_settings_cache()


@pytest.fixture
def app_client(env):
    from app.main import create_app

    app = create_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield app, c


@pytest.fixture
def client(app_client):
    return app_client[1]


def auth(env, username=ANALYST):
    return {"Authorization": f"Bearer {create_access_token(username, env)}"}


def run(client, env, sql, *, user=ANALYST, params=None, conn=CONN, extra=None, headers=None):
    body = {"connection_name": conn, "sql": sql}
    if params is not None:
        body["parameters"] = params
    body.update(extra or {})
    return client.post(URL, json=body, headers=headers if headers is not None else auth(env, user))


def audit_rows(env):
    con = sqlite3.connect(env.meta_db_path)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute("SELECT * FROM query_audit_log ORDER BY id")]
    finally:
        con.close()


def assert_error(r, status, code, *, with_execution_id=None):
    assert r.status_code == status, r.text
    body = r.json()
    assert set(body) == {"error"}
    err = body["error"]
    assert err["code"] == code
    assert isinstance(err["message"], str) and err["request_id"] == r.headers["X-Request-ID"]
    assert "rows" not in body and "rows" not in err
    if with_execution_id is True:
        assert re.fullmatch(r"[0-9a-f]{16}", err["details"]["execution_id"])
    return err


def assert_no_raw(text):
    for value in ALL_RAW:
        assert value not in text, f"a raw value leaked: {value[:6]}..."


def override_runtime(app, env, **replacements):
    app.dependency_overrides[get_query_runtime] = lambda: dataclasses.replace(get_query_runtime(env), **replacements)


class StubService:
    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.calls = 0

    def run(self, principal, connection_name, sql, parameters=None, *, risk):
        self.calls += 1
        return self.behaviour(principal, connection_name, sql, parameters, risk)


class RecordFails(QueryAuditWriter):
    """Passes the pre-flight check but cannot persist the row: the 'ran, but could not be audited' case."""

    def check_available(self):
        return None


def raising(exc):
    def behave(*_a):
        raise exc

    return behave


# ---------------------------------------------------------------------------------------------------------------
# authentication and authorisation
# ---------------------------------------------------------------------------------------------------------------
def test_a_missing_token_is_401(client, env):
    r = client.post(URL, json={"connection_name": CONN, "sql": "SELECT 1"})
    assert_error(r, 401, "not_authenticated")
    assert r.headers["WWW-Authenticate"] == "Bearer"
    assert audit_rows(env) == []


@pytest.mark.parametrize("token", ["garbage", "a.b.c", "x" * 5000])
def test_an_invalid_token_is_401(client, env, token):
    r = run(client, env, "SELECT customer_id FROM customers", headers={"Authorization": f"Bearer {token}"})
    assert_error(r, 401, "not_authenticated")


def test_a_token_signed_with_another_secret_or_expired_is_401(client, env):
    now = datetime.now(timezone.utc)
    forged = jwt.encode({"sub": ADMIN, "iat": now, "exp": now.replace(year=now.year + 1)}, "x" * 40, algorithm="HS256")
    expired = create_access_token(ANALYST, env, expires_minutes=-5)
    for token in (forged, expired):
        r = run(client, env, "SELECT customer_id FROM customers", headers={"Authorization": f"Bearer {token}"})
        assert_error(r, 401, "not_authenticated")


def test_an_inactive_or_unknown_user_is_401(client, env):
    assert_error(run(client, env, "SELECT customer_id FROM customers", user=RETIRED), 401, "not_authenticated")
    ghost = {"Authorization": f"Bearer {create_access_token('nobody', env)}"}
    assert_error(run(client, env, "SELECT customer_id FROM customers", headers=ghost), 401, "not_authenticated")
    assert audit_rows(env) == []


@pytest.mark.parametrize("user", [ADMIN, SUPPORT, ANALYST])
def test_every_role_can_execute_and_is_audited_with_its_own_role(client, env, user):
    r = run(client, env, "SELECT customer_id, city FROM customers ORDER BY customer_id", user=user)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "success" and body["row_count"] == 4 and body["masked_column_count"] == 0
    rows = audit_rows(env)
    assert len(rows) == 1 and rows[0]["actor_username"] == user
    assert rows[0]["actor_role"] == {ADMIN: "Admin", SUPPORT: "Support", ANALYST: "Analyst"}[user]
    assert rows[0]["execution_id"] == body["execution_id"]


def test_the_role_is_re_read_from_the_database_on_every_request(client, env, meta_engine):
    sql = "SELECT email FROM customers ORDER BY customer_id"
    assert run(client, env, sql, user=ANALYST).json()["masked_column_count"] == 1  # Analyst: EMAIL_MASK
    with Session(meta_engine) as s:
        s.query(AppUser).filter(AppUser.username == ANALYST).update({"role": "Support"})
        s.commit()
    r = run(client, env, sql, user=ANALYST)  # same token, new role: Support has HASH_MASK for e-mail
    assert r.status_code == 200
    assert audit_rows(env)[-1]["actor_role"] == "Support"
    assert_no_raw(r.text)


@pytest.mark.parametrize("field,value", [
    ("username", "admin_anita"), ("role", "Admin"), ("user_id", 1), ("user", {"role": "Admin"}),
    ("classification", "NON_SENSITIVE"), ("detected_type", "NONE"), ("masking_policy", "ALLOW"),
    ("policy", {"decision": "ALLOW"}), ("strategy", "NONE"), ("masking_strategy", "NONE"), ("risk_score", 0),
    ("risk", {"decision": "ALLOW"}), ("risk_events", []), ("database_url", "sqlite:///x.db"), ("db_url", "x"),
    ("password", "x"), ("credentials", {"user": "x"}), ("schema", {"customers": ["email"]}), ("metadata", {}),
    ("plan", {"sql": "SELECT 1"}), ("masking_plan", "x"), ("limits", {"max_rows": 10**6}), ("max_rows", 10**6),
    ("timeout", 3600), ("timeout_seconds", 3600), ("bypass_masking", True), ("admin", True),
])
def test_unexpected_client_supplied_fields_are_rejected_before_anything_runs(client, env, field, value):
    r = run(client, env, "SELECT customer_id FROM customers", extra={field: value})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert audit_rows(env) == []


# ---------------------------------------------------------------------------------------------------------------
# request validation and abuse protection
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    {}, {"sql": "SELECT 1"}, {"connection_name": CONN}, {"connection_name": CONN, "sql": ""},
    {"connection_name": CONN, "sql": "   \n\t"}, {"connection_name": CONN, "sql": "SELECT 1\u0000"},
    {"connection_name": CONN, "sql": 5}, {"connection_name": 5, "sql": "SELECT 1"},
    {"connection_name": "", "sql": "SELECT 1"}, {"connection_name": "../etc/passwd", "sql": "SELECT 1"},
    {"connection_name": "a" * 65, "sql": "SELECT 1"}, {"connection_name": CONN, "sql": "SELECT " + "1," * 6000 + "1"},
    {"connection_name": CONN, "sql": "SELECT 1", "parameters": "x"},
    {"connection_name": CONN, "sql": "SELECT 1", "parameters": 5},
    {"connection_name": CONN, "sql": "SELECT ?", "parameters": [[1]]},
    {"connection_name": CONN, "sql": "SELECT ?", "parameters": [{"a": 1}]},
    {"connection_name": CONN, "sql": "SELECT :a", "parameters": {"a": [1]}},
    {"connection_name": CONN, "sql": "SELECT :a", "parameters": {"a": {"b": 1}}},
    {"connection_name": CONN, "sql": "SELECT :a", "parameters": {"bad name": 1}},
    {"connection_name": CONN, "sql": "SELECT :a", "parameters": {"a": "x" * 1001}},
    {"connection_name": CONN, "sql": "SELECT ?", "parameters": [2**70]},
    {"connection_name": CONN, "sql": "SELECT ?", "parameters": list(range(51))},
    {"connection_name": CONN, "sql": "SELECT ?", "parameters": ["a\u0000b"]},
])
def test_invalid_bodies_are_422_with_no_input_echoed(client, env, body):
    r = client.post(URL, json=body, headers=auth(env))
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert audit_rows(env) == []
    assert "input" not in r.text


@pytest.mark.parametrize("raw", [b"not json", b"[1,2]", b'"x"', b"null", b'{"connection_name": NaN}',
                                 b'{"sql": Infinity}', b"\xff\xfe", b"[" * 5000])
def test_malformed_json_is_422(client, env, raw):
    r = client.post(URL, content=raw, headers={**auth(env), "Content-Type": "application/json"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"


def test_nan_and_infinity_parameters_are_refused(client, env):
    raw = b'{"connection_name": "%s", "sql": "SELECT ?", "parameters": [NaN]}' % CONN.encode()
    r = client.post(URL, content=raw, headers={**auth(env), "Content-Type": "application/json"})
    assert r.status_code == 422


def test_an_oversized_body_is_413_and_never_parsed(client, env, monkeypatch):
    big = {"connection_name": CONN, "sql": "SELECT 1", "parameters": ["x" * 900] * 50}
    monkeypatch.setenv("QUERY_MAX_BODY_BYTES", "2048")
    clear_settings_cache()
    r = client.post(URL, json=big, headers=auth(env))
    assert_error(r, 413, "request_too_large")
    assert audit_rows(env) == []


def test_a_streamed_body_without_content_length_is_still_capped(client, env, monkeypatch):
    monkeypatch.setenv("QUERY_MAX_BODY_BYTES", "2048")
    clear_settings_cache()

    def chunks():
        for _ in range(10):
            yield b" " * 1000

    r = client.post(URL, content=chunks(), headers={**auth(env), "Content-Type": "application/json"})
    assert_error(r, 413, "request_too_large")


def test_the_body_is_not_read_for_unauthenticated_callers(client, env):
    r = client.post(URL, content=b"x" * 200_000, headers={"Content-Type": "application/json"})
    assert_error(r, 401, "not_authenticated")


def test_a_client_cannot_raise_the_server_limits(client, env, monkeypatch):
    monkeypatch.setenv("QUERY_MAX_ROWS", "2")
    clear_settings_cache()
    r = run(client, env, "SELECT customer_id FROM customers", extra={"max_rows": 1000})
    assert r.status_code == 422  # the field itself is refused ...
    r = run(client, env, "SELECT customer_id FROM customers")
    assert_error(r, 413, "query_result_limit_exceeded", with_execution_id=True)  # ... and the server limit applies


# ---------------------------------------------------------------------------------------------------------------
# connection rules
# ---------------------------------------------------------------------------------------------------------------
def test_unknown_and_inactive_connections_are_the_same_404(client, env):
    a = run(client, env, "SELECT customer_id FROM customers", conn="does_not_exist")
    b = run(client, env, "SELECT customer_id FROM customers", conn=INACTIVE)
    ea, eb = assert_error(a, 404, "connection_not_found"), assert_error(b, 404, "connection_not_found")
    assert ea["message"] == eb["message"]
    rows = audit_rows(env)
    assert [r["error_code"] for r in rows] == ["CONNECTION_NOT_FOUND"] * 2
    assert all(r["connection_name"] is None for r in rows)  # a client-chosen string is never stored


def test_the_connection_name_is_case_insensitive_and_audited_canonically(client, env):
    r = run(client, env, "SELECT customer_id FROM customers", conn=CONN.upper())
    assert r.status_code == 200 and r.json()["connection_name"] == CONN
    assert audit_rows(env)[0]["connection_name"] == CONN


# ---------------------------------------------------------------------------------------------------------------
# SQL refusals: fixed errors, no SQL text, no partial rows
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("sql", [
    f"DELETE FROM {SQL_SENTINEL}", f"UPDATE {SQL_SENTINEL} SET a = 1", f"INSERT INTO {SQL_SENTINEL} VALUES (1)",
    f"DROP TABLE {SQL_SENTINEL}", f"CREATE TABLE {SQL_SENTINEL} (a int)", f"ALTER TABLE {SQL_SENTINEL} ADD b int",
    f"PRAGMA table_info({SQL_SENTINEL})", f"ATTACH DATABASE 'x' AS {SQL_SENTINEL}",
    f"SELECT 1; DROP TABLE {SQL_SENTINEL}", f"WITH x AS (SELECT 1) DELETE FROM {SQL_SENTINEL}",
    f"SELEC FROM {SQL_SENTINEL} WHERE", "SELECT * FROM customers",
])
def test_unsafe_or_unsupported_sql_is_refused_with_a_fixed_error(client, env, sql, caplog):
    caplog.set_level(logging.DEBUG)
    r = run(client, env, sql)
    assert r.status_code in (400, 403), r.text
    err = r.json()["error"]
    assert err["code"].startswith("sql_") or err["code"].startswith("query_")
    assert SQL_SENTINEL not in r.text and "rows" not in r.json()
    assert SQL_SENTINEL not in caplog.text
    rows = audit_rows(env)
    assert len(rows) == 1 and rows[0]["outcome"] == "failure" and rows[0]["row_count"] is None
    assert SQL_SENTINEL not in json.dumps(rows)


def test_the_select_star_wildcard_never_returns_a_sensitive_value(client, env):
    r = run(client, env, "SELECT * FROM customers", user=ANALYST)
    assert_no_raw(r.text)  # either denied (aadhaar) or masked, never raw


def test_a_policy_deny_is_403_and_returns_no_rows(client, env):
    r = run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)
    assert_error(r, 403, "sql_policy_denied")
    assert_no_raw(r.text)
    assert audit_rows(env)[0]["error_code"] == "SQL_POLICY_DENIED"


def test_a_mixed_query_with_one_denied_output_returns_nothing(client, env):
    r = run(client, env, "SELECT customer_id, email, aadhaar_no, city FROM customers", user=ANALYST)
    assert_error(r, 403, "sql_policy_denied")
    assert r.json() == {"error": r.json()["error"]}


def test_a_query_over_unknown_objects_is_a_fixed_400(client, env):
    r = run(client, env, f"SELECT nothing FROM {SQL_SENTINEL}")
    assert r.status_code == 400 and SQL_SENTINEL not in r.text


# ---------------------------------------------------------------------------------------------------------------
# masking end to end (the API must never return a raw value that masking requires)
# ---------------------------------------------------------------------------------------------------------------
def test_analyst_results_are_masked_per_policy(client, env):
    r = run(client, env, "SELECT c.customer_id, full_name, email, balance FROM customers c "
                         "JOIN accounts a ON a.customer_id = c.customer_id ORDER BY c.customer_id", user=ANALYST)
    assert r.status_code == 200, r.text
    body = r.json()
    names = [c["name"] for c in body["columns"]]
    assert names == ["customer_id", "full_name", "email", "balance"]
    assert body["masked_column_positions"] == [1, 2, 3] and body["masked_column_count"] == 3
    assert [c["masked"] for c in body["columns"]] == [False, True, True, True]
    assert_no_raw(r.text)
    assert "1234.5" not in r.text and "99.99" not in r.text
    assert body["rows"][0][0] == 1


def test_support_gets_an_explicitly_permitted_raw_column_and_other_columns_masked(client, env):
    r = run(client, env, "SELECT full_name, email, aadhaar_no FROM customers ORDER BY customer_id", user=SUPPORT)
    assert r.status_code == 200, r.text
    body = r.json()
    assert [row[0] for row in body["rows"][:3]] == list(NAMES)  # an ALLOW policy: raw by explicit permission
    assert body["masked_column_positions"] == [1, 2]
    for value in (*EMAILS, *AADHAAR):
        assert value not in r.text  # HASH_MASK / PARTIAL_MASK


def test_admin_has_no_masking_bypass(client, env):
    r = run(client, env, "SELECT email, aadhaar_no, full_name FROM customers", user=ADMIN)
    assert_no_raw(r.text)  # Admin has no policy: fail-closed (deny or mask), never raw


def test_the_default_risk_floor_masks_everything_even_where_policy_allows(client, env, monkeypatch):
    monkeypatch.delenv("QUERY_RISK_FLOOR")
    clear_settings_cache()
    r = run(client, env, "SELECT customer_id, full_name, city FROM customers", user=SUPPORT)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["masked_column_count"] == 3 and body["masked_column_positions"] == [0, 1, 2]
    assert "Pune" not in r.text and "Delhi" not in r.text and not any(n in r.text for n in NAMES)
    assert (body["risk_floor"], body["risk_reason_code"]) == ("MASK", "SERVER_FLOOR")
    row = audit_rows(env)[0]
    assert (row["risk_floor"], row["risk_reason_code"]) == (body["risk_floor"], body["risk_reason_code"])


def test_a_deny_floor_refuses_every_query(client, env, monkeypatch):
    set_floor(monkeypatch, "DENY", reason="INCIDENT_LOCKDOWN")
    r = run(client, env, "SELECT customer_id FROM customers", user=SUPPORT)
    assert_error(r, 403, "sql_policy_denied")
    row = audit_rows(env)[0]
    assert (row["risk_floor"], row["risk_reason_code"]) == ("DENY", "INCIDENT_LOCKDOWN")


@pytest.mark.parametrize("floor,strategy,reason", [
    ("OPEN", None, None), ("", None, None), ("allow", None, None), ("MASK", "NOT_A_STRATEGY", None),
    ("MASK", "CUSTOM_MASK", None), ("MASK", "FULL_MASK", "bad reason!"),
])
def test_an_invalid_risk_configuration_means_deny(client, env, monkeypatch, floor, strategy, reason):
    set_floor(monkeypatch, floor, strategy, reason)
    r = run(client, env, "SELECT customer_id FROM customers", user=SUPPORT)
    assert_error(r, 403, "sql_policy_denied")
    row = audit_rows(env)[0]
    assert (row["risk_floor"], row["risk_reason_code"]) == ("DENY", "RISK_UNAVAILABLE")


def test_an_unavailable_risk_provider_means_deny(app_client, env):
    app, client = app_client

    class Broken:
        def restriction_for(self, *_a):
            raise RuntimeError("risk backend down: secret-detail")

    override_runtime(app, env, risk=Broken())
    r = run(client, env, "SELECT customer_id FROM customers", user=SUPPORT)
    assert_error(r, 403, "sql_policy_denied")
    assert "secret-detail" not in r.text
    assert audit_rows(env)[0]["risk_reason_code"] == "RISK_UNAVAILABLE"


@pytest.mark.parametrize("bogus", [None, "ALLOW", {"decision": "ALLOW"}, object()])
def test_a_provider_that_returns_something_else_than_a_restriction_means_deny(app_client, env, bogus):
    app, client = app_client

    class Odd:
        def restriction_for(self, *_a):
            return bogus

    override_runtime(app, env, risk=Odd())
    r = run(client, env, "SELECT customer_id FROM customers", user=SUPPORT)
    assert_error(r, 403, "sql_policy_denied")


def test_the_hash_mask_needs_the_server_hmac_secret(client, env, monkeypatch):
    monkeypatch.delenv("HMAC_SECRET")
    clear_settings_cache()
    r = run(client, env, "SELECT email FROM customers", user=SUPPORT)  # Support: HASH_MASK for e-mail
    assert r.status_code >= 400
    assert_no_raw(r.text)


# ---------------------------------------------------------------------------------------------------------------
# parameters
# ---------------------------------------------------------------------------------------------------------------
def test_named_and_positional_parameters_are_bound_and_never_echoed_or_logged(client, env, caplog):
    caplog.set_level(logging.DEBUG)
    r = run(client, env, "SELECT customer_id FROM customers WHERE branch_code = :b", params={"b": "B01"})
    assert r.status_code == 200 and sorted(row[0] for row in r.json()["rows"]) == [1, 3]
    r = run(client, env, "SELECT customer_id FROM customers WHERE branch_code = ? AND city = ?",
            params=["B01", "Pune"])
    assert r.status_code == 200 and r.json()["row_count"] == 2
    r = run(client, env, "SELECT customer_id FROM customers WHERE branch_code = :b", params={"b": PARAM_SENTINEL})
    assert r.status_code == 200 and r.json()["rows"] == [] and PARAM_SENTINEL not in r.text
    assert PARAM_SENTINEL not in caplog.text and PARAM_SENTINEL not in json.dumps(audit_rows(env))


@pytest.mark.parametrize("params", [None, ["x"], {"zzz": "x"}, {"b": "x", "extra": 1}, {}, ["a", "b"]])
def test_parameter_mismatches_are_422_with_no_value_echoed(client, env, params):
    sql = "SELECT customer_id FROM customers WHERE branch_code = :b"
    r = run(client, env, sql, params=params if params is not None else None)
    assert_error(r, 422, "query_parameter_invalid", with_execution_id=True)
    assert "zzz" not in r.text


def test_an_injection_string_is_bound_as_data_not_executed(client, env):
    evil = "x'; DROP TABLE customers; --"
    r = run(client, env, "SELECT customer_id FROM customers WHERE branch_code = :b", params={"b": evil})
    assert r.status_code == 200 and r.json()["rows"] == []
    assert run(client, env, "SELECT customer_id FROM customers").json()["row_count"] == 4  # the table survived


# ---------------------------------------------------------------------------------------------------------------
# failures from the service layer: fixed mapping, no detail, no rows
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("code,status", [
    (ExecutionErrorCode.QUERY_TIMEOUT, 504),
    (ExecutionErrorCode.QUERY_RESULT_LIMIT_EXCEEDED, 413),
    (ExecutionErrorCode.QUERY_MASKING_FAILED, 500),
    (ExecutionErrorCode.QUERY_RESULT_SERIALIZATION_FAILED, 500),
    (ExecutionErrorCode.QUERY_RESULT_SCHEMA_MISMATCH, 500),
    (ExecutionErrorCode.QUERY_EXECUTION_FAILED, 500),
    (ExecutionErrorCode.QUERY_EXECUTION_DENIED, 403),
    (ExecutionErrorCode.QUERY_CONNECTION_UNAVAILABLE, 503),
    (ExecutionErrorCode.QUERY_READ_ONLY_REQUIRED, 503),
    (ExecutionErrorCode.QUERY_PARAMETER_INVALID, 422),
    (ExecutionErrorCode.QUERY_PLAN_INVALID, 400),
    (ExecutionErrorCode.QUERY_PLAN_INTEGRITY_FAILED, 500),
])
def test_every_execution_error_has_a_fixed_status_code_and_message(app_client, env, code, status):
    app, client = app_client
    eid = "0123456789abcdef"
    override_runtime(app, env, service=StubService(raising(QueryExecutionError(code, eid))))
    r = run(client, env, "SELECT customer_id FROM customers")
    err = assert_error(r, status, code.value.lower(), with_execution_id=True)
    assert err["details"] == {"execution_id": eid}
    assert audit_rows(env)[0]["error_code"] == code.value and audit_rows(env)[0]["execution_id"] == eid


def test_an_unexpected_exception_is_a_fixed_500_without_any_text(app_client, env, caplog):
    app, client = app_client
    secret = "driver said: password=hunter2 host=10.0.0.5 SELECT * FROM secret_table"
    override_runtime(app, env, service=StubService(raising(RuntimeError(secret))))
    caplog.set_level(logging.DEBUG)
    r = run(client, env, "SELECT customer_id FROM customers")
    assert_error(r, 500, "query_execution_failed", with_execution_id=True)
    assert "hunter2" not in r.text and "10.0.0.5" not in r.text and "secret_table" not in r.text
    assert "hunter2" not in caplog.text


def test_a_result_that_cannot_be_serialised_is_discarded(app_client, env):
    app, client = app_client
    for bad_value in (object(), float("nan"), {1, 2}):
        result = QueryResult("c", "0123456789abcdef", (ColumnMeta(0, "x", False),), ((bad_value,),), 1)
        override_runtime(app, env, service=StubService(lambda *_a, r=result: r))
        r = run(client, env, "SELECT customer_id FROM customers")
        assert_error(r, 500, "query_result_serialization_failed", with_execution_id=True)
        assert "rows" not in r.json()
    assert {x["error_code"] for x in audit_rows(env)} == {"QUERY_RESULT_SERIALIZATION_FAILED"}


def test_a_masking_failure_in_the_real_pipeline_returns_no_rows(client, env, monkeypatch):
    import app.services.query_execution.result_masker as rm

    def boom(*_a, **_k):
        raise RuntimeError("mask engine exploded with " + EMAILS[0])

    monkeypatch.setattr(rm.ResultMasker, "mask", boom)
    r = run(client, env, "SELECT email FROM customers", user=SUPPORT)
    assert r.status_code == 500 and r.json()["error"]["code"] == "query_execution_failed"
    assert_no_raw(r.text)
    assert audit_rows(env)[0]["outcome"] == "failure"


def test_timeout_in_the_real_pipeline_is_the_fixed_timeout_error(client, env, monkeypatch):
    monkeypatch.setenv("QUERY_TIMEOUT_SECONDS", "0.05")
    clear_settings_cache()
    slow = "SELECT COUNT(*) FROM " + ", ".join(f"customers t{i}" for i in range(12))  # 4**12 row combinations
    r = run(client, env, slow)
    assert_error(r, 504, "query_timeout", with_execution_id=True)  # the project convention for the 4B.4 timeout
    assert audit_rows(env)[0]["error_code"] == "QUERY_TIMEOUT"


# ---------------------------------------------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------------------------------------------
def test_a_success_is_audited_with_safe_metadata_only(client, env):
    sql = f"SELECT customer_id, email FROM customers WHERE branch_code = :b -- {SQL_SENTINEL}"
    r = run(client, env, sql, user=SUPPORT, params={"b": PARAM_SENTINEL})
    assert r.status_code == 200
    (row,) = audit_rows(env)
    assert row["outcome"] == "success" and row["error_code"] is None
    assert row["execution_id"] == r.json()["execution_id"] and row["request_id"] == r.headers["X-Request-ID"]
    assert (row["row_count"], row["column_count"], row["masked_count"]) == (0, 2, 1)
    assert row["actor_role"] == "Support" and row["connection_name"] == CONN
    assert row["risk_floor"] == "ALLOW" and row["risk_reason_code"] == "SERVER_FLOOR"
    dump = json.dumps(row)
    for forbidden in (SQL_SENTINEL, PARAM_SENTINEL, "SELECT", *ALL_RAW):
        assert forbidden not in dump


def test_every_refusal_is_audited_once_with_a_fixed_code(client, env):
    run(client, env, "DELETE FROM customers")
    run(client, env, "SELECT customer_id, aadhaar_no FROM customers")
    rows = audit_rows(env)
    assert [r["outcome"] for r in rows] == ["failure", "failure"]
    assert [r["error_code"] for r in rows] == ["SQL_STATEMENT_NOT_ALLOWED", "SQL_POLICY_DENIED"]
    assert len({r["execution_id"] for r in rows}) == 2
    assert all(re.fullmatch(r"[0-9a-f]{16}", r["execution_id"]) for r in rows)


def test_if_the_audit_row_cannot_be_saved_no_result_is_returned(app_client, env, caplog):
    app, client = app_client

    def broken_factory():
        raise RuntimeError("meta db exploded: host=10.1.1.1")

    override_runtime(app, env, auditor=RecordFails(broken_factory))
    caplog.set_level(logging.DEBUG)
    before = QueryAuditWriter.audit_failure_count()
    r = run(client, env, "SELECT customer_id, city FROM customers")  # the query itself would succeed
    err = assert_error(r, 500, "audit_unavailable", with_execution_id=True)
    assert "no result is returned" in err["message"]
    assert "rows" not in r.json() and "Pune" not in r.text and "10.1.1.1" not in r.text
    assert QueryAuditWriter.audit_failure_count() == before + 1  # surfaced operationally ...
    assert "AUDIT PERSISTENCE FAILED" in caplog.text and err["details"]["execution_id"] in caplog.text  # ... and logged
    assert "10.1.1.1" not in caplog.text and "exploded" not in caplog.text


def test_a_query_is_never_executed_when_the_audit_store_is_missing(app_client, env, caplog):
    """E.g. a metadata database that has not been upgraded to schema version 4."""
    app, client = app_client
    con = sqlite3.connect(env.meta_db_path)
    try:
        con.execute("DROP TABLE query_audit_log")  # (also drops its triggers) - disposable test database
        con.commit()
    finally:
        con.close()
    stub = StubService(lambda *_a: pytest.fail("the query must not run without an audit store"))
    override_runtime(app, env, service=stub)
    caplog.set_level(logging.DEBUG)
    before = QueryAuditWriter.audit_failure_count()
    r = run(client, env, "SELECT customer_id FROM customers")
    err = assert_error(r, 503, "audit_store_unavailable")
    assert "cannot be run" in err["message"] and stub.calls == 0 and "rows" not in r.json()
    assert QueryAuditWriter.audit_failure_count() == before + 1 and "AUDIT STORE UNAVAILABLE" in caplog.text


def test_a_failed_audit_of_a_refusal_still_returns_the_refusal(app_client, env):
    app, client = app_client

    def broken_factory():
        raise RuntimeError("down")

    override_runtime(app, env, auditor=RecordFails(broken_factory))
    r = run(client, env, "DELETE FROM customers")
    assert_error(r, 400, "sql_statement_not_allowed", with_execution_id=True)
    assert QueryAuditWriter.audit_failure_count() >= 1


def test_audit_rows_are_append_only_in_the_database(client, env):
    run(client, env, "SELECT customer_id FROM customers")
    con = sqlite3.connect(env.meta_db_path)
    try:
        for stmt in ("UPDATE query_audit_log SET outcome='failure'", "DELETE FROM query_audit_log"):
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                con.execute(stmt)
    finally:
        con.close()


# ---------------------------------------------------------------------------------------------------------------
# response shape and safety
# ---------------------------------------------------------------------------------------------------------------
def test_the_success_response_has_exactly_the_documented_fields(client, env):
    r = run(client, env, "SELECT customer_id, email FROM customers ORDER BY customer_id", user=ANALYST)
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {
        "status", "execution_id", "connection_name", "columns", "rows", "row_count", "column_count",
        "execution_time_ms", "masked_column_count", "masked_column_positions",
        "risk_floor", "risk_reason_code",
    }
    assert body["risk_floor"] in ("ALLOW", "MASK", "DENY")
    assert isinstance(body["risk_reason_code"], str) and body["risk_reason_code"]
    assert body["row_count"] == len(body["rows"]) == 4 and body["column_count"] == 2
    assert all(set(c) == {"position", "name", "masked"} for c in body["columns"])
    assert r.headers["Cache-Control"] == "no-store"
    for forbidden in (JWT_SECRET, SECRET, PG_MARKER, "sqlite:", "plan", "token", "traceback", "Traceback"):
        assert forbidden not in r.text


def test_decimal_and_null_values_are_serialised_safely(client, env):
    r = run(client, env, "SELECT customer_id, email FROM customers WHERE customer_id = 3", user=SUPPORT)
    assert r.status_code == 200
    assert r.json()["rows"][0][0] == 3  # a NULL e-mail stays NULL (masking never invents a value)
    assert r.json()["rows"][0][1] is None


def test_the_response_never_contains_the_token_or_secrets_even_on_errors(client, env):
    headers = auth(env)
    token = headers["Authorization"].split()[1]
    for sql in ("DELETE FROM customers", "SELECT customer_id, aadhaar_no FROM customers", "SELECT 1 FROM"):
        r = run(client, env, sql, headers=headers)
        for forbidden in (token, JWT_SECRET, SECRET, PG_MARKER):
            assert forbidden not in r.text and forbidden not in json.dumps(dict(r.headers))


def test_logs_never_contain_sql_values_parameters_or_tokens(client, env, caplog):
    caplog.set_level(logging.DEBUG)
    headers = auth(env, SUPPORT)
    run(client, env, "SELECT full_name, email FROM customers WHERE branch_code = :b", params={"b": PARAM_SENTINEL},
        headers=headers)
    run(client, env, "SELECT full_name, email FROM customers", headers=headers)
    run(client, env, f"SELECT {SQL_SENTINEL} FROM customers", headers=headers)
    token = headers["Authorization"].split()[1]
    for forbidden in (PARAM_SENTINEL, SQL_SENTINEL, token, JWT_SECRET, SECRET, *ALL_RAW, "FROM customers"):
        assert forbidden not in caplog.text, forbidden


# ---------------------------------------------------------------------------------------------------------------
# concurrency (process-local) and the route surface
# ---------------------------------------------------------------------------------------------------------------
def test_the_per_user_concurrency_limit_is_429_and_other_users_are_unaffected(client, env, monkeypatch):
    monkeypatch.setenv("QUERY_MAX_CONCURRENT_PER_USER", "1")
    clear_settings_cache()
    reset_query_limiter()
    limiter = query_api.get_query_limiter(Settings(_env_file=None))
    with Session(get_meta_engine()) as s:
        analyst_id = s.query(AppUser).filter(AppUser.username == ANALYST).one().id
    with limiter.slot(analyst_id):
        r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
        assert_error(r, 429, "query_busy")
        assert run(client, env, "SELECT customer_id FROM customers", user=SUPPORT).status_code == 200
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200
    assert limiter.in_flight == 0


def test_the_global_concurrency_limit_and_slot_release_on_failure(env):
    limiter = query_api.QueryConcurrencyLimiter(per_user=5, total=2)
    with limiter.slot(1), limiter.slot(2):
        with pytest.raises(query_api.QueryBusyError):
            with limiter.slot(3):
                pass
    with pytest.raises(RuntimeError):
        with limiter.slot(1):
            raise RuntimeError("boom")
    assert limiter.in_flight == 0
    with limiter.slot(1), limiter.slot(2):
        pass


def test_a_slot_is_released_after_a_refused_query(client, env):
    for _ in range(5):
        assert run(client, env, "DELETE FROM customers", user=ANALYST).status_code == 400
    assert run(client, env, "SELECT customer_id FROM customers", user=ANALYST).status_code == 200


def test_only_post_execute_exists_under_the_query_router(app_client, env):
    app, client = app_client
    paths = {p: sorted(ops) for p, ops in app.openapi()["paths"].items() if p.startswith("/api/query")}
    assert paths == {"/api/query/execute": ["post"]}
    for method in ("get", "put", "patch", "delete"):
        r = getattr(client, method)(URL, headers=auth(env, ADMIN))
        assert r.status_code == 405
    assert client.post("/api/query", json={}, headers=auth(env)).status_code in (404, 405)
    assert client.post("/api/query/history", json={}, headers=auth(env)).status_code == 404


def test_the_metadata_unavailable_case_is_503(client, env, monkeypatch):
    import app.api.query as q

    def broken(*_a, **_k):
        raise RuntimeError("meta down")

    monkeypatch.setattr(q, "active_connection_name", broken)
    r = run(client, env, "SELECT customer_id FROM customers")
    assert_error(r, 503, "query_connection_unavailable", with_execution_id=True)


def test_the_runtime_cannot_be_built_from_a_broken_configuration(client, env, monkeypatch):
    monkeypatch.setenv("QUERY_MAX_ROWS", "5")
    clear_settings_cache()
    import app.api.query as q

    def broken_limits(**_k):
        raise ValueError("bad limit with secret text")

    monkeypatch.setattr(q, "ExecutionLimits", broken_limits)
    r = run(client, env, "SELECT customer_id FROM customers")
    assert_error(r, 503, "query_unavailable")
    assert "secret text" not in r.text


# ---------------------------------------------------------------------------------------------------------------
# structure: the API adds no second execution path
# ---------------------------------------------------------------------------------------------------------------
def test_the_api_module_has_no_sql_execution_path_of_its_own():
    from pathlib import Path

    text = Path(query_api.__file__).read_text(encoding="utf-8")
    for forbidden in ("import text", "exec_driver_sql", ".execute(", "QueryExecutor", "ResultMasker", "RawResultSet",
                      "MaskingExecutionPlan", "get_target_engine", "create_engine", "sqlite3", "psycopg"):
        assert forbidden not in text, forbidden
    assert "build_query_execution_service" in text and "runtime.service.run(" in text
