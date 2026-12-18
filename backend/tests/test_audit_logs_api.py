"""Phase 4B.6 tests: the read-only, Admin-only Audit Logs API (``/api/audit-logs``).

Everything is synthetic and disposable: a schema-v4 metadata database under pytest's tmp_path, audit rows inserted
directly with explicit timestamps, a fixed JWT secret, FastAPI's TestClient with the REAL authentication code. The real
metadata database, the banking databases, PostgreSQL and ``.env`` are never opened.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings, clear_settings_cache
from app.core.database import build_meta_engine, reset_engine_caches
from app.core.security import create_access_token
from app.models.meta import AppUser
from app.schemas.audit import AuditLogEntry
from tests.policy_meta_helpers import insert, raw
from tests.qe_fixtures import CONN, SECRET, factory, meta_engine, rules, settings, tagged  # noqa: F401  (fixtures)

JWT_SECRET = "unit-test-jwt-secret-0123456789-abcdefghijklmnop"
ADMIN, SUPPORT, ANALYST, RETIRED = "admin_anita", "support_sam", "analyst_ana", "retired_rita"
URL = "/api/audit-logs"
ENTRY_FIELDS = set(AuditLogEntry.model_fields)
FORBIDDEN_WORDS = ("sql", "param", "statement", "password", "secret", "traceback", "exception", "result", "value")


def row(n: int, **over):
    """A valid audit row; ``n`` makes the execution id and the timestamp unique and ordered."""
    base = dict(
        execution_id=f"{n:016x}", request_id=f"req{n:04d}", occurred_at=f"2026-12-10 10:{n // 60:02d}:{n % 60:02d}.000000",
        actor_id=1, actor_username=ADMIN, actor_role="Admin", connection_name="saffron_bank_sqlite", outcome="success",
        error_code=None, duration_ms=10 * n, row_count=n, column_count=4, masked_count=2, risk_floor="MASK",
        risk_reason_code="SERVER_FLOOR",
    )
    base.update(over)
    return base


def failure(n: int, code: str = "SQL_POLICY_DENIED", **over):
    return row(n, outcome="failure", error_code=code, row_count=None, column_count=None, masked_count=None, **over)


@pytest.fixture
def env(settings, monkeypatch):
    """Schema-v4 metadata database + users on top of the shared synthetic fixtures (all under tmp_path)."""
    monkeypatch.setitem(Settings.model_config, "env_file", None)  # never read the real .env
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)
    clear_settings_cache()
    reset_engine_caches()
    engine = build_meta_engine(settings)
    with Session(engine) as s:
        for username, role, active in [
            (ADMIN, "Admin", True), (SUPPORT, "Support", True), (ANALYST, "Analyst", True), (RETIRED, "Admin", False),
        ]:
            s.add(AppUser(username=username, display_name=username.title(), role=role, is_active=active))
        s.commit()
    engine.dispose()
    return Settings(_env_file=None)


def seed(env, *rows):
    with raw(env.meta_db_path) as con:
        for r in rows:
            insert(con, "query_audit_log", r)
        con.commit()


def audit_rows(env):
    con = sqlite3.connect(f"{env.meta_db_path.as_uri()}?mode=ro", uri=True)
    try:
        return con.execute("SELECT * FROM query_audit_log ORDER BY id").fetchall()
    finally:
        con.close()


@pytest.fixture
def client(env):
    from app.main import create_app

    with TestClient(create_app(), raise_server_exceptions=False) as c:
        yield c


def auth(env, username=ADMIN):
    return {"Authorization": f"Bearer {create_access_token(username, env)}"}


def get(client, env, path="", *, user=ADMIN, **params):
    return client.get(f"{URL}{path}", params=params, headers=auth(env, user))


def ids(r):
    return [i["execution_id"] for i in r.json()["items"]]


def eid(n: int) -> str:
    return f"{n:016x}"


# ---- access control ---------------------------------------------------------------------------------------------
ENDPOINTS = ["", "/stats", "/facets", f"/{eid(1)}"]


@pytest.mark.parametrize("path", ENDPOINTS)
def test_admin_can_read_every_endpoint(client, env, path):
    seed(env, row(1))
    r = get(client, env, path)
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("path", ENDPOINTS)
@pytest.mark.parametrize("user", [SUPPORT, ANALYST])
def test_support_and_analyst_are_forbidden(client, env, path, user):
    seed(env, row(1))
    r = get(client, env, path, user=user)
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"
    assert eid(1) not in r.text and ADMIN not in r.text  # no audit data in the refusal
    assert r.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("path", ENDPOINTS)
def test_unauthenticated_is_401(client, env, path):
    seed(env, row(1))
    r = client.get(f"{URL}{path}")
    assert r.status_code == 401 and r.json()["error"]["code"] == "not_authenticated"
    assert client.get(f"{URL}{path}", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    assert client.get(f"{URL}{path}", headers={"Authorization": "Basic abc"}).status_code == 401
    expired = jwt.encode({"sub": ADMIN, "exp": 1}, JWT_SECRET, algorithm="HS256")
    assert client.get(f"{URL}{path}", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_inactive_and_unknown_users_are_rejected(client, env):
    seed(env, row(1))
    assert get(client, env, user=RETIRED).status_code == 401
    ghost = {"Authorization": f"Bearer {create_access_token('ghost_user', env)}"}
    assert client.get(URL, headers=ghost).status_code == 401


def test_role_is_read_from_the_database_not_the_token(client, env):
    seed(env, row(1))
    token = create_access_token(ANALYST, env)  # the token itself carries no role
    assert "role" not in jwt.decode(token, options={"verify_signature": False})
    assert client.get(URL, headers={"Authorization": f"Bearer {token}"}).status_code == 403
    with raw(env.meta_db_path) as con:  # promotion in the database takes effect immediately...
        con.execute("UPDATE app_users SET role = 'Admin' WHERE username = ?", (ANALYST,))
        con.commit()
    assert client.get(URL, headers={"Authorization": f"Bearer {token}"}).status_code == 200
    with raw(env.meta_db_path) as con:  # ...and so does demotion of the admin: the very next request is refused
        con.execute("UPDATE app_users SET role = 'Support' WHERE username = ?", (ADMIN,))
        con.commit()
    assert get(client, env).status_code == 403


# ---- listing, ordering, pagination ------------------------------------------------------------------------------
def test_list_shape_ordering_and_headers(client, env):
    seed(env, row(1), row(3), row(2), failure(4))
    r = get(client, env)
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"items", "total", "page", "page_size", "total_pages"}
    assert (body["total"], body["page"], body["page_size"], body["total_pages"]) == (4, 1, 25, 1)
    assert ids(r) == [eid(4), eid(3), eid(2), eid(1)]  # newest first
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-request-id"]
    first = body["items"][-1]
    assert set(first) == ENTRY_FIELDS
    assert first["occurred_at"] == "2026-12-10T10:00:01.000000Z"
    assert first["actor_username"] == ADMIN and first["masked_count"] == 2 and first["risk_floor"] == "MASK"


def test_equal_timestamps_have_a_deterministic_order(client, env):
    same = "2026-12-10 10:00:00.000000"
    seed(env, *[row(n, occurred_at=same) for n in (1, 2, 3, 4, 5)])
    first = ids(get(client, env))
    assert first == [eid(5), eid(4), eid(3), eid(2), eid(1)]  # ties: newest insertion first
    assert ids(get(client, env)) == first
    pages = [ids(get(client, env, page=p, page_size=2)) for p in (1, 2, 3)]
    assert pages == [[eid(5), eid(4)], [eid(3), eid(2)], [eid(1)]]


def test_pagination_metadata_and_empty_page(client, env):
    seed(env, *[row(n) for n in range(1, 8)])
    r = get(client, env, page=2, page_size=3)
    assert r.json()["page"] == 2 and r.json()["total"] == 7 and r.json()["total_pages"] == 3
    assert ids(r) == [eid(4), eid(3), eid(2)]
    beyond = get(client, env, page=9, page_size=3).json()
    assert beyond["items"] == [] and beyond["total"] == 7 and beyond["page"] == 9


def test_page_size_has_a_maximum_and_pagination_is_validated(client, env):
    seed(env, row(1))
    assert get(client, env, page_size=100).status_code == 200
    for params in (
        {"page_size": 101}, {"page_size": 0}, {"page_size": -1}, {"page_size": "x"}, {"page": 0}, {"page": -3},
        {"page": 100_001}, {"page": "1; DROP TABLE query_audit_log"},
    ):
        r = get(client, env, **params)
        assert r.status_code == 422, params
        assert r.json()["error"]["code"] == "validation_error"
        assert "DROP" not in r.text  # submitted values are not echoed


def test_empty_log_returns_an_empty_list_and_zero_stats(client, env):
    r = get(client, env)
    assert r.status_code == 200 and r.json() == {"items": [], "total": 0, "page": 1, "page_size": 25, "total_pages": 1}
    assert get(client, env, "/stats").json() == {
        "total_executions": 0, "successful_executions": 0, "failed_executions": 0, "total_masked_columns": 0,
        "average_duration_ms": None,
    }
    assert get(client, env, "/facets").json() == {"connections": [], "error_codes": []}


# ---- filters -----------------------------------------------------------------------------------------------------
def test_search_by_username(client, env):
    seed(env, row(1, actor_username="admin_anita"), row(2, actor_username="support_sam", actor_role="Support"),
         row(3, actor_username="Admin_Bob"))
    assert ids(get(client, env, search="sam")) == [eid(2)]
    assert ids(get(client, env, search="ADMIN_")) == [eid(3), eid(1)]  # case-insensitive, contains
    assert ids(get(client, env, search="nobody")) == []


def test_search_by_execution_id(client, env):
    seed(env, row(1), row(2), row(0xAB))
    assert ids(get(client, env, search=eid(2))) == [eid(2)]
    assert ids(get(client, env, search=eid(2).upper())) == [eid(2)]
    assert ids(get(client, env, search=eid(0xAB)[:15])) == [eid(0xAB)]  # prefix
    assert ids(get(client, env, search="ffffffffffffffff")) == []


def test_search_treats_wildcards_literally(client, env):
    seed(env, row(1, actor_username="alice"), row(2, actor_username="a_c"), row(3, actor_username="abc"))
    assert ids(get(client, env, search="a_c")) == [eid(2)]  # '_' is not "any character"
    assert ids(get(client, env, search="%")) == []
    assert ids(get(client, env, search="a%c")) == []
    assert ids(get(client, env, search="\\")) == []
    r = get(client, env, search="x' OR '1'='1")
    assert r.status_code == 200 and ids(r) == []  # SQL text is just a string
    assert len(audit_rows(env)) == 3


def test_outcome_filter(client, env):
    seed(env, row(1), row(2), failure(3), failure(4, "EXECUTION_TIMEOUT"))
    assert ids(get(client, env, outcome="success")) == [eid(2), eid(1)]
    assert ids(get(client, env, outcome="failure")) == [eid(4), eid(3)]
    assert get(client, env, outcome="maybe").status_code == 422


def test_connection_filter(client, env):
    seed(env, row(1), row(2, connection_name="saffron_bank_postgresql"), failure(3, "CONNECTION_NOT_FOUND", connection_name=None))
    assert ids(get(client, env, connection_name="saffron_bank_postgresql")) == [eid(2)]
    assert ids(get(client, env, connection_name="saffron_bank_sqlite")) == [eid(1)]
    assert ids(get(client, env, connection_name="Saffron_Bank_SQLite")) == []  # canonical names are exact
    assert get(client, env, connection_name="").status_code == 422
    assert get(client, env, connection_name="x" * 65).status_code == 422


def test_actor_role_filter(client, env):
    seed(env, row(1), row(2, actor_role="Support", actor_username=SUPPORT), row(3, actor_role="Analyst", actor_username=ANALYST))
    assert ids(get(client, env, actor_role="Support")) == [eid(2)]
    assert ids(get(client, env, actor_role="Analyst")) == [eid(3)]
    assert get(client, env, actor_role="Root").status_code == 422


def test_error_code_filter(client, env):
    seed(env, row(1), failure(2, "SQL_POLICY_DENIED"), failure(3, "EXECUTION_TIMEOUT"), failure(4, "SQL_POLICY_DENIED"))
    assert ids(get(client, env, error_code="SQL_POLICY_DENIED")) == [eid(4), eid(2)]
    assert ids(get(client, env, error_code="EXECUTION_TIMEOUT")) == [eid(3)]
    assert ids(get(client, env, error_code="NOT_A_CODE")) == []
    for bad in ("lowercase", "A", "X; DROP", "A" * 41):
        assert get(client, env, error_code=bad).status_code == 422


def test_date_filters_are_inclusive_utc_days(client, env):
    seed(env,
         row(1, occurred_at="2026-12-09 23:59:59.999999"),
         row(2, occurred_at="2026-12-10 00:00:00.000000"),
         row(3, occurred_at="2026-12-10 23:59:59.999999"),
         row(4, occurred_at="2026-12-11 00:00:00.000000"))
    assert ids(get(client, env, start_date="2026-12-10")) == [eid(4), eid(3), eid(2)]
    assert ids(get(client, env, end_date="2026-12-10")) == [eid(3), eid(2), eid(1)]
    assert ids(get(client, env, start_date="2026-12-10", end_date="2026-12-10")) == [eid(3), eid(2)]
    assert ids(get(client, env, start_date="2027-01-01")) == []


def test_invalid_dates_are_rejected(client, env):
    seed(env, row(1))
    for params in (
        {"start_date": "not-a-date"}, {"end_date": "2026-13-40"}, {"start_date": "2026-12-11", "end_date": "2026-12-10"},
        {"start_date": "1999-12-31"}, {"end_date": "2101-01-01"}, {"end_date": "9999-12-31"},
    ):
        r = get(client, env, **params)
        assert r.status_code == 422, params
        assert r.json()["error"]["code"] == "validation_error"


def test_filters_combine(client, env):
    seed(env, row(1), row(2, actor_role="Support", actor_username=SUPPORT), failure(3, actor_role="Support", actor_username=SUPPORT),
         failure(4, "EXECUTION_TIMEOUT", actor_role="Support", actor_username=SUPPORT))
    r = get(client, env, outcome="failure", actor_role="Support", error_code="SQL_POLICY_DENIED", search="sam")
    assert ids(r) == [eid(3)] and r.json()["total"] == 1


# ---- detail -----------------------------------------------------------------------------------------------------
def test_detail_returns_the_safe_record(client, env):
    seed(env, row(1), failure(2, "SQL_POLICY_DENIED", risk_floor="DENY", risk_reason_code="SERVER_FLOOR"))
    r = get(client, env, f"/{eid(2)}")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert set(body) == ENTRY_FIELDS
    assert body["execution_id"] == eid(2) and body["outcome"] == "failure" and body["error_code"] == "SQL_POLICY_DENIED"
    assert body["row_count"] is None and body["masked_count"] is None and body["risk_floor"] == "DENY"
    assert get(client, env, f"/{eid(1)}").json()["row_count"] == 1


@pytest.mark.parametrize("missing", ["ffffffffffffffff", "0" * 16, "short", "G" * 16, "A" * 16, "x" * 300, "stats ", "%2e%2e"])
def test_unknown_or_malformed_execution_id_is_404(client, env, missing):
    seed(env, row(1))
    r = get(client, env, f"/{missing}")
    assert r.status_code == 404
    assert r.json()["error"] == {
        "code": "audit_record_not_found", "message": "Audit record not found.", "request_id": r.headers["x-request-id"],
    }
    assert r.headers["cache-control"] == "no-store"


def test_non_admin_cannot_probe_for_existing_ids(client, env):
    seed(env, row(1))
    a = get(client, env, f"/{eid(1)}", user=SUPPORT)
    b = get(client, env, f"/{eid(9)}", user=SUPPORT)
    assert a.status_code == b.status_code == 403 and a.json()["error"]["message"] == b.json()["error"]["message"]


# ---- statistics --------------------------------------------------------------------------------------------------
def test_stats_match_the_stored_records(client, env):
    rows = [row(1, duration_ms=10, masked_count=2), row(2, duration_ms=20, masked_count=0), row(3, duration_ms=45, masked_count=3, column_count=5),
            failure(4, duration_ms=5), failure(5, "EXECUTION_TIMEOUT", duration_ms=100)]
    seed(env, *rows)
    body = get(client, env, "/stats").json()
    assert body == {
        "total_executions": 5, "successful_executions": 3, "failed_executions": 2, "total_masked_columns": 5,
        "average_duration_ms": 36.0,
    }
    con = sqlite3.connect(f"{env.meta_db_path.as_uri()}?mode=ro", uri=True)  # recomputed independently from the table
    total, ok, masked, avg = con.execute(
        "SELECT count(*), sum(outcome='success'), sum(coalesce(masked_count,0)), avg(duration_ms) FROM query_audit_log"
    ).fetchone()
    con.close()
    assert (total, ok, masked, avg) == (5, 3, 5, 36.0)
    assert get(client, env, "/stats").headers["cache-control"] == "no-store"


def test_stats_follow_new_records_and_filters(client, env):
    seed(env, row(1, masked_count=2), failure(2))
    assert get(client, env, "/stats").json()["total_executions"] == 2
    seed(env, row(3, masked_count=4, actor_role="Support", actor_username=SUPPORT))
    assert get(client, env, "/stats").json()["total_masked_columns"] == 6
    filtered = get(client, env, "/stats", actor_role="Support").json()
    assert (filtered["total_executions"], filtered["successful_executions"], filtered["total_masked_columns"]) == (1, 1, 4)
    assert get(client, env, "/stats", outcome="failure").json()["failed_executions"] == 1
    assert get(client, env, "/stats", start_date="2027-01-01").json()["total_executions"] == 0
    assert get(client, env, "/stats", start_date="2026-12-11", end_date="2026-12-10").status_code == 422


def test_facets_list_values_present_in_the_log(client, env):
    seed(env, row(1), row(2, connection_name="saffron_bank_postgresql"), failure(3, "EXECUTION_TIMEOUT", connection_name=None),
         failure(4, "SQL_POLICY_DENIED"), failure(5, "SQL_POLICY_DENIED"))
    assert get(client, env, "/facets").json() == {
        "connections": ["saffron_bank_postgresql", "saffron_bank_sqlite"],
        "error_codes": ["EXECUTION_TIMEOUT", "SQL_POLICY_DENIED"],
    }


# ---- read-only and immutable -------------------------------------------------------------------------------------
@pytest.mark.parametrize("path", ENDPOINTS)
@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_only_get_is_routed(client, env, path, method):
    seed(env, row(1))
    before = audit_rows(env)
    r = getattr(client, method)(f"{URL}{path}", headers=auth(env), **({} if method == "delete" else {"json": {"outcome": "failure"}}))
    assert r.status_code == 405
    assert audit_rows(env) == before


def test_reading_never_changes_the_database_file(client, env):
    seed(env, row(1), failure(2), row(3))
    path = env.meta_db_path
    before_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    before_rows = audit_rows(env)
    for p in ("", "/stats", "/facets", f"/{eid(1)}", f"/{eid(77)}"):
        get(client, env, p)
    get(client, env, search="a", outcome="failure", page=1, page_size=1)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before_hash
    assert audit_rows(env) == before_rows


def test_the_append_only_triggers_are_untouched_and_still_refuse_changes(client, env):
    seed(env, row(1))
    get(client, env)
    with raw(env.meta_db_path) as con:
        names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert {"trg_qal_no_update", "trg_qal_no_delete", "trg_qal_no_replace"} <= names
        for sql in ("UPDATE query_audit_log SET outcome='success'", "DELETE FROM query_audit_log"):
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                con.execute(sql)
        assert con.execute("SELECT max(version) FROM schema_version").fetchone()[0] == 7  # no schema change (7 = current, Phase 4C.6.1)


def test_the_reader_issues_only_select_statements(env):
    from sqlalchemy import event

    from app.services.audit.query_audit_reader import AuditFilters, AuditLogReader

    seed(env, row(1), failure(2))
    engine = build_meta_engine(env)
    seen: list[str] = []
    event.listen(engine, "before_cursor_execute", lambda conn, cur, stmt, *a: seen.append(stmt.strip().split()[0].upper()))
    with Session(engine) as s:
        reader = AuditLogReader(s)
        reader.list(AuditFilters(search="a", outcome="failure"), 1, 10)
        reader.get(eid(1))
        reader.stats(AuditFilters())
        reader.facets()
    engine.dispose()
    assert seen and set(seen) == {"SELECT"}


# ---- nothing sensitive is returned -------------------------------------------------------------------------------
def test_responses_contain_only_audit_schema_fields(client, env):
    seed(env, row(1), failure(2))
    def keys(node):
        if isinstance(node, dict):
            for k, v in node.items():
                yield k
                yield from keys(v)
        elif isinstance(node, list):
            for v in node:
                yield from keys(v)

    for path in ("", f"/{eid(1)}", "/stats", "/facets"):
        names = set(keys(get(client, env, path).json()))
        assert not {n for n in names if any(w in n for w in FORBIDDEN_WORDS)}, (path, names)
    assert set(get(client, env).json()["items"][0]) == ENTRY_FIELDS  # exactly the documented columns, no more
    schema_columns = {c for c in ENTRY_FIELDS}
    with raw(env.meta_db_path) as con:
        table_columns = {r[1] for r in con.execute("PRAGMA table_info(query_audit_log)")}
    assert schema_columns <= table_columns  # nothing is invented or computed from elsewhere
    assert not {c for c in table_columns if re.search(r"sql|param|statement|result|value|password|secret|url", c)}


def test_execution_sql_and_parameters_never_reach_the_audit_api(env, tagged, rules, monkeypatch):
    """End to end with the REAL SQL Playground: the audit trail of a query holds none of its text or parameters."""
    from app.api.query import reset_query_limiter
    from app.main import create_app

    sentinel_sql, sentinel_param = "sentinel_alias_zz", "B-SENTINEL-PARAM-77"
    monkeypatch.setenv("QUERY_RISK_FLOOR", "ALLOW")
    monkeypatch.setenv("HMAC_SECRET", SECRET)
    clear_settings_cache()
    reset_query_limiter()
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        ran = c.post(
            "/api/query/execute", headers=auth(env, ANALYST),
            json={"connection_name": CONN, "sql": f"SELECT customer_id AS {sentinel_sql} FROM customers WHERE branch_code = :b",
                  "parameters": {"b": sentinel_param}},
        )
        assert ran.status_code == 200, ran.text
        listed = c.get(URL, headers=auth(env))
        detail = c.get(f"{URL}/{ran.json()['execution_id']}", headers=auth(env))
        stats = c.get(f"{URL}/stats", headers=auth(env))
    assert listed.status_code == 200 and listed.json()["total"] == 1 and detail.status_code == 200
    assert detail.json()["actor_username"] == ANALYST and detail.json()["outcome"] == "success"
    for r in (listed, detail, stats):
        assert sentinel_sql not in r.text and sentinel_param not in r.text and "customers" not in r.text


def test_missing_metadata_database_is_a_sanitised_503(client, env):
    headers = auth(env)
    Path(env.meta_db_path).unlink()
    reset_engine_caches()
    r = client.get(URL, headers=headers)
    assert r.status_code == 503
    assert str(env.meta_db_path) not in r.text and "sqlite" not in r.text.lower()
    assert r.headers["cache-control"] == "no-store"


def test_unmigrated_database_without_the_audit_table_is_a_sanitised_503(client, env):
    headers = auth(env)
    with raw(env.meta_db_path, foreign_keys=False) as con:
        for t in ("trg_qal_no_update", "trg_qal_no_delete", "trg_qal_no_replace"):
            con.execute(f"DROP TRIGGER {t}")
        con.execute("DROP TABLE query_audit_log")
        con.commit()
    for path in ("", "/stats", "/facets", f"/{eid(1)}"):
        r = client.get(f"{URL}{path}", headers=headers)
        assert r.status_code == 503, path
        assert r.json()["error"]["code"] == "audit_store_unavailable"
        assert "query_audit_log" not in r.text and "no such table" not in r.text.lower()


def test_openapi_documents_read_only_routes(env):
    from app.main import create_app

    paths = {p: set(m) for p, m in create_app().openapi()["paths"].items() if p.startswith(URL)}
    assert paths == {
        "/api/audit-logs": {"get"}, "/api/audit-logs/stats": {"get"}, "/api/audit-logs/facets": {"get"},
        "/api/audit-logs/{execution_id}": {"get"},
    }