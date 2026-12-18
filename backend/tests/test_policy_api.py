"""Phase 4A.5 tests: the Admin-only masking-policy management API.

Everything runs on disposable metadata databases under pytest's tmp_path through FastAPI's TestClient and the real
JWT code. The real ``data/maskx_meta.db``, the banking databases, PostgreSQL and ``.env`` are never opened (the
Settings ``env_file`` is switched off for these tests, and every route that could reach a target database is trapped).
"""

from __future__ import annotations

import inspect
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

import app.api.deps as deps_module
import app.api.policies as policies_module
import app.core.database as database_module
from app.api.deps import get_meta_db, get_policy_service
from app.core.config import Settings, clear_settings_cache
from app.core.database import build_meta_engine, reset_engine_caches
from app.core.security import create_access_token
from app.models.meta import AppUser
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.seed import default_connection_descriptors, seed_connection_descriptors
from app.services.policy import errors as policy_errors
from app.services.policy.service import PolicyService
from tests.policy_meta_helpers import build_v2_database, fingerprint

JWT_SECRET = "unit-test-jwt-secret-0123456789-abcdefghijklmnop"
HMAC_SECRET = "SENTINEL-HMAC-unit-test-secret-0123456789-abcdef"
PG_MARKER = "PgPassword-MUST-NOT-LEAK-12345"
CONN = "saffron_bank_sqlite"
ADMIN, ADMIN2, SUPPORT, ANALYST, RETIRED = "admin_anita", "admin_ben", "support_sam", "analyst_ana", "retired_rita"
PII = "priya.sharma@example.test"
PHONE = "9876543210"


# ---------------------------------------------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------------------------------------------
@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setitem(Settings.model_config, "env_file", None)  # never read the real .env
    meta = tmp_path / "data" / "maskx_meta.db"
    monkeypatch.setenv("META_DB_PATH", str(meta))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(tmp_path / "bank" / "never_created.db"))
    monkeypatch.setenv("JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("PG_PASSWORD", PG_MARKER)
    clear_settings_cache()
    reset_engine_caches()
    settings = Settings(_env_file=None)
    initialize_meta_database(settings)
    engine = build_meta_engine(settings)
    with Session(engine) as s:
        for username, role, active in [
            (ADMIN, "Admin", True), (ADMIN2, "Admin", True), (SUPPORT, "Support", True),
            (ANALYST, "Analyst", True), (RETIRED, "Admin", False),
        ]:
            s.add(AppUser(username=username, display_name=username.title(), role=role, is_active=active))
        seed_connection_descriptors(s, default_connection_descriptors(settings))
        s.commit()
    engine.dispose()
    return settings


@pytest.fixture(autouse=True)
def target_and_pg_traps(monkeypatch):
    """Any attempt to reach a banking database or PostgreSQL from this API fails the test."""
    def trap(*_a, **_k):
        raise AssertionError("the policy API must never touch a target database")

    trap.cache_clear = lambda: None  # type: ignore[attr-defined]  # the autouse env fixture calls it
    monkeypatch.setattr(database_module, "get_target_engine", trap)
    monkeypatch.setattr(database_module, "build_postgres_target_engine", trap)
    monkeypatch.setattr(database_module, "build_sqlite_target_engine", trap)
    monkeypatch.setattr(deps_module, "get_connector", trap)


def _client(raise_server_exceptions: bool = False):
    from app.main import create_app

    app = create_app()
    return app, TestClient(app, raise_server_exceptions=raise_server_exceptions)


@pytest.fixture
def app_client(env):
    app, c = _client()
    with c:
        yield app, c


@pytest.fixture
def client(app_client):
    return app_client[1]


@pytest.fixture
def hmac_client(env, monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", HMAC_SECRET)
    clear_settings_cache()
    _app, c = _client()
    with c:
        yield c


def token_for(env, username=ADMIN):
    return create_access_token(username, env)


def hdr(env, username=ADMIN):
    return {"Authorization": f"Bearer {token_for(env, username)}"}


@pytest.fixture
def admin(env):
    return hdr(env, ADMIN)


def mask(**overrides):
    body = dict(
        name="Analysts see masked e-mail", role="Analyst", decision="MASK", strategy="EMAIL_MASK",
        connection_name=CONN, detected_type="EMAIL",
    )
    body.update(overrides)
    return body


def allow(**overrides):
    body = dict(
        name="Admin raw access", role="Admin", decision="ALLOW", connection_name=CONN,
        justification="Approved by the data protection officer",
    )
    body.update(overrides)
    return body


def reason(text="Quarterly review"):
    return {"change_reason": text}


def create(client, admin, **overrides):
    r = client.post("/api/policies", headers=admin, json=mask(**overrides))
    assert r.status_code == 201, r.text
    return r.json()


def act(client, admin, policy, action="activate", reason_text="Go live"):
    r = client.post(
        f"/api/policies/{policy['id']}/{action}", headers=admin,
        json={"expected_version": policy["version"], "change_reason": reason_text},
    )
    assert r.status_code == 200, r.text
    return r.json()


def rows(env, table):
    con = sqlite3.connect(env.meta_db_path)
    try:
        return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        con.close()


def error(r):
    return r.json()["error"]


CREATE_BODY = mask()
ACTION = {"expected_version": 1, "change_reason": "valid reason"}
PATCH_BODY = {"expected_version": 1, "change_reason": "valid reason", "priority": 5}
ENDPOINTS = [
    ("post", "/api/policies", CREATE_BODY),
    ("get", "/api/policies", None),
    ("get", "/api/policies/1", None),
    ("patch", "/api/policies/1", PATCH_BODY),
    ("post", "/api/policies/1/activate", ACTION),
    ("post", "/api/policies/1/deactivate", ACTION),
    ("get", "/api/policies/1/versions", None),
    ("get", "/api/policies/1/versions/1", None),
]


def call(client, method, url, body, headers=None):
    return client.request(method, url, json=body, headers=headers or {})


# =============================================================================================================== A. auth
@pytest.mark.parametrize("method,url,body", ENDPOINTS)
def test_missing_token_is_401(client, method, url, body):
    r = call(client, method, url, body)
    assert r.status_code == 401 and error(r)["code"] == "not_authenticated"
    assert r.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("method,url,body", ENDPOINTS)
def test_malformed_and_foreign_credentials_are_401(client, env, method, url, body):
    now = datetime.now(timezone.utc)
    good = {"sub": ADMIN, "iat": now, "exp": now + timedelta(minutes=5)}
    bad_tokens = [
        "not-a-jwt",
        "a.b.c",
        "x" * 5000,
        jwt.encode({**good, "exp": now - timedelta(minutes=5), "iat": now - timedelta(minutes=10)}, JWT_SECRET, "HS256"),
        jwt.encode(good, "another-secret-0123456789-abcdefghijklmnopqrst", "HS256"),
        jwt.encode(good, JWT_SECRET, "HS512"),  # algorithm is pinned by the server, not by the token
        jwt.encode({"iat": now, "exp": now + timedelta(minutes=5)}, JWT_SECRET, "HS256"),  # no subject
        jwt.encode({**good, "sub": "ghost_user"}, JWT_SECRET, "HS256"),  # unknown user
        jwt.encode(good, None, algorithm="none"),
    ]
    for tok in bad_tokens:
        r = call(client, method, url, body, {"Authorization": f"Bearer {tok}"})
        assert r.status_code == 401 and error(r)["code"] == "not_authenticated", tok[:20]
    r = call(client, method, url, body, {"Authorization": f"Basic {token_for(env)}"})
    assert r.status_code == 401


@pytest.mark.parametrize("method,url,body", ENDPOINTS)
def test_inactive_user_is_refused(client, env, method, url, body):
    r = call(client, method, url, body, hdr(env, RETIRED))
    # The existing auth layer answers an inactive account exactly like an invalid token (401): no account enumeration.
    assert r.status_code == 401 and error(r)["code"] == "not_authenticated"


@pytest.mark.parametrize("who", [SUPPORT, ANALYST])
@pytest.mark.parametrize("method,url,body", ENDPOINTS)
def test_non_admins_are_forbidden_and_nothing_is_written(client, env, who, method, url, body):
    r = call(client, method, url, body, hdr(env, who))
    assert r.status_code == 403 and error(r)["code"] == "forbidden"
    assert rows(env, "masking_policies") == rows(env, "masking_policy_versions") == 0


def test_admin_is_allowed_on_every_endpoint(client, env, admin):
    p = create(client, admin)
    assert client.get("/api/policies", headers=admin).status_code == 200
    assert client.get(f"/api/policies/{p['id']}", headers=admin).status_code == 200
    assert client.get(f"/api/policies/{p['id']}/versions", headers=admin).status_code == 200
    assert client.get(f"/api/policies/{p['id']}/versions/1", headers=admin).status_code == 200


def test_role_comes_from_the_database_not_from_the_token_or_request(client, env):
    now = datetime.now(timezone.utc)
    claims = {"sub": SUPPORT, "iat": now, "exp": now + timedelta(minutes=5), "role": "Admin", "roles": ["Admin"]}
    forged = {"Authorization": f"Bearer {jwt.encode(claims, JWT_SECRET, 'HS256')}", "X-Role": "Admin",
              "X-User": ADMIN, "X-Actor": ADMIN}
    r = client.post("/api/policies?role=Admin&actor=admin_anita", headers=forged, json=mask())
    assert r.status_code == 403
    assert client.get("/api/policies", headers=forged).status_code == 403
    assert rows(env, "masking_policies") == 0

    # demoting an admin takes effect immediately for tokens that were already issued
    h = hdr(env, ADMIN2)
    assert client.get("/api/policies", headers=h).status_code == 200
    engine = build_meta_engine(env)
    with Session(engine) as s:
        s.query(AppUser).filter_by(username=ADMIN2).update({"role": "Support"})
        s.commit()
    engine.dispose()
    assert client.get("/api/policies", headers=h).status_code == 403


def test_auth_runs_before_body_validation(client):
    r = client.post("/api/policies", json={"nonsense": True})
    assert r.status_code == 401


# ============================================================================================================ B. create
def test_create_returns_201_inactive_version_one_with_the_real_actor(client, admin):
    r = client.post("/api/policies", headers=admin, json=mask(priority=250, description="Hide the mailbox"))
    assert r.status_code == 201 and r.headers["cache-control"] == "no-store"
    p = r.json()
    assert (p["is_active"], p["version"], p["created_by"], p["updated_by"]) == (False, 1, ADMIN, ADMIN)
    assert p["id"] >= 1 and p["priority"] == 250 and p["strategy"] == "EMAIL_MASK" and p["connection_name"] == CONN
    assert p["activated_by"] is p["activated_at"] is p["deactivated_by"] is p["deactivated_at"] is None
    assert set(p) == {
        "id", "name", "description", "connection_name", "schema_name", "table_name", "column_name", "detected_type",
        "classification", "role", "decision", "strategy", "strategy_params", "priority", "justification", "is_active",
        "version", "created_by", "updated_by", "created_at", "updated_at", "activated_by", "activated_at",
        "deactivated_by", "deactivated_at",
    }
    assert client.get(f"/api/policies/{p['id']}", headers=admin).json() == p


def test_the_actor_is_the_authenticated_user_for_every_admin(client, env):
    one = client.post("/api/policies", headers=hdr(env, ADMIN), json=mask(name="by anita")).json()
    two = client.post("/api/policies", headers=hdr(env, ADMIN2), json=mask(name="by ben")).json()
    assert (one["created_by"], two["created_by"]) == (ADMIN, ADMIN2)


@pytest.mark.parametrize("field,value", [
    ("id", 99), ("version", 7), ("is_active", True), ("created_by", "root"), ("updated_by", "root"), ("actor", "root"),
    ("username", "root"), ("user", "root"), ("created_at", "2020-01-01T00:00:00Z"), ("updated_at", "x"),
    ("activated_by", "root"), ("activated_at", "x"), ("deactivated_by", "root"), ("deactivated_at", "x"),
    ("expected_version", 1), ("is_admin", True), ("unknown_field", 1), ("sql", "DROP TABLE masking_policies"),
])
def test_create_rejects_server_controlled_and_unknown_fields(client, env, admin, field, value):
    r = client.post("/api/policies", headers=admin, json=mask(**{field: value}))
    assert r.status_code == 422 and error(r)["code"] == "validation_error"
    assert rows(env, "masking_policies") == 0


@pytest.mark.parametrize("override", [
    {"priority": True}, {"priority": 5.0}, {"priority": "5"}, {"priority": -1}, {"priority": 1001},
    {"name": 5}, {"name": ""}, {"name": "x" * 121}, {"description": ""}, {"description": "d" * 501},
    {"role": "admin"}, {"role": "Root"}, {"role": ""}, {"decision": "mask"}, {"decision": "MAYBE"},
    {"strategy": "email_mask"}, {"strategy": "ROT13"}, {"classification": "SECRET"},
    {"strategy_params": []}, {"strategy_params": "x"}, {"strategy_params": {"mask_char": 1.5}},
    {"strategy_params": {"mask_char": None}}, {"strategy_params": {"a": {"b": 1}}},
    {"strategy_params": {f"k{i}": 1 for i in range(17)}}, {"strategy_params": {"k" * 65: 1}},
    {"change_reason": "abc"}, {"change_reason": "r" * 301}, {"change_reason": 5},
    {"is_active": "yes"}, {"connection_name": ["x"]}, {"justification": ""},
])
def test_create_validation_is_strict(client, env, admin, override):
    r = client.post("/api/policies", headers=admin, json=mask(**override))
    assert r.status_code == 422, r.text
    assert rows(env, "masking_policies") == 0


def test_required_fields_and_body_shapes(client, admin):
    for body in [{}, {"name": "only a name"}, mask(role=None), mask(decision=None), [], "x", 5]:
        assert client.post("/api/policies", headers=admin, json=body).status_code == 422
    r = client.post("/api/policies", headers={**admin, "Content-Type": "application/json"}, content="{not json")
    assert r.status_code == 422


def test_service_rules_are_enforced_through_the_api(client, env, admin):
    cases = [
        (mask(strategy=None), "strategy"),  # MASK needs a strategy
        (mask(decision="DENY"), "strategy"),  # DENY forbids one
        (allow(justification=None), "justification"),
        (allow(justification="too short"), "justification"),
        (allow(role="*"), "role"),
        (allow(connection_name=None), "connection"),
        (mask(connection_name="no_such_connection"), "connection"),
        (mask(strategy_params={"mask_char": "ab"}), "param"),
        (mask(strategy_params={"unknown_param": 1}), "param"),
    ]
    for body, _hint in cases:
        r = client.post("/api/policies", headers=admin, json=body)
        assert r.status_code == 422, (body, r.text)
        e = error(r)
        assert e["code"] == "invalid_policy" and e["details"] and all("msg" in d for d in e["details"])
    assert rows(env, "masking_policies") == 0


def test_duplicate_name_is_409_case_insensitive(client, admin):
    create(client, admin, name="Unique Name")
    r = client.post("/api/policies", headers=admin, json=mask(name="unique name"))
    assert r.status_code == 409 and error(r)["code"] == "policy_name_exists"


def test_create_with_an_optional_change_reason_is_recorded(client, admin):
    p = create(client, admin, change_reason="Requested by the DPO")
    v = client.get(f"/api/policies/{p['id']}/versions/1", headers=admin).json()
    assert v["change_type"] == "create" and v["change_reason"] == "Requested by the DPO" and v["changed_by"] == ADMIN


def test_a_new_allow_policy_is_still_inactive(client, admin):
    p = client.post("/api/policies", headers=admin, json=allow()).json()
    assert p["is_active"] is False and p["decision"] == "ALLOW"


# =========================================================================================================== C. list/get
def test_list_filters_ordering_and_pagination(client, admin):
    a = create(client, admin, name="a", priority=100, detected_type="EMAIL", classification="PII_HIGH")
    b = create(client, admin, name="b", priority=300, detected_type="PAN", classification="FINANCIAL_CONFIDENTIAL",
               role="Support", strategy="PARTIAL_MASK")
    c = client.post("/api/policies", headers=admin, json=dict(
        name="c", role="Analyst", decision="DENY", connection_name=CONN, schema_name="main", table_name="customers",
        column_name="emailid")).json()
    act(client, admin, a)
    body = client.get("/api/policies", headers=admin).json()
    assert body["total"] == 3 and body["page"] == 1 and body["page_size"] == 25
    assert [i["name"] for i in body["items"]] == ["b", "a", "c"]  # priority 300, then the two 100s by id

    def names(**params):
        r = client.get("/api/policies", headers=admin, params=params)
        assert r.status_code == 200, r.text
        return {i["name"] for i in r.json()["items"]}

    assert names(is_active="true") == {"a"} and names(is_active="false") == {"b", "c"}
    assert names(connection_name=CONN) == {"a", "b", "c"}
    assert names(schema_name="main") == {"c"} and names(table_name="customers") == {"c"}
    assert names(column_name="emailid") == {"c"}
    assert names(role="Support") == {"b"} and names(role="Analyst") == {"a", "c"}
    assert names(decision="DENY") == {"c"} and names(decision="MASK") == {"a", "b"}
    assert names(detected_type="PAN") == {"b"} and names(classification="PII_HIGH") == {"a"}
    assert names(strategy="EMAIL_MASK") == {"a"}
    assert names(role="Analyst", decision="MASK") == {"a"}
    page = client.get("/api/policies", headers=admin, params={"page": 2, "page_size": 2}).json()
    assert page["total"] == 3 and page["page"] == 2 and page["page_size"] == 2 and len(page["items"]) == 1
    assert client.get("/api/policies", headers=admin, params={"page": 9}).json()["items"] == []
    assert b["id"] and c["id"]


@pytest.mark.parametrize("params", [
    {"page": 0}, {"page": -1}, {"page": 100001}, {"page": "x"}, {"page": "1.5"}, {"page": ""},
    {"page_size": 0}, {"page_size": 201}, {"page_size": "all"}, {"page_size": "-5"},
    {"is_active": "yes"}, {"is_active": "1"}, {"is_active": "True"}, {"is_active": ""},
    {"role": "admin"}, {"role": "root"}, {"decision": "allow"}, {"decision": "X"}, {"classification": "pii_high"},
    {"strategy": "NOPE"}, {"connection_name": ""}, {"connection_name": "x" * 65}, {"schema_name": "a\x00b"},
    {"table_name": "x" * 129}, {"column_name": "line\nbreak"}, {"detected_type": "x" * 41},
])
def test_list_rejects_malformed_inputs(client, admin, params):
    r = client.get("/api/policies", headers=admin, params=params)
    assert r.status_code == 422 and error(r)["code"] == "validation_error", r.text


def test_filters_with_sql_injection_strings_are_inert(client, env, admin):
    create(client, admin)
    before = rows(env, "masking_policies")
    attacks = ["' OR '1'='1", "x'; DROP TABLE masking_policies; --", "%", "_", "\" OR \"\"=\"", "1; DELETE FROM app_users"]
    for attack in attacks:
        for field in ("connection_name", "schema_name", "table_name", "column_name", "detected_type"):
            r = client.get("/api/policies", headers=admin, params={field: attack})
            assert r.status_code in (200, 422), r.text
            if r.status_code == 200:
                assert r.json()["total"] == 0  # compared literally: matches nothing, not everything
    assert rows(env, "masking_policies") == before == 1 and rows(env, "app_users") == 5


@pytest.mark.parametrize("bad", ["abc", "0", "-1", "1.5", "01", "1e3", "%20", "1%20OR%201=1", "99999999999", "1_0", "+1"])
def test_policy_id_format_is_validated(client, admin, bad):
    for url in (f"/api/policies/{bad}", f"/api/policies/{bad}/versions", f"/api/policies/{bad}/versions/1"):
        r = client.get(url, headers=admin)
        assert r.status_code == 422 and error(r)["code"] == "validation_error", (url, r.text)


def test_get_missing_policy_is_404_with_no_internals(client, admin):
    for url in ("/api/policies/424242", "/api/policies/424242/versions", "/api/policies/424242/versions/1"):
        r = client.get(url, headers=admin)
        assert r.status_code == 404 and error(r)["code"] == "policy_not_found", url
        text = r.text.lower()
        assert "sqlite" not in text and "select " not in text and "traceback" not in text and ".db" not in text
    assert client.get("/api/policies/2147483647", headers=admin).status_code == 404


# ============================================================================================================= D. update
def patch(client, admin, p, expected=None, **fields):
    body = {"expected_version": p["version"] if expected is None else expected, "change_reason": "Tuning priority"}
    body.update(fields)
    return client.patch(f"/api/policies/{p['id']}", headers=admin, json=body)


def test_update_changes_only_the_listed_fields_and_bumps_the_version(client, env, admin):
    p = create(client, admin, description="before")
    r = patch(client, admin, p, priority=400, description="after")
    assert r.status_code == 200, r.text
    u = r.json()
    assert u["version"] == 2 and u["priority"] == 400 and u["description"] == "after" and u["updated_by"] == ADMIN
    assert u["name"] == p["name"] and u["strategy"] == p["strategy"] and u["is_active"] is False  # nothing implicit
    v = client.get(f"/api/policies/{p['id']}/versions/2", headers=admin).json()
    assert v["change_type"] == "update" and v["change_reason"] == "Tuning priority" and v["changed_by"] == ADMIN
    assert v["priority"] == 400


def test_update_by_a_second_admin_records_that_admin(client, env, admin):
    p = create(client, admin)
    r = client.patch(f"/api/policies/{p['id']}", headers=hdr(env, ADMIN2),
                     json={"expected_version": 1, "change_reason": "Second opinion", "priority": 7})
    assert r.json()["updated_by"] == ADMIN2 and r.json()["created_by"] == ADMIN


def test_update_can_clear_a_nullable_field_with_an_explicit_null(client, admin):
    p = create(client, admin, description="to be cleared")
    assert patch(client, admin, p, description=None).json()["description"] is None


@pytest.mark.parametrize("missing", ["expected_version", "change_reason"])
def test_update_requires_expected_version_and_reason(client, admin, missing):
    p = create(client, admin)
    body = {"expected_version": 1, "change_reason": "Valid reason", "priority": 3}
    del body[missing]
    r = client.patch(f"/api/policies/{p['id']}", headers=admin, json=body)
    assert r.status_code == 422 and error(r)["code"] == "validation_error"


@pytest.mark.parametrize("override", [
    {"expected_version": True}, {"expected_version": 1.0}, {"expected_version": "1"}, {"expected_version": 0},
    {"expected_version": -1}, {"expected_version": None}, {"change_reason": "abcd"}, {"change_reason": "r" * 301},
    {"change_reason": None}, {"priority": True}, {"priority": "9"}, {"priority": 1.5}, {"priority": None},
    {"name": None}, {"role": None}, {"decision": None}, {"role": "admin"}, {"strategy": "NOPE"},
    {"strategy_params": [1]},
])
def test_update_validation_is_strict(client, env, admin, override):
    p = create(client, admin)
    body = {"expected_version": 1, "change_reason": "Valid reason", "priority": 3}
    body.update(override)
    r = client.patch(f"/api/policies/{p['id']}", headers=admin, json=body)
    assert r.status_code == 422, r.text
    assert client.get(f"/api/policies/{p['id']}", headers=admin).json()["version"] == 1


@pytest.mark.parametrize("field,value", [
    ("id", 5), ("version", 9), ("is_active", True), ("created_by", "x"), ("updated_by", "x"), ("actor", "x"),
    ("created_at", "x"), ("activated_by", "x"), ("deactivated_at", "x"), ("whatever", 1),
])
def test_update_rejects_server_managed_and_unknown_fields(client, admin, field, value):
    p = create(client, admin)
    r = patch(client, admin, p, **{field: value})
    assert r.status_code == 422 and error(r)["code"] == "validation_error"
    assert client.get(f"/api/policies/{p['id']}", headers=admin).json()["version"] == 1


def test_update_with_no_changes_is_422_from_the_service(client, admin):
    p = create(client, admin)
    r = client.patch(f"/api/policies/{p['id']}", headers=admin, json={"expected_version": 1, "change_reason": "Nothing"})
    assert r.status_code == 422 and error(r)["code"] == "invalid_policy"
    assert client.get("/api/policies/%d/versions" % p["id"], headers=admin).json()["total"] == 1


def test_update_with_a_stale_version_is_409_and_changes_nothing(client, admin):
    p = create(client, admin)
    assert patch(client, admin, p, priority=1).status_code == 200  # now at version 2
    r = patch(client, admin, p, expected=1, priority=2)
    assert r.status_code == 409 and error(r)["code"] == "policy_version_conflict"
    assert patch(client, admin, p, expected=99, priority=2).status_code == 409
    now = client.get(f"/api/policies/{p['id']}", headers=admin).json()
    assert now["version"] == 2 and now["priority"] == 1


def test_update_missing_policy_is_404(client, admin):
    r = client.patch("/api/policies/4242", headers=admin, json={**PATCH_BODY})
    assert r.status_code == 404 and error(r)["code"] == "policy_not_found"


def test_update_never_activates_or_deactivates(client, admin):
    p = act(client, admin, create(client, admin))
    u = patch(client, admin, p, priority=77).json()
    assert u["is_active"] is True and u["version"] == p["version"] + 1 and u["activated_by"] == ADMIN


def test_update_service_validation_and_name_conflicts(client, admin):
    create(client, admin, name="taken")
    p = create(client, admin, name="other")
    assert patch(client, admin, p, name="TAKEN").status_code == 409
    assert patch(client, admin, p, decision="DENY").status_code == 422  # DENY with a strategy: service rule
    assert patch(client, admin, p, connection_name="no_such_connection").status_code == 422


def test_an_active_allow_policy_cannot_be_edited_until_deactivated(client, admin):
    p = act(client, admin, client.post("/api/policies", headers=admin, json=allow()).json())
    r = patch(client, admin, p, justification="A different justification entirely")
    assert r.status_code == 422 and error(r)["code"] == "invalid_policy"
    p = act(client, admin, p, "deactivate", "Taking it offline")
    assert patch(client, admin, p, justification="A different justification entirely").status_code == 200


# ============================================================================================ E. activation / deactivation
def test_activate_and_deactivate_cycle(client, admin, env):
    p = create(client, admin)
    a = act(client, admin, p)
    assert (a["is_active"], a["version"], a["activated_by"]) == (True, 2, ADMIN) and a["activated_at"]
    d = act(client, admin, a, "deactivate", "Rolling back")
    assert (d["is_active"], d["version"], d["deactivated_by"]) == (False, 3, ADMIN) and d["deactivated_at"]
    again = act(client, admin, d)
    assert again["is_active"] is True and again["version"] == 4
    types = [v["change_type"] for v in client.get(f"/api/policies/{p['id']}/versions", headers=admin).json()["items"]]
    assert types == ["activate", "deactivate", "activate", "create"]


def test_activation_by_a_second_admin_uses_that_admins_name(client, env, admin):
    p = create(client, admin)
    r = client.post(f"/api/policies/{p['id']}/activate", headers=hdr(env, ADMIN2),
                    json={"expected_version": 1, "change_reason": "Approved by Ben"})
    assert r.json()["activated_by"] == ADMIN2


@pytest.mark.parametrize("action", ["activate", "deactivate"])
def test_activation_requires_version_and_reason_and_rejects_extras(client, admin, action):
    p = create(client, admin)
    url = f"/api/policies/{p['id']}/{action}"
    for body in [{}, {"expected_version": 1}, {"change_reason": "Valid reason"},
                 {"expected_version": True, "change_reason": "Valid reason"},
                 {"expected_version": 1.0, "change_reason": "Valid reason"},
                 {"expected_version": "1", "change_reason": "Valid reason"},
                 {"expected_version": 1, "change_reason": "abc"},
                 {"expected_version": 1, "change_reason": "Valid reason", "actor": "root"},
                 {"expected_version": 1, "change_reason": "Valid reason", "is_active": True},
                 {"expected_version": 1, "change_reason": "Valid reason", "version": 5}]:
        assert client.post(url, headers=admin, json=body).status_code == 422, body
    assert client.get(f"/api/policies/{p['id']}", headers=admin).json()["version"] == 1


def test_activate_errors(client, admin):
    p = create(client, admin)
    stale = client.post(f"/api/policies/{p['id']}/activate", headers=admin,
                        json={"expected_version": 5, "change_reason": "Stale request"})
    assert stale.status_code == 409 and error(stale)["code"] == "policy_version_conflict"
    a = act(client, admin, p)
    unchanged = client.post(f"/api/policies/{p['id']}/activate", headers=admin,
                            json={"expected_version": a["version"], "change_reason": "Again please"})
    assert unchanged.status_code == 409 and error(unchanged)["code"] == "policy_state_unchanged"
    d = act(client, admin, a, "deactivate")
    unchanged = client.post(f"/api/policies/{p['id']}/deactivate", headers=admin,
                            json={"expected_version": d["version"], "change_reason": "Again please"})
    assert unchanged.status_code == 409
    for action in ("activate", "deactivate"):
        r = client.post(f"/api/policies/31337/{action}", headers=admin, json=ACTION)
        assert r.status_code == 404 and error(r)["code"] == "policy_not_found"
        assert client.post(f"/api/policies/abc/{action}", headers=admin, json=ACTION).status_code == 422


def test_hash_mask_activation_fails_closed_without_an_hmac_secret(client, env, admin):
    p = create(client, admin, name="hash it", strategy="HASH_MASK", detected_type=None,
                 schema_name="main", table_name="customers", column_name="customer_id")
    r = client.post(f"/api/policies/{p['id']}/activate", headers=admin,
                    json={"expected_version": 1, "change_reason": "Needs hashing"})
    assert r.status_code == 503 and error(r)["code"] == "hmac_not_configured"
    assert client.get(f"/api/policies/{p['id']}", headers=admin).json()["is_active"] is False
    assert client.get(f"/api/policies/{p['id']}/versions", headers=admin).json()["total"] == 1


def test_hash_mask_activation_works_when_the_secret_is_configured_and_never_leaks(hmac_client, env):
    admin = hdr(env)
    p = create(hmac_client, admin, name="hash it", strategy="HASH_MASK", detected_type=None,
                 schema_name="main", table_name="customers", column_name="customer_id")
    r = hmac_client.post(f"/api/policies/{p['id']}/activate", headers=admin,
                         json={"expected_version": 1, "change_reason": "Needs hashing"})
    assert r.status_code == 200 and r.json()["is_active"] is True
    everything = r.text + hmac_client.get("/api/policies", headers=admin).text
    everything += hmac_client.get(f"/api/policies/{p['id']}/versions", headers=admin).text
    everything += hmac_client.get("/api/openapi.json").text
    assert HMAC_SECRET not in everything and JWT_SECRET not in everything and PG_MARKER not in everything


def test_a_too_short_hmac_secret_is_not_usable(env, monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", "short-secret")
    clear_settings_cache()
    _app, c = _client()
    with c:
        admin = hdr(env)
        p = create(c, admin, name="hash it", strategy="HASH_MASK", detected_type=None,
                 schema_name="main", table_name="customers", column_name="customer_id")
        r = c.post(f"/api/policies/{p['id']}/activate", headers=admin, json={"expected_version": 1, "change_reason": "Hashing"})
        assert r.status_code == 503 and "short-secret" not in r.text


# ====================================================================================================== F. version history
def test_version_history_and_ordering(client, admin):
    p = create(client, admin, change_reason="Created for tests")
    p = patch(client, admin, p, priority=11).json()
    p = act(client, admin, p)
    p = act(client, admin, p, "deactivate")
    newest = client.get(f"/api/policies/{p['id']}/versions", headers=admin).json()
    assert newest["total"] == 4 and [v["version"] for v in newest["items"]] == [4, 3, 2, 1]
    oldest = client.get(f"/api/policies/{p['id']}/versions", headers=admin, params={"newest_first": "false"}).json()
    assert [v["version"] for v in oldest["items"]] == [1, 2, 3, 4]
    assert [v["change_type"] for v in oldest["items"]] == ["create", "update", "activate", "deactivate"]
    paged = client.get(f"/api/policies/{p['id']}/versions", headers=admin, params={"page": 2, "page_size": 3}).json()
    assert paged["total"] == 4 and paged["page"] == 2 and paged["page_size"] == 3 and [v["version"] for v in paged["items"]] == [1]
    v = oldest["items"][0]
    assert set(v) == {
        "id", "policy_id", "version", "change_type", "change_reason", "name", "connection_name", "schema_name",
        "table_name", "column_name", "detected_type", "classification", "role", "decision", "strategy",
        "strategy_params", "priority", "justification", "is_active", "changed_by", "changed_at",
    }
    assert v["policy_id"] == p["id"] and v["changed_by"] == ADMIN and v["is_active"] is False
    assert oldest["items"][2]["is_active"] is True and oldest["items"][3]["is_active"] is False
    one = client.get(f"/api/policies/{p['id']}/versions/3", headers=admin)
    assert one.status_code == 200 and one.json() == oldest["items"][2]


@pytest.mark.parametrize("params", [
    {"newest_first": "yes"}, {"newest_first": "1"}, {"newest_first": ""}, {"newest_first": "TRUE"},
    {"page": 0}, {"page_size": 201}, {"page_size": 0}, {"page": "x"},
])
def test_version_list_rejects_malformed_inputs(client, admin, params):
    p = create(client, admin)
    assert client.get(f"/api/policies/{p['id']}/versions", headers=admin, params=params).status_code == 422


def test_get_version_validation_and_404s(client, admin):
    p = create(client, admin)
    base = f"/api/policies/{p['id']}/versions"
    assert client.get(f"{base}/2", headers=admin).status_code == 404
    assert error(client.get(f"{base}/2", headers=admin))["code"] == "policy_not_found"
    for bad in ("0", "-1", "abc", "1.5", "99999999999999"):
        assert client.get(f"{base}/{bad}", headers=admin).status_code == 422, bad
    assert client.get("/api/policies/777/versions/1", headers=admin).status_code == 404


def test_history_is_append_only_through_the_api(client, env, admin):
    p = create(client, admin)
    for method in ("put", "delete", "patch", "post"):
        r = getattr(client, method)(f"/api/policies/{p['id']}/versions/1", headers=admin)
        assert r.status_code in (404, 405)
    assert client.delete(f"/api/policies/{p['id']}", headers=admin).status_code == 405
    assert client.put(f"/api/policies/{p['id']}", headers=admin, json=mask()).status_code == 405
    assert rows(env, "masking_policies") == rows(env, "masking_policy_versions") == 1


# ===================================================================================================== G. error handling
def test_store_errors_map_to_503_with_fixed_bodies(client, admin, monkeypatch):
    secret = "sqlite:///C:/secret/path/maskx.db password=hunter2 " + PII
    for exc, status, code in [
        (policy_errors.PolicyStoreError(), 503, "policy_store_error"),
        (policy_errors.PolicyStoreUnavailableError(), 503, "policy_store_unavailable"),
        (policy_errors.HmacNotConfiguredError(), 503, "hmac_not_configured"),
        (policy_errors.PolicyLimitReachedError(), 409, "policy_limit_reached"),
        (policy_errors.PolicyNameExistsError(), 409, "policy_name_exists"),
        (policy_errors.PolicyVersionConflictError(), 409, "policy_version_conflict"),
        (policy_errors.PolicyStateUnchangedError(), 409, "policy_state_unchanged"),
        (policy_errors.PolicyNotFoundError(), 404, "policy_not_found"),
        (policy_errors.InvalidPolicyError(), 422, "invalid_policy"),
    ]:
        def boom(self, *a, _e=exc, **k):
            raise _e

        monkeypatch.setattr(PolicyService, "create_policy", boom)
        monkeypatch.setattr(PolicyService, "get_policy", boom)
        r = client.post("/api/policies", headers=admin, json=mask())
        assert (r.status_code, error(r)["code"]) == (status, code), r.text
        assert error(r)["request_id"]
        assert client.get("/api/policies/1", headers=admin).status_code == status
    assert secret not in r.text


def test_unexpected_exceptions_are_500_without_leaking_anything(client, admin, monkeypatch, caplog):
    leak = "sqlite:///C:/secret/path/maskx.db password=hunter2 " + PII
    for exc in (RuntimeError(leak), OperationalError("SELECT secret FROM x", {"p": PII}, Exception(leak)),
                KeyError(leak)):
        def boom(self, *a, _e=exc, **k):
            raise _e

        monkeypatch.setattr(PolicyService, "list_policies", boom)
        r = client.get("/api/policies", headers=admin)
        assert r.status_code == 500 and error(r)["code"] == "internal_error" and error(r)["message"] == "Internal server error."
        for fragment in ("hunter2", "secret", PII, "Traceback", "SELECT", "sqlite"):
            assert fragment not in r.text
    assert "hunter2" not in caplog.text and PII not in caplog.text


def test_unusable_policy_store_is_503_never_a_stack_trace(env):
    env.meta_db_path.unlink()
    build_v2_database(env)  # genuine schema v2: users exist, the policy tables do not
    reset_engine_caches()
    _app, c = _client()
    with c:
        h = hdr(env, "alice_admin")
        for method, url, body in ENDPOINTS:
            r = call(c, method, url, body, h)
            assert r.status_code == 503 and error(r)["code"] == "policy_store_unavailable", (url, r.text)
        assert "no such table" not in r.text.lower() and "sqlite" not in r.text.lower()


def test_missing_metadata_database_fails_closed_without_creating_it(env, client, admin):
    Path(env.meta_db_path).unlink()
    assert client.get("/api/policies", headers=admin).status_code == 503
    assert client.post("/api/policies", headers=admin, json=mask()).status_code == 503
    assert not Path(env.meta_db_path).exists()


def test_missing_jwt_secret_fails_closed(env, monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "")
    clear_settings_cache()
    _app, c = _client()
    with c:
        r = c.get("/api/policies", headers={"Authorization": f"Bearer {token_for(env)}"})
        assert r.status_code == 503 and error(r)["code"] == "auth_unavailable"


def test_error_bodies_never_echo_submitted_pii(client, admin):
    probes = [
        client.post("/api/policies", headers=admin, json=mask(priority=PII)),
        client.post("/api/policies", headers=admin, json=mask(name=PII, strategy_params={"mask_char": PII})),
        client.post("/api/policies", headers=admin, json=mask(connection_name=PII)),
        client.post("/api/policies", headers=admin, json=mask(justification=PII, strategy=None)),
        client.post("/api/policies", headers=admin, json=allow(justification=PHONE[:9])),
        client.post("/api/policies", headers=admin, json=mask(role=PII)),
        client.get("/api/policies", headers=admin, params={"connection_name": PII, "page": PII}),
        client.get("/api/policies", headers=admin, params={"role": PII}),
        client.get(f"/api/policies/{PII}", headers=admin),
        client.patch("/api/policies/999", headers=admin, json={"expected_version": 1, "change_reason": PII, "name": PII}),
        client.patch("/api/policies/999", headers=admin, json={"expected_version": PII, "change_reason": "x" * 10}),
        client.post("/api/policies/999/activate", headers=admin, json={"expected_version": 1, "change_reason": PII}),
    ]
    for r in probes:
        assert r.status_code >= 400
        assert PII not in r.text and PHONE not in r.text, r.text
    # the DENY probe above was rejected on its content, not stored
    assert client.get("/api/policies", headers=admin).json()["total"] == 0


def test_a_policy_with_pii_looking_text_is_stored_but_responses_carry_only_what_was_submitted(client, admin):
    p = create(client, admin, name="Phone " + PHONE, description="Contact " + PII)
    assert p["name"] == "Phone " + PHONE  # configuration text is the admin's own input, returned to the admin only
    assert client.get("/api/policies", headers=admin).status_code == 200


# ============================================================================================ H. dependency / design
def test_one_metadata_session_serves_authentication_and_the_service(env, app_client, admin):
    app, c = app_client
    seen = {"sessions": [], "service_sessions": []}

    def counting_meta_db(settings=None):
        from app.core.database import get_meta_session

        gen = get_meta_session()
        session = next(gen)
        seen["sessions"].append(session)
        try:
            yield session
        finally:
            gen.close()

    app.dependency_overrides[get_meta_db] = counting_meta_db
    original = PolicyService.list_policies

    def spy(self, **kw):
        seen["service_sessions"].append(self._session_factory())
        return original(self, **kw)

    PolicyService.list_policies = spy
    try:
        assert c.get("/api/policies", headers=admin).status_code == 200
    finally:
        PolicyService.list_policies = original
    assert len(seen["sessions"]) == 1
    assert seen["service_sessions"][0] is seen["sessions"][0]
    # a second request gets a different session: nothing is shared between requests
    PolicyService.list_policies = spy
    try:
        assert c.get("/api/policies", headers=admin).status_code == 200
    finally:
        PolicyService.list_policies = original
    assert len(seen["sessions"]) == 2 and seen["sessions"][0] is not seen["sessions"][1]


def test_policy_service_dependency_is_built_with_the_session_and_a_boolean_hmac_check(env, monkeypatch):
    session = Session(build_meta_engine(env))
    try:
        service = get_policy_service(session, env)
        assert isinstance(service, PolicyService) and service._session_factory() is session
        assert service._hmac_configured() is False
        monkeypatch.setenv("HMAC_SECRET", HMAC_SECRET)
        configured = Settings(_env_file=None)
        service = get_policy_service(session, configured)
        assert service._hmac_configured() is True
        assert HMAC_SECRET not in repr(service._hmac_configured())  # a bare boolean is all the service ever sees
    finally:
        session.close()
        session.get_bind().dispose()


def test_target_database_and_postgres_are_never_touched(client, env, admin):
    # the autouse traps raise AssertionError if any target engine / connector is requested during a full lifecycle
    p = create(client, admin)
    patch(client, admin, p, priority=3)
    p = act(client, admin, client.get(f"/api/policies/{p['id']}", headers=admin).json())
    client.get("/api/policies", headers=admin)
    client.get(f"/api/policies/{p['id']}/versions", headers=admin)
    assert not (env.sqlite_target_path).exists() and not env.sqlite_target_path.parent.exists()


def test_routes_reach_the_database_only_through_the_policy_service(client, admin, monkeypatch):
    calls = []

    def fake_create(self, definition, *, actor, change_reason=None):
        calls.append((dict(definition), actor, change_reason))
        raise policy_errors.PolicyNameExistsError()

    monkeypatch.setattr(PolicyService, "create_policy", fake_create)
    spoof = mask(change_reason="Spoof attempt")
    r = client.post("/api/policies", headers=admin, json=spoof)
    assert r.status_code == 409
    definition, actor, change_reason = calls[0]
    assert actor == ADMIN and change_reason == "Spoof attempt"
    assert "change_reason" not in definition and "actor" not in definition


def test_route_source_has_no_direct_database_access():
    source = inspect.getsource(policies_module)
    for forbidden in ("MaskingPolicy", "models.meta", "select(", ".execute(", "session.", "Session(", "text(", "commit(",
                      "get_target_engine", "get_connector", "settings.", "get_secret_value", "hmac_secret", "jwt_secret",
                      "os.environ", "subprocess", "eval(", "exec("):
        assert forbidden not in source, forbidden
    dep_source = inspect.getsource(get_policy_service)
    assert "get_secret_value" not in dep_source and "hmac_configured_from_settings(settings)" in dep_source
    assert "init_meta" not in source and "initialize_meta_database" not in inspect.getsource(deps_module)


def test_actor_and_role_are_never_read_from_the_request_in_route_code():
    source = inspect.getsource(policies_module)
    assert source.count("actor=user.username") == 4  # create, update, activate, deactivate
    assert not re.search(r"actor=body|actor=request|body\.actor|request\.headers|request\.query|request\.cookies|request\.json|request\.body", source)
    assert source.count("Depends(require_admin)") == 8
    assert "Depends(get_current_user)" not in source


def test_no_automatic_migration_or_seed_on_requests(env, client, admin):
    client.get("/api/policies", headers=admin)
    client.get("/api/policies/1", headers=admin)
    before = fingerprint(env.meta_db_path)
    client.get("/api/policies", headers=admin)
    assert fingerprint(env.meta_db_path) == before
    assert rows(env, "masking_policies") == 0  # no seed policies, no automatic ALLOW policy


# ================================================================================================================ OpenAPI
def test_openapi_document_describes_the_policy_api(app_client):
    app, c = app_client
    spec = c.get("/api/openapi.json").json()
    assert spec["openapi"].startswith("3.")
    paths = spec["paths"]
    expected = {
        ("/api/policies", "post"): "201", ("/api/policies", "get"): "200", ("/api/policies/{policy_id}", "get"): "200",
        ("/api/policies/{policy_id}", "patch"): "200", ("/api/policies/{policy_id}/activate", "post"): "200",
        ("/api/policies/{policy_id}/deactivate", "post"): "200", ("/api/policies/{policy_id}/versions", "get"): "200",
        ("/api/policies/{policy_id}/versions/{version}", "get"): "200",
    }
    for (path, method), ok in expected.items():
        op = paths[path][method]
        assert ok in op["responses"] and {"401", "403"} <= set(op["responses"]), (path, method)
        assert op["security"] and op["summary"] and op["tags"] == ["masking-policies"]
        assert "application/json" in op["responses"][ok]["content"]
    assert {"409", "422"} <= set(paths["/api/policies/{policy_id}"]["patch"]["responses"])
    assert {"404", "409", "422", "503"} <= set(paths["/api/policies/{policy_id}/activate"]["post"]["responses"])
    params = {p["name"] for p in paths["/api/policies"]["get"]["parameters"]}
    assert params == {"is_active", "connection_name", "schema_name", "table_name", "column_name", "role", "decision",
                      "detected_type", "classification", "strategy", "page", "page_size"}
    vparams = {p["name"] for p in paths["/api/policies/{policy_id}/versions"]["get"]["parameters"]}
    assert {"policy_id", "newest_first", "page", "page_size"} == vparams
    schemas = spec["components"]["schemas"]
    for name in ("PolicyCreateRequest", "PolicyUpdateRequest", "PolicyActionRequest", "PolicyResponse",
                 "PolicyListResponse", "PolicyVersionResponse", "PolicyVersionListResponse", "ErrorResponse"):
        assert name in schemas
    for name in ("PolicyCreateRequest", "PolicyUpdateRequest", "PolicyActionRequest"):
        assert schemas[name]["additionalProperties"] is False
        props = set(schemas[name]["properties"])
        assert not props & {"id", "version", "is_active", "created_by", "updated_by", "actor", "role_override",
                            "created_at", "activated_by"}
    assert set(schemas["PolicyUpdateRequest"]["required"]) == {"expected_version", "change_reason"}
    assert {"name", "role", "decision"} == set(schemas["PolicyCreateRequest"]["required"])
    assert "bearer" in json.dumps(spec["components"]["securitySchemes"]).lower()
    text = json.dumps(spec)
    for secret in (JWT_SECRET, PG_MARKER, HMAC_SECRET):
        assert secret not in text
    assert "maskx_meta" not in text and "C:\\" not in text


def test_openapi_has_the_documented_error_envelope(client):
    spec = client.get("/api/openapi.json").json()
    op = spec["paths"]["/api/policies/{policy_id}"]["get"]
    assert op["responses"]["404"]["content"]["application/json"]["schema"]["$ref"].endswith("/ErrorResponse")
    error_schema = spec["components"]["schemas"]["ErrorBody"]
    assert {"code", "message", "request_id", "details"} == set(error_schema["properties"])


def test_existing_endpoints_are_unaffected(client, admin):
    assert client.get("/api/health").status_code in (200, 503)
    assert client.get("/api/scans", headers=admin).status_code == 200
