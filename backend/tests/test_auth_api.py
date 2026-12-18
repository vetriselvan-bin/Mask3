"""Authentication API: ``POST /api/auth/login`` and ``GET /api/auth/me`` (+ the in-memory throttle).

Disposable schema-v5 metadata database, cheap bcrypt (4 rounds) credentials created through the REAL
``set_credential``, the REAL password check and JWT utilities, FastAPI's TestClient. The real metadata database,
banking databases and ``.env`` are never opened.
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor

import jwt
import pytest
from sqlalchemy.orm import Session

import app.api.auth as auth_api
from app.core.config import Settings, clear_settings_cache
from app.core.database import build_meta_engine
from app.core.security import create_access_token
from app.models.meta import AppUser
from app.services.auth.throttle import (
    DEFAULT_ADDRESS_LIMIT,
    DEFAULT_USERNAME_LIMIT,
    DEFAULT_WINDOW_SECONDS,
    LoginThrottle,
    get_login_throttle,
)
from app.services.metadata.credentials import hash_password, set_credential
from tests.policy_meta_helpers import fingerprint
from tests.qe_fixtures import factory, meta_engine, rules, settings, tagged  # noqa: F401  (fixtures)
from tests.test_audit_logs_api import ADMIN, ANALYST, JWT_SECRET, RETIRED, SUPPORT, auth, client, env  # noqa: F401

PASSWORDS = {ADMIN: "Admin-pass-9fK2xQ!", SUPPORT: "Support-pass-7mL4vB!", ANALYST: "Analyst-pass-3tR8zW!"}
NO_CREDENTIAL = "nocred_nora"
LOGIN, ME = "/api/auth/login", "/api/auth/me"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def _fast_dummy_hash(monkeypatch):
    """The unknown-user path hashes against a dummy; make it cheap and reset the process-wide throttle per test."""
    monkeypatch.setattr(auth_api, "_dummy_hash", lambda: hash_password("dummy-password-1234", rounds=4))
    get_login_throttle().reset()
    yield
    get_login_throttle().reset()


@pytest.fixture
def users(env):
    """Credentials for the three active users; RETIRED (inactive) has one too; NO_CREDENTIAL has none."""
    engine = build_meta_engine(env)
    with Session(engine) as s:
        s.add(AppUser(username=NO_CREDENTIAL, display_name="Nora", role="Analyst", is_active=True))
        s.flush()
        for name, pw in {**PASSWORDS, RETIRED: "Retired-pass-5nH6cY!"}.items():
            s.execute(AppUser.__table__.update().where(AppUser.username == name).values(is_active=True))
            set_credential(s, name, pw, rounds=4)
        s.execute(AppUser.__table__.update().where(AppUser.username == RETIRED).values(is_active=False))
        s.commit()
    engine.dispose()
    return PASSWORDS


def login(client, username, password, **extra):
    return client.post(LOGIN, json={"username": username, "password": password, **extra})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def fail_body(r):
    body = r.json()
    body["error"].pop("request_id")
    return r.status_code, body, r.headers.get("WWW-Authenticate")


# ---------------------------------------------------------------------------------------------------------------
# login: success
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("user,role", [(ADMIN, "Admin"), (SUPPORT, "Support"), (ANALYST, "Analyst")])
def test_every_role_can_sign_in_and_the_token_identifies_them(client, env, users, user, role):
    r = login(client, user, users[user])
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"access_token", "token_type", "expires_in"}
    assert body["token_type"] == "bearer" and body["expires_in"] == env.jwt_expire_minutes * 60
    me = client.get(ME, headers=bearer(body["access_token"]))
    assert me.status_code == 200 and me.json() == {"username": user, "role": role}


def test_the_token_has_no_role_or_permission_claims(client, env, users):
    token = login(client, ANALYST, users[ANALYST]).json()["access_token"]
    claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    assert set(claims) == {"sub", "iat", "exp"} and claims["sub"] == ANALYST
    assert claims["exp"] - claims["iat"] == env.jwt_expire_minutes * 60


def test_the_issued_token_is_the_one_the_rest_of_the_api_accepts(client, env, users):
    token = login(client, ANALYST, users[ANALYST]).json()["access_token"]
    assert client.get("/api/risk/me", headers=bearer(token)).status_code == 200
    assert client.get("/api/risk/users", headers=bearer(token)).status_code == 403  # RBAC unchanged: Analyst is no Admin
    admin = login(client, ADMIN, users[ADMIN]).json()["access_token"]
    assert client.get("/api/risk/users", headers=bearer(admin)).status_code == 200


def test_username_is_trimmed_and_case_insensitive_like_the_operator_tool(client, users):
    assert login(client, f"  {ADMIN.upper()} ", users[ADMIN]).status_code == 200


def test_the_password_is_not_trimmed_or_altered(client, users):
    assert login(client, ADMIN, users[ADMIN] + " ").status_code == 401
    assert login(client, ADMIN, users[ADMIN].upper()).status_code == 401


def test_auth_responses_are_never_cacheable(client, users):
    ok = login(client, ANALYST, users[ANALYST])
    bad = login(client, ANALYST, "wrong-password-123")
    token = ok.json()["access_token"]
    for r in (ok, bad, client.get(ME, headers=bearer(token)), client.get(ME), login(client, ANALYST, "x", bogus=1)):
        assert r.headers["Cache-Control"] == "no-store", r.status_code
    assert ok.headers["Pragma"] == "no-cache"


# ---------------------------------------------------------------------------------------------------------------
# login: one generic failure
# ---------------------------------------------------------------------------------------------------------------
def test_every_failure_reason_gives_the_identical_response(client, users):
    cases = {
        "wrong password": (ANALYST, "totally-wrong-pass-1"),
        "unknown user": ("nobody_here", "totally-wrong-pass-1"),
        "unknown user, a plausible password": ("nobody_here", users[ANALYST]),
        "inactive user, correct password": (RETIRED, "Retired-pass-5nH6cY!"),
        "user without a credential": (NO_CREDENTIAL, "whatever-pass-12345"),
        "too-long password": (ANALYST, "x" * 200),
        "non-ascii": (ANALYST, "pässwörd-日本語-1234"),
    }
    seen = {}
    for label, (u, p) in cases.items():
        r = login(client, u, p)
        assert r.status_code == 401, label
        seen[label] = fail_body(r)
        get_login_throttle().reset()
    assert len({repr(v) for v in seen.values()}) == 1, seen
    status, body, header = next(iter(seen.values()))
    assert body == {"error": {"code": "invalid_credentials", "message": "Invalid username or password."}}
    assert header is None


def test_a_password_check_always_runs_so_timing_does_not_reveal_unknown_users(client, users, monkeypatch):
    calls = []
    real = auth_api.verify_password
    monkeypatch.setattr(auth_api, "verify_password", lambda p, h: calls.append(h[:4]) or real(p, h))
    for u in ("nobody_here", NO_CREDENTIAL, ANALYST, RETIRED):
        login(client, u, "wrong-password-123")
        get_login_throttle().reset()
    assert len(calls) == 4 and all(c.startswith("$2") for c in calls)


def test_a_failed_login_never_reveals_which_part_was_wrong(client, users):
    message = login(client, ANALYST, "wrong-password-123").json()["error"]["message"].lower()
    assert message == "invalid username or password."
    for word in ("unknown", "inactive", "disabled", "exist", "not found", "wrong password", "credential"):
        assert word not in message


@pytest.mark.parametrize("payload", [
    {}, {"username": ANALYST}, {"password": "abcdefghijkl"}, {"username": "", "password": "abcdefghijkl"},
    {"username": ANALYST, "password": ""}, {"username": "u" * 129, "password": "abcdefghijkl"},
    {"username": ANALYST, "password": "p" * 257}, {"username": 5, "password": "abcdefghijkl"},
    {"username": ANALYST, "password": ["x"]}, {"username": ANALYST, "password": "abcdefghijkl", "role": "Admin"},
    {"username": ANALYST, "password": "abcdefghijkl", "remember": True},
])
def test_malformed_requests_are_422_and_never_echo_input(client, users, payload):
    r = client.post(LOGIN, json=payload)
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert "abcdefghijkl" not in r.text and "ppppp" not in r.text


def test_non_json_and_wrong_methods_are_rejected(client, users):
    assert client.post(LOGIN, content="username=a&password=b", headers={"Content-Type": "text/plain"}).status_code == 422
    assert client.post(LOGIN).status_code == 422
    assert client.get(LOGIN).status_code == 405
    assert client.put(LOGIN, json={}).status_code == 405
    assert client.post(ME).status_code == 405
    assert client.get(LOGIN, params={"username": ANALYST, "password": users[ANALYST]}).status_code == 405  # no GET login


def test_a_password_in_the_url_or_query_string_is_never_accepted(client, users):
    r = client.post(LOGIN, params={"username": ANALYST, "password": users[ANALYST]})
    assert r.status_code == 422


# ---------------------------------------------------------------------------------------------------------------
# /me
# ---------------------------------------------------------------------------------------------------------------
def test_me_requires_a_valid_token(client, users):
    assert client.get(ME).status_code == 401
    assert client.get(ME, headers={"Authorization": "Bearer garbage"}).status_code == 401
    assert client.get(ME, headers={"Authorization": "Basic abc"}).status_code == 401
    r = client.get(ME)
    assert r.json()["error"]["code"] == "not_authenticated" and r.headers["WWW-Authenticate"] == "Bearer"


def test_me_rejects_tokens_signed_with_another_key_or_expired(client, env, users):
    forged = jwt.encode({"sub": ADMIN, "iat": 1, "exp": 4102444800}, "x" * 48, algorithm="HS256")
    expired = create_access_token(ADMIN, env, expires_minutes=1)
    claims = jwt.decode(expired, JWT_SECRET, algorithms=["HS256"])
    stale = jwt.encode({**claims, "exp": claims["iat"] - 10}, JWT_SECRET, algorithm="HS256")
    for tok in (forged, stale):
        assert client.get(ME, headers=bearer(tok)).status_code == 401


def test_me_rereads_role_and_active_status_on_every_request(client, env, users):
    token = login(client, ANALYST, users[ANALYST]).json()["access_token"]
    assert client.get(ME, headers=bearer(token)).json()["role"] == "Analyst"
    engine = build_meta_engine(env)
    with Session(engine) as s:
        s.execute(AppUser.__table__.update().where(AppUser.username == ANALYST).values(role="Support"))
        s.commit()
    assert client.get(ME, headers=bearer(token)).json()["role"] == "Support"  # same token, new role
    with Session(engine) as s:
        s.execute(AppUser.__table__.update().where(AppUser.username == ANALYST).values(is_active=False))
        s.commit()
    engine.dispose()
    assert client.get(ME, headers=bearer(token)).status_code == 401  # deactivated: the token stops working at once


def test_me_returns_only_username_and_role(client, users):
    token = login(client, ADMIN, users[ADMIN]).json()["access_token"]
    body = client.get(ME, headers=bearer(token)).json()
    assert set(body) == {"username", "role"}
    assert token not in str(body)


# ---------------------------------------------------------------------------------------------------------------
# throttling
# ---------------------------------------------------------------------------------------------------------------
def test_repeated_failures_for_one_username_lock_it_even_for_the_right_password(client, env, users):
    for _ in range(DEFAULT_USERNAME_LIMIT):
        assert login(client, ANALYST, "wrong-password-123").status_code == 401
    r = login(client, ANALYST, users[ANALYST])  # correct password, but the username is locked
    assert r.status_code == 429 and r.json()["error"]["code"] == "too_many_attempts"
    assert 1 <= int(r.headers["Retry-After"]) <= DEFAULT_WINDOW_SECONDS
    assert "password" not in r.json()["error"]["message"].lower() or "sign-in" in r.json()["error"]["message"].lower()
    assert login(client, SUPPORT, users[SUPPORT]).status_code == 200  # another user is not affected


def test_unknown_usernames_are_throttled_the_same_way(client, users):
    for _ in range(DEFAULT_USERNAME_LIMIT):
        assert login(client, "nobody_here", "wrong-password-123").status_code == 401
    r = login(client, "nobody_here", "wrong-password-123")
    assert r.status_code == 429  # the throttle does not tell real names from invented ones


def test_a_successful_login_clears_that_usernames_failures(client, users):
    for _ in range(DEFAULT_USERNAME_LIMIT - 1):
        login(client, ANALYST, "wrong-password-123")
    assert login(client, ANALYST, users[ANALYST]).status_code == 200
    for _ in range(DEFAULT_USERNAME_LIMIT - 1):
        assert login(client, ANALYST, "wrong-password-123").status_code == 401  # a fresh budget


def test_one_client_address_guessing_many_usernames_is_throttled(client, users):
    shared = LoginThrottle(username_limit=50, address_limit=6)
    client.app.dependency_overrides[get_login_throttle] = lambda: shared
    try:
        for i in range(6):
            assert login(client, f"guess_{i}", "wrong-password-123").status_code == 401
        assert login(client, ANALYST, users[ANALYST]).status_code == 429  # even a real user from that address
    finally:
        client.app.dependency_overrides.pop(get_login_throttle, None)


def test_a_throttled_attempt_never_reaches_the_password_check(client, users, monkeypatch):
    for _ in range(DEFAULT_USERNAME_LIMIT):
        login(client, ANALYST, "wrong-password-123")
    monkeypatch.setattr(auth_api, "verify_password", lambda *a: pytest.fail("password checked while throttled"))
    assert login(client, ANALYST, users[ANALYST]).status_code == 429


def test_validation_errors_do_not_count_as_failed_logins(client, users):
    for _ in range(DEFAULT_USERNAME_LIMIT + 2):
        client.post(LOGIN, json={"username": ANALYST})
    assert login(client, ANALYST, users[ANALYST]).status_code == 200


def test_throttle_unit_window_and_retry_after():
    clock = Clock()
    t = LoginThrottle(window_seconds=60, username_limit=3, address_limit=100, clock=clock)
    assert t.check("Alice ", "1.1.1.1").allowed
    for _ in range(3):
        t.record_failure("alice", "1.1.1.1")
        clock.now += 10
    d = t.check("ALICE", "9.9.9.9")  # case-insensitive username key; address is irrelevant for the user limit
    assert not d.allowed and d.retry_after_seconds == 30  # the first failure expires 60 s after it happened
    clock.now += 30
    assert t.check("alice", "9.9.9.9").allowed
    assert t.tracked_keys()[0] <= 1


def test_throttle_unit_success_resets_only_the_username():
    t = LoginThrottle(window_seconds=60, username_limit=2, address_limit=3, clock=Clock())
    t.record_failure("bob", "a")
    t.record_failure("bob", "a")
    assert not t.check("bob", "b").allowed
    t.record_success("bob", "a")
    assert t.check("bob", "b").allowed
    assert t.check("someone_else", "a").allowed  # the address history remains (2 of 3 so far)
    t.record_failure("x", "a")
    assert not t.check("fresh", "a").allowed  # 3 address failures reached


def test_throttle_memory_is_bounded():
    clock = Clock()
    t = LoginThrottle(window_seconds=3600, username_limit=5, address_limit=5, max_keys=50, clock=clock)
    for i in range(10_000):
        t.record_failure(f"user_{i}", f"10.0.{i % 250}.{i // 250}")
    users, addresses = t.tracked_keys()
    assert users <= 50 and addresses <= 50
    t2 = LoginThrottle(window_seconds=60, username_limit=3, address_limit=3, max_keys=5, clock=clock)
    for _ in range(100):
        t2.record_failure("one", "a")  # one key, many failures: the per-key history is capped at the limit
    assert len(t2._users._entries["one"]) == 3
    long_name = "x" * 10_000
    t2.record_failure(long_name, "b")
    assert all(len(k) <= 64 for k in t2._users._entries)


def test_throttle_expired_entries_are_forgotten():
    clock = Clock()
    t = LoginThrottle(window_seconds=60, username_limit=2, address_limit=2, max_keys=100, clock=clock)
    for i in range(50):
        t.record_failure(f"u{i}", f"a{i}")
    clock.now += 61
    t.record_failure("new", "new")  # the table is not full, but a lookup of an old key must find it expired
    assert t.check("u1", "a1").allowed
    assert t.tracked_keys()[0] <= 51


def test_throttle_is_thread_safe():
    t = LoginThrottle(window_seconds=60, username_limit=1000, address_limit=1000, clock=Clock())
    barrier = threading.Barrier(8)

    def work(i):
        barrier.wait(timeout=10)
        for _ in range(100):
            t.record_failure("same", "addr")
            t.check("same", "addr")

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(work, range(8)))
    assert len(t._users._entries["same"]) == 800


def test_throttle_rejects_invalid_configuration():
    for bad in ({"window_seconds": 0}, {"username_limit": 0}, {"address_limit": 0}, {"max_keys": 0}):
        with pytest.raises(ValueError):
            LoginThrottle(**bad)


def test_concurrent_logins_for_different_users_all_succeed(client, users):
    barrier = threading.Barrier(6)

    def go(i):
        barrier.wait(timeout=10)
        name = list(users)[i % 3]
        return login(client, name, users[name]).status_code

    with ThreadPoolExecutor(6) as pool:
        assert set(pool.map(go, range(6))) == {200}


# ---------------------------------------------------------------------------------------------------------------
# failure modes, logging, read-only
# ---------------------------------------------------------------------------------------------------------------
def test_a_server_without_a_usable_jwt_secret_refuses_before_checking_anything(client, users, monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "too-short")
    clear_settings_cache()
    monkeypatch.setattr(auth_api, "verify_password", lambda *a: pytest.fail("credentials checked"))
    good = login(client, ANALYST, users[ANALYST])
    bad = login(client, ANALYST, "wrong-password-123")
    assert good.status_code == bad.status_code == 503  # identical: reveals nothing about the credentials
    assert good.json()["error"]["code"] == bad.json()["error"]["code"] == "auth_unavailable"
    assert "access_token" not in good.text


def test_an_uninitialised_metadata_database_is_a_503_not_a_500(client, env, users):
    env.meta_db_path.unlink()
    r = login(client, ANALYST, users[ANALYST])
    assert r.status_code == 503 and r.json()["error"]["code"] == "auth_unavailable"
    assert str(env.meta_db_path) not in r.text


def test_nothing_secret_is_ever_logged(client, env, users, caplog):
    caplog.set_level(logging.DEBUG)
    good = login(client, ANALYST, users[ANALYST])
    token = good.json()["access_token"]
    login(client, ANALYST, "My-Secret-Guess-123!")
    login(client, "ghost_user", "Another-Guess-456!")
    for _ in range(DEFAULT_USERNAME_LIMIT + 1):  # the last one is throttled
        login(client, ADMIN, "Brute-Force-789!")
    client.get(ME, headers=bearer(token))
    text = caplog.text
    for secret in (users[ANALYST], "My-Secret-Guess-123!", "Another-Guess-456!", "Brute-Force-789!", token, JWT_SECRET,
                   "ghost_user", "$2b$"):
        assert secret not in text, secret
    assert "login failed" in text and "login succeeded" in text and "login throttled" in text


def test_login_and_me_write_nothing_to_the_metadata_database(client, env, users):
    before = fingerprint(env.meta_db_path)
    token = login(client, ANALYST, users[ANALYST]).json()["access_token"]
    login(client, ANALYST, "wrong-password-123")
    client.get(ME, headers=bearer(token))
    assert fingerprint(env.meta_db_path) == before  # no users, credentials, audit or risk rows touched


def test_the_stored_hash_is_never_returned_or_compared_by_value(client, users):
    text = login(client, ANALYST, users[ANALYST]).text + login(client, ANALYST, "nope-nope-nope1").text
    assert "$2b$" not in text and "password_hash" not in text


def test_openapi_documents_login_and_me_only_and_login_needs_no_bearer(client):
    paths = client.get("/api/openapi.json").json()["paths"]
    auth_paths = {p: sorted(m) for p, m in paths.items() if p.startswith("/api/auth")}
    assert auth_paths == {"/api/auth/login": ["post"], "/api/auth/me": ["get"]}
    assert "security" not in paths["/api/auth/login"]["post"]
    assert paths["/api/auth/me"]["get"]["security"]
    assert "401" in paths["/api/auth/login"]["post"]["responses"] and "429" in paths["/api/auth/login"]["post"]["responses"]


def test_the_login_request_model_hides_the_password_in_reprs():
    from app.schemas.auth import LoginRequest

    req = LoginRequest(username="a", password="Super-Secret-Pass-1")
    assert "Super-Secret" not in repr(req) and "Super-Secret" not in str(req)
    assert "Super-Secret" not in req.model_dump_json()


def test_the_ip_is_the_socket_peer_and_x_forwarded_for_cannot_dodge_the_throttle(client, users):
    shared = LoginThrottle(username_limit=50, address_limit=3)
    app = client.app
    app.dependency_overrides[get_login_throttle] = lambda: shared
    try:
        for i in range(3):
            r = client.post(LOGIN, json={"username": f"g{i}", "password": "wrong-password-123"},
                            headers={"X-Forwarded-For": f"203.0.113.{i}"})
            assert r.status_code == 401
        r = client.post(LOGIN, json={"username": ANALYST, "password": users[ANALYST]},
                        headers={"X-Forwarded-For": "198.51.100.77"})
        assert r.status_code == 429
    finally:
        app.dependency_overrides.pop(get_login_throttle, None)


def test_default_throttle_limits_are_sane():
    assert 3 <= DEFAULT_USERNAME_LIMIT <= 10 and DEFAULT_USERNAME_LIMIT < DEFAULT_ADDRESS_LIMIT <= 100
    assert 60 <= DEFAULT_WINDOW_SECONDS <= 3600
    assert isinstance(Settings, type)
