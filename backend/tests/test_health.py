from fastapi.testclient import TestClient


def test_app_imports():
    from app.main import app

    assert app.title.startswith("MASKX")


def test_health_endpoint_ok():
    from app.main import create_app

    client = TestClient(create_app())
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["service"] == "MASKX"
    assert body["environment"] == "test"
    # health never connects to a database
    for db in body["databases"].values():
        assert db["connectivity"] == "not_tested"
    assert r.headers["x-request-id"]


def test_health_does_not_leak_secrets(monkeypatch):
    monkeypatch.setenv("PG_PASSWORD", "super-secret-pg-pass")
    monkeypatch.setenv("JWT_SECRET", "super-secret-jwt-key")
    from app.core.config import clear_settings_cache
    from app.main import create_app

    clear_settings_cache()
    r = TestClient(create_app()).get("/api/health")
    assert "super-secret" not in r.text


def test_unknown_route_returns_json_error():
    from app.main import create_app

    r = TestClient(create_app()).get("/api/does-not-exist")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "http_error"


def test_unhandled_exception_is_sanitised():
    from fastapi import APIRouter

    from app.main import create_app

    app = create_app()
    router = APIRouter()

    @router.get("/boom")
    def boom():
        raise RuntimeError("postgresql://saffron:hunter2pw@host/db")

    app.include_router(router)
    r = TestClient(app, raise_server_exceptions=False).get("/boom")
    assert r.status_code == 500
    assert "hunter2pw" not in r.text
    assert r.json()["error"]["code"] == "internal_error"
