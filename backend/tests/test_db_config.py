"""Connection *configuration* tests. No test here opens a connection to any database."""

from sqlalchemy import event

from app.core.config import Settings
from app.core.database import (
    TargetDialect,
    build_meta_engine,
    build_meta_url,
    build_postgres_target_engine,
    build_postgres_target_url,
    build_sqlite_target_engine,
    build_sqlite_target_url,
    get_target_engine,
    target_session_factory,
)


def _settings(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return Settings(_env_file=None)


def _track_connects(engine):
    calls = []

    @event.listens_for(engine, "connect")
    def _on_connect(*_a):  # pragma: no cover - failing path
        calls.append(1)

    return calls


def test_sqlite_target_url_is_read_only(monkeypatch):
    s = _settings(monkeypatch)
    url = build_sqlite_target_url(s)
    assert url.drivername == "sqlite"
    assert url.query["mode"] == "ro"
    assert url.query["uri"] == "true"
    assert "saffron_bank.db" in url.database


def test_postgres_target_url_uses_reader_role_and_hides_password(monkeypatch):
    s = _settings(monkeypatch, PG_PASSWORD="pw-should-be-hidden", PG_PORT="55432")
    url = build_postgres_target_url(s)
    assert url.drivername == "postgresql+psycopg2"
    assert (url.host, url.port, url.database) == ("127.0.0.1", 55432, "saffron_bank")
    assert url.username == "maskx_reader"
    assert url.username not in {"saffron", "postgres"}
    assert "pw-should-be-hidden" not in url.render_as_string(hide_password=True)
    assert "pw-should-be-hidden" not in repr(url)


def test_meta_url_is_separate_file(monkeypatch):
    s = _settings(monkeypatch)
    meta = build_meta_url(s).database
    target = build_sqlite_target_url(s).database
    assert meta.endswith("maskx_meta.db")
    assert "maskx_meta.db" not in target


def test_engines_construct_without_connecting(monkeypatch):
    s = _settings(monkeypatch, PG_PASSWORD="x-placeholder")
    engines = {
        "meta": build_meta_engine(s),
        "sqlite": build_sqlite_target_engine(s),
        "postgres": build_postgres_target_engine(s),
    }
    trackers = {k: _track_connects(e) for k, e in engines.items()}
    for e in engines.values():
        assert e.pool.checkedout() == 0
    assert engines["postgres"].dialect.name == "postgresql"
    assert engines["sqlite"].dialect.name == "sqlite"
    assert all(not t for t in trackers.values())
    for e in engines.values():
        e.dispose()


def test_session_factories_construct_without_connecting():
    for d in TargetDialect:
        factory = target_session_factory(d)
        assert factory.kw["bind"] is get_target_engine(d)
    assert not (get_target_engine(TargetDialect.SQLITE).pool.checkedout())


def test_meta_database_file_not_created_by_configuration(monkeypatch, tmp_path):
    p = tmp_path / "maskx_meta.db"
    s = _settings(monkeypatch, META_DB_PATH=str(p))
    build_meta_engine(s).dispose()
    assert not p.exists()
