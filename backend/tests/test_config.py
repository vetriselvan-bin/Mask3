from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import PROJECT_ROOT, Settings, get_settings


def test_defaults_load_from_environment(monkeypatch):
    monkeypatch.setenv("PG_PORT", "55432")
    monkeypatch.setenv("PG_USER", "maskx_reader")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    s = Settings(_env_file=None)
    assert s.pg_port == 55432
    assert s.pg_user == "maskx_reader"
    assert s.log_level == "DEBUG"
    assert s.meta_db_path.name == "maskx_meta.db"
    assert s.cors_origin_list == ["http://localhost:5173", "http://127.0.0.1:5173"]


def test_get_settings_is_cached_and_env_driven(monkeypatch):
    monkeypatch.setenv("APP_ENV", "test")
    assert get_settings() is get_settings()
    assert get_settings().app_env == "test"


@pytest.mark.parametrize("bad_user", ["saffron", "postgres", "SAFFRON"])
def test_superuser_rejected_for_postgres_target(monkeypatch, bad_user):
    monkeypatch.setenv("PG_USER", bad_user)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_meta_db_must_differ_from_target(monkeypatch, tmp_path):
    p = tmp_path / "same.db"
    monkeypatch.setenv("META_DB_PATH", str(p))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(p))
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_secrets_are_not_in_repr(monkeypatch):
    monkeypatch.setenv("PG_PASSWORD", "topsecretvalue")
    s = Settings(_env_file=None)
    assert "topsecretvalue" not in repr(s)
    assert "topsecretvalue" not in str(s.model_dump())
    assert "topsecretvalue" in s.secrets_to_redact


def test_relative_paths_resolve_against_project_root(monkeypatch):
    monkeypatch.setenv("META_DB_PATH", "data/x_meta.db")
    s = Settings(_env_file=None)
    assert s.meta_db_path == (PROJECT_ROOT / "data" / "x_meta.db").resolve()
    assert Path(s.meta_db_path).is_absolute()
