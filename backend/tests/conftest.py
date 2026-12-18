import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import clear_settings_cache  # noqa: E402
from app.core.database import reset_engine_caches  # noqa: E402

_ENV_KEYS = [
    "APP_ENV", "LOG_LEVEL", "CORS_ORIGINS", "META_DB_PATH", "SQLITE_TARGET_PATH",
    "PG_HOST", "PG_PORT", "PG_DATABASE", "PG_USER", "PG_PASSWORD", "PG_CONNECT_TIMEOUT",
    "JWT_SECRET", "HMAC_SECRET",
    "QUERY_RISK_FLOOR", "QUERY_RISK_FLOOR_STRATEGY", "QUERY_RISK_FLOOR_REASON", "QUERY_MAX_ROWS",
    "QUERY_TIMEOUT_SECONDS", "QUERY_MAX_BODY_BYTES", "QUERY_MAX_CONCURRENT_PER_USER", "QUERY_MAX_CONCURRENT_TOTAL",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Isolate tests from the developer's real .env and shell environment."""
    for k in _ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("APP_ENV", "test")
    clear_settings_cache()
    reset_engine_caches()
    yield
    clear_settings_cache()
    reset_engine_caches()
