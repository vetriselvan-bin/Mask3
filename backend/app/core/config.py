"""Application configuration, loaded exclusively from environment variables.

Nothing in this module opens a database connection. Secrets are held as
``SecretStr`` so they never appear in ``repr()`` / logs by accident.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# <repo root> = backend/app/core/config.py -> parents[3]
PROJECT_ROOT = Path(__file__).resolve().parents[3]

# PostgreSQL role names that must never be used for masked-query execution.
FORBIDDEN_PG_QUERY_USERS = frozenset({"saffron", "postgres"})


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---- application ----
    app_name: str = "MASKX"
    app_version: str = "0.1.0"
    app_env: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # ---- metadata database (MASKX-owned; never the banking data) ----
    meta_db_path: Path = PROJECT_ROOT / "data" / "maskx_meta.db"

    # ---- target database: SQLite (banking data, opened read-only) ----
    sqlite_target_path: Path = (
        PROJECT_ROOT / "Dataset" / "B1_Smart_Data_Masking_PII" / "sql" / "sqlite" / "saffron_bank.db"
    )

    # ---- target database: PostgreSQL (least-privilege read-only role, Phase 2) ----
    pg_host: str = "127.0.0.1"
    pg_port: int = 55432
    pg_database: str = "saffron_bank"
    pg_user: str = "maskx_reader"
    pg_password: SecretStr = SecretStr("")
    pg_connect_timeout: int = Field(default=5, ge=1, le=60)

    # ---- secrets for later phases (JWT signing, keyed hashing) ----
    jwt_secret: SecretStr = SecretStr("")
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = Field(default=60, ge=1)
    hmac_secret: SecretStr = SecretStr("")

    # ---- SQL Playground / query API (Phase 4B.5): trusted server-side limits; a client can never raise them ----
    # The risk FLOOR applied to every query. Kept as plain strings so that an invalid value fails CLOSED (DENY) at
    # request time instead of making the whole application unbootable. MASK/FULL_MASK is stricter than policy alone;
    # a raw column can only be returned when an operator explicitly configures ``ALLOW`` here.
    query_risk_floor: str = "MASK"
    query_risk_floor_strategy: str = "FULL_MASK"  # only meaningful for MASK
    query_risk_floor_reason: str = "SERVER_FLOOR"  # fixed short code (A-Z, 0-9, _), never free text
    query_max_rows: int = Field(default=1000, ge=1, le=10_000)
    query_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    query_max_body_bytes: int = Field(default=64 * 1024, ge=1024, le=1024 * 1024)
    query_max_concurrent_per_user: int = Field(default=2, ge=1, le=16)
    query_max_concurrent_total: int = Field(default=8, ge=1, le=64)

    # ---- Risk event collection (Phase 4C.1): server-side only; never request-controlled ----
    # A successful query that RETURNED at least this many rows is recorded as a BULK_DATA_REQUEST risk event (the
    # actual returned row count, not the requested LIMIT). Events are only written once the metadata schema is v5.
    risk_events_enabled: bool = True
    risk_bulk_row_threshold: int = Field(default=500, ge=1, le=10_000)

    # ------------------------------------------------------------------
    @field_validator("pg_user")
    @classmethod
    def _reject_superuser(cls, v: str) -> str:
        if v.strip().lower() in FORBIDDEN_PG_QUERY_USERS:
            raise ValueError(
                "PG_USER must be a dedicated least-privilege read-only role, "
                "not a PostgreSQL superuser such as 'saffron' or 'postgres'."
            )
        return v

    @field_validator("meta_db_path", "sqlite_target_path")
    @classmethod
    def _absolute_path(cls, v: Path) -> Path:
        return v if v.is_absolute() else (PROJECT_ROOT / v).resolve()

    @model_validator(mode="after")
    def _same_db_guard(self) -> "Settings":
        if self.meta_db_path.resolve() == self.sqlite_target_path.resolve():
            raise ValueError("META_DB_PATH must differ from SQLITE_TARGET_PATH (metadata is kept separate).")
        return self

    # ------------------------------------------------------------------
    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def secrets_to_redact(self) -> list[str]:
        """Raw secret values the log filter must scrub (never logged themselves)."""
        vals = [self.pg_password, self.jwt_secret, self.hmac_secret]
        return [s.get_secret_value() for s in vals if len(s.get_secret_value()) >= 4]


@lru_cache
def get_settings() -> Settings:
    return Settings()


def clear_settings_cache() -> None:
    get_settings.cache_clear()
