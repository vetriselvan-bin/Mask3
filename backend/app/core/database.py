"""Database connection configuration and session factories.

Phase 1 scope: *construct* engines / sessions only.

* ``create_engine`` is lazy - building an engine does NOT open a connection.
* Nothing here creates, alters, drops or seeds any table.
* Metadata DB (``maskx_meta.db``) and the target banking databases are fully separate.
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL, Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import Settings, get_settings


class TargetDialect(str, Enum):
    SQLITE = "sqlite"
    POSTGRESQL = "postgresql"


class MetaBase(DeclarativeBase):
    """Declarative base for MASKX metadata models (users, policies, audit...). Not used for banking tables."""


# --------------------------------------------------------------------- URLs
def build_meta_url(settings: Settings) -> URL:
    return URL.create("sqlite", database=str(settings.meta_db_path))


def build_sqlite_target_url(settings: Settings) -> URL:
    """Read-only SQLite URL (URI mode ``mode=ro``) for the banking database."""
    path = settings.sqlite_target_path.as_posix()
    return URL.create("sqlite", database=f"file:{path}", query={"mode": "ro", "uri": "true"})


def build_postgres_target_url(settings: Settings) -> URL:
    return URL.create(
        "postgresql+psycopg2",
        username=settings.pg_user,
        password=settings.pg_password.get_secret_value() or None,
        host=settings.pg_host,
        port=settings.pg_port,
        database=settings.pg_database,
    )


# ------------------------------------------------------------------ engines
def build_meta_engine(settings: Settings) -> Engine:
    engine = create_engine(build_meta_url(settings), future=True, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _enforce_foreign_keys(dbapi_conn, _record):
        # SQLite ignores FOREIGN KEY clauses unless this is switched on for every connection.
        cursor = dbapi_conn.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys = ON")
        finally:
            cursor.close()

    return engine


def build_sqlite_target_engine(settings: Settings) -> Engine:
    engine = create_engine(build_sqlite_target_url(settings), future=True, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _read_only(dbapi_conn, _record):  # pragma: no cover - runs only on a real connection (Phase 2)
        dbapi_conn.execute("PRAGMA query_only = ON")

    return engine


def build_postgres_target_engine(settings: Settings) -> Engine:
    engine = create_engine(
        build_postgres_target_url(settings),
        future=True,
        pool_pre_ping=True,
        connect_args={
            "connect_timeout": settings.pg_connect_timeout,
            # server-side guard: every session is read-only even if the role were over-privileged
            "options": "-c default_transaction_read_only=on",
            "application_name": "maskx",
        },
    )
    return engine


@lru_cache
def get_meta_engine() -> Engine:
    return build_meta_engine(get_settings())


@lru_cache
def get_target_engine(dialect: TargetDialect) -> Engine:
    settings = get_settings()
    if dialect is TargetDialect.SQLITE:
        return build_sqlite_target_engine(settings)
    if dialect is TargetDialect.POSTGRESQL:
        return build_postgres_target_engine(settings)
    raise ValueError(f"Unsupported target dialect: {dialect}")


# ----------------------------------------------------------------- sessions
def meta_session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_meta_engine(), autoflush=False, expire_on_commit=False)


def target_session_factory(dialect: TargetDialect) -> sessionmaker[Session]:
    return sessionmaker(bind=get_target_engine(dialect), autoflush=False, autocommit=False)


def get_meta_session() -> Iterator[Session]:
    """FastAPI dependency (not wired to any route in Phase 1)."""
    with meta_session_factory()() as session:
        yield session


def reset_engine_caches() -> None:
    get_meta_engine.cache_clear()
    get_target_engine.cache_clear()
