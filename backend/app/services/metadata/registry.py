"""Read-only lookup of REGISTERED connections by name (metadata database only; no target database is touched)."""

from __future__ import annotations

from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.meta import DbConnection


def active_connection_name(session_factory: Callable[[], Session], name: str) -> str | None:
    """The canonical registered name of the ACTIVE connection called ``name`` (case-insensitive), or ``None`` when it
    is unknown or inactive (the two are deliberately indistinguishable). Raises on a metadata failure."""
    session = session_factory()
    try:
        row = session.scalar(select(DbConnection).where(DbConnection.name.collate("NOCASE") == name))
        return row.name if row is not None and row.is_active else None
    finally:
        try:
            session.rollback()
        finally:
            session.close()
