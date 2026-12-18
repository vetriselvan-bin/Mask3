"""Fail-closed validation of the metadata database location and of any pre-existing file there."""

from __future__ import annotations

import os
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from app.core.config import PROJECT_ROOT, Settings
from app.models.meta import META_TABLE_NAMES

SQLITE_MAGIC = b"SQLite format 3\x00"
ALLOWED_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3"})

# Tables of the banking dataset (docs/PHASE_0_DATASET_REPORT.md). A database containing any of them is NEVER
# initialised as the metadata database.
BANKING_TABLES = frozenset(
    {
        "branches", "customers", "kyc_records", "international_customers", "accounts",
        "cards", "transactions", "support_tickets", "loan_applications",
    }
)


class MetaDatabaseError(Exception):
    """Expected, fail-closed refusal. Messages never contain secrets or row data."""


class MetaPathError(MetaDatabaseError):
    """The configured metadata database location is not acceptable."""


class MetaDatabaseStateError(MetaDatabaseError):
    """A file already exists at the location and it is not a safe MASKX metadata database."""


def _norm(path: Path) -> str:
    return os.path.normcase(str(path))


def _is_within(child: Path, parent: Path) -> bool:
    c, p = _norm(child), _norm(parent)
    return c == p or c.startswith(p.rstrip("\\/") + os.sep)


def validate_meta_db_path(settings: Settings, *, project_root: Path = PROJECT_ROOT) -> Path:
    """Return the resolved metadata database path, or raise ``MetaPathError``. Touches nothing on disk."""
    raw = settings.meta_db_path
    if str(raw) in ("", ".", ":memory:") or str(raw).startswith("file:"):
        raise MetaPathError("META_DB_PATH must be a plain file path.")
    path = Path(raw).resolve()
    target = Path(settings.sqlite_target_path).resolve()

    if path.suffix.lower() not in ALLOWED_SUFFIXES:
        raise MetaPathError(f"Metadata database file must end with one of {sorted(ALLOWED_SUFFIXES)}.")
    if path.is_dir():
        raise MetaPathError("META_DB_PATH points to a directory.")
    if path.parent.exists() and not path.parent.is_dir():
        raise MetaPathError("The parent of META_DB_PATH is not a directory.")

    # never inside the supplied dataset directory (project Dataset/ or any directory called "Dataset")
    dataset_dir = (project_root / "Dataset").resolve()
    if _is_within(path, dataset_dir) or any(part.lower() == "dataset" for part in path.parts[:-1]):
        raise MetaPathError("META_DB_PATH must not be inside the Dataset/ directory.")

    # never the banking database (by path, by file identity, or by name)
    if _norm(path) == _norm(target):
        raise MetaPathError("META_DB_PATH must not be the banking SQLite database.")
    if path.exists() and target.exists() and os.path.samefile(path, target):
        raise MetaPathError("META_DB_PATH refers to the same file as the banking SQLite database.")
    if path.stem.lower().startswith("saffron_bank") or _norm(path.parent) == _norm(target.parent):
        raise MetaPathError("META_DB_PATH must not look like (or sit next to) the banking database file.")
    return path


@dataclass(frozen=True)
class ExistingState:
    exists: bool
    empty: bool = False
    tables: tuple[str, ...] = field(default_factory=tuple)


def inspect_existing_database(path: Path) -> ExistingState:
    """Look at an existing file READ-ONLY (``mode=ro``) and refuse anything that is not a MASKX metadata database.

    Accepts: no file, a zero-byte file, or a SQLite file whose tables are all MASKX metadata tables.
    Refuses: non-SQLite/corrupt files, any banking table, any other unknown table (fail closed).
    """
    if not path.exists():
        return ExistingState(exists=False)
    if path.stat().st_size == 0:
        return ExistingState(exists=True, empty=True)
    with open(path, "rb") as fh:
        if fh.read(len(SQLITE_MAGIC)) != SQLITE_MAGIC:
            raise MetaDatabaseStateError("The file at META_DB_PATH is not a SQLite database; refusing to touch it.")
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        try:
            rows = con.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'"
            ).fetchall()
        finally:
            con.close()
    except sqlite3.DatabaseError as e:
        raise MetaDatabaseStateError(f"The existing database could not be read ({type(e).__name__}).") from e
    tables = tuple(sorted(r[0] for r in rows))
    banking = sorted(t for t in tables if t.lower() in BANKING_TABLES)
    if banking:
        raise MetaDatabaseStateError(
            "Refusing to initialise: the existing database contains banking tables "
            f"({', '.join(banking)}). It is not a metadata database and was not modified."
        )
    unknown = sorted(set(tables) - META_TABLE_NAMES)
    if unknown:
        raise MetaDatabaseStateError(
            "Refusing to initialise: the existing database contains tables that are not MASKX metadata tables "
            f"({', '.join(unknown)}). It was not modified."
        )
    return ExistingState(exists=True, tables=tables)
