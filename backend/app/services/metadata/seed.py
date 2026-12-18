"""Seed data for the metadata database: users from ``users.csv`` and connection DESCRIPTORS.

* ``users.csv`` is not assumed to contain passwords. Only ``username``, ``role`` and the optional
  ``display_name`` / ``email`` columns are ever read; any other column (e.g. something that looks like a
  password) is neither read nor stored, only its NAME is reported.
* Seeding only inserts what is missing. Existing rows are never overwritten.
* Connection descriptors hold host/port/database name or a SQLite file path. Never a password.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import PROJECT_ROOT, Settings
from app.models.meta import ROLES, AppUser, DbConnection
from app.services.metadata.paths import MetaDatabaseError

DEFAULT_USERS_CSV = PROJECT_ROOT / "Dataset" / "B1_Smart_Data_Masking_PII" / "data" / "users.csv"
MAX_CSV_BYTES = 1024 * 1024
MAX_USERS = 1000

_USERNAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,63}$")
_CONN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SENSITIVE_HEADER = re.compile(r"pass|pwd|secret|hash|token|credential", re.I)
_ROLE_BY_LOWER = {r.lower(): r for r in ROLES}


class SeedError(MetaDatabaseError):
    """The seed input is not acceptable; nothing was written."""


@dataclass(frozen=True)
class SeedUser:
    username: str
    display_name: str
    role: str
    email: str | None


@dataclass
class CsvReadResult:
    users: list[SeedUser]
    ignored_columns: list[str] = field(default_factory=list)
    sensitive_looking_columns: list[str] = field(default_factory=list)


def read_users_csv(path: Path) -> CsvReadResult:
    """Parse and validate the whole file first. Any problem rejects the whole file (all or nothing)."""
    path = Path(path)
    if not path.is_file():
        raise SeedError(f"users CSV not found: {path}")
    if path.stat().st_size > MAX_CSV_BYTES:
        raise SeedError("users CSV is unexpectedly large; refusing to read it.")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as e:
        raise SeedError("users CSV is not valid UTF-8.") from e

    try:
        rows = list(csv.reader(io.StringIO(text, newline="")))
    except csv.Error as e:
        raise SeedError("users CSV is not well-formed.") from e
    if not rows:
        raise SeedError("users CSV is empty.")
    header = [h.strip().lower() for h in rows[0]]
    if len(set(header)) != len(header):
        raise SeedError("users CSV has duplicate column names.")
    missing = [c for c in ("username", "role") if c not in header]
    if missing:
        raise SeedError(f"users CSV is missing required column(s): {', '.join(missing)}")
    idx = {name: header.index(name) for name in ("username", "role", "display_name", "email") if name in header}
    ignored = [h for h in header if h not in idx]
    sensitive = [h for h in ignored if _SENSITIVE_HEADER.search(h)]

    users: list[SeedUser] = []
    seen_names: set[str] = set()
    seen_emails: set[str] = set()
    body = [r for r in rows[1:] if any(cell.strip() for cell in r)]
    if len(body) > MAX_USERS:
        raise SeedError(f"users CSV has more than {MAX_USERS} rows.")
    for line_no, row in enumerate(body, start=2):
        def cell(name: str) -> str:
            i = idx.get(name)
            return row[i].strip() if i is not None and i < len(row) else ""

        username = cell("username").lower()
        if not _USERNAME.match(username):
            raise SeedError(f"row {line_no}: invalid username (3-64 chars of a-z, 0-9, '_', '.', '-').")
        if username in seen_names:
            raise SeedError(f"row {line_no}: duplicate username '{username}'.")
        role = _ROLE_BY_LOWER.get(cell("role").lower())
        if role is None:
            raise SeedError(f"row {line_no}: unknown role for '{username}' (allowed: {', '.join(ROLES)}).")
        display = cell("display_name") or username
        if len(display) > 120:
            raise SeedError(f"row {line_no}: display_name too long.")
        email = cell("email").lower() or None
        if email is not None:
            if len(email) > 254 or "@" not in email[1:]:
                raise SeedError(f"row {line_no}: invalid email for '{username}'.")
            if email in seen_emails:
                raise SeedError(f"row {line_no}: duplicate email for '{username}'.")
            seen_emails.add(email)
        seen_names.add(username)
        users.append(SeedUser(username, display, role, email))
    if not users:
        raise SeedError("users CSV contains no users.")
    return CsvReadResult(users=users, ignored_columns=ignored, sensitive_looking_columns=sensitive)


@dataclass
class SeedUsersReport:
    created: int = 0
    unchanged: int = 0
    differing: int = 0  # already present with other values: reported, NEVER overwritten


def seed_users(session: Session, users: list[SeedUser]) -> SeedUsersReport:
    """Insert missing users. Existing users are left exactly as they are. Caller commits."""
    report = SeedUsersReport()
    existing = {u.username: u for u in session.scalars(select(AppUser).where(AppUser.username.in_([x.username for x in users])))}
    taken_emails = {e for e in session.scalars(select(AppUser.email).where(AppUser.email.is_not(None)))}
    for u in users:
        row = existing.get(u.username)
        if row is None:
            if u.email is not None and u.email in taken_emails:
                raise SeedError(f"email of new user '{u.username}' is already used by another user.")
            session.add(AppUser(username=u.username, display_name=u.display_name, role=u.role, email=u.email))
            if u.email is not None:
                taken_emails.add(u.email)
            report.created += 1
        elif (row.display_name, row.role, row.email) == (u.display_name, u.role, u.email):
            report.unchanged += 1
        else:
            report.differing += 1
    session.flush()
    return report


def _relative_posix(path: Path) -> str:
    try:
        return path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def default_connection_descriptors(settings: Settings) -> list[dict]:
    """Descriptors for the two configured targets. Host/port/database only: no user, no password."""
    return [
        {"name": "saffron_bank_sqlite", "db_type": "sqlite", "sqlite_path": _relative_posix(settings.sqlite_target_path)},
        {
            "name": "saffron_bank_postgresql",
            "db_type": "postgresql",
            "host": settings.pg_host,
            "port": settings.pg_port,
            "database_name": settings.pg_database,
        },
    ]


def seed_connection_descriptors(session: Session, descriptors: list[dict]) -> tuple[int, int]:
    """Insert missing descriptors by (case-insensitive) name. Returns (created, already_present)."""
    created = present = 0
    for d in descriptors:
        if not _CONN_NAME.match(d["name"]):
            raise SeedError("invalid connection name.")
        exists = session.scalar(select(DbConnection.id).where(DbConnection.name.collate("NOCASE") == d["name"]))
        if exists is not None:
            present += 1
            continue
        session.add(DbConnection(is_active=True, **d))
        created += 1
    session.flush()
    return created, present
