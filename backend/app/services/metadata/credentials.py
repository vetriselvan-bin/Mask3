"""Password hashing (bcrypt) and credential storage for application users.

* Plaintext passwords exist only as function arguments and are never logged, stored or returned.
* The hash is never logged or returned by these helpers' error messages.
* There are no default or hardcoded passwords anywhere.
"""

from __future__ import annotations

from dataclasses import dataclass

import bcrypt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.meta import AppCredential, AppUser, utcnow
from app.services.metadata.paths import MetaDatabaseError

DEFAULT_BCRYPT_ROUNDS = 12
MIN_BCRYPT_ROUNDS = 4  # only for tests; scripts always use the default
MAX_BCRYPT_ROUNDS = 15
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 72  # bcrypt limit: longer input is rejected, never silently truncated


class CredentialError(MetaDatabaseError):
    """Credential operation refused. Messages never contain the password or the hash."""


def check_password_policy(password: str, username: str | None = None) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise CredentialError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise CredentialError(f"Password must be at most {MAX_PASSWORD_BYTES} bytes (bcrypt limit).")
    if "\x00" in password:
        raise CredentialError("Password must not contain NUL characters.")
    if not password.strip():
        raise CredentialError("Password must not be blank.")
    if username and username.lower() in password.lower():
        raise CredentialError("Password must not contain the username.")
    if len(set(password)) < 4:
        raise CredentialError("Password is too repetitive.")


def hash_password(password: str, *, rounds: int = DEFAULT_BCRYPT_ROUNDS) -> str:
    """bcrypt hash with a fresh random salt (``$2b$<rounds>$...``, 60 characters)."""
    if not MIN_BCRYPT_ROUNDS <= rounds <= MAX_BCRYPT_ROUNDS:
        raise CredentialError("bcrypt cost factor out of range.")
    check_password_policy(password)
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    """Constant-time bcrypt check. Any malformed input simply yields False."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except (ValueError, TypeError, UnicodeError):
        return False


@dataclass(frozen=True)
class CredentialResult:
    username: str
    action: str  # "created" | "updated"


def set_credential(
    session: Session,
    username: str,
    password: str,
    *,
    allow_update: bool = False,
    rounds: int = DEFAULT_BCRYPT_ROUNDS,
) -> CredentialResult:
    """Create (or, with ``allow_update``, replace) the credential of an EXISTING, active user. Caller commits."""
    user = session.scalar(select(AppUser).where(AppUser.username == username.strip().lower()))
    if user is None:
        raise CredentialError("No such user. Seed users first with scripts/init_meta_db.py.")
    if not user.is_active:
        raise CredentialError("The user is inactive; refusing to set a credential.")
    check_password_policy(password, user.username)
    new_hash = hash_password(password, rounds=rounds)

    existing = session.scalar(select(AppCredential).where(AppCredential.user_id == user.id))
    if existing is None:
        session.add(AppCredential(user_id=user.id, password_hash=new_hash))
        session.flush()
        return CredentialResult(user.username, "created")
    if not allow_update:
        raise CredentialError("A credential already exists for this user. Re-run with --update to replace it.")
    existing.password_hash = new_hash
    existing.password_changed_at = utcnow()
    session.flush()
    return CredentialResult(user.username, "updated")
