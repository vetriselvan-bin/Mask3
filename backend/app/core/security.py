"""Bearer-token (JWT) verification and role checks. Server-side only; fails CLOSED.

* Tokens are signed with ``JWT_SECRET`` (HS256/384/512, algorithm pinned from settings - never taken from the token).
* The token proves WHO the user is (``sub``). Role and active status are always re-read from the metadata
  database, so deactivating a user or changing a role takes effect immediately.
* If the secret is missing/weak or the metadata database is unavailable, requests are refused (503), never allowed.
* ``create_access_token`` is used by the HTTP login endpoint (``POST /api/auth/login``, Phase 4C.2 QA), by the
  operator script ``scripts/issue_access_token.py`` and by tests. The token carries NO role or permission claim.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import MaskxError
from app.models.meta import AppUser

MIN_SECRET_LENGTH = 32
ALLOWED_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})
MAX_TOKEN_LENGTH = 4096


class AuthenticationError(MaskxError):
    status_code = 401
    code = "not_authenticated"
    headers = {"WWW-Authenticate": "Bearer"}


class AuthorizationError(MaskxError):
    status_code = 403
    code = "forbidden"


class AuthUnavailableError(MaskxError):
    status_code = 503
    code = "auth_unavailable"


@dataclass(frozen=True)
class CurrentUser:
    id: int
    username: str
    role: str


def _signing_config(settings: Settings) -> tuple[str, str]:
    secret = settings.jwt_secret.get_secret_value()
    if len(secret) < MIN_SECRET_LENGTH or settings.jwt_algorithm not in ALLOWED_ALGORITHMS:
        raise AuthUnavailableError("Authentication is not configured on the server.")
    return secret, settings.jwt_algorithm


def ensure_signing_configured(settings: Settings) -> None:
    """Raise ``AuthUnavailableError`` (503) when tokens cannot be signed. Lets the login endpoint refuse BEFORE it checks
    any credential, so a misconfigured server never reveals whether a username/password pair was right."""
    _signing_config(settings)


def create_access_token(username: str, settings: Settings, expires_minutes: int | None = None) -> str:
    secret, algorithm = _signing_config(settings)
    now = datetime.now(timezone.utc)
    minutes = expires_minutes or settings.jwt_expire_minutes
    claims = {"sub": username, "iat": now, "exp": now + timedelta(minutes=minutes)}
    return jwt.encode(claims, secret, algorithm=algorithm)


def authenticate_token(token: str, settings: Settings, session: Session) -> CurrentUser:
    secret, algorithm = _signing_config(settings)
    if not token or len(token) > MAX_TOKEN_LENGTH:
        raise AuthenticationError("Invalid or expired credentials.")
    try:
        claims = jwt.decode(token, secret, algorithms=[algorithm], options={"require": ["exp", "iat", "sub"]})
    except jwt.PyJWTError:  # expired, bad signature, malformed, wrong algorithm ... all look the same
        raise AuthenticationError("Invalid or expired credentials.") from None
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise AuthenticationError("Invalid or expired credentials.")
    try:
        user = session.scalar(select(AppUser).where(AppUser.username == subject))
    except SQLAlchemyError:
        raise AuthUnavailableError("Authentication is temporarily unavailable.") from None
    if user is None or not user.is_active:
        raise AuthenticationError("Invalid or expired credentials.")
    return CurrentUser(id=user.id, username=user.username, role=user.role)
