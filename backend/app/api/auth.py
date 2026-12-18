"""Authentication API: ``POST /api/auth/login`` and ``GET /api/auth/me``.

* Login reuses the existing bcrypt check (``verify_password``) and the existing JWT utility (``create_access_token``).
  The token proves only WHO the user is (``sub``); it carries no role or permission - the role and the active flag are
  re-read from the metadata database on every authenticated request (``authenticate_token``), exactly as before.
* Every failure reason (unknown user, inactive user, no credential, wrong password) gives the SAME 401 response, and a
  password check (against a dummy hash if need be) always runs, so neither the body nor the timing tells which usernames
  exist.
* Failed attempts are throttled by username and by client address (bounded, in-memory, process-local - see
  ``services/auth/throttle.py``). A throttled attempt is refused with 429 before any password is checked.
* No endpoint here writes to a database. Passwords, hashes and tokens are never logged.
* There is no server-side logout: tokens are stateless and valid until they expire; the browser forgets them on sign-out.
"""

from __future__ import annotations

import logging
from functools import lru_cache

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_meta_db
from app.core.config import Settings, get_settings
from app.core.errors import MaskxError
from app.core.security import (
    AuthenticationError,
    AuthUnavailableError,
    CurrentUser,
    create_access_token,
    ensure_signing_configured,
)
from app.models.meta import AppCredential, AppUser
from app.schemas.auth import LoginRequest, LoginResponse, MeResponse
from app.schemas.policy import ErrorResponse
from app.services.auth.throttle import LoginThrottle, get_login_throttle
from app.services.risk.auth_failures import AuthorizationFailureKind, authorization_failures
from app.services.metadata.credentials import DEFAULT_BCRYPT_ROUNDS, hash_password, verify_password

logger = logging.getLogger("maskx.auth")

router = APIRouter(prefix="/auth", tags=["auth"])

INVALID_CREDENTIALS_MESSAGE = "Invalid username or password."


class InvalidCredentialsError(AuthenticationError):
    """The one and only answer to a failed login."""

    code = "invalid_credentials"
    headers = None


class TooManyAttemptsError(MaskxError):
    status_code = 429
    code = "too_many_attempts"

    def __init__(self, retry_after_seconds: int):
        super().__init__("Too many sign-in attempts. Please try again later.")
        self.headers = {"Retry-After": str(retry_after_seconds)}


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    """A valid bcrypt hash of a throw-away value, so an unknown user costs the same as a wrong password."""
    return hash_password("not-a-real-password-0123456789", rounds=DEFAULT_BCRYPT_ROUNDS)


def _client_address(request: Request) -> str | None:
    # The socket peer only. X-Forwarded-For is client-controlled and is deliberately not trusted here.
    return request.client.host if request.client else None


_AUTH_ERRORS: dict[int | str, dict] = {
    401: {"model": ErrorResponse, "description": "Not authenticated."},
    503: {"model": ErrorResponse, "description": "Authentication is temporarily unavailable."},
}


@router.post(
    "/login",
    response_model=LoginResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid username or password (one response for every reason)."},
        429: {"model": ErrorResponse, "description": "Too many failed attempts; see Retry-After."},
        503: {"model": ErrorResponse, "description": "Authentication is temporarily unavailable."},
    },
)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_meta_db),
    throttle: LoginThrottle = Depends(get_login_throttle),
) -> LoginResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    ensure_signing_configured(settings)  # a misconfigured server refuses before it learns anything about the credentials

    username = body.username.strip().lower()
    address = _client_address(request)
    decision = throttle.check(username, address)
    if not decision.allowed:
        logger.warning("login throttled")  # no username, no address, no secret
        authorization_failures().record_throttled_login()
        raise TooManyAttemptsError(decision.retry_after_seconds)

    password = body.password.get_secret_value()
    try:
        user = session.scalar(select(AppUser).where(AppUser.username == username))
        credential = session.scalar(select(AppCredential).where(AppCredential.user_id == user.id)) if user else None
    except SQLAlchemyError:
        raise AuthUnavailableError("Authentication is temporarily unavailable.") from None

    stored_hash = credential.password_hash if credential is not None else _dummy_hash()
    password_ok = verify_password(password, stored_hash)  # always runs: same work for every outcome
    del password
    if not (password_ok and user is not None and credential is not None and user.is_active):
        throttle.record_failure(username, address)
        # shadow-mode monitoring input: the account id when the account exists, otherwise an anonymous count
        if user is not None:
            authorization_failures().record(user.id, AuthorizationFailureKind.LOGIN_FAILED)
        else:
            authorization_failures().record_anonymous_login_failure()
        logger.info("login failed")  # one fixed line: never the username, password or reason
        raise InvalidCredentialsError(INVALID_CREDENTIALS_MESSAGE)

    throttle.record_success(username, address)
    token = create_access_token(user.username, settings)
    logger.info("login succeeded")
    return LoginResponse(access_token=token, expires_in=settings.jwt_expire_minutes * 60)


@router.get(
    "/me",
    response_model=MeResponse,
    responses=_AUTH_ERRORS,
)
def me(response: Response, user: CurrentUser = Depends(get_current_user)) -> MeResponse:
    """The caller's identity as the backend sees it now (role and active status re-read from the database)."""
    response.headers["Cache-Control"] = "no-store"
    return MeResponse(username=user.username, role=user.role)  # type: ignore[arg-type]
