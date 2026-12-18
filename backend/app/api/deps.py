"""FastAPI dependencies: metadata session, authentication (Bearer JWT) and role-based access control."""

from __future__ import annotations

from typing import Callable, Iterator

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_meta_session
from app.core.security import (
    AuthenticationError,
    AuthorizationError,
    AuthUnavailableError,
    CurrentUser,
    authenticate_token,
)
from app.services.database import DatabaseConnector, get_connector
from app.services.policy.service import PolicyService, hmac_configured_from_settings
from app.services.risk.auth_failures import AuthorizationFailureKind, authorization_failures

_bearer = HTTPBearer(auto_error=False, description="Access token issued by the MASKX backend")


def get_meta_db(settings: Settings = Depends(get_settings)) -> Iterator[Session]:
    """Metadata DB session (existing factory). Refuses to run when the file does not exist yet: opening a missing
    SQLite file would silently create an empty database and interfere with explicit initialisation."""
    path = settings.meta_db_path
    if not path.is_file() or path.stat().st_size == 0:
        raise AuthUnavailableError("The metadata database is not initialised.")
    yield from get_meta_session()


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_meta_db),
) -> CurrentUser:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication required.")
    return authenticate_token(credentials.credentials, settings, session)


def require_roles(*roles: str) -> Callable[[CurrentUser], CurrentUser]:
    allowed = frozenset(roles)

    def dependency(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.role not in allowed:
            # shadow-mode monitoring input (user id only); it cannot change the 403
            authorization_failures().record(user.id, AuthorizationFailureKind.ROLE_DENIED)
            raise AuthorizationError("You do not have permission to perform this action.")
        return user

    return dependency


require_admin = require_roles("Admin")

def get_policy_service(
    session: Session = Depends(get_meta_db), settings: Settings = Depends(get_settings)
) -> PolicyService:
    """One ``PolicyService`` per request, bound to the request's single metadata session (FastAPI caches
    ``get_meta_db`` per request, so authentication and the service share it; it is closed when the request ends).
    The service only learns WHETHER an HMAC secret is usable - the secret itself never leaves ``Settings``."""
    return PolicyService(lambda: session, hmac_configured=lambda: hmac_configured_from_settings(settings))


ConnectorResolver = Callable[[str, Session], DatabaseConnector]


def get_connector_resolver() -> ConnectorResolver:
    """Seam for tests: production resolves a registered connection name through the Phase 2D factory."""
    return get_connector
