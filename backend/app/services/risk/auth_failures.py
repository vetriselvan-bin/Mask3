"""Process-local record of authorization failures, input of the SHADOW authorization-failure detector (Phase 4C.6.1.2).

Two kinds of failure are recorded, both by the numeric user id only:

    ROLE_DENIED    an authenticated, active user called an endpoint that their role may not use (the HTTP 403 of
                   ``require_roles``; the role was re-read from the metadata database for that request)
    LOGIN_FAILED   a sign-in for an EXISTING account failed (wrong password or inactive account)

A failed sign-in for a name that is not an account is counted WITHOUT any identity (the typed text is never kept: it
could be a mistyped password), and so is a throttled sign-in. Nothing else is stored: no username, address, path,
token, password or request data.

**Restart / reset behaviour.** This record lives in the memory of ONE backend process. It starts empty when the process
starts, is lost when it stops or restarts (a ``--reload`` restart included) and is not shared between worker processes.
Entries older than :data:`RETENTION` are pruned, and at most :data:`MAX_ENTRIES` are kept (oldest dropped first), so
memory is bounded. The monitoring API reports ``started_at`` so an administrator can see how much history it covers.
Recording can never change the response it observes: a failure to record is swallowed.
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable, Deque

RETENTION = timedelta(hours=24)
MAX_ENTRIES = 10_000


class AuthorizationFailureKind(str, Enum):
    ROLE_DENIED = "ROLE_DENIED"
    LOGIN_FAILED = "LOGIN_FAILED"


@dataclass(frozen=True)
class AuthorizationFailure:
    actor_id: int
    kind: AuthorizationFailureKind
    occurred_at: datetime  # aware UTC

    def __repr__(self) -> str:
        return f"AuthorizationFailure(kind={self.kind.value})"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AuthorizationFailureLog:
    def __init__(self, clock: Callable[[], datetime] = _utc_now, max_entries: int = MAX_ENTRIES) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: Deque[AuthorizationFailure] = deque(maxlen=max_entries)
        self._anonymous_login_failures = 0
        self._throttled_logins = 0
        self._started_at = clock()

    def __repr__(self) -> str:
        return "AuthorizationFailureLog()"

    @property
    def started_at(self) -> datetime:
        return self._started_at

    def _prune(self, now: datetime) -> None:
        while self._entries and now - self._entries[0].occurred_at > RETENTION:
            self._entries.popleft()

    def record(self, actor_id: int, kind: AuthorizationFailureKind) -> None:
        """Never raises: the caller's response must not depend on monitoring."""
        try:
            if type(actor_id) is not int or actor_id < 1 or not isinstance(kind, AuthorizationFailureKind):
                return
            now = self._clock()
            with self._lock:
                self._prune(now)
                self._entries.append(AuthorizationFailure(actor_id, kind, now))
        except Exception:  # noqa: BLE001
            pass

    def record_anonymous_login_failure(self) -> None:
        with self._lock:
            self._anonymous_login_failures += 1

    def record_throttled_login(self) -> None:
        with self._lock:
            self._throttled_logins += 1

    def snapshot(self) -> tuple[AuthorizationFailure, ...]:
        with self._lock:
            self._prune(self._clock())
            return tuple(self._entries)

    def anonymous_counts(self) -> tuple[int, int]:
        """(failed sign-ins for unknown names, throttled sign-ins) since this process started."""
        with self._lock:
            return self._anonymous_login_failures, self._throttled_logins

    def reset(self) -> None:  # tests
        with self._lock:
            self._entries.clear()
            self._anonymous_login_failures = 0
            self._throttled_logins = 0
            self._started_at = self._clock()


_LOG = AuthorizationFailureLog()


def authorization_failures() -> AuthorizationFailureLog:
    """The process-wide record (one per backend process)."""
    return _LOG


__all__ = [
    "AuthorizationFailure",
    "AuthorizationFailureKind",
    "AuthorizationFailureLog",
    "MAX_ENTRIES",
    "RETENTION",
    "authorization_failures",
]
