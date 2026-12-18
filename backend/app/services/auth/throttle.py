"""Bounded, in-memory login throttling.

**This is process-local.** Every worker process keeps its own counters, they are lost on restart, and nothing is shared
between machines. It slows down password guessing against ONE running backend (the development / single-process
deployment this project targets); it is NOT a production, distributed rate limiter (use a shared store or a gateway for
that). Two keys are tracked, both only by FAILED attempts inside a sliding window:

* the normalised username (also for names that do not exist, so the throttle itself cannot be used to tell which names
  exist), and
* the client address as seen by the server socket (``X-Forwarded-For`` is NOT trusted: it is client-controlled).

Memory is bounded: at most ``max_keys`` keys per table and ``limit`` timestamps per key; expired entries are purged on
the way and the oldest keys are evicted first when the table is full. Known trade-offs (documented in the phase report):
an attacker can lock out a real username for the window (availability, not confidentiality), and with many source
addresses could push old keys out of a full table.

Nothing here stores or logs a password, a token or a hash.
"""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Callable, Deque

DEFAULT_WINDOW_SECONDS = 15 * 60
DEFAULT_USERNAME_LIMIT = 5
DEFAULT_ADDRESS_LIMIT = 20
DEFAULT_MAX_KEYS = 10_000
MAX_KEY_LENGTH = 64  # usernames are at most 64 characters; longer inputs share one truncated key


@dataclass(frozen=True)
class ThrottleDecision:
    allowed: bool
    retry_after_seconds: int = 0


class _FailureTable:
    def __init__(self, limit: int, window: float, max_keys: int):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._entries: OrderedDict[str, Deque[float]] = OrderedDict()

    def _prune(self, key: str, now: float) -> Deque[float] | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        while entry and now - entry[0] >= self.window:
            entry.popleft()
        if not entry:
            del self._entries[key]
            return None
        return entry

    def retry_after(self, key: str, now: float) -> float:
        entry = self._prune(key, now)
        if entry is None or len(entry) < self.limit:
            return 0.0
        return max(0.0, entry[0] + self.window - now)

    def add(self, key: str, now: float) -> None:
        entry = self._prune(key, now)
        if entry is None:
            if len(self._entries) >= self.max_keys:
                self._purge_expired(now)
            while len(self._entries) >= self.max_keys:  # still full: drop the oldest key
                self._entries.popitem(last=False)
            entry = self._entries[key] = deque(maxlen=self.limit)
        entry.append(now)
        self._entries.move_to_end(key)

    def discard(self, key: str) -> None:
        self._entries.pop(key, None)

    def _purge_expired(self, now: float) -> None:
        for key in [k for k in self._entries if self._prune(k, now) is None]:
            self._entries.pop(key, None)

    def __len__(self) -> int:
        return len(self._entries)


class LoginThrottle:
    def __init__(
        self,
        *,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        username_limit: int = DEFAULT_USERNAME_LIMIT,
        address_limit: int = DEFAULT_ADDRESS_LIMIT,
        max_keys: int = DEFAULT_MAX_KEYS,
        clock: Callable[[], float] = time.monotonic,
    ):
        if window_seconds <= 0 or username_limit < 1 or address_limit < 1 or max_keys < 1:
            raise ValueError("invalid throttle configuration")
        self._clock = clock
        self._lock = threading.Lock()
        self._users = _FailureTable(username_limit, window_seconds, max_keys)
        self._addresses = _FailureTable(address_limit, window_seconds, max_keys)

    @staticmethod
    def _user_key(username: str) -> str:
        return username.strip().lower()[:MAX_KEY_LENGTH]

    @staticmethod
    def _address_key(address: str | None) -> str:
        return (address or "unknown")[:64]

    def check(self, username: str, address: str | None) -> ThrottleDecision:
        """Is this attempt allowed to reach the password check at all?"""
        with self._lock:
            now = self._clock()
            wait = max(
                self._users.retry_after(self._user_key(username), now),
                self._addresses.retry_after(self._address_key(address), now),
            )
        if wait > 0:
            return ThrottleDecision(False, max(1, math.ceil(wait)))
        return ThrottleDecision(True)

    def record_failure(self, username: str, address: str | None) -> None:
        with self._lock:
            now = self._clock()
            self._users.add(self._user_key(username), now)
            self._addresses.add(self._address_key(address), now)

    def record_success(self, username: str, address: str | None) -> None:
        """A correct login clears the username's failures (the address history is kept: it bounds guessing across names)."""
        with self._lock:
            self._users.discard(self._user_key(username))

    def reset(self) -> None:
        with self._lock:
            self._users._entries.clear()
            self._addresses._entries.clear()

    def tracked_keys(self) -> tuple[int, int]:
        with self._lock:
            return len(self._users), len(self._addresses)


_throttle = LoginThrottle()


def get_login_throttle() -> LoginThrottle:
    """The process-wide throttle (also the FastAPI dependency / test seam)."""
    return _throttle
