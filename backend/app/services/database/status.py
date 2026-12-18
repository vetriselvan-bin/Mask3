"""In-memory record of the most recent connection test per connection name.

Process-local and non-persistent on purpose: it only says what THIS server observed, holds no secrets
(booleans, a timestamp, a duration and a fixed error category) and is empty after every restart.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class KnownStatus:
    ok: bool
    tested_at: datetime
    response_time_ms: float
    error_category: str | None = None


_lock = threading.Lock()
_last: dict[str, KnownStatus] = {}


def record_status(name: str, ok: bool, response_time_ms: float, error_category: str | None = None) -> KnownStatus:
    status = KnownStatus(ok, datetime.now(timezone.utc), response_time_ms, error_category)
    with _lock:
        _last[name.lower()] = status
    return status


def get_status(name: str) -> KnownStatus | None:
    with _lock:
        return _last.get(name.lower())


def clear_statuses() -> None:
    with _lock:
        _last.clear()
