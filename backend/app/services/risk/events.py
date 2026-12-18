"""Typed, strictly validated risk events (Phase 4C.1).

A risk event is a small SECURITY SIGNAL about one query execution, kept for the future risk engine (Phase 4C.2+). It is
not an audit record: ``query_audit_log`` stays the authoritative history, and an event only points at it through
``execution_id``. This module defines what an event may contain and refuses everything else - it never scores, ranks or
interprets events.

What can be recorded
    * ``event_type`` / ``severity`` / ``source`` come from closed vocabularies (the same tuples the database CHECK
      constraints are built from; a test keeps the enums and the tuples in step).
    * ``actor`` is the server-authenticated :class:`CurrentUser` (exactly that type; nothing a client sent).
    * ``metadata`` is a flat JSON object whose KEYS are an allowlist per event type and whose VALUES are counts (real
      ``int`` only, never ``bool``) or members of a fixed vocabulary. There is no free-text value, no nesting beyond a
      short list of vocabulary members, no SQL, no parameter, no result value, no name of a column, no exception text.
      Unknown keys, wrong types and out-of-range values are REFUSED (never silently dropped, never truncated).
    * Timestamps are UTC (an aware ``datetime`` is converted, a naive one is taken to already be UTC).

Which types are generated today (``ENABLED_EVENT_TYPES``): QUERY_SUCCESS, QUERY_DENIED, SENSITIVE_DATA_ACCESS and
BULK_DATA_REQUEST - each only from facts the query pipeline itself proved. UNUSUAL_ACCESS_TIME, UNUSUAL_ACCESS_PATTERN
and AUTHORIZATION_FAILURE are part of the taxonomy (and of the schema) but are DEFERRED: they need a baseline or a
trusted hook that does not exist yet, and an event is never generated from an assumption.

Failures raise :class:`InvalidRiskEventError` with a fixed message - it never echoes the rejected value.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.core.security import CurrentUser
from app.models.meta import RISK_EVENT_SOURCES, RISK_EVENT_TYPES, RISK_SEVERITIES
from app.services.policy.evaluator import KNOWN_ROLES
from app.services.policy.types import SENSITIVE_CLASSIFICATIONS
from app.services.risk.exposure import (
    KEY_CLASSES,
    KEY_EMAIL,
    KEY_FULL,
    KEY_MASKED,
    KEY_OTHER,
    KEY_PARTIAL,
    KEY_RAW,
    KEY_TOTAL,
    LEGACY_KEYS,
    STRATEGY_KEYS,
    exposes_data,
)


class RiskEventType(str, Enum):
    QUERY_SUCCESS = "QUERY_SUCCESS"
    QUERY_DENIED = "QUERY_DENIED"
    SENSITIVE_DATA_ACCESS = "SENSITIVE_DATA_ACCESS"
    BULK_DATA_REQUEST = "BULK_DATA_REQUEST"
    UNUSUAL_ACCESS_TIME = "UNUSUAL_ACCESS_TIME"
    UNUSUAL_ACCESS_PATTERN = "UNUSUAL_ACCESS_PATTERN"
    AUTHORIZATION_FAILURE = "AUTHORIZATION_FAILURE"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskEventSource(str, Enum):
    QUERY_API = "query_api"


assert tuple(t.value for t in RiskEventType) == RISK_EVENT_TYPES
assert tuple(s.value for s in Severity) == RISK_SEVERITIES
assert tuple(s.value for s in RiskEventSource) == RISK_EVENT_SOURCES

# The only types this phase writes. A draft of any other type is refused by the validator AND by the writer.
ENABLED_EVENT_TYPES: frozenset[RiskEventType] = frozenset(
    {
        RiskEventType.QUERY_SUCCESS,
        RiskEventType.QUERY_DENIED,
        RiskEventType.SENSITIVE_DATA_ACCESS,
        RiskEventType.BULK_DATA_REQUEST,
    }
)
DEFERRED_EVENT_TYPES: frozenset[RiskEventType] = frozenset(set(RiskEventType) - set(ENABLED_EVENT_TYPES))

MAX_METADATA_CHARS = 1024  # also a CHECK constraint in the schema
MAX_COUNT = 10_000_000
_EXECUTION_ID = re.compile(r"^[0-9a-f]{16}$")
_EVENT_ID = re.compile(r"^[0-9a-f]{32}$")
_CONNECTION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_MIN_YEAR, _MAX_YEAR = 2000, 2100

DENIAL_ERROR_CODES = frozenset({"SQL_POLICY_DENIED"})
# Vocabulary a metadata list/str value may take, per key.
_VOCABULARY: dict[str, frozenset[str]] = {
    "error_code": DENIAL_ERROR_CODES,
    "sensitive_classes": frozenset(SENSITIVE_CLASSIFICATIONS),
}


class InvalidRiskEventError(ValueError):
    """The event is not acceptable. Fixed text: the offending value is never part of it."""

    def __init__(self, reason: str = "invalid risk event") -> None:
        super().__init__(reason)


def _count(minimum: int = 0, maximum: int = MAX_COUNT):
    return ("count", minimum, maximum)


# Per-type metadata schema: key -> ("count", min, max) | ("enum", key-of-_VOCABULARY) | ("enum_list", key).
# ``required`` keys must be present; every key not listed is refused.
_SCHEMAS: dict[RiskEventType, tuple[dict[str, tuple], frozenset[str]]] = {
    RiskEventType.QUERY_SUCCESS: (
        {"row_count": _count(), "column_count": _count(1), "masked_count": _count()},
        frozenset({"row_count", "column_count", "masked_count"}),
    ),
    RiskEventType.QUERY_DENIED: (
        {
            "error_code": ("enum", "error_code"),
            "denied_count": _count(),
            "policy_denied_count": _count(),
            "predicate_denied_count": _count(),
        },
        frozenset({"error_code", "denied_count", "policy_denied_count", "predicate_denied_count"}),
    ),
    RiskEventType.SENSITIVE_DATA_ACCESS: (
        {
            KEY_TOTAL: _count(1),
            KEY_RAW: _count(),
            KEY_MASKED: _count(),
            KEY_CLASSES: ("enum_list", "sensitive_classes"),
            # Phase 4C.6.1: HOW the masked outputs were masked (evidence for the exposure classifier)
            KEY_FULL: _count(),
            KEY_PARTIAL: _count(),
            KEY_EMAIL: _count(),
            KEY_OTHER: _count(),
        },
        LEGACY_KEYS | STRATEGY_KEYS,  # every key is mandatory for a new event; events stored before 4C.6.1 lack the last four
    ),
    RiskEventType.BULK_DATA_REQUEST: (
        {"row_count": _count(1), "threshold": _count(1)},
        frozenset({"row_count", "threshold"}),
    ),
}


def _check_value(spec: tuple, value: Any) -> Any:
    kind = spec[0]
    if kind == "count":
        if type(value) is not int or not spec[1] <= value <= spec[2]:  # ``type is int``: bool / float refused
            raise InvalidRiskEventError("invalid risk event metadata")
        return value
    vocabulary = _VOCABULARY[spec[1]]
    if kind == "enum":
        if type(value) is not str or value not in vocabulary:
            raise InvalidRiskEventError("invalid risk event metadata")
        return value
    if kind == "enum_list":
        if type(value) not in (list, tuple) or not 1 <= len(value) <= len(vocabulary):
            raise InvalidRiskEventError("invalid risk event metadata")
        if any(type(v) is not str or v not in vocabulary for v in value) or len(set(value)) != len(value):
            raise InvalidRiskEventError("invalid risk event metadata")
        return sorted(value)
    raise InvalidRiskEventError("invalid risk event metadata")  # pragma: no cover - schema table is closed


def sanitize_metadata(event_type: RiskEventType, metadata: Any) -> str:
    """The canonical JSON text of ``metadata`` for ``event_type`` (compact, sorted keys), or
    :class:`InvalidRiskEventError`. Allowlist semantics: required keys present, no other key, every value inside its
    fixed shape, and the whole text within :data:`MAX_METADATA_CHARS`."""
    schema = _SCHEMAS.get(event_type)
    if schema is None or type(metadata) is not dict:
        raise InvalidRiskEventError("invalid risk event metadata")
    fields, required = schema
    if any(type(k) is not str for k in metadata) or set(metadata) - set(fields) or required - set(metadata):
        raise InvalidRiskEventError("invalid risk event metadata")
    clean = {key: _check_value(fields[key], value) for key, value in metadata.items()}
    text = json.dumps(clean, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=True)
    if len(text) > MAX_METADATA_CHARS:
        raise InvalidRiskEventError("invalid risk event metadata")
    _cross_checks(event_type, clean)
    return text


def _cross_checks(event_type: RiskEventType, m: dict[str, Any]) -> None:
    ok = True
    if event_type is RiskEventType.QUERY_SUCCESS:
        ok = m["masked_count"] <= m["column_count"]
    elif event_type is RiskEventType.SENSITIVE_DATA_ACCESS:
        ok = (
            m[KEY_RAW] + m[KEY_MASKED] == m[KEY_TOTAL]
            and m[KEY_FULL] + m[KEY_PARTIAL] + m[KEY_EMAIL] + m[KEY_OTHER] == m[KEY_MASKED]
        )
    elif event_type is RiskEventType.QUERY_DENIED:
        ok = m["policy_denied_count"] + m["predicate_denied_count"] <= m["denied_count"]
    if not ok:
        raise InvalidRiskEventError("invalid risk event metadata")


def severity_for(event_type: RiskEventType, metadata: dict[str, Any]) -> Severity:
    """The FIXED severity of an event. Not a score: a deterministic label the producer cannot choose freely."""
    if event_type is RiskEventType.QUERY_SUCCESS:
        return Severity.INFO
    if event_type is RiskEventType.QUERY_DENIED:
        return Severity.MEDIUM
    if event_type is RiskEventType.BULK_DATA_REQUEST:
        return Severity.MEDIUM
    if event_type is RiskEventType.SENSITIVE_DATA_ACCESS:
        # part of a sensitive value left the system (a raw output, or one masked by anything but FULL_MASK) -> HIGH;
        # every sensitive output was fully masked (or, for an event stored before 4C.6.1, nothing was returned raw) -> LOW
        return Severity.HIGH if exposes_data(metadata) else Severity.LOW
    raise InvalidRiskEventError("event type is not enabled")


def make_event_id(execution_id: str, event_type: RiskEventType) -> str:
    """Deterministic id (32 hex): one event of a type per execution, so a retried write is idempotent."""
    return hashlib.sha256(f"maskx-risk-event:{execution_id}:{event_type.value}".encode("ascii")).hexdigest()[:32]


def utc_naive(moment: datetime) -> datetime:
    """UTC, timezone-naive (how the metadata DB stores every timestamp). Aware values are converted; naive values are
    taken to be UTC already. Absurd years are refused."""
    if type(moment) is not datetime:
        raise InvalidRiskEventError("invalid risk event timestamp")
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
    if not _MIN_YEAR <= moment.year <= _MAX_YEAR:
        raise InvalidRiskEventError("invalid risk event timestamp")
    return moment


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass(frozen=True)
class RiskEventDraft:
    """An event not yet persisted. Build it with :func:`build_event`; the writer re-validates it regardless."""

    event_type: RiskEventType
    severity: Severity
    actor: CurrentUser
    connection_name: str | None
    execution_id: str | None
    metadata: dict[str, Any] = field(repr=False)
    source: RiskEventSource = RiskEventSource.QUERY_API
    occurred_at: datetime = field(default_factory=_now)
    event_id: str = ""

    def __repr__(self) -> str:  # ids and type only: never actor names or metadata
        return f"RiskEventDraft(type={getattr(self.event_type, 'value', '?')})"


@dataclass(frozen=True)
class ValidatedRiskEvent:
    """What the writer stores: every field already checked and in its storage form."""

    event_id: str
    actor_id: int
    actor_username: str
    actor_role: str
    connection_name: str | None
    event_type: str
    severity: str
    occurred_at: datetime
    execution_id: str
    event_metadata: str
    source: str


def build_event(
    event_type: RiskEventType,
    actor: CurrentUser,
    *,
    execution_id: str,
    connection_name: str | None,
    metadata: dict[str, Any],
    occurred_at: datetime | None = None,
) -> RiskEventDraft:
    """The one way to make a draft: severity and event id are derived, never supplied by the caller."""
    return RiskEventDraft(
        event_type=event_type,
        severity=severity_for(event_type, metadata) if event_type in ENABLED_EVENT_TYPES else Severity.INFO,
        actor=actor,
        connection_name=connection_name,
        execution_id=execution_id,
        metadata=dict(metadata),
        occurred_at=occurred_at if occurred_at is not None else _now(),
        event_id=make_event_id(execution_id, event_type) if _EXECUTION_ID.match(str(execution_id)) else "",
    )


def validate_draft(draft: Any) -> ValidatedRiskEvent:
    """Raise :class:`InvalidRiskEventError` (fixed text) unless every field is inside its fixed shape."""
    if type(draft) is not RiskEventDraft:
        raise InvalidRiskEventError()
    et, sev, src = draft.event_type, draft.severity, draft.source
    if type(et) is not RiskEventType or type(sev) is not Severity or type(src) is not RiskEventSource:
        raise InvalidRiskEventError("invalid risk event type, severity or source")
    if et not in ENABLED_EVENT_TYPES:
        raise InvalidRiskEventError("event type is not enabled")
    actor = draft.actor
    if not (
        type(actor) is CurrentUser
        and type(actor.id) is int and actor.id >= 1
        and type(actor.username) is str and 1 <= len(actor.username.strip()) and len(actor.username) <= 64
        and type(actor.role) is str and actor.role in KNOWN_ROLES
    ):
        raise InvalidRiskEventError("invalid risk event actor")
    if draft.connection_name is not None and not (
        type(draft.connection_name) is str and _CONNECTION.match(draft.connection_name)
    ):
        raise InvalidRiskEventError("invalid risk event connection")
    # every ENABLED type describes one audited execution
    if type(draft.execution_id) is not str or not _EXECUTION_ID.match(draft.execution_id):
        raise InvalidRiskEventError("invalid risk event execution id")
    if type(draft.event_id) is not str or not _EVENT_ID.match(draft.event_id) or draft.event_id != make_event_id(
        draft.execution_id, et
    ):
        raise InvalidRiskEventError("invalid risk event id")
    metadata_text = sanitize_metadata(et, draft.metadata)
    if sev is not severity_for(et, json.loads(metadata_text)):
        raise InvalidRiskEventError("invalid risk event severity")
    return ValidatedRiskEvent(
        event_id=draft.event_id,
        actor_id=actor.id,
        actor_username=actor.username,
        actor_role=actor.role,
        connection_name=draft.connection_name,
        event_type=et.value,
        severity=sev.value,
        occurred_at=utc_naive(draft.occurred_at),
        execution_id=draft.execution_id,
        event_metadata=metadata_text,
        source=src.value,
    )


def new_random_event_id() -> str:
    """A random 32-hex id, for future event types that have no natural idempotency key."""
    return uuid.uuid4().hex


__all__ = [
    "DEFERRED_EVENT_TYPES",
    "ENABLED_EVENT_TYPES",
    "InvalidRiskEventError",
    "RiskEventDraft",
    "RiskEventSource",
    "RiskEventType",
    "Severity",
    "ValidatedRiskEvent",
    "build_event",
    "make_event_id",
    "new_random_event_id",
    "sanitize_metadata",
    "severity_for",
    "utc_naive",
    "validate_draft",
]
