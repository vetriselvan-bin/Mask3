"""Sensitive-exposure classification of one SENSITIVE_DATA_ACCESS event (Phase 4C.6.1.0, evidence layer).

A SENSITIVE_DATA_ACCESS event says that at least one returned output was derived from a sensitive column. It does NOT
say whether sensitive information actually left the system: a column that was replaced by a full mask exposes nothing,
a partially masked or e-mail masked column still shows part of the value, and a raw (ALLOW) output shows all of it.
This module answers exactly that question, from the event's own validated metadata, with a CLOSED answer:

    RAW          at least one output exposed (part of) a sensitive value
    MASKED_ONLY  every sensitive output was FULL_MASKed: nothing of any value is exposed
    UNKNOWN      the evidence is missing, malformed or contradictory: it is never taken to mean "safe"

Rules (``classify_exposure``; the metadata keys are those validated by ``events._SCHEMAS``)::

    raw ALLOW output                                   -> RAW   (this also covers mixed raw / masked results)
    PARTIAL_MASK / EMAIL_MASK / any other strategy     -> RAW   (only FULL_MASK is proven to expose nothing)
    every sensitive output FULL_MASK                   -> MASKED_ONLY
    event written before the strategy counters existed -> RAW if it counted a raw output, else UNKNOWN
                                                          (``masked`` alone cannot prove a FULL_MASK)
    anything inconsistent                              -> UNKNOWN

A derived output is classified by the final transformation of the result: a derived output over a masked source was
escalated to FULL_MASK by the planner (MASKED_ONLY), a derived output over ALLOW sources was returned raw (RAW).

The classifier is PURE and total: it never raises, never logs, never touches a database and never returns or exposes
the metadata - the only thing that leaves this module is a member of :class:`SensitiveExposure`. The severity stored
with the event is used as a CROSS-CHECK only (a disagreement is UNKNOWN); it never decides the answer by itself.
"""

from __future__ import annotations

import json
from enum import Enum
from typing import Any

from app.services.policy.types import SENSITIVE_CLASSIFICATIONS

SENSITIVE_EVENT_TYPE = "SENSITIVE_DATA_ACCESS"
MAX_EVIDENCE_CHARS = 1024  # the metadata column's own CHECK limit; longer text is never parsed
MAX_COUNT = 10_000_000

# --- metadata keys (the single definition; ``events`` builds its schema from these) -------------------------------
KEY_TOTAL = "sensitive_column_count"
KEY_RAW = "raw_sensitive_column_count"
KEY_MASKED = "masked_sensitive_column_count"
KEY_CLASSES = "sensitive_classes"
KEY_FULL = "full_mask_sensitive_column_count"
KEY_PARTIAL = "partial_mask_sensitive_column_count"
KEY_EMAIL = "email_mask_sensitive_column_count"
KEY_OTHER = "other_mask_sensitive_column_count"  # masked by a strategy that is not proven to hide everything

LEGACY_KEYS = frozenset({KEY_TOTAL, KEY_RAW, KEY_MASKED, KEY_CLASSES})  # Phase 4C.1 events
STRATEGY_KEYS = frozenset({KEY_FULL, KEY_PARTIAL, KEY_EMAIL, KEY_OTHER})  # Phase 4C.6.1 events add these
COUNT_KEYS = (KEY_TOTAL, KEY_RAW, KEY_MASKED, KEY_FULL, KEY_PARTIAL, KEY_EMAIL, KEY_OTHER)


class SensitiveExposure(str, Enum):
    RAW = "RAW"
    MASKED_ONLY = "MASKED_ONLY"
    UNKNOWN = "UNKNOWN"


def exposes_data(metadata: dict[str, Any]) -> bool:
    """True when a SENSITIVE_DATA_ACCESS event's (validated) counters show that part of a sensitive value left the
    system: a raw output, or an output masked by anything other than FULL_MASK. Missing counters count as zero, which
    is why this is only ever used on counters that were already validated (the severity rule and the classifier)."""
    return (
        metadata.get(KEY_RAW, 0) > 0
        or metadata.get(KEY_PARTIAL, 0) > 0
        or metadata.get(KEY_EMAIL, 0) > 0
        or metadata.get(KEY_OTHER, 0) > 0
    )


def _is_count(value: Any, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= MAX_COUNT  # ``type is int``: bool and float are refused


def _valid_classes(value: Any) -> bool:
    return (
        type(value) is list
        and 1 <= len(value) <= len(SENSITIVE_CLASSIFICATIONS)
        and all(type(v) is str and v in SENSITIVE_CLASSIFICATIONS for v in value)
        and len(set(value)) == len(value)
    )


def classify_exposure(metadata_text: Any, severity: Any) -> SensitiveExposure:
    """The exposure of one stored SENSITIVE_DATA_ACCESS event. Total and pure: any problem is ``UNKNOWN``."""
    try:
        return _classify(metadata_text, severity)
    except Exception:  # noqa: BLE001 - a classifier that raised could hide an event; nothing may escape or be logged
        return SensitiveExposure.UNKNOWN


def _classify(metadata_text: Any, severity: Any) -> SensitiveExposure:
    unknown = SensitiveExposure.UNKNOWN
    if type(metadata_text) is not str or not 2 <= len(metadata_text) <= MAX_EVIDENCE_CHARS:
        return unknown
    meta = json.loads(metadata_text)
    if type(meta) is not dict:
        return unknown
    keys = set(meta)
    if any(type(k) is not str for k in keys) or keys not in (LEGACY_KEYS, LEGACY_KEYS | STRATEGY_KEYS):
        return unknown  # exactly the Phase 4C.1 shape or exactly the Phase 4C.6.1 shape: never a partial / extended one
    if not _valid_classes(meta[KEY_CLASSES]):
        return unknown
    if not _is_count(meta[KEY_TOTAL], 1) or not all(_is_count(meta[k]) for k in COUNT_KEYS if k in meta):
        return unknown
    total, raw, masked = meta[KEY_TOTAL], meta[KEY_RAW], meta[KEY_MASKED]
    if raw + masked != total:
        return unknown
    with_strategies = STRATEGY_KEYS <= keys
    if with_strategies and meta[KEY_FULL] + meta[KEY_PARTIAL] + meta[KEY_EMAIL] + meta[KEY_OTHER] != masked:
        return unknown
    # the stored severity must agree with the counters (a cross-check, never the source of the answer)
    if type(severity) is not str or severity != ("HIGH" if exposes_data(meta) else "LOW"):
        return unknown
    if exposes_data(meta):
        return SensitiveExposure.RAW
    # nothing was returned raw and no weaker mask was used: proven only when the strategy counters say FULL_MASK
    if with_strategies and meta[KEY_FULL] == masked and masked >= 1:
        return SensitiveExposure.MASKED_ONLY
    return unknown  # an event from before the strategy counters existed: "masked" cannot prove "FULL_MASK"


__all__ = [
    "COUNT_KEYS",
    "KEY_CLASSES",
    "KEY_EMAIL",
    "KEY_FULL",
    "KEY_MASKED",
    "KEY_OTHER",
    "KEY_PARTIAL",
    "KEY_RAW",
    "KEY_TOTAL",
    "LEGACY_KEYS",
    "SENSITIVE_EVENT_TYPE",
    "STRATEGY_KEYS",
    "SensitiveExposure",
    "classify_exposure",
    "exposes_data",
]
