"""Pattern analysis of free-text and JSON columns.

This is deliberately NOT semantic PII extraction (no names, no addresses, no NLP). It only looks for rigid,
checksum- or format-backed identifiers inside text and returns AGGREGATE COUNTS: how many sampled rows contain at
least one match per type. The matched text, its position and the surrounding text are never stored, returned or
logged - a match is reduced to a boolean immediately.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable

from app.services.scanner import validators as v
from app.services.scanner.name_rules import best_rule_per_type
from app.services.scanner.types import DetectedType

MAX_TEXT_CHARS = 2000  # per sampled value
MAX_JSON_CHARS = 20_000
MAX_JSON_LEAVES = 200
MAX_JSON_DEPTH = 6

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}")
_MOBILE = re.compile(r"(?<![\d+])(?:\+?91[\s\-]?)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)")
_PAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHJLPTK][A-Z]\d{4}[A-Z](?![A-Za-z0-9])")
_AADHAAR = re.compile(r"(?<!\d)[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}(?!\d)")
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
_IFSC = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])")

EMBEDDED_TYPES: tuple[DetectedType, ...] = (
    DetectedType.EMAIL, DetectedType.MOBILE_NUMBER, DetectedType.PAN, DetectedType.AADHAAR, DetectedType.SSN,
    DetectedType.CARD_NUMBER, DetectedType.IFSC,
)


def _has_aadhaar(text: str) -> bool:
    for m in _AADHAAR.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if len(set(digits)) > 1 and v.verhoeff_valid(digits):  # unverified 12-digit numbers (RRNs...) are not counted
            return True
    return False


def _has_card(text: str) -> bool:
    return any(v.card(m.group(0)) == 2 for m in _CARD.finditer(text))


def _has_ssn(text: str) -> bool:
    return any(v.ssn(m.group(0)) == 2 for m in _SSN.finditer(text))


def _has_mobile(text: str) -> bool:
    return any(v.indian_mobile(m.group(0)) == 2 for m in _MOBILE.finditer(text))


def types_in_text(text: str) -> set[DetectedType]:
    """Which identifier types occur in ``text``. Only type labels leave this function."""
    found: set[DetectedType] = set()
    text = text[:MAX_TEXT_CHARS]
    if "@" in text and _EMAIL.search(text):
        found.add(DetectedType.EMAIL)
    if _PAN.search(text):
        found.add(DetectedType.PAN)
    if _has_ssn(text):
        found.add(DetectedType.SSN)
    if _IFSC.search(text):
        found.add(DetectedType.IFSC)
    if _has_card(text):
        found.add(DetectedType.CARD_NUMBER)
    elif _has_aadhaar(text):  # a card number would also look like grouped digits: do not count it twice
        found.add(DetectedType.AADHAAR)
    if _has_mobile(text):
        found.add(DetectedType.MOBILE_NUMBER)
    return found


def count_embedded(texts: Iterable[str]) -> dict[DetectedType, int]:
    """Rows (not matches) containing each identifier type."""
    counts: dict[DetectedType, int] = {}
    for text in texts:
        for kind in types_in_text(text):
            counts[kind] = counts.get(kind, 0) + 1
    return counts


# --------------------------------------------------------------------------- JSON documents
def parse_json_value(value: Any) -> Any | None:
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = bytes(value).decode("utf-8", errors="ignore")
    if isinstance(value, str):
        text = value.strip()
        if not text or len(text) > MAX_JSON_CHARS or text[0] not in "{[":
            return None
        try:
            return json.loads(text)
        except ValueError:
            return None
    return None


def json_leaves(document: Any) -> tuple[list[str], set[DetectedType]]:
    """String leaves (bounded) and the identifier TYPES that the key names suggest.

    Key names are structure, but they can be arbitrary: they are only reduced to type labels, never returned.
    """
    leaves: list[str] = []
    key_types: set[DetectedType] = set()

    def walk(node: Any, depth: int) -> None:
        if depth > MAX_JSON_DEPTH or len(leaves) >= MAX_JSON_LEAVES:
            return
        if isinstance(node, dict):
            for key, child in node.items():
                if isinstance(key, str):
                    key_types.update(
                        t for t, rule in best_rule_per_type(key).items()
                        if rule.strength >= 0.8 and t in set(EMBEDDED_TYPES) | {DetectedType.PERSON_NAME}
                    )
                walk(child, depth + 1)
        elif isinstance(node, list):
            for child in node[:MAX_JSON_LEAVES]:
                walk(child, depth + 1)
        elif isinstance(node, str):
            leaves.append(node[:MAX_TEXT_CHARS])
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            leaves.append(str(node))

    walk(document, 0)
    return leaves, key_types


__all__ = ["EMBEDDED_TYPES", "count_embedded", "json_leaves", "parse_json_value", "types_in_text"]
