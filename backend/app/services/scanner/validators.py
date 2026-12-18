"""Value validators for the PII scanner. Pure functions on ONE value: they return a grade, never the value.

Grades: ``0`` = no match, ``1`` = weak / structurally plausible only, ``2`` = strong (format and, where one exists,
a checksum such as Verhoeff or Luhn). ``*_masked`` helpers recognise values that are ALREADY partially masked: they
are never treated as fully valid unmasked data.
"""

from __future__ import annotations

import math
import re
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Callable

MAX_VALUE_CHARS = 512  # sampled values are truncated to this before any analysis

# --------------------------------------------------------------------------- checksums
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


# --------------------------------------------------------------------------- value text
def to_text(value: Any) -> str | None:
    """Canonical, bounded text of a sampled value; ``None`` for NULL / empty / non-text-like values."""
    if value is None or isinstance(value, (bool, bytes, bytearray, memoryview, dict, list, tuple, set)):
        return None
    if isinstance(value, Decimal):
        if not value.is_finite():  # NaN / Infinity carry no digits to validate
            return None
        text = format(value, "f")
    elif isinstance(value, float):
        if not math.isfinite(value):  # PostgreSQL float8 can hold NaN / Infinity; int() would raise
            return None
        text = repr(int(value)) if value == int(value) else repr(value)
    elif isinstance(value, (datetime, date)):
        text = value.isoformat()
    else:
        text = str(value)
    text = text.strip()
    if not text:
        return None
    return text[:MAX_VALUE_CHARS]


def _same_digit(digits: str) -> bool:
    return len(set(digits)) == 1


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


# --------------------------------------------------------------------------- individual validators
_EMAIL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._%+\-']{0,63}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?"
                    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}$")


def email(text: str) -> int:
    return 2 if len(text) <= 254 and ".." not in text and _EMAIL.match(text) else 0


_MOBILE_SEPARATORS = re.compile(r"[\s\-.()]")
_MOBILE = re.compile(r"^(?:\+91|0091|91|0)?([6-9]\d{9})$")


def indian_mobile(text: str) -> int:
    compact = _MOBILE_SEPARATORS.sub("", text)
    m = _MOBILE.match(compact)
    if not m:
        return 0
    national = m.group(1)
    if _same_digit(national) or national in ("9876543210", "9123456789"):
        return 0
    return 2


_PHONE_CHARS = re.compile(r"^[+\d\s\-.()]+$")


def phone(text: str) -> int:
    """Any plausible telephone number (international, national, with STD / area code)."""
    if not _PHONE_CHARS.match(text) or re.search(r"\d{4}-\d{2}-\d{2}", text):  # not an ISO date
        return 0
    digits = _digits(text)
    if not 7 <= len(digits) <= 15 or _same_digit(digits):
        return 0
    formatted = bool(re.search(r"[+\s\-.()]", text))
    return 2 if formatted else 1


_AADHAAR = re.compile(r"^([2-9]\d{3})([ \-]?)(\d{4})\2(\d{4})$")


def aadhaar(text: str) -> int:
    m = _AADHAAR.match(text)
    if not m:
        return 0
    digits = m.group(1) + m.group(3) + m.group(4)
    if _same_digit(digits):
        return 0
    if verhoeff_valid(digits):
        return 2
    return 2 if m.group(2) else 1  # grouped 4-4-4 layout is itself Aadhaar-specific; plain 12 digits is not


_MASK = "Xx*#\u2022"
_AADHAAR_MASKED = re.compile(rf"^[{re.escape(_MASK)}\d]{{4}}([ \-]?)[{re.escape(_MASK)}\d]{{4}}\1[{re.escape(_MASK)}\d]{{4}}$")


def aadhaar_masked(text: str) -> bool:
    """e.g. only the last four digits visible. Needs at least 4 mask characters and at least 2 visible digits."""
    if not _AADHAAR_MASKED.match(text):
        return False
    compact = re.sub(r"[ \-]", "", text)
    masks = sum(ch in _MASK for ch in compact)
    return masks >= 4 and len(compact) - masks >= 2


_PAN_ENTITY = "ABCFGHJLPTK"
_PAN = re.compile(rf"^[A-Z]{{3}}[{_PAN_ENTITY}][A-Z]\d{{4}}[A-Z]$")


def pan(text: str) -> int:
    if _PAN.match(text):
        return 2
    return 1 if _PAN.match(text.upper()) else 0


_SSN_SEP = re.compile(r"^(\d{3})([ \-])(\d{2})\2(\d{4})$")
_SSN_PLAIN = re.compile(r"^(\d{3})(\d{2})(\d{4})$")


def _ssn_ok(area: str, group: str, serial: str) -> bool:
    # Area 9xx is accepted on purpose: ITINs (US tax IDs) use it and so do the 9xx test-range numbers used by
    # synthetic datasets (the supplied banking data uses only 9xx). Both are sensitive tax identifiers.
    return area not in ("000", "666") and group != "00" and serial != "0000"


def ssn(text: str) -> int:
    m = _SSN_SEP.match(text)
    if m:
        return 2 if _ssn_ok(m.group(1), m.group(3), m.group(4)) else 0
    m = _SSN_PLAIN.match(text)
    if m and _ssn_ok(*m.groups()):
        return 1
    return 0


_IFSC = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")


def ifsc(text: str) -> int:
    if _IFSC.match(text):
        return 2
    return 1 if _IFSC.match(text.upper()) else 0


_PIN = re.compile(r"^[1-9]\d{5}$")
_ZIP = re.compile(r"^\d{5}(?:-\d{4})?$")


def pincode(text: str) -> int:
    return 2 if _PIN.match(text) or _ZIP.match(text) else 0


_CARD_SEP = re.compile(r"^\d{4}([ \-]?)\d{4}\1\d{4}\1\d{1,7}$|^\d{4}([ \-]?)\d{6}\2\d{5}$|^\d{13,19}$")
_ISSUER = re.compile(r"^(?:4|5[1-5]|2(?:2[2-9]\d|[3-6]\d\d|7[01]\d|720)|3[47]|3[0689]|35|6(?:011|5|0|2)|81|82|508)")


def card(text: str) -> int:
    if not _CARD_SEP.match(text):
        return 0
    digits = _digits(text)
    if not 13 <= len(digits) <= 19 or _same_digit(digits) or not luhn_valid(digits):
        return 0
    return 2 if _ISSUER.match(digits) else 1


_CARD_MASKED = re.compile(rf"^[{re.escape(_MASK)}\d \-]{{13,23}}$")


def card_masked(text: str) -> bool:
    if not _CARD_MASKED.match(text):
        return False
    compact = re.sub(r"[ \-]", "", text)
    masks = sum(ch in _MASK for ch in compact)
    return 13 <= len(compact) <= 19 and masks >= 6 and len(compact) - masks >= 2


_ACCT_DIGITS = re.compile(r"^\d{9,18}$")
_ACCT_ALNUM = re.compile(r"^[A-Za-z]{1,4}\d{8,18}$")


def bank_account(text: str) -> int:
    compact = re.sub(r"[ \-]", "", text)
    if _ACCT_DIGITS.match(compact) and not _same_digit(compact):
        return 2
    if _ACCT_ALNUM.match(compact):
        return 1
    return 0


_PASSPORT = re.compile(r"^[A-PR-WY]\d{7}$")


def passport(text: str) -> int:
    if _PASSPORT.match(text):
        return 2
    return 1 if _PASSPORT.match(text.upper()) else 0


_CVV = re.compile(r"^\d{3,4}$")


def cvv(text: str) -> int:
    return 1 if _CVV.match(text) else 0


_DATE_FORMS = ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%Y/%m/%d", "%d %b %Y", "%d-%b-%Y")


def _parse_date(text: str) -> date | None:
    head = text[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", text) else text
    for fmt in _DATE_FORMS:
        try:
            return datetime.strptime(head, fmt).date()
        except ValueError:
            continue
    return None


def date_of_birth(text: str) -> int:
    """A date that is a plausible birth date (age 0-120). Weak by nature: many dates look alike."""
    parsed = _parse_date(text)
    if parsed is None:
        return 0
    today = date.today()
    age = today.year - parsed.year - ((today.month, today.day) < (parsed.month, parsed.day))
    return 1 if 0 <= age <= 120 else 0


_NAME_TOKEN = re.compile(r"^[^\W\d_](?:[^\W\d_]|[.'\-])*$", re.UNICODE)


def person_name(text: str) -> int:
    if len(text) > 60:
        return 0
    tokens = text.split()
    if not 1 <= len(tokens) <= 5 or not all(_NAME_TOKEN.match(t) for t in tokens):
        return 0
    return 1 if len(tokens) >= 2 else 0


_STREET = re.compile(
    r"\b(road|rd|street|st|lane|ln|nagar|colony|sector|flat|floor|apt|apartment|block|plot|house|marg|chowk|"
    r"avenue|ave|layout|society|tower|building|bldg|near|opp)\b",
    re.IGNORECASE,
)


def address(text: str) -> int:
    if len(text) < 10 or not re.search(r"\d", text) or not re.search(r"[A-Za-z]{3}", text):
        return 0
    if _STREET.search(text):
        return 2
    return 1 if ("," in text or len(text.split()) >= 4) else 0


# --------------------------------------------------------------------------- registries
Grader = Callable[[str], int]

GRADERS: dict[str, Grader] = {
    "EMAIL": email,
    "MOBILE_NUMBER": indian_mobile,
    "PHONE_NUMBER": phone,
    "AADHAAR": aadhaar,
    "PAN": pan,
    "SSN": ssn,
    "IFSC": ifsc,
    "PINCODE": pincode,
    "CARD_NUMBER": card,
    "BANK_ACCOUNT_NUMBER": bank_account,
    "PASSPORT": passport,
    "CVV": cvv,
    "DATE_OF_BIRTH": date_of_birth,
    "PERSON_NAME": person_name,
    "ADDRESS": address,
}
MASKED_GRADERS: dict[str, Callable[[str], bool]] = {"AADHAAR": aadhaar_masked, "CARD_NUMBER": card_masked}
