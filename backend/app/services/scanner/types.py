"""Shared vocabulary of the PII scanner (Phase 3): detected types, classifications and result containers.

Nothing in here ever holds a sampled value: findings carry type labels, scores and aggregate, human-readable reasons.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum

DEFAULT_SAMPLE_SIZE = 100
MAX_SAMPLE_SIZE = 500  # hard cap, also enforced by a CHECK constraint in the metadata database
MAX_REASONS = 8
MAX_REASON_LENGTH = 240
NONE_TYPE = "NONE"


class DetectedType(str, Enum):
    # personal data
    PERSON_NAME = "PERSON_NAME"
    EMAIL = "EMAIL"
    MOBILE_NUMBER = "MOBILE_NUMBER"
    PHONE_NUMBER = "PHONE_NUMBER"
    AADHAAR = "AADHAAR"
    PAN = "PAN"
    SSN = "SSN"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    ADDRESS = "ADDRESS"
    PINCODE = "PINCODE"
    PASSPORT = "PASSPORT"
    # financially confidential data
    BANK_ACCOUNT_NUMBER = "BANK_ACCOUNT_NUMBER"
    IFSC = "IFSC"
    CARD_NUMBER = "CARD_NUMBER"
    CVV = "CVV"
    TRANSACTION_REFERENCE = "TRANSACTION_REFERENCE"
    BANK_BALANCE = "BANK_BALANCE"
    CREDIT_LIMIT = "CREDIT_LIMIT"
    INCOME = "INCOME"
    LOAN_AMOUNT = "LOAN_AMOUNT"
    FINANCIAL_INFORMATION = "FINANCIAL_INFORMATION"
    # candidates that need a human (free text / JSON documents that may embed personal data)
    FREE_TEXT = "FREE_TEXT"


class Classification(str, Enum):
    PII_HIGH = "PII_HIGH"
    FINANCIAL_CONFIDENTIAL = "FINANCIAL_CONFIDENTIAL"
    NON_SENSITIVE = "NON_SENSITIVE"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


class ConfidenceLevel(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


PII_TYPES = frozenset(
    {
        DetectedType.PERSON_NAME, DetectedType.EMAIL, DetectedType.MOBILE_NUMBER, DetectedType.PHONE_NUMBER,
        DetectedType.AADHAAR, DetectedType.PAN, DetectedType.SSN, DetectedType.DATE_OF_BIRTH,
        DetectedType.ADDRESS, DetectedType.PINCODE, DetectedType.PASSPORT,
    }
)
FINANCIAL_TYPES = frozenset(
    {
        DetectedType.BANK_ACCOUNT_NUMBER, DetectedType.IFSC, DetectedType.CARD_NUMBER, DetectedType.CVV,
        DetectedType.TRANSACTION_REFERENCE, DetectedType.BANK_BALANCE, DetectedType.CREDIT_LIMIT,
        DetectedType.INCOME, DetectedType.LOAN_AMOUNT, DetectedType.FINANCIAL_INFORMATION,
    }
)

# Which score range means which level. Below LOW_MIN a column is NON_SENSITIVE.
HIGH_MIN = 90
MEDIUM_MIN = 70
LOW_MIN = 40


MAX_SCORE = 99  # certainty is never claimed: a rule-based scanner cannot prove a column is sensitive


def to_score(p: float) -> int:
    """Map a combined evidence probability ``p`` to the integer 0-99 score.

    Rounds half UP and deterministically. (Python's ``round`` is banker's rounding, which would send 69.5 to 70 but
    68.5 to 68 and make the band edges depend on the parity of the neighbouring integer.) The small epsilon absorbs
    binary floating point noise such as ``0.29 * 100 == 28.999999999999996``. Every threshold comparison in the
    scanner uses this integer, never the raw probability.
    """
    return max(0, min(MAX_SCORE, math.floor(max(0.0, p) * 100 + 0.5 + 1e-9)))


def level_for(score: int) -> ConfidenceLevel:
    if score >= HIGH_MIN:
        return ConfidenceLevel.HIGH
    if score >= MEDIUM_MIN:
        return ConfidenceLevel.MEDIUM
    return ConfidenceLevel.LOW


def base_classification(detected: DetectedType) -> Classification:
    if detected in PII_TYPES:
        return Classification.PII_HIGH
    if detected in FINANCIAL_TYPES:
        return Classification.FINANCIAL_CONFIDENTIAL
    return Classification.REVIEW_REQUIRED


@dataclass(frozen=True)
class ColumnFinding:
    """The scanner's verdict for one column. ``reasons`` never contain a data value."""

    schema_name: str
    table_name: str
    column_name: str
    detected_type: str  # a DetectedType value or NONE_TYPE
    classification: Classification
    confidence_score: int
    confidence_level: ConfidenceLevel
    reasons: tuple[str, ...]

    @property
    def is_sensitive(self) -> bool:
        return self.classification is not Classification.NON_SENSITIVE


@dataclass
class ScanOutcome:
    findings: list[ColumnFinding] = field(default_factory=list)
    tables_scanned: int = 0
    columns_scanned: int = 0

    def counts(self) -> dict[str, int]:
        detected = [f for f in self.findings if f.is_sensitive]
        # "sensitive" = every column that is not NON_SENSITIVE (includes REVIEW_REQUIRED); high+medium+low == sensitive
        return {
            "tables_scanned": self.tables_scanned,
            "columns_scanned": self.columns_scanned,
            "sensitive_columns_found": len(detected),
            "high_confidence_count": sum(f.confidence_level is ConfidenceLevel.HIGH for f in detected),
            "medium_confidence_count": sum(f.confidence_level is ConfidenceLevel.MEDIUM for f in detected),
            "low_confidence_count": sum(f.confidence_level is ConfidenceLevel.LOW for f in detected),
            "review_required_count": sum(f.classification is Classification.REVIEW_REQUIRED for f in self.findings),
        }
