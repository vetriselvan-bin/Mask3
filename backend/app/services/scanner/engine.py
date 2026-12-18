"""The PII detection engine (Phase 3): turns a schema plus a bounded sample into per-column findings.

Evidence model (documented in docs/PHASE_3_PII_SCANNER_REPORT.md):

* Every column is scored per candidate type from INDEPENDENT evidence sources:
  1. the column NAME (anchored rules; strength 0.5-0.92),
  2. sampled VALUES (format validators / checksums, scaled by the share of matching values and by how many
     non-empty values were seen),
  3. a FOREIGN KEY to an already classified column (second pass; identifier types only).
  The declared DATA TYPE is a gate / penalty, never positive evidence: type alone is never sufficient.
* Sources are combined with a noisy-OR: ``p = 1 - prod(1 - e_i)``. A single source yields exactly its own strength;
  two or more sources yield MORE than the strongest of them (never more than 1), and nothing is ever added twice
  (one value validation per type, one name rule per type). The independence assumption is a simplification (name
  and values are correlated), so ``p`` is a heuristic confidence, not a calibrated probability.
* The score is ``to_score(p)`` (half-up, 0-99); all thresholds compare that integer.
* The best candidate wins (ties: highest score, then the type name that sorts last, so results are deterministic).
  Score >= 90 HIGH, 70-89 MEDIUM, 40-69 LOW, < 40 NON_SENSITIVE. Classification precedence is documented on
  ``_classify``; mandatory-review rules always win over a high score.

Sampled values stay inside this module's local variables: findings contain labels, scores and aggregate
percentages only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from app.schemas.database import ColumnSchema, NormalizedType, TableSchema
from app.services.database.base import DatabaseConnector
from app.services.database.errors import InvalidSampleRequestError
from app.services.scanner import freetext
from app.services.scanner import validators as v
from app.services.scanner.name_rules import (
    COMPATIBLE_TYPES,
    NAME_REQUIRED_FOR_VALUES,
    ORG_SENSITIVE_TYPES,
    SUPPRESSED_VALUE_TYPES,
    TYPE_MISMATCH_FACTOR,
    best_rule_per_type,
    has_org_context,
    is_free_text_name,
    is_identifier_lookalike_name,
)
from app.services.scanner.types import (
    LOW_MIN,
    MAX_REASON_LENGTH,
    MAX_REASONS,
    MAX_SAMPLE_SIZE,
    MEDIUM_MIN,
    NONE_TYPE,
    Classification,
    ColumnFinding,
    DetectedType as D,
    ScanOutcome,
    base_classification,
    level_for,
    to_score,
)

logger = logging.getLogger("maskx.scanner")

MAX_TABLES_PER_SCAN = 500

# How much a fully matching sample proves, per type (before sample-size and match-share scaling).
VALUE_STRENGTH: dict[D, float] = {
    D.EMAIL: 0.92, D.PAN: 0.93, D.AADHAAR: 0.92, D.CARD_NUMBER: 0.9, D.IFSC: 0.85, D.SSN: 0.8,
    D.MOBILE_NUMBER: 0.65, D.PHONE_NUMBER: 0.4, D.BANK_ACCOUNT_NUMBER: 0.4, D.PINCODE: 0.35, D.ADDRESS: 0.4,
    D.PERSON_NAME: 0.35, D.DATE_OF_BIRTH: 0.3, D.PASSPORT: 0.4, D.CVV: 0.1,
}
WEAK_GRADE_WEIGHT = 0.6  # a value that only passes the weak / plain-format check
MASKED_WEIGHT = 0.5  # a value that is already partially masked
MIN_SUPPORT = 0.5  # share of non-empty values that must match before sample evidence counts at all
CONTRADICTION_MIN_SAMPLES = 3  # fewer non-empty values than this prove nothing either way
CONTRADICTION_SUPPORT = 0.2  # a name is "contradicted" when fewer than 20 % of the values fit its type at all
CONTRADICTION_FACTOR = 0.6  # name-evidence multiplier for a contradiction seen in a full-size (>= 20 value) sample
CHECKED_FOR_CONTRADICTION = frozenset(
    {D.EMAIL, D.MOBILE_NUMBER, D.PHONE_NUMBER, D.AADHAAR, D.PAN, D.SSN, D.IFSC, D.PINCODE, D.CARD_NUMBER,
     D.PASSPORT, D.BANK_ACCOUNT_NUMBER}
)
FK_PROPAGATING_TYPES = frozenset(
    {D.BANK_ACCOUNT_NUMBER, D.CARD_NUMBER, D.AADHAAR, D.PAN, D.SSN, D.PASSPORT}
)
FK_EVIDENCE = 0.6
FREE_TEXT_NAME_EVIDENCE = 0.5
FREE_TEXT_SHAPE_EVIDENCE = 0.45
JSON_EVIDENCE = 0.4

VALIDATION_LABEL: dict[D, str] = {
    D.EMAIL: "e-mail address format", D.MOBILE_NUMBER: "Indian mobile number (all common formats)",
    D.PHONE_NUMBER: "telephone number", D.AADHAAR: "Aadhaar structure (12 digits, Verhoeff checksum or grouped layout)",
    D.PAN: "PAN structure (5 letters, 4 digits, 1 letter, valid holder-type letter)",
    D.SSN: "US SSN structure (area/group/serial rules)", D.IFSC: "IFSC structure (4 letters, 0, 6 alphanumerics)",
    D.PINCODE: "6-digit PIN / US ZIP", D.CARD_NUMBER: "payment card (length, Luhn checksum, issuer prefix)",
    D.BANK_ACCOUNT_NUMBER: "bank account number shape (9-18 digits)", D.PASSPORT: "passport number shape",
    D.CVV: "3-4 digit code", D.DATE_OF_BIRTH: "plausible date of birth (age 0-120)",
    D.PERSON_NAME: "person-name shape (2-5 alphabetic words)", D.ADDRESS: "postal address shape",
}
_TYPES_WITH_VALUES = tuple(v.GRADERS)


def sample_factor(n: int) -> float:
    """Confidence in a sample by the number of NON-EMPTY values it contains."""
    if n >= 20:
        return 1.0
    if n >= 10:
        return 0.95
    if n >= 5:
        return 0.85
    if n >= 3:
        return 0.7
    if n == 2:
        return 0.55
    return 0.4 if n == 1 else 0.0


def contradiction_factor(n: int) -> float:
    """Name-evidence multiplier when ``n`` non-empty values contradict the column name.

    The reduction (``1 - CONTRADICTION_FACTOR``) is scaled by how much the sample can be trusted, exactly like value
    evidence: >= 20 values multiply the name evidence by 0.6, 10-19 by 0.62, 5-9 by 0.66, 3-4 by 0.72. A handful of
    odd values therefore weakens a name a little instead of either nothing (hard cliff) or as much as a large sample.
    """
    return 1.0 - (1.0 - CONTRADICTION_FACTOR) * sample_factor(n)


def _pct(part: int, whole: int) -> int:
    return round(100 * part / whole) if whole else 0


def _strength_word(strength: float) -> str:
    return "strong" if strength >= 0.85 else "moderate" if strength >= 0.65 else "weak"


def _noisy_or(*evidence: float) -> float:
    p = 1.0
    for e in evidence:
        p *= 1.0 - max(0.0, min(1.0, e))
    return 1.0 - p


@dataclass
class _Candidate:
    detected: D
    p: float
    reasons: list[str]
    unmasked_support: float = 0.0
    masked_share: float = 0.0
    fk_eligible: bool = False


def _grade_counts(texts: Sequence[str], detected: D) -> tuple[int, int, int]:
    grader = v.GRADERS[detected]
    masked_fn = v.MASKED_GRADERS.get(detected.value)
    strong = weak = masked = 0
    for t in texts:
        g = grader(t)
        if g == 2:
            strong += 1
        elif g == 1:
            weak += 1
        elif masked_fn is not None and masked_fn(t):
            masked += 1
    return strong, weak, masked


def _evaluate_type(
    detected: D, col: ColumnSchema, texts: Sequence[str], rules: dict, suppressed_out: list[D]
) -> _Candidate | None:
    rule = rules.get(detected)
    ntype = col.normalized_type
    compat = COMPATIBLE_TYPES.get(detected, frozenset())
    reasons: list[str] = []

    # ---- name evidence
    name_e = 0.0
    if rule is not None:
        name_e = rule.strength
        reasons.append(f"Column name '{col.name}' matches the {rule.label} naming pattern ({_strength_word(rule.strength)} name match).")
        if ntype in compat:
            reasons.append(f"Declared type {col.original_type} is compatible with {rule.label} (type alone is not evidence).")
        else:
            name_e *= TYPE_MISMATCH_FACTOR
            reasons.append(f"Declared type {col.original_type} is unusual for {rule.label}; name evidence was halved.")

    # ---- value evidence
    value_e = 0.0
    unmasked_support = masked_share = 0.0
    n = len(texts)
    grader_exists = detected.value in v.GRADERS
    if grader_exists and n and ntype in compat:
        strong, weak, masked = _grade_counts(texts, detected)
        r_strong, r_weak, r_masked = strong / n, weak / n, masked / n
        support = min(1.0, r_strong + WEAK_GRADE_WEIGHT * r_weak + MASKED_WEIGHT * r_masked)
        unmasked_support, masked_share = r_strong + r_weak, r_masked
        suppressed = detected in SUPPRESSED_VALUE_TYPES and rule is None and is_identifier_lookalike_name(col.name)
        if support >= MIN_SUPPORT and not suppressed:
            value_e = VALUE_STRENGTH[detected] * sample_factor(n) * support
            if detected in NAME_REQUIRED_FOR_VALUES and rule is None:
                value_e *= 0.35
                reasons.append("Digit patterns alone are not enough for an account number; no naming evidence found.")
            label = VALIDATION_LABEL[detected]
            reasons.append(f"{_pct(strong + weak, n)}% of {n} sampled non-empty values pass {label} validation"
                           + (f" ({_pct(strong, n)}% pass the strict check)." if weak and strong else "."))
            if masked:
                reasons.append(f"{_pct(masked, n)}% of sampled values are already partially masked "
                               "(only some digits visible); they are not counted as complete values.")
        elif suppressed and support >= MIN_SUPPORT:
            suppressed_out.append(detected)
        elif (
            rule is not None and detected in CHECKED_FOR_CONTRADICTION and n >= CONTRADICTION_MIN_SAMPLES
            and r_strong + r_weak + r_masked < CONTRADICTION_SUPPORT
        ):
            name_e *= contradiction_factor(n)
            reasons.append(f"Column name suggests {rule.label} but only {_pct(strong + weak + masked, n)}% of "
                           f"{n} sampled values match the expected format; name evidence was reduced.")

    if name_e <= 0 and value_e <= 0:
        return None
    p = _noisy_or(name_e, value_e)
    return _Candidate(detected, p, reasons, unmasked_support, masked_share,
                      fk_eligible=detected in FK_PROPAGATING_TYPES)


def _free_text_candidate(col: ColumnSchema, raw_values: Sequence[Any], texts: Sequence[str]) -> _Candidate | None:
    ntype = col.normalized_type
    reasons: list[str] = []
    name_hit = is_free_text_name(col.name)
    if ntype is NormalizedType.JSON:
        documents = [d for d in (freetext.parse_json_value(x) for x in raw_values) if d is not None]
        leaves: list[str] = []
        key_types: set[D] = set()
        for doc in documents:
            doc_leaves, doc_keys = freetext.json_leaves(doc)
            leaves.extend(doc_leaves)
            key_types |= doc_keys
        embedded = freetext.count_embedded(leaves)
        n_docs = len(documents)
        evidence = [JSON_EVIDENCE]
        reasons.append(f"Semi-structured JSON column ({col.original_type}); {n_docs} sampled document(s) analysed for "
                       "identifier patterns (counts only, no values or keys returned).")
        if key_types:
            evidence.append(0.55)
            reasons.append("Field names inside the documents suggest: "
                           + ", ".join(sorted(t.value for t in key_types)) + " (type labels only).")
        total = max(n_docs, 1)
    elif ntype in (NormalizedType.TEXT, NormalizedType.UNKNOWN):
        shape = bool(texts) and len(texts) >= 5 and sum(len(t.split()) for t in texts) / len(texts) >= 6
        if not name_hit and not shape:
            return None
        evidence = []
        if name_hit:
            evidence.append(FREE_TEXT_NAME_EVIDENCE)
            reasons.append(f"Column name '{col.name}' matches a free-text naming pattern (notes / remarks / narration ...).")
        if shape:
            evidence.append(FREE_TEXT_SHAPE_EVIDENCE)
            reasons.append("Sampled values are long, multi-word text rather than short coded values.")
        embedded = freetext.count_embedded(texts)
        total = max(len(texts), 1)
    else:
        return None

    if embedded:
        rows_with = max(embedded.values())
        evidence.append(min(0.75, 0.45 + 0.6 * rows_with / total))
        parts = ", ".join(f"{t.value}: {c} row(s)" for t, c in sorted(embedded.items(), key=lambda kv: kv[0].value))
        reasons.append(f"Pattern analysis found embedded identifiers in the sample ({parts}). Counts only; "
                       "this is not full semantic PII extraction.")
    else:
        reasons.append("No rigid identifier pattern (e-mail, mobile, PAN, Aadhaar, SSN, card, IFSC) was found in the "
                       "sample; names and addresses cannot be detected in free text by this scanner.")
    return _Candidate(D.FREE_TEXT, _noisy_or(*evidence), reasons)


def analyze_column(
    table: TableSchema, col: ColumnSchema, values: Sequence[Any], *, org_context: bool | None = None
) -> tuple[ColumnFinding, float]:
    """Verdict for one column. Returns the finding and the best candidate probability (for the FK pass)."""
    ntype = col.normalized_type
    n_rows = len(values)
    if ntype in (NormalizedType.BINARY, NormalizedType.BOOLEAN):
        return _finding(table, col, NONE_TYPE, Classification.NON_SENSITIVE, 0.0,
                        [f"{ntype.value.title()} columns are not analysed by the PII scanner."]), 0.0

    texts: list[str] = []
    if ntype is not NormalizedType.JSON:
        texts = [t for t in (v.to_text(x) for x in values) if t]

    rules = best_rule_per_type(col.name)
    candidates: list[_Candidate] = []
    suppressed: list[D] = []
    if ntype is not NormalizedType.JSON:
        names = set(rules) | set(D(k) for k in _TYPES_WITH_VALUES)
        for detected in sorted(names, key=lambda d: d.value):
            if detected is D.FREE_TEXT:
                continue
            cand = _evaluate_type(detected, col, texts, rules, suppressed)
            if cand is not None:
                candidates.append(cand)

    best = max(candidates, key=lambda c: (to_score(c.p), c.detected.value)) if candidates else None
    best_score = to_score(best.p) if best else 0

    free = _free_text_candidate(col, values, texts) if (best is None or best_score < MEDIUM_MIN) else None
    if free is not None and (best is None or free.p > best.p or best_score < LOW_MIN):
        if to_score(free.p) >= LOW_MIN:
            best = free
            best_score = to_score(free.p)

    if best is None or best_score < LOW_MIN:
        reasons = ["No naming rule, value pattern or key relationship provided sufficient evidence of sensitive data."]
        return _finding(table, col, NONE_TYPE, Classification.NON_SENSITIVE, best.p if best else 0.0, reasons), (
            best.p if best else 0.0
        )

    extra = _sample_notes(n_rows, len(texts), ntype)
    if suppressed and best.detected is not D.FREE_TEXT:
        labels = ", ".join(sorted(t.value for t in suppressed))
        extra.append(f"Column name marks a system identifier / reference: digit-shaped values were deliberately not promoted to {labels}.")
    classification, class_reasons = _classify(table, col, best, best_score, org_context)
    return _finding(table, col, best.detected.value, classification, best.p, best.reasons + class_reasons + extra), best.p


def _sample_notes(n_rows: int, n_nonempty: int, ntype: NormalizedType) -> list[str]:
    if ntype is NormalizedType.JSON:
        return []
    if n_rows == 0:
        return ["The table is empty: the decision rests on the column name and declared type only."]
    notes = []
    if n_nonempty == 0:
        notes.append(f"All {n_rows} sampled values are empty: the decision rests on the column name only.")
    else:
        if _pct(n_rows - n_nonempty, n_rows) >= 30:
            notes.append(f"{_pct(n_rows - n_nonempty, n_rows)}% of the {n_rows} sampled rows are empty for this column.")
        if n_nonempty < 5:
            notes.append(f"Only {n_nonempty} non-empty sampled value(s): sample evidence was down-weighted.")
    return notes


def _classify(
    table: TableSchema, col: ColumnSchema, best: _Candidate, score: int, org_context: bool | None
) -> tuple[Classification, list[str]]:
    """Classification of a column whose best candidate scored >= 40 (below that it is NON_SENSITIVE, decided earlier).

    Precedence, first match wins - a confirmed class (PII_HIGH / FINANCIAL_CONFIDENTIAL) is the LAST resort:
      1. free text / JSON                      -> REVIEW_REQUIRED (whatever the score)
      2. score 40-69                           -> REVIEW_REQUIRED
      3. organisation reference data           -> REVIEW_REQUIRED (whatever the score)
      4. Aadhaar / card values nearly all masked -> REVIEW_REQUIRED (whatever the score)
      5. otherwise the type decides            -> PII_HIGH or FINANCIAL_CONFIDENTIAL
    The foreign-key pass can only turn NON_SENSITIVE into REVIEW_REQUIRED, never into a confirmed class.
    """
    detected = best.detected
    if detected is D.FREE_TEXT:
        return Classification.REVIEW_REQUIRED, ["Free-text / JSON columns always need a human review."]
    if score < MEDIUM_MIN:
        return Classification.REVIEW_REQUIRED, ["Evidence is ambiguous (confidence below 70): review required."]
    org = has_org_context(table.table_name, col.name) if org_context is None else org_context
    if org and detected in ORG_SENSITIVE_TYPES:
        return Classification.REVIEW_REQUIRED, [
            f"Table '{table.table_name}' / column '{col.name}' looks like organisational reference data "
            "(a branch or business, not an individual): review required."
        ]
    if detected in (D.AADHAAR, D.CARD_NUMBER) and best.unmasked_support < 0.1 and best.masked_share >= 0.5:
        return Classification.REVIEW_REQUIRED, [
            "Nearly all sampled values are already partially masked; no complete unmasked values were seen."
        ]
    return base_classification(detected), []


def _finding(
    table: TableSchema, col: ColumnSchema, detected: str, classification: Classification, p: float, reasons: list[str]
) -> ColumnFinding:
    score = to_score(p)
    clipped = tuple(r[:MAX_REASON_LENGTH] for r in reasons[:MAX_REASONS])
    return ColumnFinding(
        schema_name=table.schema_name, table_name=table.table_name, column_name=col.name, detected_type=detected,
        classification=classification, confidence_score=score, confidence_level=level_for(score), reasons=clipped,
    )


# --------------------------------------------------------------------------- foreign-key propagation
def _apply_fk_propagation(
    tables: Sequence[TableSchema], findings: dict[tuple[str, str, str], ColumnFinding], probs: dict[tuple[str, str, str], float]
) -> None:
    for table in tables:
        for col in table.columns:
            key = (table.schema_name, table.table_name, col.name)
            current = findings[key]
            if current.classification is not Classification.NON_SENSITIVE:
                continue
            for fk in col.foreign_keys:
                if len(fk.referred_columns) != 1:
                    continue
                ref_key = (fk.referred_schema or table.schema_name, fk.referred_table, fk.referred_columns[0])
                ref = findings.get(ref_key)
                if ref is None or ref.confidence_score < MEDIUM_MIN or ref.detected_type == NONE_TYPE:
                    continue
                if D(ref.detected_type) not in FK_PROPAGATING_TYPES:
                    continue
                p = _noisy_or(probs.get(key, 0.0), FK_EVIDENCE)
                score = to_score(p)
                if score < LOW_MIN:
                    continue
                reasons = [
                    f"Foreign key references {fk.referred_table}.{fk.referred_columns[0]}, which is classified as "
                    f"{ref.detected_type}.",
                    "Evidence from a key relationship alone is ambiguous: review required.",
                ]
                findings[key] = _finding(table, col, ref.detected_type, Classification.REVIEW_REQUIRED, p, reasons)
                break


# --------------------------------------------------------------------------- whole-schema scan
ProgressCallback = Callable[[int, int], None]


def scan_schema(
    connector: DatabaseConnector,
    schema_name: str,
    sample_size: int,
    progress: ProgressCallback | None = None,
) -> ScanOutcome:
    if isinstance(sample_size, bool) or not isinstance(sample_size, int) or not 1 <= sample_size <= MAX_SAMPLE_SIZE:
        raise InvalidSampleRequestError(f"Sample size must be an integer between 1 and {MAX_SAMPLE_SIZE}.")
    tables = connector.get_all_schemas(schema_name)
    if len(tables) > MAX_TABLES_PER_SCAN:
        raise InvalidSampleRequestError(f"A scan covers at most {MAX_TABLES_PER_SCAN} tables.")

    findings: dict[tuple[str, str, str], ColumnFinding] = {}
    probs: dict[tuple[str, str, str], float] = {}
    outcome = ScanOutcome()
    for table in tables:
        sampled = [c.name for c in table.columns if c.normalized_type is not NormalizedType.BINARY]
        rows: list[dict[str, Any]] = []
        if sampled:
            batch = connector.sample_rows(
                table.table_name, columns=sampled, limit=sample_size, schema=schema_name, normalize=False
            )
            rows = batch.rows[:sample_size]  # defensive: never analyse more than requested
        for col in table.columns:
            finding, p = analyze_column(table, col, [r.get(col.name) for r in rows])
            key = (table.schema_name, table.table_name, col.name)
            findings[key], probs[key] = finding, p
        outcome.tables_scanned += 1
        outcome.columns_scanned += len(table.columns)
        rows = []  # drop sampled values as soon as the table is done
        logger.info("Scanned %s.%s: %d column(s)", table.schema_name, table.table_name, len(table.columns))
        if progress is not None:
            progress(outcome.tables_scanned, outcome.columns_scanned)

    _apply_fk_propagation(tables, findings, probs)
    outcome.findings = [
        findings[(t.schema_name, t.table_name, c.name)] for t in tables for c in t.columns
    ]
    return outcome
