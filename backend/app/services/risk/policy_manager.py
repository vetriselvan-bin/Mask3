"""Administrator-managed risk scoring policies (Phase 4C.5): validate, version, activate, preview, audit.

What this layer does
--------------------
* Stores policy VERSIONS in ``risk_policies``: DRAFT (editable) -> ACTIVE (frozen) -> ARCHIVED (frozen). Exactly one is
  ACTIVE; the scoring engine (``RiskAssessmentService`` via ``DbRiskPolicyProvider``) and therefore the Phase 4C.3
  adaptive enforcement read that row for every FUTURE assessment. Activating a version never rewrites a stored risk
  event, an audit record or an earlier policy: it only changes which version the next assessment uses.
* Validation is done HERE, on the server, before every save and again before every activation. The frontend is never
  the source of truth (it only renders what this layer returns).
* ``preview`` is a pure calculation on a stored policy: it uses the same rules as the engine (``total_score``,
  ``RiskScoringPolicy.level_for``), writes nothing (no risk event, no audit row, no policy change) and executes no SQL
  against any banking database.
* Every version carries a ``scoring_semantics`` (1 legacy, 2 raw exposure; Phase 4C.6.1.3). It is chosen when a draft is
  created, copied unchanged by a clone and never edited afterwards, so no stored version is ever converted.
* **Authorisation is not done here.** The Admin-only API decides who may call these methods and passes the authenticated
  user name as ``actor``.

Transactions and concurrency
----------------------------
Each write runs in one transaction that takes SQLite's write lock first (``BEGIN IMMEDIATE``): load -> validate ->
compare-and-swap UPDATE (``WHERE id = :id AND revision = :expected AND status = 'DRAFT'``) -> append the lifecycle history
-> COMMIT. A stale ``expected_revision`` is a 409 conflict (nothing is written), never a silent overwrite. An activation
archives the previous ACTIVE row and activates the new one in the SAME transaction, so there is never a moment with two
(or, after a successful activation, zero) ACTIVE policies; the database additionally enforces "at most one ACTIVE" with a
partial unique index and forbids changing or deleting a non-DRAFT row with triggers.
"""

from __future__ import annotations

import json
import logging
import re
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping, Sequence

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.errors import MaskxError
from app.models.meta import RISK_POLICY_ACTIONS, RISK_POLICY_STATUSES, RiskPolicy, RiskPolicyHistory, utcnow
from app.services.policy.store import begin_write
from app.services.risk.policy_errors import (
    RiskPolicyConflictError,
    RiskPolicyLimitError,
    RiskPolicyNotEditableError,
    RiskPolicyNotFoundError,
    RiskPolicyStoreError,
    RiskPolicyUnchangedError,
    RiskPolicyValidationError,
)
from app.services.risk.policy_provider import scoring_policy_from_values
from app.services.risk.scoring import total_score
from app.services.risk.scoring_policy import (
    BASELINE_SIGNALS,
    MAX_SCORE,
    SCORING_SEMANTICS,
    SCORING_SEMANTICS_LEGACY,
    SCORING_SEMANTICS_RAW_EXPOSURE,
    RiskSignal,
)

logger = logging.getLogger("maskx.risk_policy")

SIGNAL_ORDER: tuple[str, ...] = tuple(s.value for s in RiskSignal)
MAX_WEIGHT = MAX_SCORE
MAX_POLICIES = 500
DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
MAX_PAGE = 100_000
MAX_POLICY_ID = 2**31 - 1
MAX_ACTOR_LENGTH = 64
MIN_REASON_LENGTH = 5
MAX_REASON_LENGTH = 300
MAX_NAME_LENGTH = 120
MAX_DESCRIPTION_LENGTH = 500
_VERSION_NUMBER = re.compile(r"^risk-policy-v([0-9]+)$")

# Backend-owned catalogue of the signals an administrator can weigh (the frontend renders this, never invents names).
SIGNAL_DESCRIPTIONS: dict[str, str] = {
    "BULK_DATA_REQUEST": "A query returned an unusually large number of rows (counted once per scoring window).",
    "SENSITIVE_DATA_ACCESS": "A query read columns classified as sensitive (counted once per scoring window).",
    "REPEATED_QUERY_DENIED": "At least 3 different queries were refused within 60 minutes (counted once per window).",
    "UNUSUAL_ACCESS_PATTERN": "Access that deviates from the user's usual pattern. Baseline detection is not "
    "available yet, so this signal is NOT EVALUATED today.",
    "UNUSUAL_ACCESS_TIME": "Access at an unusual time of day. Baseline detection is not available yet, so this "
    "signal is NOT EVALUATED today.",
}

# Backend-owned catalogue of the scoring semantics (Phase 4C.6.1.3). A version's semantics is chosen explicitly when it
# is created, copied unchanged by a clone and never changed afterwards (not even while it is a DRAFT), so every history
# entry of a version was recorded under the semantics shown for it.
SEMANTICS_LABELS: dict[int, str] = {
    SCORING_SEMANTICS_LEGACY: "1 - legacy",
    SCORING_SEMANTICS_RAW_EXPOSURE: "2 - raw exposure",
}
SEMANTICS_DESCRIPTIONS: dict[int, str] = {
    SCORING_SEMANTICS_LEGACY: "Any sensitive access scores the SENSITIVE_DATA_ACCESS weight, whatever masking was "
    "applied. This is how every policy created before scoring semantics existed behaves.",
    SCORING_SEMANTICS_RAW_EXPOSURE: "SENSITIVE_DATA_ACCESS scores only when sensitive values were returned raw or "
    "under any mask other than FULL_MASK (partial and email masks, mixed output and derived values all count as raw). "
    "Fully masked output (FULL_MASK) adds nothing, and access whose masking evidence is unavailable is NOT EVALUATED "
    "(0 points, never assumed safe).",
}

# ---- fixed, value-free messages -------------------------------------------------------------------------------------
M_NAME = "The policy name must be 1-120 characters, without surrounding spaces or control characters."
M_DESCRIPTION = "The description must be at most 500 characters and contain no control characters."
M_REASON = "A change reason of 5-300 characters, without surrounding spaces or control characters, is required."
M_WEIGHTS_TYPE = "The weights must be an object that maps signal names to whole numbers."
M_WEIGHTS_UNKNOWN = "The weights contain a signal name that is not a risk signal."
M_THRESHOLD_TYPE = "Every threshold must be a whole number."
M_MAX_SCORE = "The maximum score must be exactly 100."
M_LOW_START = "The LOW range must start at 0 (its upper bound cannot be negative)."
M_MEDIUM_START = "The MEDIUM range must start immediately after the LOW range (no gap, no overlap)."
M_MEDIUM_RANGE = "The MEDIUM range must contain at least one score."
M_HIGH_START = "The HIGH range must start immediately after the MEDIUM range (no gap, no overlap)."
M_HIGH_RANGE = "The HIGH range must contain at least one score and end at the maximum score."
M_ACTOR = "The acting user is not valid."
M_EXPECTED_REVISION = "The expected revision must be a positive whole number."
M_POLICY_ID = "The policy id must be a positive whole number."
M_SIGNALS_TYPE = "The triggered signals must be a list of risk signal names without duplicates."
M_PAGINATION = "The page or page size is out of range."
M_FILTER = "A filter value is not valid."
M_UNKNOWN_FIELD = "The request contains a field that cannot be set."
M_EMPTY_UPDATE = "An update must change at least one field."
M_SEMANTICS = "The scoring semantics must be exactly 1 (legacy) or 2 (raw exposure)."
W_RAW_EXPOSURE = (
    "Scoring semantics 2: fully masked sensitive access no longer adds SENSITIVE_DATA_ACCESS points, and access "
    "whose masking evidence is unavailable is NOT EVALUATED; raw or partially masked access still scores the full weight."
)


def _weight_message(signal: str) -> str:
    return f"The weight of {signal} must be a whole number between 0 and {MAX_WEIGHT}."


def _missing_message(signal: str) -> str:
    return f"The weight of {signal} is required."


# ---------------------------------------------------------------------------------------------------------------
# pure validation
# ---------------------------------------------------------------------------------------------------------------
def _clean_text(value: Any, lo: int, hi: int, *, trimmed: bool = True) -> bool:
    if not isinstance(value, str) or not lo <= len(value) <= hi:
        return False
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value):
        return False
    return not trimmed or value == value.strip()


@dataclass(frozen=True)
class PolicyDefinition:
    """What an administrator configures. ``weights`` keeps the submitted shape until validated."""

    name: str
    description: str | None
    weights: Mapping[str, Any]
    low_max: Any
    medium_min: Any
    medium_max: Any
    high_min: Any
    maximum_score: Any = MAX_SCORE
    scoring_semantics: Any = SCORING_SEMANTICS_LEGACY


def _is_int(value: Any) -> bool:
    return type(value) is int  # bool is rejected on purpose


def _valid_semantics(value: Any) -> bool:
    return _is_int(value) and value in SCORING_SEMANTICS


def validate_definition(d: PolicyDefinition) -> tuple[list[str], list[str]]:
    """``(problems, warnings)``. Problems block saving/activation; warnings are advice that never blocks."""
    problems: list[str] = []
    if not _clean_text(d.name, 1, MAX_NAME_LENGTH):
        problems.append(M_NAME)
    if d.description is not None and not _clean_text(d.description, 0, MAX_DESCRIPTION_LENGTH, trimmed=False):
        problems.append(M_DESCRIPTION)
    if not _valid_semantics(d.scoring_semantics):
        problems.append(M_SEMANTICS)

    weights_ok = isinstance(d.weights, Mapping)
    if not weights_ok:
        problems.append(M_WEIGHTS_TYPE)
    else:
        if any(not isinstance(k, str) or k not in SIGNAL_ORDER for k in d.weights):
            problems.append(M_WEIGHTS_UNKNOWN)
        for signal in SIGNAL_ORDER:
            if signal not in d.weights:
                problems.append(_missing_message(signal))
            elif not _is_int(d.weights[signal]) or not 0 <= d.weights[signal] <= MAX_WEIGHT:
                problems.append(_weight_message(signal))
                weights_ok = False

    values = (d.low_max, d.medium_min, d.medium_max, d.high_min, d.maximum_score)
    if not all(_is_int(v) for v in values):
        problems.append(M_THRESHOLD_TYPE)
        return problems, []
    if d.maximum_score != MAX_SCORE:
        problems.append(M_MAX_SCORE)
    if d.low_max < 0:
        problems.append(M_LOW_START)
    if d.medium_min != d.low_max + 1:
        problems.append(M_MEDIUM_START)
    if d.medium_max < d.medium_min:
        problems.append(M_MEDIUM_RANGE)
    if d.high_min != d.medium_max + 1:
        problems.append(M_HIGH_START)
    if d.high_min > MAX_SCORE:
        problems.append(M_HIGH_RANGE)

    warnings: list[str] = []
    if not problems and weights_ok:
        total = sum(d.weights[s] for s in SIGNAL_ORDER)
        evaluated = sum(d.weights[s] for s in SIGNAL_ORDER if RiskSignal(s) not in BASELINE_SIGNALS)
        if total > MAX_SCORE:
            warnings.append("The weights add up to more than 100; scores are capped at 100.")
        if min(MAX_SCORE, evaluated) < d.high_min:
            warnings.append(
                "With the signals evaluated today (the unusual-pattern and unusual-time signals are not), HIGH can "
                "never be reached under this policy, so no user would be blocked."
            )
        if min(MAX_SCORE, evaluated) < d.medium_min:
            warnings.append(
                "With the signals evaluated today, MEDIUM can never be reached under this policy, so no user would "
                "be masked by adaptive enforcement."
            )
        if d.medium_min == 1 or d.low_max == 0:
            warnings.append("A score of 0 is the only LOW score; any single triggered signal raises the level.")
        if d.scoring_semantics == SCORING_SEMANTICS_RAW_EXPOSURE:
            warnings.append(W_RAW_EXPOSURE)
    return problems, warnings


def _check_actor(actor: Any) -> str:
    if not _clean_text(actor, 1, MAX_ACTOR_LENGTH):
        raise RiskPolicyValidationError((M_ACTOR,))
    return actor


def _check_reason(reason: Any) -> str:
    if not _clean_text(reason, MIN_REASON_LENGTH, MAX_REASON_LENGTH):
        raise RiskPolicyValidationError((M_REASON,))
    return reason


def _check_id(policy_id: Any) -> int:
    if not _is_int(policy_id) or not 1 <= policy_id <= MAX_POLICY_ID:
        raise RiskPolicyNotFoundError()  # an impossible id is simply "not found"
    return policy_id


def _check_revision(value: Any) -> int:
    if not _is_int(value) or not 1 <= value <= MAX_POLICY_ID:
        raise RiskPolicyValidationError((M_EXPECTED_REVISION,))
    return value


def _check_page(page: Any, page_size: Any) -> None:
    if not (_is_int(page) and _is_int(page_size) and 1 <= page <= MAX_PAGE and 1 <= page_size <= MAX_PAGE_SIZE):
        raise RiskPolicyValidationError((M_PAGINATION,))


# ---------------------------------------------------------------------------------------------------------------
# safe views (what leaves this layer; never an ORM object)
# ---------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class PolicyView:
    id: int
    policy_version: str
    policy_name: str
    description: str | None
    weights: Mapping[str, int]
    low_max: int
    medium_min: int
    medium_max: int
    high_min: int
    maximum_score: int
    scoring_semantics: int
    status: str
    revision: int
    change_reason: str
    cloned_from_id: int | None
    created_by: str
    created_at: datetime
    updated_by: str
    updated_at: datetime
    activated_by: str | None
    activated_at: datetime | None
    archived_at: datetime | None


@dataclass(frozen=True)
class HistoryView:
    id: int
    policy_id: int
    policy_version: str
    action: str
    actor: str
    occurred_at: datetime
    from_status: str | None
    to_status: str
    revision: int
    reason: str
    summary: str
    scoring_semantics: int | None  # the version's semantics, fixed at creation; None only if the version is gone


@dataclass(frozen=True)
class Page:
    items: tuple
    total: int
    page: int
    page_size: int


@dataclass(frozen=True)
class ValidationResult:
    policy: PolicyView
    valid: bool
    problems: tuple[str, ...]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class SignalContribution:
    signal: str
    triggered: bool
    weight: int
    contribution: int
    evaluated: bool  # False for the baseline signals that have no detection yet


@dataclass(frozen=True)
class PreviewResult:
    policy: PolicyView
    contributions: tuple[SignalContribution, ...]
    score: int
    level: str
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class SignalInfo:
    signal: str
    description: str
    evaluated: bool


def signal_catalogue() -> tuple[SignalInfo, ...]:
    return tuple(
        SignalInfo(s, SIGNAL_DESCRIPTIONS[s], RiskSignal(s) not in BASELINE_SIGNALS) for s in SIGNAL_ORDER
    )


@dataclass(frozen=True)
class SemanticsInfo:
    value: int
    label: str
    description: str


def semantics_catalogue() -> tuple[SemanticsInfo, ...]:
    return tuple(SemanticsInfo(v, SEMANTICS_LABELS[v], SEMANTICS_DESCRIPTIONS[v]) for v in SCORING_SEMANTICS)


def _weights_of(row: RiskPolicy) -> dict[str, int]:
    """The stored weights restricted to known signals with integer values. A damaged DRAFT (the database only guarantees a
    JSON object) therefore still renders - and is then reported as invalid by ``validate_definition`` - instead of
    crashing the API."""
    try:
        stored = json.loads(row.scoring_weights)
    except ValueError:
        stored = {}
    if not isinstance(stored, dict):
        stored = {}
    return {s: stored[s] for s in SIGNAL_ORDER if type(stored.get(s)) is int}


def _view(row: RiskPolicy) -> PolicyView:
    return PolicyView(
        id=row.id, policy_version=row.policy_version, policy_name=row.policy_name, description=row.description,
        weights=_weights_of(row), low_max=row.low_max, medium_min=row.medium_min, medium_max=row.medium_max,
        high_min=row.high_min, maximum_score=row.maximum_score, scoring_semantics=row.scoring_semantics,
        status=row.status, revision=row.revision,
        change_reason=row.change_reason, cloned_from_id=row.cloned_from_id, created_by=row.created_by,
        created_at=row.created_at, updated_by=row.updated_by, updated_at=row.updated_at,
        activated_by=row.activated_by, activated_at=row.activated_at, archived_at=row.archived_at,
    )


def _history_view(row: RiskPolicyHistory, semantics: int | None) -> HistoryView:
    return HistoryView(
        id=row.id, policy_id=row.policy_id, policy_version=row.policy_version, action=row.action, actor=row.actor,
        occurred_at=row.occurred_at, from_status=row.from_status, to_status=row.to_status, revision=row.revision,
        reason=row.reason, summary=row.summary, scoring_semantics=semantics,
    )


def _definition_of(row: RiskPolicy) -> PolicyDefinition:
    return PolicyDefinition(
        name=row.policy_name, description=row.description, weights=_weights_of(row), low_max=row.low_max,
        medium_min=row.medium_min, medium_max=row.medium_max, high_min=row.high_min, maximum_score=row.maximum_score,
        scoring_semantics=row.scoring_semantics,
    )


def _ranges(d: PolicyDefinition) -> str:
    return f"LOW 0-{d.low_max}, MEDIUM {d.medium_min}-{d.medium_max}, HIGH {d.high_min}-{d.maximum_score}"


def describe(d: PolicyDefinition) -> str:
    """A safe one-line summary: signal names, integers and level names only."""
    weights = ", ".join(f"{s}={d.weights[s]}" for s in SIGNAL_ORDER)
    return f"weights {weights}; {_ranges(d)}; scoring semantics {d.scoring_semantics}"


def diff_summary(old: PolicyDefinition, new: PolicyDefinition) -> str:
    """What changed between two definitions - names of fields and signals and the numbers, never free text."""
    parts: list[str] = []
    if old.name != new.name:
        parts.append("name changed")
    if old.description != new.description:
        parts.append("description changed")
    changed = [
        f"{s} {old.weights.get(s, 'unset')}->{new.weights[s]}" for s in SIGNAL_ORDER if old.weights.get(s) != new.weights[s]
    ]
    if changed:
        parts.append("weights: " + ", ".join(changed))
    thresholds = [
        f"{f} {getattr(old, f)}->{getattr(new, f)}"
        for f in ("low_max", "medium_min", "medium_max", "high_min")
        if getattr(old, f) != getattr(new, f)
    ]
    if thresholds:
        parts.append("thresholds: " + ", ".join(thresholds))
    return "; ".join(parts) or "no change"


def _canonical_weights(weights: Mapping[str, int]) -> str:
    return json.dumps({s: weights[s] for s in SIGNAL_ORDER}, separators=(",", ":"))


# ---------------------------------------------------------------------------------------------------------------
# the service
# ---------------------------------------------------------------------------------------------------------------
class RiskPolicyService:
    def __init__(self, session_factory: Callable[[], Session], clock: Callable[[], datetime] = utcnow) -> None:
        self._session_factory = session_factory
        self._clock = clock

    def __repr__(self) -> str:
        return "RiskPolicyService()"

    # ---- transactions ------------------------------------------------------------------------------------------
    @contextmanager
    def _transaction(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            begin_write(session)
            yield session
            session.commit()
        except MaskxError:
            session.rollback()
            raise
        except IntegrityError:
            session.rollback()
            logger.error("RISK POLICY WRITE REFUSED: constraint")
            raise RiskPolicyConflictError() from None
        except SQLAlchemyError as exc:
            session.rollback()
            logger.error("RISK POLICY STORE ERROR: error=%s", type(exc).__name__)
            raise RiskPolicyStoreError() from None
        except BaseException:
            session.rollback()
            raise
        finally:
            session.close()

    @contextmanager
    def _read(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            yield session
        except MaskxError:
            raise
        except SQLAlchemyError as exc:
            logger.error("RISK POLICY STORE ERROR: error=%s", type(exc).__name__)
            raise RiskPolicyStoreError() from None
        finally:
            session.rollback()
            session.close()

    @staticmethod
    def _load(session: Session, policy_id: Any) -> RiskPolicy:
        pid = _check_id(policy_id)
        session.expire_all()  # never a stale copy from a long-lived session
        row = session.get(RiskPolicy, pid)
        if row is None:
            raise RiskPolicyNotFoundError()
        return row

    # ---- reads -------------------------------------------------------------------------------------------------
    def get_policy(self, policy_id: Any) -> PolicyView:
        with self._read() as session:
            return _view(self._load(session, policy_id))

    def get_active(self) -> PolicyView:
        with self._read() as session:
            session.expire_all()
            rows = session.scalars(select(RiskPolicy).where(RiskPolicy.status == "ACTIVE")).all()
            if len(rows) != 1:
                logger.error("RISK POLICY UNAVAILABLE: active_policies=%d", len(rows))
                raise RiskPolicyStoreError()
            return _view(rows[0])

    def list_policies(self, *, status: str | None = None, page: int = 1, page_size: int = DEFAULT_PAGE_SIZE) -> Page:
        _check_page(page, page_size)
        if status is not None and status not in RISK_POLICY_STATUSES:
            raise RiskPolicyValidationError((M_FILTER,))
        with self._read() as session:
            session.expire_all()
            query = select(RiskPolicy)
            count = select(func.count()).select_from(RiskPolicy)
            if status is not None:
                query = query.where(RiskPolicy.status == status)
                count = count.where(RiskPolicy.status == status)
            total = session.scalar(count) or 0
            rows = session.scalars(
                query.order_by(RiskPolicy.id.desc()).limit(page_size).offset((page - 1) * page_size)
            ).all()
            return Page(tuple(_view(r) for r in rows), total, page, page_size)

    def list_history(
        self, *, policy_id: int | None = None, action: str | None = None, page: int = 1,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> Page:
        _check_page(page, page_size)
        if action is not None and action not in RISK_POLICY_ACTIONS:
            raise RiskPolicyValidationError((M_FILTER,))
        if policy_id is not None and (not _is_int(policy_id) or not 1 <= policy_id <= MAX_POLICY_ID):
            raise RiskPolicyValidationError((M_FILTER,))
        with self._read() as session:
            session.expire_all()
            query = select(RiskPolicyHistory, RiskPolicy.scoring_semantics).outerjoin(
                RiskPolicy, RiskPolicy.id == RiskPolicyHistory.policy_id
            )
            count = select(func.count()).select_from(RiskPolicyHistory)
            if policy_id is not None:
                query = query.where(RiskPolicyHistory.policy_id == policy_id)
                count = count.where(RiskPolicyHistory.policy_id == policy_id)
            if action is not None:
                query = query.where(RiskPolicyHistory.action == action)
                count = count.where(RiskPolicyHistory.action == action)
            total = session.scalar(count) or 0
            rows = session.execute(
                query.order_by(RiskPolicyHistory.id.desc()).limit(page_size).offset((page - 1) * page_size)
            ).all()
            return Page(tuple(_history_view(h, semantics) for h, semantics in rows), total, page, page_size)

    # ---- validation and preview (read-only) ------------------------------------------------------------------
    def validate_policy(self, policy_id: Any) -> ValidationResult:
        with self._read() as session:
            row = self._load(session, policy_id)
            problems, warnings = validate_definition(_definition_of(row))
            return ValidationResult(_view(row), not problems, tuple(problems), tuple(warnings))

    def preview(self, policy_id: Any, triggered: Any) -> PreviewResult:
        """What score and level a HYPOTHETICAL set of triggered signals would get under the stored policy. A pure
        calculation: nothing is written, nothing is executed, no real user's score changes."""
        if (
            not isinstance(triggered, (list, tuple))
            or len(set(triggered)) != len(triggered)
            or any(not isinstance(s, str) or s not in SIGNAL_ORDER for s in triggered)
        ):
            raise RiskPolicyValidationError((M_SIGNALS_TYPE,))
        with self._read() as session:
            row = self._load(session, policy_id)
            problems, warnings = validate_definition(_definition_of(row))
            if problems:  # a stored policy that is not valid cannot be simulated
                raise RiskPolicyValidationError(problems)
            weights = _weights_of(row)
            contributions = tuple(
                SignalContribution(
                    signal=s, triggered=s in triggered, weight=weights[s],
                    contribution=weights[s] if s in triggered else 0, evaluated=RiskSignal(s) not in BASELINE_SIGNALS,
                )
                for s in SIGNAL_ORDER
            )
            score = total_score(c.contribution for c in contributions)
            policy = scoring_policy_from_values(
                row.policy_version, row.scoring_weights, row.low_max, row.medium_min, row.medium_max, row.high_min,
                row.maximum_score, row.scoring_semantics,
            )
            return PreviewResult(_view(row), contributions, score, policy.level_for(score).value, tuple(warnings))

    # ---- writes ------------------------------------------------------------------------------------------------
    def _record(
        self, session: Session, row: RiskPolicy, action: str, actor: str, now: datetime, from_status: str | None,
        reason: str, summary: str,
    ) -> None:
        session.add(RiskPolicyHistory(
            policy_id=row.id, policy_version=row.policy_version, action=action, actor=actor, occurred_at=now,
            from_status=from_status, to_status=row.status, revision=row.revision, reason=reason, summary=summary[:1000],
        ))
        session.flush()
        logger.info("RISK POLICY %s: policy=%s actor=%s", action, row.policy_version, actor)

    @staticmethod
    def _next_version(session: Session) -> str:
        count = session.scalar(select(func.count()).select_from(RiskPolicy)) or 0
        if count >= MAX_POLICIES:
            raise RiskPolicyLimitError()
        highest = 0
        for (version,) in session.execute(select(RiskPolicy.policy_version)):
            m = _VERSION_NUMBER.match(version)
            if m:
                highest = max(highest, int(m.group(1)))
        return f"risk-policy-v{highest + 1}"

    def _insert_draft(
        self, session: Session, actor: str, d: PolicyDefinition, reason: str, now: datetime, cloned_from: int | None
    ) -> RiskPolicy:
        row = RiskPolicy(
            policy_version=self._next_version(session), policy_name=d.name, description=d.description,
            scoring_weights=_canonical_weights(d.weights), low_max=d.low_max, medium_min=d.medium_min,
            medium_max=d.medium_max, high_min=d.high_min, maximum_score=d.maximum_score,
            scoring_semantics=d.scoring_semantics, status="DRAFT", revision=1,
            change_reason=reason, cloned_from_id=cloned_from, created_by=actor, created_at=now, updated_by=actor,
            updated_at=now,
        )
        session.add(row)
        session.flush()
        return row

    def create_draft(self, actor: Any, definition: PolicyDefinition, reason: Any) -> PolicyView:
        actor, reason = _check_actor(actor), _check_reason(reason)
        problems, _ = validate_definition(definition)
        if problems:
            raise RiskPolicyValidationError(problems)
        now = self._clock()
        with self._transaction() as session:
            row = self._insert_draft(session, actor, definition, reason, now, None)
            self._record(session, row, "CREATED", actor, now, None, reason, "Created draft: " + describe(definition))
            return _view(row)

    def clone(self, actor: Any, policy_id: Any, name: Any, reason: Any) -> PolicyView:
        actor, reason = _check_actor(actor), _check_reason(reason)
        now = self._clock()
        with self._transaction() as session:
            source = self._load(session, policy_id)
            src = _definition_of(source)
            new_name = name if name is not None else f"{source.policy_name} (copy)"[:MAX_NAME_LENGTH].rstrip()
            definition = PolicyDefinition(
                name=new_name, description=src.description, weights=src.weights, low_max=src.low_max,
                medium_min=src.medium_min, medium_max=src.medium_max, high_min=src.high_min,
                maximum_score=src.maximum_score, scoring_semantics=src.scoring_semantics,
            )
            problems, _ = validate_definition(definition)
            if problems:
                raise RiskPolicyValidationError(problems)
            source_version = source.policy_version
            row = self._insert_draft(session, actor, definition, reason, now, source.id)
            self._record(
                session, row, "CLONED", actor, now, None, reason, f"Cloned from {source_version}: " + describe(definition)
            )
            return _view(row)

    def update_draft(self, actor: Any, policy_id: Any, expected_revision: Any, changes: Mapping[str, Any], reason: Any) -> PolicyView:
        """Change a DRAFT. ``changes`` may hold ``policy_name``, ``description``, ``weights`` (the complete mapping) and
        any of ``low_max`` / ``medium_min`` / ``medium_max`` / ``high_min``; omitted fields keep their stored value.
        ``scoring_semantics`` is not editable: it is chosen at creation (or copied by a clone) and never converted."""
        actor, reason = _check_actor(actor), _check_reason(reason)
        expected = _check_revision(expected_revision)
        allowed = {"policy_name", "description", "weights", "low_max", "medium_min", "medium_max", "high_min"}
        if not isinstance(changes, Mapping) or set(changes) - allowed:
            raise RiskPolicyValidationError((M_UNKNOWN_FIELD,))
        if not changes:
            raise RiskPolicyValidationError((M_EMPTY_UPDATE,))
        now = self._clock()
        with self._transaction() as session:
            row = self._load(session, policy_id)
            if row.status != "DRAFT":
                raise RiskPolicyNotEditableError()
            if row.revision != expected:
                raise RiskPolicyConflictError()
            old = _definition_of(row)
            new = PolicyDefinition(
                name=changes.get("policy_name", old.name), description=changes.get("description", old.description),
                weights=changes.get("weights", old.weights), low_max=changes.get("low_max", old.low_max),
                medium_min=changes.get("medium_min", old.medium_min),
                medium_max=changes.get("medium_max", old.medium_max), high_min=changes.get("high_min", old.high_min),
                maximum_score=old.maximum_score, scoring_semantics=old.scoring_semantics,
            )
            problems, _ = validate_definition(new)
            if problems:
                raise RiskPolicyValidationError(problems)
            summary = diff_summary(old, new)
            if summary == "no change":
                raise RiskPolicyUnchangedError()
            result = session.execute(
                update(RiskPolicy)
                .where(RiskPolicy.id == row.id, RiskPolicy.status == "DRAFT", RiskPolicy.revision == expected)
                .values(
                    policy_name=new.name, description=new.description, scoring_weights=_canonical_weights(new.weights),
                    low_max=new.low_max, medium_min=new.medium_min, medium_max=new.medium_max, high_min=new.high_min,
                    change_reason=reason, updated_by=actor, updated_at=now, revision=expected + 1,
                )
            )
            if result.rowcount != 1:
                raise RiskPolicyConflictError()
            session.expire_all()
            fresh = session.get(RiskPolicy, row.id)
            self._record(session, fresh, "UPDATED", actor, now, "DRAFT", reason, summary)
            return _view(fresh)

    def activate(self, actor: Any, policy_id: Any, expected_revision: Any, reason: Any) -> PolicyView:
        """Make a validated DRAFT the single ACTIVE policy and archive the previous one, atomically. From the next
        assessment on, scoring and adaptive enforcement use the new version; nothing already stored is rewritten."""
        actor, reason = _check_actor(actor), _check_reason(reason)
        expected = _check_revision(expected_revision)
        now = self._clock()
        with self._transaction() as session:
            row = self._load(session, policy_id)
            if row.status != "DRAFT":
                raise RiskPolicyNotEditableError()
            if row.revision != expected:
                raise RiskPolicyConflictError()
            problems, _ = validate_definition(_definition_of(row))  # validated again, now, under the write lock
            if problems:
                raise RiskPolicyValidationError(problems)
            previous = session.scalars(select(RiskPolicy).where(RiskPolicy.status == "ACTIVE")).all()
            replaced = previous[0].policy_version if previous else None
            for old in previous:  # at most one, by the partial unique index
                archived = session.execute(
                    update(RiskPolicy)
                    .where(RiskPolicy.id == old.id, RiskPolicy.status == "ACTIVE")
                    .values(status="ARCHIVED", archived_at=now, updated_by=actor, updated_at=now,
                            revision=old.revision + 1)
                )
                if archived.rowcount != 1:
                    raise RiskPolicyConflictError()
            activated = session.execute(
                update(RiskPolicy)
                .where(RiskPolicy.id == row.id, RiskPolicy.status == "DRAFT", RiskPolicy.revision == expected)
                .values(status="ACTIVE", activated_by=actor, activated_at=now, updated_by=actor, updated_at=now,
                        revision=expected + 1)
            )
            if activated.rowcount != 1:
                raise RiskPolicyConflictError()
            session.expire_all()
            fresh = session.get(RiskPolicy, row.id)
            for old in previous:
                archived_row = session.get(RiskPolicy, old.id)
                self._record(
                    session, archived_row, "ARCHIVED", actor, now, "ACTIVE", reason,
                    f"Archived {archived_row.policy_version}; superseded by {fresh.policy_version}",
                )
            self._record(
                session, fresh, "ACTIVATED", actor, now, "DRAFT", reason,
                f"Activated {fresh.policy_version}"
                + (f", replacing {replaced}" if replaced else "")
                + ": " + describe(_definition_of(fresh)),
            )
            return _view(fresh)


__all__ = [
    "HistoryView",
    "PolicyDefinition",
    "PolicyView",
    "PreviewResult",
    "RiskPolicyService",
    "SEMANTICS_DESCRIPTIONS",
    "SEMANTICS_LABELS",
    "SIGNAL_ORDER",
    "SemanticsInfo",
    "SignalContribution",
    "SignalInfo",
    "ValidationResult",
    "describe",
    "diff_summary",
    "semantics_catalogue",
    "signal_catalogue",
    "validate_definition",
]
