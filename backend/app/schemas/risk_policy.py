"""Request / response models of the Admin Risk Policy API (Phase 4C.5), ``/api/risk/policies``.

Requests are strict: unknown fields are refused (``extra="forbid"``), nothing is coerced (``strict=True``: ``True`` is
not an integer, ``30.0`` is not an integer, ``"30"`` is not an integer) and every string is bounded. There is
deliberately NO field for an actor, a user, a policy id or version to assign, a status, an activation time or any audit
column - those are decided by the server. The service stays the final authority for the domain rules (signal names,
ranges, contiguous thresholds); these models only bound and type the input.

Responses are built from the service's safe views, never from ORM objects, and contain configuration, actor names and
timestamps only: no SQL, credential, token, path or personal data. Timestamps are ISO-8601 UTC with a trailing ``Z``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.services.risk.policy_manager import (
    HistoryView,
    PolicyView,
    PreviewResult,
    SemanticsInfo,
    SignalInfo,
    ValidationResult,
)

SignalName = Literal[
    "BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS", "REPEATED_QUERY_DENIED", "UNUSUAL_ACCESS_PATTERN",
    "UNUSUAL_ACCESS_TIME",
]
LevelName = Literal["LOW", "MEDIUM", "HIGH"]
PolicyStatusName = Literal["DRAFT", "ACTIVE", "ARCHIVED"]
ActionName = Literal["CREATED", "UPDATED", "CLONED", "ACTIVATED", "ARCHIVED"]
SemanticsValue = Literal[1, 2]


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True)


# ---- requests ---------------------------------------------------------------------------------------------------
class ThresholdsRequest(_Request):
    """Inclusive upper bounds / starts of the levels. LOW starts at 0; MEDIUM must start at ``low_max + 1`` and HIGH at
    ``medium_max + 1``; HIGH ends at the maximum score (100)."""

    low_max: int = Field(description="Highest LOW score (LOW starts at 0)")
    medium_min: int = Field(description="First MEDIUM score; must be low_max + 1")
    medium_max: int = Field(description="Highest MEDIUM score")
    high_min: int = Field(description="First HIGH score; must be medium_max + 1")


class RiskPolicyCreateRequest(_Request):
    policy_name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    weights: dict[str, int] = Field(
        max_length=16, description="signal name -> whole-number weight; every signal is required (names come from GET /signals)"
    )
    thresholds: ThresholdsRequest
    # A strict int, not Literal[1, 2]: pydantic's Literal check accepts True, 1.0 and 2.0 even in strict mode.
    scoring_semantics: int = Field(
        ge=1, le=2,
        description="REQUIRED, no default: 1 = legacy (any sensitive access scores), 2 = raw exposure (fully masked "
        "access adds nothing). Fixed for the life of the version.",
    )
    reason: str = Field(min_length=5, max_length=300, description="Why this policy is being created")


class RiskPolicyUpdateRequest(_Request):
    """Change a DRAFT. Only the fields present are changed (``weights`` and ``thresholds`` are replaced as a whole).
    There is deliberately no ``scoring_semantics`` field: a version's semantics never changes after it is created."""

    expected_revision: int = Field(ge=1, le=2**31 - 1, description="The revision the editor loaded (optimistic lock)")
    reason: str = Field(min_length=5, max_length=300)
    policy_name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    weights: dict[str, int] | None = Field(default=None, max_length=16)
    thresholds: ThresholdsRequest | None = None

    @model_validator(mode="after")
    def _something_to_change(self) -> "RiskPolicyUpdateRequest":
        if not ({"policy_name", "description", "weights", "thresholds"} & self.model_fields_set):
            raise ValueError("An update must change at least one field.")
        if "policy_name" in self.model_fields_set and self.policy_name is None:
            raise ValueError("The policy name cannot be cleared.")
        if "weights" in self.model_fields_set and self.weights is None:
            raise ValueError("The weights cannot be cleared.")
        if "thresholds" in self.model_fields_set and self.thresholds is None:
            raise ValueError("The thresholds cannot be cleared.")
        return self


class RiskPolicyActivateRequest(_Request):
    expected_revision: int = Field(ge=1, le=2**31 - 1)
    reason: str = Field(min_length=5, max_length=300, description="Why this policy is being activated")


class RiskPolicyCloneRequest(_Request):
    reason: str = Field(min_length=5, max_length=300)
    policy_name: str | None = Field(default=None, min_length=1, max_length=120, description="Default: '<name> (copy)'")


class RiskPolicyPreviewRequest(_Request):
    """A HYPOTHETICAL set of triggered signals. Nothing is stored or executed."""

    triggered_signals: list[SignalName] = Field(max_length=5, description="Signals assumed to have fired once each")


# ---- responses --------------------------------------------------------------------------------------------------
class ThresholdsResponse(_Response):
    low_min: int
    low_max: int
    medium_min: int
    medium_max: int
    high_min: int
    high_max: int


class RiskPolicyResponse(_Response):
    id: int
    policy_version: str
    policy_name: str
    description: str | None
    weights: dict[str, int]
    thresholds: ThresholdsResponse
    maximum_score: int
    scoring_semantics: SemanticsValue
    status: PolicyStatusName
    revision: int
    change_reason: str
    cloned_from_id: int | None
    created_by: str
    created_at: str
    updated_by: str
    updated_at: str
    activated_by: str | None
    activated_at: str | None
    archived_at: str | None


class RiskPolicyListResponse(_Response):
    items: list[RiskPolicyResponse]
    total: int
    page: int
    page_size: int


class RiskPolicyHistoryItem(_Response):
    id: int
    policy_id: int
    policy_version: str
    action: ActionName
    actor: str
    occurred_at: str
    from_status: PolicyStatusName | None
    to_status: PolicyStatusName
    revision: int
    reason: str
    summary: str
    scoring_semantics: SemanticsValue | None = Field(
        description="The semantics of this version; it is fixed at creation, so it applied to every entry of the version"
    )


class RiskPolicyHistoryResponse(_Response):
    items: list[RiskPolicyHistoryItem]
    total: int
    page: int
    page_size: int


class RiskPolicyValidationResponse(_Response):
    policy_id: int
    policy_version: str
    status: PolicyStatusName
    valid: bool
    problems: list[str]
    warnings: list[str]


class SignalInfoResponse(_Response):
    signal: SignalName
    description: str
    evaluated: bool


class SemanticsInfoResponse(_Response):
    value: SemanticsValue
    label: str
    description: str


class SignalCatalogueResponse(_Response):
    signals: list[SignalInfoResponse]
    maximum_score: int
    scoring_semantics: list[SemanticsInfoResponse]


class PreviewContribution(_Response):
    signal: SignalName
    triggered: bool
    weight: int
    contribution: int
    evaluated: bool


class RiskPolicyPreviewResponse(_Response):
    simulation: Literal[True] = True
    policy_id: int
    policy_version: str
    policy_status: PolicyStatusName
    contributions: list[PreviewContribution]
    score: int
    level: LevelName
    thresholds: ThresholdsResponse
    warnings: list[str]
    notice: str


PREVIEW_NOTICE = (
    "SIMULATION ONLY: nothing was recorded, no real user's score changed and no query was executed."
)


def _stamp(value: datetime | None) -> str | None:
    return None if value is None else value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _thresholds(v: PolicyView) -> ThresholdsResponse:
    return ThresholdsResponse(
        low_min=0, low_max=v.low_max, medium_min=v.medium_min, medium_max=v.medium_max, high_min=v.high_min,
        high_max=v.maximum_score,
    )


def to_policy_response(v: PolicyView) -> RiskPolicyResponse:
    return RiskPolicyResponse(
        id=v.id, policy_version=v.policy_version, policy_name=v.policy_name, description=v.description,
        weights=dict(v.weights), thresholds=_thresholds(v), maximum_score=v.maximum_score,
        scoring_semantics=v.scoring_semantics, status=v.status,  # type: ignore[arg-type]
        revision=v.revision, change_reason=v.change_reason, cloned_from_id=v.cloned_from_id, created_by=v.created_by,
        created_at=_stamp(v.created_at), updated_by=v.updated_by, updated_at=_stamp(v.updated_at),  # type: ignore[arg-type]
        activated_by=v.activated_by, activated_at=_stamp(v.activated_at), archived_at=_stamp(v.archived_at),
    )


def to_history_item(h: HistoryView) -> RiskPolicyHistoryItem:
    return RiskPolicyHistoryItem(
        id=h.id, policy_id=h.policy_id, policy_version=h.policy_version, action=h.action,  # type: ignore[arg-type]
        actor=h.actor, occurred_at=_stamp(h.occurred_at),  # type: ignore[arg-type]
        from_status=h.from_status, to_status=h.to_status, revision=h.revision,  # type: ignore[arg-type]
        reason=h.reason, summary=h.summary, scoring_semantics=h.scoring_semantics,  # type: ignore[arg-type]
    )


def to_validation_response(r: ValidationResult) -> RiskPolicyValidationResponse:
    return RiskPolicyValidationResponse(
        policy_id=r.policy.id, policy_version=r.policy.policy_version, status=r.policy.status,  # type: ignore[arg-type]
        valid=r.valid, problems=list(r.problems), warnings=list(r.warnings),
    )


def to_signal_info(s: SignalInfo) -> SignalInfoResponse:
    return SignalInfoResponse(signal=s.signal, description=s.description, evaluated=s.evaluated)  # type: ignore[arg-type]


def to_semantics_info(s: SemanticsInfo) -> SemanticsInfoResponse:
    return SemanticsInfoResponse(value=s.value, label=s.label, description=s.description)  # type: ignore[arg-type]


def to_preview_response(r: PreviewResult) -> RiskPolicyPreviewResponse:
    return RiskPolicyPreviewResponse(
        policy_id=r.policy.id, policy_version=r.policy.policy_version, policy_status=r.policy.status,  # type: ignore[arg-type]
        contributions=[
            PreviewContribution(
                signal=c.signal, triggered=c.triggered, weight=c.weight, contribution=c.contribution,  # type: ignore[arg-type]
                evaluated=c.evaluated,
            )
            for c in r.contributions
        ],
        score=r.score, level=r.level, thresholds=_thresholds(r.policy), warnings=list(r.warnings),  # type: ignore[arg-type]
        notice=PREVIEW_NOTICE,
    )
