"""Response models of the read-only Risk Assessment API (Phase 4C.2).

Two shapes, on purpose:

* ``RiskAssessmentSelfResponse`` - what a user sees about THEMSELVES: score, level, window, event counts, the NAMES of
  the signals that fired (and those that could not be evaluated), generic reasons and the scoring version. No weights,
  thresholds, per-signal points or event ids - nothing that would tell someone how to stay just under a detection.
* ``RiskAssessmentAdminResponse`` - the full, explainable breakdown for administrators: per-signal status, weight and
  contribution, the ids of the events behind every point and the detailed reasons.

Neither can carry SQL text, parameters, returned data, PII, credentials, tokens or event metadata: the engine never
reads those, and both models are strict (``extra="forbid"``). Timestamps are ISO-8601 UTC with a trailing ``Z``.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SignalName = Literal[
    "BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS", "REPEATED_QUERY_DENIED", "UNUSUAL_ACCESS_PATTERN",
    "UNUSUAL_ACCESS_TIME",
]
LevelName = Literal["LOW", "MEDIUM", "HIGH"]
StatusName = Literal["TRIGGERED", "NOT_TRIGGERED", "NOT_EVALUATED"]


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class _AssessmentBase(_Response):
    user_id: int = Field(description="Authenticated user id the events are grouped by")
    username: str = Field(description="Username snapshot from the newest eligible event (or the current name)")
    risk_score: int = Field(ge=0, le=100)
    risk_level: LevelName
    window_start: str
    window_end: str
    total_eligible_events: int = Field(ge=0, description="Events of this user inside the window, before de-duplication")
    unique_event_count: int = Field(ge=0, description="Distinct events (by event id) inside the window")
    scoring_version: str
    calculated_at: str


class RiskAssessmentSelfResponse(_AssessmentBase):
    triggered_signals: list[SignalName]
    not_evaluated_signals: list[SignalName] = Field(
        description="Signals that cannot be judged yet (no baseline exists); they add no points"
    )
    reasons: list[str] = Field(description="General explanations; no thresholds, weights or identifiers")


class RiskSignalDetail(_Response):
    signal: SignalName
    status: StatusName
    weight: int
    contribution: int
    event_ids: list[str]
    reason: str


class RiskAssessmentAdminResponse(_AssessmentBase):
    scoring_semantics: Literal[1, 2] = Field(
        description="Of the policy that produced this assessment: 1 = legacy (any sensitive access scores), "
                    "2 = raw exposure (FULL_MASK-only access adds nothing; unknown evidence is NOT_EVALUATED)"
    )
    signals: list[RiskSignalDetail]
    contributing_event_ids: list[str]
    reasons: list[str]


class RiskAssessmentListResponse(_Response):
    items: list[RiskAssessmentAdminResponse]
    total: int = Field(description="Users matching the filter (not the size of the page)")
    page: int
    page_size: int
    total_pages: int


__all__ = [
    "RiskAssessmentAdminResponse",
    "RiskAssessmentListResponse",
    "RiskAssessmentSelfResponse",
    "RiskSignalDetail",
]
