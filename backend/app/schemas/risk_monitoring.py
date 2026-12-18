"""Response models of the read-only Risk Monitoring API (Phase 4C.4).

Strict and frozen (``extra="forbid"``). The models have no field that could carry SQL text, parameters, result values,
PII, credentials or tokens; event metadata is a flat object of counts and fixed codes only. Scores, levels and the
score breakdown are the Phase 4C.2 assessments, re-used as they are. Timestamps are ISO-8601 UTC with a trailing ``Z``.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.risk import LevelName, RiskAssessmentAdminResponse

EventTypeName = Literal[
    "QUERY_SUCCESS", "QUERY_DENIED", "SENSITIVE_DATA_ACCESS", "BULK_DATA_REQUEST", "UNUSUAL_ACCESS_TIME",
    "UNUSUAL_ACCESS_PATTERN", "AUTHORIZATION_FAILURE",
]
SeverityName = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RoleName = Literal["Admin", "Support", "Analyst"]
ActionName = Literal["ALLOW", "FULL_MASK_FLOOR", "BLOCK", "REFUSE"]
OutcomeName = Literal["ALLOWED", "BLOCKED", "REFUSED"]


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class PeriodInfo(_Response):
    start: str
    end: str
    range: str | None = Field(description="The preset (24h, 7d, ...) or null for explicit dates")
    bucket: Literal["hour", "day"]


class ScoringInfo(_Response):
    policy_version: str | None = Field(description="Null only when there are no monitored users")
    window_start: str | None
    window_end: str | None
    scoring_semantics: Literal[1, 2] | None = Field(
        default=None, description="Scoring semantics of that policy (1 legacy, 2 raw exposure); null with no users"
    )


class UserCounts(_Response):
    total_monitored: int
    low: int
    medium: int
    high: int
    average_score: float | None = Field(description="Mean of the current scores; null when nobody is monitored")


class CountItem(_Response):
    name: str
    count: int


class ActivityPoint(_Response):
    bucket: str = Field(description="Start of the hour/day (UTC)")
    total: int
    counts: dict[str, int] = Field(description="Events of this bucket by type (types with no events are absent)")


class EventTotals(_Response):
    total: int
    by_type: list[CountItem]
    by_severity: list[CountItem]
    activity: list[ActivityPoint]


class LeaderboardEntry(_Response):
    user_id: int
    username: str
    role: RoleName | None = Field(description="Current role; null for an actor that no longer exists")
    risk_score: int = Field(ge=0, le=100)
    risk_level: LevelName
    last_activity_at: str | None = Field(description="Newest event inside the scoring window")
    eligible_events: int = Field(ge=0, description="Events inside the scoring window, before de-duplication")


class EnforcementEntry(_Response):
    execution_id: str
    occurred_at: str
    actor_id: int
    username: str
    role: RoleName
    connection_name: str | None
    action: ActionName
    outcome: OutcomeName = Field(description="BLOCKED/REFUSED: the query was not run. ALLOWED: it passed enforcement")
    risk_level: LevelName | None = Field(description="Level at decision time; null when the assessment failed")
    risk_score: int | None = Field(ge=0, le=100, description="Score at decision time, as stored in the audit row")
    reason: str
    query_outcome: Literal["success", "failure"]
    error_code: str | None


class EnforcementSummary(_Response):
    blocked: int
    refused: int
    full_mask: int
    recent_blocks: list[EnforcementEntry]


class OverviewResponse(_Response):
    generated_at: str
    period: PeriodInfo
    scoring: ScoringInfo
    users: UserCounts
    events: EventTotals
    high_risk_users: list[LeaderboardEntry]
    enforcement: EnforcementSummary


class _Page(_Response):
    total: int
    page: int
    page_size: int
    total_pages: int


class LeaderboardResponse(_Page):
    items: list[LeaderboardEntry]
    scoring: ScoringInfo


class EventEntry(_Response):
    event_id: str
    event_type: EventTypeName
    severity: SeverityName
    actor_id: int
    username: str
    role: RoleName
    connection_name: str | None
    occurred_at: str
    execution_id: str | None
    description: str
    metadata: dict[str, int | str | list[str]]


class EventListResponse(_Page):
    items: list[EventEntry]
    period: PeriodInfo


class EnforcementListResponse(_Page):
    items: list[EnforcementEntry]
    period: PeriodInfo


class UserIdentity(_Response):
    user_id: int
    username: str
    role: RoleName | None
    is_active: bool | None


class UserRiskDetailResponse(_Response):
    user: UserIdentity
    assessment: RiskAssessmentAdminResponse
    last_activity_at: str | None


# ---- Phase 4C.6.1.2: shadow detectors, evidence health, audit reconciliation ---------------------------------------
DetectorName = Literal["UNUSUAL_ACCESS_TIME", "UNUSUAL_ACCESS_PATTERN", "AUTHORIZATION_FAILURE"]


class ShadowDetectionEntry(_Response):
    detector: DetectorName
    detected: bool
    occurrences: int = Field(ge=0)
    event_ids: list[str] = Field(description="Persisted events behind the detection (ids only; none for auth failures)")
    first_at: str | None
    last_at: str | None
    reason: str


class ShadowUserEntry(_Response):
    user_id: int
    username: str
    role: RoleName | None
    detections: list[ShadowDetectionEntry] = Field(description="Only the detectors that matched")


class ShadowRule(_Response):
    detector: DetectorName
    rule: str


class ShadowDetectionsResponse(_Response):
    generated_at: str
    mode: Literal["SHADOW"] = Field(description="Results are recorded for monitoring only")
    affects_score: Literal[False]
    affects_enforcement: Literal[False]
    timezone: Literal["Asia/Kolkata"]
    window_start: str
    window_end: str
    rules: list[ShadowRule]
    users: list[ShadowUserEntry] = Field(description="Users with at least one detection, by user id")
    totals: list[CountItem] = Field(description="Users with a detection, per detector")
    authorization_failures_recorded_since: str = Field(
        description="Start of the process-local authorization-failure record (reset when the backend restarts)"
    )
    anonymous_login_failures: int = Field(ge=0, description="Failed sign-ins for unknown names since that time")
    throttled_logins: int = Field(ge=0, description="Throttled sign-ins since that time")
    notes: list[str]


class EvidenceHealthInfo(_Response):
    active_scoring_semantics: Literal[1, 2] | None = Field(
        description="Of the ACTIVE policy; UNKNOWN evidence only changes a score under semantics 2 (NOT_EVALUATED)"
    )
    sensitive_events: int = Field(ge=0, description="Unique SENSITIVE_DATA_ACCESS events in the period")
    raw_events: int = Field(ge=0)
    masked_only_events: int = Field(ge=0)
    unknown_events: int = Field(ge=0, description="Unique events whose exposure evidence is UNKNOWN (NOT_EVALUATED)")
    affected_users: int = Field(ge=0, description="Distinct users with at least one UNKNOWN event")
    unknown_event_ids: list[str] = Field(description="Newest first, at most 20 ids")
    unknown_classification_reads: int = Field(
        ge=0, description="Process-local: UNKNOWN classifications made while scoring since the process started. Every "
                          "assessment re-reads the window, so one event is counted once per read"
    )


class ReconciliationInfo(_Response):
    audit_rows: int = Field(ge=0)
    success_rows: int = Field(ge=0)
    policy_denied_rows: int = Field(ge=0)
    no_event_expected_rows: int = Field(ge=0, description="Other failures, blocks and refusals: no event by design")
    expected_events: int = Field(ge=0)
    matched_events: int = Field(ge=0)
    missing_events: int = Field(ge=0, description="Audited executions without their lifecycle risk event")
    missing_execution_ids: list[str] = Field(description="Newest first, at most 20 ids")
    orphan_events: int = Field(ge=0, description="Lifecycle risk events whose execution has no audit row")
    orphan_event_ids: list[str] = Field(description="Newest first, at most 20 ids")
    event_write_failures: int = Field(ge=0, description="Process-local, since the process started")
    audit_write_failures: int = Field(ge=0, description="Process-local, since the process started")


class DataQualityResponse(_Response):
    generated_at: str
    period: PeriodInfo
    evidence: EvidenceHealthInfo
    reconciliation: ReconciliationInfo
    process_started_at: str = Field(description="Process-local counters start at zero here and reset on restart")
    read_only: Literal[True] = Field(description="Nothing is repaired: audit rows and events are never modified")
    notes: list[str]


__all__ = [
    "DataQualityResponse", "EvidenceHealthInfo", "ReconciliationInfo", "ShadowDetectionEntry", "ShadowDetectionsResponse",
    "ShadowRule", "ShadowUserEntry",
    "ActivityPoint", "CountItem", "EnforcementEntry", "EnforcementListResponse", "EnforcementSummary", "EventEntry",
    "EventListResponse", "EventTotals", "LeaderboardEntry", "LeaderboardResponse", "OverviewResponse", "PeriodInfo",
    "ScoringInfo", "UserCounts", "UserIdentity", "UserRiskDetailResponse",
]
