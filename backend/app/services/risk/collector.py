"""Turns the FACTS of one finished query into risk events (Phase 4C.1). It decides nothing about risk.

Input is :class:`QueryLifecycleFacts` - plain primitives that the query API copies out of objects the pipeline itself
produced (the processed ``QueryResult`` counters, the fixed error code and the ``DeniedOutput`` reasons of a policy
refusal). This module imports nothing from the query pipeline, never sees SQL, parameters or values, and never
infers: an event is generated only when the corresponding fact is present, exactly as defined below.

====================== =====================================================================================
event                  generated when
====================== =====================================================================================
QUERY_SUCCESS          the query completed and its success audit row was saved
QUERY_DENIED           an existing policy refused the query (``SQL_POLICY_DENIED``) and the audit row was saved
SENSITIVE_DATA_ACCESS  the EXECUTION PLAN labels at least one returned output as derived from a sensitive column
                       (scanner classification PII_HIGH / FINANCIAL_CONFIDENTIAL / REVIEW_REQUIRED)
BULK_DATA_REQUEST      the number of rows ACTUALLY returned is >= the configured ``risk_bulk_row_threshold``
====================== =====================================================================================

Deferred (taxonomy only; never generated here): UNUSUAL_ACCESS_TIME, UNUSUAL_ACCESS_PATTERN (both need a baseline),
AUTHORIZATION_FAILURE (the authentication / authorisation layer has no trusted hook yet - failures there happen before
any identity or connection is known).

Failure policy: ``record_query`` is BEST EFFORT and never raises. A failure to store an event is counted and logged
(type only) by the writer; it can neither change nor block the query response, and it can never expose data because no
data is involved. The audit row stays the authoritative, fail-closed record of the execution.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from app.core.security import CurrentUser
from app.services.risk.event_store import RiskEventWriter
from app.services.risk.events import (
    DENIAL_ERROR_CODES,
    RiskEventDraft,
    RiskEventType,
    build_event,
)
from app.services.risk.exposure import (
    KEY_CLASSES,
    KEY_EMAIL,
    KEY_FULL,
    KEY_MASKED,
    KEY_OTHER,
    KEY_PARTIAL,
    KEY_RAW,
    KEY_TOTAL,
)

logger = logging.getLogger("maskx.risk_events")


@dataclass(frozen=True)
class QueryLifecycleFacts:
    """What the query API knows for certain once the audit row exists. Counters only - never a name or a value."""

    actor: CurrentUser
    connection_name: str
    execution_id: str
    success: bool
    # success path
    row_count: int = 0
    column_count: int = 0
    masked_count: int = 0
    sensitive_count: int = 0  # returned outputs derived from a sensitive column (per the execution plan)
    sensitive_raw_count: int = 0  # ... of which were returned UNMASKED
    sensitive_classes: tuple[str, ...] = ()
    # ... of the MASKED ones, how many were masked by FULL_MASK / PARTIAL_MASK / EMAIL_MASK. The rest of the masked
    # outputs (e.g. HASH_MASK) is the remainder and is recorded as "other": only FULL_MASK is proven to hide everything.
    sensitive_full_mask_count: int = 0
    sensitive_partial_mask_count: int = 0
    sensitive_email_mask_count: int = 0
    # denial path
    error_code: str | None = None
    denied_count: int = 0
    policy_denied_count: int = 0
    predicate_denied_count: int = 0

    def __repr__(self) -> str:
        return f"QueryLifecycleFacts(success={self.success})"


class RiskEventCollector:
    def __init__(self, writer: RiskEventWriter, bulk_row_threshold: int, enabled: bool = True) -> None:
        if type(bulk_row_threshold) is not int or bulk_row_threshold < 1:
            raise ValueError("bulk_row_threshold must be a positive integer")
        self._writer = writer
        self._threshold = bulk_row_threshold
        self._enabled = bool(enabled)

    def __repr__(self) -> str:
        return "RiskEventCollector()"

    @property
    def bulk_row_threshold(self) -> int:
        return self._threshold

    # ------------------------------------------------------------------------------------------------------------
    def events_for(self, facts: QueryLifecycleFacts) -> list[RiskEventDraft]:
        """Pure: the events these facts justify (possibly none). Raises only for facts that are not well formed."""
        a, cn, eid = facts.actor, facts.connection_name, facts.execution_id
        if not facts.success:
            if facts.error_code not in DENIAL_ERROR_CODES:
                return []  # only a refusal by an existing security policy is a QUERY_DENIED
            return [
                build_event(
                    RiskEventType.QUERY_DENIED, a, execution_id=eid, connection_name=cn,
                    metadata={
                        "error_code": facts.error_code,
                        "denied_count": facts.denied_count,
                        "policy_denied_count": facts.policy_denied_count,
                        "predicate_denied_count": facts.predicate_denied_count,
                    },
                )
            ]
        drafts = [
            build_event(
                RiskEventType.QUERY_SUCCESS, a, execution_id=eid, connection_name=cn,
                metadata={
                    "row_count": facts.row_count,
                    "column_count": facts.column_count,
                    "masked_count": facts.masked_count,
                },
            )
        ]
        if facts.sensitive_count > 0:
            masked = facts.sensitive_count - facts.sensitive_raw_count
            # Whatever was masked but is not attributed to FULL / PARTIAL / EMAIL is "other" - never assumed to be a
            # full mask. A negative remainder (inconsistent facts) is refused by the writer's validation.
            other = masked - facts.sensitive_full_mask_count - facts.sensitive_partial_mask_count - (
                facts.sensitive_email_mask_count
            )
            drafts.append(
                build_event(
                    RiskEventType.SENSITIVE_DATA_ACCESS, a, execution_id=eid, connection_name=cn,
                    metadata={
                        KEY_TOTAL: facts.sensitive_count,
                        KEY_RAW: facts.sensitive_raw_count,
                        KEY_MASKED: masked,
                        KEY_CLASSES: list(facts.sensitive_classes),
                        KEY_FULL: facts.sensitive_full_mask_count,
                        KEY_PARTIAL: facts.sensitive_partial_mask_count,
                        KEY_EMAIL: facts.sensitive_email_mask_count,
                        KEY_OTHER: other,
                    },
                )
            )
        if facts.row_count >= self._threshold:
            drafts.append(
                build_event(
                    RiskEventType.BULK_DATA_REQUEST, a, execution_id=eid, connection_name=cn,
                    metadata={"row_count": facts.row_count, "threshold": self._threshold},
                )
            )
        return drafts

    def record_query(self, facts: QueryLifecycleFacts) -> bool:
        """Store the events for one finished query. ``True`` when they were stored (or already present). NEVER raises."""
        if not self._enabled:
            return False
        try:
            drafts = self.events_for(facts)
            if not drafts:
                return True
            self._writer.record_many(drafts)
            return True
        except Exception as exc:  # noqa: BLE001 - best effort by design; the writer already logged its own failure
            if type(exc).__name__ not in ("RiskEventWriteError", "InvalidRiskEventError"):
                logger.error("RISK EVENT COLLECTION FAILED: error=%s", type(exc).__name__)
            return False


__all__ = ["QueryLifecycleFacts", "RiskEventCollector"]
