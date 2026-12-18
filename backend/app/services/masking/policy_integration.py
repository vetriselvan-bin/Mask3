"""Policy integration (Phase 4B.2): from "who is asking about which column" to "deny / allow / this masking plan".

This module orchestrates components that already exist; it adds no policy logic of its own::

    CurrentUser (server-derived)  +  ColumnContext  +  Restriction (server-made risk floor)
            │                              │                         │
            ▼                              ▼                         ▼
    store.query_policies (ACTIVE only, ONE read) → PolicyView.to_rule() → evaluator.evaluate()
                                                                        │ PolicyDecision
                                                                        ▼
                                                          restrict.most_restrictive(decision, floor)
                                                                        │ final decision
                                                      MASK ─────────────┼───────────── DENY / ALLOW
                                                       ▼                                 ▼
                                      MaskingEngine.plan_for_decision()          plan is None
                                                       ▼
                                          MaskingResolution (frozen, typed)

Guarantees (each is covered by tests)

* **Fail closed, never an exception.** A missing / unauthenticated / unknown-role principal, an unusable policy store,
  a policy set that cannot be proven complete or contains an unreadable active policy, a missing or malformed risk
  restriction, a masking plan that cannot be built (invalid parameters, HASH_MASK without a valid HMAC key,
  CUSTOM_MASK, a strategy that does not suit the column) and any unexpected error all resolve to ``DENY`` with
  ``plan is None``. The module returns decisions and plans, never a data value - it never receives one.
* **RBAC.** The role comes only from a ``CurrentUser`` (what the authentication dependency builds from the signed
  token and the ``app_users`` row). Nothing else is read - no client role, user name, actor or risk score. There is no
  branch on a role: Admin takes the same path as Support and Analyst and gets raw access only from an explicit ALLOW
  policy.
* **Risk can only tighten.** The floor is passed to the Phase 4A ``most_restrictive`` unchanged. ``risk`` is a required
  argument: ``None`` means "no information", which that function treats as ``DENY`` (a caller that has nothing to add
  passes ``Restriction(Decision.ALLOW)`` explicitly).
* **Only MASK yields a plan.** ``MaskingResolution`` enforces ``plan is not None  <=>  decision is MASK``.
* **Active policies, complete and consistent.** Exactly one ``SELECT`` over ``masking_policies WHERE is_active`` (plus
  the count the store always runs); version history is never read. The statement is not paged: it asks for
  ``MAX_POLICIES + 1`` rows, so a result that does not fit means the set is incomplete and is refused. A count that
  disagrees with the rows (a concurrent activation between the two statements) is retried once, then refused. A policy
  that cannot be converted into a rule is **not** skipped - the whole set is refused.
* **Read only.** A read session that is rolled back and closed; nothing is created, changed or committed, and no
  target (banking) database is ever opened.
* **Deterministic.** Selection is the evaluator's total order; the load order does not matter.
* **No N+1.** ``resolve_many`` loads the policies once for any number of columns.

Not here: SQL parsing or execution, API endpoints, risk scoring, policy changes.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Sequence

from sqlalchemy.orm import Session

from app.core.security import CurrentUser
from app.services.masking.engine import MaskingEngine, MaskingPlan
from app.services.masking.errors import MaskingError, MaskingKeyError
from app.services.policy import store
from app.services.policy.evaluator import KNOWN_ROLES, evaluate
from app.services.policy.restrict import Restriction, RestrictionReason, most_restrictive
from app.services.policy.serialization import policy_to_view
from app.services.policy.service import MAX_POLICIES
from app.services.policy.types import (
    ColumnContext,
    Decision,
    DecisionSource,
    PolicyDecision,
    PolicyRule,
    ReasonCode,
)

logger = logging.getLogger("maskx.masking.integration")

LOAD_ATTEMPTS = 2  # one retry when the count and the rows disagree (a concurrent activation)


# ---------------------------------------------------------------------------------------------------------------
# policy loading
# ---------------------------------------------------------------------------------------------------------------
class ActivePolicyLoadError(Exception):
    """The active policies could not be loaded completely and safely. Fixed text; never chained, never a value."""

    code = "active_policies_unavailable"
    default_message = "The active masking policies could not be loaded."

    def __init__(self) -> None:
        super().__init__(self.default_message)


class PolicyStoreUnavailable(ActivePolicyLoadError):
    code = "policy_store_unavailable"
    default_message = "The policy store is unavailable."


class ActivePolicySetInvalid(ActivePolicyLoadError):
    code = "policy_set_invalid"
    default_message = "An active masking policy could not be read."


class ActivePolicySetIncomplete(ActivePolicyLoadError):
    code = "policy_set_incomplete"
    default_message = "The set of active masking policies could not be proven complete."


def load_active_rules(
    session_factory: Callable[[], Session], *, max_policies: int = MAX_POLICIES, attempts: int = LOAD_ATTEMPTS
) -> tuple[PolicyRule, ...]:
    """Every active policy as an evaluator ``PolicyRule``, in the store's deterministic order (priority desc, id asc).

    Raises one of the :class:`ActivePolicyLoadError` subclasses - never returns a partial set.
    """
    failure: type[ActivePolicyLoadError] | None = None
    for _ in range(max(1, attempts)):
        failure = None
        rules: tuple[PolicyRule, ...] = ()
        session = None
        try:
            session = session_factory()
            rows, total = store.query_policies(session, {"is_active": True}, page=1, page_size=max_policies + 1)
            if len(rows) > max_policies:
                failure = ActivePolicySetIncomplete  # more than the store can ever hold: something is wrong
            elif total != len(rows):
                failure = ActivePolicySetIncomplete  # changed between the count and the read: try again
            else:
                try:
                    rules = tuple(policy_to_view(row).to_rule() for row in rows)
                except Exception:  # noqa: BLE001 - corrupt parameters / decision: never skip, never echo
                    failure = ActivePolicySetInvalid
                if failure is None and (
                    len({r.id for r in rules}) != len(rules) or any(r.is_active is not True for r in rules)
                ):
                    failure = ActivePolicySetInvalid
        except Exception:  # noqa: BLE001 - any store/driver failure: fixed text only (the driver text may quote SQL)
            failure = PolicyStoreUnavailable
        finally:
            if session is not None:
                try:
                    session.rollback()  # ends the read transaction; nothing was written and nothing is committed
                except Exception:  # noqa: BLE001
                    pass
                try:
                    session.close()
                except Exception:  # noqa: BLE001
                    pass
        if failure is None:
            return rules
        if failure is not ActivePolicySetIncomplete:
            break
    raise (failure or ActivePolicyLoadError)()


# ---------------------------------------------------------------------------------------------------------------
# result
# ---------------------------------------------------------------------------------------------------------------
class ResolutionReason(str, Enum):
    """Why the final decision is what it is (fixed vocabulary; never a value)."""

    POLICY_DECISION = "POLICY_DECISION"  # evaluator + risk restriction ran; see ``decision.reason_code`` / ``restriction``
    PRINCIPAL_INVALID_DENY = "PRINCIPAL_INVALID_DENY"
    POLICY_STORE_UNAVAILABLE_DENY = "POLICY_STORE_UNAVAILABLE_DENY"
    POLICY_SET_INVALID_DENY = "POLICY_SET_INVALID_DENY"
    POLICY_SET_INCOMPLETE_DENY = "POLICY_SET_INCOMPLETE_DENY"
    RISK_RESTRICTION_INVALID_DENY = "RISK_RESTRICTION_INVALID_DENY"
    MASKING_KEY_UNAVAILABLE_DENY = "MASKING_KEY_UNAVAILABLE_DENY"
    MASKING_PLAN_FAILED_DENY = "MASKING_PLAN_FAILED_DENY"
    INTERNAL_ERROR_DENY = "INTERNAL_ERROR_DENY"


_LOAD_REASON: dict[type, ResolutionReason] = {
    PolicyStoreUnavailable: ResolutionReason.POLICY_STORE_UNAVAILABLE_DENY,
    ActivePolicySetInvalid: ResolutionReason.POLICY_SET_INVALID_DENY,
    ActivePolicySetIncomplete: ResolutionReason.POLICY_SET_INCOMPLETE_DENY,
}


def _deny_decision(source: PolicyDecision | None = None) -> PolicyDecision:
    """A fail-closed DENY (never carries a strategy); keeps the provenance of ``source`` when there is one."""
    return PolicyDecision(
        Decision.DENY,
        DecisionSource.ERROR,
        ReasonCode.EVALUATION_ERROR_DENY,
        policy_id=source.policy_id if source is not None else None,
        policy_version=source.policy_version if source is not None else None,
        candidate_count=source.candidate_count if source is not None else 0,
        ambiguous=source.ambiguous if source is not None else False,
    )


@dataclass(frozen=True)
class MaskingResolution:
    """The outcome for one (principal, column) pair. Immutable. Holds identifiers, labels, a decision and - for MASK -
    a ``MaskingPlan``; it has no field that could hold a data value, a secret or the principal's user name.

    Invariant (checked on construction): ``plan is not None`` exactly when ``decision.decision`` is ``MASK``, and the
    plan's strategy is the decision's strategy. ``DENY`` and ``ALLOW`` never carry a plan.
    """

    decision: PolicyDecision  # the FINAL decision (policy decision after the risk restriction)
    plan: MaskingPlan | None
    reason: ResolutionReason
    column: ColumnContext | None = None
    role: str | None = None  # the server-derived role the decision was made for
    policy_decision: PolicyDecision | None = None  # the evaluator's decision before the restriction (None: not reached)
    restriction: RestrictionReason | None = None  # what ``most_restrictive`` did (None: not reached)
    tightened: bool = False  # the final decision is stricter than the policy decision
    risk_reason_code: str | None = None  # the floor's own short code, when it was valid

    def __post_init__(self) -> None:
        if not isinstance(self.decision, PolicyDecision) or not isinstance(self.decision.decision, Decision):
            raise ValueError("A resolution needs a policy decision.")
        is_mask = self.decision.decision is Decision.MASK
        if is_mask != (self.plan is not None):
            raise ValueError("A masking plan exists exactly when the final decision is MASK.")
        if self.plan is not None and self.plan.strategy != self.decision.strategy:
            raise ValueError("The masking plan does not match the decision's strategy.")

    @property
    def is_mask(self) -> bool:
        return self.plan is not None

    @property
    def is_deny(self) -> bool:
        return self.decision.decision is Decision.DENY

    @property
    def is_allow(self) -> bool:
        return self.decision.decision is Decision.ALLOW


def _denied(
    reason: ResolutionReason,
    *,
    column: ColumnContext | None = None,
    role: str | None = None,
    policy_decision: PolicyDecision | None = None,
    restriction: RestrictionReason | None = None,
    risk_reason_code: str | None = None,
) -> MaskingResolution:
    return MaskingResolution(
        _deny_decision(policy_decision), None, reason, column, role, policy_decision, restriction, True, risk_reason_code
    )


# ---------------------------------------------------------------------------------------------------------------
# the service
# ---------------------------------------------------------------------------------------------------------------
def _server_role(principal: Any) -> str | None:
    """The role of an authenticated ``CurrentUser``, or ``None``. Exact type only: a look-alike or subclass is refused."""
    if type(principal) is not CurrentUser:
        return None
    if not isinstance(principal.username, str) or principal.username.strip() == "":
        return None
    role = principal.role
    return role if isinstance(role, str) and role in KNOWN_ROLES else None


class PolicyMaskingService:
    """Resolves the effective decision for columns and builds a masking plan only for a final MASK.

    ``session_factory`` is a ``sessionmaker`` (or any callable returning a session) on the **metadata** database -
    the same thing ``PolicyService`` receives. ``engine`` is the Phase 4B.1 ``MaskingEngine`` (it owns the HMAC key
    provider, so HASH_MASK works only when a valid key is configured). Instances are stateless between calls and
    safe to share: policies are re-read on every call so a deactivation takes effect immediately.
    """

    __slots__ = ("_session_factory", "_engine", "_max_policies")

    def __init__(
        self,
        session_factory: Callable[[], Session],
        engine: MaskingEngine,
        *,
        max_policies: int = MAX_POLICIES,
    ) -> None:
        object.__setattr__(self, "_session_factory", session_factory)
        object.__setattr__(self, "_engine", engine)
        object.__setattr__(self, "_max_policies", max_policies)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("PolicyMaskingService is immutable")

    def __repr__(self) -> str:
        return "PolicyMaskingService()"

    # -- public API -------------------------------------------------------------------------------------------
    def resolve(
        self,
        principal: CurrentUser,
        *,
        connection_name: str,
        schema_name: str,
        table_name: str,
        column_name: str,
        detected_type: str | None,
        classification: str | None,
        risk: Restriction | None,
    ) -> MaskingResolution:
        """The resolution for one column. Never raises (other than for interpreter-level interrupts)."""
        try:
            column = ColumnContext(
                connection_name, schema_name, table_name, column_name, detected_type, classification
            )
        except Exception:  # noqa: BLE001
            return _denied(ResolutionReason.INTERNAL_ERROR_DENY)
        return self.resolve_many(principal, [column], risk=risk)[0]

    def resolve_many(
        self, principal: CurrentUser, columns: Sequence[ColumnContext], *, risk: Restriction | None
    ) -> tuple[MaskingResolution, ...]:
        """One resolution per column, in order. The policies are loaded **once** for the whole call.

        ``risk`` applies to every column of the call; it must be a server-created ``Restriction``.
        """
        try:
            return self._resolve_many(principal, columns, risk)
        except Exception:  # noqa: BLE001 - nothing may escape as a permissive outcome or as a quoted value
            pass
        count = len(columns) if isinstance(columns, (list, tuple)) else 1
        return tuple(_denied(ResolutionReason.INTERNAL_ERROR_DENY) for _ in range(count))

    # -- internals --------------------------------------------------------------------------------------------
    def _resolve_many(
        self, principal: Any, columns: Any, risk: Any
    ) -> tuple[MaskingResolution, ...]:
        if not isinstance(columns, (list, tuple)):
            return (_denied(ResolutionReason.INTERNAL_ERROR_DENY),)
        if not columns:
            return ()
        role = _server_role(principal)
        if role is None:  # decided before the store is touched
            return tuple(
                _denied(ResolutionReason.PRINCIPAL_INVALID_DENY, column=c if isinstance(c, ColumnContext) else None)
                for c in columns
            )
        load_error: type[ActivePolicyLoadError] | None = None
        rules: tuple[PolicyRule, ...] = ()
        try:
            rules = load_active_rules(self._session_factory, max_policies=self._max_policies)
        except ActivePolicyLoadError as e:
            load_error = type(e)
        if load_error is not None:
            logger.warning("Masking policies could not be loaded (%s); access is denied.", load_error.code)
            reason = _LOAD_REASON.get(load_error, ResolutionReason.POLICY_STORE_UNAVAILABLE_DENY)
            return tuple(
                _denied(reason, column=c if isinstance(c, ColumnContext) else None, role=role) for c in columns
            )
        return tuple(self._resolve_one(role, c, rules, risk) for c in columns)

    def _resolve_one(self, role: str, column: Any, rules: tuple[PolicyRule, ...], risk: Any) -> MaskingResolution:
        context = column if isinstance(column, ColumnContext) else None
        try:
            policy_decision = evaluate(role, column, rules)  # never raises; an invalid column context is a DENY
            restricted = most_restrictive(policy_decision, risk)  # never raises; missing/invalid risk is a DENY
            final = restricted.decision
            if restricted.restriction in (RestrictionReason.FLOOR_MISSING_DENY, RestrictionReason.FLOOR_INVALID_DENY):
                reason = ResolutionReason.RISK_RESTRICTION_INVALID_DENY
            elif restricted.restriction is RestrictionReason.POLICY_DECISION_INVALID_DENY:
                reason = ResolutionReason.INTERNAL_ERROR_DENY
            else:
                reason = ResolutionReason.POLICY_DECISION
            common = dict(
                column=context, role=role, policy_decision=policy_decision, restriction=restricted.restriction,
                risk_reason_code=restricted.floor_reason_code,
            )
            if final.decision is not Decision.MASK:
                return MaskingResolution(final, None, reason, tightened=restricted.tightened, **common)  # type: ignore[arg-type]
            plan, plan_failure = self._plan(final, context)
            if plan is None:
                failed = plan_failure or ResolutionReason.MASKING_PLAN_FAILED_DENY
                return MaskingResolution(_deny_decision(final), None, failed, tightened=True, **common)  # type: ignore[arg-type]
            return MaskingResolution(final, plan, reason, tightened=restricted.tightened, **common)  # type: ignore[arg-type]
        except Exception:  # noqa: BLE001
            return _denied(ResolutionReason.INTERNAL_ERROR_DENY, column=context, role=role)

    def _plan(self, final: PolicyDecision, column: ColumnContext | None) -> tuple[MaskingPlan | None, ResolutionReason | None]:
        """A plan for the final MASK decision, or ``(None, reason)``. The masking error text is discarded."""
        failure: ResolutionReason | None = None
        plan: MaskingPlan | None = None
        try:
            plan = self._engine.plan_for_decision(final, detected_type=column.detected_type if column else None)
        except MaskingKeyError:
            failure = ResolutionReason.MASKING_KEY_UNAVAILABLE_DENY
        except MaskingError:  # invalid parameters, CUSTOM_MASK, a strategy that does not suit the column ...
            failure = ResolutionReason.MASKING_PLAN_FAILED_DENY
        except Exception:  # noqa: BLE001
            failure = ResolutionReason.INTERNAL_ERROR_DENY
        if plan is not None and plan.strategy != final.strategy:
            return None, ResolutionReason.MASKING_PLAN_FAILED_DENY
        return plan, failure
