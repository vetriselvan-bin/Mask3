"""Pure masking-policy evaluator (Phase 4A.2).

``evaluate(role, column, rules)`` answers one question - *what may this role do with this column?* - from nothing but
its arguments. It is deterministic and has no side effects: no database, no filesystem, no network, no clock, no
randomness, no risk score, and no masking algorithm. It never sees a data value; a column is its coordinates plus the
scanner's type and classification labels.

Security properties (each is covered by tests):

* **No role is special.** There is no branch on any particular role. Admin, Support and Analyst take the identical
  code path; raw access exists only when an explicit, valid ``ALLOW`` rule names the role.
* **Fail closed.** A missing/invalid role or context, an invalid or contradictory applicable rule, an unknown,
  unrecognised or unavailable classification, or any unexpected error yields ``DENY`` - never an exception, never
  ``ALLOW``.
* **Total, deterministic order.** Applicable rules are ranked by

  1. location tier        column > table > schema > connection > global
  2. selector count       (detected_type + classification selectors set)
  3. role exactness       exact role over ``'*'``
  4. severity             DENY > MASK > ALLOW   (priority can never outvote severity)
  5. priority             higher wins
  6. protection rank      higher wins (MASK strategies)
  7. policy id            lower wins

  so the result is independent of the order of ``rules``.

Risk is deliberately absent: this module does not import ``restrict`` (the only component through which a later
risk engine may *tighten* a decision) and takes no risk input.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from app.services.policy.strategies import REGISTRY, StrategyParamError
from app.services.policy.types import (
    CLASSIFICATIONS,
    SENSITIVE_CLASSIFICATIONS,
    WILDCARD_ROLE,
    Candidate,
    ColumnContext,
    Decision,
    DecisionSource,
    Explanation,
    PolicyDecision,
    PolicyRule,
    ReasonCode,
)

# Application roles the evaluator accepts. Mirrors ``app.models.meta.ROLES`` (a test keeps them in step); repeated here
# so the evaluator imports nothing from the persistence layer. Custom roles are out of scope for Phase 4A.
KNOWN_ROLES: tuple[str, ...] = ("Admin", "Support", "Analyst")

# A context resolver that could not read the classification (lookup failed) puts this in ``classification``.
CLASSIFICATION_UNAVAILABLE = "UNAVAILABLE"

# Names of the ranking criteria, in order of precedence (used in the explanation).
CRITERIA: tuple[str, ...] = (
    "location_tier", "selector_count", "role_exactness", "severity", "priority", "protection_rank", "policy_id",
)

_NO_PROTECTION = 0


@dataclass(frozen=True)
class Evaluation:
    """A decision with the reasoning behind it. Holds identifiers, labels and fixed text only - never a data value."""

    decision: PolicyDecision
    explanation: Explanation  # applicable valid candidates, best first
    deciding_criterion: str | None  # the first criterion that separated the winner from the runner-up
    reasoning: tuple[str, ...]  # fixed-vocabulary sentences
    invalid_policy_ids: tuple[int, ...] = ()  # ids of applicable rules that failed validation


# ---------------------------------------------------------------------------------------------------------------
# decisions
# ---------------------------------------------------------------------------------------------------------------
def _deny(source: DecisionSource, reason: ReasonCode, *, candidate_count: int = 0, ambiguous: bool = False) -> PolicyDecision:
    return PolicyDecision(
        Decision.DENY, source, reason, candidate_count=candidate_count, ambiguous=ambiguous
    )


def _error(text: str, *, invalid_ids: tuple[int, ...] = (), candidate_count: int = 0) -> Evaluation:
    decision = _deny(DecisionSource.ERROR, ReasonCode.EVALUATION_ERROR_DENY, candidate_count=candidate_count)
    return Evaluation(decision, Explanation(decision), None, (text,), invalid_ids)


# ---------------------------------------------------------------------------------------------------------------
# validation helpers (never raise)
# ---------------------------------------------------------------------------------------------------------------
def _is_text(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _context_problem(column: Any) -> str | None:
    if not isinstance(column, ColumnContext):
        return "The column context is missing or not a column context."
    for coordinate in (column.connection_name, column.schema_name, column.table_name, column.column_name):
        if not _is_text(coordinate):
            return "The column context has a missing or invalid coordinate."
    for label in (column.detected_type, column.classification):
        if label is not None and not isinstance(label, str):
            return "The column context has an invalid type or classification label."
    return None


def _rule_problems(rule: Any) -> tuple[str, ...]:
    """Everything wrong with a rule, using the shared invariants plus evaluator-level checks. Never raises."""
    if not isinstance(rule, PolicyRule):
        return ("Not a policy rule.",)
    problems: list[str] = []
    try:
        problems.extend(rule.violations())
        if type(rule.id) is not int:
            problems.append("The policy id is not an integer.")
        if type(rule.version) is not int:
            problems.append("The policy version is not an integer.")
        if type(rule.is_active) is not bool:
            problems.append("The active flag is not a boolean.")
        for scope in (rule.connection_name, rule.schema_name, rule.table_name, rule.column_name):
            if scope is not None and not isinstance(scope, str):
                problems.append("A scope field is not text.")
                break
        if rule.decision is Decision.MASK and _is_text(rule.strategy):
            try:
                REGISTRY.validate_params(rule.strategy, rule.strategy_params, detected_type=rule.detected_type)
            except StrategyParamError:
                problems.append("The masking strategy or its parameters are not valid.")
    except Exception:  # a malformed object must never escape as an exception
        problems.append("The rule could not be inspected.")
    return tuple(problems)


def _could_apply(rule: PolicyRule, role: str, column: ColumnContext) -> bool:
    """Whether the rule's role, scope and selectors match. On any doubt about a malformed rule: ``True`` (fail closed)."""
    try:
        if rule.role != role and rule.role != WILDCARD_ROLE:
            return False
        if rule.connection_name is not None and (
            not isinstance(rule.connection_name, str)
            or rule.connection_name.casefold() != column.connection_name.casefold()
        ):
            return False
        for expected, actual in (
            (rule.schema_name, column.schema_name),
            (rule.table_name, column.table_name),
            (rule.column_name, column.column_name),
        ):
            if expected is not None and expected != actual:
                return False
        if rule.detected_type is not None and rule.detected_type != column.detected_type:
            return False
        if rule.classification is not None and rule.classification != column.classification:
            return False
        return True
    except Exception:
        return True


# ---------------------------------------------------------------------------------------------------------------
# ranking
# ---------------------------------------------------------------------------------------------------------------
def _protection(rule: PolicyRule) -> int:
    if rule.decision is not Decision.MASK:
        return _NO_PROTECTION
    custom_id = rule.strategy_params.get("custom_id") if rule.strategy == "CUSTOM_MASK" else None
    return REGISTRY.protection_rank(rule.strategy, custom_id)


def _keys(rule: PolicyRule) -> tuple[int, ...]:
    """Ranking tuple; a larger tuple wins. The last key is negated so that the *lowest* id wins."""
    return (
        int(rule.tier),
        rule.selector_count,
        1 if rule.has_exact_role else 0,
        rule.decision.severity,
        rule.priority,
        _protection(rule),
        -rule.id,
    )


def _candidate(rule: PolicyRule) -> Candidate:
    return Candidate(
        policy_id=rule.id,
        policy_version=rule.version,
        tier=rule.tier,
        selector_count=rule.selector_count,
        exact_role=rule.has_exact_role,
        decision=rule.decision,
        priority=rule.priority,
        protection_rank=_protection(rule),
    )


def _behaviour(rule: PolicyRule) -> tuple[Any, ...]:
    return (rule.decision, rule.strategy, tuple(sorted(rule.strategy_params.items())))


def _same_rule(a: PolicyRule, b: PolicyRule) -> bool:
    return a == b


def _is_ambiguous(ranked: list[PolicyRule]) -> bool:
    """True when the winner's outcome depended on severity or on the final id tie-break.

    * another candidate ties with the winner on keys 1-3 (tier, selectors, role exactness) but has a *different
      decision* - the rules contradict each other and severity settled it; or
    * another candidate ties on keys 1-6 but would produce a different masking outcome (different strategy or
      parameters) - only the policy id separated them.
    """
    if len(ranked) < 2:
        return False
    winner = ranked[0]
    head = _keys(winner)[:3]
    for other in ranked[1:]:
        k = _keys(other)
        if k[:3] != head:
            continue
        if other.decision is not winner.decision:
            return True
        if k[:6] == _keys(winner)[:6] and _behaviour(other) != _behaviour(winner):
            return True
    return False


def _deciding_criterion(ranked: list[PolicyRule]) -> str | None:
    if len(ranked) < 2:
        return None
    a, b = _keys(ranked[0]), _keys(ranked[1])
    for name, x, y in zip(CRITERIA, a, b):
        if x != y:
            return name
    return None  # unreachable for distinct ids (the last key differs)


_CRITERION_TEXT = {
    "location_tier": "its location scope is more specific",
    "selector_count": "it has more type/classification selectors",
    "role_exactness": "it names the exact role instead of a wildcard",
    "severity": "it is the more restrictive decision at equal specificity",
    "priority": "it has the higher priority among equally specific, equally severe rules",
    "protection_rank": "its masking strategy is more protective",
    "policy_id": "it has the lowest policy id among otherwise identical rules",
}


# ---------------------------------------------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------------------------------------------
def explain(role: str, column: ColumnContext, rules: Iterable[PolicyRule]) -> Evaluation:
    """Evaluate and return the decision with identifier-only reasoning. Never raises; never mutates its inputs."""
    try:
        return _evaluate(role, column, rules)
    except Exception:  # fail closed on anything unforeseen
        return _error("The evaluation failed unexpectedly; access is denied.")


def evaluate(role: str, column: ColumnContext, rules: Sequence[PolicyRule]) -> PolicyDecision:
    """The decision for ``role`` on ``column`` given ``rules``. See the module docstring for the guarantees."""
    return explain(role, column, rules).decision


def _evaluate(role: Any, column: Any, rules: Any) -> Evaluation:
    if not isinstance(role, str) or role not in KNOWN_ROLES:
        return _error("The role is missing, unknown or not permitted for evaluation.")
    problem = _context_problem(column)
    if problem is not None:
        return _error(problem)
    if rules is None or isinstance(rules, (str, bytes)):
        return _error("The policy set is missing or not a collection of rules.")
    rule_list = list(rules)  # a copy: the caller's collection is never touched

    valid: list[PolicyRule] = []
    invalid_ids: list[int] = []
    unattributable = False
    for rule in rule_list:
        if not isinstance(rule, PolicyRule):
            unattributable = True  # cannot tell whether it applies, so it must not be ignored
            continue
        if rule.is_active is False:
            continue  # an inactive rule never participates (and, being inactive, cannot be a risk)
        if _rule_problems(rule):
            if _could_apply(rule, role, column):
                if type(rule.id) is int:
                    invalid_ids.append(rule.id)
                else:
                    unattributable = True
            continue
        if _could_apply(rule, role, column):
            valid.append(rule)

    if unattributable or invalid_ids:
        ids = tuple(sorted(set(invalid_ids)))
        return _error(
            "An applicable policy is invalid or contradictory; access is denied.",
            invalid_ids=ids,
            candidate_count=len(valid) + len(ids),
        )

    if valid:
        return _select(valid)
    return _default(column)


def _select(applicable: list[PolicyRule]) -> Evaluation:
    ids = [r.id for r in applicable]
    if len(set(ids)) != len(ids):
        # the same id more than once: identical copies are harmless, differing ones are contradictory
        by_id: dict[int, PolicyRule] = {}
        for r in applicable:
            if r.id in by_id and not _same_rule(by_id[r.id], r):
                return _error(
                    "Two applicable policies share an id but differ; access is denied.",
                    invalid_ids=(r.id,),
                    candidate_count=len(applicable),
                )
            by_id[r.id] = r
        applicable = list(by_id.values())

    ranked = sorted(applicable, key=_keys, reverse=True)  # new list; best first
    winner = ranked[0]
    ambiguous = _is_ambiguous(ranked)
    criterion = _deciding_criterion(ranked)
    if winner.decision is Decision.MASK:
        strategy = winner.strategy
        params = REGISTRY.validate_params(strategy, winner.strategy_params, detected_type=winner.detected_type)
    else:
        strategy, params = None, {}
    decision = PolicyDecision(
        winner.decision,
        DecisionSource.POLICY,
        ReasonCode.POLICY_MATCH,
        strategy=strategy,
        strategy_params=params,
        policy_id=winner.id,
        policy_version=winner.version,
        candidate_count=len(ranked),
        ambiguous=ambiguous,
    )
    reasoning = [f"Policy {winner.id} (version {winner.version}) selected from {len(ranked)} applicable rule(s)."]
    if criterion is not None:
        reasoning.append(f"It won because {_CRITERION_TEXT[criterion]}.")
    if ambiguous:
        reasoning.append("Applicable rules conflicted; the more restrictive or lower-id rule was applied.")
    return Evaluation(decision, Explanation(decision, tuple(_candidate(r) for r in ranked)), criterion, tuple(reasoning))


def _default(column: ColumnContext) -> Evaluation:
    """No policy applies: fail-closed defaults by classification state (the same for every role)."""
    label = column.classification
    if label is None:
        reason, text = ReasonCode.UNCLASSIFIED_DENY, "No policy applies and the column has no classification."
    elif label == CLASSIFICATION_UNAVAILABLE:
        reason, text = (
            ReasonCode.CLASSIFICATION_UNAVAILABLE_DENY,
            "No policy applies and the classification could not be determined.",
        )
    elif label not in CLASSIFICATIONS:
        reason, text = (
            ReasonCode.CLASSIFICATION_UNKNOWN_DENY,
            "No policy applies and the classification is not recognised.",
        )
    elif label in SENSITIVE_CLASSIFICATIONS:
        reason, text = ReasonCode.NO_POLICY_DENY, "No policy applies to this sensitive column."
    else:  # NON_SENSITIVE
        allow = PolicyDecision(Decision.ALLOW, DecisionSource.DEFAULT, ReasonCode.NON_SENSITIVE_DEFAULT_ALLOW)
        return Evaluation(
            allow, Explanation(allow), None, ("No policy applies and the column is classified non-sensitive.",)
        )
    decision = _deny(DecisionSource.DEFAULT, reason)
    return Evaluation(decision, Explanation(decision), None, (text,))
