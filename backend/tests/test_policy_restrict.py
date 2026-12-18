"""Phase 4A.2 - ``most_restrictive``: risk may only tighten a policy decision, and unusable risk input fails closed."""

from __future__ import annotations

import inspect
import itertools
import math

import pytest

from app.services.policy import restrict as R
from app.services.policy.restrict import (
    Restriction,
    RestrictionReason,
    most_restrictive,
)
from app.services.policy.strategies import REGISTRY
from app.services.policy.types import Decision, DecisionSource, PolicyDecision, ReasonCode

ALLOW_D = PolicyDecision(Decision.ALLOW, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, policy_id=11, policy_version=3,
                         candidate_count=2)
DENY_D = PolicyDecision(Decision.DENY, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, policy_id=12, policy_version=2)
DEFAULT_ALLOW = PolicyDecision(Decision.ALLOW, DecisionSource.DEFAULT, ReasonCode.NON_SENSITIVE_DEFAULT_ALLOW)

BUILTIN = ["FULL_MASK", "HASH_MASK", "EMAIL_MASK", "PARTIAL_MASK"]  # CUSTOM_MASK has an empty allow-list in 4A


def mask_d(strategy: str, **extra) -> PolicyDecision:
    return PolicyDecision(Decision.MASK, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, strategy=strategy,
                          strategy_params=REGISTRY.validate_params(strategy, {}), policy_id=13, policy_version=1, **extra)


POLICY_DECISIONS = [ALLOW_D, DENY_D, DEFAULT_ALLOW, *(mask_d(s) for s in BUILTIN)]

VALID_FLOORS = [
    Restriction(Decision.ALLOW),
    Restriction(Decision.ALLOW, reason_code="RISK_NORMAL"),
    Restriction(Decision.DENY),
    Restriction(Decision.DENY, reason_code="RISK_CRITICAL"),
    Restriction(Decision.MASK),
    Restriction(Decision.MASK, reason_code="RISK_ELEVATED"),
    *(Restriction(Decision.MASK, strategy=s) for s in BUILTIN),
]

# everything that is not a usable floor: missing, wrong type, scores/events, inconsistent or unknown content
MALFORMED_FLOORS = [
    None, "DENY", "ALLOW", "MASK", 0, 1, 99, 0.5, math.nan, math.inf, -1, True, False, [], {}, [Decision.ALLOW],
    {"decision": "ALLOW"}, {"score": 5}, {"risk_score": 0}, ("ALLOW",), object(), Decision.ALLOW, Decision.DENY,
    Restriction("ALLOW"),  # type: ignore[arg-type]
    Restriction(None),  # type: ignore[arg-type]
    Restriction(Decision.ALLOW, strategy="FULL_MASK"),
    Restriction(Decision.DENY, strategy="FULL_MASK"),
    Restriction(Decision.MASK, strategy="NOPE"),
    Restriction(Decision.MASK, strategy="full_mask"),
    Restriction(Decision.MASK, strategy="CUSTOM_MASK"),
    Restriction(Decision.MASK, strategy=5),  # type: ignore[arg-type]
    Restriction(Decision.MASK, strategy=["FULL_MASK"]),  # type: ignore[arg-type]
    Restriction(Decision.ALLOW, reason_code="free text with spaces"),
    Restriction(Decision.ALLOW, reason_code="lowercase"),
    Restriction(Decision.ALLOW, reason_code="X" * 41),
    Restriction(Decision.ALLOW, reason_code=""),
    Restriction(Decision.ALLOW, reason_code=5),  # type: ignore[arg-type]
    Restriction(Decision.DENY, reason_code="has-dash"),
]


def severity(d: PolicyDecision) -> int:
    return d.decision.severity


def rank(d: PolicyDecision) -> int:
    return REGISTRY.protection_rank(d.strategy) if d.decision is Decision.MASK else 0


# ---- the full lattice, exhaustively ------------------------------------------------------------------------------
@pytest.mark.parametrize("policy", POLICY_DECISIONS, ids=lambda d: f"{d.decision.value}-{d.strategy}")
@pytest.mark.parametrize("floor", VALID_FLOORS, ids=lambda f: f"{f.decision.value}-{f.strategy}-{f.reason_code}")
def test_result_is_never_less_restrictive_than_either_input(policy, floor):
    out = most_restrictive(policy, floor)
    assert severity(out.decision) >= severity(policy)
    assert severity(out.decision) >= floor.decision.severity
    if out.decision.decision is Decision.ALLOW:
        assert policy.decision is Decision.ALLOW and floor.decision is Decision.ALLOW
    if policy.decision is Decision.MASK and floor.decision is Decision.MASK:
        assert out.decision.decision is Decision.MASK
        assert rank(out.decision) >= rank(policy)
        assert rank(out.decision) >= REGISTRY.protection_rank(floor.strategy or "FULL_MASK")
    # the policy decision is preserved untouched
    assert out.original is policy
    assert out.tightened is (out.decision != policy)


@pytest.mark.parametrize("policy", POLICY_DECISIONS, ids=lambda d: f"{d.decision.value}-{d.strategy}")
@pytest.mark.parametrize("floor", VALID_FLOORS, ids=lambda f: f"{f.decision.value}-{f.strategy}-{f.reason_code}")
def test_idempotent(policy, floor):
    once = most_restrictive(policy, floor).decision
    twice = most_restrictive(once, floor).decision
    assert (twice.decision, twice.strategy, dict(twice.strategy_params)) == (
        once.decision, once.strategy, dict(once.strategy_params))


@pytest.mark.parametrize("policy", POLICY_DECISIONS, ids=lambda d: f"{d.decision.value}-{d.strategy}")
def test_a_floor_of_allow_leaves_the_policy_decision_unchanged(policy):
    out = most_restrictive(policy, Restriction(Decision.ALLOW))
    assert out.decision == policy and out.tightened is False


def test_commutative_on_severity_when_both_sides_are_plain_decisions():
    for a, b in itertools.product(Decision, repeat=2):
        policy = {Decision.ALLOW: ALLOW_D, Decision.DENY: DENY_D, Decision.MASK: mask_d("FULL_MASK")}[a]
        as_floor = most_restrictive(
            {Decision.ALLOW: ALLOW_D, Decision.DENY: DENY_D, Decision.MASK: mask_d("FULL_MASK")}[b],
            Restriction(a, "FULL_MASK" if a is Decision.MASK else None),
        )
        direct = most_restrictive(policy, Restriction(b, "FULL_MASK" if b is Decision.MASK else None))
        assert as_floor.decision.decision is direct.decision.decision is max(a, b, key=lambda d: d.severity)


# ---- specific semantics ------------------------------------------------------------------------------------------
def test_allow_with_mask_floor_becomes_that_mask_defaulting_to_full_mask():
    out = most_restrictive(ALLOW_D, Restriction(Decision.MASK))
    assert (out.decision.decision, out.decision.strategy) == (Decision.MASK, "FULL_MASK")
    assert out.restriction is RestrictionReason.TIGHTENED_TO_MASK and out.tightened
    assert dict(out.decision.strategy_params) == {"mask_char": "*"}
    out = most_restrictive(ALLOW_D, Restriction(Decision.MASK, "PARTIAL_MASK", "RISK_ELEVATED"))
    assert out.decision.strategy == "PARTIAL_MASK" and out.floor_reason_code == "RISK_ELEVATED"


def test_allow_with_deny_floor_becomes_deny_keeping_policy_provenance():
    out = most_restrictive(ALLOW_D, Restriction(Decision.DENY, reason_code="RISK_CRITICAL"))
    assert out.decision.decision is Decision.DENY and out.decision.strategy is None
    assert out.decision.strategy_params == {}
    assert (out.decision.policy_id, out.decision.policy_version) == (11, 3)
    assert out.restriction is RestrictionReason.TIGHTENED_TO_DENY and out.floor_reason_code == "RISK_CRITICAL"
    assert out.original is ALLOW_D and ALLOW_D.decision is Decision.ALLOW  # original untouched


def test_mask_with_deny_floor_becomes_deny_and_never_allow():
    out = most_restrictive(mask_d("PARTIAL_MASK"), Restriction(Decision.DENY))
    assert out.decision.decision is Decision.DENY and out.decision.strategy is None


@pytest.mark.parametrize("weak, strong", [("PARTIAL_MASK", "EMAIL_MASK"), ("PARTIAL_MASK", "FULL_MASK"),
                                          ("EMAIL_MASK", "HASH_MASK"), ("HASH_MASK", "FULL_MASK")])
def test_mask_floor_with_a_stronger_strategy_strengthens_the_mask(weak, strong):
    out = most_restrictive(mask_d(weak), Restriction(Decision.MASK, strong))
    assert out.decision.strategy == strong and out.restriction is RestrictionReason.MASK_STRENGTHENED
    assert out.tightened and out.original.strategy == weak
    assert dict(out.decision.strategy_params) == REGISTRY.validate_params(strong, {})


@pytest.mark.parametrize("strong, weak", [("EMAIL_MASK", "PARTIAL_MASK"), ("FULL_MASK", "PARTIAL_MASK"),
                                          ("HASH_MASK", "EMAIL_MASK"), ("FULL_MASK", "HASH_MASK")])
def test_mask_floor_with_a_weaker_strategy_never_weakens_the_policy_mask(strong, weak):
    policy = mask_d(strong)
    out = most_restrictive(policy, Restriction(Decision.MASK, weak))
    assert out.decision == policy and out.tightened is False and out.restriction is RestrictionReason.NO_TIGHTENING


def test_equal_protection_keeps_the_policy_decision_and_its_parameters():
    policy = PolicyDecision(Decision.MASK, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, strategy="PARTIAL_MASK",
                            strategy_params={"keep_first": 0, "keep_last": 2, "mask_char": "#"}, policy_id=5)
    out = most_restrictive(policy, Restriction(Decision.MASK, "PARTIAL_MASK"))
    assert out.decision is policy and out.decision.strategy_params["keep_last"] == 2


def test_policy_deny_stays_deny_unchanged_for_every_floor_valid_or_not():
    for floor in [*VALID_FLOORS, *MALFORMED_FLOORS]:
        out = most_restrictive(DENY_D, floor)  # type: ignore[arg-type]
        assert out.decision is DENY_D and out.decision.decision is Decision.DENY
        assert out.restriction is RestrictionReason.POLICY_ALREADY_DENY and out.tightened is False


def test_mask_never_becomes_allow_under_any_input():
    for policy in (mask_d(s) for s in BUILTIN):
        for floor in [*VALID_FLOORS, *MALFORMED_FLOORS]:
            out = most_restrictive(policy, floor)  # type: ignore[arg-type]
            assert out.decision.decision in (Decision.MASK, Decision.DENY)


def test_nothing_ever_becomes_allow_unless_policy_and_floor_both_allow():
    for policy in POLICY_DECISIONS:
        for floor in [*VALID_FLOORS, *MALFORMED_FLOORS]:
            out = most_restrictive(policy, floor)  # type: ignore[arg-type]
            if out.decision.decision is Decision.ALLOW:
                assert policy.decision is Decision.ALLOW
                assert isinstance(floor, Restriction) and floor.decision is Decision.ALLOW
                assert out.decision == policy


# ---- missing / malformed / unavailable risk input fails closed ---------------------------------------------------------
@pytest.mark.parametrize("policy", [ALLOW_D, DEFAULT_ALLOW, *(mask_d(s) for s in BUILTIN)],
                         ids=lambda d: f"{d.decision.value}-{d.strategy}")
def test_missing_floor_fails_closed(policy):
    out = most_restrictive(policy, None)
    assert out.decision.decision is Decision.DENY and out.tightened is True
    assert out.restriction is RestrictionReason.FLOOR_MISSING_DENY
    assert out.decision.source is DecisionSource.ERROR and out.decision.reason_code is ReasonCode.EVALUATION_ERROR_DENY
    assert out.decision.strategy is None and out.original is policy


@pytest.mark.parametrize("policy", [ALLOW_D, DEFAULT_ALLOW, *(mask_d(s) for s in BUILTIN)],
                         ids=lambda d: f"{d.decision.value}-{d.strategy}")
@pytest.mark.parametrize("floor", [f for f in MALFORMED_FLOORS if f is not None], ids=repr)
def test_malformed_floor_fails_closed(policy, floor):
    out = most_restrictive(policy, floor)  # type: ignore[arg-type]
    assert out.decision.decision is Decision.DENY and out.tightened is True
    assert out.restriction is RestrictionReason.FLOOR_INVALID_DENY
    assert out.original is policy


@pytest.mark.parametrize("bad", [None, "DENY", 5, {}, object(), Decision.ALLOW])
def test_invalid_policy_decision_fails_closed_to_deny(bad):
    for floor in (Restriction(Decision.ALLOW), None, Restriction(Decision.DENY)):
        out = most_restrictive(bad, floor)  # type: ignore[arg-type]
        assert out.decision.decision is Decision.DENY and out.original is None
        assert out.restriction is RestrictionReason.POLICY_DECISION_INVALID_DENY


def test_inconsistent_policy_decisions_fail_closed():
    cases = [
        PolicyDecision(Decision.MASK, DecisionSource.POLICY, ReasonCode.POLICY_MATCH),  # MASK without a strategy
        PolicyDecision(Decision.MASK, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, strategy="NOPE"),
        PolicyDecision(Decision.ALLOW, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, strategy="FULL_MASK"),
        PolicyDecision(Decision.DENY, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, strategy="FULL_MASK"),
    ]
    for bad in cases:
        out = most_restrictive(bad, Restriction(Decision.ALLOW))
        assert out.decision.decision is Decision.DENY
        assert out.restriction is RestrictionReason.POLICY_DECISION_INVALID_DENY


def test_never_raises():
    class Boom:
        def __getattr__(self, name):
            raise RuntimeError("boom")

    for policy in (Boom(), ALLOW_D, mask_d("FULL_MASK")):
        for floor in (Boom(), None, Restriction(Decision.MASK, "FULL_MASK")):
            out = most_restrictive(policy, floor)  # type: ignore[arg-type]
            if not isinstance(policy, PolicyDecision) or not isinstance(floor, Restriction):
                assert out.decision.decision is Decision.DENY


# ---- inputs, safety of the reasoning ----------------------------------------------------------------------------------
def test_inputs_are_not_mutated():
    policy = mask_d("PARTIAL_MASK")
    floor = Restriction(Decision.MASK, "FULL_MASK", "RISK_ELEVATED")
    before = (repr(policy), repr(floor))
    most_restrictive(policy, floor)
    most_restrictive(ALLOW_D, floor)
    assert (repr(policy), repr(floor)) == before


def test_result_exposes_codes_and_identifiers_only():
    out = most_restrictive(ALLOW_D, Restriction(Decision.DENY, reason_code="RISK_CRITICAL"))
    text = repr(out)
    assert "RISK_CRITICAL" in text and "TIGHTENED_TO_DENY" in text
    # a floor cannot smuggle free text (which could carry data) into the result
    leak = most_restrictive(ALLOW_D, Restriction(Decision.DENY, reason_code="alice@example.com 4111-1111"))
    assert "alice" not in repr(leak) and "4111" not in repr(leak)
    assert leak.floor_reason_code is None


# ---- independence from the evaluator and from any risk calculation -----------------------------------------------------
def test_signature_takes_a_decision_and_a_restriction_not_a_score_or_event():
    assert list(inspect.signature(most_restrictive).parameters) == ["policy_decision", "floor"]
    assert [f for f in Restriction.__dataclass_fields__] == ["decision", "strategy", "reason_code"]


def test_restrict_module_computes_no_risk():
    names = {n for n in dir(R) if not n.startswith("_")}
    assert not {n for n in names if "score" in n.lower() or "event" in n.lower() or "leaderboard" in n.lower()}
