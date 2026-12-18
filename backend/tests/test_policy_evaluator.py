"""Phase 4A.2 - the pure policy evaluator: conflict resolution, fail-closed behaviour, role neutrality, no leakage."""

from __future__ import annotations

import ast
import inspect
import itertools
import random
from pathlib import Path

import pytest

from app.models.meta import ROLES
from app.services.policy import evaluator as E
from app.services.policy.evaluator import CLASSIFICATION_UNAVAILABLE, CRITERIA, evaluate, explain
from app.services.policy.types import (
    CLASSIFICATIONS,
    ColumnContext,
    Decision,
    DecisionSource,
    LocationTier,
    PolicyDecision,
    PolicyRule,
    ReasonCode,
)

CONN = "saffron_bank_sqlite"
ALL_ROLES = ("Admin", "Support", "Analyst")
JUSTIFICATION = "Approved by the data protection officer"


def ctx(**overrides) -> ColumnContext:
    base = dict(
        connection_name=CONN, schema_name="main", table_name="kyc_records", column_name="aadhaar_no",
        detected_type="AADHAAR", classification="PII_HIGH",
    )
    base.update(overrides)
    return ColumnContext(**base)


_SCOPES = {
    "global": {},
    "connection": {"connection_name": CONN},
    "schema": {"connection_name": CONN, "schema_name": "main"},
    "table": {"connection_name": CONN, "schema_name": "main", "table_name": "kyc_records"},
    "column": {"connection_name": CONN, "schema_name": "main", "table_name": "kyc_records",
               "column_name": "aadhaar_no"},
}


def rule(rid: int, decision: Decision, *, role="Support", tier="column", detected_type=None, classification=None,
         strategy=None, params=None, priority=100, active=True, **extra) -> PolicyRule:
    fields = dict(
        id=rid, name=f"policy-{rid}", role=role, decision=decision, detected_type=detected_type,
        classification=classification, strategy=strategy, strategy_params=params or {}, priority=priority,
        is_active=active, version=1,
    )
    fields.update(_SCOPES[tier])
    if decision is Decision.ALLOW:
        fields.setdefault("justification", JUSTIFICATION)
        if tier == "global":  # an ALLOW must be connection-scoped
            fields["connection_name"] = CONN
    fields.update(extra)
    return PolicyRule(**fields)


def deny(rid, **kw):
    return rule(rid, Decision.DENY, **kw)


def allow(rid, role="Admin", **kw):
    return rule(rid, Decision.ALLOW, role=role, **kw)


def mask(rid, strategy="PARTIAL_MASK", params=None, **kw):
    return rule(rid, Decision.MASK, strategy=strategy, params=params, **kw)


def winner_of(role, rules, column=None):
    return evaluate(role, column or ctx(), rules)


# =================================================================================================================
# 1. every ranking criterion independently decides a tie
#    (the winner is worse than the loser on every *later* key, so only the tested key can explain the result)
# =================================================================================================================
def test_criteria_names_follow_the_approved_order():
    assert CRITERIA == (
        "location_tier", "selector_count", "role_exactness", "severity", "priority", "protection_rank", "policy_id",
    )


def _assert_decides(win, lose, criterion):
    for rules in (
        [win, lose], [lose, win],
    ):
        ev = explain("Support", ctx(), rules)
        assert ev.decision.policy_id == win.id, (criterion, ev.reasoning)
        assert ev.deciding_criterion == criterion
        assert [c.policy_id for c in ev.explanation.candidates] == [win.id, lose.id]


@pytest.mark.parametrize(
    "upper, lower",
    [("column", "table"), ("table", "schema"), ("schema", "connection"), ("connection", "global")],
)
def test_1_location_tier_decides_before_everything_else(upper, lower):
    win = mask(9, role="*", tier=upper, priority=0)  # weaker on every later key
    lose = deny(1, role="Support", tier=lower, priority=1000, detected_type="AADHAAR", classification="PII_HIGH")
    _assert_decides(win, lose, "location_tier")


def test_1b_a_broad_allow_never_beats_a_narrow_deny():
    broad = allow(1, role="Support", tier="connection", priority=1000)
    narrow = deny(9, role="Support", tier="column", priority=0)
    assert winner_of("Support", [broad, narrow]).decision is Decision.DENY


def test_2_selector_count_decides_after_location():
    win = mask(9, role="*", detected_type="AADHAAR", priority=0)
    lose = deny(1, role="Support", priority=1000)
    _assert_decides(win, lose, "selector_count")
    win2 = mask(9, role="*", detected_type="AADHAAR", classification="PII_HIGH", priority=0)
    lose2 = deny(1, role="Support", detected_type="AADHAAR", priority=1000)
    _assert_decides(win2, lose2, "selector_count")


def test_3_exact_role_beats_wildcard_even_against_a_more_severe_wildcard():
    win = mask(9, role="Support", priority=0)
    lose = deny(1, role="*", priority=1000)
    _assert_decides(win, lose, "role_exactness")


@pytest.mark.parametrize(
    "winning, losing",
    [
        (Decision.DENY, Decision.MASK),
        (Decision.MASK, Decision.ALLOW),
        (Decision.DENY, Decision.ALLOW),
    ],
)
def test_4_severity_decides_at_equal_specificity_whatever_the_priority(winning, losing):
    def build(rid, decision, priority):
        if decision is Decision.MASK:
            return mask(rid, strategy="FULL_MASK", priority=priority)
        if decision is Decision.ALLOW:
            return allow(rid, role="Support", priority=priority)
        return deny(rid, priority=priority)

    win = build(9, winning, 0)
    lose = build(1, losing, 1000)  # higher priority, lower id, (stronger mask) - none of it can matter
    _assert_decides(win, lose, "severity")


def test_4b_priority_one_thousand_allow_cannot_override_priority_zero_deny():
    assert winner_of("Support", [allow(1, role="Support", priority=1000), deny(2, priority=0)]).decision is Decision.DENY
    assert winner_of("Support", [allow(1, role="Support", priority=1000), mask(2, priority=0)]).decision is Decision.MASK
    assert winner_of("Support", [mask(1, priority=1000), deny(2, priority=0)]).decision is Decision.DENY


def test_5_priority_decides_between_equal_severity_rules_before_protection_rank():
    win = mask(9, strategy="PARTIAL_MASK", priority=500)  # weaker mask, higher priority
    lose = mask(1, strategy="FULL_MASK", priority=100)
    _assert_decides(win, lose, "priority")
    d = winner_of("Support", [win, lose])
    assert d.strategy == "PARTIAL_MASK"


def test_5b_priority_orders_same_decision_rules_of_any_kind():
    assert winner_of("Support", [deny(2, priority=10), deny(1, priority=20)]).policy_id == 1
    assert winner_of("Support", [deny(1, priority=10), deny(2, priority=20)]).policy_id == 2
    a, b = allow(1, role="Support", priority=5), allow(2, role="Support", priority=6)
    assert winner_of("Support", [a, b]).policy_id == 2


def test_6_protection_rank_decides_at_equal_priority():
    win = mask(9, strategy="FULL_MASK")
    lose = mask(1, strategy="PARTIAL_MASK")
    _assert_decides(win, lose, "protection_rank")


@pytest.mark.parametrize(
    "stronger, weaker",
    [("FULL_MASK", "HASH_MASK"), ("HASH_MASK", "EMAIL_MASK"), ("FULL_MASK", "PARTIAL_MASK"),
     ("HASH_MASK", "PARTIAL_MASK"), ("EMAIL_MASK", "PARTIAL_MASK")],
)
def test_6b_protection_rank_order(stronger, weaker):
    typ = "EMAIL"
    win = mask(9, strategy=stronger, detected_type=typ)
    lose = mask(1, strategy=weaker, detected_type=typ)
    assert winner_of("Support", [lose, win], ctx(detected_type=typ)).strategy == stronger


def test_7_lowest_policy_id_is_the_final_tie_break():
    win = deny(3)
    lose = deny(8)
    _assert_decides(win, lose, "policy_id")
    ev = explain("Support", ctx(), [deny(8), deny(3), deny(5)])
    assert ev.decision.policy_id == 3
    assert [c.policy_id for c in ev.explanation.candidates] == [3, 5, 8]


def test_7b_equal_masks_with_different_params_use_lowest_id_and_are_flagged_ambiguous():
    a = mask(7, params={"keep_last": 4})
    b = mask(4, params={"keep_last": 2})
    d = winner_of("Support", [a, b])
    assert d.policy_id == 4 and d.ambiguous is True and d.strategy_params["keep_last"] == 2
    # identical behaviour is not an ambiguity
    assert winner_of("Support", [mask(7), mask(4)]).ambiguous is False


def test_each_key_only_matters_when_all_earlier_keys_tie():
    # a lower-tier rule is better on keys 2..7 but still loses to the higher tier (1 beats 2-7), and so on down
    rules = [
        mask(10, role="*", tier="column", priority=0),
        deny(1, tier="table", detected_type="AADHAAR", classification="PII_HIGH", priority=1000),
    ]
    assert winner_of("Support", rules).policy_id == 10


def test_full_ranking_with_many_rules_is_total():
    rules = [
        deny(1, role="*", tier="global"),
        deny(2, role="*", tier="connection"),
        mask(3, role="Support", tier="schema"),
        mask(4, role="Support", tier="table", strategy="FULL_MASK"),
        mask(5, role="Support", tier="table", strategy="PARTIAL_MASK", detected_type="AADHAAR"),
        allow(6, role="Support", tier="column", priority=1),
        deny(7, role="Support", tier="column", priority=1000),
    ]
    ev = explain("Support", ctx(), rules)
    assert ev.decision.policy_id == 7  # column tier, exact role, DENY outranks the ALLOW of the same specificity
    assert [c.policy_id for c in ev.explanation.candidates] == [7, 6, 5, 4, 3, 2, 1]


# =================================================================================================================
# 2. determinism
# =================================================================================================================
def test_result_is_identical_for_every_permutation_of_the_rules():
    rules = [
        allow(1, role="Support", tier="connection", priority=300),
        mask(2, tier="table", strategy="HASH_MASK"),
        mask(3, tier="table", strategy="PARTIAL_MASK", priority=500),
        deny(4, role="*", tier="schema"),
        mask(5, tier="table", strategy="FULL_MASK", priority=500),
    ]
    results = {repr(explain("Support", ctx(), list(p))) for p in itertools.permutations(rules)}
    assert len(results) == 1


def test_result_is_identical_under_seeded_shuffles_of_a_larger_set():
    rng = random.Random(20261213)
    rules = [
        mask(i, strategy=rng.choice(["FULL_MASK", "HASH_MASK", "PARTIAL_MASK"]), priority=rng.choice([0, 100, 100, 500]),
             tier=rng.choice(["connection", "schema", "table", "column"]), role=rng.choice(["Support", "*"]))
        for i in range(1, 40)
    ] + [deny(100 + i, tier=rng.choice(["table", "column"]), role=rng.choice(["Support", "*"])) for i in range(10)]
    reference = repr(explain("Support", ctx(), rules))
    for _ in range(50):
        shuffled = rules[:]
        rng.shuffle(shuffled)
        assert repr(explain("Support", ctx(), shuffled)) == reference


def test_accepts_any_iterable_and_tuple_or_generator_gives_the_same_answer():
    rules = [deny(1), mask(2, tier="table")]
    expected = evaluate("Support", ctx(), rules)
    assert evaluate("Support", ctx(), tuple(rules)) == expected
    assert evaluate("Support", ctx(), (r for r in rules)) == expected  # type: ignore[arg-type]


def test_adding_an_unrelated_rule_never_changes_the_result():
    base = [mask(1, tier="table"), deny(2, role="*", tier="schema")]
    expected = winner_of("Support", base)
    unrelated = [
        deny(50, role="Analyst"), deny(51, tier="column", column_name="other_col"),
        deny(52, detected_type="PAN"), deny(53, classification="NON_SENSITIVE"),
        deny(54, active=False), allow(55, role="Admin"),
        PolicyRule(id=56, name="other conn", role="Support", decision=Decision.DENY, connection_name="elsewhere"),
    ]
    assert winner_of("Support", base + unrelated) == expected


# =================================================================================================================
# 3. applicability
# =================================================================================================================
def test_inactive_rules_never_participate():
    assert winner_of("Support", [deny(1, active=False)]).reason_code is ReasonCode.NO_POLICY_DENY
    assert winner_of("Support", [mask(1, active=False), mask(2, strategy="FULL_MASK")]).policy_id == 2
    # an inactive DENY cannot block an active ALLOW
    assert winner_of("Admin", [deny(1, role="Admin", active=False), allow(2, role="Admin")]).decision is Decision.ALLOW


def test_role_matching_exact_or_wildcard_only():
    assert winner_of("Support", [mask(1, role="Analyst")]).reason_code is ReasonCode.NO_POLICY_DENY
    assert winner_of("Support", [mask(1, role="*")]).policy_id == 1
    assert winner_of("Analyst", [mask(1, role="Analyst")]).policy_id == 1


def test_connection_is_case_insensitive_but_schema_table_column_are_exact():
    assert winner_of("Support", [mask(1, connection_name=CONN.upper())]).policy_id == 1
    for field in ("schema_name", "table_name", "column_name"):
        kwargs = {field: "MAIN" if field == "schema_name" else "KYC_RECORDS" if field == "table_name" else "AADHAAR_NO"}
        r = mask(1, **kwargs)
        assert winner_of("Support", [r]).reason_code is ReasonCode.NO_POLICY_DENY, field


@pytest.mark.parametrize("tier", ["connection", "schema", "table", "column"])
def test_scope_must_match_every_set_level(tier):
    r = mask(1, tier=tier)
    assert winner_of("Support", [r]).policy_id == 1
    for column in (
        ctx(connection_name="other_connection"), ctx(schema_name="other"), ctx(table_name="other"),
        ctx(column_name="other"),
    ):
        expected_match = (
            (tier == "connection" and column.connection_name == CONN)
            or (tier == "schema" and column.connection_name == CONN and column.schema_name == "main")
            or (tier == "table" and column.table_name == "kyc_records" and column.schema_name == "main"
                and column.connection_name == CONN)
        )
        got = winner_of("Support", [r], column)
        assert (got.policy_id == 1) is expected_match, (tier, column)


def test_selectors_match_the_active_tag_and_an_untagged_column_matches_no_selector():
    by_type = mask(1, detected_type="AADHAAR")
    by_class = mask(2, classification="PII_HIGH")
    assert winner_of("Support", [by_type]).policy_id == 1
    assert winner_of("Support", [by_type], ctx(detected_type="PAN")).reason_code is ReasonCode.NO_POLICY_DENY
    assert winner_of("Support", [by_class], ctx(classification="FINANCIAL_CONFIDENTIAL")).policy_id is None
    untagged = ctx(detected_type=None, classification=None)
    assert winner_of("Support", [by_type, by_class], untagged).reason_code is ReasonCode.UNCLASSIFIED_DENY
    # a selector-less rule does match an untagged column (location scope only)
    assert winner_of("Support", [mask(3)], untagged).policy_id == 3


# =================================================================================================================
# 4. invalid / contradictory rules fail closed
# =================================================================================================================
def _invalid_rules():
    def base(rid=1, **kw):
        fields = dict(id=rid, name="bad", role="Support", decision=Decision.DENY, **_SCOPES["column"])
        fields.update(kw)
        return PolicyRule(**fields)

    return {
        "allow wildcard role": base(decision=Decision.ALLOW, role="*", justification=JUSTIFICATION),
        "allow no justification": base(decision=Decision.ALLOW, role="Admin"),
        "allow short justification": base(decision=Decision.ALLOW, role="Admin", justification="short"),
        "allow no connection": PolicyRule(id=1, name="bad", role="Admin", decision=Decision.ALLOW,
                                          justification=JUSTIFICATION),
        "mask without strategy": base(decision=Decision.MASK),
        "deny with strategy": base(decision=Decision.DENY, strategy="FULL_MASK"),
        "allow with strategy": base(decision=Decision.ALLOW, role="Admin", justification=JUSTIFICATION,
                                    strategy="FULL_MASK"),
        "unknown strategy": base(decision=Decision.MASK, strategy="ROT13"),
        "bad strategy params": base(decision=Decision.MASK, strategy="PARTIAL_MASK", strategy_params={"keep_last": 99}),
        "unknown strategy param": base(decision=Decision.MASK, strategy="FULL_MASK", strategy_params={"x": 1}),
        "strategy unsuited to type": base(decision=Decision.MASK, strategy="EMAIL_MASK", detected_type="AADHAAR"),
        "custom mask not registered": base(decision=Decision.MASK, strategy="CUSTOM_MASK",
                                           strategy_params={"custom_id": "x"}),
        "priority too high": base(priority=1001),
        "priority negative": base(priority=-1),
        "priority bool": base(priority=True),
        "bad classification": base(classification="TOP_SECRET"),
        "scope hierarchy": PolicyRule(id=1, name="bad", role="Support", decision=Decision.DENY,
                                      connection_name=CONN, column_name="aadhaar_no"),
        "id not int": base(rid="1"),  # type: ignore[arg-type]
        "is_active not bool": base(is_active=1),
        "version not int": base(version="1"),  # type: ignore[arg-type]
        "decision not a Decision": base(decision="DENY"),  # type: ignore[arg-type]
        "empty name": base(name=""),
    }


@pytest.mark.parametrize("label", sorted(_invalid_rules()))
@pytest.mark.parametrize("role", ALL_ROLES)
def test_an_applicable_invalid_rule_denies_for_every_role(label, role):
    bad = _invalid_rules()[label]
    if bad.role != "*":  # aim the rule at the role under test; everything else stays as built
        bad = PolicyRule(**{**bad.__dict__, "role": role})
    # a rule whose classification selector is not a real classification can only "apply" to a column carrying that
    # same unrecognised label; every other invalid rule applies through its scope
    column = ctx(classification="TOP_SECRET") if label == "bad classification" else ctx()
    ev = explain(role, column, [bad])
    assert ev.decision.decision is Decision.DENY
    assert ev.decision.reason_code is ReasonCode.EVALUATION_ERROR_DENY
    assert ev.decision.source is DecisionSource.ERROR


def test_a_valid_allow_never_survives_next_to_an_invalid_applicable_rule():
    good = allow(1, role="Admin")
    bad = PolicyRule(id=2, name="bad", role="*", decision=Decision.MASK, **_SCOPES["column"])
    ev = explain("Admin", ctx(), [good, bad])
    assert ev.decision.decision is Decision.DENY and ev.decision.reason_code is ReasonCode.EVALUATION_ERROR_DENY
    assert ev.invalid_policy_ids == (2,)


def test_an_invalid_rule_that_cannot_apply_is_ignored():
    elsewhere = PolicyRule(id=2, name="bad", role="Analyst", decision=Decision.MASK, **_SCOPES["column"])
    other_col = PolicyRule(id=3, name="bad", role="Support", decision=Decision.MASK, connection_name=CONN,
                           schema_name="main", table_name="kyc_records", column_name="other")
    inactive = PolicyRule(id=4, name="bad", role="Support", decision=Decision.MASK, is_active=False, **_SCOPES["column"])
    ev = explain("Support", ctx(), [elsewhere, other_col, inactive, mask(5)])
    assert ev.decision.policy_id == 5 and ev.invalid_policy_ids == ()


def test_non_rule_objects_in_the_collection_fail_closed():
    for junk in (None, "rule", 5, {"id": 1}, object()):
        d = evaluate("Support", ctx(), [mask(1), junk])  # type: ignore[list-item]
        assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR_DENY


@pytest.mark.parametrize("rules", [None, "rules", b"rules", 5, object()])
def test_missing_or_non_collection_rule_set_fails_closed(rules):
    d = evaluate("Support", ctx(), rules)  # type: ignore[arg-type]
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR_DENY


def test_empty_rule_set_applies_defaults_not_an_error():
    assert evaluate("Support", ctx(), []).reason_code is ReasonCode.NO_POLICY_DENY


def test_duplicate_ids_identical_are_tolerated_but_differing_fail_closed():
    r = deny(1)
    assert evaluate("Support", ctx(), [r, r]).policy_id == 1
    clash = mask(1, tier="column")
    d = evaluate("Support", ctx(), [deny(1), clash])
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR_DENY


# contradictory rules --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "a, b, expected",
    [
        (lambda: allow(1, role="Support"), lambda: deny(2), Decision.DENY),
        (lambda: allow(1, role="Support"), lambda: mask(2, strategy="FULL_MASK"), Decision.MASK),
        (lambda: mask(1, strategy="FULL_MASK"), lambda: deny(2), Decision.DENY),
    ],
)
def test_contradictory_rules_at_equal_specificity_resolve_to_the_most_restrictive_and_are_flagged(a, b, expected):
    for rules in ([a(), b()], [b(), a()]):
        d = winner_of("Support", rules)
        assert d.decision is expected and d.ambiguous is True and d.candidate_count == 2


def test_non_conflicting_specificity_is_not_flagged_ambiguous():
    d = winner_of("Support", [allow(1, role="Support", tier="connection"), deny(2, tier="column")])
    assert d.decision is Decision.DENY and d.ambiguous is False


# =================================================================================================================
# 5. role neutrality: Admin has no special path
# =================================================================================================================
@pytest.mark.parametrize("state", [*CLASSIFICATIONS, None, "WHATEVER", CLASSIFICATION_UNAVAILABLE])
def test_admin_gets_exactly_what_other_roles_get_without_an_explicit_rule(state):
    column = ctx(classification=state)
    admin = evaluate("Admin", column, [])
    assert admin == evaluate("Support", column, []) == evaluate("Analyst", column, [])
    if state != "NON_SENSITIVE":
        assert admin.decision is Decision.DENY


def test_admin_receives_raw_access_only_from_an_explicit_exact_role_allow():
    assert evaluate("Admin", ctx(), []).decision is Decision.DENY
    assert evaluate("Admin", ctx(), [allow(1, role="Support")]).decision is Decision.DENY  # someone else's ALLOW
    assert evaluate("Admin", ctx(), [allow(1, role="Analyst")]).decision is Decision.DENY
    d = evaluate("Admin", ctx(), [allow(1, role="Admin")])
    assert d.decision is Decision.ALLOW and d.policy_id == 1 and d.strategy is None


def test_admin_is_subject_to_deny_mask_and_wildcard_rules_like_everyone():
    assert evaluate("Admin", ctx(), [allow(1, role="Admin", tier="connection"), deny(2, role="Admin")]).decision is Decision.DENY
    assert evaluate("Admin", ctx(), [mask(1, role="*", strategy="FULL_MASK")]).strategy == "FULL_MASK"
    assert evaluate("Admin", ctx(), [deny(1, role="*")]).decision is Decision.DENY


@pytest.mark.parametrize("decision_factory", [
    lambda role: allow(1, role=role),
    lambda role: mask(1, role=role, strategy="HASH_MASK"),
    lambda role: deny(1, role=role),
])
def test_every_role_is_treated_identically_by_an_equivalent_rule(decision_factory):
    results = []
    for role in ALL_ROLES:
        d = evaluate(role, ctx(), [decision_factory(role)])
        results.append((d.decision, d.strategy, dict(d.strategy_params), d.reason_code, d.source))
    assert results[0] == results[1] == results[2]


def test_wildcard_role_applies_to_all_roles_identically():
    outcomes = {evaluate(r, ctx(), [mask(1, role="*")]).strategy for r in ALL_ROLES}
    assert outcomes == {"PARTIAL_MASK"}


def test_evaluator_source_has_no_role_specific_branch():
    tree = ast.parse(Path(E.__file__).read_text(encoding="utf-8"))
    names = {"Admin", "Support", "Analyst"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            consts = [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            assert not names.intersection(consts), "the evaluator compares against a specific role"
        if isinstance(node, ast.If):
            assert not any(isinstance(n, ast.Constant) and n.value in names for n in ast.walk(node.test))
    # the only mention of role names is the KNOWN_ROLES allow-list
    mentions = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value in names]
    assert len(mentions) == 3 and len(set(mentions)) == 1


def test_known_roles_match_the_application_roles():
    assert tuple(E.KNOWN_ROLES) == tuple(ROLES)


# =================================================================================================================
# 6. no-match behaviour for every classification state
# =================================================================================================================
@pytest.mark.parametrize("role", ALL_ROLES)
@pytest.mark.parametrize(
    "classification, decision, source, reason",
    [
        ("PII_HIGH", Decision.DENY, DecisionSource.DEFAULT, ReasonCode.NO_POLICY_DENY),
        ("FINANCIAL_CONFIDENTIAL", Decision.DENY, DecisionSource.DEFAULT, ReasonCode.NO_POLICY_DENY),
        ("REVIEW_REQUIRED", Decision.DENY, DecisionSource.DEFAULT, ReasonCode.NO_POLICY_DENY),
        ("NON_SENSITIVE", Decision.ALLOW, DecisionSource.DEFAULT, ReasonCode.NON_SENSITIVE_DEFAULT_ALLOW),
        (None, Decision.DENY, DecisionSource.DEFAULT, ReasonCode.UNCLASSIFIED_DENY),
        (CLASSIFICATION_UNAVAILABLE, Decision.DENY, DecisionSource.DEFAULT, ReasonCode.CLASSIFICATION_UNAVAILABLE_DENY),
        ("TOP_SECRET", Decision.DENY, DecisionSource.DEFAULT, ReasonCode.CLASSIFICATION_UNKNOWN_DENY),
        ("pii_high", Decision.DENY, DecisionSource.DEFAULT, ReasonCode.CLASSIFICATION_UNKNOWN_DENY),
        ("", Decision.DENY, DecisionSource.DEFAULT, ReasonCode.CLASSIFICATION_UNKNOWN_DENY),
    ],
)
def test_no_match_defaults(role, classification, decision, source, reason):
    d = evaluate(role, ctx(classification=classification, detected_type=None), [])
    assert (d.decision, d.source, d.reason_code) == (decision, source, reason)
    assert d.strategy is None and d.policy_id is None and d.candidate_count == 0 and not d.ambiguous


def test_non_sensitive_allow_is_only_a_default_and_a_policy_still_wins():
    column = ctx(classification="NON_SENSITIVE", detected_type=None)
    assert evaluate("Support", column, []).decision is Decision.ALLOW
    assert evaluate("Support", column, [deny(1, role="*", tier="table")]).decision is Decision.DENY
    assert evaluate("Support", column, [mask(1, tier="column", strategy="FULL_MASK")]).strategy == "FULL_MASK"


def test_defaults_apply_only_when_no_policy_matches():
    # a non-matching policy leaves the default; a matching one replaces it - even for an unknown classification
    assert evaluate("Support", ctx(classification="NON_SENSITIVE"), [deny(1, role="Analyst")]).decision is Decision.ALLOW
    d = evaluate("Support", ctx(classification="TOP_SECRET"), [deny(1)])
    assert d.reason_code is ReasonCode.POLICY_MATCH and d.decision is Decision.DENY


def test_non_string_classification_is_unknown_not_a_crash():
    bad = ColumnContext(CONN, "main", "t", "c", None, 5)  # type: ignore[arg-type]
    d = evaluate("Support", bad, [])
    assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR_DENY


# =================================================================================================================
# 7. missing / invalid role and context
# =================================================================================================================
@pytest.mark.parametrize("role", [None, "", " ", "admin", "ADMIN", "Hacker", "*", 5, ["Admin"], "Admin "])
def test_missing_or_unknown_role_fails_closed_even_for_non_sensitive_columns(role):
    for classification in ("NON_SENSITIVE", "PII_HIGH"):
        d = evaluate(role, ctx(classification=classification), [allow(1, role="Admin")])  # type: ignore[arg-type]
        assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR_DENY
        assert d.source is DecisionSource.ERROR


@pytest.mark.parametrize(
    "column",
    [
        None, "main.kyc_records.aadhaar_no", {"column_name": "x"}, 5,
        ColumnContext("", "main", "t", "c"), ColumnContext(CONN, "", "t", "c"), ColumnContext(CONN, "main", "", "c"),
        ColumnContext(CONN, "main", "t", ""), ColumnContext(CONN, "main", "t", "   "),
        ColumnContext(None, "main", "t", "c"),  # type: ignore[arg-type]
        ColumnContext(CONN, 1, "t", "c"),  # type: ignore[arg-type]
        ColumnContext(CONN, "main", "t", "c", 7, "NON_SENSITIVE"),  # type: ignore[arg-type]
    ],
)
def test_missing_or_invalid_context_fails_closed(column):
    for rules in ([], [allow(1, role="Admin")], [mask(1, role="*", tier="global")]):
        d = evaluate("Admin", column, rules)  # type: ignore[arg-type]
        assert d.decision is Decision.DENY and d.reason_code is ReasonCode.EVALUATION_ERROR_DENY


def test_evaluate_never_raises_on_hostile_input():
    class Boom:
        def __iter__(self):
            raise RuntimeError("boom")

        def __getattr__(self, name):
            raise RuntimeError("boom")

    for rules in (Boom(), [Boom()], [[]], [()]):
        for column in (ctx(), Boom(), None):
            for role in ("Admin", Boom(), None):
                d = evaluate(role, column, rules)  # type: ignore[arg-type]
                assert d.decision is Decision.DENY


# =================================================================================================================
# 8. purity, immutability and explanation hygiene
# =================================================================================================================
def test_signature_has_no_risk_clock_or_user_parameter():
    params = list(inspect.signature(evaluate).parameters)
    assert params == ["role", "column", "rules"]
    assert list(inspect.signature(explain).parameters) == ["role", "column", "rules"]


def test_inputs_are_not_mutated():
    rules = [
        mask(2, tier="table", params={"keep_last": 2}), deny(1, role="*", tier="schema"),
        allow(3, role="Support", tier="connection"), mask(4, strategy="HASH_MASK"),
    ]
    column = ctx()
    rules_before = list(rules)
    snapshot = repr(rules)
    column_snapshot = repr(column)
    ids = [id(r) for r in rules]
    for _ in range(3):
        explain("Support", column, rules)
        evaluate("Admin", column, rules)
    assert rules == rules_before and repr(rules) == snapshot  # same order, same content
    assert [id(r) for r in rules] == ids
    assert repr(column) == column_snapshot
    assert rules[0].strategy_params["keep_last"] == 2


def test_the_decision_params_are_a_normalised_copy_not_the_rules_own_mapping():
    r = mask(1, params={"keep_last": 2})
    d = evaluate("Support", ctx(), [r])
    assert d.strategy_params == {"keep_first": 0, "keep_last": 2, "mask_char": "*"}
    with pytest.raises(TypeError):
        d.strategy_params["keep_last"] = 9  # type: ignore[index]
    assert r.strategy_params == {"keep_last": 2}


def test_evaluation_is_repeatable():
    rules = [mask(1, tier="table"), deny(2, role="*", tier="schema"), allow(3, role="Support", tier="connection")]
    assert explain("Support", ctx(), rules) == explain("Support", ctx(), rules)


SENTINELS = ("SENTINEL-NAME-7731", "SENTINEL-JUSTIFICATION-5521", "SENTINEL-COLUMN-9910", "SENTINEL-TABLE-4402",
             "SENTINEL-SCHEMA-6613", "SENTINEL-DESC-2208")


def test_explanation_contains_identifiers_and_fixed_text_only_never_sentinels():
    column = ColumnContext(CONN, SENTINELS[4], SENTINELS[3], SENTINELS[2], "AADHAAR", "PII_HIGH")
    rules = [
        PolicyRule(id=1, name=SENTINELS[0], role="Admin", decision=Decision.ALLOW, connection_name=CONN,
                   schema_name=SENTINELS[4], table_name=SENTINELS[3], column_name=SENTINELS[2],
                   justification=f"{SENTINELS[1]} approved"),
        PolicyRule(id=2, name=SENTINELS[5], role="*", decision=Decision.DENY, connection_name=CONN,
                   schema_name=SENTINELS[4], table_name=SENTINELS[3], column_name=SENTINELS[2]),
        PolicyRule(id=3, name=SENTINELS[0], role="Admin", decision=Decision.MASK, strategy="PARTIAL_MASK",
                   connection_name=CONN, schema_name=SENTINELS[4], table_name=SENTINELS[3],
                   column_name=SENTINELS[2], priority=5),
    ]
    for role in ALL_ROLES:
        ev = explain(role, column, rules)
        text = repr(ev) + " ".join(ev.reasoning)
        for s in SENTINELS:
            assert s not in text, (role, s)
    # also for the error path (invalid rule carrying the sentinel in its fields)
    bad = PolicyRule(id=9, name=SENTINELS[0], role="Admin", decision=Decision.ALLOW, connection_name=CONN,
                     schema_name=SENTINELS[4], table_name=SENTINELS[3], column_name=SENTINELS[2],
                     justification=SENTINELS[1][:5])
    ev = explain("Admin", column, [bad])
    assert ev.decision.reason_code is ReasonCode.EVALUATION_ERROR_DENY
    for s in SENTINELS:
        assert s not in repr(ev) + " ".join(ev.reasoning)


def test_explanation_reasoning_names_policy_and_criterion():
    ev = explain("Support", ctx(), [mask(4, tier="table"), deny(7, tier="column")])
    assert ev.decision.policy_id == 7 and ev.deciding_criterion == "location_tier"
    assert "Policy 7" in ev.reasoning[0] and "more specific" in ev.reasoning[1]
    assert ev.explanation.decision == ev.decision
    top = ev.explanation.candidates[0]
    assert (top.policy_id, top.tier, top.decision) == (7, LocationTier.COLUMN, Decision.DENY)


def test_explain_single_candidate_and_default_have_no_deciding_criterion():
    assert explain("Support", ctx(), [deny(1)]).deciding_criterion is None
    assert explain("Support", ctx(), []).deciding_criterion is None


def test_decision_value_objects_are_what_the_plan_specifies():
    d = evaluate("Support", ctx(), [mask(3, tier="table"), deny(5, role="*", tier="schema")])
    assert isinstance(d, PolicyDecision)
    assert (d.decision, d.source, d.reason_code, d.policy_id, d.policy_version, d.candidate_count) == (
        Decision.MASK, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, 3, 1, 2)
