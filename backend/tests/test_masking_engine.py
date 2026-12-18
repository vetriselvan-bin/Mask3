"""Phase 4B.1 - the masking engine: each strategy, null/empty, parameters, decisions, idempotency. Synthetic data only."""

from __future__ import annotations

import copy
from decimal import Decimal
from types import MappingProxyType

import pytest

from app.services.masking import (
    MAX_INPUT_LENGTH,
    CustomMaskUnavailableError,
    InvalidMaskingConfigError,
    MaskingEngine,
    MaskingKeyError,
    MaskingPlan,
    MaskResult,
    MaskStatus,
    NotAMaskingDecisionError,
    StaticHmacKeyProvider,
    UnsupportedStrategyError,
    UnsupportedValueError,
)
from app.services.masking import engine as engine_module
from app.services.policy.evaluator import evaluate
from app.services.policy.restrict import Restriction, most_restrictive
from app.services.policy.strategies import (
    REGISTRY,
    STRATEGIES,
    CustomMaskDefinition,
    StrategyDefinition,
    StrategyRegistry,
    _build_builtins,
)
from app.services.policy.types import (
    ColumnContext,
    Decision,
    DecisionSource,
    PolicyDecision,
    PolicyRule,
    ReasonCode,
)

SECRET = "synthetic-test-secret-0123456789-abcdefgh"


@pytest.fixture()
def engine() -> MaskingEngine:
    return MaskingEngine(StaticHmacKeyProvider(SECRET))


def m(engine: MaskingEngine, value, strategy, params=None, **kw) -> str | None:
    return engine.mask(value, strategy, params, **kw).value


# ---- FULL_MASK ---------------------------------------------------------------------------------------------
def test_full_mask_defaults_to_one_star_per_character(engine):
    assert m(engine, "Priya Sharma", "FULL_MASK") == "*" * 12
    assert engine.mask("Priya Sharma", "FULL_MASK") == MaskResult("*" * 12, MaskStatus.MASKED, "FULL_MASK")


def test_full_mask_configurable_character_and_fixed_length(engine):
    assert m(engine, "Priya", "FULL_MASK", {"mask_char": "#"}) == "#####"
    assert m(engine, "Priya", "FULL_MASK", {"mask_char": "\u2022", "fixed_length": 3}) == "\u2022" * 3
    assert m(engine, "a", "FULL_MASK", {"fixed_length": 10}) == "*" * 10
    assert m(engine, "a" * 500, "FULL_MASK", {"fixed_length": 10}) == "*" * 10


def test_full_mask_of_a_value_that_is_already_that_mask(engine):
    result = engine.mask("********", "FULL_MASK")
    assert result == MaskResult("********", MaskStatus.ALREADY_MASKED, "FULL_MASK")
    assert m(engine, "####", "FULL_MASK") == "****"  # another placeholder is brought in line with the policy
    assert m(engine, "****", "FULL_MASK", {"fixed_length": 6}) == "******"  # and to the configured length


# ---- PARTIAL_MASK ------------------------------------------------------------------------------------------
def test_partial_mask_uses_the_registry_defaults(engine):
    assert m(engine, "1234567890123456", "PARTIAL_MASK") == "*" * 12 + "3456"  # keep_first 0, keep_last 4


def test_partial_mask_configurable(engine):
    assert m(engine, "abcdefgh", "PARTIAL_MASK", {"keep_first": 2, "keep_last": 2}) == "ab****gh"
    assert m(engine, "abcdefgh", "PARTIAL_MASK", {"keep_first": 1, "keep_last": 1, "mask_char": "X"}) == "aXXXXXXh"
    assert m(engine, "Zo\u00eb \u00c5ngstr\u00f6m", "PARTIAL_MASK", {"keep_first": 1, "keep_last": 1}) == "Z" + "*" * 10 + "m"


def test_partial_mask_of_a_short_value_masks_all_of_it(engine):
    assert m(engine, "abc", "PARTIAL_MASK") == "***"
    assert m(engine, "abcd", "PARTIAL_MASK") == "****"


def test_partial_mask_respects_the_registry_sum_limit(engine):
    with pytest.raises(InvalidMaskingConfigError):
        engine.plan("PARTIAL_MASK", {"keep_first": 8, "keep_last": 8})
    assert m(engine, "abcdefghijklmnopqrstuvwxyz", "PARTIAL_MASK", {"keep_first": 6, "keep_last": 6}).count("*") == 14


def test_partial_mask_is_refused_for_free_text(engine):
    with pytest.raises(InvalidMaskingConfigError):
        engine.plan("PARTIAL_MASK", {}, detected_type="FREE_TEXT")
    assert engine.plan("PARTIAL_MASK", {}, detected_type="PAN").strategy == "PARTIAL_MASK"


# ---- EMAIL_MASK --------------------------------------------------------------------------------------------
def test_email_mask_defaults(engine):
    assert m(engine, "jane.doe@example.test", "EMAIL_MASK") == "j*******@example.test"


def test_email_mask_configurable(engine):
    assert m(engine, "jane.doe@example.test", "EMAIL_MASK", {"keep_first": 3}) == "jan*****@example.test"
    assert m(engine, "jane.doe@example.test", "EMAIL_MASK", {"keep_first": 0, "mask_char": "#"}) == "########@example.test"
    assert m(engine, "jane@mail.example.test", "EMAIL_MASK", {"mask_domain": True}) == "j***@****.*******.****"


@pytest.mark.parametrize("bad", ["not-an-email", "a@@b.test", "@example.test", "jane@", "jane doe@example.test", "a@b@c", "@"])
def test_malformed_emails_are_fully_masked_not_returned(engine, bad):
    out = m(engine, bad, "EMAIL_MASK")
    assert out == "*" * len(bad)


def test_email_mask_only_suits_the_email_type(engine):
    assert engine.plan("EMAIL_MASK", {}, detected_type="EMAIL").strategy == "EMAIL_MASK"
    with pytest.raises(InvalidMaskingConfigError):
        engine.plan("EMAIL_MASK", {}, detected_type="PAN")


# ---- HASH_MASK ---------------------------------------------------------------------------------------------
def test_hash_mask_default_length_and_determinism(engine):
    first = m(engine, "jane.doe@example.test", "HASH_MASK")
    assert len(first) == 16 and first == m(engine, "jane.doe@example.test", "HASH_MASK")
    other_engine = MaskingEngine(StaticHmacKeyProvider(SECRET))
    assert m(other_engine, "jane.doe@example.test", "HASH_MASK") == first  # stable across instances: joins keep working


@pytest.mark.parametrize("length", [8, 12, 16, 32, 64])
def test_hash_mask_configured_length(engine, length):
    out = m(engine, "synthetic", "HASH_MASK", {"hex_length": length})
    assert len(out) == length and set(out) <= set("0123456789abcdef")


def test_hash_mask_differs_by_value_and_by_secret(engine):
    other = MaskingEngine(StaticHmacKeyProvider("a-different-synthetic-secret-0123456789xx"))
    assert m(engine, "a", "HASH_MASK") != m(engine, "b", "HASH_MASK")
    assert m(engine, "a", "HASH_MASK") != m(other, "a", "HASH_MASK")


def test_hash_mask_hashes_numbers_like_their_text_and_never_passes_digit_strings_through(engine):
    assert m(engine, 1234567890123456, "HASH_MASK") == m(engine, "1234567890123456", "HASH_MASK")
    # a 16-digit number is also valid hex: it must be hashed, not mistaken for an existing hash
    assert m(engine, "1234567890123456", "HASH_MASK") != "1234567890123456"
    assert engine.mask("1234567890123456", "HASH_MASK").status is MaskStatus.MASKED


def test_hash_mask_is_not_idempotent_by_design(engine):
    once = m(engine, "synthetic", "HASH_MASK")
    assert m(engine, once, "HASH_MASK") != once  # a hash cannot be recognised reliably; callers apply it once


def test_hash_mask_without_a_key_provider_fails_closed_when_planning():
    for engine in (MaskingEngine(), MaskingEngine(None)):
        with pytest.raises(MaskingKeyError):
            engine.plan("HASH_MASK")
        with pytest.raises(MaskingKeyError):
            engine.mask(None, "HASH_MASK")  # even a null: the configuration is unusable, so nothing is "masked"


def test_hash_mask_with_an_unusable_provider_fails_closed():
    class Boom:
        def get_key(self, label):
            raise RuntimeError("provider detail with a secret")

    class Wrong:
        def get_key(self, label):
            return b"raw-bytes-are-not-a-key"

    for provider in (Boom(), Wrong()):
        with pytest.raises(MaskingKeyError) as info:
            MaskingEngine(provider).plan("HASH_MASK")  # type: ignore[arg-type]
        assert info.value.__cause__ is None and info.value.__context__ is None
        assert "secret" not in str(info.value)


def test_non_hash_strategies_need_no_key():
    engine = MaskingEngine()
    assert engine.mask("abc", "FULL_MASK").value == "***"
    assert engine.mask("abcdef", "PARTIAL_MASK", {"keep_last": 1}).value == "*****f"
    assert engine.mask("a@b.test", "EMAIL_MASK").value == "*@b.test"


# ---- CUSTOM_MASK and unknown strategies --------------------------------------------------------------------
@pytest.mark.parametrize("params", [None, {}, {"custom_id": "anything"}, {"custom_id": 5}, "junk"])
def test_custom_mask_is_always_refused(engine, params):
    with pytest.raises(CustomMaskUnavailableError) as info:
        engine.plan("CUSTOM_MASK", params)
    assert info.value.code == "custom_mask_unavailable"
    assert isinstance(info.value, UnsupportedStrategyError)
    with pytest.raises(CustomMaskUnavailableError):
        engine.mask("synthetic", "CUSTOM_MASK", params)


def test_custom_mask_stays_refused_even_if_a_registry_has_an_allow_list_entry():
    registry = StrategyRegistry()
    for d in _build_builtins():
        registry.register(d)
    registry.register_custom(CustomMaskDefinition("synthetic_id", "an entry with no implementation"))
    registry.freeze()
    engine = MaskingEngine(registry=registry)
    with pytest.raises(CustomMaskUnavailableError):
        engine.plan("CUSTOM_MASK", {"custom_id": "synthetic_id"})


def test_a_registered_strategy_without_an_implementation_is_refused():
    registry = StrategyRegistry()
    for d in _build_builtins():
        registry.register(d)
    registry.register(StrategyDefinition("ROT13", "synthetic strategy with no engine implementation", (), 9))
    registry.freeze()
    with pytest.raises(UnsupportedStrategyError):
        MaskingEngine(registry=registry).plan("ROT13")


@pytest.mark.parametrize("name", ["NOPE", "full_mask", "Full_Mask", "", " FULL_MASK", "FULL_MASK ", None, 123, b"FULL_MASK", ["FULL_MASK"]])
def test_unknown_or_malformed_strategy_names_are_refused(engine, name):
    with pytest.raises(UnsupportedStrategyError) as info:
        engine.plan(name)  # type: ignore[arg-type]
    assert info.value.code == "unsupported_strategy"


def test_every_registry_strategy_but_custom_mask_has_an_implementation():
    assert set(STRATEGIES) - {"CUSTOM_MASK"} == set(engine_module._BUILDERS)
    assert "CUSTOM_MASK" not in engine_module._BUILDERS
    engine = MaskingEngine(StaticHmacKeyProvider(SECRET))
    for name in set(STRATEGIES) - {"CUSTOM_MASK"}:
        assert engine.plan(name).params == REGISTRY.validate_params(name, {})  # registry defaults are used as they are


# ---- invalid parameters ------------------------------------------------------------------------------------
INVALID = [
    ("FULL_MASK", {"mask_char": "?"}), ("FULL_MASK", {"mask_char": "**"}), ("FULL_MASK", {"mask_char": 1}),
    ("FULL_MASK", {"fixed_length": 0}), ("FULL_MASK", {"fixed_length": 33}), ("FULL_MASK", {"fixed_length": "5"}),
    ("FULL_MASK", {"fixed_length": True}), ("FULL_MASK", {"fixed_length": 5.0}), ("FULL_MASK", {"bogus": 1}),
    ("PARTIAL_MASK", {"keep_first": -1}), ("PARTIAL_MASK", {"keep_first": 9}), ("PARTIAL_MASK", {"keep_last": 9}),
    ("PARTIAL_MASK", {"keep_first": 8, "keep_last": 8}), ("PARTIAL_MASK", {"keep_last": "4"}), ("PARTIAL_MASK", {"x": 1}),
    ("EMAIL_MASK", {"keep_first": 4}), ("EMAIL_MASK", {"keep_first": -1}), ("EMAIL_MASK", {"mask_domain": "yes"}),
    ("EMAIL_MASK", {"mask_domain": 1}), ("EMAIL_MASK", {"hex_length": 8}),
    ("HASH_MASK", {"hex_length": 7}), ("HASH_MASK", {"hex_length": 65}), ("HASH_MASK", {"hex_length": "16"}),
    ("HASH_MASK", {"key_label": "other"}), ("HASH_MASK", {"mask_char": "*"}),
    ("FULL_MASK", "not-a-mapping"), ("FULL_MASK", ["mask_char"]), ("FULL_MASK", 5), ("FULL_MASK", {1: "x"}),
]


@pytest.mark.parametrize("strategy,params", INVALID)
def test_invalid_parameters_are_refused_with_fixed_text(engine, strategy, params):
    with pytest.raises(InvalidMaskingConfigError) as info:
        engine.plan(strategy, params)
    assert str(info.value) == "The masking configuration is invalid." and info.value.code == "invalid_configuration"
    assert info.value.__cause__ is None and info.value.__context__ is None


def test_invalid_parameters_never_echo_what_was_submitted(engine):
    marker = "SYNTHETIC-MARKER-VALUE"
    for params in ({"mask_char": marker}, {marker: 1}, {"fixed_length": marker}):
        with pytest.raises(InvalidMaskingConfigError) as info:
            engine.plan("FULL_MASK", params)
        assert marker not in str(info.value) + repr(info.value) + repr(info.value.args)


def test_none_parameter_values_fall_back_to_the_defaults(engine):
    assert m(engine, "abcdefghij", "PARTIAL_MASK", {"keep_first": None, "keep_last": None, "mask_char": None}) == "******ghij"[:0] + "*" * 6 + "ghij"


# ---- null, empty, unusual input ----------------------------------------------------------------------------
@pytest.mark.parametrize("strategy", ["FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK"])
def test_null_is_preserved(engine, strategy):
    result = engine.mask(None, strategy)
    assert result.value is None and result.status is MaskStatus.NULL_PRESERVED and result.strategy == strategy


@pytest.mark.parametrize("strategy", ["FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK"])
def test_empty_string_stays_empty(engine, strategy):
    result = engine.mask("", strategy, {"fixed_length": 5} if strategy == "FULL_MASK" else None)
    assert result.value == "" and result.status is MaskStatus.EMPTY_PRESERVED


@pytest.mark.parametrize("strategy", ["FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK"])
def test_whitespace_only_values_are_masked_not_treated_as_empty(engine, strategy):
    out = m(engine, "   ", strategy)
    assert out is not None and out != "   " and out != ""


def test_a_plan_masks_many_values_and_keeps_none_as_none(engine):
    plan = engine.plan("PARTIAL_MASK", {"keep_first": 1, "keep_last": 1})
    assert [plan.apply(v).value for v in ("abcdef", None, "", "xy", 1234567)] == ["a****f", None, "", "**", "1*****7"]


@pytest.mark.parametrize(
    "value,expected",
    [(12345, "*****"), (-5, "**"), (0, "*"), (1.5, "***"), (Decimal("12.50"), "*****"), ("\u0928\u092e\u0938\u094d\u0924\u0947", None)],
)
def test_numbers_are_masked_as_their_text_and_output_is_always_text(engine, value, expected):
    out = m(engine, value, "FULL_MASK")
    assert isinstance(out, str)
    if expected is not None:
        assert out == expected


def test_unicode_values(engine):
    assert m(engine, "Zo\u00eb \u00c5ngstr\u00f6m", "FULL_MASK") == "*" * 12
    assert m(engine, "caf\u00e9", "FULL_MASK") == m(engine, "cafe\u0301", "FULL_MASK") == "****"  # NFC first
    assert m(engine, "\U0001F468\u200d\U0001F469\u200d\U0001F467", "FULL_MASK") == "*"
    assert m(engine, "\u0928\u092e\u0938\u094d\u0924\u0947", "PARTIAL_MASK", {"keep_last": 1}).endswith("\u0947")
    assert m(engine, "\u5f20\u4f1f\u738b", "PARTIAL_MASK", {"keep_first": 1, "keep_last": 0}) == "\u5f20**"
    assert m(engine, "jos\u00e9.\u00fcber@example.test", "EMAIL_MASK").endswith("@example.test")
    assert m(engine, "a\ud800b", "FULL_MASK") == "***"  # a lone surrogate is just a character
    assert len(m(engine, "a\ud800b", "HASH_MASK")) == 16


@pytest.mark.parametrize(
    "value",
    [True, False, b"bytes", bytearray(b"x"), [], ["a"], {}, {"a": 1}, set(), (1,), object(), 1 + 2j, float("nan"), float("inf"),
     float("-inf"), Decimal("NaN"), Decimal("Infinity"), pytest.param("x" * (MAX_INPUT_LENGTH + 1), id="too-long"), pytest.param(10 ** 5000, id="huge-int")],
)
def test_unsupported_values_are_refused_never_returned(engine, value):
    for strategy in ("FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK"):
        with pytest.raises(UnsupportedValueError) as info:
            engine.mask(value, strategy)
        assert info.value.code == "unsupported_value"
        assert info.value.__cause__ is None and info.value.__context__ is None


def test_subclasses_are_refused_because_they_may_carry_their_own_str():
    class Tricky(str):
        def __str__(self) -> str:  # pragma: no cover - must never be called
            raise AssertionError("the engine must not call user-defined __str__")

    class TrickyInt(int):
        pass

    engine = MaskingEngine()
    for value in (Tricky("secret"), TrickyInt(5)):
        with pytest.raises(UnsupportedValueError):
            engine.mask(value, "FULL_MASK")


def test_input_length_limit_is_inclusive():
    engine = MaskingEngine()
    assert engine.mask("a" * MAX_INPUT_LENGTH, "FULL_MASK", {"fixed_length": 4}).value == "****"
    with pytest.raises(UnsupportedValueError):
        engine.mask("a" * (MAX_INPUT_LENGTH + 1), "FULL_MASK")


# ---- idempotency: do not mask what is already masked --------------------------------------------------------
SAMPLES = ["Priya Sharma", "jane.doe@example.test", "1234567890123456", "a", "ab", "Zo\u00eb \u00c5ngstr\u00f6m", "e\u0301xyz", "not-an-email", "x@y.test"]
IDEMPOTENT = [
    ("FULL_MASK", {}), ("FULL_MASK", {"fixed_length": 8}), ("FULL_MASK", {"mask_char": "#"}),
    ("PARTIAL_MASK", {}), ("PARTIAL_MASK", {"keep_first": 2, "keep_last": 3, "mask_char": "X"}),
    ("EMAIL_MASK", {}), ("EMAIL_MASK", {"keep_first": 2, "mask_domain": True}), ("EMAIL_MASK", {"mask_char": "\u2022"}),
]


@pytest.mark.parametrize("strategy,params", IDEMPOTENT)
@pytest.mark.parametrize("sample", SAMPLES)
def test_masking_a_masked_value_changes_nothing(engine, strategy, params, sample):
    once = m(engine, sample, strategy, params)
    assert m(engine, once, strategy, params) == once


@pytest.mark.parametrize("strategy", ["PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK"])
@pytest.mark.parametrize("placeholder", ["****", "########", "XXXX", "\u2022\u2022\u2022", "*#X\u2022"])
def test_a_value_that_is_only_mask_characters_is_passed_through(engine, strategy, placeholder):
    result = engine.mask(placeholder, strategy)
    assert result == MaskResult(placeholder, MaskStatus.ALREADY_MASKED, strategy)


# ---- decisions from Phase 4A -------------------------------------------------------------------------------
def _decision(decision, strategy=None, params=None, source=DecisionSource.POLICY):
    return PolicyDecision(decision, source, ReasonCode.POLICY_MATCH, strategy=strategy, strategy_params=params or {},
                          policy_id=1, policy_version=1)


def test_a_mask_decision_is_executed(engine):
    d = _decision(Decision.MASK, "PARTIAL_MASK", {"keep_first": 1, "keep_last": 1})
    assert engine.mask_decision(d, "abcdef").value == "a****f"
    assert engine.plan_for_decision(d).params == {"keep_first": 1, "keep_last": 1, "mask_char": "*"}


@pytest.mark.parametrize(
    "decision",
    [
        _decision(Decision.DENY),
        _decision(Decision.ALLOW),
        _decision(Decision.ALLOW, "FULL_MASK"),
        _decision(Decision.DENY, "FULL_MASK"),
        _decision(Decision.MASK),  # MASK without a strategy
        "MASK", None, 1, object(), {"decision": "MASK", "strategy": "FULL_MASK"},
    ],
)
def test_only_a_mask_decision_with_a_strategy_is_masked_never_allow_or_deny(engine, decision):
    with pytest.raises(NotAMaskingDecisionError) as info:
        engine.mask_decision(decision, "synthetic")
    assert info.value.code == "not_a_masking_decision"


def test_a_decision_naming_custom_mask_or_an_unknown_strategy_is_refused(engine):
    with pytest.raises(CustomMaskUnavailableError):
        engine.mask_decision(_decision(Decision.MASK, "CUSTOM_MASK", {"custom_id": "x"}), "synthetic")
    with pytest.raises(UnsupportedStrategyError):
        engine.mask_decision(_decision(Decision.MASK, "NOPE"), "synthetic")


def test_decision_parameters_are_validated_again_here(engine):
    with pytest.raises(InvalidMaskingConfigError):
        engine.mask_decision(_decision(Decision.MASK, "PARTIAL_MASK", {"keep_first": 99}), "synthetic")


def test_hash_decision_without_a_key_fails_closed():
    with pytest.raises(MaskingKeyError):
        MaskingEngine().mask_decision(_decision(Decision.MASK, "HASH_MASK", {"hex_length": 16}), "synthetic")


def test_end_to_end_with_the_evaluator_and_the_risk_restriction(engine):
    rule = PolicyRule(id=7, name="Mask e-mail for analysts", role="Analyst", decision=Decision.MASK, connection_name="synthetic_conn",
                      detected_type="EMAIL", strategy="EMAIL_MASK", strategy_params={"keep_first": 2})
    column = ColumnContext("synthetic_conn", "main", "customers", "email", detected_type="EMAIL", classification="PII_HIGH")
    decision = evaluate("Analyst", column, [rule])
    assert decision.decision is Decision.MASK and decision.policy_id == 7
    assert engine.mask_decision(decision, "jane.doe@example.test", detected_type="EMAIL").value == "ja******@example.test"

    # a risk floor can tighten ALLOW to MASK (default FULL_MASK) - the engine can carry that out too
    allow = PolicyDecision(Decision.ALLOW, DecisionSource.POLICY, ReasonCode.POLICY_MATCH, policy_id=1, policy_version=1)
    tightened = most_restrictive(allow, Restriction(Decision.MASK)).decision
    assert tightened.decision is Decision.MASK and tightened.strategy == "FULL_MASK"
    assert engine.mask_decision(tightened, "synthetic").value == "*" * 9

    # ... and a fail-closed DENY is not something the engine will "mask"
    denied = evaluate("Analyst", ColumnContext("c", "s", "t", "col"), [])
    assert denied.decision is Decision.DENY
    with pytest.raises(NotAMaskingDecisionError):
        engine.mask_decision(denied, "synthetic")


# ---- immutability and independence -------------------------------------------------------------------------
def test_inputs_are_not_mutated(engine):
    params = {"keep_first": 2, "keep_last": 2, "mask_char": "#"}
    snapshot = copy.deepcopy(params)
    value = "abcdefgh"
    engine.mask(value, "PARTIAL_MASK", params)
    assert params == snapshot and value == "abcdefgh"
    decision = _decision(Decision.MASK, "PARTIAL_MASK", {"keep_first": 1})
    before = (decision.decision, decision.strategy, dict(decision.strategy_params))
    engine.mask_decision(decision, "abcdef")
    assert (decision.decision, decision.strategy, dict(decision.strategy_params)) == before


def test_a_plan_is_independent_of_the_dict_it_was_built_from(engine):
    params = {"keep_first": 1, "keep_last": 1}
    plan = engine.plan("PARTIAL_MASK", params)
    params["keep_first"] = 5
    params["mask_char"] = "#"
    assert plan.apply("abcdefgh").value == "a******h"
    assert dict(plan.params) == {"keep_first": 1, "keep_last": 1, "mask_char": "*"}


def test_plans_results_and_the_engine_are_immutable(engine):
    plan = engine.plan("FULL_MASK")
    assert isinstance(plan, MaskingPlan) and isinstance(plan.params, MappingProxyType)
    with pytest.raises(TypeError):
        plan.params["mask_char"] = "#"  # type: ignore[index]
    with pytest.raises(AttributeError):
        plan.strategy = "HASH_MASK"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        engine.anything = 1  # type: ignore[attr-defined]
    result = plan.apply("abc")
    with pytest.raises(Exception):
        result.value = "abc"  # type: ignore[misc]


def test_the_engine_does_not_change_the_phase_4a_registry(engine):
    before = REGISTRY.describe()
    for strategy in ("FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK"):
        engine.mask("synthetic@example.test", strategy)
    assert REGISTRY.describe() == before and REGISTRY.frozen
    assert set(STRATEGIES) == {"FULL_MASK", "HASH_MASK", "CUSTOM_MASK", "EMAIL_MASK", "PARTIAL_MASK"}
    assert REGISTRY.custom_masks == {}


def test_results_do_not_depend_on_call_order_or_shared_state(engine):
    plan = engine.plan("PARTIAL_MASK", {"keep_first": 1, "keep_last": 1})
    values = ["abcdef", "uvwxyz", "ghijkl"]
    forward = [plan.apply(v).value for v in values]
    backward = [plan.apply(v).value for v in reversed(values)][::-1]
    assert forward == backward
