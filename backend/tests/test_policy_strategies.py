"""Phase 4A.1 - strategy registry: definitions and parameter validation only (no masking algorithms)."""

from __future__ import annotations

import dataclasses
import json
import typing

import pytest

from app.services.policy import strategies as S
from app.services.policy.strategies import (
    REGISTRY,
    STRATEGIES,
    CustomMaskDefinition,
    ParamKind,
    ParamSpec,
    RegistryFrozenError,
    StrategyDefinition,
    StrategyParamError,
    StrategyRegistry,
    validate_params,
)
from app.services.scanner.types import DetectedType

EXPECTED = {"FULL_MASK", "HASH_MASK", "CUSTOM_MASK", "EMAIL_MASK", "PARTIAL_MASK"}


# ---- registry content ----------------------------------------------------------------------------------------
def test_five_builtin_strategies_are_defined():
    assert set(STRATEGIES) == EXPECTED
    assert set(S.STRATEGY_NAMES) == EXPECTED


def test_protection_ranks_match_the_plan_and_are_unique():
    ranks = {name: d.protection_rank for name, d in STRATEGIES.items()}
    assert ranks == {"FULL_MASK": 5, "HASH_MASK": 4, "CUSTOM_MASK": 3, "EMAIL_MASK": 2, "PARTIAL_MASK": 1}
    assert len(set(ranks.values())) == len(ranks)


def test_only_hash_mask_requires_hmac_and_is_deterministic_where_expected():
    assert {n for n, d in STRATEGIES.items() if d.requires_hmac} == {"HASH_MASK"}
    assert STRATEGIES["HASH_MASK"].deterministic is True
    assert STRATEGIES["CUSTOM_MASK"].deterministic is False


def test_registry_is_frozen_after_import():
    assert REGISTRY.frozen is True
    with pytest.raises(RegistryFrozenError):
        REGISTRY.register(StrategyDefinition("NEW_MASK", "x", (), protection_rank=9))
    with pytest.raises(RegistryFrozenError):
        REGISTRY.register_custom(CustomMaskDefinition("abc", "x"))
    assert set(STRATEGIES) == EXPECTED


def test_strategies_mapping_is_read_only():
    with pytest.raises(TypeError):
        STRATEGIES["X"] = STRATEGIES["FULL_MASK"]  # type: ignore[index]
    with pytest.raises(TypeError):
        REGISTRY.custom_masks["x"] = CustomMaskDefinition("x", "x")  # type: ignore[index]


def test_definitions_are_data_only_no_callables():
    for definition in STRATEGIES.values():
        assert dataclasses.is_dataclass(definition)
        for f in dataclasses.fields(definition):
            assert not callable(getattr(definition, f.name)), (definition.name, f.name)
        for spec in definition.params:
            for f in dataclasses.fields(spec):
                assert not callable(getattr(spec, f.name))
    # a registry module exposes no function that transforms a value
    public_functions = {n for n, v in vars(S).items() if callable(v) and not n.startswith("_") and
                        getattr(v, "__module__", "") == S.__name__ and not isinstance(v, type)}
    assert public_functions == {"validate_params", "is_applicable", "protection_rank"}


def test_definitions_are_json_describable_and_never_expose_secrets():
    described = REGISTRY.describe()
    text = json.dumps(described)
    assert [d["name"] for d in described] == ["FULL_MASK", "HASH_MASK", "CUSTOM_MASK", "EMAIL_MASK", "PARTIAL_MASK"]
    assert "secret" not in text.lower()
    custom = next(d for d in described if d["name"] == "CUSTOM_MASK")
    assert custom["custom_ids"] == []  # allow-list is empty in 4A


def test_builtin_types_exist_in_scanner_vocabulary():
    known = {m.value for m in DetectedType}
    for d in STRATEGIES.values():
        assert (d.applicable_types or frozenset()) <= known
        assert d.excluded_types <= known


def test_registering_builds_and_rejects_duplicates_before_freeze():
    reg = StrategyRegistry()
    reg.register(StrategyDefinition("A", "a", (), protection_rank=1))
    with pytest.raises(ValueError):
        reg.register(StrategyDefinition("A", "dup", (), protection_rank=2))
    with pytest.raises(ValueError):
        reg.register(StrategyDefinition("B", "same rank", (), protection_rank=1))
    reg.register_custom(CustomMaskDefinition("x1", "one"))
    with pytest.raises(ValueError):
        reg.register_custom(CustomMaskDefinition("x1", "again"))
    with pytest.raises(ValueError):
        reg.register_custom(CustomMaskDefinition("", "empty"))
    assert reg.frozen is False
    reg.freeze()
    with pytest.raises(RegistryFrozenError):
        reg.register(StrategyDefinition("C", "c", (), protection_rank=3))


# ---- unknown / malformed -------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["", "full_mask", "ROT13", "NONE", None, 5, ["FULL_MASK"]])
def test_unknown_strategy_is_rejected(name):
    with pytest.raises(StrategyParamError):
        validate_params(name, {})  # type: ignore[arg-type]


@pytest.mark.parametrize("params", ["x", ["a"], 5, {1: 2}])
def test_params_must_be_an_object_with_string_keys(params):
    with pytest.raises(StrategyParamError):
        validate_params("FULL_MASK", params)  # type: ignore[arg-type]


@pytest.mark.parametrize("name", sorted(EXPECTED - {"CUSTOM_MASK"}))
def test_unknown_keys_are_rejected_without_echo(name):
    with pytest.raises(StrategyParamError) as exc:
        validate_params(name, {"evil_key_SENTINEL": 1})
    assert "SENTINEL" not in str(exc.value)


# ---- FULL_MASK ------------------------------------------------------------------------------------------------
def test_full_mask_defaults_and_bounds():
    assert validate_params("FULL_MASK", None) == {"mask_char": "*"}
    assert validate_params("FULL_MASK", {}) == {"mask_char": "*"}
    assert validate_params("FULL_MASK", {"fixed_length": 1}) == {"fixed_length": 1, "mask_char": "*"}
    assert validate_params("FULL_MASK", {"fixed_length": 32, "mask_char": "#"})["fixed_length"] == 32
    assert validate_params("FULL_MASK", {"fixed_length": None}) == {"mask_char": "*"}  # None = absent
    for bad in (0, 33, -1, 1.5, "8", True, False):
        with pytest.raises(StrategyParamError):
            validate_params("FULL_MASK", {"fixed_length": bad})


@pytest.mark.parametrize("char", ["*", "#", "X", "\u2022"])
def test_mask_char_allowed_values(char):
    assert validate_params("FULL_MASK", {"mask_char": char})["mask_char"] == char


@pytest.mark.parametrize("char", ["", "**", "a", " ", "x", "%", 1, None.__class__, ["*"], True])
def test_mask_char_rejects_everything_else(char):
    with pytest.raises(StrategyParamError):
        validate_params("PARTIAL_MASK", {"mask_char": char})


# ---- HASH_MASK ------------------------------------------------------------------------------------------------
def test_hash_mask_defaults_and_bounds():
    assert validate_params("HASH_MASK", {}) == {"hex_length": 16, "key_label": "default"}
    assert validate_params("HASH_MASK", {"hex_length": 8})["hex_length"] == 8
    assert validate_params("HASH_MASK", {"hex_length": 64})["hex_length"] == 64
    for bad in (7, 65, 0, -8, 16.0, "16", True):
        with pytest.raises(StrategyParamError):
            validate_params("HASH_MASK", {"hex_length": bad})


@pytest.mark.parametrize("label", ["other", "", "DEFAULT", 1])
def test_hash_mask_key_label_is_fixed_in_4a(label):
    with pytest.raises(StrategyParamError):
        validate_params("HASH_MASK", {"key_label": label})


def test_hash_mask_never_accepts_a_secret_or_key():
    for key in ("secret", "key", "hmac_secret", "salt"):
        with pytest.raises(StrategyParamError):
            validate_params("HASH_MASK", {key: "x"})


# ---- EMAIL_MASK -----------------------------------------------------------------------------------------------
def test_email_mask_defaults_and_bounds():
    assert validate_params("EMAIL_MASK", {}) == {"keep_first": 1, "mask_char": "*", "mask_domain": False}
    assert validate_params("EMAIL_MASK", {"keep_first": 0, "mask_domain": True})["mask_domain"] is True
    assert validate_params("EMAIL_MASK", {"keep_first": 3})["keep_first"] == 3
    for bad in ({"keep_first": 4}, {"keep_first": -1}, {"mask_domain": "yes"}, {"mask_domain": 1},
                {"mask_domain": 0}, {"keep_first": True}):
        with pytest.raises(StrategyParamError):
            validate_params("EMAIL_MASK", bad)


def test_email_mask_only_suits_email_type():
    assert validate_params("EMAIL_MASK", {}, detected_type="EMAIL")
    assert validate_params("EMAIL_MASK", {}, detected_type=None)  # no type selector: allowed (column-level scope)
    for t in ("AADHAAR", "FREE_TEXT", "CARD_NUMBER"):
        with pytest.raises(StrategyParamError):
            validate_params("EMAIL_MASK", {}, detected_type=t)


# ---- PARTIAL_MASK ---------------------------------------------------------------------------------------------
def test_partial_mask_defaults_and_bounds():
    assert validate_params("PARTIAL_MASK", {}) == {"keep_first": 0, "keep_last": 4, "mask_char": "*"}
    assert validate_params("PARTIAL_MASK", {"keep_first": 8, "keep_last": 4}) == {
        "keep_first": 8, "keep_last": 4, "mask_char": "*"}
    for bad in ({"keep_first": 9}, {"keep_last": 9}, {"keep_first": -1}, {"keep_last": -1},
                {"keep_first": 2.5}, {"keep_last": "4"}):
        with pytest.raises(StrategyParamError):
            validate_params("PARTIAL_MASK", bad)


def test_partial_mask_sum_limit_is_twelve():
    assert validate_params("PARTIAL_MASK", {"keep_first": 6, "keep_last": 6})
    assert validate_params("PARTIAL_MASK", {"keep_first": 8, "keep_last": 4})
    with pytest.raises(StrategyParamError):
        validate_params("PARTIAL_MASK", {"keep_first": 8, "keep_last": 5})
    with pytest.raises(StrategyParamError):
        validate_params("PARTIAL_MASK", {"keep_first": 7, "keep_last": 6})
    with pytest.raises(StrategyParamError):  # defaults participate: 8 + default keep_last 4 is 12 (ok), but 9 is not
        validate_params("PARTIAL_MASK", {"keep_first": 9})


def test_partial_mask_is_not_applicable_to_free_text():
    with pytest.raises(StrategyParamError):
        validate_params("PARTIAL_MASK", {}, detected_type="FREE_TEXT")
    for t in ("AADHAAR", "EMAIL", "CARD_NUMBER", None):
        assert validate_params("PARTIAL_MASK", {}, detected_type=t)


# ---- applicability helper -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "name, detected, expected",
    [
        ("FULL_MASK", "FREE_TEXT", True), ("FULL_MASK", None, True), ("HASH_MASK", "AADHAAR", True),
        ("EMAIL_MASK", "EMAIL", True), ("EMAIL_MASK", "PAN", False), ("EMAIL_MASK", None, True),
        ("PARTIAL_MASK", "FREE_TEXT", False), ("PARTIAL_MASK", "PAN", True),
    ],
)
def test_is_applicable(name, detected, expected):
    assert S.is_applicable(name, detected) is expected


def test_is_applicable_unknown_strategy_raises():
    with pytest.raises(StrategyParamError):
        S.is_applicable("NOPE", None)


# ---- normalisation --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(EXPECTED - {"CUSTOM_MASK"}))
def test_normalisation_is_idempotent_and_sorted(name):
    once = validate_params(name, {})
    assert validate_params(name, once) == once
    assert list(once) == sorted(once)
    # key order of the input does not matter
    assert validate_params("PARTIAL_MASK", {"keep_last": 2, "keep_first": 1}) == validate_params(
        "PARTIAL_MASK", {"keep_first": 1, "keep_last": 2}
    )


def test_validation_does_not_mutate_input_and_returns_a_fresh_dict():
    params = {"keep_last": 2}
    result = validate_params("PARTIAL_MASK", params)
    assert params == {"keep_last": 2}
    result["keep_last"] = 99
    assert validate_params("PARTIAL_MASK", params)["keep_last"] == 2


def test_normalised_params_are_json_serialisable_and_small():
    for name in EXPECTED - {"CUSTOM_MASK"}:
        out = validate_params(name, {})
        assert json.loads(json.dumps(out, ensure_ascii=False)) == out
        assert len(json.dumps(out, ensure_ascii=False)) < S.MAX_PARAMS_JSON_LENGTH


def test_error_messages_never_contain_submitted_values():
    probes = [
        ("FULL_MASK", {"mask_char": "SENTINEL-VALUE"}),
        ("FULL_MASK", {"fixed_length": 987654}),
        ("HASH_MASK", {"hex_length": "SENTINEL-VALUE"}),
        ("PARTIAL_MASK", {"keep_first": 424242}),
        ("EMAIL_MASK", {"mask_domain": "SENTINEL-VALUE"}),
    ]
    for name, params in probes:
        with pytest.raises(StrategyParamError) as exc:
            validate_params(name, params)
        text = str(exc.value)
        assert "SENTINEL" not in text and "987654" not in text and "424242" not in text


# ---- CUSTOM_MASK ----------------------------------------------------------------------------------------------
def test_custom_mask_allow_list_is_empty_in_4a():
    assert dict(REGISTRY.custom_masks) == {}
    for params in ({}, {"custom_id": "anything"}, {"custom_id": ""}, {"custom_id": None}, {"custom_id": 5}):
        with pytest.raises(StrategyParamError):
            validate_params("CUSTOM_MASK", params)


def _custom_registry() -> StrategyRegistry:
    reg = StrategyRegistry()
    for d in S._build_builtins():
        reg.register(d)
    reg.register_custom(
        CustomMaskDefinition(
            "ssn_last4", "Keep the last four",
            params=(ParamSpec("keep", ParamKind.INT, default=4, minimum=1, maximum=4),),
            protection_rank=3,
        )
    )
    reg.freeze()
    return reg


def test_custom_mask_accepts_only_registered_ids_with_their_own_bounded_params():
    reg = _custom_registry()
    assert reg.validate_params("CUSTOM_MASK", {"custom_id": "ssn_last4"}) == {"custom_id": "ssn_last4", "keep": 4}
    assert reg.validate_params("CUSTOM_MASK", {"custom_id": "ssn_last4", "keep": 2})["keep"] == 2
    for bad in ({"custom_id": "other"}, {"custom_id": "ssn_last4", "keep": 5},
                {"custom_id": "ssn_last4", "regex": ".*"}, {"custom_id": "ssn_last4", "code": "import os"}):
        with pytest.raises(StrategyParamError):
            reg.validate_params("CUSTOM_MASK", bad)
    assert reg.describe()[2]["custom_ids"] == ["ssn_last4"]
    assert reg.protection_rank("CUSTOM_MASK", "ssn_last4") == 3


def test_custom_mask_cannot_carry_user_supplied_code_or_templates():
    reg = _custom_registry()
    for key in ("code", "regex", "pattern", "template", "expression", "script", "lambda"):
        with pytest.raises(StrategyParamError):
            reg.validate_params("CUSTOM_MASK", {"custom_id": "ssn_last4", key: "x"})


def test_params_size_cap_is_enforced():
    reg = StrategyRegistry()
    big_choices = tuple(f"v{i:04d}" for i in range(400))  # a (hypothetical) huge value cannot exceed the cap
    reg.register(StrategyDefinition(
        "BIG", "x", tuple(ParamSpec(f"p{i}", ParamKind.CHOICE, default=big_choices[i], choices=big_choices)
                          for i in range(200)), protection_rank=1))
    with pytest.raises(StrategyParamError):
        reg.validate_params("BIG", {})


# ---- protection rank helper -----------------------------------------------------------------------------------
def test_module_level_protection_rank():
    assert S.protection_rank("FULL_MASK") == 5
    assert S.protection_rank("PARTIAL_MASK") == 1
    assert S.protection_rank("CUSTOM_MASK", "unknown") == 3
    with pytest.raises(StrategyParamError):
        S.protection_rank("NOPE")


def test_param_spec_type_hints_are_resolvable():
    # guards against typos in the dataclass annotations (they are strings under ``from __future__ import annotations``)
    for cls in (ParamSpec, StrategyDefinition, CustomMaskDefinition):
        typing.get_type_hints(cls)
