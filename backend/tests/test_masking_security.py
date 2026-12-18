"""Phase 4B.1 - security properties of the masking engine: no leakage, no raw-value fallback, no side effects."""

from __future__ import annotations

import logging
import random
import re
import traceback
from pathlib import Path

import pytest

import app.services.masking as masking_pkg
from app.core.config import Settings
from app.services.masking import (
    HmacKey,
    MaskingEngine,
    MaskingError,
    MaskingFailedError,
    MaskingKeyError,
    SettingsHmacKeyProvider,
    StaticHmacKeyProvider,
    UnsupportedValueError,
)
from app.services.masking import transform

SECRET = "SENTINEL-HMAC-synthetic-secret-0123456789-abcdef"
RAW = "SYNTHETIC-RAW-PII-jane.doe@example.test-9876543210"
STRATEGIES = ("FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK")
PACKAGE_DIR = Path(masking_pkg.__file__).parent
POLICY_DIR = PACKAGE_DIR.parent / "policy"
# Phase 4B.2: policy_integration.py is the one module of the package that talks to the policy layer and the metadata
# store, so the pure-engine scans below cover every OTHER file; it has its own (different) scan in
# test_masking_policy_integration.py. The engine itself stays free of logging, database and policy-store code.
INTEGRATION_MODULE = "policy_integration.py"


def ENGINE_FILES():
    files = [p for p in PACKAGE_DIR.glob("*.py") if p.name != INTEGRATION_MODULE]
    assert len(files) >= 5  # __init__, errors, keys, transform, engine
    return files


@pytest.fixture()
def engine() -> MaskingEngine:
    return MaskingEngine(StaticHmacKeyProvider(SECRET))


def _everything(*objects) -> str:
    return " ".join(repr(o) + str(o) for o in objects)


def _exception_text(exc: BaseException) -> str:
    return "".join(traceback.format_exception(exc)) + repr(exc.args) + repr(exc.__dict__)


# ---- nothing is logged or printed --------------------------------------------------------------------------
def test_nothing_is_logged_or_printed_on_success_or_failure(engine, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    logging.getLogger().setLevel(logging.DEBUG)
    for strategy in STRATEGIES:
        engine.mask(RAW, strategy)
        engine.mask(None, strategy)
    for call in (lambda: engine.mask(RAW, "CUSTOM_MASK"), lambda: engine.mask(RAW, "NOPE"),
                 lambda: engine.mask(b"raw-bytes", "FULL_MASK"), lambda: engine.mask(RAW, "FULL_MASK", {"mask_char": RAW}),
                 lambda: MaskingEngine().mask(RAW, "HASH_MASK")):
        with pytest.raises(MaskingError):
            call()
    out = capsys.readouterr()
    assert caplog.records == [] and caplog.text == "" and out.out == "" and out.err == ""


def test_the_package_has_no_logging_printing_io_or_database_code():
    forbidden = [r"\blogging\b", r"\bprint\(", r"\bsqlite3\b", r"\bsqlalchemy\b", r"\bpsycopg", r"\bsocket\b", r"\bsubprocess\b",
                 r"\burllib\b", r"\brequests\b", r"\bhttpx\b", r"\bopen\(", r"\bos\.environ\b", r"\bgetenv\b", r"\brandom\b",
                 r"\bsecrets\b", r"\btime\.", r"\bdatetime\b", r"\bpickle\b", r"\bjson\b", r"\bsha1\b", r"\bmd5\b"]
    for path in ENGINE_FILES():
        code = re.sub(r'"""[\s\S]*?"""', "", path.read_text(encoding="utf-8"))  # docstrings may mention what is avoided
        code = "\n".join(line.split("#")[0] for line in code.splitlines())
        for pattern in forbidden:
            assert not re.search(pattern, code), f"{path.name} matches {pattern}"


def test_the_package_imports_only_what_it_needs():
    allowed = {"app.services.masking", "app.services.policy.strategies", "app.services.policy.types", "app.core.config"}
    for path in ENGINE_FILES():
        for module in re.findall(r"^\s*(?:from|import)\s+(app[\w.]*)", path.read_text(encoding="utf-8"), re.MULTILINE):
            assert any(module == a or module.startswith(a + ".") for a in allowed), f"{path.name} imports {module}"


def test_the_policy_layer_does_not_depend_on_the_masking_engine():
    for path in POLICY_DIR.glob("*.py"):
        assert "services.masking" not in path.read_text(encoding="utf-8"), path.name


# ---- no value, parameter or secret in errors ---------------------------------------------------------------
def _failing_calls(engine):
    boom_provider = type("Boom", (), {"get_key": lambda self, label: (_ for _ in ()).throw(RuntimeError(SECRET + RAW))})()
    return [
        lambda: engine.mask(RAW, "CUSTOM_MASK", {"custom_id": RAW}),
        lambda: engine.mask(RAW, RAW),
        lambda: engine.mask(RAW, "FULL_MASK", {"mask_char": RAW}),
        lambda: engine.mask(RAW, "FULL_MASK", {RAW: 1}),
        lambda: engine.mask(RAW, "PARTIAL_MASK", {"keep_first": RAW}),
        lambda: engine.mask(RAW, "HASH_MASK", {"hex_length": RAW}),
        lambda: engine.mask([RAW], "FULL_MASK"),
        lambda: engine.mask({RAW: RAW}, "FULL_MASK"),
        lambda: engine.mask(type("Obj", (), {"__repr__": lambda self: RAW})(), "FULL_MASK"),
        lambda: engine.mask(RAW.encode(), "FULL_MASK"),
        lambda: engine.mask(RAW * 10_000, "FULL_MASK"),
        lambda: engine.mask_decision(RAW, RAW),
        lambda: MaskingEngine(boom_provider).plan("HASH_MASK"),  # type: ignore[arg-type]
        lambda: MaskingEngine().plan("HASH_MASK"),
        lambda: HmacKey.from_secret(RAW[:10]),
        lambda: HmacKey.from_secret(SECRET, RAW),
    ]


def test_errors_never_contain_the_value_parameters_or_secret(engine):
    for call in _failing_calls(engine):
        with pytest.raises(MaskingError) as info:
            call()
        text = _exception_text(info.value)
        for needle in (RAW, SECRET, "jane.doe", "9876543210", "SENTINEL"):
            assert needle not in text
        assert info.value.__cause__ is None and info.value.__context__ is None and info.value.__traceback__ is not None
        assert type(info.value).__dict__.get("default_message") == str(info.value)  # message is the class's fixed text


def test_error_messages_are_fixed_per_class():
    messages = {
        "UnsupportedStrategyError": "The masking strategy is not supported.",
        "CustomMaskUnavailableError": "CUSTOM_MASK is not available.",
        "InvalidMaskingConfigError": "The masking configuration is invalid.",
        "MaskingKeyError": "The HMAC key for HASH_MASK is not available.",
        "UnsupportedValueError": "The value cannot be masked.",
        "NotAMaskingDecisionError": "The policy decision does not call for masking.",
        "MaskingFailedError": "Masking failed.",
    }
    for name, message in messages.items():
        cls = getattr(masking_pkg, name)
        assert str(cls()) == message
        with pytest.raises(TypeError):
            cls("a caller cannot supply text")  # type: ignore[call-arg]


# ---- no raw-value fallback ---------------------------------------------------------------------------------
@pytest.mark.parametrize("target", ["full_mask", "partial_mask", "email_mask", "hash_mask"])
def test_an_unexpected_internal_failure_raises_instead_of_returning_the_raw_value(engine, monkeypatch, target):
    def explode(*args, **kwargs):
        raise RuntimeError(f"internal failure quoting {RAW}")

    monkeypatch.setattr(transform, target, explode)
    strategy = {"full_mask": "FULL_MASK", "partial_mask": "PARTIAL_MASK", "email_mask": "EMAIL_MASK", "hash_mask": "HASH_MASK"}[target]
    with pytest.raises(MaskingFailedError) as info:
        engine.mask(RAW, strategy)
    assert RAW not in _exception_text(info.value)
    assert info.value.__cause__ is None and info.value.__context__ is None


def test_a_failing_digest_raises_instead_of_returning_the_raw_value(engine, monkeypatch):
    def explode(self, data):
        raise ValueError(RAW)

    monkeypatch.setattr(HmacKey, "digest", explode)
    with pytest.raises(MaskingFailedError):
        engine.mask(RAW, "HASH_MASK")


def test_a_memory_or_recursion_style_failure_in_a_transform_is_not_swallowed_into_the_raw_value(engine, monkeypatch):
    monkeypatch.setattr(transform, "full_mask", lambda *a, **k: (_ for _ in ()).throw(RecursionError(RAW)))
    with pytest.raises(MaskingFailedError):
        engine.mask(RAW, "FULL_MASK")


def test_a_transform_that_returns_the_wrong_type_is_not_returned(engine, monkeypatch):
    for bad in (None, "", b"bytes", 5):
        monkeypatch.setattr(transform, "full_mask", lambda *a, _bad=bad, **k: _bad)
        with pytest.raises(MaskingFailedError) as info:  # in particular, None must not be mistaken for a preserved NULL
            engine.mask(RAW, "FULL_MASK")
        assert RAW not in _exception_text(info.value)


def test_invalid_input_never_produces_the_input_back(engine):
    for value in (True, b"x", [1], object(), float("nan"), "x" * 100_001):
        for strategy in STRATEGIES:
            with pytest.raises(UnsupportedValueError):
                engine.mask(value, strategy)


def test_masked_output_never_equals_or_contains_the_raw_value():
    engine = MaskingEngine(StaticHmacKeyProvider(SECRET))
    rng = random.Random(4242)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789 .-_@\u00e9\u00fc\u00df\u4e2d\u6587\u0928\u092e\U0001F600"
    for _ in range(400):
        value = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 40)))
        for strategy, params in (("FULL_MASK", {}), ("PARTIAL_MASK", {"keep_first": 1, "keep_last": 2}), ("EMAIL_MASK", {}),
                                 ("HASH_MASK", {"hex_length": 32})):
            out = engine.mask(value, strategy, params).value
            assert out is not None and out != value
            if len(value) >= 8:
                assert value not in out
    # a valid address never keeps more than the configured prefix of its local part
    for _ in range(200):
        local = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789._") for _ in range(rng.randint(4, 20)))
        out = engine.mask(f"{local}@example.test", "EMAIL_MASK", {"keep_first": 2}).value
        assert out == local[:2] + "*" * (len(local) - 2) + "@example.test"
        assert out.count("*") == len(local) - 2


def test_partial_mask_property_the_middle_is_always_masked():
    engine = MaskingEngine()
    rng = random.Random(99)
    for _ in range(300):
        first, last = rng.randint(0, 6), rng.randint(0, 6)
        n = rng.randint(1, 30)
        value = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(n))
        out = engine.mask(value, "PARTIAL_MASK", {"keep_first": first, "keep_last": last}).value
        assert len(out) == n
        if n <= first + last:
            assert out == "*" * n
        else:
            assert out[:first] == value[:first] and out[n - last:] == (value[n - last:] if last else "")
            assert set(out[first:n - last]) == {"*"}


# ---- the secret never surfaces -----------------------------------------------------------------------------
def test_the_secret_and_key_never_appear_in_results_plans_engines_or_providers(engine):
    provider = StaticHmacKeyProvider(SECRET)
    plan = engine.plan("HASH_MASK", {"hex_length": 64})
    result = plan.apply(RAW)
    shown = _everything(engine, plan, plan.params, result, provider, provider.get_key("default"), vars(engine) if hasattr(engine, "__dict__") else "")
    assert SECRET not in shown and "SENTINEL" not in shown
    assert not hasattr(engine, "__dict__") and not hasattr(plan, "__dict__")
    assert set(plan.params) == {"hex_length", "key_label"}  # parameters only: no key material
    assert RAW not in shown


def test_the_settings_secret_never_surfaces(monkeypatch, caplog, capsys):
    monkeypatch.setenv("HMAC_SECRET", SECRET)
    engine = MaskingEngine(SettingsHmacKeyProvider(Settings(_env_file=None)))
    result = engine.mask(RAW, "HASH_MASK", {"hex_length": 64})
    shown = _everything(engine, result) + caplog.text + capsys.readouterr().out
    assert SECRET not in shown and RAW not in shown
    assert re.fullmatch(r"[0-9a-f]{64}", result.value)


def test_a_plain_digest_of_the_value_is_never_the_output(engine):
    import hashlib

    for value in (RAW, "1234567890", "a"):
        plain = {hashlib.sha256(value.encode()).hexdigest(), hashlib.sha1(value.encode()).hexdigest(),  # noqa: S324
                 hashlib.md5(value.encode()).hexdigest()}  # noqa: S324
        out = engine.mask(value, "HASH_MASK", {"hex_length": 32}).value
        assert not any(p.startswith(out) or out in p for p in plain)


def test_hash_output_changes_when_only_the_key_changes():
    other = MaskingEngine(StaticHmacKeyProvider(SECRET + "-rotated"))
    assert MaskingEngine(StaticHmacKeyProvider(SECRET)).mask(RAW, "HASH_MASK").value != other.mask(RAW, "HASH_MASK").value


def test_failure_to_obtain_the_key_never_falls_back_to_an_unkeyed_hash(monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", "too-short")
    short = Settings(_env_file=None)  # never reads the real .env
    with pytest.raises(MaskingKeyError):
        MaskingEngine(SettingsHmacKeyProvider(short)).mask(RAW, "HASH_MASK")
    monkeypatch.delenv("HMAC_SECRET")
    missing = Settings(_env_file=None)
    with pytest.raises(MaskingKeyError):
        MaskingEngine(SettingsHmacKeyProvider(missing)).mask(RAW, "HASH_MASK")
