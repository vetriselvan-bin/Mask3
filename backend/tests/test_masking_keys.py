"""Phase 4B.1 - HMAC key and configuration handling (separate from the transformation code)."""

from __future__ import annotations

import copy
import hashlib
import hmac
import pickle

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.services.masking import (
    MIN_HMAC_SECRET_LENGTH,
    HmacKey,
    HmacKeyProvider,
    MaskingKeyError,
    SettingsHmacKeyProvider,
    StaticHmacKeyProvider,
)
from app.services.policy.service import hmac_configured_from_settings

SECRET = "synthetic-test-secret-0123456789-abcdefgh"


# ---- accepted and refused secrets --------------------------------------------------------------------------
@pytest.mark.parametrize("secret", [SECRET, SecretStr(SECRET), SECRET.encode(), "x" * 32, "\u00e9" * 32, "s" * 200])
def test_a_long_enough_secret_gives_a_key(secret):
    key = HmacKey.from_secret(secret)
    assert key.label == "default" and len(key.digest(b"data")) == 32


@pytest.mark.parametrize(
    "secret",
    [None, "", "short", "x" * 31, b"x" * 31, " " * 40, b" " * 40, "\t\n" * 20, SecretStr(""), SecretStr("short"), 12345,
     ["x" * 40], object(), "\ud800" * 40],
)
def test_a_missing_short_blank_or_wrongly_typed_secret_is_refused(secret):
    with pytest.raises(MaskingKeyError) as info:
        HmacKey.from_secret(secret)
    assert str(info.value) == "The HMAC key for HASH_MASK is not available."
    assert info.value.code == "key_unavailable"
    assert info.value.__cause__ is None and info.value.__context__ is None  # nothing from the secret is chained


@pytest.mark.parametrize("label", ["other", "", "DEFAULT", None, 1])
def test_only_the_default_key_label_exists(label):
    with pytest.raises(MaskingKeyError):
        HmacKey.from_secret(SECRET, label)


def test_the_minimum_length_matches_the_phase_4a_activation_guard(monkeypatch):
    assert MIN_HMAC_SECRET_LENGTH == 32
    for secret, usable in (("x" * 31, False), ("x" * 32, True)):
        monkeypatch.setenv("HMAC_SECRET", secret)
        settings = Settings(_env_file=None)
        assert hmac_configured_from_settings(settings) is usable
        assert SettingsHmacKeyProvider(settings).is_available() is usable


# ---- the key is opaque -------------------------------------------------------------------------------------
def test_the_derived_key_is_not_the_secret_and_is_domain_separated():
    key = HmacKey.from_secret(SECRET)
    subkey = hmac.new(SECRET.encode(), b"maskx/hash_mask/key/v1/default", hashlib.sha256).digest()
    assert key.digest(b"m") == hmac.new(subkey, b"m", hashlib.sha256).digest()
    assert key.digest(b"m") != hmac.new(SECRET.encode(), b"m", hashlib.sha256).digest()  # never the raw secret as key


def test_the_key_never_shows_its_material():
    key = HmacKey.from_secret(SECRET)
    shown = " ".join([repr(key), str(key), f"{key}", f"{key!r}", repr([key]), repr({"k": key})])
    assert SECRET not in shown and "synthetic" not in shown
    assert "redacted" in shown
    assert not hasattr(key, "__dict__")
    with pytest.raises(TypeError):
        vars(key)
    subkey = hmac.new(SECRET.encode(), b"maskx/hash_mask/key/v1/default", hashlib.sha256).digest()
    assert subkey.hex() not in shown and repr(subkey) not in shown


def test_the_key_cannot_be_pickled_copied_hashed_compared_or_changed():
    key = HmacKey.from_secret(SECRET)
    with pytest.raises(TypeError):
        pickle.dumps(key)
    with pytest.raises(TypeError):
        copy.copy(key)
    with pytest.raises(TypeError):
        copy.deepcopy(key)
    with pytest.raises(TypeError):
        hash(key)
    assert key != HmacKey.from_secret(SECRET) and key == key
    with pytest.raises(AttributeError):
        key._key = b"x" * 32  # type: ignore[misc]
    with pytest.raises(AttributeError):
        key.label = "other"  # type: ignore[misc]


def test_digest_accepts_bytes_only():
    key = HmacKey.from_secret(SECRET)
    for bad in ("text", None, 1, bytearray(b"x")):
        with pytest.raises(TypeError):
            key.digest(bad)  # type: ignore[arg-type]


def test_a_directly_built_key_needs_real_key_bytes():
    for bad in (b"short", "not-bytes", None):
        with pytest.raises(MaskingKeyError):
            HmacKey(bad, "default")  # type: ignore[arg-type]


# ---- providers ---------------------------------------------------------------------------------------------
def test_static_provider_hands_out_the_key_for_its_label_only():
    provider = StaticHmacKeyProvider(SECRET)
    assert isinstance(provider, HmacKeyProvider)
    assert provider.get_key("default").digest(b"x") == HmacKey.from_secret(SECRET).digest(b"x")
    with pytest.raises(MaskingKeyError):
        provider.get_key("other")
    assert SECRET not in repr(provider) and "redacted" in repr(provider)
    with pytest.raises(AttributeError):
        provider.anything = 1  # type: ignore[attr-defined]
    with pytest.raises(MaskingKeyError):
        StaticHmacKeyProvider("short")


def test_settings_provider_reads_the_configured_secret(monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", SECRET)
    settings = Settings(_env_file=None)
    provider = SettingsHmacKeyProvider(settings)
    assert provider.is_available() is True
    assert provider.get_key("default").digest(b"x") == HmacKey.from_secret(SECRET).digest(b"x")
    assert SECRET not in repr(provider) and SECRET not in repr(provider.get_key("default"))


def test_settings_provider_without_a_secret_fails_closed():
    provider = SettingsHmacKeyProvider(Settings(_env_file=None))  # HMAC_SECRET is cleared by the test fixture
    assert provider.is_available() is False
    with pytest.raises(MaskingKeyError):
        provider.get_key("default")


def test_settings_provider_with_a_short_secret_fails_closed(monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", "short-secret-value")
    provider = SettingsHmacKeyProvider(Settings(_env_file=None))
    assert provider.is_available() is False
    with pytest.raises(MaskingKeyError) as info:
        provider.get_key("default")
    assert "short-secret-value" not in str(info.value) + repr(info.value) + repr(info.value.args)


def test_settings_provider_without_explicit_settings_uses_the_process_settings(monkeypatch):
    monkeypatch.setenv("HMAC_SECRET", SECRET)  # the environment outranks any .env file
    from app.core.config import clear_settings_cache

    clear_settings_cache()
    assert SettingsHmacKeyProvider().is_available() is True


def test_a_settings_object_that_cannot_be_read_is_unavailable_not_an_exception_that_quotes_it():
    class Broken:
        @property
        def hmac_secret(self):
            raise RuntimeError(f"cannot read {SECRET}")

    provider = SettingsHmacKeyProvider(Broken())  # type: ignore[arg-type]
    assert provider.is_available() is False
    with pytest.raises(MaskingKeyError) as info:
        provider.get_key("default")
    assert SECRET not in str(info.value) and info.value.__cause__ is None and info.value.__context__ is None
