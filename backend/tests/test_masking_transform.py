"""Phase 4B.1 - the pure transformation functions. Synthetic values only."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from app.services.masking import transform as T
from app.services.masking.keys import HmacKey

SECRET = "synthetic-test-secret-0123456789-abcdefgh"
KEY = HmacKey.from_secret(SECRET)


# ---- clusters ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text",
    ["", "a", "abc", "Zo\u00eb \u00c5ngstr\u00f6m", "e\u0301", "\U0001F468\u200d\U0001F469\u200d\U0001F467", "\U0001F44B\U0001F3FD",
     "\u200dabc", "abc\u200d", "a" + "\u0301" * 30, "\u0928\u092e\u0938\u094d\u0924\u0947"],
)
def test_clusters_always_rejoin_to_the_original(text):
    clusters = T.split_clusters(text)
    assert "".join(clusters) == text
    assert all(len(c) <= 8 for c in clusters)


def test_combining_marks_and_joiner_sequences_are_one_character():
    assert len(T.split_clusters("e\u0301")) == 1
    assert len(T.split_clusters("\U0001F468\u200d\U0001F469\u200d\U0001F467")) == 1  # a family emoji
    assert len(T.split_clusters("\U0001F44B\U0001F3FD")) == 1  # waving hand + skin tone
    assert len(T.split_clusters("abc")) == 3
    assert len(T.split_clusters("a" + "\u0301" * 30)) == 4  # a pathological run is cut, never one huge "character"


def test_mask_placeholder_detection():
    assert T.is_mask_placeholder("****") and T.is_mask_placeholder("XXXX") and T.is_mask_placeholder("\u2022\u2022")
    assert T.is_mask_placeholder("*#X\u2022")
    assert not T.is_mask_placeholder("") and not T.is_mask_placeholder("**a*") and not T.is_mask_placeholder("* *")


# ---- FULL_MASK ---------------------------------------------------------------------------------------------
def test_full_mask_replaces_every_character():
    assert T.full_mask("Priya Sharma", mask_char="*") == "*" * 12
    assert T.full_mask("abc", mask_char="#") == "###"
    assert T.full_mask("abc", mask_char="\u2022") == "\u2022\u2022\u2022"


def test_full_mask_fixed_length_hides_the_original_length():
    assert T.full_mask("a", mask_char="*", fixed_length=8) == "*" * 8
    assert T.full_mask("a much longer synthetic value", mask_char="X", fixed_length=8) == "X" * 8
    assert T.full_mask("abc", mask_char="*", fixed_length=32) == "*" * 32


def test_full_mask_counts_visible_characters_not_code_points():
    assert T.full_mask("Zo\u00eb \u00c5ngstr\u00f6m", mask_char="*") == "*" * 12
    assert T.full_mask("e\u0301", mask_char="*") == "*"
    assert T.full_mask("\U0001F468\u200d\U0001F469\u200d\U0001F467", mask_char="*") == "*"


# ---- PARTIAL_MASK ------------------------------------------------------------------------------------------
def test_partial_mask_keeps_the_ends_and_masks_the_middle():
    assert T.partial_mask("1234567890123456", keep_first=0, keep_last=4, mask_char="*") == "*" * 12 + "3456"
    assert T.partial_mask("abcdefgh", keep_first=2, keep_last=2, mask_char="*") == "ab****gh"
    assert T.partial_mask("abcdefgh", keep_first=3, keep_last=0, mask_char="#") == "abc#####"
    assert T.partial_mask("abcdefgh", keep_first=0, keep_last=0, mask_char="*") == "*" * 8


@pytest.mark.parametrize("text,first,last", [("abcd", 2, 2), ("abc", 0, 4), ("a", 1, 0), ("ab", 8, 8), ("abcd", 4, 0)])
def test_partial_mask_masks_a_value_that_is_not_longer_than_what_it_would_show(text, first, last):
    assert T.partial_mask(text, keep_first=first, keep_last=last, mask_char="*") == "*" * len(text)


def test_partial_mask_is_unicode_aware():
    text = "Zo\u00eb \u00c5ngstr\u00f6m"
    assert T.partial_mask(text, keep_first=1, keep_last=1, mask_char="*") == "Z" + "*" * 10 + "m"
    # a combining mark is never split from its base: the kept first character is the whole "e + acute"
    assert T.partial_mask("e\u0301xyz", keep_first=1, keep_last=0, mask_char="*") == "e\u0301***"
    assert T.partial_mask("\U0001F468\u200d\U0001F469abcd", keep_first=1, keep_last=0, mask_char="*") == (
        "\U0001F468\u200d\U0001F469" + "***" * 1 + "*"
    )


# ---- EMAIL_MASK --------------------------------------------------------------------------------------------
def test_email_mask_keeps_a_prefix_of_the_local_part_and_the_domain():
    assert T.email_mask("jane.doe@example.test", keep_first=1, mask_domain=False, mask_char="*") == "j*******@example.test"
    assert T.email_mask("jane.doe@example.test", keep_first=3, mask_domain=False, mask_char="*") == "jan*****@example.test"
    assert T.email_mask("jane.doe@example.test", keep_first=0, mask_domain=False, mask_char="#") == "########@example.test"


def test_email_mask_never_shows_a_whole_local_part():
    assert T.email_mask("a@example.test", keep_first=1, mask_domain=False, mask_char="*") == "*@example.test"
    assert T.email_mask("abc@example.test", keep_first=3, mask_domain=False, mask_char="*") == "ab*@example.test"


def test_email_mask_can_mask_the_domain_but_keeps_the_dots():
    assert T.email_mask("jane@mail.example.test", keep_first=1, mask_domain=True, mask_char="*") == "j***@****.*******.****"
    assert T.email_mask("jane@localhost", keep_first=1, mask_domain=True, mask_char="X") == "jXXX@XXXXXXXXX"


def test_email_mask_handles_unicode_local_parts():
    assert T.email_mask("jos\u00e9@example.test", keep_first=1, mask_domain=False, mask_char="*") == "j***@example.test"
    assert T.email_mask("\u0928\u092e\u0938@example.test", keep_first=1, mask_domain=False, mask_char="*").endswith("@example.test")


@pytest.mark.parametrize(
    "text",
    ["no-at-sign", "a@@b", "a@b@c", "@example.test", "jane@", "@", "jane doe@example.test", "jane@exa mple.test",
     "jane@example.test\n", "ja\tne@example.test", "plain text with a@sign and spaces"],
)
def test_malformed_email_is_fully_masked_never_passed_through(text):
    out = T.email_mask(text, keep_first=3, mask_domain=False, mask_char="*")
    assert set(out) == {"*"} and len(out) == len(text)


def test_masked_email_is_a_fixed_point():
    for kwargs in ({"keep_first": 1, "mask_domain": False}, {"keep_first": 2, "mask_domain": True}):
        once = T.email_mask("jane.doe@mail.example.test", mask_char="*", **kwargs)
        assert T.email_mask(once, mask_char="*", **kwargs) == once


# ---- HASH_MASK ---------------------------------------------------------------------------------------------
def _expected_hash(secret: str, text: str, length: int) -> str:
    subkey = hmac.new(secret.encode(), b"maskx/hash_mask/key/v1/default", hashlib.sha256).digest()
    return hmac.new(subkey, b"maskx/hash_mask/v1\x00" + text.encode(), hashlib.sha256).hexdigest()[:length]


def test_hash_mask_is_the_documented_hmac_construction():
    assert T.hash_mask("jane.doe@example.test", key=KEY, hex_length=16) == _expected_hash(SECRET, "jane.doe@example.test", 16)
    assert T.hash_mask("x", key=KEY, hex_length=64) == _expected_hash(SECRET, "x", 64)


def test_hash_mask_is_deterministic_and_lowercase_hex_of_the_requested_length():
    for length in (8, 16, 33, 64):
        out = T.hash_mask("synthetic-value", key=KEY, hex_length=length)
        assert out == T.hash_mask("synthetic-value", key=KEY, hex_length=length)
        assert len(out) == length and out == out.lower() and set(out) <= set("0123456789abcdef")
    assert T.hash_mask("synthetic-value", key=KEY, hex_length=8) == T.hash_mask("synthetic-value", key=KEY, hex_length=64)[:8]


def test_hash_mask_depends_on_the_value_and_on_the_key():
    other = HmacKey.from_secret("another-synthetic-secret-0123456789-xyz")
    assert T.hash_mask("a", key=KEY, hex_length=16) != T.hash_mask("b", key=KEY, hex_length=16)
    assert T.hash_mask("a", key=KEY, hex_length=16) != T.hash_mask("a", key=other, hex_length=16)


def test_hash_mask_is_not_a_plain_hash():
    for text in ("jane.doe@example.test", "1234567890123456", ""):
        digest = hashlib.sha256(text.encode()).hexdigest()
        assert T.hash_mask(text, key=KEY, hex_length=64) != digest
        assert T.hash_mask(text, key=KEY, hex_length=16) != digest[:16]
        assert T.hash_mask(text, key=KEY, hex_length=16) != hashlib.md5(text.encode()).hexdigest()[:16]  # noqa: S324


def test_hash_mask_treats_canonically_equivalent_unicode_alike():
    assert T.hash_mask("caf\u00e9", key=KEY, hex_length=16) == T.hash_mask("cafe\u0301", key=KEY, hex_length=16)


def test_hash_mask_hashes_lone_surrogates_instead_of_raising():
    out = T.hash_mask("a\ud800b", key=KEY, hex_length=16)
    assert out == T.hash_mask("a\ud800b", key=KEY, hex_length=16) and len(out) == 16
