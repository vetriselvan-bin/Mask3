"""Errors raised by the masking engine (Phase 4B.1).

Every message is **fixed text**. An error never carries - and is never built from - the value being masked, a
parameter value, the HMAC secret or key material. It is always raised *outside* any ``except`` block, so no original
exception (for example a ``UnicodeEncodeError`` that quotes a character) survives as ``__cause__`` / ``__context__``. A caller can rely on ``code`` (a stable, machine-readable string) and decide what to do - the
engine itself never falls back to the raw value.
"""

from __future__ import annotations


class MaskingError(Exception):
    """Base class. ``code`` is stable; the message is fixed text chosen by the class, never by the caller."""

    code = "masking_error"
    default_message = "The value could not be masked."

    def __init__(self) -> None:
        super().__init__(self.default_message)


class UnsupportedStrategyError(MaskingError):
    """The strategy is unknown, or has no implementation (CUSTOM_MASK has an empty allow-list in Phase 4A)."""

    code = "unsupported_strategy"
    default_message = "The masking strategy is not supported."


class CustomMaskUnavailableError(UnsupportedStrategyError):
    """CUSTOM_MASK was requested. No custom masking routine exists, so it is always refused."""

    code = "custom_mask_unavailable"
    default_message = "CUSTOM_MASK is not available."


class InvalidMaskingConfigError(MaskingError):
    """The strategy parameters (or the strategy / detected-type combination) were rejected by the Phase 4A registry."""

    code = "invalid_configuration"
    default_message = "The masking configuration is invalid."


class MaskingKeyError(MaskingError):
    """HASH_MASK needs an HMAC key and none usable is available (missing, too short, or the wrong label)."""

    code = "key_unavailable"
    default_message = "The HMAC key for HASH_MASK is not available."


class UnsupportedValueError(MaskingError):
    """The value has a type the engine does not mask, or is too long. It is never returned unmasked."""

    code = "unsupported_value"
    default_message = "The value cannot be masked."


class NotAMaskingDecisionError(MaskingError):
    """A policy decision that is not MASK (or has no strategy) was given. DENY / ALLOW are never masked here."""

    code = "not_a_masking_decision"
    default_message = "The policy decision does not call for masking."


class MaskingFailedError(MaskingError):
    """An unexpected internal failure. Its original exception is deliberately discarded (it could quote the value)."""

    code = "masking_failed"
    default_message = "Masking failed."
