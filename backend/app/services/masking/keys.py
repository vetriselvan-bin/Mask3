"""HMAC key handling for HASH_MASK (Phase 4B.1) - kept apart from the transformation code on purpose.

* The configured secret (``HMAC_SECRET``) is never used directly. A per-label *sub-key* is derived from it
  (``HMAC(secret, "maskx/hash_mask/key/v1/<label>")``), so a different purpose or a future key label can never reuse the
  same bytes, and the transformation code only ever sees an opaque :class:`HmacKey`.
* :class:`HmacKey` cannot show its bytes: ``repr`` / ``str`` are fixed text, it has no ``__dict__``, it refuses to be
  pickled, copied or compared by content, and its only operation is ``digest``.
* Availability mirrors the Phase 4A activation guard (``hmac_configured_from_settings``): at least 32 characters.
  Anything weaker is refused with a fixed-text :class:`MaskingKeyError`; there is no weaker "development" fallback.

Standard library plus the project's ``Settings`` (a pydantic ``SecretStr``); no database access.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from pydantic import SecretStr

from app.services.masking.errors import MaskingKeyError
from app.services.policy.strategies import HASH_KEY_LABEL

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.core.config import Settings

MIN_HMAC_SECRET_LENGTH = 32  # same threshold as policy.service.hmac_configured_from_settings
SUBKEY_CONTEXT = b"maskx/hash_mask/key/v1/"
KNOWN_KEY_LABELS: frozenset[str] = frozenset({HASH_KEY_LABEL})


class HmacKey:
    """An opaque, derived HMAC-SHA256 key. The only thing it can do is compute a keyed digest."""

    __slots__ = ("_key", "_label")

    def __init__(self, key: bytes, label: str) -> None:  # use ``HmacKey.from_secret``
        if type(key) is not bytes or len(key) < 16:
            raise MaskingKeyError()
        object.__setattr__(self, "_key", key)
        object.__setattr__(self, "_label", label)

    @classmethod
    def from_secret(cls, secret: object, label: str = HASH_KEY_LABEL) -> "HmacKey":
        """Derive the key for ``label`` from a configured secret (``SecretStr``, ``str`` or ``bytes``).

        Raises :class:`MaskingKeyError` - with fixed text - when the secret is missing, blank, shorter than
        ``MIN_HMAC_SECRET_LENGTH``, of an unsupported type, or ``label`` is not a known key label.
        """
        if type(label) is not str or label not in KNOWN_KEY_LABELS:
            raise MaskingKeyError()
        material = _secret_bytes(secret)
        return cls(hmac.new(material, SUBKEY_CONTEXT + label.encode("ascii"), hashlib.sha256).digest(), label)

    @property
    def label(self) -> str:
        return self._label

    def digest(self, data: bytes) -> bytes:
        """HMAC-SHA256 of ``data`` under this key (32 bytes)."""
        if type(data) is not bytes:
            raise TypeError("data must be bytes")
        return hmac.new(self._key, data, hashlib.sha256).digest()

    # -- nothing below may reveal the key --------------------------------------------------------------------
    def __repr__(self) -> str:
        return f"HmacKey(label={self._label!r}, key=<redacted>)"

    __str__ = __repr__

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("HmacKey is immutable")

    def __reduce__(self):
        raise TypeError("HmacKey cannot be pickled")

    def __copy__(self):
        raise TypeError("HmacKey cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("HmacKey cannot be copied")

    __hash__ = None  # type: ignore[assignment]  # unhashable: it must not end up as a dict key or in a set

    def __eq__(self, other: object) -> bool:  # never compare key bytes
        return self is other


def _secret_bytes(secret: object) -> bytes:
    """The raw secret as bytes, or ``MaskingKeyError``. Never echoes the secret."""
    if isinstance(secret, SecretStr):
        secret = secret.get_secret_value()
    if type(secret) is str:
        if len(secret) < MIN_HMAC_SECRET_LENGTH or secret.strip() == "":
            raise MaskingKeyError()
        encoded = b""
        try:
            encoded = secret.encode("utf-8")
        except UnicodeEncodeError:  # its message would quote a character of the secret
            pass
        if not encoded:
            raise MaskingKeyError()
        return encoded
    if type(secret) is bytes:
        if len(secret) < MIN_HMAC_SECRET_LENGTH or secret.strip() == b"":
            raise MaskingKeyError()
        return secret
    raise MaskingKeyError()


@runtime_checkable
class HmacKeyProvider(Protocol):
    """Anything that can hand the engine the key for a label (or raise ``MaskingKeyError``)."""

    def get_key(self, label: str) -> HmacKey: ...


class StaticHmacKeyProvider:
    """A provider around one secret, derived once. Used by tests and by callers that already hold a ``SecretStr``."""

    __slots__ = ("_key",)

    def __init__(self, secret: object, label: str = HASH_KEY_LABEL) -> None:
        object.__setattr__(self, "_key", HmacKey.from_secret(secret, label))

    def get_key(self, label: str) -> HmacKey:
        if label != self._key.label:
            raise MaskingKeyError()
        return self._key

    def __repr__(self) -> str:
        return "StaticHmacKeyProvider(<redacted>)"

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("StaticHmacKeyProvider is immutable")


class SettingsHmacKeyProvider:
    """Reads ``Settings.hmac_secret`` when a key is requested; the secret is never copied into this object."""

    __slots__ = ("_settings",)

    def __init__(self, settings: "Settings | None" = None) -> None:
        object.__setattr__(self, "_settings", settings)

    def _resolve(self) -> "Settings":
        if self._settings is not None:
            return self._settings
        from app.core.config import get_settings  # local import: keeps this module importable without settings

        return get_settings()

    def is_available(self) -> bool:
        """Whether a usable secret is configured (same rule as the Phase 4A activation guard)."""
        try:
            HmacKey.from_secret(self._resolve().hmac_secret)
        except MaskingKeyError:
            return False
        except Exception:  # noqa: BLE001 - invalid settings must read as "unavailable", never raise a value
            return False
        return True

    def get_key(self, label: str) -> HmacKey:
        secret: object = None
        try:
            secret = self._resolve().hmac_secret
        except Exception:  # noqa: BLE001 - settings validation errors can quote configuration; discard them
            pass
        return HmacKey.from_secret(secret, label)  # a missing secret (None) is refused with fixed text

    def __repr__(self) -> str:
        return "SettingsHmacKeyProvider(<redacted>)"

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("SettingsHmacKeyProvider is immutable")
