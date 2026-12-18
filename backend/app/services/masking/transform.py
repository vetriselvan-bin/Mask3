"""Pure masking transformations (Phase 4B.1).

Every function here takes text (and already-validated parameters) and returns new text. There is no I/O, no logging,
no clock, no randomness and no global state; the only secret-bearing input is an opaque ``HmacKey`` handed to
``hash_mask``. Inputs are never mutated (``str`` is immutable and nothing else is accepted).

Characters are counted as *clusters* - a base character together with the combining marks, variation selectors,
emoji modifiers and zero-width-joiner sequences attached to it - so a mask never cuts a visible character in half and
never leaves a lone combining mark behind. This is an approximation of Unicode text segmentation (UAX #29), not an
implementation of it (see the Phase 4B.1 report for the known gaps).

Policy rules that need the **strategy registry** (parameter ranges, defaults, applicability) live in ``engine.py``;
these functions trust their parameters and are only ever called with registry-validated ones.
"""

from __future__ import annotations

import unicodedata

from app.services.masking.keys import HmacKey
from app.services.policy.strategies import MASK_CHARS

_ZWJ = "\u200d"
_ZWNJ = "\u200c"
_MAX_CLUSTER_CODEPOINTS = 8  # a pathological run of combining marks must not become one huge "character"
HASH_CONTEXT = b"maskx/hash_mask/v1\x00"  # domain separation: the same key can never produce another feature's digest


def normalise(text: str) -> str:
    """NFC, so that ``e`` + combining acute and the precomposed ``\u00e9`` are one character and hash alike."""
    return unicodedata.normalize("NFC", text)


def _is_extender(ch: str) -> bool:
    if ch in (_ZWJ, _ZWNJ):
        return True
    if "\U0001F3FB" <= ch <= "\U0001F3FF":  # emoji skin-tone modifiers
        return True
    return unicodedata.category(ch) in ("Mn", "Me", "Mc")


def split_clusters(text: str) -> list[str]:
    """Split ``text`` into display clusters (see the module note). ``"".join(result) == text`` always holds."""
    clusters: list[str] = []
    current: list[str] = []
    join_next = False
    for ch in text:
        if current and (join_next or _is_extender(ch)) and len(current) < _MAX_CLUSTER_CODEPOINTS:
            current.append(ch)
        else:
            if current:
                clusters.append("".join(current))
            current = [ch]
        join_next = ch == _ZWJ
    if current:
        clusters.append("".join(current))
    return clusters


def is_mask_placeholder(text: str) -> bool:
    """True for a non-empty value made only of mask characters (``* # X`` and the bullet): it carries no data."""
    return text != "" and all(ch in MASK_CHARS for ch in text)


def full_mask(text: str, *, mask_char: str, fixed_length: int | None = None) -> str:
    """Replace the whole value. ``fixed_length`` hides the original length; otherwise one mask per character."""
    if fixed_length is not None:
        return mask_char * fixed_length
    return mask_char * len(split_clusters(text))


def partial_mask(text: str, *, keep_first: int, keep_last: int, mask_char: str) -> str:
    """Keep ``keep_first`` leading and ``keep_last`` trailing characters and mask the middle.

    A value no longer than ``keep_first + keep_last`` would be shown almost or entirely in the clear, so it is masked
    completely instead.
    """
    clusters = split_clusters(text)
    n = len(clusters)
    if n <= keep_first + keep_last:
        return mask_char * n
    head = "".join(clusters[:keep_first])
    tail = "".join(clusters[n - keep_last:]) if keep_last else ""
    return head + mask_char * (n - keep_first - keep_last) + tail


def _split_email(text: str) -> tuple[str, str] | None:
    """``(local, domain)`` for a plausible address, else ``None``. Deliberately lenient about the domain's form so a
    masked address (``j***@***.***``) still parses, but strict about anything that is not one clean ``a@b`` token."""
    if text.count("@") != 1:
        return None
    local, domain = text.split("@")
    if not local or not domain:
        return None
    if any(ch.isspace() or unicodedata.category(ch) in ("Cc", "Cs") for ch in text):
        return None
    return local, domain


def email_mask(text: str, *, keep_first: int, mask_domain: bool, mask_char: str) -> str:
    """Mask the local part of an e-mail address, optionally the domain too.

    At least one local character is always masked (a one-character local part is masked entirely). With
    ``mask_domain`` every domain character except the dots is masked. Anything that is not a single, clean
    ``local@domain`` token is **fully masked** - a malformed address is never passed through.
    """
    parts = _split_email(text)
    if parts is None:
        return full_mask(text, mask_char=mask_char)
    local, domain = parts
    local_clusters = split_clusters(local)
    kept = min(keep_first, len(local_clusters) - 1)
    masked_local = "".join(local_clusters[:kept]) + mask_char * (len(local_clusters) - kept)
    if mask_domain:
        domain = ".".join(mask_char * len(split_clusters(label)) for label in domain.split("."))
    return f"{masked_local}@{domain}"


def hash_mask(text: str, *, key: HmacKey, hex_length: int) -> str:
    """The first ``hex_length`` hex characters of ``HMAC-SHA256(key, context || NFC(text))``.

    Keyed and deterministic: the same value and key always give the same output, so masked columns still join. Without
    the key the output cannot be recomputed from a guessed value. Lone surrogates are encoded with ``surrogatepass``
    so that odd input is hashed (deterministically) instead of raising an exception that quotes it.
    """
    data = HASH_CONTEXT + normalise(text).encode("utf-8", "surrogatepass")
    return key.digest(data).hex()[:hex_length]
