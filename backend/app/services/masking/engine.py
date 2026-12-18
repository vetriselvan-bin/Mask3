"""The masking engine (Phase 4B.1): turns one value into its masked form according to a Phase 4A strategy.

What it is
    ``MaskingEngine.plan(strategy, params, detected_type=...)`` validates the configuration **once** against the
    Phase 4A strategy registry (``REGISTRY`` - nothing is redefined here) and returns an immutable
    :class:`MaskingPlan`; ``plan.apply(value)`` then masks values one at a time. ``engine.mask(...)`` does both for
    a single value, and ``engine.plan_for_decision`` / ``mask_decision`` start from a Phase 4A ``PolicyDecision``.

What it is not
    It runs no SQL, opens no connection, reads no table, decides nothing about *who* sees what (that is the
    evaluator and the risk restriction) and has no API. It receives a value and a configuration and returns text.

Safety rules (each one is tested)
    * ``None`` stays ``None``; the empty string stays the empty string.
    * Only ``str``, ``int``, finite ``float`` and finite ``Decimal`` are masked (``bool``, ``bytes``, containers,
      subclasses and arbitrary objects are refused - the engine never calls an object's own ``__str__``).
    * Fail closed: an unknown or unimplemented strategy, ``CUSTOM_MASK``, invalid parameters, a missing/short HMAC
      secret, an unsupported or oversized value, or any unexpected internal error raises a fixed-text
      :class:`MaskingError`. **No error path returns the raw value** and no error text contains the value.
    * Inputs are never mutated; strategy parameters are copied into the plan.
    * Nothing is logged.
    * Already-masked values are not masked twice where that can be recognised reliably: FULL_MASK, PARTIAL_MASK and
      EMAIL_MASK are fixed points of themselves (masking a masked value gives the same text), and a value consisting
      only of mask characters is passed through by PARTIAL_MASK, EMAIL_MASK and HASH_MASK. A hash cannot be
      recognised reliably (a raw 16-digit number is also valid hex), so HASH_MASK is *not* idempotent - callers
      must apply it once.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Mapping

from app.services.masking import transform
from app.services.masking.errors import (
    CustomMaskUnavailableError,
    InvalidMaskingConfigError,
    MaskingError,
    MaskingFailedError,
    MaskingKeyError,
    NotAMaskingDecisionError,
    UnsupportedStrategyError,
    UnsupportedValueError,
)
from app.services.masking.keys import HmacKey, HmacKeyProvider
from app.services.policy.strategies import REGISTRY, StrategyParamError, StrategyRegistry
from app.services.policy.types import Decision, PolicyDecision

MAX_INPUT_LENGTH = 100_000  # characters; longer values are refused rather than processed
CUSTOM_MASK = "CUSTOM_MASK"


class MaskStatus(str, Enum):
    """What happened to a value (fixed vocabulary; says nothing about the value itself)."""

    MASKED = "MASKED"
    NULL_PRESERVED = "NULL_PRESERVED"
    EMPTY_PRESERVED = "EMPTY_PRESERVED"
    ALREADY_MASKED = "ALREADY_MASKED"


@dataclass(frozen=True)
class MaskResult:
    """The masked value and how it came about. The original value is never part of a result."""

    value: str | None
    status: MaskStatus
    strategy: str


Transform = Callable[[str], str]
_Builder = Callable[[Mapping[str, Any], "HmacKeyProvider | None"], Transform]


def _build_full(params: Mapping[str, Any], _provider: "HmacKeyProvider | None") -> Transform:
    mask_char, fixed = params["mask_char"], params.get("fixed_length")
    return lambda text: transform.full_mask(text, mask_char=mask_char, fixed_length=fixed)


def _build_partial(params: Mapping[str, Any], _provider: "HmacKeyProvider | None") -> Transform:
    first, last, mask_char = params["keep_first"], params["keep_last"], params["mask_char"]
    return lambda text: transform.partial_mask(text, keep_first=first, keep_last=last, mask_char=mask_char)


def _build_email(params: Mapping[str, Any], _provider: "HmacKeyProvider | None") -> Transform:
    first, domain, mask_char = params["keep_first"], params["mask_domain"], params["mask_char"]
    return lambda text: transform.email_mask(text, keep_first=first, mask_domain=domain, mask_char=mask_char)


def _build_hash(params: Mapping[str, Any], provider: "HmacKeyProvider | None") -> Transform:
    if provider is None:
        raise MaskingKeyError()
    key: Any = None
    failed = False
    try:
        key = provider.get_key(params["key_label"])
    except MaskingError:
        raise
    except Exception:  # noqa: BLE001 - a provider failure can quote configuration; discard it
        failed = True
    if failed or not isinstance(key, HmacKey):  # raised outside the handler: no __context__ keeps the original alive
        raise MaskingKeyError()
    length = params["hex_length"]
    return lambda text: transform.hash_mask(text, key=key, hex_length=length)


# strategy name -> builder. CUSTOM_MASK is intentionally absent: it is refused before this table is consulted.
_BUILDERS: Mapping[str, _Builder] = MappingProxyType(
    {
        "FULL_MASK": _build_full,
        "PARTIAL_MASK": _build_partial,
        "EMAIL_MASK": _build_email,
        "HASH_MASK": _build_hash,
    }
)
# Strategies for which a value made only of mask characters is already masked and is returned as it is.
_PASSES_PLACEHOLDERS = frozenset({"PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK"})


def _coerce(value: Any) -> str:
    """The value as text, or ``UnsupportedValueError``. Exact types only: a subclass could carry its own ``__str__``."""
    kind = type(value)
    if kind is str:
        text = value
    elif kind is int:
        text = ""
        try:
            text = str(value)
        except ValueError:  # absurdly large integers exceed Python's digit limit
            pass
        if text == "":
            raise UnsupportedValueError()
    elif kind is float:
        if value != value or value in (float("inf"), float("-inf")):
            raise UnsupportedValueError()
        text = repr(value)
    elif kind is Decimal:
        if not value.is_finite():
            raise UnsupportedValueError()
        text = str(value)
    else:
        raise UnsupportedValueError()
    if len(text) > MAX_INPUT_LENGTH:
        raise UnsupportedValueError()
    return text


class MaskingPlan:
    """A validated, immutable configuration bound to one strategy. Reuse it for every value of a column."""

    __slots__ = ("_strategy", "_params", "_transform")

    def __init__(self, strategy: str, params: Mapping[str, Any], transform_fn: Transform) -> None:
        object.__setattr__(self, "_strategy", strategy)
        object.__setattr__(self, "_params", MappingProxyType(dict(params)))
        object.__setattr__(self, "_transform", transform_fn)

    @property
    def strategy(self) -> str:
        return self._strategy

    @property
    def params(self) -> Mapping[str, Any]:
        """The normalised parameters (defaults filled). Never contains key material."""
        return self._params

    def apply(self, value: Any) -> MaskResult:
        """Mask one value. Never returns the raw value; raises :class:`MaskingError` instead."""
        try:
            return self._apply(value)
        except MaskingError:
            raise
        except Exception:  # noqa: BLE001 - e.g. a codec error that would quote the character; discard it
            pass
        raise MaskingFailedError()  # outside the handler, so the discarded exception is not kept as __context__

    def _apply(self, value: Any) -> MaskResult:
        if value is None:
            return MaskResult(None, MaskStatus.NULL_PRESERVED, self._strategy)
        text = _coerce(value)
        if text == "":
            return MaskResult("", MaskStatus.EMPTY_PRESERVED, self._strategy)
        text = transform.normalise(text)
        if self._strategy in _PASSES_PLACEHOLDERS and transform.is_mask_placeholder(text):
            return MaskResult(text, MaskStatus.ALREADY_MASKED, self._strategy)
        masked = self._transform(text)
        if type(masked) is not str or masked == "":  # a transform must always produce text; None would read as "null"
            raise MaskingFailedError()
        status = MaskStatus.ALREADY_MASKED if (self._strategy == "FULL_MASK" and masked == text) else MaskStatus.MASKED
        return MaskResult(masked, status, self._strategy)

    def __repr__(self) -> str:
        return f"MaskingPlan(strategy={self._strategy!r}, params={dict(self._params)!r})"

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("MaskingPlan is immutable")


class MaskingEngine:
    """Builds :class:`MaskingPlan` objects from the Phase 4A registry and a key provider (needed only for HASH_MASK)."""

    __slots__ = ("_provider", "_registry")

    def __init__(self, key_provider: "HmacKeyProvider | None" = None, *, registry: StrategyRegistry = REGISTRY) -> None:
        object.__setattr__(self, "_provider", key_provider)
        object.__setattr__(self, "_registry", registry)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("MaskingEngine is immutable")

    def __repr__(self) -> str:
        return f"MaskingEngine(key_provider={'set' if self._provider is not None else 'none'})"

    # -- planning --------------------------------------------------------------------------------------------
    def plan(
        self, strategy: str, params: Mapping[str, Any] | None = None, *, detected_type: str | None = None
    ) -> MaskingPlan:
        """Validate ``strategy``/``params`` with the Phase 4A registry and bind them. Raises ``MaskingError`` subclasses."""
        if type(strategy) is not str or strategy not in self._registry:
            raise UnsupportedStrategyError()
        if strategy == CUSTOM_MASK:
            raise CustomMaskUnavailableError()
        builder = _BUILDERS.get(strategy)
        if builder is None:  # registered in the registry but with no implementation here: refuse, don't guess
            raise UnsupportedStrategyError()
        normalised: dict[str, Any] | None = None
        try:
            normalised = self._registry.validate_params(strategy, params, detected_type=detected_type)
        except Exception:  # noqa: BLE001 - StrategyParamError, or anything a hostile mapping raises: fixed text only
            pass
        if normalised is None:
            raise InvalidMaskingConfigError()
        return MaskingPlan(strategy, normalised, builder(MappingProxyType(normalised), self._provider))

    def plan_for_decision(self, decision: PolicyDecision, *, detected_type: str | None = None) -> MaskingPlan:
        """A plan for a Phase 4A ``PolicyDecision``. Only ``MASK`` decisions that name a strategy are accepted."""
        if (
            not isinstance(decision, PolicyDecision)
            or decision.decision is not Decision.MASK
            or not isinstance(decision.strategy, str)
        ):
            raise NotAMaskingDecisionError()
        return self.plan(decision.strategy, decision.strategy_params, detected_type=detected_type)

    # -- one-shot helpers ------------------------------------------------------------------------------------
    def mask(
        self, value: Any, strategy: str, params: Mapping[str, Any] | None = None, *, detected_type: str | None = None
    ) -> MaskResult:
        return self.plan(strategy, params, detected_type=detected_type).apply(value)

    def mask_decision(self, decision: PolicyDecision, value: Any, *, detected_type: str | None = None) -> MaskResult:
        return self.plan_for_decision(decision, detected_type=detected_type).apply(value)
