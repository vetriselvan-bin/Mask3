"""Masking *strategy registry* (Phase 4A): definitions and parameter validation only.

There is deliberately **no masking algorithm** here - nothing in this module transforms a value. A definition says
what a strategy is called, which parameters it accepts (all bounded, unknown keys rejected), which detected types it
suits and how protective it is. The algorithms arrive in Phase 4B under the same names.

Standard library only. Error messages are fixed text and never echo the submitted parameter values.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Iterable, Mapping

MASK_CHARS: tuple[str, ...] = ("*", "#", "X", "\u2022")  # * # X bullet
DEFAULT_MASK_CHAR = "*"
HASH_KEY_LABEL = "default"  # key rotation (several labels) is designed in Phase 4B
MAX_PARAMS_JSON_LENGTH = 1000  # mirrors the CHECK on masking_policies.strategy_params (Phase 4A.3)
MAX_CUSTOM_ID_LENGTH = 40


class StrategyParamError(ValueError):
    """Parameters for a strategy are invalid. The message is fixed text and never contains the submitted value."""


class RegistryFrozenError(RuntimeError):
    """The registry was frozen; definitions can no longer be added."""


class ParamKind(str, Enum):
    CHOICE = "choice"  # one of ``choices`` (strings)
    INT = "int"
    BOOL = "bool"


_MISSING = object()


@dataclass(frozen=True)
class ParamSpec:
    """One bounded parameter. ``default=None`` means "optional and omitted when not given"."""

    name: str
    kind: ParamKind
    default: Any = None
    required: bool = False
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[str, ...] = ()
    description: str = ""

    def normalise(self, value: Any) -> Any:
        """Return the validated value or raise ``StrategyParamError`` (fixed message, no echo)."""
        if self.kind is ParamKind.BOOL:
            if type(value) is not bool:
                raise StrategyParamError(f"Parameter '{self.name}' must be true or false.")
            return value
        if self.kind is ParamKind.INT:
            # bool is a subclass of int; True must not be accepted as 1
            if type(value) is not int:
                raise StrategyParamError(f"Parameter '{self.name}' must be a whole number.")
            if (self.minimum is not None and value < self.minimum) or (
                self.maximum is not None and value > self.maximum
            ):
                raise StrategyParamError(
                    f"Parameter '{self.name}' must be between {self.minimum} and {self.maximum}."
                )
            return value
        if not isinstance(value, str) or value not in self.choices:
            raise StrategyParamError(f"Parameter '{self.name}' is not one of the allowed values.")
        return value

    def describe(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "type": self.kind.value, "required": self.required}
        if self.default is not None:
            out["default"] = self.default
        if self.minimum is not None:
            out["minimum"] = self.minimum
        if self.maximum is not None:
            out["maximum"] = self.maximum
        if self.choices:
            out["choices"] = list(self.choices)
        if self.description:
            out["description"] = self.description
        return out


@dataclass(frozen=True)
class SumLimit:
    """Declarative cross-parameter bound: the sum of the named integer parameters must not exceed ``maximum``."""

    params: tuple[str, ...]
    maximum: int


@dataclass(frozen=True)
class StrategyDefinition:
    """What a strategy is. Pure data: no callable, no algorithm."""

    name: str
    description: str
    params: tuple[ParamSpec, ...]
    protection_rank: int  # higher = more protective; only used for deterministic tie-breaking
    applicable_types: frozenset[str] | None = None  # None = any detected type
    excluded_types: frozenset[str] = frozenset()
    sum_limits: tuple[SumLimit, ...] = ()
    deterministic: bool = True  # same input -> same output (matters for joins/analytics in 4B)
    requires_hmac: bool = False  # needs HMAC_SECRET to be configured before activation

    def describe(self) -> dict[str, Any]:
        """JSON-safe description for the options endpoint (no algorithm, no secret)."""
        return {
            "name": self.name,
            "description": self.description,
            "protection_rank": self.protection_rank,
            "deterministic": self.deterministic,
            "requires_hmac": self.requires_hmac,
            "applicable_types": None if self.applicable_types is None else sorted(self.applicable_types),
            "excluded_types": sorted(self.excluded_types),
            "params": [p.describe() for p in self.params],
        }


@dataclass(frozen=True)
class CustomMaskDefinition:
    """An entry of the code-registered ``CUSTOM_MASK`` allow-list: an id plus its own bounded parameters.

    Never user-supplied code, regular expressions or templates - a policy can only *name* an id that exists here.
    The allow-list is empty in Phase 4A.
    """

    custom_id: str
    description: str
    params: tuple[ParamSpec, ...] = ()
    protection_rank: int = 3


def _mask_char(default: str = DEFAULT_MASK_CHAR) -> ParamSpec:
    return ParamSpec("mask_char", ParamKind.CHOICE, default=default, choices=MASK_CHARS,
                     description="Character used for masked positions.")


def _build_builtins() -> tuple[StrategyDefinition, ...]:
    return (
        StrategyDefinition(
            name="FULL_MASK",
            description="Replace the whole value with a fixed mask. Strongest masking.",
            params=(
                _mask_char(),
                ParamSpec("fixed_length", ParamKind.INT, minimum=1, maximum=32,
                          description="Output length; omit to hide the original length."),
            ),
            protection_rank=5,
        ),
        StrategyDefinition(
            name="HASH_MASK",
            description="Replace the value with a keyed (HMAC-SHA256) digest; stable for joins.",
            params=(
                ParamSpec("hex_length", ParamKind.INT, default=16, minimum=8, maximum=64,
                          description="Number of hex characters kept from the digest."),
                ParamSpec("key_label", ParamKind.CHOICE, default=HASH_KEY_LABEL, choices=(HASH_KEY_LABEL,),
                          description="Which HMAC key to use."),
            ),
            protection_rank=4,
            deterministic=True,
            requires_hmac=True,
        ),
        StrategyDefinition(
            name="CUSTOM_MASK",
            description="A named, code-registered masking routine (allow-list; empty in this phase).",
            params=(),  # parameters come from the chosen allow-list entry
            protection_rank=3,
            deterministic=False,  # unknown until the entry is known
        ),
        StrategyDefinition(
            name="EMAIL_MASK",
            description="Keep a short prefix of an e-mail address and mask the rest, optionally the domain.",
            params=(
                ParamSpec("keep_first", ParamKind.INT, default=1, minimum=0, maximum=3,
                          description="Leading characters of the local part kept visible."),
                ParamSpec("mask_domain", ParamKind.BOOL, default=False, description="Also mask the domain part."),
                _mask_char(),
            ),
            protection_rank=2,
            applicable_types=frozenset({"EMAIL"}),
        ),
        StrategyDefinition(
            name="PARTIAL_MASK",
            description="Keep a bounded number of leading/trailing characters and mask the rest.",
            params=(
                ParamSpec("keep_first", ParamKind.INT, default=0, minimum=0, maximum=8,
                          description="Leading characters kept visible."),
                ParamSpec("keep_last", ParamKind.INT, default=4, minimum=0, maximum=8,
                          description="Trailing characters kept visible."),
                _mask_char(),
            ),
            protection_rank=1,
            excluded_types=frozenset({"FREE_TEXT"}),
            sum_limits=(SumLimit(("keep_first", "keep_last"), 12),),
        ),
    )


def _validate_against(
    specs: Iterable[ParamSpec],
    params: Mapping[str, Any],
    *,
    ignore: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Validate ``params`` against ``specs``; returns the normalised dict (defaults filled, keys sorted)."""
    spec_by_name = {s.name: s for s in specs}
    unknown = [k for k in params if k not in spec_by_name and k not in ignore]
    if unknown:
        raise StrategyParamError("Unknown parameters are not allowed.")
    out: dict[str, Any] = {}
    for name, spec in spec_by_name.items():
        if name in params and params[name] is not None:
            out[name] = spec.normalise(params[name])
        elif spec.required:
            raise StrategyParamError(f"Parameter '{name}' is required.")
        elif spec.default is not None:
            out[name] = spec.default
    return out


class StrategyRegistry:
    """Holds strategy definitions. Mutable only until ``freeze()``; the module-level ``REGISTRY`` is frozen on import."""

    def __init__(self) -> None:
        self._strategies: dict[str, StrategyDefinition] = {}
        self._custom: dict[str, CustomMaskDefinition] = {}
        self._frozen = False

    # -- construction ----------------------------------------------------------------------------------------
    def register(self, definition: StrategyDefinition) -> None:
        self._ensure_mutable()
        if definition.name in self._strategies:
            raise ValueError("A strategy with this name is already registered.")
        ranks = {d.protection_rank for d in self._strategies.values()}
        if definition.protection_rank in ranks:
            raise ValueError("Protection ranks must be unique.")
        self._strategies[definition.name] = definition

    def register_custom(self, definition: CustomMaskDefinition) -> None:
        self._ensure_mutable()
        if not definition.custom_id or len(definition.custom_id) > MAX_CUSTOM_ID_LENGTH:
            raise ValueError("Invalid custom mask id.")
        if definition.custom_id in self._custom:
            raise ValueError("A custom mask with this id is already registered.")
        self._custom[definition.custom_id] = definition

    def freeze(self) -> None:
        self._frozen = True

    @property
    def frozen(self) -> bool:
        return self._frozen

    def _ensure_mutable(self) -> None:
        if self._frozen:
            raise RegistryFrozenError("The strategy registry is frozen.")

    # -- read access -----------------------------------------------------------------------------------------
    @property
    def strategies(self) -> Mapping[str, StrategyDefinition]:
        return MappingProxyType(self._strategies)

    @property
    def custom_masks(self) -> Mapping[str, CustomMaskDefinition]:
        return MappingProxyType(self._custom)

    def __contains__(self, name: object) -> bool:
        return name in self._strategies

    def get(self, name: str) -> StrategyDefinition:
        try:
            return self._strategies[name]
        except (KeyError, TypeError):
            raise StrategyParamError("Unknown masking strategy.") from None

    def protection_rank(self, name: str, custom_id: str | None = None) -> int:
        """Rank used for tie-breaking; a ``CUSTOM_MASK`` entry may carry its own rank."""
        if name == "CUSTOM_MASK" and custom_id is not None and custom_id in self._custom:
            return self._custom[custom_id].protection_rank
        return self.get(name).protection_rank

    # -- validation ------------------------------------------------------------------------------------------
    def is_applicable(self, name: str, detected_type: str | None) -> bool:
        """Whether the strategy suits ``detected_type``. ``None`` (no type selector) is always acceptable."""
        d = self.get(name)
        if detected_type is None:
            return True
        if detected_type in d.excluded_types:
            return False
        return d.applicable_types is None or detected_type in d.applicable_types

    def validate_params(
        self, name: str, params: Mapping[str, Any] | None, *, detected_type: str | None = None
    ) -> dict[str, Any]:
        """Return the normalised parameters (defaults filled, sorted keys) or raise ``StrategyParamError``."""
        d = self.get(name)
        if params is None:
            params = {}
        if not isinstance(params, Mapping) or not all(isinstance(k, str) for k in params):
            raise StrategyParamError("Strategy parameters must be an object.")
        if not self.is_applicable(name, detected_type):
            raise StrategyParamError("This strategy does not suit the selected detected type.")

        if name == "CUSTOM_MASK":
            out = self._validate_custom(params)
        else:
            out = _validate_against(d.params, params)
            for limit in d.sum_limits:
                if sum(out[p] for p in limit.params if p in out) > limit.maximum:
                    raise StrategyParamError("The combined visible characters exceed the allowed limit.")
        normalised = {k: out[k] for k in sorted(out)}
        if len(_canonical_json(normalised)) > MAX_PARAMS_JSON_LENGTH:
            raise StrategyParamError("The parameters are too large.")
        return normalised

    def _validate_custom(self, params: Mapping[str, Any]) -> dict[str, Any]:
        custom_id = params.get("custom_id")
        if not isinstance(custom_id, str) or custom_id not in self._custom:
            raise StrategyParamError("The custom mask is not registered.")
        entry = self._custom[custom_id]
        out = _validate_against(entry.params, params, ignore=frozenset({"custom_id"}))
        out["custom_id"] = custom_id
        return out

    def describe(self) -> list[dict[str, Any]]:
        """Descriptions of every strategy, most protective first (for the Admin options endpoint)."""
        ordered = sorted(self._strategies.values(), key=lambda d: -d.protection_rank)
        out = []
        for d in ordered:
            item = d.describe()
            if d.name == "CUSTOM_MASK":
                item["custom_ids"] = sorted(self._custom)
            out.append(item)
        return out


def _canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _default_registry() -> StrategyRegistry:
    registry = StrategyRegistry()
    for definition in _build_builtins():
        registry.register(definition)
    registry.freeze()
    return registry


# The process-wide registry: built-ins only, frozen at import time. ``CUSTOM_MASK`` has an empty allow-list in 4A.
REGISTRY = _default_registry()
STRATEGIES: Mapping[str, StrategyDefinition] = REGISTRY.strategies
STRATEGY_NAMES: tuple[str, ...] = tuple(sorted(STRATEGIES))


def validate_params(
    name: str, params: Mapping[str, Any] | None, *, detected_type: str | None = None
) -> dict[str, Any]:
    """Validate ``params`` for strategy ``name`` against the default registry."""
    return REGISTRY.validate_params(name, params, detected_type=detected_type)


def is_applicable(name: str, detected_type: str | None) -> bool:
    return REGISTRY.is_applicable(name, detected_type)


def protection_rank(name: str, custom_id: str | None = None) -> int:
    return REGISTRY.protection_rank(name, custom_id)
