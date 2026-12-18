"""The risk-floor seam used by the query API (Phase 4B.5).

This module computes **no risk score** and reads no risk event. It only defines WHERE a server-made ``Restriction``
(the Phase 4A.2 floor) comes from, so that a later zero-trust engine (Phase 5+) can be plugged in without touching the
API:

* ``RiskRestrictionProvider``  - the interface: ``restriction_for(principal, connection_name) -> Restriction``.
* ``ConfiguredFloorProvider``  - the default: one fixed floor read from TRUSTED server configuration (``Settings``).
  The default floor is ``MASK`` with ``FULL_MASK``, i.e. stricter than the masking policies alone. ``ALLOW`` ("no
  additional restriction") is returned only when an operator configured exactly ``ALLOW``.
* Anything unavailable, malformed or unexpected is reported as ``RiskUnavailableError`` (never a guess); the API turns
  that into a ``DENY`` floor, i.e. the existing fail-closed behaviour of the policy integration.

Nothing a client sends can reach this module: it is called with the server-authenticated user and the registered
connection name only.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from app.core.config import Settings
from app.services.policy.restrict import REASON_CODE_FORMAT, Restriction
from app.services.policy.strategies import REGISTRY, StrategyParamError
from app.services.policy.types import Decision


class RiskUnavailableError(Exception):
    """The risk floor could not be determined. Carries no detail on purpose."""

    def __init__(self) -> None:
        super().__init__("risk floor unavailable")


@runtime_checkable
class RiskRestrictionProvider(Protocol):
    def restriction_for(self, principal: Any, connection_name: str) -> Restriction: ...


class ConfiguredFloorProvider:
    """A fixed floor from trusted configuration. Re-reads the settings object on every call (no hidden cache)."""

    __slots__ = ("_settings",)

    def __init__(self, settings: Settings) -> None:
        object.__setattr__(self, "_settings", settings)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("ConfiguredFloorProvider is immutable")

    def __repr__(self) -> str:
        return "ConfiguredFloorProvider()"

    def restriction_for(self, principal: Any, connection_name: str) -> Restriction:
        try:
            s = self._settings
            floor, strategy, reason = s.query_risk_floor, s.query_risk_floor_strategy, s.query_risk_floor_reason
            if type(floor) is not str or type(reason) is not str or not REASON_CODE_FORMAT.match(reason):
                raise RiskUnavailableError()
            if floor == "ALLOW":
                return Restriction(Decision.ALLOW, reason_code=reason)
            if floor == "DENY":
                return Restriction(Decision.DENY, reason_code=reason)
            if floor == "MASK":
                if type(strategy) is not str:
                    raise RiskUnavailableError()
                try:
                    REGISTRY.validate_params(strategy, {})  # a known strategy that needs no parameters
                except StrategyParamError:
                    raise RiskUnavailableError() from None
                return Restriction(Decision.MASK, strategy=strategy, reason_code=reason)
        except RiskUnavailableError:
            raise
        except Exception:  # noqa: BLE001 - never forward the cause (it could quote configuration)
            pass
        raise RiskUnavailableError()


__all__ = ["ConfiguredFloorProvider", "RiskRestrictionProvider", "RiskUnavailableError"]
