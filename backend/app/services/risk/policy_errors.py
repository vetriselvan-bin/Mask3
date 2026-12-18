"""Error types of the risk policy manager (Phase 4C.5). Messages are fixed text: never a submitted value, a SQL
statement, a path, a credential or an internal exception message."""

from __future__ import annotations

from app.core.errors import MaskxError


class RiskPolicyNotFoundError(MaskxError):
    status_code = 404
    code = "risk_policy_not_found"

    def __init__(self) -> None:
        super().__init__("Risk policy not found.")


class RiskPolicyValidationError(MaskxError):
    """The submitted policy (or one stored as a draft) is not a valid scoring policy. ``problems`` are fixed rule
    messages, none containing a submitted value."""

    status_code = 422
    code = "invalid_risk_policy"

    def __init__(self, problems: tuple[str, ...] | list[str]) -> None:
        problems = tuple(problems) or ("The risk policy is not valid.",)
        super().__init__(problems[0])
        self.problems: tuple[str, ...] = problems


class RiskPolicyConflictError(MaskxError):
    status_code = 409
    code = "risk_policy_conflict"

    def __init__(self) -> None:
        super().__init__("The risk policy was changed by someone else. Reload it and try again.")


class RiskPolicyNotEditableError(MaskxError):
    status_code = 409
    code = "risk_policy_not_editable"

    def __init__(self) -> None:
        super().__init__("Only a DRAFT risk policy can be edited or activated. Clone this version to change it.")


class RiskPolicyUnchangedError(MaskxError):
    status_code = 409
    code = "risk_policy_unchanged"

    def __init__(self) -> None:
        super().__init__("The update does not change the policy.")


class RiskPolicyLimitError(MaskxError):
    status_code = 409
    code = "risk_policy_limit_reached"

    def __init__(self) -> None:
        super().__init__("The maximum number of risk policy versions has been reached.")


class RiskPolicyStoreError(MaskxError):
    status_code = 503
    code = "risk_policy_store_unavailable"

    def __init__(self) -> None:
        super().__init__("The risk policy store is temporarily unavailable.")


__all__ = [
    "RiskPolicyConflictError",
    "RiskPolicyLimitError",
    "RiskPolicyNotEditableError",
    "RiskPolicyNotFoundError",
    "RiskPolicyStoreError",
    "RiskPolicyUnchangedError",
    "RiskPolicyValidationError",
]
