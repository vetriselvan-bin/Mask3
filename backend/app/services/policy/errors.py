"""Error types of the policy API (Phase 4A). Messages are fixed text: never a parameter value, a justification,
a connection string or any data value. ``invalid_policy`` carries one of the fixed rule messages."""

from __future__ import annotations

from app.core.errors import MaskxError


class PolicyNotFoundError(MaskxError):
    status_code = 404
    code = "policy_not_found"

    def __init__(self, message: str = "Masking policy not found."):
        super().__init__(message)


class InvalidPolicyError(MaskxError):
    status_code = 422
    code = "invalid_policy"

    def __init__(self, message: str = "The masking policy is not valid.", problems: tuple[str, ...] = ()):
        super().__init__(message)
        # every fixed rule message that applied (``message`` is the first); never contains a submitted value
        self.problems: tuple[str, ...] = tuple(problems) or (message,)


class PolicyNameExistsError(MaskxError):
    status_code = 409
    code = "policy_name_exists"

    def __init__(self, message: str = "A masking policy with this name already exists."):
        super().__init__(message)


class PolicyVersionConflictError(MaskxError):
    status_code = 409
    code = "policy_version_conflict"

    def __init__(self, message: str = "The policy was changed by someone else. Reload it and try again."):
        super().__init__(message)


class PolicyStateUnchangedError(MaskxError):
    status_code = 409
    code = "policy_state_unchanged"

    def __init__(self, message: str = "The policy is already in the requested state."):
        super().__init__(message)


class HmacNotConfiguredError(MaskxError):
    status_code = 409
    code = "hmac_not_configured"

    def __init__(self, message: str = "HASH_MASK cannot be activated until HMAC_SECRET is configured."):
        super().__init__(message)


class PolicyLimitReachedError(MaskxError):
    status_code = 409
    code = "policy_limit_reached"

    def __init__(self, message: str = "The maximum number of masking policies has been reached."):
        super().__init__(message)


class PolicyStoreError(MaskxError):
    """An unexpected persistence failure (the transaction was rolled back, nothing was changed). The message is
    fixed: it never carries SQL, parameter values, paths or connection strings."""

    status_code = 500
    code = "policy_store_error"

    def __init__(self, message: str = "The policy store could not complete the operation. Nothing was changed."):
        super().__init__(message)


class PolicyStoreUnavailableError(MaskxError):
    status_code = 503
    code = "policy_store_unavailable"

    def __init__(
        self,
        message: str = "The policy store is unavailable. The metadata schema must be upgraded: "
        "run scripts/init_meta_db.py.",
    ):
        super().__init__(message)
