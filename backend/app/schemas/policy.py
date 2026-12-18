"""Request / response models of the masking-policy management API (Phase 4A.5).

Requests are strict: unknown fields are refused (``extra="forbid"``), nothing is coerced (``strict=True``: ``True`` is
not an integer, ``5.0`` is not an integer, ``"5"`` is not an integer, ``"MASK"`` must match the enum exactly) and every
string is bounded. There is deliberately NO field for an actor, a user or role, a policy id, a version to assign, an
active flag or any audit column - those are decided by the server (the authenticated user, the service and the store).
The service stays the final authority for domain rules; these models only bound and type the input.

Responses are built from the service's safe views (``PolicyView`` / ``PolicyVersionView``), never from ORM objects,
and contain configuration, audit actors and timestamps only: no data value, secret, path or connection string.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.policy.strategies import STRATEGY_NAMES

RoleName = Literal["Admin", "Support", "Analyst", "*"]
DecisionName = Literal["ALLOW", "MASK", "DENY"]
ClassificationName = Literal["PII_HIGH", "FINANCIAL_CONFIDENTIAL", "NON_SENSITIVE", "REVIEW_REQUIRED"]
StrategyName = Literal[STRATEGY_NAMES]  # type: ignore[valid-type]  # derived from the one strategy registry
ChangeType = Literal["create", "update", "activate", "deactivate"]

MAX_PARAM_COUNT = 16
MAX_PARAM_KEY_LENGTH = 64
MAX_PARAM_STRING_LENGTH = 64
ParamValue = str | int | bool  # strategy parameters are bounded scalars; the registry validates names and ranges

NOT_NULLABLE = ("name", "role", "decision", "priority")  # a PATCH may clear the others with an explicit null


def _check_params(value: dict[str, ParamValue] | None) -> dict[str, ParamValue] | None:
    for key, item in (value or {}).items():
        if len(key) > MAX_PARAM_KEY_LENGTH or (isinstance(item, str) and len(item) > MAX_PARAM_STRING_LENGTH):
            raise ValueError("Strategy parameter names and text values are too long.")
    return value


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True)


class PolicyCreateRequest(_Request):
    """Create a policy. It always starts inactive at version 1; the creator is the authenticated user."""

    name: str = Field(min_length=1, max_length=120, description="Unique (case-insensitive) policy name")
    description: str | None = Field(default=None, min_length=1, max_length=500)
    connection_name: str | None = Field(default=None, min_length=1, max_length=64, description="Registered connection")
    schema_name: str | None = Field(default=None, min_length=1, max_length=128)
    table_name: str | None = Field(default=None, min_length=1, max_length=128)
    column_name: str | None = Field(default=None, min_length=1, max_length=128)
    detected_type: str | None = Field(default=None, min_length=1, max_length=40, description="Scanner type, e.g. EMAIL")
    classification: ClassificationName | None = None
    role: RoleName = Field(description="Exact application role, or '*' (never allowed for ALLOW)")
    decision: DecisionName
    strategy: StrategyName | None = Field(default=None, description="Required for MASK, forbidden otherwise")
    strategy_params: dict[str, ParamValue] | None = Field(
        default=None, max_length=MAX_PARAM_COUNT, description="Bounded parameters of the strategy (an object)"
    )
    priority: int = Field(default=100, ge=0, le=1000, description="0-1000; breaks ties only after severity")
    justification: str | None = Field(
        default=None, min_length=1, max_length=500, description="Required (>= 10 characters) for ALLOW"
    )
    change_reason: str | None = Field(default=None, min_length=5, max_length=300, description="Optional note")

    _params = field_validator("strategy_params")(_check_params)


class PolicyUpdateRequest(_Request):
    """Change some fields of a policy. ``expected_version`` and ``change_reason`` are mandatory; at least one editable
    field must be given. The request cannot change the active state, the version or any audit field."""

    expected_version: int = Field(ge=1, description="The version the client last saw; a stale value is a 409")
    change_reason: str = Field(min_length=5, max_length=300)
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, min_length=1, max_length=500)
    connection_name: str | None = Field(default=None, min_length=1, max_length=64)
    schema_name: str | None = Field(default=None, min_length=1, max_length=128)
    table_name: str | None = Field(default=None, min_length=1, max_length=128)
    column_name: str | None = Field(default=None, min_length=1, max_length=128)
    detected_type: str | None = Field(default=None, min_length=1, max_length=40)
    classification: ClassificationName | None = None
    role: RoleName | None = None
    decision: DecisionName | None = None
    strategy: StrategyName | None = None
    strategy_params: dict[str, ParamValue] | None = Field(default=None, max_length=MAX_PARAM_COUNT)
    priority: int | None = Field(default=None, ge=0, le=1000)
    justification: str | None = Field(default=None, min_length=1, max_length=500)

    _params = field_validator("strategy_params")(_check_params)

    @model_validator(mode="after")
    def _required_fields_are_not_cleared(self) -> "PolicyUpdateRequest":
        for field in NOT_NULLABLE:
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"'{field}' cannot be null.")
        return self

    def changes(self) -> dict[str, Any]:
        """Only the fields the client explicitly sent (an explicit null clears a nullable field)."""
        editable = self.model_fields_set - {"expected_version", "change_reason"}
        return {name: getattr(self, name) for name in editable}


class PolicyActionRequest(_Request):
    """Activate or deactivate a policy."""

    expected_version: int = Field(ge=1, description="The version the client last saw; a stale value is a 409")
    change_reason: str = Field(min_length=5, max_length=300)


# ---- responses -------------------------------------------------------------------------------------------------
class PolicyResponse(_Response):
    id: int
    name: str
    description: str | None
    connection_name: str | None
    schema_name: str | None
    table_name: str | None
    column_name: str | None
    detected_type: str | None
    classification: ClassificationName | None
    role: RoleName
    decision: DecisionName
    strategy: StrategyName | None
    strategy_params: dict[str, Any]
    priority: int
    justification: str | None
    is_active: bool
    version: int
    created_by: str
    updated_by: str
    created_at: str = Field(description="UTC, ISO-8601 with microseconds and a trailing Z")
    updated_at: str
    activated_by: str | None
    activated_at: str | None
    deactivated_by: str | None
    deactivated_at: str | None


class PolicyListResponse(_Response):
    items: list[PolicyResponse]
    total: int
    page: int
    page_size: int


class PolicyVersionResponse(_Response):
    """One immutable snapshot: the complete policy configuration after one change."""

    id: int
    policy_id: int
    version: int
    change_type: ChangeType
    change_reason: str | None
    name: str
    connection_name: str | None
    schema_name: str | None
    table_name: str | None
    column_name: str | None
    detected_type: str | None
    classification: ClassificationName | None
    role: RoleName
    decision: DecisionName
    strategy: StrategyName | None
    strategy_params: dict[str, Any]
    priority: int
    justification: str | None
    is_active: bool
    changed_by: str
    changed_at: str


class PolicyVersionListResponse(_Response):
    items: list[PolicyVersionResponse]
    total: int
    page: int
    page_size: int


# ---- documented error envelope (what core/errors.py produces) -----------------------------------------------------
class ErrorDetail(_Response):
    loc: list[str | int] | None = None
    msg: str


class ErrorBody(_Response):
    code: str = Field(description="Stable machine-readable error code")
    message: str = Field(description="Fixed, value-free text")
    request_id: str | None = None
    details: list[ErrorDetail] | None = None


class ErrorResponse(_Response):
    error: ErrorBody
