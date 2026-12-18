"""Safe, deterministic representations of stored policies (Phase 4A.4).

Nothing outside this module (and ``store.py``) ever sees a SQLAlchemy object: the service hands out the frozen views
defined here. A view carries configuration only - coordinates, role, decision, strategy name and bounded parameters,
audit actors and timestamps. There is no field that could hold a data value, a secret, a connection string or a
database internal (no ORM state, no row ids of other tables, no SQL).

* ``canonical_json`` - the single spelling of strategy parameters (sorted keys, compact, UTF-8 characters kept); it is
  identical to what the strategy registry validates and what the CHECK constraint in the metadata schema demands.
* timestamps are naive UTC in the database and always rendered as ``YYYY-MM-DDTHH:MM:SS.ffffffZ``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Generic, Mapping, Sequence, TypeVar

from app.models.meta import MaskingPolicy, MaskingPolicyVersion
from app.services.policy.errors import PolicyStoreError
from app.services.policy.types import Decision, PolicyRule

T = TypeVar("T")


def canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(dict(value), sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def format_timestamp(value: datetime | None) -> str | None:
    """ISO-8601 UTC with fixed precision (``None`` stays ``None``). Stored values are naive UTC."""
    if value is None:
        return None
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _load_params(raw: str) -> Mapping[str, Any]:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        raise PolicyStoreError() from None
    if not isinstance(value, dict):
        raise PolicyStoreError()
    return MappingProxyType(value)


@dataclass(frozen=True)
class PolicyView:
    """The current state of one policy."""

    id: int
    name: str
    description: str | None
    connection_name: str | None
    schema_name: str | None
    table_name: str | None
    column_name: str | None
    detected_type: str | None
    classification: str | None
    role: str
    decision: str
    strategy: str | None
    strategy_params: Mapping[str, Any] = field(hash=False)
    priority: int
    justification: str | None
    is_active: bool
    version: int
    created_by: str
    updated_by: str
    created_at: str
    updated_at: str
    activated_by: str | None
    activated_at: str | None
    deactivated_by: str | None
    deactivated_at: str | None

    def to_dict(self) -> dict[str, Any]:
        out = {name: getattr(self, name) for name in self.__dataclass_fields__}
        out["strategy_params"] = dict(self.strategy_params)
        return out

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def to_rule(self) -> PolicyRule:
        """The evaluator's view of this policy (Phase 4A.2)."""
        return PolicyRule(
            id=self.id, name=self.name, role=self.role, decision=Decision(self.decision),
            connection_name=self.connection_name, schema_name=self.schema_name, table_name=self.table_name,
            column_name=self.column_name, detected_type=self.detected_type, classification=self.classification,
            strategy=self.strategy, strategy_params=dict(self.strategy_params), priority=self.priority,
            justification=self.justification, is_active=self.is_active, version=self.version,
        )


@dataclass(frozen=True)
class PolicyVersionView:
    """One immutable snapshot: the complete policy configuration after one change."""

    id: int
    policy_id: int
    version: int
    change_type: str
    change_reason: str | None
    name: str
    connection_name: str | None
    schema_name: str | None
    table_name: str | None
    column_name: str | None
    detected_type: str | None
    classification: str | None
    role: str
    decision: str
    strategy: str | None
    strategy_params: Mapping[str, Any] = field(hash=False)
    priority: int
    justification: str | None
    is_active: bool
    changed_by: str
    changed_at: str

    def to_dict(self) -> dict[str, Any]:
        out = {name: getattr(self, name) for name in self.__dataclass_fields__}
        out["strategy_params"] = dict(self.strategy_params)
        return out


@dataclass(frozen=True)
class Page(Generic[T]):
    items: tuple[T, ...]
    total: int
    page: int
    page_size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": [i.to_dict() for i in self.items],  # type: ignore[attr-defined]
            "total": self.total,
            "page": self.page,
            "page_size": self.page_size,
        }


def policy_to_view(row: MaskingPolicy) -> PolicyView:
    return PolicyView(
        id=row.id, name=row.name, description=row.description, connection_name=row.connection_name,
        schema_name=row.schema_name, table_name=row.table_name, column_name=row.column_name,
        detected_type=row.detected_type, classification=row.classification, role=row.role, decision=row.decision,
        strategy=row.strategy, strategy_params=_load_params(row.strategy_params), priority=row.priority,
        justification=row.justification, is_active=bool(row.is_active), version=row.version,
        created_by=row.created_by, updated_by=row.updated_by, created_at=format_timestamp(row.created_at) or "",
        updated_at=format_timestamp(row.updated_at) or "", activated_by=row.activated_by,
        activated_at=format_timestamp(row.activated_at), deactivated_by=row.deactivated_by,
        deactivated_at=format_timestamp(row.deactivated_at),
    )


def version_to_view(row: MaskingPolicyVersion) -> PolicyVersionView:
    return PolicyVersionView(
        id=row.id, policy_id=row.policy_id, version=row.version, change_type=row.change_type,
        change_reason=row.change_reason, name=row.name, connection_name=row.connection_name,
        schema_name=row.schema_name, table_name=row.table_name, column_name=row.column_name,
        detected_type=row.detected_type, classification=row.classification, role=row.role, decision=row.decision,
        strategy=row.strategy, strategy_params=_load_params(row.strategy_params), priority=row.priority,
        justification=row.justification, is_active=bool(row.is_active), changed_by=row.changed_by,
        changed_at=format_timestamp(row.changed_at) or "",
    )


def make_page(items: Sequence[T], total: int, page: int, page_size: int) -> Page[T]:
    return Page(items=tuple(items), total=total, page=page, page_size=page_size)
