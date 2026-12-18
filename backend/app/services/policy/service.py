"""Masking-policy service (Phase 4A.4): validate, enforce business rules, coordinate the store.

What this layer does
--------------------
* Creates policies (always **inactive**, version 1), updates them, activates and deactivates them, and reads them
  back (single policy, filtered/paginated list, version history). Every result is a frozen, safe view from
  ``serialization`` - never a SQLAlchemy object.
* Validation is reused, not re-implemented: shape rules (name, role, decision/strategy pairing, ALLOW guard, scope
  hierarchy, priority, classification, detected type) come from ``PolicyRule.violations`` (Phase 4A.1); strategy
  names and parameters from ``REGISTRY.validate_params`` (CUSTOM_MASK's allow-list is empty, so no custom id is
  accepted). Only what those cannot know is added here: field types, text bounds, the known application roles,
  that the connection descriptor is registered and active, the HASH_MASK activation guard and the policy cap.
* Nothing is silently repaired: invalid input is rejected with a fixed, value-free message (never coerced into a
  valid policy), an update that changes nothing is refused instead of creating a meaningless version, and an update
  can never switch a policy on - only ``activate_policy`` does.
* **Authorisation is not done here.** The caller (the Admin-only API of Phase 4A.5) decides who may call these
  methods and passes the authenticated user name as ``actor``; the service records it and trusts nothing else.

Transactions
------------
Each write method runs in exactly one transaction (``_transaction``): ``BEGIN IMMEDIATE`` first, then load -> validate
-> compare-and-swap UPDATE -> append the version snapshot -> COMMIT. Any exception rolls the whole thing back, so there
is never a policy row without its version row, and nothing is reported as successful unless it committed.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator, Mapping

from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import MaskxError
from app.models.meta import ROLES, MaskingPolicy, utcnow
from app.services.policy import store
from app.services.policy.errors import (
    HmacNotConfiguredError,
    InvalidPolicyError,
    PolicyLimitReachedError,
    PolicyNameExistsError,
    PolicyNotFoundError,
    PolicyStateUnchangedError,
    PolicyStoreError,
    PolicyStoreUnavailableError,
    PolicyVersionConflictError,
)
from app.services.policy.serialization import (
    Page,
    PolicyVersionView,
    PolicyView,
    canonical_json,
    make_page,
    policy_to_view,
    version_to_view,
)
from app.services.policy.store import DEFINITION_FIELDS
from app.services.policy.strategies import REGISTRY, StrategyParamError
from app.services.policy.types import (
    CLASSIFICATIONS,
    DEFAULT_PRIORITY,
    DETECTED_TYPE_FORMAT,
    ROLE_FORMAT,
    WILDCARD_ROLE,
    Decision,
    PolicyRule,
)

logger = logging.getLogger("maskx.policy")

MAX_POLICIES = 5000
DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 200
MAX_PAGE = 100_000
MAX_POLICY_ID = 2**31 - 1
MAX_ACTOR_LENGTH = 64
MIN_REASON_LENGTH = 5
MAX_REASON_LENGTH = 300
ALLOWED_ROLES: frozenset[str] = frozenset(ROLES) | {WILDCARD_ROLE}

# ---- fixed, value-free messages (these never echo what the caller submitted) ----------------------------------------
M_NAME = "The policy name must be 1-120 characters, without surrounding spaces or control characters."
M_DESCRIPTION = "The description must be at most 500 characters and contain no control characters."
M_IDENTIFIER = (
    "A connection name (up to 64) or a schema, table or column name (up to 128) must be non-empty, without "
    "surrounding spaces or control characters."
)
M_JUSTIFICATION = "The justification must be 1-500 characters, without surrounding spaces or control characters."
M_TYPE = "A policy field has the wrong type."
M_ROLE_UNKNOWN = "The role is not a recognised application role."
M_PARAMS_FORBIDDEN = "Only a MASK policy may carry strategy parameters."
M_REQUIRED = "The policy name, role and decision are required."
M_UNKNOWN_FIELD = "The request contains a field that cannot be set."
M_EMPTY_UPDATE = "An update must change at least one field."
M_CONNECTION_UNKNOWN = "The connection is not registered."
M_CONNECTION_INACTIVE = "The connection is not active."
M_ACTIVE_ALLOW_EDIT = "An active ALLOW policy cannot be edited; deactivate it first."
M_REASON = "A change reason of 5-300 characters, without control characters, is required."
M_EXPECTED_VERSION = "The expected version must be a positive whole number."
M_ACTOR = "The acting user is not valid."
M_PAGINATION = "The page or page size is out of range."
M_FILTER = "A filter value is not valid."
M_VERSION_NUMBER = "The version must be a positive whole number."


# ---------------------------------------------------------------------------------------------------------------
# pure validation helpers
# ---------------------------------------------------------------------------------------------------------------
def _clean_text(value: Any, lo: int, hi: int, *, trimmed: bool = True) -> bool:
    """A string of ``lo..hi`` characters with no control character (and, if ``trimmed``, no surrounding whitespace)."""
    if not isinstance(value, str) or not lo <= len(value) <= hi:
        return False
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value):  # Unicode category Cc (control characters)
        return False
    return not trimmed or value == value.strip()


def _optional(value: Any, lo: int, hi: int) -> bool:
    return value is None or _clean_text(value, lo, hi)


def _int(value: Any) -> bool:
    return type(value) is int


def validate_definition(raw: Mapping[str, Any], *, policy_id: int = 0) -> dict[str, Any]:
    """Validate a COMPLETE policy definition and return the normalised one; raise ``InvalidPolicyError`` otherwise.

    ``raw`` carries every field of ``DEFINITION_FIELDS``. The result has ``decision`` as its string value and
    ``strategy_params`` as the registry-normalised dict. Nothing is coerced: a wrong type or an out-of-range value is
    reported, never "fixed". Pure - no database, clock or randomness.
    """
    problems: list[str] = []

    def bad(message: str) -> None:
        if message not in problems:
            problems.append(message)

    if not _clean_text(raw["name"], 1, 120):
        bad(M_NAME)
    if raw["description"] is not None and not _clean_text(raw["description"], 1, 500, trimmed=False):
        bad(M_DESCRIPTION)
    for key, limit in (("connection_name", 64), ("schema_name", 128), ("table_name", 128), ("column_name", 128)):
        if not _optional(raw[key], 1, limit):
            bad(M_IDENTIFIER)
    if raw["justification"] is not None and not _clean_text(raw["justification"], 1, 500):
        bad(M_JUSTIFICATION)
    for key in ("role", "detected_type", "classification", "strategy"):
        if not (isinstance(raw[key], str) or (raw[key] is None and key != "role")):
            bad(M_TYPE)
    if not _int(raw["priority"]):
        bad(M_TYPE)
    params_in = raw["strategy_params"]
    if params_in is not None and not isinstance(params_in, Mapping):
        bad(M_TYPE)

    decision_raw = raw["decision"]
    decision: Decision | None = None
    if isinstance(decision_raw, Decision):
        decision = decision_raw
    elif isinstance(decision_raw, str) and decision_raw in {d.value for d in Decision}:
        decision = Decision(decision_raw)

    if problems:  # wrong types: stop before the rule objects (which assume the right types) are built
        raise InvalidPolicyError(problems[0], tuple(problems))

    role = raw["role"]
    if (role == WILDCARD_ROLE or ROLE_FORMAT.match(role)) and role not in ALLOWED_ROLES:
        bad(M_ROLE_UNKNOWN)

    # strategy: validated by the registry (names, bounded parameters, applicability, empty CUSTOM_MASK allow-list)
    normalised: dict[str, Any] = {}
    if decision is Decision.MASK and raw["strategy"]:
        try:
            normalised = REGISTRY.validate_params(raw["strategy"], params_in, detected_type=raw["detected_type"])
        except StrategyParamError as e:  # fixed text, never the submitted value
            bad(str(e))
    elif params_in:
        bad(M_PARAMS_FORBIDDEN)

    rule = PolicyRule(
        id=policy_id, name=raw["name"], role=role, decision=decision if decision is not None else decision_raw,
        connection_name=raw["connection_name"], schema_name=raw["schema_name"], table_name=raw["table_name"],
        column_name=raw["column_name"], detected_type=raw["detected_type"], classification=raw["classification"],
        strategy=raw["strategy"], strategy_params=normalised, priority=raw["priority"],
        justification=raw["justification"], is_active=False,
    )
    for message in rule.violations():
        bad(message)
    if problems:
        raise InvalidPolicyError(problems[0], tuple(problems))

    clean = {key: raw[key] for key in DEFINITION_FIELDS}
    clean["decision"] = decision.value  # type: ignore[union-attr]
    clean["strategy_params"] = normalised
    return clean


def _check_id(policy_id: Any) -> int:
    if type(policy_id) is not int or not 1 <= policy_id <= MAX_POLICY_ID:
        raise PolicyNotFoundError()
    return policy_id


def _check_expected_version(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise InvalidPolicyError(M_EXPECTED_VERSION)
    return value


def _check_actor(actor: Any) -> str:
    if not _clean_text(actor, 1, MAX_ACTOR_LENGTH):
        raise InvalidPolicyError(M_ACTOR)
    return actor


def _check_reason(reason: Any, *, required: bool) -> str | None:
    if reason is None and not required:
        return None
    if not _clean_text(reason, MIN_REASON_LENGTH, MAX_REASON_LENGTH) or len(reason.strip()) < MIN_REASON_LENGTH:
        raise InvalidPolicyError(M_REASON)
    return reason


def _check_pagination(page: Any, page_size: Any) -> None:
    if type(page) is not int or type(page_size) is not int or not 1 <= page <= MAX_PAGE or not 1 <= page_size <= MAX_PAGE_SIZE:
        raise InvalidPolicyError(M_PAGINATION)


def _clean_filters(**filters: Any) -> dict[str, Any]:
    """Validate the optional list filters; returns only the ones that were given."""
    out: dict[str, Any] = {}
    for key, value in filters.items():
        if value is None:
            continue
        if key == "is_active":
            ok = type(value) is bool
        elif key == "decision":
            ok = isinstance(value, (str, Decision)) and (value.value if isinstance(value, Decision) else value) in {
                d.value for d in Decision
            }
            value = value.value if isinstance(value, Decision) else value
        elif key == "role":
            ok = isinstance(value, str) and value in ALLOWED_ROLES
        elif key == "detected_type":
            ok = isinstance(value, str) and bool(DETECTED_TYPE_FORMAT.match(value))
        elif key == "classification":
            ok = isinstance(value, str) and value in CLASSIFICATIONS
        elif key == "strategy":
            ok = _clean_text(value, 1, 32)
        else:  # connection_name / schema_name / table_name / column_name
            ok = _clean_text(value, 1, 64 if key == "connection_name" else 128)
        if not ok:
            raise InvalidPolicyError(M_FILTER)
        out[key] = value
    return out


def _definition_from_row(row: MaskingPolicy) -> dict[str, Any]:
    """The stored definition in the same shape ``validate_definition`` returns (parameters as a dict)."""
    view = policy_to_view(row)
    out = {key: getattr(view, key) for key in DEFINITION_FIELDS}
    out["strategy_params"] = dict(view.strategy_params)
    return out


def _to_columns(definition: Mapping[str, Any], keys: Any = DEFINITION_FIELDS) -> dict[str, Any]:
    cols = {key: definition[key] for key in keys}
    if "strategy_params" in cols:
        cols["strategy_params"] = canonical_json(cols["strategy_params"])
    return cols


def hmac_configured_from_settings(settings: Settings) -> bool:
    """Whether HMAC_SECRET is set and long enough for HASH_MASK. The secret itself is never read into a result."""
    return len(settings.hmac_secret.get_secret_value()) >= 32


# ---------------------------------------------------------------------------------------------------------------
# the service
# ---------------------------------------------------------------------------------------------------------------
class PolicyService:
    """Policy lifecycle on the metadata database. One instance per ``sessionmaker``; thread-safe (sessions are per call).

    ``hmac_configured`` tells the HASH_MASK activation guard whether HMAC_SECRET is usable (default: no - fail
    closed); the API layer passes ``lambda: hmac_configured_from_settings(settings)``.
    """

    def __init__(
        self,
        session_factory: Callable[[], Session],  # a sessionmaker, or (API) a callable returning the request's session
        *,
        hmac_configured: Callable[[], bool] = lambda: False,
        max_policies: int = MAX_POLICIES,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._session_factory = session_factory
        self._hmac_configured = hmac_configured
        self._max_policies = max_policies
        self._clock = clock

    # ---- plumbing ----------------------------------------------------------------------------------------------
    @staticmethod
    def _translate(error: SQLAlchemyError) -> MaskxError:
        if isinstance(error, OperationalError) and "no such table" in str(getattr(error, "orig", "")).lower():
            return PolicyStoreUnavailableError()
        logger.error("Policy store operation failed (%s); the transaction was rolled back.", type(error).__name__)
        return PolicyStoreError()

    @contextmanager
    def _transaction(self) -> Iterator[Session]:
        """One write transaction: write lock first, commit at the end, full rollback on any exception."""
        session = self._session_factory()
        try:
            store.begin_write(session)
            yield session
            session.commit()
        except MaskxError:
            session.rollback()
            raise
        except SQLAlchemyError as e:
            session.rollback()
            raise self._translate(e) from None
        except BaseException:
            session.rollback()
            raise
        finally:
            session.close()

    @contextmanager
    def _read(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            yield session
        except MaskxError:
            raise
        except SQLAlchemyError as e:
            raise self._translate(e) from None
        finally:
            session.rollback()
            session.close()

    def _load(self, session: Session, policy_id: Any, expected_version: int | None = None) -> MaskingPolicy:
        row = store.get_policy(session, _check_id(policy_id))
        if row is None:
            raise PolicyNotFoundError()
        if expected_version is not None and row.version != expected_version:
            raise PolicyVersionConflictError()  # stale: nothing is written
        return row

    def _resolve_connection(self, session: Session, definition: dict[str, Any], *, require_active: bool) -> None:
        """Replace ``connection_name`` by the registered spelling; refuse unknown (and, if asked, inactive) ones."""
        name = definition["connection_name"]
        if name is None:
            return
        found = store.find_connection(session, name)
        if found is None:
            raise InvalidPolicyError(M_CONNECTION_UNKNOWN)
        registered, active = found
        if require_active and not active:
            raise InvalidPolicyError(M_CONNECTION_INACTIVE)
        definition["connection_name"] = registered

    def _require_hmac(self, strategy: str | None) -> None:
        if strategy is not None and REGISTRY.get(strategy).requires_hmac and not self._hmac_configured():
            raise HmacNotConfiguredError()

    # ---- create -------------------------------------------------------------------------------------------------
    def create_policy(
        self, definition: Mapping[str, Any], *, actor: str, change_reason: str | None = None
    ) -> PolicyView:
        """Create a policy: inactive, version 1, with its complete creation snapshot, atomically."""
        actor = _check_actor(actor)
        reason = _check_reason(change_reason, required=False)
        if not isinstance(definition, Mapping) or not set(definition) <= set(DEFINITION_FIELDS):
            raise InvalidPolicyError(M_UNKNOWN_FIELD)
        if not all(definition.get(k) is not None for k in ("name", "role", "decision")):
            raise InvalidPolicyError(M_REQUIRED)
        raw = {
            "description": None, "connection_name": None, "schema_name": None, "table_name": None,
            "column_name": None, "detected_type": None, "classification": None, "strategy": None,
            "strategy_params": {}, "priority": DEFAULT_PRIORITY, "justification": None,
        }
        raw.update(definition)
        clean = validate_definition(raw)

        with self._transaction() as session:
            if store.count_policies(session) >= self._max_policies:
                raise PolicyLimitReachedError()
            self._resolve_connection(session, clean, require_active=True)
            if store.name_exists(session, clean["name"]):
                raise PolicyNameExistsError()
            now = self._clock()
            row = store.insert_policy(
                session,
                {
                    **_to_columns(clean), "is_active": False, "version": 1, "created_by": actor,
                    "updated_by": actor, "created_at": now, "updated_at": now,
                },
            )
            store.insert_version(
                session, row, change_type="create", change_reason=reason, changed_by=actor, changed_at=now
            )
            view = policy_to_view(row)
        logger.info("Masking policy %d created (version 1) by %s.", view.id, actor)
        return view

    # ---- read ---------------------------------------------------------------------------------------------------
    def get_policy(self, policy_id: int) -> PolicyView:
        with self._read() as session:
            row = store.get_policy(session, _check_id(policy_id))
            if row is None:
                raise PolicyNotFoundError()
            return policy_to_view(row)

    def list_policies(
        self,
        *,
        is_active: bool | None = None,
        connection_name: str | None = None,
        schema_name: str | None = None,
        table_name: str | None = None,
        column_name: str | None = None,
        role: str | None = None,
        decision: str | Decision | None = None,
        detected_type: str | None = None,
        classification: str | None = None,
        strategy: str | None = None,
        page: int = 1,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> Page[PolicyView]:
        """Policies matching ALL given filters (exact match, applied in SQL), ``priority`` desc then ``id`` asc."""
        _check_pagination(page, page_size)
        filters = _clean_filters(
            is_active=is_active, connection_name=connection_name, schema_name=schema_name, table_name=table_name,
            column_name=column_name, role=role, decision=decision, detected_type=detected_type,
            classification=classification, strategy=strategy,
        )
        with self._read() as session:
            rows, total = store.query_policies(session, filters, page=page, page_size=page_size)
            return make_page([policy_to_view(r) for r in rows], total, page, page_size)

    # ---- update -------------------------------------------------------------------------------------------------
    def update_policy(
        self, policy_id: int, *, actor: str, expected_version: int, changes: Mapping[str, Any], change_reason: str
    ) -> PolicyView:
        """Change definition fields of a policy that is still at ``expected_version``; appends one version.

        ``changes`` holds only the fields to change (anything outside ``DEFINITION_FIELDS`` - including
        ``is_active`` and ``version`` - is refused). The whole resulting policy is validated again. The policy's
        active/inactive state never changes here.
        """
        actor = _check_actor(actor)
        expected = _check_expected_version(expected_version)
        reason = _check_reason(change_reason, required=True)
        if not isinstance(changes, Mapping) or not set(changes) <= set(DEFINITION_FIELDS):
            raise InvalidPolicyError(M_UNKNOWN_FIELD)
        if not changes:
            raise InvalidPolicyError(M_EMPTY_UPDATE)

        with self._transaction() as session:
            row = self._load(session, policy_id, expected)
            current = _definition_from_row(row)
            clean = validate_definition({**current, **changes}, policy_id=row.id)
            self._resolve_connection(
                session, clean, require_active=clean["connection_name"] != current["connection_name"]
            )
            changed = [key for key in DEFINITION_FIELDS if clean[key] != current[key]]
            if not changed:
                raise PolicyStateUnchangedError()
            if row.is_active and Decision.ALLOW.value in (row.decision, clean["decision"]):
                # raw access goes live only through an explicit, audited activation
                raise InvalidPolicyError(M_ACTIVE_ALLOW_EDIT)
            if row.is_active and "strategy" in changed:
                self._require_hmac(clean["strategy"])
            if "name" in changed and store.name_exists(session, clean["name"], exclude_id=row.id):
                raise PolicyNameExistsError()
            now = self._clock()
            row = store.compare_and_swap(
                session, row.id, expected, {**_to_columns(clean, changed), "updated_by": actor, "updated_at": now}
            )
            store.insert_version(
                session, row, change_type="update", change_reason=reason, changed_by=actor, changed_at=now
            )
            view = policy_to_view(row)
        logger.info("Masking policy %d updated to version %d by %s.", view.id, view.version, actor)
        return view

    # ---- activate / deactivate ----------------------------------------------------------------------------------
    def activate_policy(self, policy_id: int, *, actor: str, expected_version: int, change_reason: str) -> PolicyView:
        """Switch a policy on after re-validating all of it. Already active -> ``PolicyStateUnchangedError`` (no version)."""
        actor = _check_actor(actor)
        expected = _check_expected_version(expected_version)
        reason = _check_reason(change_reason, required=True)
        with self._transaction() as session:
            row = self._load(session, policy_id, expected)
            if row.is_active:
                raise PolicyStateUnchangedError()
            clean = validate_definition(_definition_from_row(row), policy_id=row.id)
            self._resolve_connection(session, clean, require_active=True)
            self._require_hmac(clean["strategy"])
            now = self._clock()
            row = store.compare_and_swap(
                session, row.id, expected,
                {"is_active": True, "activated_by": actor, "activated_at": now, "updated_by": actor, "updated_at": now},
            )
            store.insert_version(
                session, row, change_type="activate", change_reason=reason, changed_by=actor, changed_at=now
            )
            view = policy_to_view(row)
        logger.info("Masking policy %d activated (version %d) by %s.", view.id, view.version, actor)
        return view

    def deactivate_policy(
        self, policy_id: int, *, actor: str, expected_version: int, change_reason: str
    ) -> PolicyView:
        """Switch a policy off. Already inactive -> ``PolicyStateUnchangedError`` (no version is created)."""
        actor = _check_actor(actor)
        expected = _check_expected_version(expected_version)
        reason = _check_reason(change_reason, required=True)
        with self._transaction() as session:
            row = self._load(session, policy_id, expected)
            if not row.is_active:
                raise PolicyStateUnchangedError()
            now = self._clock()
            row = store.compare_and_swap(
                session, row.id, expected,
                {
                    "is_active": False, "deactivated_by": actor, "deactivated_at": now, "updated_by": actor,
                    "updated_at": now,
                },
            )
            store.insert_version(
                session, row, change_type="deactivate", change_reason=reason, changed_by=actor, changed_at=now
            )
            view = policy_to_view(row)
        logger.info("Masking policy %d deactivated (version %d) by %s.", view.id, view.version, actor)
        return view

    # ---- history ------------------------------------------------------------------------------------------------
    def list_versions(
        self, policy_id: int, *, page: int = 1, page_size: int = DEFAULT_PAGE_SIZE, newest_first: bool = True
    ) -> Page[PolicyVersionView]:
        """The immutable snapshots of a policy, ordered by version - newest first by default (``newest_first=False``
        gives the oldest first). Version numbers are unique per policy, so the order is total and deterministic."""
        _check_pagination(page, page_size)
        if type(newest_first) is not bool:
            raise InvalidPolicyError(M_FILTER)
        with self._read() as session:
            if store.get_policy(session, _check_id(policy_id)) is None:
                raise PolicyNotFoundError()
            rows, total = store.query_versions(
                session, policy_id, page=page, page_size=page_size, newest_first=newest_first
            )
            return make_page([version_to_view(r) for r in rows], total, page, page_size)

    def get_version(self, policy_id: int, version: int) -> PolicyVersionView:
        if type(version) is not int or version < 1:
            raise InvalidPolicyError(M_VERSION_NUMBER)
        with self._read() as session:
            if store.get_policy(session, _check_id(policy_id)) is None:
                raise PolicyNotFoundError()
            row = store.get_version(session, policy_id, version)
            if row is None:
                raise PolicyNotFoundError()
            return version_to_view(row)


__all__ = [
    "DEFAULT_PAGE_SIZE", "MAX_PAGE_SIZE", "MAX_POLICIES", "PolicyService", "hmac_configured_from_settings",
    "validate_definition",
]
