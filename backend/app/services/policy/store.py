"""Persistence of masking policies and their immutable version history (Phase 4A.4).

This module is the only code that touches ``masking_policies`` / ``masking_policy_versions``. It works on a
SQLAlchemy ``Session`` bound to the **metadata** database and never commits: the caller (``PolicyService``) owns the
transaction, so a policy change and its version snapshot are always committed - or rolled back - together.

Guarantees implemented here
---------------------------
* ``begin_write`` takes SQLite's write lock up front (``BEGIN IMMEDIATE``), so a read-validate-write sequence cannot
  interleave with another writer.
* ``compare_and_swap`` is the only way a policy row is changed after creation: ``UPDATE ... WHERE id = :id AND
  version = :expected`` with the new version computed here (``expected + 1``, exactly once). Zero affected rows is a
  conflict - the in-memory version the caller read earlier is never trusted on its own.
* version rows are only ever INSERTed through the ORM (plain ``INSERT``; never ``OR REPLACE``, never UPDATE/DELETE).
  The append-only triggers of the schema remain the authoritative guard and are never touched.
* every value reaches the database as a bound parameter; nothing is interpolated into SQL text.

Errors raised are the fixed-message ``app.services.policy.errors`` types; no SQL or value ever appears in one.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.meta import DbConnection, MaskingPolicy, MaskingPolicyVersion
from app.services.policy.errors import (
    InvalidPolicyError,
    PolicyNameExistsError,
    PolicyNotFoundError,
    PolicyStoreError,
    PolicyVersionConflictError,
)

# Fields that define a policy (what a client may set). ``description`` is not part of a version snapshot.
DEFINITION_FIELDS: tuple[str, ...] = (
    "name", "description", "connection_name", "schema_name", "table_name", "column_name", "detected_type",
    "classification", "role", "decision", "strategy", "strategy_params", "priority", "justification",
)
SNAPSHOT_FIELDS: tuple[str, ...] = tuple(f for f in DEFINITION_FIELDS if f != "description")

# Columns a list query may filter on (equality only), keyed by the service-level filter name.
FILTER_COLUMNS = {
    "is_active": MaskingPolicy.is_active,
    "connection_name": MaskingPolicy.connection_name,
    "schema_name": MaskingPolicy.schema_name,
    "table_name": MaskingPolicy.table_name,
    "column_name": MaskingPolicy.column_name,
    "role": MaskingPolicy.role,
    "decision": MaskingPolicy.decision,
    "detected_type": MaskingPolicy.detected_type,
    "classification": MaskingPolicy.classification,
    "strategy": MaskingPolicy.strategy,
}
_PROTECTED_COLUMNS = frozenset({"id", "version"})


# ---------------------------------------------------------------------------------------------------------------
# transaction control
# ---------------------------------------------------------------------------------------------------------------
def begin_write(session: Session) -> None:
    """Start the write transaction and take the database write lock immediately (SQLite ``BEGIN IMMEDIATE``).

    Everything the caller reads afterwards is read under the lock, so "load, validate, write" is atomic with respect
    to other writers. A no-op if a transaction is already open on the connection.
    """
    conn = session.connection()
    if conn.dialect.name != "sqlite":
        return
    if not getattr(conn.connection.dbapi_connection, "in_transaction", False):
        conn.exec_driver_sql("BEGIN IMMEDIATE")


def _translate_integrity(error: IntegrityError) -> Exception:
    """Map a constraint failure to a fixed-message error (the driver message is inspected, never echoed)."""
    text = str(getattr(error, "orig", error))
    if "uq_mp_name_lower" in text:
        return PolicyNameExistsError()
    if "masking_policy_versions" in text and ("UNIQUE" in text or "append-only" in text):
        return PolicyVersionConflictError()
    # A CHECK / foreign key the service validation should already have caught: refuse, never persist.
    return InvalidPolicyError()


# ---------------------------------------------------------------------------------------------------------------
# reads
# ---------------------------------------------------------------------------------------------------------------
def get_policy(session: Session, policy_id: int) -> MaskingPolicy | None:
    """The policy row as currently stored (re-read from the database, never from a stale identity map)."""
    stmt = select(MaskingPolicy).where(MaskingPolicy.id == policy_id).execution_options(populate_existing=True)
    return session.execute(stmt).scalar_one_or_none()


def count_policies(session: Session) -> int:
    return int(session.execute(select(func.count()).select_from(MaskingPolicy)).scalar_one())


def name_exists(session: Session, name: str, *, exclude_id: int | None = None) -> bool:
    stmt = select(MaskingPolicy.id).where(func.lower(MaskingPolicy.name) == name.lower())
    if exclude_id is not None:
        stmt = stmt.where(MaskingPolicy.id != exclude_id)
    return session.execute(stmt.limit(1)).first() is not None


def find_connection(session: Session, name: str) -> tuple[str, bool] | None:
    """``(registered name, is_active)`` of the metadata connection descriptor called ``name`` (case-insensitive).

    Only the descriptor row is read; no connection is opened and no credential exists in this table.
    """
    stmt = select(DbConnection.name, DbConnection.is_active).where(
        or_(DbConnection.name == name, func.lower(DbConnection.name) == name.lower())
    )
    row = session.execute(stmt.limit(1)).first()
    return None if row is None else (row[0], bool(row[1]))


def query_policies(
    session: Session, filters: Mapping[str, Any], *, page: int, page_size: int
) -> tuple[list[MaskingPolicy], int]:
    """One page of policies plus the total count. Filters are applied in SQL; order: priority desc, id asc."""
    clauses = []
    for key, value in filters.items():
        column = FILTER_COLUMNS[key]  # KeyError = programming error, not user input (the service whitelists keys)
        clauses.append(column.is_(None) if value is None else column == value)
    total = int(session.execute(select(func.count()).select_from(MaskingPolicy).where(*clauses)).scalar_one())
    stmt = (
        select(MaskingPolicy)
        .where(*clauses)
        .order_by(MaskingPolicy.priority.desc(), MaskingPolicy.id.asc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    return list(session.execute(stmt).scalars()), total


def query_versions(
    session: Session, policy_id: int, *, page: int, page_size: int, newest_first: bool
) -> tuple[list[MaskingPolicyVersion], int]:
    where = MaskingPolicyVersion.policy_id == policy_id
    total = int(session.execute(select(func.count()).select_from(MaskingPolicyVersion).where(where)).scalar_one())
    order = MaskingPolicyVersion.version.desc() if newest_first else MaskingPolicyVersion.version.asc()
    stmt = select(MaskingPolicyVersion).where(where).order_by(order).limit(page_size).offset((page - 1) * page_size)
    return list(session.execute(stmt).scalars()), total


def get_version(session: Session, policy_id: int, version: int) -> MaskingPolicyVersion | None:
    stmt = select(MaskingPolicyVersion).where(
        MaskingPolicyVersion.policy_id == policy_id, MaskingPolicyVersion.version == version
    )
    return session.execute(stmt).scalar_one_or_none()


# ---------------------------------------------------------------------------------------------------------------
# writes (never commit)
# ---------------------------------------------------------------------------------------------------------------
def insert_policy(session: Session, values: Mapping[str, Any]) -> MaskingPolicy:
    """INSERT a new policy (version 1, inactive). ``values`` are column values; the caller validated them."""
    row = MaskingPolicy(**values)
    session.add(row)
    try:
        session.flush()
    except IntegrityError as e:
        raise _translate_integrity(e) from None
    return row


def compare_and_swap(
    session: Session, policy_id: int, expected_version: int, values: Mapping[str, Any]
) -> MaskingPolicy:
    """Change a policy only if it is still at ``expected_version``; the version becomes ``expected_version + 1``.

    ``UPDATE masking_policies SET ..., version = :expected + 1 WHERE id = :id AND version = :expected``. The affected
    row count decides: 1 = applied, 0 = somebody else changed (or removed) the row first.
    """
    if _PROTECTED_COLUMNS & set(values):
        raise ValueError("id and version are controlled by the store")
    stmt = (
        update(MaskingPolicy)
        .where(MaskingPolicy.id == policy_id, MaskingPolicy.version == expected_version)
        .values(**values, version=expected_version + 1)
        .execution_options(synchronize_session=False)
    )
    try:
        result = session.execute(stmt)
    except IntegrityError as e:
        raise _translate_integrity(e) from None
    if result.rowcount == 0:
        if get_policy(session, policy_id) is None:
            raise PolicyNotFoundError()
        raise PolicyVersionConflictError()
    if result.rowcount != 1:  # impossible for a primary-key predicate; never report success on the unexpected
        raise PolicyStoreError()
    row = get_policy(session, policy_id)
    if row is None:
        raise PolicyStoreError()
    return row


def insert_version(
    session: Session, policy: MaskingPolicy, *, change_type: str, change_reason: str | None, changed_by: str,
    changed_at: datetime,
) -> MaskingPolicyVersion:
    """Append the complete snapshot of ``policy`` (as stored right now) as a new version row. INSERT only."""
    snapshot = {field: getattr(policy, field) for field in SNAPSHOT_FIELDS}
    snapshot["is_active"] = bool(policy.is_active)
    row = MaskingPolicyVersion(
        policy_id=policy.id, version=policy.version, change_type=change_type, change_reason=change_reason,
        changed_by=changed_by, changed_at=changed_at, **snapshot,
    )
    session.add(row)
    try:
        session.flush()
    except IntegrityError as e:
        raise _translate_integrity(e) from None
    return row
