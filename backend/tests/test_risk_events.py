"""Phase 4C.1 - risk event validation, storage and collection (service level).

Disposable schema-v5 metadata databases under pytest's tmp_path only. No risk SCORING exists in this phase, so nothing
here asserts anything about scores; the tests pin what may be stored, how, and that nothing sensitive can be.
"""

from __future__ import annotations

import ast
import json
import logging
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker

import app.services.risk as risk_package
from app.core.database import build_meta_engine
from app.core.security import CurrentUser
from app.models.meta import (
    RISK_EVENT_SOURCES,
    RISK_EVENT_TYPES,
    RISK_SEVERITIES,
    RiskEvent,
)
from app.services.audit import QueryAuditEvent, QueryAuditWriter
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.policy.types import SENSITIVE_CLASSIFICATIONS
from app.services.risk.collector import QueryLifecycleFacts, RiskEventCollector
from app.services.risk.event_store import RiskEventWriteError, RiskEventWriter, WriteOutcome
from app.services.risk.events import (
    DEFERRED_EVENT_TYPES,
    ENABLED_EVENT_TYPES,
    InvalidRiskEventError,
    RiskEventDraft,
    RiskEventSource,
    RiskEventType,
    Severity,
    build_event,
    make_event_id,
    sanitize_metadata,
    severity_for,
    utc_naive,
    validate_draft,
)
from tests.policy_meta_helpers import make_settings

ALICE = CurrentUser(id=1, username="alice_admin", role="Admin")
BOB = CurrentUser(id=2, username="bob_support", role="Support")
CONN = "saffron_bank_sqlite"
APP_DIR = Path(risk_package.__file__).resolve().parents[2]


# ---------------------------------------------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------------------------------------------
@pytest.fixture
def settings(monkeypatch, tmp_path):
    s = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(s)
    return s


@pytest.fixture
def factory(settings):
    engine = build_meta_engine(settings)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def writer(factory):
    RiskEventWriter.reset_failure_count()
    return RiskEventWriter(factory)


def exec_id(n: int) -> str:
    return f"{n:016x}"


def audit(factory, n=1, *, actor=ALICE, success=True, error_code=None, rows=4, columns=3, masked=1, conn=CONN):
    """Write the audit row an event may point at (through the real audit writer)."""
    event = QueryAuditEvent(
        execution_id=exec_id(n), actor=actor, success=success, duration_ms=3, connection_name=conn,
        error_code=error_code,
        row_count=rows if success else None, column_count=columns if success else None,
        masked_count=masked if success else None,
    )
    QueryAuditWriter(factory).record(event)
    return exec_id(n)


def success_event(n=1, *, actor=ALICE, rows=4, columns=3, masked=1, **kw):
    return build_event(
        RiskEventType.QUERY_SUCCESS, actor, execution_id=exec_id(n), connection_name=CONN,
        metadata={"row_count": rows, "column_count": columns, "masked_count": masked}, **kw,
    )


def stored(settings):
    con = sqlite3.connect(settings.meta_db_path)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute("SELECT * FROM risk_events ORDER BY id")]
    finally:
        con.close()


def draft_with(base: RiskEventDraft, **changes) -> RiskEventDraft:
    values = dict(
        event_type=base.event_type, severity=base.severity, actor=base.actor, connection_name=base.connection_name,
        execution_id=base.execution_id, metadata=base.metadata, source=base.source, occurred_at=base.occurred_at,
        event_id=base.event_id,
    )
    values.update(changes)
    return RiskEventDraft(**values)


# ---------------------------------------------------------------------------------------------------------------
# taxonomy
# ---------------------------------------------------------------------------------------------------------------
def test_the_enums_equal_the_database_vocabularies():
    assert tuple(t.value for t in RiskEventType) == RISK_EVENT_TYPES
    assert tuple(s.value for s in Severity) == RISK_SEVERITIES
    assert tuple(s.value for s in RiskEventSource) == RISK_EVENT_SOURCES


def test_exactly_four_types_are_generated_and_three_are_deferred():
    assert ENABLED_EVENT_TYPES == {
        RiskEventType.QUERY_SUCCESS, RiskEventType.QUERY_DENIED,
        RiskEventType.SENSITIVE_DATA_ACCESS, RiskEventType.BULK_DATA_REQUEST,
    }
    assert DEFERRED_EVENT_TYPES == {
        RiskEventType.UNUSUAL_ACCESS_TIME, RiskEventType.UNUSUAL_ACCESS_PATTERN, RiskEventType.AUTHORIZATION_FAILURE,
    }
    assert ENABLED_EVENT_TYPES | DEFERRED_EVENT_TYPES == set(RiskEventType)


# ---------------------------------------------------------------------------------------------------------------
# valid creation
# ---------------------------------------------------------------------------------------------------------------
def test_every_enabled_event_type_is_stored_with_its_fixed_fields(settings, factory, writer):
    audit(factory, 1, columns=3, masked=1)
    drafts = [
        success_event(1),
        build_event(RiskEventType.SENSITIVE_DATA_ACCESS, ALICE, execution_id=exec_id(1), connection_name=CONN, metadata={
            "sensitive_column_count": 2, "raw_sensitive_column_count": 1, "masked_sensitive_column_count": 1,
            "sensitive_classes": ["PII_HIGH", "FINANCIAL_CONFIDENTIAL"],
            "full_mask_sensitive_column_count": 1, "partial_mask_sensitive_column_count": 0,
            "email_mask_sensitive_column_count": 0, "other_mask_sensitive_column_count": 0,
        }),
        build_event(RiskEventType.BULK_DATA_REQUEST, ALICE, execution_id=exec_id(1), connection_name=CONN,
                    metadata={"row_count": 4, "threshold": 3}),
    ]
    audit(factory, 2, success=False, error_code="SQL_POLICY_DENIED")
    denied = build_event(RiskEventType.QUERY_DENIED, ALICE, execution_id=exec_id(2), connection_name=CONN, metadata={
        "error_code": "SQL_POLICY_DENIED", "denied_count": 2, "policy_denied_count": 1, "predicate_denied_count": 1,
    })
    outcomes = writer.record_many(drafts) + (writer.record(denied),)
    assert outcomes == (WriteOutcome.INSERTED,) * 4
    rows = {r["event_type"]: r for r in stored(settings)}
    assert set(rows) == {t.value for t in ENABLED_EVENT_TYPES}
    s = rows["QUERY_SUCCESS"]
    assert (s["severity"], s["source"], s["actor_id"], s["actor_username"], s["actor_role"]) == (
        "INFO", "query_api", 1, "alice_admin", "Admin")
    assert (s["connection_name"], s["execution_id"]) == (CONN, exec_id(1))
    assert json.loads(s["event_metadata"]) == {"row_count": 4, "column_count": 3, "masked_count": 1}
    assert s["event_metadata"] == '{"column_count":3,"masked_count":1,"row_count":4}'  # canonical, compact
    assert re.fullmatch(r"[0-9a-f]{32}", s["event_id"]) and s["event_id"] == make_event_id(exec_id(1), RiskEventType.QUERY_SUCCESS)
    assert rows["SENSITIVE_DATA_ACCESS"]["severity"] == "HIGH"  # a raw sensitive column left the system
    assert json.loads(rows["SENSITIVE_DATA_ACCESS"]["event_metadata"])["sensitive_classes"] == [
        "FINANCIAL_CONFIDENTIAL", "PII_HIGH"]
    assert rows["BULK_DATA_REQUEST"]["severity"] == "MEDIUM" and rows["QUERY_DENIED"]["severity"] == "MEDIUM"


def test_sensitive_access_that_was_fully_masked_is_low_severity():
    assert severity_for(RiskEventType.SENSITIVE_DATA_ACCESS, {"raw_sensitive_column_count": 0}) is Severity.LOW
    assert severity_for(RiskEventType.SENSITIVE_DATA_ACCESS, {"raw_sensitive_column_count": 1}) is Severity.HIGH


def test_severity_and_event_id_are_derived_never_chosen_by_the_caller(factory, writer):
    audit(factory, 1)
    base = success_event(1)
    for forged in (draft_with(base, severity=Severity.CRITICAL), draft_with(base, severity=Severity.LOW)):
        with pytest.raises(InvalidRiskEventError):
            validate_draft(forged)
        with pytest.raises(InvalidRiskEventError):
            writer.record(forged)
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(base, event_id="0" * 32))
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(base, event_id=""))


# ---------------------------------------------------------------------------------------------------------------
# invalid event type / severity / source / actor / ids
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["QUERY_SUCCESS", "NOT_A_TYPE", "", None, 7, RiskEventSource.QUERY_API])
def test_an_invalid_event_type_is_refused(bad):
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(success_event(1), event_type=bad))


@pytest.mark.parametrize("deferred", sorted(DEFERRED_EVENT_TYPES, key=lambda t: t.value))
def test_deferred_types_are_never_written(factory, writer, deferred):
    audit(factory, 1)
    with pytest.raises(InvalidRiskEventError):
        writer.record(draft_with(success_event(1), event_type=deferred, metadata={}))
    with pytest.raises(InvalidRiskEventError):
        build_and_validate = build_event(deferred, ALICE, execution_id=exec_id(1), connection_name=CONN, metadata={})
        validate_draft(build_and_validate)


@pytest.mark.parametrize("bad", ["INFO", "SEVERE", "", None, 3, "critical"])
def test_an_invalid_severity_is_refused(bad):
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(success_event(1), severity=bad))


@pytest.mark.parametrize("bad", ["query_api", "browser", None, ""])
def test_an_invalid_source_is_refused(bad):
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(success_event(1), source=bad))


@pytest.mark.parametrize("actor", [
    {"id": 1, "username": "alice_admin", "role": "Admin"},
    SimpleNamespace(id=1, username="alice_admin", role="Admin"),
    None, "alice_admin",
    CurrentUser(id=0, username="x", role="Admin"),
    CurrentUser(id=True, username="x", role="Admin"),
    CurrentUser(id=1, username="", role="Admin"),
    CurrentUser(id=1, username="x" * 65, role="Admin"),
    CurrentUser(id=1, username="alice", role="Root"),
])
def test_only_a_server_authenticated_current_user_can_be_the_actor(actor):
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(success_event(1), actor=actor))


def test_a_subclassed_current_user_is_refused():
    class Evil(CurrentUser):
        pass

    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(success_event(1), actor=Evil(id=1, username="alice_admin", role="Admin")))


@pytest.mark.parametrize("bad", ["", "../etc/passwd", "a" * 65, "has space", 5])
def test_an_invalid_connection_name_is_refused(bad):
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(success_event(1), connection_name=bad))


@pytest.mark.parametrize("bad", [None, "", "short", "G" * 16, "A" * 16, "a" * 17, 5])
def test_an_invalid_execution_id_is_refused(bad):
    with pytest.raises(InvalidRiskEventError):
        validate_draft(draft_with(success_event(1), execution_id=bad))


def test_only_a_real_draft_object_is_accepted(writer):
    for junk in (None, {}, "x", SimpleNamespace(), [success_event(1)]):
        with pytest.raises(InvalidRiskEventError):
            writer.record(junk)  # type: ignore[arg-type]
    for batch in ([], tuple(), "abc", [success_event(i) for i in range(1, 10)]):
        with pytest.raises(InvalidRiskEventError):
            writer.record_many(batch)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------------------------------------------
# metadata: allowlist and sensitive-data rejection
# ---------------------------------------------------------------------------------------------------------------
GOOD_SUCCESS = {"row_count": 4, "column_count": 3, "masked_count": 1}
SENSITIVE_STRATEGIES = {  # how the masked sensitive outputs were masked (Phase 4C.6.1); zero when nothing was masked
    "full_mask_sensitive_column_count": 0, "partial_mask_sensitive_column_count": 0,
    "email_mask_sensitive_column_count": 0, "other_mask_sensitive_column_count": 0,
}


def test_canonical_metadata_is_sorted_compact_json():
    assert sanitize_metadata(RiskEventType.QUERY_SUCCESS, dict(reversed(list(GOOD_SUCCESS.items())))) == (
        '{"column_count":3,"masked_count":1,"row_count":4}')


@pytest.mark.parametrize("bad", [
    {},  # missing keys
    {"row_count": 1, "column_count": 1},  # missing key
    {**GOOD_SUCCESS, "extra": 1},  # unknown key
    {**GOOD_SUCCESS, "sql": "SELECT 1"},
    {**GOOD_SUCCESS, "row_count": True},  # bool is not a count
    {**GOOD_SUCCESS, "row_count": 1.0},
    {**GOOD_SUCCESS, "row_count": "4"},
    {**GOOD_SUCCESS, "row_count": -1},
    {**GOOD_SUCCESS, "row_count": 10**9},
    {**GOOD_SUCCESS, "column_count": 0},
    {**GOOD_SUCCESS, "masked_count": 4},  # more masked than columns
    {**GOOD_SUCCESS, "row_count": None},
    {**GOOD_SUCCESS, "row_count": [1]},
    {**GOOD_SUCCESS, "row_count": {"a": 1}},
    {1: 4},  # non-string key
    "row_count=4", [("row_count", 4)], None,
])
def test_invalid_metadata_is_refused_not_repaired(bad):
    with pytest.raises(InvalidRiskEventError):
        sanitize_metadata(RiskEventType.QUERY_SUCCESS, bad)


SENSITIVE_STRINGS = [
    "SELECT email FROM customers WHERE ssn = '123-45-6789'", "alice@example.com", "123456789012",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig", "postgresql://u:p@host/db", "Bearer abc", "hunter2",
    "Traceback (most recent call last):", "C:\\Users\\vetri\\.env",
]


@pytest.mark.parametrize("value", SENSITIVE_STRINGS)
def test_sensitive_text_cannot_be_smuggled_into_any_metadata_field(value):
    # as a value of an allowed key
    for kind, meta in (
        (RiskEventType.QUERY_SUCCESS, {**GOOD_SUCCESS, "row_count": value}),
        (RiskEventType.QUERY_DENIED, {"error_code": value, "denied_count": 1, "policy_denied_count": 1,
                                      "predicate_denied_count": 0}),
        (RiskEventType.SENSITIVE_DATA_ACCESS, {**SENSITIVE_STRATEGIES, "sensitive_column_count": 1,
                                               "raw_sensitive_column_count": 1, "masked_sensitive_column_count": 0,
                                               "sensitive_classes": [value]}),
    ):
        with pytest.raises(InvalidRiskEventError):
            sanitize_metadata(kind, meta)
    # as a key
    with pytest.raises(InvalidRiskEventError):
        sanitize_metadata(RiskEventType.QUERY_SUCCESS, {**GOOD_SUCCESS, value: 1})
    # the error text never contains the value
    try:
        sanitize_metadata(RiskEventType.QUERY_SUCCESS, {**GOOD_SUCCESS, "row_count": value})
    except InvalidRiskEventError as exc:
        assert value not in str(exc) and value not in repr(exc)


def test_metadata_value_vocabularies_are_closed():
    ok = {**SENSITIVE_STRATEGIES, "sensitive_column_count": 1, "raw_sensitive_column_count": 1,
          "masked_sensitive_column_count": 0}
    assert sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, {**ok, "sensitive_classes": ["PII_HIGH"]})
    for classes in (["NON_SENSITIVE"], [], ["PII_HIGH", "PII_HIGH"], "PII_HIGH", ["pii_high"], [1], list(range(9))):
        with pytest.raises(InvalidRiskEventError):
            sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, {**ok, "sensitive_classes": classes})
    assert set(SENSITIVE_CLASSIFICATIONS) == {"PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW_REQUIRED"}
    with pytest.raises(InvalidRiskEventError):  # the counters must add up
        sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, {
            **ok, "raw_sensitive_column_count": 2, "sensitive_classes": ["PII_HIGH"]})
    with pytest.raises(InvalidRiskEventError):
        sanitize_metadata(RiskEventType.QUERY_DENIED, {
            "error_code": "SQL_PARSE_ERROR", "denied_count": 1, "policy_denied_count": 1, "predicate_denied_count": 0})


def test_the_table_has_no_column_that_could_hold_sql_parameters_results_or_secrets():
    cols = {c.name for c in RiskEvent.__table__.columns}
    assert not [c for c in cols if re.search(r"sql|param|result|value|text|password|secret|token|url|message|email|row", c)]
    # event_metadata is the only free-form column and is JSON-object-only with a 1024-character cap (CHECK constraint)
    assert any(
        c.name == "ck_re_event_metadata" and "<= 1024" in str(c.sqltext) for c in RiskEvent.__table__.constraints
    )


def test_stored_events_never_contain_sql_parameters_or_pii(settings, factory, writer):
    audit(factory, 1)
    writer.record(success_event(1))
    blob = json.dumps(stored(settings))
    for needle in ("SELECT", "FROM", "WHERE", "@", "Bearer", "eyJ", "password", "postgresql://"):
        assert needle not in blob


# ---------------------------------------------------------------------------------------------------------------
# duplicates and idempotency
# ---------------------------------------------------------------------------------------------------------------
def test_recording_the_same_event_twice_is_idempotent(settings, factory, writer):
    audit(factory, 1)
    assert writer.record(success_event(1)) is WriteOutcome.INSERTED
    first = stored(settings)
    assert writer.record(success_event(1)) is WriteOutcome.DUPLICATE
    assert writer.record(success_event(1, rows=4)) is WriteOutcome.DUPLICATE
    assert stored(settings) == first  # byte-for-byte the original row: nothing updated, nothing added
    assert RiskEventWriter.failure_count() == 0


def test_a_retried_batch_inserts_only_what_is_missing(settings, factory, writer):
    audit(factory, 1)
    batch = [
        success_event(1),
        build_event(RiskEventType.BULK_DATA_REQUEST, ALICE, execution_id=exec_id(1), connection_name=CONN,
                    metadata={"row_count": 4, "threshold": 2}),
    ]
    writer.record(batch[0])
    assert writer.record_many(batch) == (WriteOutcome.DUPLICATE, WriteOutcome.INSERTED)
    assert writer.record_many(batch) == (WriteOutcome.DUPLICATE, WriteOutcome.DUPLICATE)
    assert len(stored(settings)) == 2


def test_two_events_of_one_batch_with_the_same_id_are_refused(settings, factory, writer):
    audit(factory, 1)
    with pytest.raises(InvalidRiskEventError):
        writer.record_many([success_event(1), success_event(1)])
    assert stored(settings) == []


def test_the_event_id_is_deterministic_per_execution_and_type():
    a = make_event_id(exec_id(1), RiskEventType.QUERY_SUCCESS)
    assert a == make_event_id(exec_id(1), RiskEventType.QUERY_SUCCESS)
    assert a != make_event_id(exec_id(2), RiskEventType.QUERY_SUCCESS)
    assert a != make_event_id(exec_id(1), RiskEventType.BULK_DATA_REQUEST)
    assert re.fullmatch(r"[0-9a-f]{32}", a)


def test_a_lost_insert_race_is_resolved_by_rechecking(settings, factory, writer, monkeypatch):
    """Simulate a concurrent writer inserting the same event between our existence check and our insert."""
    audit(factory, 1)
    other = RiskEventWriter(factory)
    real = RiskEventWriter._write
    calls = {"n": 0}

    from app.services.risk import event_store  # _Retry is what a real IntegrityError inside _write turns into

    def racing_write(self, events):
        calls["n"] += 1
        if calls["n"] == 1:
            other.record(success_event(1))
            raise event_store._Retry()
        return real(self, events)

    monkeypatch.setattr(RiskEventWriter, "_write", racing_write)
    assert writer.record(success_event(1)) is WriteOutcome.DUPLICATE
    assert len(stored(settings)) == 1 and RiskEventWriter.failure_count() == 0


# ---------------------------------------------------------------------------------------------------------------
# UTC timestamps
# ---------------------------------------------------------------------------------------------------------------
def test_timestamps_are_converted_to_naive_utc():
    ist = timezone(timedelta(hours=5, minutes=30))
    assert utc_naive(datetime(2026, 12, 14, 12, 0, tzinfo=ist)) == datetime(2026, 12, 14, 6, 30)
    assert utc_naive(datetime(2026, 12, 14, 6, 30, tzinfo=timezone.utc)) == datetime(2026, 12, 14, 6, 30)
    assert utc_naive(datetime(2026, 12, 14, 6, 30)) == datetime(2026, 12, 14, 6, 30)  # naive = already UTC
    for bad in (datetime(1999, 1, 1), datetime(2101, 1, 1), "2026-12-14", 0, None):
        with pytest.raises(InvalidRiskEventError):
            utc_naive(bad)  # type: ignore[arg-type]


def test_stored_timestamps_are_utc(settings, factory, writer):
    audit(factory, 1)
    ist = timezone(timedelta(hours=5, minutes=30))
    moment = datetime(2026, 12, 14, 12, 0, tzinfo=ist)
    writer.record(success_event(1, occurred_at=moment))
    row = stored(settings)[0]
    assert row["occurred_at"].startswith("2026-12-14 06:30:00")
    created = datetime.fromisoformat(row["created_at"])
    assert abs((created - datetime.now(timezone.utc).replace(tzinfo=None)).total_seconds()) < 120
    default = success_event(1)
    assert default.occurred_at.tzinfo is None  # naive UTC by construction
    assert abs((default.occurred_at - datetime.now(timezone.utc).replace(tzinfo=None)).total_seconds()) < 120


# ---------------------------------------------------------------------------------------------------------------
# immutability (database level) and the writer
# ---------------------------------------------------------------------------------------------------------------
def test_stored_events_cannot_be_updated_deleted_or_replaced(settings, factory, writer):
    audit(factory, 1)
    writer.record(success_event(1))
    con = sqlite3.connect(settings.meta_db_path)
    try:
        for sql in ("UPDATE risk_events SET severity = 'LOW'", "DELETE FROM risk_events",
                    "UPDATE risk_events SET event_metadata = '{}'"):
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                con.execute(sql)
    finally:
        con.close()
    assert len(stored(settings)) == 1


def test_the_writer_has_no_update_or_delete_path():
    source = (APP_DIR / "services" / "risk" / "event_store.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    called = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert not called & {"delete", "merge", "execute_update", "bulk_update_mappings", "executescript", "exec_driver_sql"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {"update", "delete", "text"}


# ---------------------------------------------------------------------------------------------------------------
# transactions, failures and logging
# ---------------------------------------------------------------------------------------------------------------
def test_a_batch_is_atomic_when_a_later_event_does_not_match_its_audit_record(settings, factory, writer):
    audit(factory, 1)  # execution 2 has NO audit row
    good, orphan = success_event(1), success_event(2)
    with pytest.raises(InvalidRiskEventError):
        writer.record_many([good, orphan])
    assert stored(settings) == []  # the first event was rolled back too
    assert RiskEventWriter.failure_count() == 1


def test_a_database_failure_rolls_back_and_raises_a_fixed_sanitised_error(settings, factory, writer, monkeypatch, caplog):
    audit(factory, 1)
    batch = [
        success_event(1),
        build_event(RiskEventType.BULK_DATA_REQUEST, ALICE, execution_id=exec_id(1), connection_name=CONN,
                    metadata={"row_count": 4, "threshold": 2}),
    ]
    from sqlalchemy.orm import Session

    real_flush = Session.flush
    state = {"n": 0}

    def flaky(self, *a, **kw):
        state["n"] += 1
        if state["n"] == 2:
            raise RuntimeError("disk exploded: host=10.9.9.9 password=hunter2 SELECT secret FROM t")
        return real_flush(self, *a, **kw)

    monkeypatch.setattr(Session, "flush", flaky)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(RiskEventWriteError) as info:
        writer.record_many(batch)
    err = info.value
    assert str(err) == "The risk event could not be recorded."
    assert err.__cause__ is None and err.__context__ is None  # the underlying exception is not chained
    assert "hunter2" not in repr(err) and "10.9.9.9" not in str(err)
    monkeypatch.undo()
    assert stored(settings) == []  # the first insert was rolled back with the second
    assert RiskEventWriter.failure_count() == 1
    assert "RISK EVENT PERSISTENCE FAILED" in caplog.text and "RuntimeError" in caplog.text
    for secret in ("hunter2", "10.9.9.9", "SELECT secret", "alice_admin", CONN, exec_id(1)):
        assert secret not in caplog.text
    assert writer.record_many(batch) == (WriteOutcome.INSERTED, WriteOutcome.INSERTED)  # and the retry works


def test_an_unavailable_store_is_reported_without_leaking_the_cause(caplog):
    def broken():
        raise RuntimeError("meta db exploded: host=10.1.1.1 password=hunter2")

    RiskEventWriter.reset_failure_count()
    caplog.set_level(logging.DEBUG)
    with pytest.raises(RiskEventWriteError) as info:
        RiskEventWriter(broken).record(success_event(1))
    assert info.value.args == ("The risk event could not be recorded.",)
    assert RiskEventWriter.failure_count() == 1
    assert "hunter2" not in caplog.text and "10.1.1.1" not in caplog.text and "exploded" not in caplog.text
    assert repr(RiskEventWriter(broken)) == "RiskEventWriter()"


def test_a_missing_risk_table_is_a_write_error_not_a_crash(settings, factory, writer):
    """E.g. a metadata database that has not been upgraded to schema version 5 yet."""
    audit(factory, 1)
    con = sqlite3.connect(settings.meta_db_path)
    con.execute("DROP TABLE risk_events")
    con.commit()
    con.close()
    with pytest.raises(RiskEventWriteError):
        writer.record(success_event(1))
    assert RiskEventWriter.failure_count() == 1


def test_a_draft_does_not_print_actor_names_or_metadata():
    text = repr(success_event(1))
    assert "alice" not in text and "row_count" not in text and "QUERY_SUCCESS" in text
    assert "alice" not in repr(QueryLifecycleFacts(ALICE, CONN, exec_id(1), True))


# ---------------------------------------------------------------------------------------------------------------
# unauthorised event injection
# ---------------------------------------------------------------------------------------------------------------
def test_an_event_for_an_execution_with_no_audit_record_is_refused(settings, factory, writer):
    with pytest.raises(InvalidRiskEventError):
        writer.record(success_event(7))
    assert stored(settings) == []


def test_an_event_cannot_be_attached_to_another_users_execution(settings, factory, writer):
    audit(factory, 1, actor=ALICE)
    with pytest.raises(InvalidRiskEventError):
        writer.record(success_event(1, actor=BOB))
    assert stored(settings) == []


def test_an_event_that_disagrees_with_its_audit_record_is_refused(settings, factory, writer):
    audit(factory, 1, rows=4, columns=3, masked=1)
    for forged in (success_event(1, rows=5), success_event(1, columns=2), success_event(1, masked=0)):
        with pytest.raises(InvalidRiskEventError):
            writer.record(forged)
    wrong_conn = build_event(RiskEventType.QUERY_SUCCESS, ALICE, execution_id=exec_id(1), connection_name="other_conn",
                             metadata=GOOD_SUCCESS)
    with pytest.raises(InvalidRiskEventError):
        writer.record(wrong_conn)
    # a bulk / sensitive event about a FAILED query, or a denial about a successful one, is impossible
    audit(factory, 2, success=False, error_code="SQL_PARSE_ERROR")
    bulk = build_event(RiskEventType.BULK_DATA_REQUEST, ALICE, execution_id=exec_id(2), connection_name=CONN,
                       metadata={"row_count": 4, "threshold": 2})
    denied = build_event(RiskEventType.QUERY_DENIED, ALICE, execution_id=exec_id(1), connection_name=CONN, metadata={
        "error_code": "SQL_POLICY_DENIED", "denied_count": 1, "policy_denied_count": 1, "predicate_denied_count": 0})
    denied_of_other_failure = build_event(
        RiskEventType.QUERY_DENIED, ALICE, execution_id=exec_id(2), connection_name=CONN, metadata={
            "error_code": "SQL_POLICY_DENIED", "denied_count": 1, "policy_denied_count": 1, "predicate_denied_count": 0})
    for bad in (bulk, denied, denied_of_other_failure):
        with pytest.raises(InvalidRiskEventError):
            writer.record(bad)
    assert stored(settings) == []


def test_sensitive_claims_larger_than_the_audited_shape_are_refused(settings, factory, writer):
    audit(factory, 1, columns=3, masked=1)  # 3 columns, 1 masked, so at most 2 raw ones
    too_many_raw = build_event(RiskEventType.SENSITIVE_DATA_ACCESS, ALICE, execution_id=exec_id(1), connection_name=CONN, metadata={
        "sensitive_column_count": 3, "raw_sensitive_column_count": 3, "masked_sensitive_column_count": 0,
        "sensitive_classes": ["PII_HIGH"]})
    with pytest.raises(InvalidRiskEventError):
        writer.record(too_many_raw)


def test_no_http_route_can_read_or_write_risk_events():
    from app.main import app

    paths = list(app.openapi()["paths"]) + [getattr(r, "path", "") for r in app.routes]
    # Phase 4C.2 added the read-only ASSESSMENT routes (scores). Phase 4C.4 added the read-only monitoring routes, which
    # include exactly two event FEEDS (Admin: all events; any user: their own). No route writes events (that every
    # monitoring route is GET-only is asserted in tests/test_risk_monitoring_api.py).
    assert [p for p in paths if re.search(r"event", p, re.I)].count("/api/risk/monitoring/events") >= 1
    assert {p for p in paths if re.search(r"event", p, re.I)} <= {
        "/api/risk/monitoring/events", "/api/risk/monitoring/me/events",
    }, paths
    assert {p for p in paths if re.search(r"risk", p, re.I)} <= {
        "/api/risk/me", "/api/risk/users", "/api/risk/users/{user_id}",
        "/api/risk/monitoring/overview", "/api/risk/monitoring/leaderboard", "/api/risk/monitoring/users/{user_id}",
        "/api/risk/monitoring/events", "/api/risk/monitoring/enforcement", "/api/risk/monitoring/me/events",
        "/api/risk/monitoring/me/enforcement",
        # Phase 4C.5: the Admin Risk Policy Manager. These routes manage POLICY rows (risk_policies /
        # risk_policy_history) and never read or write risk events (none of them contains "event").
        "/api/risk/policies", "/api/risk/policies/active", "/api/risk/policies/signals", "/api/risk/policies/history",
        "/api/risk/policies/{policy_id}", "/api/risk/policies/{policy_id}/validate",
        "/api/risk/policies/{policy_id}/preview", "/api/risk/policies/{policy_id}/activate",
        "/api/risk/policies/{policy_id}/clone",
        # Phase 4C.6.1.2: read-only, Admin-only monitoring views (shadow detectors; evidence health and audit
        # reconciliation). GET only; they never write risk events or audit rows.
        "/api/risk/monitoring/shadow-detections", "/api/risk/monitoring/data-quality",
    }, paths


def test_the_risk_event_table_is_written_by_exactly_one_module():
    writers, readers = set(), set()
    for path in APP_DIR.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if re.search(r"(?<!class )\bRiskEvent\(", text):
            writers.add(path.relative_to(APP_DIR).as_posix())
        if re.search(r"\bRiskEvent\b", text) and "models/" not in path.as_posix():
            readers.add(path.relative_to(APP_DIR).as_posix())
    assert writers == {"services/risk/event_store.py"}
    # (Phase 4C.2 added the read-only reader used for scoring; it selects six columns and never the metadata.
    # Phase 4C.4 added the read-only monitoring reader, which re-validates the metadata before returning it.)
    assert readers <= {
        "services/risk/event_store.py", "services/metadata/migrations_v5.py", "services/risk/event_reader.py",
        "services/risk/monitoring.py",
    }, readers


def test_the_risk_modules_do_not_import_the_query_pipeline_or_http():
    banned = ("query_execution", "sqlanalysis", "fastapi", "starlette", "app.api")
    for name in ("events.py", "event_store.py", "collector.py"):
        tree = ast.parse((APP_DIR / "services" / "risk" / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            modules = []
            if isinstance(node, ast.Import):
                modules = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules = [node.module]
            for m in modules:
                assert not any(b in m for b in banned), (name, m)


def test_no_scoring_exists_in_this_phase():
    for name in ("events.py", "event_store.py", "collector.py"):
        text = (APP_DIR / "services" / "risk" / name).read_text(encoding="utf-8").lower()
        assert not re.search(r"\bdef \w*(score|rank|leaderboard)", text), name


# ---------------------------------------------------------------------------------------------------------------
# the collector: events only from trusted facts
# ---------------------------------------------------------------------------------------------------------------
def facts(n=1, **kw):
    base = dict(actor=ALICE, connection_name=CONN, execution_id=exec_id(n), success=True, row_count=4, column_count=3,
                masked_count=1)
    base.update(kw)
    return QueryLifecycleFacts(**base)


def collector(writer, threshold=500, enabled=True):
    return RiskEventCollector(writer, threshold, enabled)


def types(drafts):
    return [d.event_type.value for d in drafts]


def test_a_plain_successful_query_yields_only_query_success(writer):
    assert types(collector(writer).events_for(facts())) == ["QUERY_SUCCESS"]


def test_sensitive_access_requires_a_plan_confirmed_sensitive_output(writer):
    c = collector(writer)
    assert "SENSITIVE_DATA_ACCESS" not in types(c.events_for(facts(sensitive_count=0)))
    drafts = c.events_for(facts(sensitive_count=2, sensitive_raw_count=1, sensitive_classes=("PII_HIGH",)))
    assert types(drafts) == ["QUERY_SUCCESS", "SENSITIVE_DATA_ACCESS"]
    assert drafts[1].metadata["masked_sensitive_column_count"] == 1 and drafts[1].severity is Severity.HIGH


def test_the_bulk_threshold_is_inclusive_and_uses_the_returned_row_count(writer):
    c = collector(writer, threshold=10)
    assert "BULK_DATA_REQUEST" not in types(c.events_for(facts(row_count=9)))
    drafts = c.events_for(facts(row_count=10))
    assert types(drafts) == ["QUERY_SUCCESS", "BULK_DATA_REQUEST"]
    assert drafts[1].metadata == {"row_count": 10, "threshold": 10}
    assert "BULK_DATA_REQUEST" in types(c.events_for(facts(row_count=1000)))
    assert "BULK_DATA_REQUEST" not in types(c.events_for(facts(row_count=0)))


@pytest.mark.parametrize("threshold", [0, -1, True, 1.5, "5", None])
def test_the_threshold_must_be_a_positive_integer(writer, threshold):
    with pytest.raises(ValueError):
        RiskEventCollector(writer, threshold)  # type: ignore[arg-type]


def test_only_a_policy_refusal_is_a_query_denied_event(writer):
    c = collector(writer)
    denied = facts(success=False, error_code="SQL_POLICY_DENIED", denied_count=2, policy_denied_count=2)
    drafts = c.events_for(denied)
    assert types(drafts) == ["QUERY_DENIED"] and drafts[0].metadata["policy_denied_count"] == 2
    for code in ("SQL_PARSE_ERROR", "SQL_STATEMENT_NOT_ALLOWED", "CONNECTION_NOT_FOUND", "QUERY_TIMEOUT",
                 "RISK_UNAVAILABLE", None, ""):
        assert c.events_for(facts(success=False, error_code=code)) == []


def test_record_query_stores_and_a_replay_is_idempotent(settings, factory, writer):
    audit(factory, 1)
    c = collector(writer, threshold=3)
    f = facts(1, sensitive_count=1, sensitive_raw_count=0, sensitive_classes=("PII_HIGH",))
    assert c.record_query(f) is True
    assert sorted(r["event_type"] for r in stored(settings)) == [
        "BULK_DATA_REQUEST", "QUERY_SUCCESS", "SENSITIVE_DATA_ACCESS"]
    snapshot = stored(settings)
    assert c.record_query(f) is True and c.record_query(f) is True
    assert stored(settings) == snapshot


def test_a_disabled_collector_writes_nothing(settings, factory, writer):
    audit(factory, 1)
    assert collector(writer, enabled=False).record_query(facts(1)) is False
    assert stored(settings) == []


def test_record_query_never_raises(settings, factory, writer, caplog):
    audit(factory, 1)
    c = collector(writer)
    # no audit row for execution 9 -> the writer refuses -> the collector reports False and stays silent about values
    assert c.record_query(facts(9)) is False
    # malformed facts
    assert c.record_query(facts(1, row_count=-5)) is False
    assert c.record_query(facts(1, row_count="many")) is False  # type: ignore[arg-type]
    assert c.record_query(None) is False  # type: ignore[arg-type]

    class Exploding(RiskEventWriter):
        def record_many(self, drafts):
            raise RuntimeError("boom host=10.0.0.1")

    caplog.set_level(logging.DEBUG)
    assert collector(Exploding(factory)).record_query(facts(1)) is False
    assert "10.0.0.1" not in caplog.text and "boom" not in caplog.text
    assert stored(settings) == []


def test_enabled_collector_events_are_exactly_the_enabled_types(writer):
    c = collector(writer, threshold=1)
    everything = c.events_for(facts(sensitive_count=1, sensitive_raw_count=1, sensitive_classes=("PII_HIGH",)))
    assert {d.event_type for d in everything} <= ENABLED_EVENT_TYPES
    assert {d.event_type for d in everything} == ENABLED_EVENT_TYPES - {RiskEventType.QUERY_DENIED}
