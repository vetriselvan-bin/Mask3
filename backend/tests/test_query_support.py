"""Phase 4B.5 unit tests: the risk-floor provider, the audit writer / event validation and the request schema."""

from __future__ import annotations

import logging
import sqlite3

import pytest
from pydantic import ValidationError
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings
from app.core.database import build_meta_engine
from app.core.security import CurrentUser
from app.schemas.query import MAX_SQL_CHARS, QueryExecuteRequest
from app.services.audit import AuditWriteError, QueryAuditEvent, QueryAuditWriter
from app.services.audit.query_audit import ERROR_CODE_VOCABULARY
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.policy.restrict import Restriction
from app.services.policy.types import Decision
from app.services.query_execution import ExecutionErrorCode
from app.services.risk.provider import ConfiguredFloorProvider, RiskRestrictionProvider, RiskUnavailableError
from app.services.sqlanalysis.errors import QueryErrorCode
from tests.policy_meta_helpers import make_settings

USER = CurrentUser(id=7, username="analyst_ana", role="Analyst")


def cfg(**kw) -> Settings:
    return Settings(_env_file=None, **kw)


# ---- risk provider ---------------------------------------------------------------------------------------------------
def test_the_default_floor_is_mask_with_full_mask_and_is_a_provider():
    p = ConfiguredFloorProvider(cfg())
    assert isinstance(p, RiskRestrictionProvider)
    assert p.restriction_for(USER, "c") == Restriction(Decision.MASK, "FULL_MASK", "SERVER_FLOOR")


@pytest.mark.parametrize("floor,expected", [
    ("ALLOW", Restriction(Decision.ALLOW, reason_code="OPS")),
    ("DENY", Restriction(Decision.DENY, reason_code="OPS")),
    ("MASK", Restriction(Decision.MASK, strategy="FULL_MASK", reason_code="OPS")),
])
def test_an_explicit_operator_floor_is_returned_as_configured(floor, expected):
    assert ConfiguredFloorProvider(cfg(query_risk_floor=floor, query_risk_floor_reason="OPS")).restriction_for(USER, "c") == expected


@pytest.mark.parametrize("kw", [
    dict(query_risk_floor="allow"), dict(query_risk_floor=""), dict(query_risk_floor="NONE"),
    dict(query_risk_floor=" ALLOW"), dict(query_risk_floor="MASK", query_risk_floor_strategy="NOPE"),
    dict(query_risk_floor="MASK", query_risk_floor_strategy="CUSTOM_MASK"),
    dict(query_risk_floor="MASK", query_risk_floor_strategy=""),
    dict(query_risk_floor="ALLOW", query_risk_floor_reason="has space"),
    dict(query_risk_floor="ALLOW", query_risk_floor_reason="lower"),
    dict(query_risk_floor="ALLOW", query_risk_floor_reason="X" * 41),
])
def test_an_invalid_floor_is_unavailable_never_a_guess(kw):
    with pytest.raises(RiskUnavailableError):
        ConfiguredFloorProvider(cfg(**kw)).restriction_for(USER, "c")


def test_the_provider_is_immutable_and_takes_nothing_from_the_caller():
    p = ConfiguredFloorProvider(cfg())
    with pytest.raises(AttributeError):
        p.anything = 1
    # the same floor for every principal and connection: no client-influenced input exists
    assert p.restriction_for(USER, "a") == p.restriction_for(CurrentUser(1, "x", "Admin"), "b")


# ---- audit event validation ------------------------------------------------------------------------------------------
def ok_event(**kw):
    base = dict(execution_id="a" * 16, actor=USER, success=True, duration_ms=3, connection_name="conn_1",
                request_id="b" * 16, row_count=2, column_count=2, masked_count=1, risk_floor="MASK",
                risk_reason_code="SERVER_FLOOR")
    base.update(kw)
    return QueryAuditEvent(**base)


@pytest.fixture
def writer(monkeypatch, tmp_path):
    s = make_settings(monkeypatch, tmp_path)
    initialize_meta_database(s)
    engine = build_meta_engine(s)
    QueryAuditWriter.reset_failure_count()
    yield QueryAuditWriter(sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)), s
    engine.dispose()


def count(settings) -> int:
    con = sqlite3.connect(settings.meta_db_path)
    try:
        return con.execute("SELECT count(*) FROM query_audit_log").fetchone()[0]
    finally:
        con.close()


def test_a_valid_event_is_persisted_once(writer):
    w, s = writer
    w.record(ok_event())
    w.record(ok_event(execution_id="c" * 16, success=False, error_code="QUERY_TIMEOUT", row_count=None,
                      column_count=None, masked_count=None))
    assert count(s) == 2 and QueryAuditWriter.audit_failure_count() == 0


@pytest.mark.parametrize("bad", [
    dict(execution_id="short"), dict(execution_id="G" * 16), dict(execution_id=None),
    dict(actor=CurrentUser(7, "x", "Root")), dict(actor=CurrentUser(7, " ", "Admin")),
    dict(actor=CurrentUser(0, "x", "Admin")), dict(actor="analyst"), dict(duration_ms=-1), dict(duration_ms=1.5),
    dict(connection_name="a b"), dict(connection_name="x" * 65), dict(request_id="NOT HEX!"),
    dict(risk_floor="OPEN"), dict(risk_reason_code="lower"),
    dict(success=True, error_code="QUERY_TIMEOUT"), dict(row_count=None), dict(masked_count=3),
    dict(success=False, error_code=None, row_count=None, column_count=None, masked_count=None),
    dict(success=False, error_code="SELECT * FROM customers", row_count=None, column_count=None, masked_count=None),
    dict(success=False, error_code="QUERY_TIMEOUT"),  # a failure carries no counts
])
def test_an_invalid_or_free_text_event_is_refused_and_counted(writer, bad, caplog):
    w, s = writer
    caplog.set_level(logging.DEBUG)
    with pytest.raises(AuditWriteError) as e:
        w.record(ok_event(**bad))
    assert e.value.__cause__ is None and "customers" not in str(e.value)
    assert count(s) == 0 and QueryAuditWriter.audit_failure_count() == 1
    assert "AUDIT PERSISTENCE FAILED" in caplog.text and "SELECT" not in caplog.text


def test_a_duplicate_execution_id_is_a_failure_not_an_overwrite(writer):
    w, s = writer
    w.record(ok_event())
    with pytest.raises(AuditWriteError):
        w.record(ok_event(duration_ms=99))
    assert count(s) == 1
    con = sqlite3.connect(s.meta_db_path)
    try:
        assert con.execute("SELECT duration_ms FROM query_audit_log").fetchone()[0] == 3
    finally:
        con.close()


def test_the_error_vocabulary_is_exactly_the_service_codes_plus_the_api_codes():
    assert ERROR_CODE_VOCABULARY == (
        {c.value for c in ExecutionErrorCode} | {c.value for c in QueryErrorCode}
        | {"RISK_UNAVAILABLE", "CONNECTION_NOT_FOUND", "RESPONSE_INVALID"}
        # Phase 4C.3 adaptive enforcement codes:
        | {"HIGH_RISK_BLOCKED", "RISK_ASSESSMENT_UNAVAILABLE", "RISK_ASSESSMENT_INVALID"}
    )


# ---- request schema -------------------------------------------------------------------------------------------------
def test_the_request_model_forbids_extra_fields_and_is_strict():
    ok = QueryExecuteRequest.model_validate({"connection_name": "c1", "sql": "SELECT 1"})
    assert ok.parameters is None
    for body in ({"connection_name": "c1", "sql": "SELECT 1", "role": "Admin"},
                 {"connection_name": "c1", "sql": "SELECT 1", "parameters": {"a": 1}, "x": 1},
                 {"connection_name": 1, "sql": "SELECT 1"}, {"connection_name": "c1", "sql": b"SELECT 1"}):
        with pytest.raises(ValidationError):
            QueryExecuteRequest.model_validate(body)
    assert set(QueryExecuteRequest.model_fields) == {"connection_name", "sql", "parameters"}


def test_sql_length_is_capped():
    QueryExecuteRequest.model_validate({"connection_name": "c1", "sql": "S" * MAX_SQL_CHARS})
    with pytest.raises(ValidationError):
        QueryExecuteRequest.model_validate({"connection_name": "c1", "sql": "S" * (MAX_SQL_CHARS + 1)})


@pytest.mark.parametrize("params", [
    {"a": 1, "b": "x", "c": None, "d": True, "e": 1.5}, [1, "x", None, False, 2.5], [], {},
])
def test_scalar_parameters_are_accepted(params):
    assert QueryExecuteRequest.model_validate({"connection_name": "c1", "sql": "SELECT 1", "parameters": params})


@pytest.mark.parametrize("params", [
    [[1]], [{"a": 1}], {"a": [1]}, {"a": {"b": 1}}, {"1a": 1}, {"a b": 1}, {"a": float("nan")}, {"a": float("inf")},
    [b"x"], [2**63], [-(2**63) - 1], list(range(51)), {"a": "x" * 1001}, {"a": "\x00"},
])
def test_non_scalar_or_oversized_parameters_are_refused(params):
    with pytest.raises(ValidationError):
        QueryExecuteRequest.model_validate({"connection_name": "c1", "sql": "SELECT 1", "parameters": params})
