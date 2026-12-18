"""Phase 4C.1 - risk events collected through the REAL query API (``POST /api/query/execute``).

Everything is synthetic and disposable (the same fixtures as the 4B.5 API tests): a tiny SQLite "banking" file, a
schema-v5 metadata database and the real authentication, policy, masking, audit and event-collection code.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3

import pytest

from app.api.query import get_query_runtime
from app.core.config import clear_settings_cache
from app.services.audit import QueryAuditWriter
from app.services.risk.collector import RiskEventCollector
from app.services.risk.event_store import RiskEventWriter
from tests.qe_fixtures import (  # noqa: F401  (fixtures)
    AADHAAR,
    CONN,
    EMAILS,
    NAMES,
    factory,
    meta_engine,
    rules,
    settings,
    tagged,
    target_engine,
)
from tests.test_query_api import (  # noqa: F401  (fixtures and helpers)
    ADMIN,
    ALL_RAW,
    ANALYST,
    PARAM_SENTINEL,
    SQL_SENTINEL,
    SUPPORT,
    RecordFails,
    app_client,
    assert_error,
    audit_rows,
    auth,
    client,
    env,
    override_runtime,
    run,
)

SENSITIVE_SQL = "SELECT full_name, email, aadhaar_no FROM customers ORDER BY customer_id"


def risk_rows(env):
    con = sqlite3.connect(env.meta_db_path)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute("SELECT * FROM risk_events ORDER BY id")]
    finally:
        con.close()


def by_type(env):
    out: dict[str, list[dict]] = {}
    for r in risk_rows(env):
        out.setdefault(r["event_type"], []).append(r)
    return out


def meta(row) -> dict:
    return json.loads(row["event_metadata"])


def set_threshold(monkeypatch, value: int) -> None:
    monkeypatch.setenv("RISK_BULK_ROW_THRESHOLD", str(value))
    clear_settings_cache()


@pytest.fixture(autouse=True)
def _reset_counters():
    RiskEventWriter.reset_failure_count()
    QueryAuditWriter.reset_failure_count()


# ---------------------------------------------------------------------------------------------------------------
# which events are generated, and from what
# ---------------------------------------------------------------------------------------------------------------
def test_a_plain_successful_query_creates_exactly_one_query_success_event(client, env):
    r = run(client, env, "SELECT customer_id, city FROM customers ORDER BY customer_id", user=ANALYST)
    assert r.status_code == 200
    rows = risk_rows(env)
    assert [e["event_type"] for e in rows] == ["QUERY_SUCCESS"]
    e = rows[0]
    audit = audit_rows(env)[0]
    assert e["execution_id"] == audit["execution_id"] == r.json()["execution_id"]
    assert (e["actor_id"], e["actor_username"], e["actor_role"]) == (audit["actor_id"], ANALYST, "Analyst")
    assert (e["connection_name"], e["severity"], e["source"]) == (CONN, "INFO", "query_api")
    assert meta(e) == {"row_count": 4, "column_count": 2, "masked_count": 0}
    assert re.fullmatch(r"[0-9a-f]{32}", e["event_id"])


@pytest.mark.parametrize("user,role", [(ADMIN, "Admin"), (SUPPORT, "Support"), (ANALYST, "Analyst")])
def test_every_role_is_recorded_with_its_own_identity_and_none_is_exempt(client, env, user, role):
    assert run(client, env, "SELECT customer_id FROM customers", user=user).status_code == 200
    (e,) = risk_rows(env)
    assert (e["actor_username"], e["actor_role"]) == (user, role)  # no Admin bypass: Admin is recorded like the rest


def test_an_email_masked_sensitive_column_is_recorded_with_its_strategy_and_exposes_data(client, env):
    r = run(client, env, "SELECT email FROM customers ORDER BY customer_id", user=ANALYST)  # EMAIL_MASK for Analyst
    assert r.status_code == 200 and r.json()["masked_column_count"] == 1
    events = by_type(env)
    assert set(events) == {"QUERY_SUCCESS", "SENSITIVE_DATA_ACCESS"}
    s = events["SENSITIVE_DATA_ACCESS"][0]
    assert s["severity"] == "HIGH"  # an e-mail mask still shows part of the value (Phase 4C.6.1)
    assert meta(s) == {
        "sensitive_column_count": 1, "raw_sensitive_column_count": 0, "masked_sensitive_column_count": 1,
        "sensitive_classes": ["PII_HIGH"],
        "full_mask_sensitive_column_count": 0, "partial_mask_sensitive_column_count": 0,
        "email_mask_sensitive_column_count": 1, "other_mask_sensitive_column_count": 0,
    }
    assert s["execution_id"] == r.json()["execution_id"]


def test_a_fully_masked_sensitive_column_is_a_low_severity_sensitive_access_event(client, env):
    r = run(client, env, "SELECT full_name FROM customers ORDER BY customer_id", user=ANALYST)  # FULL_MASK for Analyst
    assert r.status_code == 200 and r.json()["masked_column_count"] == 1
    s = by_type(env)["SENSITIVE_DATA_ACCESS"][0]
    assert s["severity"] == "LOW"
    assert meta(s) == {
        "sensitive_column_count": 1, "raw_sensitive_column_count": 0, "masked_sensitive_column_count": 1,
        "sensitive_classes": ["PII_HIGH"],
        "full_mask_sensitive_column_count": 1, "partial_mask_sensitive_column_count": 0,
        "email_mask_sensitive_column_count": 0, "other_mask_sensitive_column_count": 0,
    }


def test_a_raw_sensitive_column_is_a_high_severity_sensitive_access_event(client, env):
    r = run(client, env, SENSITIVE_SQL, user=SUPPORT)  # Support: PERSON_NAME ALLOW (raw), EMAIL hashed, AADHAAR partial
    assert r.status_code == 200
    s = by_type(env)["SENSITIVE_DATA_ACCESS"][0]
    assert s["severity"] == "HIGH"
    assert meta(s) == {
        "sensitive_column_count": 3, "raw_sensitive_column_count": 1, "masked_sensitive_column_count": 2,
        "sensitive_classes": ["PII_HIGH"],
        # the aadhaar number is PARTIAL_MASKed, the e-mail address is HASH_MASKed ("other": not proven to hide everything)
        "full_mask_sensitive_column_count": 0, "partial_mask_sensitive_column_count": 1,
        "email_mask_sensitive_column_count": 0, "other_mask_sensitive_column_count": 1,
    }


def test_a_derived_output_over_a_sensitive_column_counts_as_sensitive(client, env):
    r = run(client, env, "SELECT upper(email) AS shout, city FROM customers", user=ANALYST)
    assert r.status_code == 200
    s = by_type(env)["SENSITIVE_DATA_ACCESS"][0]
    assert meta(s)["sensitive_column_count"] == 1 and meta(s)["raw_sensitive_column_count"] == 0


def test_a_sensitive_column_used_only_in_a_filter_is_not_a_sensitive_access_event(client, env):
    r = run(client, env, "SELECT customer_id FROM customers WHERE city = 'Pune'", user=SUPPORT)
    assert r.status_code == 200  # (city is not sensitive; the returned output is not either)
    assert "SENSITIVE_DATA_ACCESS" not in by_type(env)


def test_the_bulk_event_depends_on_the_returned_row_count_and_the_configured_limit(client, env, monkeypatch):
    set_threshold(monkeypatch, 5)
    assert run(client, env, "SELECT customer_id FROM customers").status_code == 200  # 4 rows < 5
    assert "BULK_DATA_REQUEST" not in by_type(env)
    set_threshold(monkeypatch, 4)
    r = run(client, env, "SELECT customer_id FROM customers")  # 4 rows >= 4
    assert r.status_code == 200
    (b,) = by_type(env)["BULK_DATA_REQUEST"]
    assert b["severity"] == "MEDIUM" and meta(b) == {"row_count": 4, "threshold": 4}
    assert b["execution_id"] == r.json()["execution_id"]
    # a LIMIT that returns fewer rows is judged by what was returned, not by what the table holds
    run(client, env, "SELECT customer_id FROM customers ORDER BY customer_id LIMIT 2")
    assert len(by_type(env)["BULK_DATA_REQUEST"]) == 1


def test_a_policy_refusal_creates_a_query_denied_event_and_nothing_else(client, env):
    r = run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)  # AADHAAR: DENY
    assert_error(r, 403, "sql_policy_denied", with_execution_id=True)
    events = by_type(env)
    assert set(events) == {"QUERY_DENIED"}
    d = events["QUERY_DENIED"][0]
    audit = audit_rows(env)[0]
    assert d["execution_id"] == audit["execution_id"] == r.json()["error"]["details"]["execution_id"]
    assert (d["severity"], d["actor_role"], d["connection_name"]) == ("MEDIUM", "Analyst", CONN)
    m = meta(d)
    assert m["error_code"] == "SQL_POLICY_DENIED" and m["denied_count"] >= 1 and m["policy_denied_count"] >= 1


@pytest.mark.parametrize("sql", [
    "DELETE FROM customers", "SELEC FROM", "SELECT nothing FROM sentinel_table_zz", "SELECT 1; DROP TABLE customers",
])
def test_other_refusals_are_not_risk_events(client, env, sql):
    r = run(client, env, sql)
    assert r.status_code in (400, 403, 422) and len(audit_rows(env)) == 1
    assert risk_rows(env) == []  # not a policy refusal: no event is generated from an assumption


def test_unknown_connection_unauthenticated_and_invalid_requests_create_no_events(client, env):
    assert run(client, env, "SELECT customer_id FROM customers", conn="does_not_exist").status_code == 404
    assert client.post("/api/query/execute", json={"connection_name": CONN, "sql": "SELECT 1"}).status_code == 401
    assert run(client, env, "SELECT 1", extra={"unexpected": 1}).status_code == 422
    assert risk_rows(env) == []


# ---------------------------------------------------------------------------------------------------------------
# relationship with the audit trail
# ---------------------------------------------------------------------------------------------------------------
def test_every_event_points_at_exactly_one_existing_audit_row(client, env):
    for sql in ("SELECT customer_id FROM customers", "SELECT email FROM customers", SENSITIVE_SQL):
        run(client, env, sql, user=SUPPORT)
    run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)
    audits = {a["execution_id"]: a for a in audit_rows(env)}
    assert len(audits) == 4
    for e in risk_rows(env):
        a = audits[e["execution_id"]]
        assert (e["actor_id"], e["actor_username"], e["actor_role"], e["connection_name"]) == (
            a["actor_id"], a["actor_username"], a["actor_role"], a["connection_name"])
    ids = [e["event_id"] for e in risk_rows(env)]
    assert len(ids) == len(set(ids))


def test_risk_events_do_not_duplicate_the_audit_record(client, env):
    run(client, env, "SELECT customer_id, city FROM customers")
    audit_cols = set(audit_rows(env)[0])
    risk_cols = set(risk_rows(env)[0])
    # no audit-only operational field (duration, request id, risk floor ...) is copied into an event
    assert not (risk_cols & {"duration_ms", "request_id", "risk_floor", "risk_reason_code", "outcome", "error_code"})
    assert "event_metadata" not in audit_cols


def test_no_event_exists_when_the_audit_row_could_not_be_saved(app_client, env):
    app, client = app_client

    def broken_factory():
        raise RuntimeError("down")

    override_runtime(app, env, auditor=RecordFails(broken_factory))
    r = run(client, env, "SELECT customer_id, city FROM customers")
    assert_error(r, 500, "audit_unavailable", with_execution_id=True)
    assert "rows" not in r.json() and risk_rows(env) == []
    r = run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)
    assert r.status_code == 403 and risk_rows(env) == []


# ---------------------------------------------------------------------------------------------------------------
# event collection can never change or block a response
# ---------------------------------------------------------------------------------------------------------------
def _normalised(body: dict) -> dict:
    body = dict(body)
    for volatile in ("execution_id", "execution_time_ms"):
        body.pop(volatile, None)
    return body


def test_the_response_is_identical_with_and_without_event_collection(client, env, monkeypatch):
    sql = SENSITIVE_SQL.replace(", aadhaar_no", "")
    with_events = run(client, env, sql, user=SUPPORT)
    monkeypatch.setenv("RISK_EVENTS_ENABLED", "false")
    clear_settings_cache()
    without = run(client, env, sql, user=SUPPORT)
    assert with_events.status_code == without.status_code == 200
    assert _normalised(with_events.json()) == _normalised(without.json())
    assert set(with_events.json()) == set(without.json())
    assert len(risk_rows(env)) >= 1
    ids = {r["execution_id"] for r in risk_rows(env)}
    assert without.json()["execution_id"] not in ids  # the disabled switch really wrote nothing


def test_the_response_never_mentions_risk_events(client, env):
    r = run(client, env, SENSITIVE_SQL, user=SUPPORT)
    assert r.status_code == 200
    body = r.json()
    # `risk_floor` / `risk_reason_code` are intentional audit-aligned metadata; risk-event payloads must not appear.
    assert set(body) == {
        "status", "execution_id", "connection_name", "columns", "rows", "row_count", "column_count",
        "execution_time_ms", "masked_column_count", "masked_column_positions",
        "risk_floor", "risk_reason_code",
    }
    assert body["risk_floor"] in ("ALLOW", "MASK", "DENY") and isinstance(body["risk_reason_code"], str)
    assert not re.search(r"event_id|event_type|sensitive_|fingerprint|risk_events", json.dumps(body), re.I)
    assert "events" not in body


def test_a_failing_event_store_does_not_change_the_result(app_client, env, caplog):
    """E.g. the metadata database has not been upgraded to schema version 5: queries keep working, audited."""
    app, client = app_client
    sql = "SELECT customer_id, email FROM customers ORDER BY customer_id"
    expected = run(client, env, sql, user=ANALYST).json()
    con = sqlite3.connect(env.meta_db_path)
    # Phase 4C.3 note: dropping the table would now (correctly) make the query fail closed, because the risk assessment
    # that precedes every execution cannot be read (see test_risk_enforcement.py). What this test is about - a failing
    # event WRITE never changes a result - is kept by making inserts fail while the table stays readable.
    con.execute("CREATE TRIGGER trg_test_block_event_inserts BEFORE INSERT ON risk_events "
                "BEGIN SELECT RAISE(ABORT, 'event writes are failing'); END")  # disposable test database
    con.commit()
    con.close()
    caplog.set_level(logging.DEBUG)
    r = run(client, env, sql, user=ANALYST)
    assert r.status_code == 200
    assert _normalised(r.json()) == _normalised(expected)
    assert len(audit_rows(env)) == 2  # the audit trail is intact
    assert RiskEventWriter.failure_count() >= 1  # surfaced operationally ...
    assert "RISK EVENT PERSISTENCE FAILED" in caplog.text  # ... and logged without values
    for leaked in (*ALL_RAW, "customers", ANALYST):
        assert leaked not in caplog.text.split("RISK EVENT PERSISTENCE FAILED")[1].splitlines()[0]
    r = run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)
    assert r.status_code == 403 and r.json()["error"]["code"] == "sql_policy_denied"  # refusals unchanged too


class ExplodingCollector:
    def record_query(self, facts):
        raise RuntimeError("collector exploded: host=10.1.1.1 " + ALL_RAW[0])


def test_an_unexpected_collector_error_cannot_change_or_expose_anything(app_client, env, caplog):
    app, client = app_client
    override_runtime(app, env, collector=ExplodingCollector())
    caplog.set_level(logging.DEBUG)
    r = run(client, env, "SELECT customer_id, email FROM customers", user=ANALYST)
    assert r.status_code == 200 and r.json()["row_count"] == 4
    denied = run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)
    assert_error(denied, 403, "sql_policy_denied", with_execution_id=True)
    assert "10.1.1.1" not in caplog.text and ALL_RAW[0] not in caplog.text and "exploded" not in caplog.text
    assert "Risk event collection failed unexpectedly" in caplog.text


def test_a_runtime_without_a_collector_works_as_before(app_client, env):
    app, client = app_client
    override_runtime(app, env, collector=None)
    assert run(client, env, "SELECT customer_id FROM customers").status_code == 200
    assert risk_rows(env) == []


def test_events_are_recorded_for_the_real_runtime_by_default(app_client, env):
    app, client = app_client
    runtime = get_query_runtime(env)
    assert isinstance(runtime.collector, RiskEventCollector) and runtime.collector.bulk_row_threshold == 500


def test_nothing_waits_for_the_event_write_to_decide_the_response_status(app_client, env):
    app, client = app_client

    class SlowFail(RiskEventWriter):
        def record_many(self, drafts):
            raise RuntimeError("never mind")

    from app.api.query import QueryRuntime  # noqa: F401

    runtime = get_query_runtime(env)
    override_runtime(app, env, collector=RiskEventCollector(SlowFail(runtime.session_factory), 1))
    r = run(client, env, "SELECT customer_id FROM customers")
    assert r.status_code == 200 and r.json()["row_count"] == 4


# ---------------------------------------------------------------------------------------------------------------
# what is (not) stored
# ---------------------------------------------------------------------------------------------------------------
def test_stored_events_contain_no_sql_parameters_raw_values_or_tokens(client, env):
    token = auth(env, SUPPORT)["Authorization"].split()[1]
    sql = f"SELECT full_name, email FROM customers WHERE branch_code = :b -- {SQL_SENTINEL}"
    r = run(client, env, sql, user=SUPPORT, params={"b": PARAM_SENTINEL})
    assert r.status_code == 200
    run(client, env, "SELECT customer_id, aadhaar_no FROM customers", user=ANALYST)
    rows = risk_rows(env)
    for row in rows:  # metadata: only fixed keys (checked) whose VALUES are scanned below; key names are vocabulary
        parsed = json.loads(row["event_metadata"])
        assert all(re.fullmatch(r"[a-z_]+", k) for k in parsed)
        assert all(type(v) is int or (type(v) is list and all(re.fullmatch(r"[A-Z_]+", c) for c in v)) or
                   (type(v) is str and re.fullmatch(r"[A-Z_]+", v)) for v in parsed.values())
        row["event_metadata"] = json.dumps(list(parsed.values()))
    blob = json.dumps(rows)
    for needle in (SQL_SENTINEL, PARAM_SENTINEL, token, "SELECT", "branch_code", "customers", "email", "full_name",
                   "Bearer", "password", *EMAILS, *NAMES, *AADHAAR):
        assert needle not in blob, needle
    assert risk_rows(env)  # and events did exist


@pytest.mark.parametrize("field,value", [
    ("risk_events", []), ("risk_event", {"event_type": "QUERY_SUCCESS"}), ("event_type", "QUERY_SUCCESS"),
    ("severity", "CRITICAL"), ("event_metadata", {}), ("source", "query_api"), ("actor_id", 1),
])
def test_a_client_cannot_inject_or_influence_events(client, env, field, value):
    r = run(client, env, "SELECT customer_id FROM customers", extra={field: value})
    assert r.status_code == 422 and risk_rows(env) == [] and audit_rows(env) == []


def test_there_is_no_route_for_events(app_client):
    app, client = app_client
    for method, path in (("get", "/api/risk-events"), ("get", "/api/risk/events"), ("post", "/api/risk-events"),
                         ("delete", "/api/risk-events")):
        assert getattr(client, method)(path).status_code in (404, 405)


def test_the_new_result_fields_are_not_part_of_the_serialised_result():
    from app.services.query_execution.types import ColumnMeta, QueryResult

    result = QueryResult(CONN, "a" * 16, (ColumnMeta(0, "x", False),), ((1,),), 3, sensitive_count=1,
                         sensitive_raw_count=1, sensitive_classes=("PII_HIGH",))
    assert set(result.to_dict()) == {
        "execution_id", "connection", "columns", "rows", "row_count", "column_count", "masked_positions", "duration_ms",
    }
    assert "PII_HIGH" not in repr(result) and "sensitive" not in repr(result)
    assert QueryResult(CONN, "a" * 16, (ColumnMeta(0, "x", False),), ((1,),), 3).sensitive_count == 0
