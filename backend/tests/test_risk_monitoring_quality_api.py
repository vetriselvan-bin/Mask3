"""Phase 4C.6.1.2 - the read-only monitoring additions: ``/api/risk/monitoring/data-quality`` (NOT_EVALUATED evidence,
unique events vs. classification reads, audit reconciliation) and ``/shadow-detections`` (permissions and privacy).

Disposable schema-v7 databases under tmp_path; events and audit rows are seeded as plain rows (as Phases 4C.1/4C.3 store
them) and the REAL authentication, scoring service and monitoring code are used. The append-only audit table is only
ever read: the tests check that its content is byte-for-byte unchanged by these views.
"""

from __future__ import annotations

import json
import logging

import pytest

from app.services.audit import QueryAuditWriter
from app.services.risk.auth_failures import authorization_failures
from app.services.risk.event_reader import RiskEventReader
from app.services.risk.event_store import RiskEventWriter
from tests.policy_meta_helpers import fingerprint, insert, raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged  # noqa: F401  (fixtures)
from tests.test_audit_logs_api import ADMIN, ANALYST, RETIRED, SUPPORT, auth, client, env, row  # noqa: F401
from tests.test_risk_assessment_api import seed, stamp, uid

BASE = "/api/risk/monitoring"
NEW = ["/data-quality", "/shadow-detections"]
FULL = json.dumps({
    "sensitive_column_count": 1, "raw_sensitive_column_count": 0, "masked_sensitive_column_count": 1,
    "sensitive_classes": ["PII_HIGH"], "full_mask_sensitive_column_count": 1, "partial_mask_sensitive_column_count": 0,
    "email_mask_sensitive_column_count": 0, "other_mask_sensitive_column_count": 0,
})
RAW = json.dumps({
    "sensitive_column_count": 2, "raw_sensitive_column_count": 1, "masked_sensitive_column_count": 1,
    "sensitive_classes": ["PII_HIGH"], "full_mask_sensitive_column_count": 1, "partial_mask_sensitive_column_count": 0,
    "email_mask_sensitive_column_count": 0, "other_mask_sensitive_column_count": 0,
})


@pytest.fixture(autouse=True)
def _reset_process_counters():
    RiskEventReader.reset_unknown_evidence_count()
    RiskEventWriter.reset_failure_count()
    QueryAuditWriter.reset_failure_count()
    authorization_failures().reset()
    yield
    authorization_failures().reset()


def get(client, env, path, *, user=ADMIN, **params):
    return client.get(f"{BASE}{path}", params=params, headers=auth(env, user))


_events = [0]


def sensitive(env, user, minutes_ago, metadata, severity):
    """A SENSITIVE_DATA_ACCESS event with the given stored evidence, plus its audit row and QUERY_SUCCESS event."""
    _events[0] += 1
    execution = audit_only(env, user, minutes_ago)
    event_id = f"{_events[0] + 50_000:032x}"
    with raw(env.meta_db_path) as c:
        for kind, eid, meta, sev in (
            ("QUERY_SUCCESS", f"{_events[0] + 90_000:032x}", '{"row_count": 1, "column_count": 1, "masked_count": 0}',
             "INFO"),
            ("SENSITIVE_DATA_ACCESS", event_id, metadata, severity),
        ):
            insert(c, "risk_events", dict(
                event_id=eid, actor_id=uid(env, user), actor_username=user, actor_role="Analyst", connection_name=CONN,
                event_type=kind, severity=sev, execution_id=execution, event_metadata=meta, source="query_api",
                occurred_at=stamp(minutes_ago)))
        c.commit()
    return event_id


def audit_only(env, user, minutes_ago, *, error_code=None):
    """An audit row with NO risk event (a lost best-effort event write, or an execution that needs none)."""
    n = audit_only.n = getattr(audit_only, "n", 0) + 1
    execution = f"a{n:015x}"
    over = dict(execution_id=execution, actor_id=uid(env, user), actor_username=user, occurred_at=stamp(minutes_ago),
                connection_name=CONN, request_id=f"q{n:06d}")
    if error_code:
        over.update(outcome="failure", error_code=error_code, row_count=None, column_count=None, masked_count=None)
    with raw(env.meta_db_path) as c:
        insert(c, "query_audit_log", row(1, **over))
        c.commit()
    return execution


def orphan_event(env, user, minutes_ago):
    """A lifecycle risk event whose execution has no audit row. The schema's foreign key normally prevents this; the view
    still checks for it (defence in depth: e.g. a store written with foreign-key enforcement off), so the disposable
    test database is written with enforcement off on this one connection."""
    with raw(env.meta_db_path) as c:
        c.execute("PRAGMA foreign_keys = OFF")
        insert(c, "risk_events", dict(
            event_id="0" * 31 + "9", actor_id=uid(env, user), actor_username=user, actor_role="Analyst",
            connection_name=CONN, event_type="QUERY_SUCCESS", severity="INFO", execution_id="f" * 16,
            event_metadata='{"row_count": 1, "column_count": 1, "masked_count": 0}', source="query_api",
            occurred_at=stamp(minutes_ago)))
        c.commit()


def audit_fingerprint(env):
    """Every schema object and every row of the disposable metadata database (audit rows and risk events included)."""
    from pathlib import Path

    return fingerprint(Path(env.meta_db_path))


# ===================================================================================================================
# Permissions
# ===================================================================================================================
@pytest.mark.parametrize("path", NEW)
def test_admin_can_read_the_new_views_with_no_store(client, env, path):
    r = get(client, env, path)
    assert r.status_code == 200, r.text
    assert r.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("path", NEW)
@pytest.mark.parametrize("user", [SUPPORT, ANALYST])
def test_support_and_analyst_are_refused(client, env, path, user):
    seed(env, user, "QUERY_SUCCESS", 5)
    r = get(client, env, path, user=user)
    assert r.status_code == 403
    assert "evidence" not in r.text and "users" not in r.json() and "reconciliation" not in r.text


@pytest.mark.parametrize("path", NEW)
def test_no_token_a_bad_token_or_an_inactive_admin_is_refused(client, env, path):
    assert client.get(f"{BASE}{path}").status_code == 401
    assert client.get(f"{BASE}{path}", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    assert get(client, env, path, user=RETIRED).status_code == 401


@pytest.mark.parametrize("path", NEW)
def test_the_new_views_are_get_only(client, env, path):
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert client.request(method, f"{BASE}{path}", headers=auth(env, ADMIN), json={}).status_code == 405


def test_a_non_admin_cannot_reach_another_view_through_parameters(client, env):
    for params in ({"user_id": uid(env, ADMIN)}, {"username": ADMIN}, {"role": "Admin"}):
        assert get(client, env, "/data-quality", user=ANALYST, **params).status_code == 403


# ===================================================================================================================
# NOT_EVALUATED evidence: unique events vs. classification reads
# ===================================================================================================================
def test_unknown_evidence_is_visible_as_unique_events_and_affected_users(client, env):
    unknown_a = sensitive(env, ANALYST, 30, "{}", "HIGH")
    unknown_b = sensitive(env, ANALYST, 20, '{"not": "the shape"}', "LOW")
    sensitive(env, SUPPORT, 15, FULL, "LOW")
    sensitive(env, SUPPORT, 10, RAW, "HIGH")
    e = get(client, env, "/data-quality", range="24h").json()["evidence"]
    assert (e["sensitive_events"], e["raw_events"], e["masked_only_events"], e["unknown_events"]) == (4, 1, 1, 2)
    assert e["affected_users"] == 1
    assert e["unknown_event_ids"] == [unknown_b, unknown_a]  # newest first
    assert e["active_scoring_semantics"] == 1


def test_classification_reads_are_counted_separately_from_unique_events(client, env):
    sensitive(env, ANALYST, 10, "{}", "HIGH")
    assert get(client, env, "/data-quality").json()["evidence"]["unknown_classification_reads"] == 0
    for _ in range(3):  # three assessments re-read (and re-classify) the same single event
        assert client.get("/api/risk/me", headers=auth(env, ANALYST)).status_code == 200
    e = get(client, env, "/data-quality").json()["evidence"]
    assert e["unknown_events"] == 1  # one unique event...
    assert e["unknown_classification_reads"] == 3  # ...read three times
    RiskEventReader.reset_unknown_evidence_count()  # what a process restart does to the process-local counter
    e = get(client, env, "/data-quality").json()["evidence"]
    assert (e["unknown_events"], e["unknown_classification_reads"]) == (1, 0)  # the stored count survives


def test_the_period_limits_the_unique_counts(client, env):
    sensitive(env, ANALYST, 60 * 24 * 3, "{}", "HIGH")  # three days ago
    sensitive(env, ANALYST, 30, "{}", "HIGH")
    assert get(client, env, "/data-quality", range="24h").json()["evidence"]["unknown_events"] == 1
    assert get(client, env, "/data-quality", range="7d").json()["evidence"]["unknown_events"] == 2


def test_restart_and_read_only_behaviour_is_documented_in_the_response(client, env):
    body = get(client, env, "/data-quality").json()
    assert body["read_only"] is True and body["process_started_at"].endswith("Z")
    notes = " ".join(body["notes"])
    assert "reset on every restart" in notes and "survive restarts" in notes and "NOT_EVALUATED" in notes
    shadow = get(client, env, "/shadow-detections").json()
    assert "lost on restart" in " ".join(shadow["notes"]) and shadow["authorization_failures_recorded_since"].endswith("Z")


# ===================================================================================================================
# Audit reconciliation (visibility only)
# ===================================================================================================================
def test_reconciliation_counts_matched_missing_orphan_and_no_event_rows(client, env):
    seed(env, ANALYST, "QUERY_SUCCESS", 30)  # audit row + matching event
    seed(env, ANALYST, "QUERY_DENIED", 25)  # denied audit row + matching event
    missing_success = audit_only(env, SUPPORT, 20)
    missing_denied = audit_only(env, SUPPORT, 15, error_code="SQL_POLICY_DENIED")
    audit_only(env, SUPPORT, 12, error_code="HIGH_RISK_BLOCKED")  # enforcement block: no event by design
    audit_only(env, SUPPORT, 11, error_code="SQL_UNKNOWN_COLUMN")  # other failure: no event by design
    orphan_event(env, ANALYST, 5)
    r = get(client, env, "/data-quality", range="24h").json()["reconciliation"]
    assert (r["audit_rows"], r["success_rows"], r["policy_denied_rows"], r["no_event_expected_rows"]) == (6, 2, 2, 2)
    assert (r["expected_events"], r["matched_events"], r["missing_events"]) == (4, 2, 2)
    assert r["missing_execution_ids"] == [missing_denied, missing_success]
    assert (r["orphan_events"], r["orphan_event_ids"]) == (1, ["0" * 31 + "9"])


def test_a_sensitive_event_does_not_stand_in_for_the_missing_lifecycle_event(client, env):
    execution = audit_only(env, SUPPORT, 10)
    with raw(env.meta_db_path) as c:
        insert(c, "risk_events", dict(
            event_id="1" * 32, actor_id=uid(env, SUPPORT), actor_username=SUPPORT, actor_role="Support",
            connection_name=CONN, event_type="SENSITIVE_DATA_ACCESS", severity="LOW", execution_id=execution,
            event_metadata=FULL, source="query_api", occurred_at=stamp(10)))
        c.commit()
    r = get(client, env, "/data-quality").json()["reconciliation"]
    assert (r["expected_events"], r["matched_events"], r["missing_events"]) == (1, 0, 1)


def test_write_failure_counters_are_process_local(client, env):
    RiskEventWriter._count_failure()
    r = get(client, env, "/data-quality").json()["reconciliation"]
    assert (r["event_write_failures"], r["audit_write_failures"]) == (1, 0)
    RiskEventWriter.reset_failure_count()
    assert get(client, env, "/data-quality").json()["reconciliation"]["event_write_failures"] == 0


def test_the_views_never_modify_audit_rows_or_risk_events(client, env):
    seed(env, ANALYST, "QUERY_SUCCESS", 30)
    audit_only(env, SUPPORT, 20)
    orphan_event(env, ANALYST, 5)
    sensitive(env, ANALYST, 3, "{}", "HIGH")
    before = audit_fingerprint(env)
    for _ in range(2):
        for path in NEW:
            assert get(client, env, path).status_code == 200
    assert audit_fingerprint(env) == before


def test_reconciliation_modules_contain_no_write_statement():
    import ast
    from pathlib import Path

    app = Path(__file__).resolve().parents[1] / "app"
    for rel in ("services/risk/monitoring.py", "api/risk_monitoring.py", "services/risk/shadow_detectors.py",
                "services/risk/auth_failures.py"):
        tree = ast.parse((app / rel).read_text(encoding="utf-8"))
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
            n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        for banned in ("commit", "insert", "update", "delete", "flush", "execute_many", "add_all", "merge"):
            assert banned not in names, (rel, banned)


# ===================================================================================================================
# Privacy
# ===================================================================================================================
def test_responses_and_logs_carry_no_metadata_sql_parameters_tokens_or_values(client, env, caplog):
    sensitive(env, ANALYST, 10, "{}", "HIGH")
    sensitive(env, ANALYST, 9, RAW, "HIGH")
    audit_only(env, SUPPORT, 8)
    for _ in range(6):
        client.get("/api/risk/policies", headers=auth(env, ANALYST))
    client.post("/api/auth/login", json={"username": "zz-typed-name", "password": "zz-typed-secret-value"})
    token = auth(env, ADMIN)["Authorization"].split()[1]
    caplog.set_level(logging.DEBUG)
    texts = [get(client, env, path).text for path in NEW]
    logs = "\n".join(r.getMessage() for r in caplog.records if not r.name.startswith(("httpx", "httpcore")))
    for text in texts + [logs]:
        for needle in ("sensitive_classes", "raw_sensitive_column_count", "PII_HIGH", "SELECT", "zz-typed",
                       token, "password", "Bearer", "event_metadata"):
            assert needle not in text, needle


def test_the_shadow_view_lists_ids_counts_and_fixed_text_only(client, env):
    for _ in range(5):
        client.get("/api/risk/policies", headers=auth(env, SUPPORT))
    body = get(client, env, "/shadow-detections").json()
    (user,) = body["users"]
    assert (user["user_id"], user["username"], user["role"]) == (uid(env, SUPPORT), SUPPORT, "Support")
    (d,) = user["detections"]
    assert d["detector"] == "AUTHORIZATION_FAILURE" and d["occurrences"] == 5 and d["event_ids"] == []
    assert {t["name"]: t["count"] for t in body["totals"]} == {
        "UNUSUAL_ACCESS_TIME": 0, "UNUSUAL_ACCESS_PATTERN": 0, "AUTHORIZATION_FAILURE": 1}
    assert {r["detector"] for r in body["rules"]} == {"UNUSUAL_ACCESS_TIME", "UNUSUAL_ACCESS_PATTERN", "AUTHORIZATION_FAILURE"}


def test_the_assessment_responses_state_their_scoring_semantics(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST", 5)
    detail = get(client, env, f"/users/{uid(env, ANALYST)}").json()
    assert detail["assessment"]["scoring_semantics"] == 1
    assert get(client, env, "/overview").json()["scoring"]["scoring_semantics"] == 1
    own = client.get("/api/risk/me", headers=auth(env, ANALYST)).json()
    assert "scoring_semantics" not in own  # the self view stays minimal
