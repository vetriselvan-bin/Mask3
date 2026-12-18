"""Phase 4C.5 - the Admin Risk Policy Manager: service, ``/api/risk/policies`` and its connection to the real risk
engine and the Phase 4C.3 adaptive enforcement.

Everything runs on disposable schema-v6 metadata databases under tmp_path with the REAL authentication, the REAL
service/engine/enforcement code and FastAPI's TestClient. The real metadata database, the banking databases,
PostgreSQL and ``.env`` are never opened.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.core.security import CurrentUser
from app.models.meta import DEFAULT_RISK_POLICY_SEED
from app.services.risk.enforcement import (
    AssessmentFailure,
    EnforcementAction,
    RiskEnforcementError,
    RiskEnforcer,
    service_assessor,
)
from app.services.risk.policy_errors import (
    RiskPolicyConflictError,
    RiskPolicyNotEditableError,
    RiskPolicyValidationError,
)
from app.services.risk.policy_manager import PolicyDefinition, RiskPolicyService
from app.services.risk.policy_provider import SessionFactoryRiskPolicyProvider
from app.services.risk.scoring_policy import RiskLevel
from tests.policy_meta_helpers import fingerprint, raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged, target_engine  # noqa: F401
from tests.test_audit_logs_api import ADMIN, ANALYST, RETIRED, SUPPORT, auth  # noqa: F401
from tests.test_query_api import app_client, client, env, run  # noqa: F401  (fixtures and helpers)
from tests.test_risk_assessment_api import seed, uid

URL = "/api/risk/policies"
DEFAULT_WEIGHTS = dict(DEFAULT_RISK_POLICY_SEED["scoring_weights"])
DEFAULT_THRESHOLDS = dict(low_max=29, medium_min=30, medium_max=59, high_min=60)
SIGNALS = list(DEFAULT_WEIGHTS)
REASON = "Quarterly risk committee review"
SELECT = "SELECT customer_id FROM customers"


def call(client, env, method, path="", *, user=ADMIN, **kw):
    return client.request(method, f"{URL}{path}", headers=auth(env, user), **kw)


def body(**over):
    base = dict(
        policy_name="Tighter policy", description="Lower the bar for sensitive access.",
        weights=dict(DEFAULT_WEIGHTS), thresholds=dict(DEFAULT_THRESHOLDS), scoring_semantics=1, reason=REASON,
    )
    base.update(over)
    return base


def create(client, env, **over) -> dict:
    r = call(client, env, "POST", json=body(**over))
    assert r.status_code == 201, r.text
    return r.json()


def activate(client, env, policy: dict, reason: str = "Approved for rollout"):
    return call(client, env, "POST", f"/{policy['id']}/activate",
                json=dict(expected_revision=policy["revision"], reason=reason))


def active(client, env) -> dict:
    r = call(client, env, "GET", "/active")
    assert r.status_code == 200, r.text
    return r.json()


def risk_me(client, env, user=ANALYST):
    r = client.get("/api/risk/me", headers=auth(env, user))
    assert r.status_code == 200, r.text
    return r.json()


def with_weights(**changes) -> dict:
    return {**DEFAULT_WEIGHTS, **changes}


def db_rows(env, sql, params=()):
    with raw(env.meta_db_path) as c:
        return c.execute(sql, params).fetchall()


# ---------------------------------------------------------------------------------------------------------------
# the migrated/seeded default policy
# ---------------------------------------------------------------------------------------------------------------
def test_the_active_policy_is_the_seeded_default(client, env):
    p = active(client, env)
    assert (p["policy_version"], p["status"], p["revision"]) == ("risk-policy-v1", "ACTIVE", 1)
    assert p["weights"] == DEFAULT_WEIGHTS == {
        "BULK_DATA_REQUEST": 30, "SENSITIVE_DATA_ACCESS": 25, "REPEATED_QUERY_DENIED": 20,
        "UNUSUAL_ACCESS_PATTERN": 15, "UNUSUAL_ACCESS_TIME": 10,
    }
    assert p["thresholds"] == dict(low_min=0, low_max=29, medium_min=30, medium_max=59, high_min=60, high_max=100)
    assert (p["maximum_score"], p["created_by"], p["activated_by"]) == (100, "system", "system")
    assert p["activated_at"] is not None and p["archived_at"] is None


def test_the_list_history_and_signal_catalogue_start_with_the_default(client, env):
    listing = call(client, env, "GET").json()
    assert [(i["policy_version"], i["status"]) for i in listing["items"]] == [("risk-policy-v1", "ACTIVE")]
    assert (listing["total"], listing["page"]) == (1, 1)
    history = call(client, env, "GET", "/history").json()
    assert [(i["action"], i["actor"]) for i in history["items"]] == [("ACTIVATED", "system"), ("CREATED", "system")]
    catalogue = call(client, env, "GET", "/signals").json()
    assert [s["signal"] for s in catalogue["signals"]] == SIGNALS and catalogue["maximum_score"] == 100
    assert {s["signal"]: s["evaluated"] for s in catalogue["signals"]} == {
        "BULK_DATA_REQUEST": True, "SENSITIVE_DATA_ACCESS": True, "REPEATED_QUERY_DENIED": True,
        "UNUSUAL_ACCESS_PATTERN": False, "UNUSUAL_ACCESS_TIME": False,
    }


# ---------------------------------------------------------------------------------------------------------------
# access control
# ---------------------------------------------------------------------------------------------------------------
READS = ["", "/active", "/signals", "/history", "/1", "/1/validate"]
WRITES = [
    ("POST", "", lambda: body()),
    ("PUT", "/1", lambda: dict(expected_revision=1, reason=REASON, policy_name="x")),
    ("POST", "/1/activate", lambda: dict(expected_revision=1, reason=REASON)),
    ("POST", "/1/clone", lambda: dict(reason=REASON)),
    ("POST", "/1/preview", lambda: dict(triggered_signals=["BULK_DATA_REQUEST"])),
]


@pytest.mark.parametrize("path", READS)
def test_admin_can_read_every_endpoint(client, env, path):
    r = call(client, env, "GET", path)
    assert r.status_code == 200, r.text
    assert r.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("user", [ANALYST, SUPPORT])
@pytest.mark.parametrize("path", READS)
def test_analyst_and_support_cannot_read_the_policy_configuration(client, env, user, path):
    r = call(client, env, "GET", path, user=user)
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden" or r.json()["error"]["message"]
    assert "weights" not in r.text and "thresholds" not in r.text


@pytest.mark.parametrize("user", [ANALYST, SUPPORT])
@pytest.mark.parametrize("method,path,payload", WRITES)
def test_analyst_and_support_cannot_modify_anything(client, env, user, method, path, payload):
    before = fingerprint(env.meta_db_path)
    r = call(client, env, method, path, user=user, json=payload())
    assert r.status_code == 403
    assert fingerprint(env.meta_db_path) == before


@pytest.mark.parametrize("path", READS)
def test_unauthenticated_requests_are_401(client, env, path):
    for headers in ({}, {"Authorization": "Bearer not-a-token"}, {"Authorization": "Basic abc"}):
        r = client.get(f"{URL}{path}", headers=headers)
        assert r.status_code == 401, (path, headers)


@pytest.mark.parametrize("method,path,payload", WRITES)
def test_unauthenticated_writes_are_401_and_change_nothing(client, env, method, path, payload):
    before = fingerprint(env.meta_db_path)
    assert client.request(method, f"{URL}{path}", json=payload()).status_code == 401
    assert fingerprint(env.meta_db_path) == before


def test_an_inactive_admin_is_refused(client, env):
    assert call(client, env, "GET", "/active", user=RETIRED).status_code == 401


def test_the_role_is_re_read_from_the_database_on_every_request(client, env):
    assert call(client, env, "GET", "/active").status_code == 200
    with raw(env.meta_db_path) as c:
        c.execute("UPDATE app_users SET role = 'Analyst' WHERE username = ?", (ADMIN,))
        c.commit()
    assert call(client, env, "GET", "/active").status_code == 403  # the old token no longer carries Admin rights


def test_there_is_no_endpoint_that_deletes_policies_or_history(client, env):
    for path in ("/1", "", "/history", "/1/activate"):
        assert call(client, env, "DELETE", path).status_code in (404, 405)
    assert call(client, env, "PATCH", "/1", json={}).status_code in (404, 405)


# ---------------------------------------------------------------------------------------------------------------
# drafts
# ---------------------------------------------------------------------------------------------------------------
def test_creating_a_draft_stores_a_new_inactive_version_and_changes_nothing_live(client, env):
    d = create(client, env)
    assert (d["policy_version"], d["status"], d["revision"]) == ("risk-policy-v2", "DRAFT", 1)
    assert (d["created_by"], d["updated_by"], d["activated_by"], d["activated_at"]) == (ADMIN, ADMIN, None, None)
    assert d["policy_name"] == "Tighter policy" and d["change_reason"] == REASON and d["cloned_from_id"] is None
    assert active(client, env)["policy_version"] == "risk-policy-v1"  # a draft has no effect on scoring
    history = call(client, env, "GET", "/history", params={"policy_id": d["id"]}).json()["items"]
    assert [(h["action"], h["actor"], h["to_status"], h["reason"]) for h in history] == [("CREATED", ADMIN, "DRAFT", REASON)]
    assert "BULK_DATA_REQUEST=30" in history[0]["summary"]


def test_a_draft_can_be_edited_and_the_change_is_recorded(client, env):
    d = create(client, env)
    r = call(client, env, "PUT", f"/{d['id']}", json=dict(
        expected_revision=1, reason="Weigh bulk requests higher", weights=with_weights(BULK_DATA_REQUEST=40),
        thresholds=dict(low_max=24, medium_min=25, medium_max=59, high_min=60), policy_name="Renamed"))
    assert r.status_code == 200, r.text
    e = r.json()
    assert (e["revision"], e["policy_name"], e["updated_by"], e["status"]) == (2, "Renamed", ADMIN, "DRAFT")
    assert e["weights"]["BULK_DATA_REQUEST"] == 40 and e["thresholds"]["low_max"] == 24
    assert e["change_reason"] == "Weigh bulk requests higher" and e["policy_version"] == d["policy_version"]
    last = call(client, env, "GET", "/history", params={"policy_id": d["id"]}).json()["items"][0]
    assert last["action"] == "UPDATED" and last["from_status"] == "DRAFT" and last["revision"] == 2
    assert "BULK_DATA_REQUEST 30->40" in last["summary"] and "low_max 29->24" in last["summary"]


def test_a_partial_update_keeps_every_other_field(client, env):
    d = create(client, env)
    e = call(client, env, "PUT", f"/{d['id']}", json=dict(expected_revision=1, reason=REASON, description="New text")).json()
    assert e["description"] == "New text" and e["weights"] == d["weights"] and e["thresholds"] == d["thresholds"]


def test_a_stale_revision_is_a_409_and_never_overwrites(client, env):
    d = create(client, env)
    first = call(client, env, "PUT", f"/{d['id']}", json=dict(expected_revision=1, reason=REASON, policy_name="By editor one"))
    assert first.status_code == 200
    second = call(client, env, "PUT", f"/{d['id']}", json=dict(expected_revision=1, reason=REASON, policy_name="By editor two"))
    assert second.status_code == 409 and second.json()["error"]["code"] == "risk_policy_conflict"
    assert call(client, env, "GET", f"/{d['id']}").json()["policy_name"] == "By editor one"


def test_an_update_that_changes_nothing_is_refused(client, env):
    d = create(client, env)
    r = call(client, env, "PUT", f"/{d['id']}", json=dict(expected_revision=1, reason=REASON, policy_name=d["policy_name"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "risk_policy_unchanged"


def test_the_active_policy_cannot_be_edited(client, env):
    r = call(client, env, "PUT", "/1", json=dict(expected_revision=1, reason=REASON, policy_name="Hijack"))
    assert r.status_code == 409 and r.json()["error"]["code"] == "risk_policy_not_editable"
    assert active(client, env)["policy_name"] == "Default risk policy"


def test_an_archived_policy_cannot_be_edited_or_activated_again(client, env):
    d = create(client, env)
    assert activate(client, env, d).status_code == 200  # v1 is now ARCHIVED
    archived = call(client, env, "GET", "/1").json()
    assert archived["status"] == "ARCHIVED" and archived["archived_at"] is not None
    r = call(client, env, "PUT", "/1", json=dict(expected_revision=archived["revision"], reason=REASON, policy_name="x"))
    assert r.status_code == 409 and r.json()["error"]["code"] == "risk_policy_not_editable"
    r = call(client, env, "POST", "/1/activate", json=dict(expected_revision=archived["revision"], reason=REASON))
    assert r.status_code == 409 and r.json()["error"]["code"] == "risk_policy_not_editable"


def test_clone_creates_a_new_draft_from_any_version_and_leaves_the_source_alone(client, env):
    r = call(client, env, "POST", "/1/clone", json=dict(reason="Start from the default"))
    assert r.status_code == 201, r.text
    c = r.json()
    assert (c["status"], c["policy_version"], c["cloned_from_id"], c["policy_name"]) == (
        "DRAFT", "risk-policy-v2", 1, "Default risk policy (copy)")
    assert c["weights"] == DEFAULT_WEIGHTS and c["thresholds"] == active(client, env)["thresholds"]
    assert call(client, env, "GET", "/1").json()["status"] == "ACTIVE"
    named = call(client, env, "POST", f"/{c['id']}/clone", json=dict(reason=REASON, policy_name="Named copy")).json()
    assert (named["policy_name"], named["cloned_from_id"], named["policy_version"]) == ("Named copy", c["id"], "risk-policy-v3")
    history = call(client, env, "GET", "/history", params={"action": "CLONED"}).json()["items"]
    assert [h["policy_version"] for h in history] == ["risk-policy-v3", "risk-policy-v2"]
    assert "Cloned from risk-policy-v1" in history[-1]["summary"]


def test_a_validation_failure_stores_nothing(client, env):
    before = fingerprint(env.meta_db_path)
    r = call(client, env, "POST", json=body(weights=with_weights(BULK_DATA_REQUEST=500)))
    assert r.status_code == 422
    assert fingerprint(env.meta_db_path) == before


# ---------------------------------------------------------------------------------------------------------------
# validation (every rule, server side)
# ---------------------------------------------------------------------------------------------------------------
def problems(r) -> list[str]:
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    return [d["msg"] for d in err.get("details", [])]


@pytest.mark.parametrize("weights,needle", [
    (with_weights(BULK_DATA_REQUEST=-1), "BULK_DATA_REQUEST must be a whole number between 0 and 100"),
    (with_weights(SENSITIVE_DATA_ACCESS=101), "SENSITIVE_DATA_ACCESS must be a whole number between 0 and 100"),
    ({k: v for k, v in DEFAULT_WEIGHTS.items() if k != "UNUSUAL_ACCESS_TIME"}, "UNUSUAL_ACCESS_TIME is required"),
    ({**DEFAULT_WEIGHTS, "SECRET_SIGNAL": 5}, "not a risk signal"),
    ({**DEFAULT_WEIGHTS, "bulk_data_request": 5}, "not a risk signal"),
    ({**{k: v for k, v in DEFAULT_WEIGHTS.items() if k != "BULK_DATA_REQUEST"}, "OTHER": 30}, "not a risk signal"),
])
def test_invalid_weights_are_rejected_with_a_useful_fixed_message(client, env, weights, needle):
    r = call(client, env, "POST", json=body(weights=weights))
    assert any(needle in p for p in problems(r)), problems(r)
    assert "SECRET_SIGNAL" not in r.text  # a submitted unknown name is never echoed back


@pytest.mark.parametrize("weights", [
    with_weights(BULK_DATA_REQUEST=30.5), with_weights(BULK_DATA_REQUEST="30"), with_weights(BULK_DATA_REQUEST=True),
    with_weights(BULK_DATA_REQUEST=None), [], "weights",
])
def test_wrongly_typed_weights_are_rejected(client, env, weights):
    assert call(client, env, "POST", json=body(weights=weights)).status_code == 422


@pytest.mark.parametrize("thresholds,needle", [
    (dict(low_max=29, medium_min=31, medium_max=59, high_min=60), "MEDIUM range must start immediately after the LOW"),
    (dict(low_max=29, medium_min=29, medium_max=59, high_min=60), "MEDIUM range must start immediately after the LOW"),
    (dict(low_max=29, medium_min=30, medium_max=59, high_min=61), "HIGH range must start immediately after the MEDIUM"),
    (dict(low_max=29, medium_min=30, medium_max=59, high_min=59), "HIGH range must start immediately after the MEDIUM"),
    (dict(low_max=-1, medium_min=0, medium_max=59, high_min=60), "LOW range must start at 0"),
    (dict(low_max=40, medium_min=41, medium_max=40, high_min=41), "MEDIUM range must contain at least one score"),
    (dict(low_max=29, medium_min=30, medium_max=100, high_min=101), "HIGH range must contain at least one score"),
])
def test_invalid_thresholds_are_rejected(client, env, thresholds, needle):
    assert any(needle in p for p in problems(call(client, env, "POST", json=body(thresholds=thresholds))))


@pytest.mark.parametrize("thresholds", [
    dict(low_max=29.0, medium_min=30, medium_max=59, high_min=60), dict(low_max="29", medium_min=30, medium_max=59, high_min=60),
    dict(low_max=29, medium_min=30, medium_max=59), dict(low_max=29, medium_min=30, medium_max=59, high_min=60, extra=1),
    dict(low_max=29, medium_min=30, medium_max=59, high_min=60, maximum_score=99),
])
def test_malformed_threshold_objects_are_rejected(client, env, thresholds):
    assert call(client, env, "POST", json=body(thresholds=thresholds)).status_code == 422


@pytest.mark.parametrize("field,value", [
    ("status", "ACTIVE"), ("created_by", "someone"), ("policy_version", "risk-policy-v99"), ("id", 5),
    ("activated_by", "x"), ("revision", 7), ("actor", "root"), ("is_active", True),
])
def test_a_client_cannot_set_server_decided_fields(client, env, field, value):
    assert call(client, env, "POST", json={**body(), field: value}).status_code == 422
    assert db_rows(env, "SELECT count(*) FROM risk_policies") == [(1,)]


@pytest.mark.parametrize("override", [
    dict(policy_name=""), dict(policy_name=" padded "), dict(policy_name="x" * 121), dict(policy_name="bad\x00name"),
    dict(description="d" * 501), dict(reason="no"), dict(reason="r" * 301), dict(reason=" leading space reason"),
    dict(reason="control\x07char reason"),
])
def test_names_descriptions_and_reasons_are_bounded(client, env, override):
    assert call(client, env, "POST", json=body(**override)).status_code == 422


def test_the_validate_endpoint_reports_a_valid_draft_and_helpful_warnings(client, env):
    d = create(client, env, weights=with_weights(BULK_DATA_REQUEST=60, SENSITIVE_DATA_ACCESS=60))
    v = call(client, env, "GET", f"/{d['id']}/validate").json()
    assert v["valid"] is True and v["problems"] == [] and v["policy_version"] == d["policy_version"]
    assert any("more than 100" in w for w in v["warnings"])
    weak = create(client, env, weights=with_weights(BULK_DATA_REQUEST=1, SENSITIVE_DATA_ACCESS=1, REPEATED_QUERY_DENIED=1))
    warnings = call(client, env, "GET", f"/{weak['id']}/validate").json()["warnings"]
    assert any("HIGH can never be reached" in w for w in warnings)


def test_activation_validates_again_and_refuses_an_invalid_stored_draft(client, env):
    d = create(client, env)
    with raw(env.meta_db_path) as c:  # a draft is editable at database level: simulate a corrupted draft
        c.execute("UPDATE risk_policies SET scoring_weights = ? WHERE id = ?", (json.dumps({"BULK_DATA_REQUEST": 30}), d["id"]))
        c.commit()
    v = call(client, env, "GET", f"/{d['id']}/validate").json()
    assert v["valid"] is False and any("is required" in p for p in v["problems"])
    r = call(client, env, "POST", f"/{d['id']}/activate", json=dict(expected_revision=1, reason=REASON))
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_risk_policy"
    assert active(client, env)["policy_version"] == "risk-policy-v1"


# ---------------------------------------------------------------------------------------------------------------
# activation
# ---------------------------------------------------------------------------------------------------------------
def test_activation_makes_the_draft_the_single_active_policy_and_archives_the_previous_one(client, env):
    d = create(client, env, weights=with_weights(BULK_DATA_REQUEST=40))
    r = activate(client, env, d, "Raise the weight of bulk requests")
    assert r.status_code == 200, r.text
    a = r.json()
    assert (a["status"], a["revision"], a["activated_by"], a["policy_version"]) == ("ACTIVE", 2, ADMIN, "risk-policy-v2")
    assert a["activated_at"] is not None and a["archived_at"] is None
    statuses = {p["policy_version"]: p["status"] for p in call(client, env, "GET").json()["items"]}
    assert statuses == {"risk-policy-v1": "ARCHIVED", "risk-policy-v2": "ACTIVE"}
    assert db_rows(env, "SELECT count(*) FROM risk_policies WHERE status = 'ACTIVE'") == [(1,)]
    assert active(client, env)["id"] == d["id"]
    history = call(client, env, "GET", "/history").json()["items"]
    assert [(h["action"], h["policy_version"], h["actor"]) for h in history[:2]] == [
        ("ACTIVATED", "risk-policy-v2", ADMIN), ("ARCHIVED", "risk-policy-v1", ADMIN)]
    assert history[0]["reason"] == "Raise the weight of bulk requests" and "replacing risk-policy-v1" in history[0]["summary"]
    assert (history[0]["from_status"], history[0]["to_status"]) == ("DRAFT", "ACTIVE")


def test_activating_with_a_stale_revision_or_twice_is_refused(client, env):
    d = create(client, env)
    stale = call(client, env, "POST", f"/{d['id']}/activate", json=dict(expected_revision=5, reason=REASON))
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "risk_policy_conflict"
    assert active(client, env)["policy_version"] == "risk-policy-v1"
    assert activate(client, env, d).status_code == 200
    again = activate(client, env, d)
    assert again.status_code == 409 and again.json()["error"]["code"] == "risk_policy_not_editable"


def test_every_activation_keeps_exactly_one_active_policy_and_all_history(client, env):
    versions = []
    for n in range(4):
        d = create(client, env, policy_name=f"Policy {n}", weights=with_weights(BULK_DATA_REQUEST=30 + n))
        assert activate(client, env, d).status_code == 200
        versions.append(d["policy_version"])
        assert db_rows(env, "SELECT count(*) FROM risk_policies WHERE status = 'ACTIVE'") == [(1,)]
        assert active(client, env)["policy_version"] == d["policy_version"]
    assert db_rows(env, "SELECT policy_version, status FROM risk_policies ORDER BY id")[-1] == (versions[-1], "ACTIVE")
    assert db_rows(env, "SELECT count(*) FROM risk_policies WHERE status = 'ARCHIVED'") == [(4,)]
    assert db_rows(env, "SELECT count(*) FROM risk_policy_history") == [(2 + 4 * 3,)]  # seed(2) + create/archive/activate


def test_concurrent_activation_of_one_draft_has_exactly_one_winner(env, factory):
    service = RiskPolicyService(factory)
    draft = service.create_draft(ADMIN, PolicyDefinition("Race", None, DEFAULT_WEIGHTS, 29, 30, 59, 60), REASON)
    barrier = threading.Barrier(4)
    results: list[object] = []

    def attempt(n: int):
        barrier.wait()
        try:
            results.append(RiskPolicyService(factory).activate(f"admin{n}", draft.id, draft.revision, REASON))
        except (RiskPolicyConflictError, RiskPolicyNotEditableError) as exc:
            results.append(exc)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(attempt, range(4)))
    winners = [r for r in results if not isinstance(r, Exception)]
    assert len(winners) == 1 and len(results) == 4
    assert db_rows(env, "SELECT count(*) FROM risk_policies WHERE status = 'ACTIVE'") == [(1,)]
    assert db_rows(env, "SELECT count(*) FROM risk_policy_history WHERE action = 'ACTIVATED' AND policy_id = ?", (draft.id,)) == [(1,)]


def test_concurrent_activation_of_different_drafts_never_leaves_two_active(env, factory):
    service = RiskPolicyService(factory)
    drafts = [service.create_draft(ADMIN, PolicyDefinition(f"D{n}", None, DEFAULT_WEIGHTS, 29, 30, 59, 60), REASON) for n in range(3)]
    barrier = threading.Barrier(3)

    def attempt(draft):
        barrier.wait()
        return RiskPolicyService(factory).activate(ADMIN, draft.id, draft.revision, REASON)

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(attempt, drafts))
    assert db_rows(env, "SELECT count(*) FROM risk_policies WHERE status = 'ACTIVE'") == [(1,)]
    assert db_rows(env, "SELECT count(*) FROM risk_policies WHERE status = 'ARCHIVED'") == [(3,)]


def test_concurrent_edits_of_one_draft_never_silently_overwrite(env, factory):
    service = RiskPolicyService(factory)
    draft = service.create_draft(ADMIN, PolicyDefinition("Edit race", None, DEFAULT_WEIGHTS, 29, 30, 59, 60), REASON)
    barrier = threading.Barrier(4)
    outcomes: list[object] = []

    def edit(n: int):
        barrier.wait()
        try:
            outcomes.append(RiskPolicyService(factory).update_draft(ADMIN, draft.id, 1, {"policy_name": f"E{n}"}, REASON))
        except RiskPolicyConflictError as exc:
            outcomes.append(exc)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(edit, range(4)))
    assert sum(1 for o in outcomes if not isinstance(o, Exception)) == 1
    assert db_rows(env, "SELECT revision FROM risk_policies WHERE id = ?", (draft.id,)) == [(2,)]


# ---------------------------------------------------------------------------------------------------------------
# the active policy controls the REAL engine and enforcement
# ---------------------------------------------------------------------------------------------------------------
def test_assessments_report_the_version_of_the_active_policy_everywhere(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    assert risk_me(client, env)["scoring_version"] == "risk-policy-v1"
    d = create(client, env, weights=with_weights(BULK_DATA_REQUEST=40))
    assert risk_me(client, env)["scoring_version"] == "risk-policy-v1"  # a draft changes nothing
    assert activate(client, env, d).status_code == 200
    assert risk_me(client, env)["scoring_version"] == "risk-policy-v2"
    users = client.get("/api/risk/users", headers=auth(env, ADMIN)).json()
    assert {u["scoring_version"] for u in users["items"]} == {"risk-policy-v2"}
    one = client.get(f"/api/risk/users/{uid(env, ANALYST)}", headers=auth(env, ADMIN)).json()
    assert one["scoring_version"] == "risk-policy-v2"
    overview = client.get("/api/risk/monitoring/overview", headers=auth(env, ADMIN)).json()
    assert overview["scoring"]["policy_version"] == "risk-policy-v2"
    detail = client.get(f"/api/risk/monitoring/users/{uid(env, ANALYST)}", headers=auth(env, ADMIN))
    assert detail.status_code == 200 and "risk-policy-v2" in detail.text


def test_active_weights_change_the_score_and_the_per_signal_contribution(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    assert risk_me(client, env)["risk_score"] == 55
    d = create(client, env, weights=with_weights(BULK_DATA_REQUEST=10, SENSITIVE_DATA_ACCESS=5))
    assert risk_me(client, env)["risk_score"] == 55  # still the old policy
    activate(client, env, d)
    me = risk_me(client, env)
    assert (me["risk_score"], me["risk_level"]) == (15, "LOW")
    detail = client.get(f"/api/risk/users/{uid(env, ANALYST)}", headers=auth(env, ADMIN)).json()
    assert {s["signal"]: (s["weight"], s["contribution"]) for s in detail["signals"]}["BULK_DATA_REQUEST"] == (10, 10)


def test_a_weight_of_zero_disables_a_signal_and_scores_are_still_capped_at_100(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    activate(client, env, create(client, env, weights=with_weights(BULK_DATA_REQUEST=0)))
    assert risk_me(client, env)["risk_score"] == 25
    big = create(client, env, weights=with_weights(BULK_DATA_REQUEST=100, SENSITIVE_DATA_ACCESS=100))
    activate(client, env, big)
    assert risk_me(client, env)["risk_score"] == 100


def test_active_thresholds_change_the_level(client, env):
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")  # 25 points
    assert (risk_me(client, env)["risk_score"], risk_me(client, env)["risk_level"]) == (25, "LOW")
    activate(client, env, create(client, env, thresholds=dict(low_max=19, medium_min=20, medium_max=59, high_min=60)))
    assert (risk_me(client, env)["risk_score"], risk_me(client, env)["risk_level"]) == (25, "MEDIUM")
    activate(client, env, create(client, env, thresholds=dict(low_max=9, medium_min=10, medium_max=24, high_min=25)))
    assert risk_me(client, env)["risk_level"] == "HIGH"
    users = client.get("/api/risk/users", headers=auth(env, ADMIN), params={"risk_level": "HIGH"}).json()
    assert [u["username"] for u in users["items"]] == [ANALYST]


def test_activation_never_rewrites_stored_events_or_audit_rows(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    before = fingerprint(env.meta_db_path)
    activate(client, env, create(client, env, weights=with_weights(BULK_DATA_REQUEST=5)))
    after = fingerprint(env.meta_db_path)
    for table in ("risk_events", "query_audit_log", "app_users", "masking_policies", "masking_policy_versions"):
        assert after["rows"][table] == before["rows"][table], table


def test_historical_versions_stay_exactly_as_they_were(client, env):
    seeded = db_rows(env, "SELECT policy_version, policy_name, scoring_weights, low_max, medium_min, medium_max, "
                          "high_min, maximum_score, change_reason, created_by, created_at, activated_by, activated_at "
                          "FROM risk_policies WHERE id = 1")
    d = create(client, env, weights=with_weights(BULK_DATA_REQUEST=1))
    activate(client, env, d)
    activate(client, env, create(client, env, policy_name="Third"))
    now = db_rows(env, "SELECT policy_version, policy_name, scoring_weights, low_max, medium_min, medium_max, "
                       "high_min, maximum_score, change_reason, created_by, created_at, activated_by, activated_at "
                       "FROM risk_policies WHERE id = 1")
    assert now == seeded  # only status / archived_at / revision / updated_* of v1 changed
    second = call(client, env, "GET", f"/{d['id']}").json()
    assert second["status"] == "ARCHIVED" and second["weights"]["BULK_DATA_REQUEST"] == 1


def test_history_cannot_be_deleted_or_edited_even_by_code_that_tries(env, factory):
    with raw(env.meta_db_path) as c:
        before = c.execute("SELECT count(*) FROM risk_policy_history").fetchone()
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("DELETE FROM risk_policy_history")
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("DELETE FROM risk_policies")
        assert c.execute("SELECT count(*) FROM risk_policy_history").fetchone() == before


def _enforcer(factory):
    return RiskEnforcer(service_assessor(factory), SessionFactoryRiskPolicyProvider(factory))


def test_enforcement_decisions_follow_the_active_policy(client, env, factory):
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")  # 25 points
    user = CurrentUser(uid(env, ANALYST), ANALYST, "Analyst")
    enforcer = _enforcer(factory)
    d = enforcer.decide(user)
    assert (d.action, d.level, d.score, d.policy_version) == (EnforcementAction.ALLOW, RiskLevel.LOW, 25, "risk-policy-v1")
    activate(client, env, create(client, env, thresholds=dict(low_max=19, medium_min=20, medium_max=59, high_min=60)))
    d = enforcer.decide(user)
    assert (d.action, d.level, d.policy_version) == (EnforcementAction.FULL_MASK_FLOOR, RiskLevel.MEDIUM, "risk-policy-v2")
    activate(client, env, create(client, env, thresholds=dict(low_max=9, medium_min=10, medium_max=24, high_min=25)))
    d = enforcer.decide(user)
    assert (d.action, d.level, d.policy_version) == (EnforcementAction.BLOCK, RiskLevel.HIGH, "risk-policy-v3")


def test_an_assessment_taken_before_an_activation_is_still_valid_for_its_own_decision(client, env, factory):
    """A policy change between the assessment and the decision must not turn a good assessment into a failure, and the
    decision stays consistent with the policy the score was computed with."""
    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    user = CurrentUser(uid(env, ANALYST), ANALYST, "Analyst")
    assessment = service_assessor(factory)(user)
    activate(client, env, create(client, env, thresholds=dict(low_max=9, medium_min=10, medium_max=24, high_min=25)))
    d = RiskEnforcer(lambda u: assessment, SessionFactoryRiskPolicyProvider(factory)).decide(user)
    assert d.policy_version == "risk-policy-v1" and d.action is EnforcementAction.ALLOW


def test_a_tampered_assessment_is_still_refused(env, factory):
    import dataclasses

    seed(env, ANALYST, "SENSITIVE_DATA_ACCESS")
    user = CurrentUser(uid(env, ANALYST), ANALYST, "Analyst")
    good = service_assessor(factory)(user)
    for bad in (dataclasses.replace(good, level=RiskLevel.HIGH), dataclasses.replace(good, policy_version="risk-policy-v9")):
        with pytest.raises(RiskEnforcementError) as exc:
            RiskEnforcer(lambda u, b=bad: b, SessionFactoryRiskPolicyProvider(factory)).decide(user)
        assert exc.value.kind is AssessmentFailure.INVALID


@pytest.mark.parametrize("user", [ANALYST, SUPPORT, ADMIN])
def test_queries_follow_the_configured_thresholds_end_to_end_for_every_role(client, env, user):
    seed(env, user, "SENSITIVE_DATA_ACCESS")  # 25 points: LOW under the default policy
    low = run(client, env, SELECT, user=user)
    assert low.status_code == 200 and low.json()["masked_column_count"] == 0
    activate(client, env, create(client, env, thresholds=dict(low_max=19, medium_min=20, medium_max=59, high_min=60)))
    medium = run(client, env, SELECT, user=user)
    assert medium.status_code == 200 and medium.json()["masked_column_count"] == 1  # FULL_MASK floor on every column
    activate(client, env, create(client, env, thresholds=dict(low_max=9, medium_min=10, medium_max=24, high_min=25)))
    blocked = run(client, env, SELECT, user=user)  # no Admin bypass
    assert blocked.status_code == 403, blocked.text
    # the same user is released again by activating a more tolerant version (rollback = clone + activate)
    activate(client, env, create(client, env))
    assert run(client, env, SELECT, user=user).status_code == 200


def test_changing_the_weights_changes_what_a_query_may_do(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")  # 30 points = MEDIUM under the default policy
    assert run(client, env, SELECT, user=ANALYST).json()["masked_column_count"] == 1
    activate(client, env, create(client, env, weights=with_weights(BULK_DATA_REQUEST=5)))
    assert run(client, env, SELECT, user=ANALYST).json()["masked_column_count"] == 0


# ---------------------------------------------------------------------------------------------------------------
# fail closed
# ---------------------------------------------------------------------------------------------------------------
def _break(env, how: str) -> None:
    with raw(env.meta_db_path, foreign_keys=False) as c:
        if how == "missing_table":
            c.execute("DROP TABLE risk_policy_history")
            c.execute("DROP TABLE risk_policies")
        else:
            for trigger in ("trg_rp_frozen_content", "trg_rp_status_flow", "trg_rp_fixed_identity", "trg_rp_archived_final"):
                c.execute(f"DROP TRIGGER {trigger}")
            if how == "no_active":
                c.execute("UPDATE risk_policies SET status = 'ARCHIVED', archived_at = CURRENT_TIMESTAMP")
            elif how == "bad_weights":
                c.execute("UPDATE risk_policies SET scoring_weights = '{\"BULK_DATA_REQUEST\": 30}'")
            elif how == "unknown_signal":
                c.execute("UPDATE risk_policies SET scoring_weights = "
                          "'{\"BULK_DATA_REQUEST\":30,\"SENSITIVE_DATA_ACCESS\":25,\"REPEATED_QUERY_DENIED\":20,"
                          "\"UNUSUAL_ACCESS_PATTERN\":15,\"EVIL\":10}'")
            elif how == "weight_over_limit":
                c.execute("UPDATE risk_policies SET scoring_weights = "
                          "'{\"BULK_DATA_REQUEST\":300,\"SENSITIVE_DATA_ACCESS\":25,\"REPEATED_QUERY_DENIED\":20,"
                          "\"UNUSUAL_ACCESS_PATTERN\":15,\"UNUSUAL_ACCESS_TIME\":10}'")
        c.commit()


BREAKS = ["missing_table", "no_active", "bad_weights", "unknown_signal", "weight_over_limit"]


@pytest.mark.parametrize("how", BREAKS)
def test_if_the_active_policy_cannot_be_loaded_scoring_and_enforcement_fail_closed(client, env, factory, how, caplog):
    _break(env, how)
    caplog.set_level(logging.DEBUG)
    me = client.get("/api/risk/me", headers=auth(env, ANALYST))
    assert me.status_code == 503 and me.json()["error"]["code"] == "risk_assessment_unavailable"
    assert "risk_score" not in me.text  # never a default score
    for user in (ANALYST, ADMIN):  # no Admin bypass of a broken policy store
        r = run(client, env, SELECT, user=user)
        assert r.status_code == 503, r.text
        assert r.json()["error"]["code"] == "risk_assessment_unavailable"
    with pytest.raises(RiskEnforcementError) as exc:
        _enforcer(factory).decide(CurrentUser(uid(env, ANALYST), ANALYST, "Analyst"))
    assert exc.value.kind is AssessmentFailure.UNAVAILABLE
    maskx_logs = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("maskx"))
    assert "no such table" not in maskx_logs and "SELECT" not in maskx_logs


@pytest.mark.parametrize("how", ["missing_table", "no_active"])
def test_the_admin_api_reports_a_broken_store_without_internals(client, env, how):
    _break(env, how)
    r = call(client, env, "GET", "/active")
    assert r.status_code == 503 and r.json()["error"]["code"] == "risk_policy_store_unavailable"
    text = r.text.lower()
    assert all(w not in text for w in ("sqlite", "no such table", "select ", "traceback", ".db"))


def test_a_database_error_during_activation_changes_nothing(client, env, monkeypatch):
    d = create(client, env)
    before = fingerprint(env.meta_db_path)
    import app.services.risk.policy_manager as pm

    original = pm.RiskPolicyService._record

    def boom(self, session, row, action, *a, **k):
        if action == "ACTIVATED":
            raise sqlite3.OperationalError("disk I/O error with SELECT secret")
        return original(self, session, row, action, *a, **k)

    monkeypatch.setattr(pm.RiskPolicyService, "_record", boom)
    r = activate(client, env, d)
    assert r.status_code in (500, 503) and "secret" not in r.text and "SELECT" not in r.text
    assert fingerprint(env.meta_db_path) == before  # the archive of v1 was rolled back with it
    assert active(client, env)["policy_version"] == "risk-policy-v1"


# ---------------------------------------------------------------------------------------------------------------
# preview / simulation
# ---------------------------------------------------------------------------------------------------------------
def preview(client, env, policy_id, signals, **kw):
    return call(client, env, "POST", f"/{policy_id}/preview", json=dict(triggered_signals=signals), **kw)


def test_the_preview_reproduces_the_engines_example_and_marks_itself_as_a_simulation(client, env):
    r = preview(client, env, 1, ["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS", "REPEATED_QUERY_DENIED"])
    assert r.status_code == 200, r.text
    p = r.json()
    assert (p["score"], p["level"], p["simulation"], p["policy_version"], p["policy_status"]) == (75, "HIGH", True, "risk-policy-v1", "ACTIVE")
    assert {c["signal"]: (c["triggered"], c["weight"], c["contribution"]) for c in p["contributions"]} == {
        "BULK_DATA_REQUEST": (True, 30, 30), "SENSITIVE_DATA_ACCESS": (True, 25, 25),
        "REPEATED_QUERY_DENIED": (True, 20, 20), "UNUSUAL_ACCESS_PATTERN": (False, 15, 0), "UNUSUAL_ACCESS_TIME": (False, 10, 0),
    }
    assert "SIMULATION ONLY" in p["notice"] and r.headers["Cache-Control"] == "no-store"
    assert p["thresholds"] == dict(low_min=0, low_max=29, medium_min=30, medium_max=59, high_min=60, high_max=100)


@pytest.mark.parametrize("signals,score,level", [
    ([], 0, "LOW"), (["SENSITIVE_DATA_ACCESS"], 25, "LOW"), (["BULK_DATA_REQUEST"], 30, "MEDIUM"),
    (["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS"], 55, "MEDIUM"),
    (["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS", "REPEATED_QUERY_DENIED"], 75, "HIGH"), (SIGNALS, 100, "HIGH"),
])
def test_the_preview_uses_the_same_score_and_level_rules_as_the_engine(client, env, signals, score, level):
    p = preview(client, env, 1, signals).json()
    assert (p["score"], p["level"]) == (score, level)


def test_the_preview_uses_the_selected_drafts_weights_and_thresholds(client, env):
    d = create(client, env, weights=with_weights(BULK_DATA_REQUEST=10, SENSITIVE_DATA_ACCESS=60),
               thresholds=dict(low_max=49, medium_min=50, medium_max=79, high_min=80))
    p = preview(client, env, d["id"], ["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS"]).json()
    assert (p["score"], p["level"], p["policy_version"], p["policy_status"]) == (70, "MEDIUM", "risk-policy-v2", "DRAFT")
    assert preview(client, env, 1, ["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS"]).json()["score"] == 55  # v1 unchanged
    capped = create(client, env, weights=with_weights(BULK_DATA_REQUEST=100, SENSITIVE_DATA_ACCESS=100))
    assert preview(client, env, capped["id"], ["BULK_DATA_REQUEST", "SENSITIVE_DATA_ACCESS"]).json()["score"] == 100


def test_the_preview_of_an_archived_version_still_works(client, env):
    activate(client, env, create(client, env))
    assert preview(client, env, 1, ["BULK_DATA_REQUEST"]).json()["policy_status"] == "ARCHIVED"


def test_the_preview_writes_nothing_creates_no_events_no_audit_rows_and_changes_no_scores(client, env):
    seed(env, ANALYST, "BULK_DATA_REQUEST")
    d = create(client, env)
    score_before = risk_me(client, env)
    before = fingerprint(env.meta_db_path)
    events_before = db_rows(env, "SELECT count(*) FROM risk_events")
    audit_before = db_rows(env, "SELECT count(*) FROM query_audit_log")
    for signals in ([], SIGNALS, ["BULK_DATA_REQUEST"]):
        assert preview(client, env, d["id"], signals).status_code == 200
        assert preview(client, env, 1, signals).status_code == 200
    assert fingerprint(env.meta_db_path) == before  # not one row of any table, schema untouched
    assert db_rows(env, "SELECT count(*) FROM risk_events") == events_before
    assert db_rows(env, "SELECT count(*) FROM query_audit_log") == audit_before
    assert db_rows(env, "SELECT count(*) FROM risk_policy_history WHERE action NOT IN ('CREATED','ACTIVATED')") == [(0,)]
    assert risk_me(client, env)["risk_score"] == score_before["risk_score"]


@pytest.mark.parametrize("payload", [
    dict(triggered_signals=["NOT_A_SIGNAL"]), dict(triggered_signals=["BULK_DATA_REQUEST", "BULK_DATA_REQUEST"]),
    dict(triggered_signals="BULK_DATA_REQUEST"), dict(triggered_signals=[1]), dict(), dict(triggered_signals=[], extra=1),
    dict(triggered_signals=SIGNALS + ["BULK_DATA_REQUEST"]),
])
def test_invalid_previews_are_rejected(client, env, payload):
    assert call(client, env, "POST", "/1/preview", json=payload).status_code == 422


# ---------------------------------------------------------------------------------------------------------------
# input validation of paths and filters, safe responses, logs
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("params", [
    dict(page=0), dict(page=-1), dict(page_size=0), dict(page_size=101), dict(page="x"), dict(status="BOGUS"),
    dict(status="active"), dict(page=100_001),
])
def test_list_pagination_and_filters_are_validated(client, env, params):
    assert call(client, env, "GET", params=params).status_code == 422


@pytest.mark.parametrize("params", [dict(policy_id=0), dict(policy_id="x"), dict(action="DELETED"), dict(page=0), dict(page_size=101)])
def test_history_filters_are_validated(client, env, params):
    assert call(client, env, "GET", "/history", params=params).status_code == 422


@pytest.mark.parametrize("path", ["/abc", "/0", "/01", "/-1", "/99999999999", "/1;DROP", "/1%20OR%201=1"])
def test_policy_ids_in_the_path_are_validated(client, env, path):
    assert call(client, env, "GET", path).status_code in (404, 422)


def test_an_unknown_policy_is_a_clean_404(client, env):
    r = call(client, env, "GET", "/9999")
    assert r.status_code == 404 and r.json()["error"]["code"] == "risk_policy_not_found"
    assert call(client, env, "POST", "/9999/clone", json=dict(reason=REASON)).status_code == 404
    assert call(client, env, "POST", "/9999/activate", json=dict(expected_revision=1, reason=REASON)).status_code == 404
    assert preview(client, env, 9999, []).status_code == 404


def test_pagination_and_status_filters_work(client, env):
    for n in range(3):
        create(client, env, policy_name=f"P{n}")
    page = call(client, env, "GET", params={"page": 1, "page_size": 2}).json()
    assert page["total"] == 4 and [i["policy_version"] for i in page["items"]] == ["risk-policy-v4", "risk-policy-v3"]
    assert [i["policy_version"] for i in call(client, env, "GET", params={"page": 2, "page_size": 2}).json()["items"]] == [
        "risk-policy-v2", "risk-policy-v1"]
    assert call(client, env, "GET", params={"status": "DRAFT"}).json()["total"] == 3
    assert call(client, env, "GET", params={"status": "ACTIVE"}).json()["total"] == 1


FORBIDDEN = ("password", "secret", "jwt", "token", "bearer", "hash", "traceback", "sqlite", "select ", "insert ", "c:\\", ".db")


def test_no_response_exposes_credentials_sql_or_internals(client, env):
    d = create(client, env)
    activate(client, env, d)
    texts = [call(client, env, "GET", p).text for p in ("", "/active", "/signals", "/history", "/1", f"/{d['id']}", "/1/validate")]
    texts.append(preview(client, env, 1, SIGNALS).text)
    texts.append(call(client, env, "GET", "/nope").text)
    for text in texts:
        lowered = text.lower()
        assert not any(w in lowered for w in FORBIDDEN), [w for w in FORBIDDEN if w in lowered]


def test_error_responses_use_the_standard_envelope_with_fixed_text(client, env):
    for r in (
        call(client, env, "POST", json=body(weights=with_weights(BULK_DATA_REQUEST=-5))),
        call(client, env, "PUT", "/1", json=dict(expected_revision=1, reason=REASON, policy_name="x")),
        call(client, env, "GET", "/4242"),
        call(client, env, "GET", user=ANALYST),
    ):
        assert set(r.json()) == {"error"} and {"code", "message", "request_id"} <= set(r.json()["error"])
        assert "-5" not in r.text and "Traceback" not in r.text


def test_the_policy_workflow_logs_no_sql_tokens_or_submitted_text(client, env, caplog):
    caplog.set_level(logging.DEBUG)
    token = auth(env, ADMIN)["Authorization"].split()[-1]
    marker = "MARKER-REASON-TEXT"
    d = create(client, env, reason=f"{marker} create")
    call(client, env, "PUT", f"/{d['id']}", json=dict(expected_revision=1, reason=f"{marker} edit", policy_name="Edited"))
    activate(client, env, call(client, env, "GET", f"/{d['id']}").json(), reason=f"{marker} activate")
    preview(client, env, d["id"], SIGNALS)
    call(client, env, "POST", "/1/clone", json=dict(reason=f"{marker} clone"))
    call(client, env, "POST", json=body(weights=with_weights(BULK_DATA_REQUEST=-1)))
    logs = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("maskx"))
    assert logs, "the workflow should leave lifecycle log lines"
    for needle in (token, "SELECT", "INSERT", "UPDATE risk_policies", "JWT", marker, "password", ".db"):
        assert needle not in logs, needle
