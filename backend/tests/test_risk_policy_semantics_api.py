"""Phase 4C.6.1.3 - Admin-controlled ``scoring_semantics`` in the Risk Policy Manager API.

* Creating a draft REQUIRES an explicit semantics of exactly 1 or 2 (no default, nothing coerced).
* A clone copies the source version's semantics; an edit can never change it, so no version is ever converted.
* Existing versions keep their stored semantics and values; nothing is activated unless an Admin activates it.
* Only Admins reach any of this.

Every test runs on a disposable metadata database under tmp_path (see ``tests.test_query_api``); the real metadata
database, the banking databases and ``.env`` are never opened.
"""

from __future__ import annotations

import sqlite3

import pytest

from app.services.risk.policy_errors import RiskPolicyValidationError
from app.services.risk.policy_manager import (
    M_SEMANTICS,
    W_RAW_EXPOSURE,
    PolicyDefinition,
    RiskPolicyService,
    validate_definition,
)
from tests.policy_meta_helpers import raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged, target_engine  # noqa: F401
from tests.test_audit_logs_api import ADMIN, ANALYST, RETIRED, SUPPORT, auth  # noqa: F401
from tests.test_query_api import app_client, client, env, run  # noqa: F401  (fixtures and helpers)
from tests.test_risk_policy_api import DEFAULT_WEIGHTS, REASON, URL, activate, active, body, call, create, db_rows

SEEDED_COLUMNS = (
    "id, policy_version, policy_name, description, scoring_weights, low_max, medium_min, medium_max, high_min, "
    "maximum_score, scoring_semantics, status, revision, change_reason, cloned_from_id, created_by, created_at, "
    "updated_by, updated_at, activated_by, activated_at, archived_at"
)


def stored_semantics(env, policy_id: int) -> int:
    return db_rows(env, "SELECT scoring_semantics FROM risk_policies WHERE id = ?", (policy_id,))[0][0]


def policy_count(env) -> int:
    return db_rows(env, "SELECT count(*) FROM risk_policies")[0][0]


def history(client, env, policy_id: int) -> list[dict]:
    r = call(client, env, "GET", f"/history?policy_id={policy_id}")
    assert r.status_code == 200, r.text
    return r.json()["items"]


def clone(client, env, policy_id: int, **extra) -> dict:
    r = call(client, env, "POST", f"/{policy_id}/clone", json={"reason": "Copy for the review", **extra})
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------------------------------------------------------
# the catalogue an Admin chooses from
# ---------------------------------------------------------------------------------------------------------------
def test_the_catalogue_explains_both_semantics_from_the_backend(client, env):
    r = call(client, env, "GET", "/signals")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    options = r.json()["scoring_semantics"]
    assert [o["value"] for o in options] == [1, 2]
    assert options[0]["label"] == "1 - legacy" and "whatever masking was applied" in options[0]["description"]
    assert options[1]["label"] == "2 - raw exposure"
    assert "FULL_MASK" in options[1]["description"] and "NOT EVALUATED" in options[1]["description"]


# ---------------------------------------------------------------------------------------------------------------
# explicit selection on create, strict values
# ---------------------------------------------------------------------------------------------------------------
def test_creating_a_draft_requires_an_explicit_semantics(client, env):
    payload = body()
    del payload["scoring_semantics"]
    r = call(client, env, "POST", json=payload)
    assert r.status_code == 422
    assert policy_count(env) == 1  # nothing was created with an implicit default


@pytest.mark.parametrize("value", [0, 3, -1, 99, True, False, "1", "2", 1.0, 2.0, None, [1], {"value": 1}])
def test_only_exactly_1_or_2_is_accepted(client, env, value):
    r = call(client, env, "POST", json=body(scoring_semantics=value))
    assert r.status_code == 422, value
    assert policy_count(env) == 1


@pytest.mark.parametrize("semantics", [1, 2])
def test_the_chosen_semantics_is_stored_and_shown_everywhere(client, env, semantics):
    d = create(client, env, scoring_semantics=semantics)
    assert d["scoring_semantics"] == semantics and d["status"] == "DRAFT"
    assert stored_semantics(env, d["id"]) == semantics
    assert call(client, env, "GET", f"/{d['id']}").json()["scoring_semantics"] == semantics
    listed = {p["id"]: p["scoring_semantics"] for p in call(client, env, "GET", "").json()["items"]}
    assert listed == {1: 1, d["id"]: semantics}
    entries = history(client, env, d["id"])
    assert [h["action"] for h in entries] == ["CREATED"]
    assert entries[0]["scoring_semantics"] == semantics
    assert f"scoring semantics {semantics}" in entries[0]["summary"]


def test_the_list_reports_each_version_s_own_semantics(client, env):
    one, two = create(client, env, scoring_semantics=1), create(client, env, scoring_semantics=2)
    items = call(client, env, "GET", "").json()["items"]
    stored = dict(db_rows(env, "SELECT id, scoring_semantics FROM risk_policies"))
    assert {p["id"]: p["scoring_semantics"] for p in items} == stored == {1: 1, one["id"]: 1, two["id"]: 2}
    drafts = call(client, env, "GET", "?status=DRAFT").json()["items"]
    assert sorted(p["scoring_semantics"] for p in drafts) == [1, 2]


def test_semantics_2_is_advised_but_never_blocked_by_validation(client, env):
    legacy, raw_exposure = create(client, env, scoring_semantics=1), create(client, env, scoring_semantics=2)
    v1 = call(client, env, "GET", f"/{legacy['id']}/validate").json()
    v2 = call(client, env, "GET", f"/{raw_exposure['id']}/validate").json()
    assert v1["valid"] is True and W_RAW_EXPOSURE not in v1["warnings"]
    assert v2["valid"] is True and W_RAW_EXPOSURE in v2["warnings"]


@pytest.mark.parametrize("value", [0, 3, True, "2", 2.0, None])
def test_the_service_refuses_an_invalid_semantics_too(env, value):
    problems, _ = validate_definition(PolicyDefinition("P", None, DEFAULT_WEIGHTS, 29, 30, 59, 60, 100, value))
    assert M_SEMANTICS in problems


def test_the_service_never_stores_an_invalid_semantics(env, factory):  # noqa: F811
    service = RiskPolicyService(factory)
    with pytest.raises(RiskPolicyValidationError) as exc:
        service.create_draft("admin_anita", PolicyDefinition("P", None, DEFAULT_WEIGHTS, 29, 30, 59, 60, 100, 3), REASON)
    assert M_SEMANTICS in exc.value.problems
    assert policy_count(env) == 1


# ---------------------------------------------------------------------------------------------------------------
# clones preserve, edits never convert
# ---------------------------------------------------------------------------------------------------------------
def test_a_clone_preserves_the_source_semantics(client, env):
    seeded = clone(client, env, 1)
    assert seeded["scoring_semantics"] == 1 and stored_semantics(env, seeded["id"]) == 1
    two = create(client, env, scoring_semantics=2)
    copy = clone(client, env, two["id"], policy_name="Raw exposure copy")
    assert copy["scoring_semantics"] == 2 and stored_semantics(env, copy["id"]) == 2
    assert copy["cloned_from_id"] == two["id"]
    copy_of_copy = clone(client, env, copy["id"])
    assert copy_of_copy["scoring_semantics"] == 2
    entry = history(client, env, copy["id"])[0]
    assert entry["action"] == "CLONED" and entry["scoring_semantics"] == 2 and "scoring semantics 2" in entry["summary"]


def test_a_clone_request_cannot_choose_another_semantics(client, env):
    r = call(client, env, "POST", "/1/clone", json={"reason": "Copy for the review", "scoring_semantics": 2})
    assert r.status_code == 422
    assert policy_count(env) == 1


def test_cloning_an_activated_semantics_2_version_keeps_2(client, env):
    two = create(client, env, scoring_semantics=2)
    assert activate(client, env, two).status_code == 200
    assert clone(client, env, two["id"])["scoring_semantics"] == 2
    assert clone(client, env, 1)["scoring_semantics"] == 1  # the archived legacy version still clones as legacy


@pytest.mark.parametrize("semantics", [1, 2])
def test_an_edit_cannot_change_the_semantics(client, env, semantics):
    d = create(client, env, scoring_semantics=semantics)
    other = 3 - semantics
    r = call(client, env, "PUT", f"/{d['id']}", json=dict(expected_revision=1, reason=REASON, scoring_semantics=other))
    assert r.status_code == 422
    r = call(client, env, "PUT", f"/{d['id']}", json=dict(
        expected_revision=1, reason=REASON, policy_name="Renamed", scoring_semantics=other))
    assert r.status_code == 422
    assert db_rows(env, "SELECT scoring_semantics, revision, policy_name FROM risk_policies WHERE id = ?", (d["id"],)) == [
        (semantics, 1, d["policy_name"])
    ]


def test_an_ordinary_edit_keeps_the_semantics(client, env):
    d = create(client, env, scoring_semantics=2)
    r = call(client, env, "PUT", f"/{d['id']}", json=dict(
        expected_revision=1, reason=REASON, weights={**DEFAULT_WEIGHTS, "BULK_DATA_REQUEST": 35}))
    assert r.status_code == 200, r.text
    assert r.json()["scoring_semantics"] == 2 and r.json()["revision"] == 2
    assert stored_semantics(env, d["id"]) == 2
    assert [h["scoring_semantics"] for h in history(client, env, d["id"])] == [2, 2]


# ---------------------------------------------------------------------------------------------------------------
# existing versions untouched; nothing activated automatically
# ---------------------------------------------------------------------------------------------------------------
def test_creating_and_cloning_never_touch_existing_versions_or_the_active_policy(client, env):
    before = db_rows(env, f"SELECT {SEEDED_COLUMNS} FROM risk_policies ORDER BY id")
    first_active = active(client, env)
    two = create(client, env, scoring_semantics=2)
    clone(client, env, two["id"])
    clone(client, env, 1)
    call(client, env, "GET", f"/{two['id']}/validate")
    call(client, env, "POST", f"/{two['id']}/preview", json={"triggered_signals": ["SENSITIVE_DATA_ACCESS"]})
    assert db_rows(env, f"SELECT {SEEDED_COLUMNS} FROM risk_policies WHERE id = 1") == before
    assert active(client, env) == first_active
    assert first_active["scoring_semantics"] == 1 and first_active["policy_version"] == "risk-policy-v1"
    statuses = dict(db_rows(env, "SELECT id, status FROM risk_policies"))
    assert statuses[1] == "ACTIVE" and list(statuses.values()).count("ACTIVE") == 1
    assert all(s == "DRAFT" for pid, s in statuses.items() if pid != 1)


def test_activating_a_semantics_2_draft_is_explicit_atomic_and_keeps_the_old_version_legacy(client, env):
    two = create(client, env, scoring_semantics=2)
    r = activate(client, env, two)
    assert r.status_code == 200, r.text
    now_active = active(client, env)
    assert (now_active["id"], now_active["scoring_semantics"]) == (two["id"], 2)
    old = call(client, env, "GET", "/1").json()
    assert (old["status"], old["scoring_semantics"]) == ("ARCHIVED", 1)
    activated = history(client, env, two["id"])[0]
    assert activated["action"] == "ACTIVATED" and "scoring semantics 2" in activated["summary"]
    archived = history(client, env, 1)[0]
    assert archived["action"] == "ARCHIVED" and archived["scoring_semantics"] == 1


def test_the_semantics_of_an_activated_or_archived_version_is_frozen_in_the_database(client, env):
    two = create(client, env, scoring_semantics=2)
    activate(client, env, two)
    with raw(env.meta_db_path) as c:
        for pid, value in ((two["id"], 1), (1, 2)):
            with pytest.raises(sqlite3.DatabaseError):
                c.execute("UPDATE risk_policies SET scoring_semantics = ? WHERE id = ?", (value, pid))
    assert stored_semantics(env, two["id"]) == 2 and stored_semantics(env, 1) == 1


def test_a_stale_activation_does_not_switch_semantics(client, env):
    two = create(client, env, scoring_semantics=2)
    call(client, env, "PUT", f"/{two['id']}", json=dict(expected_revision=1, reason=REASON, policy_name="Moved on"))
    r = activate(client, env, two)  # still carries revision 1
    assert r.status_code == 409
    assert active(client, env)["scoring_semantics"] == 1


# ---------------------------------------------------------------------------------------------------------------
# RBAC
# ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("user", [ANALYST, SUPPORT])
def test_non_admins_cannot_create_clone_edit_or_activate(client, env, user):
    draft = create(client, env, scoring_semantics=2)
    attempts = [
        ("POST", "", body(scoring_semantics=2)),
        ("POST", "/1/clone", {"reason": "Copy for the review"}),
        ("POST", f"/{draft['id']}/clone", {"reason": "Copy for the review"}),
        ("PUT", f"/{draft['id']}", dict(expected_revision=1, reason=REASON, policy_name="Hijack")),
        ("POST", f"/{draft['id']}/activate", dict(expected_revision=1, reason=REASON)),
    ]
    for method, path, payload in attempts:
        assert call(client, env, method, path, user=user, json=payload).status_code == 403, (method, path)
    assert call(client, env, "GET", "/signals", user=user).status_code == 403
    assert policy_count(env) == 2
    assert active(client, env)["scoring_semantics"] == 1
    assert stored_semantics(env, draft["id"]) == 2


def test_unauthenticated_and_retired_users_cannot_create_a_semantics_2_policy(client, env):
    assert client.post(URL, json=body(scoring_semantics=2)).status_code == 401
    assert call(client, env, "POST", json=body(scoring_semantics=2), user=RETIRED).status_code == 401
    assert policy_count(env) == 1
