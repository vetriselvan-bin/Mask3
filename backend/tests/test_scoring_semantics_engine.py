"""Phase 4C.6.1.2 - scoring semantics in the risk engine (``risk_policies.scoring_semantics``, schema v7).

Semantics 1 (every policy stored before 4C.6.1, including the live ``risk-policy-v1`` / ``-v2``) must score exactly as
before, whatever the exposure evidence says. Semantics 2 scores SENSITIVE_DATA_ACCESS by RAW exposure only.

The exposure labels used here are produced by the REAL classifier (``classify_exposure``) from metadata in the exact
shape the collector writes, and the API tests run the REAL query pipeline on disposable databases under tmp_path. The
real metadata database, the banking databases, PostgreSQL and ``.env`` are never opened.
"""

from __future__ import annotations

import json
import random
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from app.core.security import CurrentUser
from app.services.risk.enforcement import EnforcementAction, RiskEnforcer
from app.services.risk.exposure import (
    KEY_CLASSES,
    KEY_EMAIL,
    KEY_FULL,
    KEY_MASKED,
    KEY_OTHER,
    KEY_PARTIAL,
    KEY_RAW,
    KEY_TOTAL,
    SensitiveExposure,
    classify_exposure,
    exposes_data,
)
from app.services.risk.policy_provider import RiskPolicyUnavailableError, load_active_policy, scoring_policy_from_values
from app.services.risk.scoring import ScoredEvent, SignalStatus, compute_assessment
from app.services.risk.scoring_policy import (
    DEFAULT_RISK_POLICY,
    InvalidRiskPolicyError,
    RiskLevel,
    RiskScoringPolicy,
    RiskSignal,
)
from tests.policy_meta_helpers import raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged, target_engine  # noqa: F401
from tests.test_audit_logs_api import ADMIN, ANALYST, SUPPORT, auth  # noqa: F401
from tests.test_query_api import app_client, client, env, run  # noqa: F401  (fixtures and helpers)
from tests.test_risk_assessment_api import uid
from tests.test_risk_policy_api import activate, call, create

NOW = datetime(2026, 12, 17, 9, 0, tzinfo=timezone.utc)
ACTOR = 7
V2_WEIGHTS = json.dumps({
    "BULK_DATA_REQUEST": 30, "SENSITIVE_DATA_ACCESS": 40, "REPEATED_QUERY_DENIED": 20,
    "UNUSUAL_ACCESS_PATTERN": 15, "UNUSUAL_ACCESS_TIME": 10,
})


def policy(semantics: int, version: str = "risk-policy-v2") -> RiskScoringPolicy:
    """The live ``risk-policy-v2`` numbers (weights and thresholds unchanged) with the given semantics."""
    return scoring_policy_from_values(version, V2_WEIGHTS, 29, 30, 59, 60, 100, semantics)


LEGACY, RAW_EXPOSURE = policy(1), policy(2)


def evidence(raw_=0, full=0, partial=0, email=0, other=0, *, legacy=False) -> tuple[str, str]:
    """Metadata text + severity exactly as the collector / writer store them."""
    masked = full + partial + email + other
    meta = {KEY_TOTAL: raw_ + masked, KEY_RAW: raw_, KEY_MASKED: masked, KEY_CLASSES: ["PII_HIGH"]}
    if not legacy:
        meta.update({KEY_FULL: full, KEY_PARTIAL: partial, KEY_EMAIL: email, KEY_OTHER: other})
    return json.dumps(meta), "HIGH" if exposes_data(meta) else "LOW"


_n = [0]


def ev(kind: str, minutes_ago: float = 5, *, execution: str | None = None, exposure=None, actor=ACTOR) -> ScoredEvent:
    _n[0] += 1
    return ScoredEvent(
        f"{_n[0]:032x}", kind, NOW - timedelta(minutes=minutes_ago), execution or f"{_n[0]:016x}", actor, "u", exposure,
    )


def sensitive(minutes_ago: float = 5, *, execution: str | None = None, **counts) -> ScoredEvent:
    legacy = counts.pop("legacy", False)
    text, severity = evidence(**counts, legacy=legacy)
    return ev("SENSITIVE_DATA_ACCESS", minutes_ago, execution=execution, exposure=classify_exposure(text, severity))


def unknown(minutes_ago: float = 5, **kw) -> ScoredEvent:
    return ev("SENSITIVE_DATA_ACCESS", minutes_ago, exposure=classify_exposure("{}", "HIGH"), **kw)


def assess(events, p=RAW_EXPOSURE):
    return compute_assessment(ACTOR, "u", list(events), p, NOW)


def sens(a):
    return a.signal(RiskSignal.SENSITIVE_DATA_ACCESS)


# ===================================================================================================================
# The policy snapshot
# ===================================================================================================================
def test_the_built_in_default_and_every_policy_built_without_semantics_is_legacy():
    assert DEFAULT_RISK_POLICY.scoring_semantics == 1
    assert scoring_policy_from_values("risk-policy-v1", V2_WEIGHTS, 29, 30, 59, 60, 100).scoring_semantics == 1
    assert LEGACY != RAW_EXPOSURE and hash(LEGACY) != hash(RAW_EXPOSURE)  # semantics is part of the snapshot


@pytest.mark.parametrize("bad", [0, 3, -1, 99, True, False, "2", 2.0, None])
def test_an_invalid_semantics_is_not_a_policy(bad):
    with pytest.raises((InvalidRiskPolicyError, ValueError)):
        scoring_policy_from_values("risk-policy-v9", V2_WEIGHTS, 29, 30, 59, 60, 100, bad)


def test_semantics_changes_no_other_number_of_the_policy():
    for field in ("version", "window", "denied_repeat_threshold", "denied_repeat_span", "medium_min", "high_min",
                  "evaluated_baseline_signals"):
        assert getattr(LEGACY, field) == getattr(RAW_EXPOSURE, field), field
    assert dict(LEGACY.weights) == dict(RAW_EXPOSURE.weights)
    assert {s.value: w for s, w in RAW_EXPOSURE.weights.items()} == json.loads(V2_WEIGHTS)


# ===================================================================================================================
# Semantics 1: legacy behaviour, exactly
# ===================================================================================================================
LEGACY_CASES = {
    "full_mask": dict(full=1),
    "partial": dict(partial=1),
    "email": dict(email=1),
    "hash": dict(other=1),
    "raw": dict(raw_=1),
    "mixed": dict(raw_=1, full=1),
    "pre_4c61_masked": dict(full=1, legacy=True),
}


@pytest.mark.parametrize("case", sorted(LEGACY_CASES))
def test_semantics_1_scores_every_sensitive_event_with_the_full_weight_whatever_its_evidence(case):
    a = assess([sensitive(**LEGACY_CASES[case])], LEGACY)
    assert (sens(a).status, sens(a).contribution, a.score) == (SignalStatus.TRIGGERED, 40, 40)
    assert a.level is RiskLevel.MEDIUM


def test_semantics_1_ignores_unknown_and_missing_evidence_like_before():
    for e in (unknown(), ev("SENSITIVE_DATA_ACCESS", exposure=None)):
        a = assess([e], LEGACY)
        assert (sens(a).status, a.score) == (SignalStatus.TRIGGERED, 40)


def test_semantics_1_results_do_not_depend_on_the_exposure_label_at_all():
    base = [ev("BULK_DATA_REQUEST", 30), ev("QUERY_DENIED", 20), ev("QUERY_DENIED", 15), ev("QUERY_DENIED", 10)]
    results = []
    for exposure in (*SensitiveExposure, None):
        s = ScoredEvent("f" * 32, "SENSITIVE_DATA_ACCESS", NOW - timedelta(minutes=3), "e" * 16, ACTOR, "u", exposure)
        a = assess(base + [s], LEGACY)
        results.append((a.score, a.level, a.signals, a.reasons, a.contributing_event_ids))
    assert all(r == results[0] for r in results)
    assert results[0][0] == 90  # 30 + 40 + 20: the legacy answer for the live v2 policy


def test_semantics_1_still_gives_the_known_single_query_high_of_the_live_v2_policy():
    """A fully masked sensitive result of >= 500 rows: SENSITIVE 40 + BULK 30 = 70 = HIGH under legacy semantics."""
    execution = "a" * 16
    a = assess([sensitive(execution=execution, full=1), ev("BULK_DATA_REQUEST", execution=execution)], LEGACY)
    assert (a.score, a.level) == (70, RiskLevel.HIGH)


# ===================================================================================================================
# Semantics 2: raw exposure
# ===================================================================================================================
RAW_CASES = {
    "raw_allow": dict(raw_=1),
    "partial_mask": dict(partial=1),
    "email_mask": dict(email=1),
    "hash_mask": dict(other=1),
    "mixed_raw_and_full": dict(raw_=1, full=2),
    "mixed_full_and_email": dict(full=1, email=1),
    "mixed_full_and_hash": dict(full=3, other=1),
    "pre_4c61_with_a_raw_output": dict(raw_=1, full=1, legacy=True),
}


@pytest.mark.parametrize("case", sorted(RAW_CASES))
def test_semantics_2_scores_raw_partial_email_hash_and_mixed_output_with_the_full_weight(case):
    e = sensitive(**RAW_CASES[case])
    assert e.exposure is SensitiveExposure.RAW
    a = assess([e])
    assert (sens(a).status, sens(a).weight, sens(a).contribution) == (SignalStatus.TRIGGERED, 40, 40)
    assert a.score == 40 and sens(a).event_ids == (e.event_id,)


def test_mixed_output_is_never_reduced_proportionally():
    one = assess([sensitive(raw_=1)])
    diluted = assess([sensitive(raw_=1, full=50)])
    assert one.score == diluted.score == 40


@pytest.mark.parametrize("columns", [1, 2, 7])
def test_semantics_2_full_mask_only_contributes_zero_and_says_why(columns):
    e = sensitive(full=columns)
    assert e.exposure is SensitiveExposure.MASKED_ONLY
    a = assess([e])
    assert (sens(a).status, sens(a).contribution, a.score, a.level) == (SignalStatus.NOT_TRIGGERED, 0, 0, RiskLevel.LOW)
    assert any("SENSITIVE_DATA_ACCESS" in r and "fully masked" in r for r in a.reasons)


def test_the_live_single_query_high_disappears_for_a_fully_masked_result_under_semantics_2():
    execution = "b" * 16
    events = [sensitive(execution=execution, full=1), ev("BULK_DATA_REQUEST", execution=execution)]
    assert (assess(events).score, assess(events).level) == (30, RiskLevel.MEDIUM)  # BULK alone, unchanged
    events_raw = [sensitive(execution="c" * 16, raw_=1), ev("BULK_DATA_REQUEST", execution="c" * 16)]
    assert (assess(events_raw).score, assess(events_raw).level) == (70, RiskLevel.HIGH)  # thresholds unchanged


def test_a_derived_allow_output_over_a_sensitive_column_is_raw_exposure():
    """The masker counts a derived ALLOW output (``upper(full_name)``) as a RAW sensitive output; the end-to-end shape
    is asserted against the real pipeline in test_sensitive_exposure_api and below through the API."""
    e = sensitive(raw_=1)
    assert e.exposure is SensitiveExposure.RAW and assess([e]).score == 40


# ---- UNKNOWN evidence ----------------------------------------------------------------------------------------------
UNKNOWN_TEXTS = {
    "empty_object": ("{}", "HIGH"),
    "not_json": ("not json", "HIGH"),
    "missing": (None, None),
    "counts_disagree": (json.dumps({KEY_TOTAL: 2, KEY_RAW: 0, KEY_MASKED: 1, KEY_CLASSES: ["PII_HIGH"]}), "LOW"),
    "severity_disagrees": (evidence(raw_=1)[0], "LOW"),
    "pre_4c61_masked_only": evidence(full=1, legacy=True),
}


@pytest.mark.parametrize("case", sorted(UNKNOWN_TEXTS))
def test_unknown_evidence_is_not_evaluated_scores_zero_and_is_never_assumed_safe(case):
    text, severity = UNKNOWN_TEXTS[case]
    e = ev("SENSITIVE_DATA_ACCESS", exposure=classify_exposure(text, severity))
    assert e.exposure is SensitiveExposure.UNKNOWN
    a = assess([e])
    assert (sens(a).status, sens(a).contribution, sens(a).event_ids) == (SignalStatus.NOT_EVALUATED, 0, ())
    assert a.score == 0
    assert any("SENSITIVE_DATA_ACCESS: Not evaluated" in r and "unavailable" in r for r in a.reasons)


def test_a_missing_exposure_label_is_treated_as_unknown_not_as_masked():
    a = assess([ev("SENSITIVE_DATA_ACCESS", exposure=None)])
    assert sens(a).status is SignalStatus.NOT_EVALUATED and a.score == 0


def test_valid_raw_evidence_still_scores_when_another_event_is_unknown():
    u, r = unknown(10), sensitive(5, email=1)
    for events in ([u, r], [r, u]):
        a = assess(events)
        assert (sens(a).status, sens(a).contribution, a.score) == (SignalStatus.TRIGGERED, 40, 40)
        assert sens(a).event_ids == (r.event_id,) and u.event_id not in a.contributing_event_ids
        assert "1 other access(es) had unavailable masking evidence" in sens(a).reason


def test_unknown_evidence_is_not_hidden_by_masked_only_events():
    a = assess([sensitive(20, full=1), unknown(10), sensitive(5, full=2)])
    assert sens(a).status is SignalStatus.NOT_EVALUATED and a.score == 0


def test_the_worst_evidence_of_one_execution_wins_whatever_the_order():
    execution = "d" * 16
    masked = sensitive(10, execution=execution, full=1)
    raw_ = sensitive(5, execution=execution, raw_=1)
    unk = unknown(7, execution=execution)
    for _ in range(10):
        events = [masked, raw_, unk]
        random.shuffle(events)
        a = assess(events)
        assert (sens(a).status, sens(a).event_ids, a.score) == (SignalStatus.TRIGGERED, (raw_.event_id,), 40)
    a = assess([masked, unk])
    assert sens(a).status is SignalStatus.NOT_EVALUATED  # UNKNOWN outranks MASKED_ONLY within one execution


def test_duplicated_events_count_once_and_results_are_deterministic():
    r = sensitive(5, raw_=1)
    a, b = assess([r, r, r]), assess([r])
    assert (a.score, a.signals) == (b.score, b.signals)
    assert a.unique_event_count == 1 and a.total_eligible_events == 3


def test_semantics_2_leaves_every_other_signal_exactly_as_semantics_1():
    events = [ev("BULK_DATA_REQUEST", 50), ev("QUERY_DENIED", 30), ev("QUERY_DENIED", 20), ev("QUERY_DENIED", 10),
              ev("UNUSUAL_ACCESS_TIME", 5), ev("QUERY_SUCCESS", 1)]
    a1, a2 = assess(events, LEGACY), assess(events, RAW_EXPOSURE)
    assert a1.signals == a2.signals and a1.score == a2.score and a1.reasons == a2.reasons
    with_masked = events + [sensitive(2, full=1)]
    assert assess(with_masked, LEGACY).score == a1.score + 40
    assert assess(with_masked, RAW_EXPOSURE).score == a2.score  # FULL_MASK only: nothing added


def test_baseline_signals_stay_not_evaluated_under_both_semantics():
    for p in (LEGACY, RAW_EXPOSURE):
        a = assess([ev("QUERY_SUCCESS")], p)
        for s in (RiskSignal.UNUSUAL_ACCESS_PATTERN, RiskSignal.UNUSUAL_ACCESS_TIME):
            assert a.signal(s).status is SignalStatus.NOT_EVALUATED and a.signal(s).contribution == 0
        assert p.evaluated_baseline_signals == frozenset()


def test_the_assessment_carries_its_semantics_and_never_the_metadata():
    a = assess([unknown(), sensitive(raw_=1)])
    assert a.scoring_semantics == 2 and assess([], LEGACY).scoring_semantics == 1
    text = repr(a) + repr(a.signals) + " ".join(a.reasons)
    for needle in (KEY_RAW, KEY_FULL, "PII_HIGH", "{", "sensitive_classes"):
        assert needle not in text


# ===================================================================================================================
# Enforcement: same thresholds, same mapping, no Admin bypass
# ===================================================================================================================
def _decide(events, p, role="Analyst"):
    user = CurrentUser(id=ACTOR, username="u", role=role)
    return RiskEnforcer(lambda u: compute_assessment(u.id, u.username, list(events), p, NOW)).decide(user)


def test_enforcement_mapping_is_unchanged_under_semantics_2():
    execution = "e" * 16
    masked_bulk = [sensitive(execution=execution, full=1), ev("BULK_DATA_REQUEST", execution=execution)]
    raw_bulk = [sensitive(execution="f" * 16, raw_=1), ev("BULK_DATA_REQUEST", execution="f" * 16)]
    assert _decide([], RAW_EXPOSURE).action is EnforcementAction.ALLOW
    assert _decide(masked_bulk, RAW_EXPOSURE).action is EnforcementAction.FULL_MASK_FLOOR  # 30 = MEDIUM
    assert _decide(raw_bulk, RAW_EXPOSURE).action is EnforcementAction.BLOCK  # 70 = HIGH
    assert _decide(masked_bulk, LEGACY).action is EnforcementAction.BLOCK  # legacy: 70 = HIGH, unchanged


@pytest.mark.parametrize("p", [LEGACY, RAW_EXPOSURE])
def test_the_decision_never_depends_on_the_role(p):
    events = [sensitive(raw_=1), ev("BULK_DATA_REQUEST")]
    decisions = {role: _decide(events, p, role) for role in ("Admin", "Support", "Analyst")}
    assert len({(d.action, d.score, d.level) for d in decisions.values()}) == 1
    assert decisions["Admin"].action is EnforcementAction.BLOCK  # Admin gets no bypass


def test_unknown_evidence_never_blocks_or_unblocks_by_itself():
    assert _decide([unknown()], RAW_EXPOSURE).action is EnforcementAction.ALLOW  # 0 points, NOT_EVALUATED
    events = [unknown(), ev("BULK_DATA_REQUEST", 40), ev("QUERY_DENIED", 30), ev("QUERY_DENIED", 20),
              ev("QUERY_DENIED", 10)]
    assert _decide(events, RAW_EXPOSURE).score == 50  # the other signals still score in full


# ===================================================================================================================
# The provider reads the stored semantics (temporary v7 databases only)
# ===================================================================================================================
def _activate_raw_exposure_copy(client, env) -> dict:
    """A draft with the ACTIVE policy's weights, switched to semantics 2 while still a DRAFT, then activated through
    the real API (the archived policies keep their semantics 1 and their content)."""
    draft = create(client, env)
    with raw(env.meta_db_path) as c:
        c.execute("UPDATE risk_policies SET scoring_semantics = 2 WHERE id = ? AND status = 'DRAFT'", (draft["id"],))
        c.commit()
    r = activate(client, env, draft)
    assert r.status_code == 200, r.text
    return draft


def _policy_rows(env):
    with raw(env.meta_db_path) as c:
        return c.execute(
            "SELECT id, policy_version, status, scoring_semantics, scoring_weights, low_max, medium_min, medium_max, "
            "high_min FROM risk_policies ORDER BY id"
        ).fetchall()


def test_a_fresh_install_scores_with_legacy_semantics_through_the_api(client, env):
    assert run(client, env, "SELECT full_name FROM customers", user=ANALYST).status_code == 200  # FULL_MASK
    body = call(client, env, "GET", "", user=ADMIN)  # policy list still works
    assert body.status_code == 200
    detail = client.get(f"/api/risk/users/{uid(env, ANALYST)}", headers=auth(env, ADMIN)).json()
    assert detail["scoring_semantics"] == 1
    signal = {s["signal"]: s for s in detail["signals"]}["SENSITIVE_DATA_ACCESS"]
    assert signal["status"] == "TRIGGERED" and signal["contribution"] == signal["weight"] > 0


def test_an_activated_semantics_2_policy_scores_raw_exposure_end_to_end(client, env):
    before = _policy_rows(env)
    _activate_raw_exposure_copy(client, env)
    after = _policy_rows(env)
    assert after[0][:2] == before[0][:2] and after[0][3:] == before[0][3:]  # the legacy row: only its status changed
    assert after[0][2] == "ARCHIVED" and after[0][3] == 1

    analyst, support = uid(env, ANALYST), uid(env, SUPPORT)
    assert run(client, env, "SELECT full_name FROM customers", user=ANALYST).status_code == 200  # FULL_MASK only
    a = client.get(f"/api/risk/users/{analyst}", headers=auth(env, ADMIN)).json()
    s = {x["signal"]: x for x in a["signals"]}["SENSITIVE_DATA_ACCESS"]
    assert (a["scoring_semantics"], s["status"], s["contribution"], a["risk_score"]) == (2, "NOT_TRIGGERED", 0, 0)

    assert run(client, env, "SELECT upper(full_name) AS shout FROM customers", user=SUPPORT).status_code == 200
    b = client.get(f"/api/risk/users/{support}", headers=auth(env, ADMIN)).json()
    s = {x["signal"]: x for x in b["signals"]}["SENSITIVE_DATA_ACCESS"]
    assert (s["status"], s["contribution"]) == ("TRIGGERED", s["weight"])  # derived ALLOW over a sensitive column
    assert b["risk_score"] == s["weight"]


def test_an_email_masked_result_scores_under_semantics_2_end_to_end(client, env):
    _activate_raw_exposure_copy(client, env)
    assert run(client, env, "SELECT email FROM customers", user=ANALYST).status_code == 200  # EMAIL_MASK
    a = client.get(f"/api/risk/users/{uid(env, ANALYST)}", headers=auth(env, ADMIN)).json()
    s = {x["signal"]: x for x in a["signals"]}["SENSITIVE_DATA_ACCESS"]
    assert s["status"] == "TRIGGERED" and s["contribution"] > 0


def test_a_stored_semantics_outside_1_and_2_fails_closed(client, env):
    """Defence in depth behind the CHECK constraint: a row that somehow holds another value is not a policy (503), and a
    query is refused rather than scored with a guessed meaning."""
    with raw(env.meta_db_path) as c:
        c.execute("PRAGMA ignore_check_constraints = ON")
        c.execute("DROP TRIGGER trg_rp_frozen_content")  # disposable test database only
        c.execute("UPDATE risk_policies SET scoring_semantics = 3 WHERE status = 'ACTIVE'")
        c.commit()
    from sqlalchemy.orm import Session

    from app.core.database import build_meta_engine
    from app.core.config import get_settings

    engine = build_meta_engine(get_settings())
    try:
        with Session(engine) as session, pytest.raises(RiskPolicyUnavailableError):
            load_active_policy(session)
    finally:
        engine.dispose()
    assert client.get("/api/risk/me", headers=auth(env, ANALYST)).status_code == 503
    r = run(client, env, "SELECT customer_id FROM customers", user=ANALYST)
    assert r.status_code == 503  # fail closed: not executed


def test_policy_weights_and_thresholds_are_never_written_by_scoring(client, env):
    before = _policy_rows(env)
    for user in (ADMIN, SUPPORT, ANALYST):
        run(client, env, "SELECT full_name, email FROM customers", user=user)
        client.get("/api/risk/me", headers=auth(env, user))
    assert _policy_rows(env) == before


def test_the_tests_use_a_temporary_metadata_database(env, tmp_path):
    from pathlib import Path

    live = (Path(__file__).resolve().parents[2] / "data" / "maskx_meta.db").resolve()
    assert Path(env.meta_db_path).resolve() != live
    assert Path(env.meta_db_path).resolve().is_relative_to(tmp_path.resolve().parent.parent)
    con = sqlite3.connect(env.meta_db_path)
    try:
        assert con.execute("SELECT count(*) FROM risk_policies").fetchone()[0] >= 1
    finally:
        con.close()
