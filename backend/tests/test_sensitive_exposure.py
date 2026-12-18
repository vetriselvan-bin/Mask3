"""Phase 4C.6.1.0 - the sensitive-exposure evidence layer.

Covers: the pure classifier (``classify_exposure``), the event metadata / severity it relies on, the collector's
strategy counters, the reader that hands the CLOSED classification (never the metadata) to the scoring layer, the
monitoring counter/warning for unknown evidence, and the proof that scoring semantics 1 did not change.

Everything is synthetic and disposable (a temporary schema-v6 metadata database); the real metadata database, the
banking databases, PostgreSQL and ``.env`` are never opened.
"""

from __future__ import annotations

import itertools
import json
import logging
import re
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event as sa_event

from app.core.security import CurrentUser
from app.services.risk import event_reader as reader_module
from app.services.risk.collector import QueryLifecycleFacts, RiskEventCollector
from app.services.risk.event_reader import RiskEventReader
from app.services.risk.events import (
    InvalidRiskEventError,
    RiskEventType,
    Severity,
    sanitize_metadata,
    severity_for,
    validate_draft,
)
from app.services.risk.exposure import (
    COUNT_KEYS,
    LEGACY_KEYS,
    STRATEGY_KEYS,
    SensitiveExposure,
    classify_exposure,
    exposes_data,
)
from app.services.risk.scoring import ScoredEvent, compute_assessment
from app.services.risk.scoring_policy import DEFAULT_RISK_POLICY, RiskSignal
from tests.policy_meta_helpers import insert, raw
from tests.qe_fixtures import CONN, factory, meta_engine, rules, settings, tagged  # noqa: F401  (fixtures)
from tests.test_audit_logs_api import ADMIN, ANALYST, RETIRED, SUPPORT, auth, client, env  # noqa: F401  (fixtures)
from tests.test_risk_assessment_api import get, stamp, uid

ALICE = CurrentUser(id=1, username="alice_admin", role="Admin")
EXEC = "0123456789abcdef"
SQL_SENTINEL = "SELECT secret_column FROM hidden_table"
PII_SENTINEL = "4111111111111111-jane.doe@example.com"


# ---------------------------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------------------------
def metadata(*, raw=0, full=0, partial=0, email=0, other=0, classes=("PII_HIGH",), legacy=False) -> dict:
    masked = full + partial + email + other
    m = {
        "sensitive_column_count": raw + masked, "raw_sensitive_column_count": raw,
        "masked_sensitive_column_count": masked, "sensitive_classes": sorted(classes),
    }
    if not legacy:
        m.update({
            "full_mask_sensitive_column_count": full, "partial_mask_sensitive_column_count": partial,
            "email_mask_sensitive_column_count": email, "other_mask_sensitive_column_count": other,
        })
    return m


def text(m: dict) -> str:
    return json.dumps(m, sort_keys=True, separators=(",", ":"))


def severity_of(m: dict) -> str:
    return "HIGH" if exposes_data(m) else "LOW"


def classify(m: dict) -> SensitiveExposure:
    return classify_exposure(text(m), severity_of(m))


# ---------------------------------------------------------------------------------------------------------------
# the classifier: the approved rules
# ---------------------------------------------------------------------------------------------------------------
def test_the_exposure_vocabulary_is_a_closed_enum():
    assert {e.value for e in SensitiveExposure} == {"RAW", "MASKED_ONLY", "UNKNOWN"}
    assert STRATEGY_KEYS.isdisjoint(LEGACY_KEYS)
    assert set(COUNT_KEYS) <= LEGACY_KEYS | STRATEGY_KEYS


@pytest.mark.parametrize("m", [
    metadata(full=1), metadata(full=3), metadata(full=2, classes=("PII_HIGH", "FINANCIAL_CONFIDENTIAL")),
], ids=["one-full-mask", "three-full-masks", "two-classes"])
def test_only_full_masks_are_masked_only(m):
    assert classify(m) is SensitiveExposure.MASKED_ONLY


@pytest.mark.parametrize("m,why", [
    (metadata(raw=1), "raw ALLOW output"),
    (metadata(partial=1), "PARTIAL_MASK still shows part of the value"),
    (metadata(email=1), "EMAIL_MASK still shows part of the value"),
    (metadata(other=1), "HASH_MASK / any other strategy is not proven to hide everything"),
    (metadata(raw=1, full=2), "mixed raw and fully masked"),
    (metadata(raw=1, partial=1, email=1, other=1, full=1), "every kind together"),
    (metadata(full=2, partial=1), "fully masked plus partially masked"),
    (metadata(full=1, email=1), "fully masked plus e-mail masked"),
    (metadata(raw=3), "several raw outputs (a derived ALLOW output is a raw output of the plan)"),
])
def test_anything_that_exposes_part_of_a_value_is_raw(m, why):
    assert classify(m) is SensitiveExposure.RAW, why


def test_a_mixed_result_is_raw_whatever_the_proportions():
    assert classify(metadata(raw=1, full=50)) is SensitiveExposure.RAW  # not diluted by masked decoys
    assert classify(metadata(raw=50, full=1)) is SensitiveExposure.RAW


def test_events_stored_before_the_strategy_counters_existed():
    assert classify(metadata(raw=1, legacy=True)) is SensitiveExposure.RAW  # a raw output is certain
    assert classify(metadata(raw=2, full=0, legacy=True)) is SensitiveExposure.RAW
    # masked only: nothing proves the mask was a FULL_MASK, so it is never assumed safe
    m = {"sensitive_column_count": 2, "raw_sensitive_column_count": 0, "masked_sensitive_column_count": 2,
         "sensitive_classes": ["PII_HIGH"]}
    assert classify_exposure(text(m), "LOW") is SensitiveExposure.UNKNOWN


# ---------------------------------------------------------------------------------------------------------------
# unknown / inconsistent evidence is UNKNOWN (never "safe", never an exception)
# ---------------------------------------------------------------------------------------------------------------
def tweak(m: dict, **changes) -> dict:
    out = dict(m)
    out.update(changes)
    return out


GOOD = metadata(full=1, partial=1)  # 2 sensitive columns, 2 masked, severity HIGH
BAD_METADATA = {
    "empty object": {},
    "missing a legacy key": {k: v for k, v in GOOD.items() if k != "sensitive_classes"},
    "missing a strategy key": {k: v for k, v in GOOD.items() if k != "other_mask_sensitive_column_count"},
    "only some strategy keys": {k: v for k, v in GOOD.items() if k not in STRATEGY_KEYS - {"full_mask_sensitive_column_count"}},
    "an unknown extra key": tweak(GOOD, sql=SQL_SENTINEL),
    "total does not add up": tweak(GOOD, sensitive_column_count=3),
    "strategy counters do not add up": tweak(GOOD, full_mask_sensitive_column_count=2),
    "negative count": tweak(GOOD, partial_mask_sensitive_column_count=-1, full_mask_sensitive_column_count=3),
    "zero sensitive columns": metadata(),
    "bool instead of count": tweak(GOOD, raw_sensitive_column_count=False),
    "float instead of count": tweak(GOOD, raw_sensitive_column_count=0.0),
    "numeric string": tweak(GOOD, raw_sensitive_column_count="0"),
    "null count": tweak(GOOD, raw_sensitive_column_count=None),
    "count above the limit": tweak(GOOD, sensitive_column_count=10_000_001, masked_sensitive_column_count=10_000_001,
                                   full_mask_sensitive_column_count=10_000_001, partial_mask_sensitive_column_count=0),
    "classes not a list": tweak(GOOD, sensitive_classes="PII_HIGH"),
    "classes empty": tweak(GOOD, sensitive_classes=[]),
    "classes duplicated": tweak(GOOD, sensitive_classes=["PII_HIGH", "PII_HIGH"]),
    "class outside the vocabulary": tweak(GOOD, sensitive_classes=["NON_SENSITIVE"]),
    "free text as a class": tweak(GOOD, sensitive_classes=[PII_SENTINEL]),
    "nested value": tweak(GOOD, sensitive_classes=[["PII_HIGH"]]),
}


@pytest.mark.parametrize("name", sorted(BAD_METADATA))
def test_malformed_or_inconsistent_metadata_is_unknown(name):
    m = BAD_METADATA[name]
    for severity in ("HIGH", "LOW"):
        assert classify_exposure(text(m), severity) is SensitiveExposure.UNKNOWN, (name, severity)


@pytest.mark.parametrize("payload", [
    None, 0, 1, True, b"{}", [], {}, "", " ", "{", "}", "[]", "null", "true", "1", '"x"', "[1,2]", "NaN",
    '{"a":NaN}', '{"sensitive_column_count":Infinity}', "{'a':1}", "\x00", "{" * 2000, "[" * 900, '{"a":' * 300,
    "x" * 5000, '{"sensitive_column_count":1}' + " " * 2000, PII_SENTINEL, SQL_SENTINEL,
])
def test_garbage_input_is_unknown_and_never_raises(payload):
    assert classify_exposure(payload, "HIGH") is SensitiveExposure.UNKNOWN
    assert classify_exposure(payload, None) is SensitiveExposure.UNKNOWN


@pytest.mark.parametrize("m,severity", [
    (metadata(full=1), "HIGH"),  # a full mask is never HIGH
    (metadata(raw=1), "LOW"),  # raw is never LOW
    (metadata(partial=1), "LOW"),  # a weaker mask is never LOW
    (metadata(email=1), "LOW"),
    (metadata(other=1), "LOW"),
    (metadata(raw=1), "MEDIUM"), (metadata(full=1), "INFO"), (metadata(full=1), "CRITICAL"),
    (metadata(raw=1), None), (metadata(full=1), None), (metadata(full=1), 1), (metadata(raw=1), True),
    (metadata(raw=1), "high"), (metadata(raw=1), ["HIGH"]),
])
def test_a_severity_that_disagrees_with_the_counters_is_unknown_not_trusted(m, severity):
    assert classify_exposure(text(m), severity) is SensitiveExposure.UNKNOWN


def test_severity_alone_never_decides_the_answer():
    # valid severity + counters that say nothing about strategies must not be promoted to MASKED_ONLY
    m = {"sensitive_column_count": 1, "raw_sensitive_column_count": 0, "masked_sensitive_column_count": 1,
         "sensitive_classes": ["PII_HIGH"]}
    assert classify_exposure(text(m), "LOW") is SensitiveExposure.UNKNOWN
    # ... and a HIGH severity with an empty / garbage body is not RAW evidence either
    assert classify_exposure("{}", "HIGH") is SensitiveExposure.UNKNOWN


def test_the_classifier_never_logs_never_returns_the_text_and_is_deterministic(caplog):
    caplog.set_level(logging.DEBUG)
    hostile = text({**GOOD, "sensitive_classes": [PII_SENTINEL], "sql": SQL_SENTINEL})
    results = {classify_exposure(hostile, "HIGH") for _ in range(5)}
    assert results == {SensitiveExposure.UNKNOWN}
    assert [r for r in caplog.records if r.name.startswith("maskx")] == []
    assert PII_SENTINEL not in caplog.text and SQL_SENTINEL not in caplog.text
    assert type(classify_exposure(hostile, "HIGH")) is SensitiveExposure


# ---------------------------------------------------------------------------------------------------------------
# the event metadata contract that the classifier relies on
# ---------------------------------------------------------------------------------------------------------------
GRID = list(itertools.product(range(3), repeat=5))  # raw, full, partial, email, other


@pytest.mark.parametrize("counts", [c for c in GRID if sum(c) >= 1])
def test_every_valid_event_the_writer_accepts_is_classified_by_its_counters(counts):
    r, f, p, e, o = counts
    m = metadata(raw=r, full=f, partial=p, email=e, other=o)
    stored = sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, m)  # the writer's own validation
    severity = severity_for(RiskEventType.SENSITIVE_DATA_ACCESS, json.loads(stored))
    expected = SensitiveExposure.RAW if (r or p or e or o) else SensitiveExposure.MASKED_ONLY
    assert classify_exposure(stored, severity.value) is expected
    assert severity is (Severity.HIGH if expected is SensitiveExposure.RAW else Severity.LOW)


def test_a_new_sensitive_event_must_carry_every_strategy_counter_and_they_must_add_up():
    good = metadata(full=1, partial=1)
    assert sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, good)
    for key in STRATEGY_KEYS:  # all mandatory for a NEW event
        with pytest.raises(InvalidRiskEventError):
            sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, {k: v for k, v in good.items() if k != key})
    with pytest.raises(InvalidRiskEventError):
        sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, tweak(good, full_mask_sensitive_column_count=2))
    with pytest.raises(InvalidRiskEventError):
        sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, tweak(good, partial_mask_sensitive_column_count=True))
    with pytest.raises(InvalidRiskEventError):
        sanitize_metadata(RiskEventType.SENSITIVE_DATA_ACCESS, {**good, "sql": SQL_SENTINEL})


def test_the_severity_of_a_sensitive_event_follows_the_exposure_rule():
    sev = lambda **k: severity_for(RiskEventType.SENSITIVE_DATA_ACCESS, metadata(**k))  # noqa: E731
    assert sev(full=2) is Severity.LOW
    assert sev(raw=1) is sev(partial=1) is sev(email=1) is sev(other=1) is Severity.HIGH
    # an event with only the Phase 4C.1 counters keeps its old rule
    assert severity_for(RiskEventType.SENSITIVE_DATA_ACCESS, {"raw_sensitive_column_count": 0}) is Severity.LOW
    assert severity_for(RiskEventType.SENSITIVE_DATA_ACCESS, {"raw_sensitive_column_count": 1}) is Severity.HIGH


# ---------------------------------------------------------------------------------------------------------------
# the collector turns plan facts into those counters (and never assumes a mask is a full mask)
# ---------------------------------------------------------------------------------------------------------------
class _NoWriter:
    def record_many(self, drafts):  # pragma: no cover - events_for is pure
        raise AssertionError("not used")


def facts(**kw) -> QueryLifecycleFacts:
    base = dict(actor=ALICE, connection_name=CONN, execution_id=EXEC, success=True, row_count=1, column_count=4)
    base.update(kw)
    return QueryLifecycleFacts(**base)


def sensitive_event(**kw):
    drafts = RiskEventCollector(_NoWriter(), 500).events_for(facts(**kw))
    (event,) = [d for d in drafts if d.event_type is RiskEventType.SENSITIVE_DATA_ACCESS]
    return event


def test_the_collector_records_the_strategy_of_every_masked_sensitive_output():
    e = sensitive_event(
        sensitive_count=5, sensitive_raw_count=1, sensitive_classes=("PII_HIGH",),
        sensitive_full_mask_count=1, sensitive_partial_mask_count=1, sensitive_email_mask_count=1,
    )
    assert e.metadata == metadata(raw=1, full=1, partial=1, email=1, other=1)
    assert e.severity is Severity.HIGH
    assert validate_draft(e)  # the writer's validation accepts it


def test_facts_without_a_strategy_breakdown_are_never_assumed_to_be_full_masks():
    e = sensitive_event(sensitive_count=2, sensitive_raw_count=0, sensitive_classes=("PII_HIGH",))
    assert e.metadata["other_mask_sensitive_column_count"] == 2 and e.metadata["full_mask_sensitive_column_count"] == 0
    assert classify_exposure(sanitize_metadata(e.event_type, e.metadata), e.severity.value) is SensitiveExposure.RAW


def test_a_fully_masked_result_is_recorded_as_a_low_severity_masked_only_event():
    e = sensitive_event(sensitive_count=2, sensitive_classes=("PII_HIGH",), sensitive_full_mask_count=2)
    assert e.metadata == metadata(full=2) and e.severity is Severity.LOW
    assert classify_exposure(sanitize_metadata(e.event_type, e.metadata), e.severity.value) is SensitiveExposure.MASKED_ONLY


def test_inconsistent_facts_are_refused_by_the_validation_not_rewritten():
    e = sensitive_event(sensitive_count=1, sensitive_raw_count=0, sensitive_classes=("PII_HIGH",),
                        sensitive_full_mask_count=2)  # more full masks than masked outputs
    with pytest.raises(InvalidRiskEventError):
        validate_draft(e)


# ---------------------------------------------------------------------------------------------------------------
# the reader: closed labels in, no metadata out
# ---------------------------------------------------------------------------------------------------------------
_n = [0]


def seed_event(env, user: str, kind: str, meta_text: str, severity: str, minutes_ago: float = 5) -> str:
    _n[0] += 1
    n = _n[0] + 50_000
    actor, execution, event_id = uid(env, user), f"{n:016x}", f"{n:032x}"
    with raw(env.meta_db_path) as c:
        insert(c, "query_audit_log", dict(
            execution_id=execution, actor_id=actor, actor_username=user, actor_role="Analyst", connection_name=CONN,
            outcome="success", duration_ms=1, row_count=3, column_count=2, masked_count=1, occurred_at=stamp(minutes_ago)))
        insert(c, "risk_events", dict(
            event_id=event_id, actor_id=actor, actor_username=user, actor_role="Analyst", connection_name=CONN,
            event_type=kind, severity=severity, execution_id=execution, event_metadata=meta_text,
            source="query_api", occurred_at=stamp(minutes_ago)))
        c.commit()
    return event_id


def read_all(factory):
    now = datetime.now(timezone.utc)
    with factory() as session:
        return RiskEventReader(session).read(now - timedelta(hours=1), now + timedelta(minutes=1))


@pytest.fixture(autouse=True)
def _reset_counter(monkeypatch):
    RiskEventReader.reset_unknown_evidence_count()
    monkeypatch.setattr(reader_module, "_UNKNOWN_LOG_INTERVAL_SECONDS", 0.0)
    yield
    RiskEventReader.reset_unknown_evidence_count()


def test_the_reader_labels_each_sensitive_event_and_leaves_other_events_unlabelled(env, factory):
    cases = {
        "raw": (metadata(raw=1, full=1), "HIGH", SensitiveExposure.RAW),
        "full": (metadata(full=2), "LOW", SensitiveExposure.MASKED_ONLY),
        "partial": (metadata(partial=1), "HIGH", SensitiveExposure.RAW),
        "email": (metadata(email=1), "HIGH", SensitiveExposure.RAW),
        "other": (metadata(other=1), "HIGH", SensitiveExposure.RAW),
        "legacy-raw": (metadata(raw=1, legacy=True), "HIGH", SensitiveExposure.RAW),
        "legacy-masked": (metadata(full=1, legacy=True), "LOW", SensitiveExposure.UNKNOWN),
    }
    ids = {name: seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", text(m), sev) for name, (m, sev, _) in cases.items()}
    # an event that is not a sensitive access never has evidence read, whatever its metadata says
    seed_event(env, ANALYST, "BULK_DATA_REQUEST", '{"row_count":9,"threshold":3}', "MEDIUM")
    seed_event(env, ANALYST, "QUERY_DENIED", text({"password": PII_SENTINEL}), "MEDIUM")
    by_id = {e.event_id: e for e in read_all(factory)}
    for name, (_, _, expected) in cases.items():
        assert by_id[ids[name]].exposure is expected, name
    assert [e.exposure for e in by_id.values() if e.event_type != "SENSITIVE_DATA_ACCESS"] == [None, None]


def test_unknown_evidence_never_hides_a_separate_valid_raw_event(env, factory):
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", "{}", "MEDIUM")  # garbage
    raw_id = seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", text(metadata(raw=1)), "HIGH")
    exposures = {e.event_id: e.exposure for e in read_all(factory)}
    assert exposures[raw_id] is SensitiveExposure.RAW
    assert sorted(v.value for v in exposures.values()) == ["RAW", "UNKNOWN"]


def test_unknown_evidence_is_counted_and_warned_about_without_any_detail(env, factory, caplog):
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", text({"sql": SQL_SENTINEL, "x": PII_SENTINEL}), "HIGH")
    # (the database's own CHECK already refuses text that is not a JSON object, so the evidence is valid JSON here)
    seed_event(env, SUPPORT, "SENSITIVE_DATA_ACCESS", text({"note": "not evidence " + PII_SENTINEL}), "LOW")
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", text(metadata(raw=1)), "HIGH")  # valid: not counted
    caplog.set_level(logging.DEBUG)
    assert RiskEventReader.unknown_evidence_count() == 0
    read_all(factory)
    assert RiskEventReader.unknown_evidence_count() == 2
    read_all(factory)
    assert RiskEventReader.unknown_evidence_count() == 4  # per event read, so a persistent problem stays visible
    warnings = [r for r in caplog.records if "EVIDENCE UNKNOWN" in r.getMessage()]
    assert warnings and all(r.levelno == logging.WARNING for r in warnings)
    assert "events=2" in warnings[0].getMessage()
    assert SQL_SENTINEL not in caplog.text and PII_SENTINEL not in caplog.text and "sql" not in warnings[0].getMessage()


def test_the_unknown_evidence_warning_is_rate_limited_but_the_counter_is_not(env, factory, caplog, monkeypatch):
    monkeypatch.setattr(reader_module, "_UNKNOWN_LOG_INTERVAL_SECONDS", 3600.0)
    RiskEventReader.reset_unknown_evidence_count()
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", "{}", "LOW")
    caplog.set_level(logging.WARNING)
    for _ in range(3):
        read_all(factory)
    assert RiskEventReader.unknown_evidence_count() == 3
    assert len([r for r in caplog.records if "EVIDENCE UNKNOWN" in r.getMessage()]) == 1


def test_the_metadata_is_selected_only_for_sensitive_events_by_the_database_itself(env, factory):
    seed_event(env, ANALYST, "QUERY_DENIED", text({"password": PII_SENTINEL}), "MEDIUM")
    statements: list[str] = []
    now = datetime.now(timezone.utc)
    with factory() as session:
        engine = session.get_bind()

        def capture(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement)

        sa_event.listen(engine, "before_cursor_execute", capture)
        try:
            RiskEventReader(session).read(now - timedelta(hours=1), now + timedelta(minutes=1))
        finally:
            sa_event.remove(engine, "before_cursor_execute", capture)
    (select_stmt,) = [s for s in statements if "risk_events" in s]
    assert select_stmt.lstrip().upper().startswith("SELECT") and "INSERT" not in select_stmt.upper()
    assert select_stmt.count("risk_events.event_metadata") == 1 and select_stmt.count("risk_events.severity") == 1
    assert re.search(r"CASE WHEN \(?risk_events\.event_type = \?\)? THEN risk_events\.event_metadata", select_stmt), select_stmt
    assert re.search(r"CASE WHEN \(?risk_events\.event_type = \?\)? THEN risk_events\.severity", select_stmt), select_stmt


def test_scored_events_never_carry_or_print_metadata(env, factory):
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", text({**GOOD, "sql": SQL_SENTINEL}), "HIGH")
    seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", text(metadata(raw=1)), "HIGH")
    for e in read_all(factory):
        assert set(e.__dataclass_fields__) == {
            "event_id", "event_type", "occurred_at", "execution_id", "actor_id", "actor_username", "exposure"}
        assert e.exposure is None or type(e.exposure) is SensitiveExposure
        shown = repr(e) + str(e)
        assert shown == "ScoredEvent(type=SENSITIVE_DATA_ACCESS)" * 2
        assert SQL_SENTINEL not in shown and "exposure" not in shown.lower() and "RAW" not in shown


# ---------------------------------------------------------------------------------------------------------------
# scoring semantics 1 is untouched in this subphase
# ---------------------------------------------------------------------------------------------------------------
def sensitive_scored(exposure, minutes_ago=5.0):
    now = datetime.now(timezone.utc)
    return ScoredEvent("a" * 32, "SENSITIVE_DATA_ACCESS", now - timedelta(minutes=minutes_ago), EXEC, 7, "x", exposure)


@pytest.mark.parametrize("exposure", [None, SensitiveExposure.RAW, SensitiveExposure.MASKED_ONLY, SensitiveExposure.UNKNOWN])
def test_the_scoring_engine_ignores_the_exposure_label_for_now(exposure):
    now = datetime.now(timezone.utc)
    result = compute_assessment(7, "x", [sensitive_scored(exposure)], DEFAULT_RISK_POLICY, now)
    baseline = compute_assessment(7, "x", [sensitive_scored(None)], DEFAULT_RISK_POLICY, now)
    # a sensitive event still scores its full weight under the (legacy) semantics, whatever its exposure
    assert result.score == baseline.score == DEFAULT_RISK_POLICY.weight(RiskSignal.SENSITIVE_DATA_ACCESS)
    assert [s.status for s in result.signals] == [s.status for s in baseline.signals]
    assert [s.reason for s in result.signals] == [s.reason for s in baseline.signals]


def test_assessment_endpoints_score_every_exposure_alike_and_never_expose_the_evidence(client, env):
    for i, (m, sev) in enumerate((
        (metadata(full=1), "LOW"), (metadata(raw=1), "HIGH"), ({"sql": SQL_SENTINEL, "p": PII_SENTINEL}, "HIGH"),
    )):
        seed_event(env, ANALYST, "SENSITIVE_DATA_ACCESS", text(m), sev, 5 + i)
    me = get(client, env, "/me", user=ANALYST)
    detail = get(client, env, f"/users/{uid(env, ANALYST)}", user=ADMIN)
    listing = get(client, env, "/users", user=ADMIN)
    for r in (me, detail, listing):
        assert r.status_code == 200
        body = r.text
        for needle in (SQL_SENTINEL, PII_SENTINEL, "exposure", "evidence", "MASKED_ONLY", "sensitive_column_count",
                       "raw_sensitive", "full_mask", "event_metadata"):
            assert needle not in body, needle
    assert me.json()["triggered_signals"] == ["SENSITIVE_DATA_ACCESS"]
    # three sensitive events of three different exposures still make ONE binary signal at its full legacy weight
    weight = DEFAULT_RISK_POLICY.weight(RiskSignal.SENSITIVE_DATA_ACCESS)  # the seeded risk-policy-v1
    assert me.json()["risk_score"] == detail.json()["risk_score"] == weight
