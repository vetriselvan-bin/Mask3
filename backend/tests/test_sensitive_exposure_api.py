"""Phase 4C.6.1.0 - which exposure a REAL query produces: real parser, planner, policy, masking and event collection.

The same synthetic fixtures as the 4C.1 API tests (a tiny SQLite "banking" file, a disposable metadata database, the
policies in ``qe_fixtures.rules``: Analyst EMAIL=EMAIL_MASK, PERSON_NAME=FULL_MASK, AADHAAR=DENY; Support
PERSON_NAME=ALLOW, EMAIL=HASH_MASK, AADHAAR=PARTIAL_MASK). The classification is read back from the STORED event
exactly as the scoring reader would see it.
"""

from __future__ import annotations

import json

from app.services.risk.exposure import SensitiveExposure, classify_exposure
from tests.test_risk_events_api import (  # noqa: F401  (fixtures and helpers)
    ADMIN,
    ANALYST,
    SUPPORT,
    app_client,
    by_type,
    client,
    env,
    factory,
    meta,
    meta_engine,
    risk_rows,
    rules,
    run,
    settings,
    tagged,
    target_engine,
)


def exposure_of_query(client, env, sql: str, user: str):
    """(HTTP status, strategy counters, exposure) of the SENSITIVE_DATA_ACCESS event the query produced (or None)."""
    before = len(by_type(env).get("SENSITIVE_DATA_ACCESS", []))
    r = run(client, env, sql, user=user)
    assert r.status_code == 200, r.text
    events = by_type(env).get("SENSITIVE_DATA_ACCESS", [])
    if len(events) == before:
        return None
    assert len(events) == before + 1  # exactly one event per execution
    event = events[-1]
    counters = {
        k: v for k, v in meta(event).items() if k.endswith("_count") and k != "sensitive_column_count"
    }
    return counters, classify_exposure(event["event_metadata"], event["severity"])


def test_a_full_mask_is_masked_only(client, env):
    counters, exposure = exposure_of_query(client, env, "SELECT full_name FROM customers", ANALYST)
    assert counters["full_mask_sensitive_column_count"] == 1 and counters["masked_sensitive_column_count"] == 1
    assert exposure is SensitiveExposure.MASKED_ONLY


def test_a_derived_output_over_a_masked_column_is_a_full_mask_and_masked_only(client, env):
    # the planner escalates a derived output over a masked source to FULL_MASK, whatever the source's own strategy was
    counters, exposure = exposure_of_query(client, env, "SELECT upper(email) AS shout FROM customers", ANALYST)
    assert counters["full_mask_sensitive_column_count"] == 1 and counters["email_mask_sensitive_column_count"] == 0
    assert exposure is SensitiveExposure.MASKED_ONLY


def test_an_email_mask_is_raw_exposure(client, env):
    counters, exposure = exposure_of_query(client, env, "SELECT email FROM customers", ANALYST)
    assert counters["email_mask_sensitive_column_count"] == 1 and counters["full_mask_sensitive_column_count"] == 0
    assert exposure is SensitiveExposure.RAW


def test_a_partial_mask_is_raw_exposure(client, env):
    counters, exposure = exposure_of_query(client, env, "SELECT aadhaar_no FROM customers", SUPPORT)
    assert counters["partial_mask_sensitive_column_count"] == 1
    assert exposure is SensitiveExposure.RAW


def test_a_hash_mask_is_not_proven_to_hide_everything_and_counts_as_raw(client, env):
    counters, exposure = exposure_of_query(client, env, "SELECT email FROM customers", SUPPORT)
    assert counters["other_mask_sensitive_column_count"] == 1 and counters["full_mask_sensitive_column_count"] == 0
    assert exposure is SensitiveExposure.RAW


def test_a_raw_allow_output_is_raw_exposure(client, env):
    counters, exposure = exposure_of_query(client, env, "SELECT full_name FROM customers", SUPPORT)
    assert counters["raw_sensitive_column_count"] == 1 and counters["masked_sensitive_column_count"] == 0
    assert exposure is SensitiveExposure.RAW


def test_a_derived_allow_output_over_a_sensitive_column_is_raw_exposure(client, env):
    counters, exposure = exposure_of_query(client, env, "SELECT upper(full_name) AS shout FROM customers", SUPPORT)
    assert counters["raw_sensitive_column_count"] == 1
    assert exposure is SensitiveExposure.RAW


def test_mixed_raw_and_fully_masked_output_is_raw_exposure(client, env):
    counters, exposure = exposure_of_query(client, env, "SELECT full_name, aadhaar_no FROM customers", SUPPORT)
    assert counters["raw_sensitive_column_count"] == 1 and counters["partial_mask_sensitive_column_count"] == 1
    assert exposure is SensitiveExposure.RAW
    counters, exposure = exposure_of_query(client, env, "SELECT full_name, email FROM customers", ANALYST)
    assert counters["full_mask_sensitive_column_count"] == 1 and counters["email_mask_sensitive_column_count"] == 1
    assert exposure is SensitiveExposure.RAW  # one fully masked column does not make the e-mail column safe


def test_a_sensitive_column_used_only_in_a_filter_creates_no_exposure_event(client, env):
    assert exposure_of_query(
        client, env, "SELECT customer_id FROM customers WHERE full_name = 'Nobody Atall'", SUPPORT
    ) is None  # Support may filter on PERSON_NAME (ALLOW); nothing sensitive is returned, so no event
    assert "SENSITIVE_DATA_ACCESS" not in by_type(env)


def test_the_stored_events_never_contain_values_only_counters_and_class_codes(client, env):
    run(client, env, "SELECT full_name, email, aadhaar_no FROM customers", user=SUPPORT)
    run(client, env, "SELECT full_name, email FROM customers", user=ANALYST)
    for row in risk_rows(env):
        if row["event_type"] != "SENSITIVE_DATA_ACCESS":
            continue
        parsed = json.loads(row["event_metadata"])
        assert all(type(v) is int or v == ["PII_HIGH"] for v in parsed.values()), parsed
        assert len(row["event_metadata"]) <= 1024
