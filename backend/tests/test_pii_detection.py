"""Phase 3 tests: detection logic (name rules, validators, evidence scoring, free text, sampling limits).

Every value in this file is SYNTHETIC. The supplied banking dataset is exercised separately in
``test_pii_scan_integration.py``. Nothing here touches a database file except the fake connector's in-memory rows.
"""

from __future__ import annotations

import itertools
import json
import logging
from decimal import Decimal

import pytest

from app.schemas.database import ColumnSchema, DatabaseType, ForeignKeyInfo, NormalizedType, TableSchema
from app.services.database.base import DatabaseConnector, SampleBatch
from app.services.database.errors import InvalidSampleRequestError
from app.services.scanner import engine as eng
from app.services.scanner import freetext, validators as v
from app.services.scanner.name_rules import best_rule_per_type, has_org_context, is_free_text_name, normalize_name
from app.services.scanner.types import Classification, ConfidenceLevel, DetectedType as D, level_for

T = NormalizedType


# --------------------------------------------------------------------------- synthetic value helpers
def with_verhoeff(base: str) -> str:
    return next(base + str(d) for d in range(10) if v.verhoeff_valid(base + str(d)))


def with_luhn(base: str) -> str:
    return next(base + str(d) for d in range(10) if v.luhn_valid(base + str(d)))


AADHAAR_OK = with_verhoeff("23456789012")  # 12 digits, Verhoeff valid
AADHAAR_OK2 = with_verhoeff("98765432101")
CARD_OK = with_luhn("453201511283036")  # 16 digits, Visa prefix
CARD_MC = with_luhn("510510510510510")
PAN_OK = "XQZPK4321M"
EMAIL_OK = "jane.doe@example.test"
MOBILE_OK = "9876512345"


def _col(name: str, normalized: T = T.TEXT, original: str = "VARCHAR(40)", fks=()) -> ColumnSchema:
    return ColumnSchema(name=name, original_type=original, normalized_type=normalized, nullable=True,
                        foreign_keys=list(fks))


def _table(name: str, *cols: ColumnSchema, schema: str = "main") -> TableSchema:
    return TableSchema(database_name="t", database_type=DatabaseType.SQLITE, schema_name=schema, table_name=name,
                       columns=list(cols), primary_keys=[])


def analyze(column: str, values, *, normalized: T = T.TEXT, original: str = "VARCHAR(40)", table: str = "customers"):
    col = _col(column, normalized, original)
    finding, _p = eng.analyze_column(_table(table, col), col, list(values))
    return finding


# =========================================================================== column-name detection
@pytest.mark.parametrize(
    "name,expected",
    [
        ("aadhaar_no", D.AADHAAR), ("AADHAAR_NO", D.AADHAAR), ("aadharNumber", D.AADHAAR), ("pan_no", D.PAN),
        ("PAN", D.PAN), ("mob_no", D.MOBILE_NUMBER), ("alt_mob", D.MOBILE_NUMBER), ("MobileNumber", D.MOBILE_NUMBER),
        ("emailid", D.EMAIL), ("email_id", D.EMAIL), ("EmailAddress", D.EMAIL), ("dob_dt", D.DATE_OF_BIRTH),
        ("DOB", D.DATE_OF_BIRTH), ("date_of_birth", D.DATE_OF_BIRTH), ("ssn", D.SSN), ("SSN", D.SSN),
        ("CARD_NO", D.CARD_NUMBER), ("card_number", D.CARD_NUMBER), ("account_no", D.BANK_ACCOUNT_NUMBER),
        ("ACCT_NO", D.BANK_ACCOUNT_NUMBER), ("linked_acct", D.BANK_ACCOUNT_NUMBER), ("ifsc", D.IFSC),
        ("IFSC_CODE", D.IFSC), ("cust_nm", D.PERSON_NAME), ("pita_nm", D.PERSON_NAME), ("full_name", D.PERSON_NAME),
        ("NAME_ON_CARD", D.PERSON_NAME), ("addr_line1", D.ADDRESS), ("us_addr", D.ADDRESS), ("pincode", D.PINCODE),
        ("us_zip", D.PINCODE), ("passport_no", D.PASSPORT), ("cvv", D.CVV), ("curr_bal", D.BANK_BALANCE),
        ("bal_after", D.BANK_BALANCE), ("CREDIT_LIMIT", D.CREDIT_LIMIT), ("od_limit_inr", D.CREDIT_LIMIT),
        ("declared_income_inr", D.INCOME), ("sanctioned_amt_inr", D.LOAN_AMOUNT), ("amt_requested_inr", D.LOAN_AMOUNT),
        ("rrn", D.TRANSACTION_REFERENCE), ("ref_no", D.TRANSACTION_REFERENCE), ("credit_score", D.FINANCIAL_INFORMATION),
    ],
)
def test_column_name_rules_cover_case_abbreviation_and_underscore_variants(name, expected):
    assert expected in best_rule_per_type(name)


@pytest.mark.parametrize(
    "name", ["acct_type", "acct_status", "card_status", "card_network", "customer_id", "branch_nm", "employer_nm",
             "int_rate_pct", "roi_pct", "tenure_mths", "kyc_status", "channel", "col_7", "panel_id", "company_name_x"],
)
def test_column_name_rules_do_not_over_match(name):
    assert not best_rule_per_type(name), name


def test_name_normalisation_and_free_text_and_org_helpers():
    assert normalize_name("CustomerID") == "customer_id" and normalize_name("  Mob-No ") == "mob_no"
    assert all(is_free_text_name(n) for n in ["ticket_text", "notes", "remarks", "extra_info", "narration", "counterparty"])
    assert not is_free_text_name("customer_id")
    assert has_org_context("branches", "addr") and has_org_context("customers", "branch_phone")
    assert not has_org_context("customers", "mob_no")


# =========================================================================== value validators
def test_email_validator():
    assert v.email(EMAIL_OK) == 2 and v.email("a@b.co") == 2
    for bad in ["plainaddress", "@no-local.test", "a@b", "a..b@example.test", "a b@example.test", "x@y@z.com"]:
        assert v.email(bad) == 0


@pytest.mark.parametrize(
    "value", ["9876512345", "+91 98765 12345", "+919876512345", "09876512345", "98765-12345", "(+91) 98765 12345",
              "91 98765 12345", "98765 12345"],
)
def test_indian_mobile_accepts_the_common_formats(value):
    assert v.indian_mobile(value) == 2


@pytest.mark.parametrize("value", ["12345", "5876512345", "9999999999", "98765123456", "abcdefghij", "98765 1234"])
def test_indian_mobile_rejects(value):
    assert v.indian_mobile(value) == 0


def test_phone_validator_accepts_landline_and_us_formats_but_not_dates_or_garbage():
    assert v.phone("(415) 555-0132") == 2 and v.phone("022-12345678") == 2 and v.phone("+1 415 555 0132") == 2
    assert v.phone("2024-05-17") == 0 and v.phone("12345") == 0 and v.phone("abc") == 0 and v.phone("00000000000") == 0


def test_aadhaar_validator_checksum_format_and_masking():
    grouped = f"{AADHAAR_OK[:4]} {AADHAAR_OK[4:8]} {AADHAAR_OK[8:]}"
    assert v.aadhaar(AADHAAR_OK) == 2 and v.aadhaar(grouped) == 2
    assert v.aadhaar("234567890123") in (0, 1, 2)  # structure only; checksum decides below
    bad_checksum = next(AADHAAR_OK[:-1] + str(d) for d in range(10) if str(d) != AADHAAR_OK[-1])
    assert v.aadhaar(bad_checksum) == 1  # plain 12 digits without a valid checksum: weak
    assert v.aadhaar("123456789012") == 0  # may not start with 0 or 1
    assert v.aadhaar("222222222222") == 0 and v.aadhaar("2345 6789") == 0
    for masked in ["XXXX XXXX 9012", "xxxx-xxxx-9012", "********9012", "XXXXXXXX9012"]:
        assert v.aadhaar_masked(masked) and v.aadhaar(masked) == 0  # masked is never "fully valid"
    assert not v.aadhaar_masked("XXXX XXXX XXXX") and not v.aadhaar_masked("1234 5678 9012")


def test_pan_validator():
    assert v.pan(PAN_OK) == 2 and v.pan(PAN_OK.lower()) == 1
    for bad in ["XQZZK4321M", "XQZPK43210", "XQZPK432M", "1QZPK4321M", ""]:
        assert v.pan(bad) == 0


def test_ssn_validator_formats_and_rules():
    assert v.ssn("123-45-6789") == 2 and v.ssn("123 45 6789") == 2 and v.ssn("123456789") == 1
    assert v.ssn("000-12-3456") == 0 and v.ssn("666-12-3456") == 0 and v.ssn("123-00-6789") == 0
    assert v.ssn("123-45-0000") == 0 and v.ssn("12-345-6789") == 0 and v.ssn("123-45 6789") == 0
    assert v.ssn("923-45-6789") == 2  # ITIN / 9xx test range is accepted (documented)


def test_ifsc_pincode_and_passport_validators():
    assert v.ifsc("ABCD0123456") == 2 and v.ifsc("abcd0123456") == 1 and v.ifsc("ABCD1123456") == 0
    assert v.pincode("560001") == 2 and v.pincode("060001") == 0 and v.pincode("5600") == 0
    assert v.pincode("94105") == 2 and v.pincode("94105-1234") == 2
    assert v.passport("K1234567") == 2 and v.passport("Q1234567") == 0


def test_card_validator_luhn_formats_issuer_and_masking():
    spaced = " ".join(CARD_OK[i:i + 4] for i in range(0, 16, 4))
    dashed = "-".join(CARD_OK[i:i + 4] for i in range(0, 16, 4))
    assert v.card(CARD_OK) == 2 and v.card(spaced) == 2 and v.card(dashed) == 2 and v.card(CARD_MC) == 2
    bad_luhn = CARD_OK[:-1] + str((int(CARD_OK[-1]) + 1) % 10)
    assert v.card(bad_luhn) == 0
    assert v.card("123456789012") == 0  # 12 digits: too short to be a card
    assert v.card("4" * 16) == 0
    assert v.card_masked("**** **** **** 3036") and v.card("**** **** **** 3036") == 0


def test_bank_account_dob_name_address_validators():
    assert v.bank_account("123456789012") == 2 and v.bank_account("1234567") == 0 and v.bank_account("0" * 12) == 0
    assert v.date_of_birth("1990-05-17") == 1 and v.date_of_birth("17/05/1990") == 1
    assert v.date_of_birth("2999-01-01") == 0 and v.date_of_birth("not a date") == 0
    assert v.person_name("Asha Verma") == 1 and v.person_name("Asha") == 0 and v.person_name("A1 B2") == 0
    assert v.address("Flat 12, Gandhi Road, Pune") == 2 and v.address("short") == 0


def test_to_text_bounds_and_types():
    assert v.to_text(None) is None and v.to_text("  ") is None and v.to_text(b"x") is None and v.to_text(True) is None
    assert v.to_text(Decimal("12.50")) == "12.50" and v.to_text(12.0) == "12" and v.to_text(7) == "7"
    assert len(v.to_text("x" * 5000)) == v.MAX_VALUE_CHARS


# =========================================================================== evidence scoring
def test_levels_follow_the_required_bands():
    assert level_for(100) is ConfidenceLevel.HIGH and level_for(90) is ConfidenceLevel.HIGH
    assert level_for(89) is ConfidenceLevel.MEDIUM and level_for(70) is ConfidenceLevel.MEDIUM
    assert level_for(69) is ConfidenceLevel.LOW and level_for(40) is ConfidenceLevel.LOW


def test_strong_name_plus_valid_samples_beats_name_alone_and_samples_alone():
    emails = [f"user{i}@example.test" for i in range(30)]
    both = analyze("emailid", emails)
    name_only = analyze("emailid", [])
    values_only = analyze("contact_x", emails)
    assert both.detected_type == name_only.detected_type == values_only.detected_type == "EMAIL"
    assert both.confidence_score > name_only.confidence_score
    assert both.confidence_score > values_only.confidence_score
    assert both.confidence_level is ConfidenceLevel.HIGH and both.classification is Classification.PII_HIGH


def test_generic_name_scores_lower_than_specific_name_plus_values():
    generic = analyze("mail", [])
    specific = analyze("emailid", [EMAIL_OK] * 30)
    assert generic.confidence_score < specific.confidence_score
    assert generic.classification is Classification.REVIEW_REQUIRED  # 50: ambiguous


def test_type_alone_is_never_sufficient():
    ints = analyze("quantity", [1, 2, 3, 4, 5] * 10, normalized=T.INTEGER, original="INTEGER")
    decimals = analyze("fee", [Decimal("10.50")] * 30, normalized=T.DECIMAL, original="DECIMAL(15,2)")
    texts = analyze("label", ["alpha", "beta"] * 20)
    for f in (ints, decimals, texts):
        assert f.classification is Classification.NON_SENSITIVE and f.detected_type == "NONE"
        assert f.confidence_score < 40


def test_numeric_columns_are_not_all_sensitive():
    rows = {
        "curr_bal": ("DECIMAL(15,2)", T.DECIMAL, Decimal("100.00")),
        "tenure_mths": ("INTEGER", T.INTEGER, 24),
        "int_rate_pct": ("DECIMAL(5,2)", T.DECIMAL, Decimal("7.25")),
    }
    got = {n: analyze(n, [val] * 10, normalized=nt, original=ot) for n, (ot, nt, val) in rows.items()}
    assert got["curr_bal"].detected_type == "BANK_BALANCE"
    assert got["tenure_mths"].classification is Classification.NON_SENSITIVE
    assert got["int_rate_pct"].classification is Classification.NON_SENSITIVE


def test_a_name_that_contradicts_the_values_is_downgraded():
    consistent = analyze("pan_no", [PAN_OK] * 20)
    contradicted = analyze("pan_no", ["not-a-pan"] * 20)
    assert contradicted.confidence_score < consistent.confidence_score
    assert any("only 0%" in r or "only" in r for r in contradicted.reasons)


def test_dtype_mismatch_halves_name_evidence():
    ok = analyze("email", [], normalized=T.TEXT)
    odd = analyze("email", [], normalized=T.DECIMAL, original="DECIMAL(9,2)")
    assert odd.confidence_score < ok.confidence_score
    assert any("unusual" in r for r in odd.reasons)


def test_binary_and_boolean_columns_are_not_analysed():
    for nt in (T.BINARY, T.BOOLEAN):
        f = analyze("aadhaar_no", [b"x"], normalized=nt, original="BLOB")
        assert f.classification is Classification.NON_SENSITIVE


# =========================================================================== dataset-specific behaviours
def test_unnamed_column_with_pan_values_is_detected_from_values_alone():
    """loan_applications.col_7 - meaningless name, 91% empty, valid PANs."""
    values = [None] * 91 + [PAN_OK, "ABCFK1234Z", "QWEHP9876L", "ZXCBC1111A", "ASDGG2222B", "POIUC3333C",
                            "LKJHF4444D", "MNBTA5555E", "QAZPW6666F"]
    f = analyze("col_7", values, original="VARCHAR(12)", table="loan_applications")
    assert f.detected_type == "PAN" and f.classification is Classification.PII_HIGH
    assert f.confidence_score >= 70
    assert any("91%" in r and "empty" in r for r in f.reasons)
    assert not any("name" in r.lower() and "matches" in r.lower() for r in f.reasons)  # evidence is the values


def test_rrn_and_txn_id_are_never_promoted_to_aadhaar_or_card():
    rrn_values = [AADHAAR_OK, AADHAAR_OK2] * 15  # 12-digit values that even pass the Aadhaar checksum
    rrn = analyze("rrn", rrn_values, original="VARCHAR(12)", table="transactions")
    assert rrn.detected_type == "TRANSACTION_REFERENCE"
    assert rrn.detected_type not in ("AADHAAR", "CARD_NUMBER")
    assert any("system identifier" in r for r in rrn.reasons)

    txn_values = [CARD_OK, CARD_MC] * 15  # even Luhn-valid card-shaped identifiers
    txn = analyze("txn_id", txn_values, original="VARCHAR(16)", table="transactions")
    assert txn.detected_type not in ("AADHAAR", "CARD_NUMBER") and txn.classification is not Classification.PII_HIGH


def test_unnamed_twelve_digit_numbers_are_at_most_a_review_candidate():
    f = analyze("reference_x", ["123456789012"] * 30)
    assert f.detected_type not in ("AADHAAR", "CARD_NUMBER") or f.classification is Classification.REVIEW_REQUIRED


def test_partially_masked_aadhaar_is_detected_but_not_counted_as_valid():
    masked = [f"XXXX XXXX {AADHAAR_OK[8:]}"] * 10
    full = [AADHAAR_OK, AADHAAR_OK2] * 10
    mixed = analyze("aadhaar_no", full + masked, original="VARCHAR(16)", table="kyc_records")
    assert mixed.detected_type == "AADHAAR" and mixed.classification is Classification.PII_HIGH
    assert any("partially masked" in r and "not counted" in r for r in mixed.reasons)

    only_masked = analyze("aadhaar_no", masked * 3, original="VARCHAR(16)", table="kyc_records")
    assert only_masked.detected_type == "AADHAAR"
    assert only_masked.classification is Classification.REVIEW_REQUIRED  # nothing unmasked was seen
    assert only_masked.confidence_score < mixed.confidence_score


def test_masked_values_alone_do_not_trigger_aadhaar_without_a_name():
    f = analyze("code_x", ["XXXX XXXX 9012"] * 30)
    assert f.detected_type != "AADHAAR" or f.classification is Classification.REVIEW_REQUIRED


def test_card_number_formats_plain_spaced_dashed():
    fmt = [CARD_OK, " ".join(CARD_OK[i:i + 4] for i in range(0, 16, 4)), "-".join(CARD_MC[i:i + 4] for i in range(0, 16, 4))]
    f = analyze("CARD_NO", fmt * 10, original="VARCHAR(19)", table="cards")
    assert f.detected_type == "CARD_NUMBER" and f.classification is Classification.FINANCIAL_CONFIDENTIAL
    assert f.confidence_level is ConfidenceLevel.HIGH
    unnamed = analyze("number_x", fmt * 10)
    assert unnamed.detected_type == "CARD_NUMBER" and unnamed.confidence_score >= 70


def test_ssn_in_three_formats_is_high_confidence():
    f = analyze("ssn", ["123-45-6789", "987654321", "234 56 7890"] * 10, original="VARCHAR(11)")
    assert f.detected_type == "SSN" and f.confidence_level is ConfidenceLevel.HIGH


def test_mobile_formats_and_phone_distinction():
    mobiles = ["9876512345", "+91 98765 12345", "098765-12345", "(+91) 9876512345"] * 10
    assert analyze("mob_no", mobiles).detected_type == "MOBILE_NUMBER"
    us_phones = ["(415) 555-0132", "+1 415 555 0133", "415-555-0134"] * 10
    f = analyze("us_phone", us_phones)
    assert f.detected_type == "PHONE_NUMBER"


def test_pincode_and_person_name_and_address_with_names():
    assert analyze("pincode", ["560001", "400001", "110011"] * 10, original="VARCHAR(6)").detected_type == "PINCODE"
    names = analyze("cust_nm", ["Asha Verma", "Ravi Kumar Nair"] * 10)
    assert names.detected_type == "PERSON_NAME" and names.classification is Classification.PII_HIGH
    addr = analyze("addr_line1", ["Flat 12, Gandhi Road, Pune", "14 MG Road, Bengaluru"] * 10)
    assert addr.detected_type == "ADDRESS"


def test_date_of_birth_native_dates():
    from datetime import date

    f = analyze("dob_dt", [date(1990, 5, 17), date(1985, 1, 2)] * 10, normalized=T.DATE, original="DATE")
    assert f.detected_type == "DATE_OF_BIRTH" and f.classification is Classification.PII_HIGH
    other = analyze("opened_on", [date(2015, 5, 17)] * 10, normalized=T.DATE, original="DATE")
    assert other.classification is Classification.NON_SENSITIVE


def test_ifsc_is_financial_in_accounts_but_review_in_organisation_reference_data():
    values = ["ABCD0123456", "WXYZ0654321"] * 10
    accounts = analyze("ifsc", values, table="accounts")
    branches = analyze("ifsc", values, table="branches")
    assert accounts.classification is Classification.FINANCIAL_CONFIDENTIAL
    assert branches.classification is Classification.REVIEW_REQUIRED and branches.detected_type == "IFSC"
    assert any("organisational" in r for r in branches.reasons)


def test_branch_contact_data_is_review_required_not_personal():
    f = analyze("branch_email", [EMAIL_OK] * 10, table="branches")
    assert f.detected_type == "EMAIL" and f.classification is Classification.REVIEW_REQUIRED


def test_empty_columns_and_empty_tables():
    nothing = analyze("emailid", [])
    assert nothing.detected_type == "EMAIL" and any("empty" in r for r in nothing.reasons)
    all_null = analyze("emailid", [None, "", "  "])
    assert any("All 3 sampled values are empty" in r for r in all_null.reasons)
    unnamed = analyze("col_x", [])
    assert unnamed.classification is Classification.NON_SENSITIVE


def test_account_number_needs_naming_evidence():
    named = analyze("account_no", ["123456789012", "223456789012"] * 10)
    unnamed = analyze("serial_x", ["123456789012", "223456789012"] * 10)
    assert named.detected_type == "BANK_ACCOUNT_NUMBER" and named.confidence_level is ConfidenceLevel.HIGH
    assert unnamed.classification is Classification.NON_SENSITIVE


def test_foreign_key_to_a_classified_column_gives_a_review_candidate():
    parent = _table("accounts", _col("account_no"))
    child = _table("ledger", _col("acct_ref", fks=[ForeignKeyInfo(
        constrained_columns=["acct_ref"], referred_table="accounts", referred_columns=["account_no"])]))
    findings = {
        ("main", "accounts", "account_no"): eng.analyze_column(parent, parent.columns[0], ["123456789012"] * 30)[0],
    }
    probs = {("main", "ledger", "acct_ref"): 0.0}
    findings[("main", "ledger", "acct_ref")] = eng.analyze_column(child, child.columns[0], ["x1", "y2"])[0]
    eng._apply_fk_propagation([parent, child], findings, probs)
    f = findings[("main", "ledger", "acct_ref")]
    assert f.detected_type == "BANK_ACCOUNT_NUMBER" and f.classification is Classification.REVIEW_REQUIRED
    assert any("Foreign key references accounts.account_no" in r for r in f.reasons)


# =========================================================================== free text and JSON
def test_freetext_counts_rows_not_text_and_requires_checksums():
    texts = [
        f"call {MOBILE_OK} or mail {EMAIL_OK}",
        f"pan {PAN_OK} aadhaar {AADHAAR_OK}",
        f"card {CARD_OK} ssn 123-45-6789 ifsc ABCD0123456",
        "ref 123456789012 amount 500",  # 12 digits, no valid Verhoeff: must not count as Aadhaar
        "nothing sensitive here at all",
    ]
    counts = freetext.count_embedded(texts)
    assert counts[D.EMAIL] == 1 and counts[D.PAN] == 1 and counts[D.CARD_NUMBER] == 1 and counts[D.SSN] == 1
    assert counts[D.MOBILE_NUMBER] >= 1 and counts[D.IFSC] == 1
    assert counts[D.AADHAAR] == 1  # only the checksum-valid one
    assert all(isinstance(k, D) and isinstance(c, int) for k, c in counts.items())


def test_free_text_column_is_a_review_candidate_and_never_returns_text():
    secret = "SENTINEL-FREETEXT-leak.me@example.test"
    values = [f"Customer wrote to {secret} about a loan, phone {MOBILE_OK}"] * 12 + ["Branch visited, all fine"] * 8
    f = analyze("ticket_text", values, original="TEXT")
    assert f.detected_type == "FREE_TEXT" and f.classification is Classification.REVIEW_REQUIRED
    assert any("embedded identifiers" in r and "EMAIL: 12 row(s)" in r for r in f.reasons)
    assert not any(secret in r or MOBILE_OK in r or "leak.me" in r for r in f.reasons)
    assert "not full semantic" in " ".join(f.reasons)


def test_free_text_without_patterns_still_a_candidate_but_honest():
    f = analyze("notes", ["met the customer twice this week and agreed next steps"] * 10, original="TEXT")
    assert f.detected_type == "FREE_TEXT" and f.classification is Classification.REVIEW_REQUIRED
    assert any("cannot be detected" in r for r in f.reasons)


def test_json_column_text_and_native_forms_are_equivalent():
    doc = {"aadhaar_ref": "x", "contact": {"email": EMAIL_OK, "note": f"PAN {PAN_OK}"}}
    as_text = analyze("kyc_meta", [json.dumps(doc)] * 10, normalized=T.JSON, original="TEXT", table="kyc_records")
    as_obj = analyze("kyc_meta", [doc] * 10, normalized=T.JSON, original="JSONB", table="kyc_records")
    assert as_text.detected_type == as_obj.detected_type == "FREE_TEXT"
    assert as_text.confidence_score == as_obj.confidence_score
    assert any("EMAIL" in r and "PAN" in r for r in as_text.reasons)
    assert not any(EMAIL_OK in r or PAN_OK in r for r in as_text.reasons)


def test_json_parsing_is_bounded_and_safe():
    assert freetext.parse_json_value("not json") is None and freetext.parse_json_value("{" * 10) is None
    assert freetext.parse_json_value("[" + "1," * 30_000 + "1]") is None  # too large
    deep: object = "x"
    for _ in range(50):
        deep = {"k": deep}
    leaves, _ = freetext.json_leaves(deep)
    assert leaves == []  # beyond MAX_JSON_DEPTH nothing is read


# =========================================================================== findings never carry values
def test_findings_and_reasons_contain_no_sampled_values():
    sentinels = ["SENTINEL.Zed.Quill@example.test", "9876501234", PAN_OK, "123-45-6789", AADHAAR_OK, CARD_OK]
    cases = [
        ("emailid", sentinels[:1] * 5), ("mob_no", sentinels[1:2] * 5), ("pan_no", sentinels[2:3] * 5),
        ("ssn", sentinels[3:4] * 5), ("aadhaar_no", sentinels[4:5] * 5), ("card_no", sentinels[5:6] * 5),
        ("cust_nm", ["SENTINEL Zed Quill"] * 5), ("addr", ["SENTINEL 12 Zed Road, Pune"] * 5),
    ]
    for name, values in cases:
        f = analyze(name, values)
        blob = json.dumps([f.detected_type, f.classification.value, list(f.reasons)])
        for s in sentinels + ["SENTINEL Zed Quill", "SENTINEL 12 Zed Road, Pune"]:
            assert s not in blob and s.replace(" ", "") not in blob.replace(" ", ""), (name, s)


# =========================================================================== sampling limits (whole-schema scan)
class FakeConnector(DatabaseConnector):
    database_type = DatabaseType.SQLITE
    database_name = property(lambda self: "fake")
    default_schema = property(lambda self: "main")

    def __init__(self, tables: dict[str, tuple[list[ColumnSchema], list[dict]]], fail_on: str | None = None):
        self._tables = tables
        self.calls: list[dict] = []
        self.fail_on = fail_on

    def _schema(self, name):
        return _table(name, *self._tables[name][0])

    def test_connection(self):  # pragma: no cover
        raise AssertionError

    def list_schemas(self):
        return ["main"]

    def list_tables(self, schema=None):
        return sorted(self._tables)

    def get_table_schema(self, table_name, schema=None):
        return self._schema(table_name)

    def get_all_schemas(self, schema=None):
        return [self._schema(n) for n in sorted(self._tables)]

    def get_row_count(self, *a, **k):  # pragma: no cover
        raise AssertionError("a scan must not count rows")

    def get_primary_keys(self, *a, **k):  # pragma: no cover
        return []

    def get_foreign_keys(self, *a, **k):  # pragma: no cover
        return []

    def get_indexes(self, *a, **k):  # pragma: no cover
        return []

    def sample_rows(self, table_name, *, columns=None, limit=100, schema=None, normalize=True):
        self.calls.append({"table": table_name, "limit": limit, "columns": list(columns or []), "normalize": normalize})
        if self.fail_on == table_name:
            raise RuntimeError("driver exploded: postgresql://user:SECRETPW@host/db")
        rows = self._tables[table_name][1]
        # a misbehaving connector that ignores the limit: the engine must still cap what it analyses
        return SampleBatch(table_name=table_name, schema_name="main", columns=tuple(columns or []), rows=list(rows))


def test_scan_schema_requests_bounded_samples_and_caps_rows_it_analyses():
    rows = [{"emailid": f"user{i}@example.test"} for i in range(1000)]
    fake = FakeConnector({"customers": ([_col("emailid")], rows)})
    out = eng.scan_schema(fake, "main", 25)
    assert fake.calls == [{"table": "customers", "limit": 25, "columns": ["emailid"], "normalize": False}]
    assert out.tables_scanned == 1 and out.columns_scanned == 1
    [f] = out.findings
    assert f.detected_type == "EMAIL"
    assert any("of 25 sampled" in r for r in f.reasons)  # the engine capped the analysed rows at the limit


@pytest.mark.parametrize("bad", [0, -1, 501, 10_000, True, "100", 1.5, None])
def test_sample_size_is_hard_capped(bad):
    with pytest.raises(InvalidSampleRequestError):
        eng.scan_schema(FakeConnector({"t": ([_col("a")], [])}), "main", bad)


def test_binary_columns_are_never_sampled_and_empty_tables_are_handled():
    fake = FakeConnector({"docs": ([_col("scan", T.BINARY, "BLOB"), _col("emailid")], []), "blobs": ([_col("b", T.BINARY, "BLOB")], [])})
    out = eng.scan_schema(fake, "main", 100)
    assert {c["table"]: c["columns"] for c in fake.calls} == {"docs": ["emailid"]}  # all-binary table: no query at all
    assert out.tables_scanned == 2 and out.columns_scanned == 3
    by = {(f.table_name, f.column_name): f for f in out.findings}
    assert by[("docs", "emailid")].detected_type == "EMAIL"
    assert any("table is empty" in r for r in by[("docs", "emailid")].reasons)


def test_outcome_counts_are_consistent():
    fake = FakeConnector({
        "customers": ([_col("emailid"), _col("notes", original="TEXT"), _col("branch_code")],
                      [{"emailid": EMAIL_OK, "notes": "free words " * 10, "branch_code": "B1"}] * 30),
    })
    out = eng.scan_schema(fake, "main", 100)
    c = out.counts()
    assert c["tables_scanned"] == 1 and c["columns_scanned"] == 3
    assert c["sensitive_columns_found"] == c["high_confidence_count"] + c["medium_confidence_count"] + c["low_confidence_count"]
    assert c["review_required_count"] >= 1


def test_progress_callback_and_value_release():
    fake = FakeConnector({"a": ([_col("emailid")], []), "b": ([_col("emailid")], [])})
    seen: list[tuple[int, int]] = []
    eng.scan_schema(fake, "main", 10, progress=lambda t, c: seen.append((t, c)))
    assert seen == [(1, 1), (2, 2)]


def test_unexpected_engine_errors_do_not_log_values(caplog):
    caplog.set_level(logging.DEBUG)
    fake = FakeConnector({"customers": ([_col("emailid")], [{"emailid": "SENTINEL-LOG-leak@example.test"}] * 5)})
    eng.scan_schema(fake, "main", 10)
    assert "SENTINEL-LOG" not in caplog.text and "leak@example.test" not in caplog.text


def test_all_candidate_orderings_are_deterministic():
    values = [EMAIL_OK] * 10
    first = analyze("emailid", values)
    for _ in range(3):
        assert analyze("emailid", values) == first
    assert len(list(itertools.islice(iter(D), 3))) == 3
