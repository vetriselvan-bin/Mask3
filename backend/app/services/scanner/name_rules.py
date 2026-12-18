"""Column-name rules (signal 1) and the dtype compatibility table (signal 2).

A column name is normalised (camelCase split, case folded, every non-alphanumeric run -> ``_``) and matched against
anchored patterns (``fullmatch``), so ``acct_type`` or ``card_status`` do not match the account / card rules. Each rule
carries a STRENGTH: how much a name match alone proves. Names never reach 100: a name is only a claim.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.schemas.database import NormalizedType as T
from app.services.scanner.types import DetectedType as D

_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def normalize_name(name: str) -> str:
    return _NON_ALNUM.sub("_", _CAMEL.sub(r"\1_\2", name).lower()).strip("_")


def _tokens(name: str) -> set[str]:
    return set(normalize_name(name).split("_"))


@dataclass(frozen=True)
class NameRule:
    detected: D
    pattern: re.Pattern[str]
    strength: float
    label: str  # human-readable description of the naming pattern (shown in the reasons)


def _r(detected: D, regex: str, strength: float, label: str) -> NameRule:
    return NameRule(detected, re.compile(regex), strength, label)


_NUM = r"(?:_?(?:no|num|number|nbr|id))?"
_CONTACT_PRE = r"(?:(?:alt|alternate|secondary|primary|home|work|office|emergency|us|branch|customer|cust|contact|nominee|spouse|guardian|registered|whatsapp)_)?"
_PERSON_WORDS = (
    r"(?:cust|customer|full|first|last|middle|sur|nominee|holder|account_holder|acct_holder|applicant|father|mother|"
    r"pita|mata|spouse|guardian|beneficiary|bene|payee|payer|cardholder|card_holder|legal|maiden|contact|emp|employee|"
    r"user|client|member|owner|co_applicant|coapplicant|given|family)"
)

RULES: tuple[NameRule, ...] = (
    # ---- personal data
    _r(D.EMAIL, rf"{_CONTACT_PRE}e_?mail{_NUM}(?:_?(?:addr|address))?", 0.88, "e-mail address"),
    _r(D.EMAIL, r"mail(?:_?id)?", 0.5, "e-mail address (generic)"),
    _r(D.MOBILE_NUMBER, rf"{_CONTACT_PRE}(?:mob|mobile|cell|cellphone|msisdn|mobno){_NUM}", 0.88, "mobile number"),
    _r(D.PHONE_NUMBER, rf"{_CONTACT_PRE}(?:phone|telephone|tel|ph|landline|contact){_NUM}", 0.8, "phone number"),
    _r(D.AADHAAR, rf"(?:aadhaar|aadhar|adhar|adhaar|uidai){_NUM}", 0.92, "Aadhaar number"),
    _r(D.PAN, r"(?:pan|pan_card|pancard|permanent_account_number)(?:_?(?:no|num|number|nbr))?", 0.92, "PAN"),
    _r(D.SSN, r"(?:ssn|social_security(?:_(?:no|num|number))?)", 0.92, "US social security number"),
    _r(D.DATE_OF_BIRTH, r"(?:dob|date_of_birth|birth_?(?:date|dt|day)|born_on|birthdate)(?:_dt|_date)?", 0.9,
       "date of birth"),
    _r(D.PERSON_NAME, rf"(?:{_PERSON_WORDS}_)?(?:nm|name)(?:_?\d)?", 0.88, "person name"),
    _r(D.PERSON_NAME, r"name_on_card", 0.9, "name on card"),
    _r(D.PERSON_NAME, r"(?:nm|name)", 0.5, "name (generic)"),
    _r(D.ADDRESS, r"(?!(?:e_?mail|ip|mac|web|url|wallet|contract)_)(?:[a-z]{2,10}_)?(?:addr|address|street|residence|residential_address|locality)(?:_?(?:line)?_?\d)?", 0.88,
       "postal address"),
    _r(D.PINCODE, r"(?:[a-z]{1,10}_)?(?:pin_?code|pin|zip|zip_?code|postal_?code|postcode)", 0.78,
       "postal / PIN / ZIP code"),
    _r(D.PASSPORT, r"passport(?:_?(?:no|num|number))?", 0.9, "passport number"),
    # ---- financial data
    _r(D.BANK_ACCOUNT_NUMBER,
       r"(?:(?:linked|beneficiary|bene|bank|from|to|source|dest|destination|primary|savings|salary|payee|payer|customer|cust|"
       r"debit|credit)_)?(?:acc|acct|account|accnt|a_c|ac|iban)(?:_?(?:no|num|number|nbr))?", 0.88,
       "bank account number"),
    _r(D.IFSC, r"(?:[a-z]{2,10}_)?ifsc(?:_?code)?", 0.92, "IFSC code"),
    _r(D.CARD_NUMBER, r"(?:card_?(?:no|num|number|nbr|pan)|cc_?(?:no|num|number)|credit_card|debit_card|pan_number_card)", 0.92,
       "card number"),
    _r(D.CVV, r"(?:cvv2?|cvc2?|card_?security_?code|security_?code)", 0.92, "card verification value"),
    _r(D.TRANSACTION_REFERENCE,
       r"(?:rrn|utr|utr_?(?:no|number)|ref_?(?:no|num|number)|reference_?(?:no|num|number|id)?|txn_?ref(?:_?(?:no|id))?|"
       r"transaction_?ref(?:erence)?(?:_?(?:no|id))?|retrieval_?reference(?:_?number)?)", 0.82, "transaction reference"),
    _r(D.TRANSACTION_REFERENCE, r"(?:txn_?id|transaction_?id|trans_?id)", 0.55, "transaction identifier"),
    _r(D.BANK_BALANCE,
       r"(?:(?:curr|current|closing|opening|available|avail|ledger|running)_?)?(?:bal|balance)(?:_?(?:after|before|amt|amount|inr))?|"
       r"outstanding(?:_?(?:amt|amount|balance|inr))?", 0.82, "account balance"),
    _r(D.CREDIT_LIMIT, r"(?:credit|card|od|overdraft|cash)_?limit(?:_?(?:inr|amt|amount))?", 0.88, "credit / overdraft limit"),
    _r(D.INCOME, r"(?:(?:declared|annual|monthly|gross|net|yearly|stated)_)?(?:income|salary|earnings|ctc)(?:_?(?:inr|amt|amount))?", 0.88,
       "income"),
    _r(D.LOAN_AMOUNT,
       r"(?:loan_?(?:amt|amount)|(?:amt|amount)_?requested|requested_?(?:amt|amount)|sanctioned_?(?:amt|amount)|"
       r"disbursed_?(?:amt|amount)|principal(?:_?amount)?|emi(?:_?amount)?)(?:_?inr)?", 0.84, "loan amount"),
    _r(D.FINANCIAL_INFORMATION, r"(?:credit_?score|cibil(?:_?score)?|fico(?:_?score)?)", 0.7, "credit score"),
    _r(D.FINANCIAL_INFORMATION, r"(?:txn_?|transaction_?)?(?:amt|amount)(?:_?inr)?", 0.5, "monetary amount"),
)

# Which declared (normalised) types are plausible for a detected type. TEXT is always tolerated for identifiers
# (numbers are routinely stored as text); a mismatch weakens the name evidence, a match never adds evidence.
_TEXTUAL = frozenset({T.TEXT, T.UNKNOWN})
_NUMERIC = frozenset({T.INTEGER, T.BIGINT, T.FLOAT, T.DECIMAL})
_DATES = frozenset({T.DATE, T.TIMESTAMP, T.TEXT, T.UNKNOWN})
COMPATIBLE_TYPES: dict[D, frozenset[T]] = {
    D.PERSON_NAME: _TEXTUAL, D.EMAIL: _TEXTUAL, D.ADDRESS: _TEXTUAL,
    D.MOBILE_NUMBER: _TEXTUAL | _NUMERIC, D.PHONE_NUMBER: _TEXTUAL | _NUMERIC,
    D.AADHAAR: _TEXTUAL | frozenset({T.BIGINT, T.DECIMAL}), D.PAN: _TEXTUAL, D.SSN: _TEXTUAL | frozenset({T.INTEGER, T.BIGINT}),
    D.DATE_OF_BIRTH: _DATES, D.PINCODE: _TEXTUAL | frozenset({T.INTEGER, T.BIGINT}), D.PASSPORT: _TEXTUAL,
    D.BANK_ACCOUNT_NUMBER: _TEXTUAL | frozenset({T.BIGINT, T.DECIMAL, T.INTEGER}), D.IFSC: _TEXTUAL,
    D.CARD_NUMBER: _TEXTUAL | frozenset({T.BIGINT, T.DECIMAL}), D.CVV: _TEXTUAL | frozenset({T.INTEGER}),
    D.TRANSACTION_REFERENCE: _TEXTUAL | _NUMERIC,
    D.BANK_BALANCE: _NUMERIC | _TEXTUAL, D.CREDIT_LIMIT: _NUMERIC | _TEXTUAL, D.INCOME: _NUMERIC | _TEXTUAL,
    D.LOAN_AMOUNT: _NUMERIC | _TEXTUAL, D.FINANCIAL_INFORMATION: _NUMERIC | _TEXTUAL,
}
TYPE_MISMATCH_FACTOR = 0.5

# Types for which a column name can never be the ONLY basis of a value-only verdict.
NAME_REQUIRED_FOR_VALUES = frozenset({D.BANK_ACCOUNT_NUMBER})

# Names of columns that hold system identifiers. Digit-shaped values in such columns must not be promoted to
# Aadhaar / card / account numbers by VALUE evidence alone (e.g. ``transactions.rrn`` is a 12-digit reference).
IDENTIFIER_LOOKALIKE_TOKENS = frozenset(
    {"rrn", "txn", "trans", "transaction", "ref", "reference", "utr", "trace", "order", "invoice", "ticket", "app",
     "batch", "session", "request", "uuid", "guid", "kyc", "seq", "sequence"}
)
SUPPRESSED_VALUE_TYPES = frozenset(
    {D.AADHAAR, D.CARD_NUMBER, D.BANK_ACCOUNT_NUMBER, D.SSN, D.PASSPORT, D.PINCODE, D.CVV, D.MOBILE_NUMBER, D.PHONE_NUMBER}
)

FREE_TEXT_NAME = re.compile(
    r"(?:[a-z]{2,12}_)?(?:ticket_text|text|notes?|remarks?|comments?|extra_info|narration|description|message|memo|"
    r"details?|feedback|reason|body|summary|counterparty|particulars)"
)

# Organisation context: contact / address data of a branch or company is not an individual's personal data.
ORG_TOKENS = frozenset({"branch", "branches", "bank", "banks", "office", "offices", "merchant", "merchants",
                        "company", "corporate", "org", "organisation", "organization", "vendor", "vendors"})
ORG_SENSITIVE_TYPES = frozenset({D.ADDRESS, D.PHONE_NUMBER, D.MOBILE_NUMBER, D.EMAIL, D.PINCODE, D.IFSC})


def best_rule_per_type(column_name: str) -> dict[D, NameRule]:
    name = normalize_name(column_name)
    best: dict[D, NameRule] = {}
    if not name:
        return best
    for rule in RULES:
        if rule.pattern.fullmatch(name) and (rule.detected not in best or rule.strength > best[rule.detected].strength):
            best[rule.detected] = rule
    return best


def is_identifier_lookalike_name(column_name: str) -> bool:
    return bool(_tokens(column_name) & IDENTIFIER_LOOKALIKE_TOKENS)


def is_free_text_name(column_name: str) -> bool:
    return bool(FREE_TEXT_NAME.fullmatch(normalize_name(column_name)))


def has_org_context(table_name: str, column_name: str) -> bool:
    return bool((_tokens(table_name) | _tokens(column_name)) & ORG_TOKENS)
