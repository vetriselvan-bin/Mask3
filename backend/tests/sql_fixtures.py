"""Synthetic schemas for the Phase 4B.3 tests. Structure and labels only: there is no data anywhere in these fixtures."""

from __future__ import annotations

from app.services.sqlanalysis.catalog import CatalogColumn as C
from app.services.sqlanalysis.catalog import StaticCatalog

CONN = "synthetic_conn"

PII = "PII_HIGH"
FIN = "FINANCIAL_CONFIDENTIAL"
NON = "NON_SENSITIVE"


def col(name, detected="NONE", classification=NON, typ="TEXT"):
    return C(name, typ, detected, classification)


def customers():
    return [
        col("customer_id", typ="INTEGER"),
        col("full_name", "PERSON_NAME", PII),
        col("email", "EMAIL", PII),
        col("aadhaar_no", "AADHAAR", PII),
        col("branch_code"),
        col("city"),
    ]


def accounts():
    return [
        col("account_id", typ="INTEGER"),
        col("customer_id", typ="INTEGER"),
        col("account_type"),
        col("balance", "BANK_BALANCE", FIN, "DECIMAL"),
    ]


def branches():
    return [col("branch_code"), col("branch_name"), col("manager_email", "EMAIL", PII)]


def audit_notes():  # never scanned: no labels at all
    return [C("note_id", "INTEGER"), C("body", "TEXT")]


def sqlite_catalog(**extra) -> StaticCatalog:
    tables = {"customers": customers(), "accounts": accounts(), "branches": branches(), "audit_notes": audit_notes(),
              "Mixed": [col("Id", typ="INTEGER"), col("Secret", "EMAIL", PII)]}
    tables.update(extra)
    return StaticCatalog(CONN, "sqlite", "main", {"main": tables})


def pg_catalog() -> StaticCatalog:
    return StaticCatalog(CONN, "postgres", "public", {
        "public": {"customers": customers(), "accounts": accounts(), "branches": branches(),
                   "Cards": [col("Id", typ="INTEGER"), col("CardNo", "CARD_NUMBER", PII), col("owner")]},
        "staging": {"customers": [col("customer_id", typ="INTEGER"), col("email", "EMAIL", PII)]},
    })
