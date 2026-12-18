"""Phase 4A.1 - domain types, rule invariants and the pure-module boundary (no DB, clock, randomness or risk)."""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path

import pytest

from app.core.errors import MaskxError
from app.services.policy import errors as policy_errors
from app.services.policy import types as T
from app.services.policy.types import (
    CLASSIFICATIONS,
    ColumnContext,
    Decision,
    LocationTier,
    PolicyDecision,
    PolicyRule,
)
from app.services.scanner.types import Classification, DetectedType

POLICY_DIR = Path(__file__).resolve().parents[1] / "app" / "services" / "policy"
PURE_MODULES = ("types.py", "strategies.py", "evaluator.py", "restrict.py")


def rule(**overrides) -> PolicyRule:
    base = dict(id=1, name="p", role="Support", decision=Decision.DENY)
    base.update(overrides)
    return PolicyRule(**base)


def allow(**overrides) -> PolicyRule:
    base = dict(
        decision=Decision.ALLOW, role="Admin", connection_name="saffron_bank_sqlite",
        justification="KYC verification duty approved by DPO",
    )
    base.update(overrides)
    return rule(**base)


# ---- vocabulary stays in step with the scanner ---------------------------------------------------------------
def test_classifications_match_scanner_enum():
    assert set(CLASSIFICATIONS) == {c.value for c in Classification}
    assert T.NON_SENSITIVE == Classification.NON_SENSITIVE.value
    assert T.SENSITIVE_CLASSIFICATIONS == {c.value for c in Classification} - {"NON_SENSITIVE"}


def test_every_scanner_detected_type_has_a_valid_name():
    for member in DetectedType:
        assert T.DETECTED_TYPE_FORMAT.match(member.value), member


# ---- decision / tier basics ---------------------------------------------------------------------------------
def test_severity_order_is_deny_over_mask_over_allow():
    assert Decision.DENY.severity > Decision.MASK.severity > Decision.ALLOW.severity
    assert [d.severity for d in (Decision.ALLOW, Decision.MASK, Decision.DENY)] == [0, 1, 2]


def test_location_tiers_are_ordered_most_specific_last():
    assert LocationTier.COLUMN > LocationTier.TABLE > LocationTier.SCHEMA > LocationTier.CONNECTION > LocationTier.GLOBAL


@pytest.mark.parametrize(
    "scope, tier",
    [
        ({}, LocationTier.GLOBAL),
        ({"connection_name": "c"}, LocationTier.CONNECTION),
        ({"connection_name": "c", "schema_name": "s"}, LocationTier.SCHEMA),
        ({"connection_name": "c", "schema_name": "s", "table_name": "t"}, LocationTier.TABLE),
        ({"connection_name": "c", "schema_name": "s", "table_name": "t", "column_name": "x"}, LocationTier.COLUMN),
    ],
)
def test_rule_tier(scope, tier):
    assert rule(**scope).tier is tier


def test_selector_count_and_role_exactness():
    assert rule().selector_count == 0
    assert rule(detected_type="EMAIL").selector_count == 1
    assert rule(detected_type="EMAIL", classification="PII_HIGH").selector_count == 2
    assert rule(role="Support").has_exact_role is True
    assert rule(role="*").has_exact_role is False


# ---- rule invariants -----------------------------------------------------------------------------------------
def test_well_formed_rules_have_no_violations():
    assert rule().violations() == ()
    assert rule(role="*").violations() == ()  # wildcard DENY is fine
    assert rule(decision=Decision.MASK, strategy="FULL_MASK").violations() == ()
    assert allow().violations() == ()


def test_mask_requires_strategy_and_others_forbid_it():
    assert T.V_STRATEGY_REQUIRED in rule(decision=Decision.MASK).violations()
    assert T.V_STRATEGY_REQUIRED in rule(decision=Decision.MASK, strategy="  ").violations()
    assert T.V_STRATEGY_FORBIDDEN in rule(decision=Decision.DENY, strategy="FULL_MASK").violations()
    assert T.V_STRATEGY_FORBIDDEN in allow(strategy="FULL_MASK").violations()


def test_allow_must_name_an_exact_role():
    assert T.V_ALLOW_WILDCARD in allow(role="*").violations()


@pytest.mark.parametrize("justification", [None, "", "   ", "too short", "123456789"])
def test_allow_requires_a_real_justification(justification):
    assert T.V_ALLOW_JUSTIFICATION in allow(justification=justification).violations()


def test_allow_justification_boundary_is_ten_characters():
    assert T.V_ALLOW_JUSTIFICATION not in allow(justification="1234567890").violations()
    assert T.V_ALLOW_JUSTIFICATION in allow(justification="  123456789  ").violations()  # trimmed first


@pytest.mark.parametrize("connection", [None, "", "  "])
def test_allow_requires_connection_scope(connection):
    assert T.V_ALLOW_CONNECTION in allow(connection_name=connection).violations()


def test_admin_allow_has_no_implicit_bypass_in_the_rules():
    # Admin gets exactly the same ALLOW guards as every other role.
    for role in ("Admin", "Support", "Analyst"):
        assert allow(role=role, connection_name=None, justification=None).violations() == (
            T.V_ALLOW_JUSTIFICATION, T.V_ALLOW_CONNECTION,
        )


@pytest.mark.parametrize(
    "scope",
    [
        {"schema_name": "s"},
        {"table_name": "t"},
        {"column_name": "c"},
        {"connection_name": "c", "table_name": "t"},
        {"connection_name": "c", "schema_name": "s", "column_name": "x"},
    ],
)
def test_scope_must_be_hierarchical(scope):
    assert T.V_SCOPE_HIERARCHY in rule(**scope).violations()


@pytest.mark.parametrize("priority, ok", [(0, True), (1000, True), (100, True), (-1, False), (1001, False),
                                          (True, False), (1.5, False), ("5", False)])
def test_priority_bounds(priority, ok):
    assert (T.V_PRIORITY not in rule(priority=priority).violations()) is ok


@pytest.mark.parametrize("role, ok", [("Admin", True), ("*", True), ("custom_role-1", True), ("", False),
                                      ("1admin", False), ("a b", False), ("x" * 33, False), ("**", False)])
def test_role_format(role, ok):
    assert (T.V_ROLE not in rule(role=role).violations()) is ok


def test_classification_and_detected_type_are_validated():
    for value in CLASSIFICATIONS:
        assert rule(classification=value).violations() == ()
    assert T.V_CLASSIFICATION in rule(classification="TOP_SECRET").violations()
    assert T.V_CLASSIFICATION in rule(classification="pii_high").violations()
    assert T.V_DETECTED_TYPE in rule(detected_type="email").violations()
    assert T.V_DETECTED_TYPE in rule(detected_type="A; DROP").violations()


def test_empty_name_is_a_violation():
    assert T.V_NAME in rule(name="   ").violations()


def test_unknown_decision_is_a_violation_not_a_crash():
    assert T.V_DECISION in rule(decision="DROP").violations()  # type: ignore[arg-type]


def test_violation_messages_never_echo_input():
    r = rule(name="", role="BAD ROLE SECRET-123", priority=99999, classification="SECRET-456",
             detected_type="secret-789")
    text = " ".join(r.violations())
    for leaked in ("SECRET-123", "99999", "SECRET-456", "secret-789"):
        assert leaked not in text


# ---- immutability --------------------------------------------------------------------------------------------
def test_value_objects_are_frozen():
    r = rule()
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.priority = 5  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        ColumnContext("c", "s", "t", "x").column_name = "y"  # type: ignore[misc]


def test_strategy_params_are_copied_and_read_only():
    source = {"keep_last": 4}
    r = rule(decision=Decision.MASK, strategy="PARTIAL_MASK", strategy_params=source)
    source["keep_last"] = 99
    assert r.strategy_params["keep_last"] == 4
    with pytest.raises(TypeError):
        r.strategy_params["keep_last"] = 1  # type: ignore[index]
    d = PolicyDecision(Decision.MASK, T.DecisionSource.POLICY, T.ReasonCode.POLICY_MATCH, strategy_params=source)
    with pytest.raises(TypeError):
        d.strategy_params["x"] = 1  # type: ignore[index]


def test_rules_compare_by_value():
    assert rule() == rule()
    assert rule() != rule(priority=5)


def test_no_type_has_a_field_that_could_hold_a_data_value():
    names = set()
    for cls in (PolicyRule, ColumnContext, PolicyDecision, T.Candidate, T.Explanation):
        names |= {f.name for f in dataclasses.fields(cls)}
    forbidden = {"value", "values", "sample", "samples", "row", "rows", "data", "raw", "plaintext", "content"}
    assert names.isdisjoint(forbidden)


# ---- purity / import boundary ---------------------------------------------------------------------------------
FORBIDDEN_IMPORT_ROOTS = {
    "sqlalchemy", "fastapi", "starlette", "pydantic", "random", "secrets", "time", "datetime", "sqlite3",
    "psycopg", "psycopg2", "requests", "httpx", "os", "subprocess", "socket", "hashlib", "hmac",
}
FORBIDDEN_APP_MODULES = (
    "app.services.risk", "app.services.masking", "app.services.database", "app.services.scanner",
    "app.models", "app.core", "app.api", "app.schemas", "app.services.metadata",
)


def _imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append(node.module or "")
    return found


@pytest.mark.parametrize("filename", PURE_MODULES)
def test_pure_modules_have_no_forbidden_imports(filename):
    for name in _imports(POLICY_DIR / filename):
        assert name.split(".")[0] not in FORBIDDEN_IMPORT_ROOTS, f"{filename} imports {name}"
        assert not name.startswith(FORBIDDEN_APP_MODULES), f"{filename} imports {name}"


@pytest.mark.parametrize("filename", PURE_MODULES)
def test_pure_modules_call_no_clock_or_randomness(filename):
    tree = ast.parse((POLICY_DIR / filename).read_text(encoding="utf-8"))
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
    }
    forbidden = {"datetime", "time", "random", "uuid", "os", "open", "utcnow", "now", "Session", "hmac", "hashlib"}
    assert names.isdisjoint(forbidden), names & forbidden


def test_package_init_stays_light():
    for name in _imports(POLICY_DIR / "__init__.py"):
        assert name.split(".")[0] not in FORBIDDEN_IMPORT_ROOTS
        assert not name.startswith("app.core") and not name.startswith("app.models")
        assert name != "app.services.policy.errors"


def test_policy_package_has_only_the_modules_of_the_approved_steps():
    # Guard against creeping into later 4A steps. 4A.4 (approved scope) adds the store, service and serialization.
    present = {p.name for p in POLICY_DIR.glob("*.py")}
    assert present == {
        "__init__.py", "types.py", "strategies.py", "errors.py", "evaluator.py", "restrict.py",
        "store.py", "service.py", "serialization.py",
    }


def _policy_imports(filename: str) -> set[str]:
    return {n for n in _imports(POLICY_DIR / filename) if n.startswith("app.services.policy")}


def test_evaluator_does_not_import_or_call_restrict():
    assert "app.services.policy.restrict" not in _policy_imports("evaluator.py")
    tree = ast.parse((POLICY_DIR / "evaluator.py").read_text(encoding="utf-8"))
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
    }
    assert {"restrict", "most_restrictive", "Restriction"}.isdisjoint(used)


def test_restrict_does_not_import_the_evaluator():
    assert "app.services.policy.evaluator" not in _policy_imports("restrict.py")
    assert "app.services.policy.errors" not in _policy_imports("restrict.py")


def test_evaluator_and_restrict_only_use_the_pure_policy_modules():
    allowed = {"app.services.policy.strategies", "app.services.policy.types"}
    for filename in ("evaluator.py", "restrict.py"):
        assert _policy_imports(filename) <= allowed, filename


def test_evaluator_and_restrict_have_no_risk_vocabulary_beyond_the_floor_contract():
    for filename in ("evaluator.py",):
        tree = ast.parse((POLICY_DIR / filename).read_text(encoding="utf-8"))
        idents = {n.id.lower() for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
            a.arg.lower() for a in ast.walk(tree) if isinstance(a, ast.arg)
        }
        assert not {i for i in idents if "risk" in i or "score" in i or "event" in i}


def test_policy_package_has_no_masking_algorithm_code():
    for path in POLICY_DIR.glob("*.py"):
        assert {"hashlib", "hmac", "secrets", "random", "base64", "unicodedata"}.isdisjoint(
            n.split(".")[0] for n in _imports(path)
        ), path.name
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lowered = node.name.lower()
                # (``_could_apply`` in the evaluator is about rule applicability, not about transforming values)
                assert not lowered.lstrip("_").startswith(("apply", "redact", "digest", "obfuscate", "transform")), (
                    path.name, node.name,
                )
                assert not any(w in lowered for w in ("redact", "digest", "obfuscate", "transform", "apply_mask")), (
                    path.name, node.name,
                )
                assert node.name not in {"mask", "mask_value", "hash_value"}, (path.name, node.name)


# ---- error types ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "cls, status, code",
    [
        (policy_errors.PolicyNotFoundError, 404, "policy_not_found"),
        (policy_errors.InvalidPolicyError, 422, "invalid_policy"),
        (policy_errors.PolicyNameExistsError, 409, "policy_name_exists"),
        (policy_errors.PolicyVersionConflictError, 409, "policy_version_conflict"),
        (policy_errors.PolicyStateUnchangedError, 409, "policy_state_unchanged"),
        (policy_errors.HmacNotConfiguredError, 409, "hmac_not_configured"),
        (policy_errors.PolicyLimitReachedError, 409, "policy_limit_reached"),
        (policy_errors.PolicyStoreUnavailableError, 503, "policy_store_unavailable"),
    ],
)
def test_error_types(cls, status, code):
    err = cls()
    assert isinstance(err, MaskxError)
    assert (err.status_code, err.code) == (status, code)
    assert err.message and "Traceback" not in err.message


def test_error_codes_are_unique():
    classes = [getattr(policy_errors, n) for n in dir(policy_errors) if n.endswith("Error") and n != "MaskxError"]
    codes = [c.code for c in classes if issubclass(c, MaskxError) and c is not MaskxError]
    assert len(codes) == len(set(codes)) == 9  # 8 from 4A.1 + policy_store_error (4A.4)
