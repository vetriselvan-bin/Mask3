"""Phase 4B.4 - positional result masking, whole-result failure and the inert raw buffer.

Raw rows are synthetic and built by hand (no database). The plans are genuine token-issued plans from the 4B.3 types.
"""

from __future__ import annotations

import copy
import json
import logging
import pickle
import uuid
from datetime import date, datetime, time
from decimal import Decimal
from types import MappingProxyType

import pytest

from app.services.masking.engine import MaskingPlan, MaskResult, MaskStatus
from app.services.query_execution import ColumnMeta, ExecutionErrorCode as C, ExecutionLimits, QueryExecutionError, QueryResult
from app.services.query_execution.types import RawResultSet
from tests.qe_stubs import DRIVER_TEXT, ENGINE, make_plan, masker

EMAIL = "alpha.sentinel@example.test"
NAME = "Sentinel Alpha"
ID = "111122223333"


def build(plan, rows, *, limits=None, width=None, fingerprint=None):
    raw = RawResultSet(rows, len(plan.outputs) if width is None else width, "eid0123456789abc", fingerprint or plan.fingerprint)
    return raw


def mask(plan, rows, *, limits=None, **kw):
    raw = build(plan, rows, **kw)
    result = masker(limits).mask(plan, raw, connection_name="synthetic_conn", execution_id="eid0123456789abc",
                                 duration_ms=lambda: 7)
    assert raw.consumed
    return result


def refused(plan, rows, *, limits=None, **kw) -> QueryExecutionError:
    raw = build(plan, rows, **kw)
    with pytest.raises(QueryExecutionError) as caught:
        masker(limits).mask(plan, raw, connection_name="synthetic_conn", execution_id="eid0123456789abc",
                            duration_ms=lambda: 7)
    err = caught.value
    assert raw.consumed and raw.row_count == 0  # the buffer is gone on the failure path as well
    assert err.__cause__ is None and err.__context__ is None
    return err


def expected(plan, position, value):
    return plan.outputs[position].plan.apply(value).value


# ---- the happy paths ----------------------------------------------------------------------------------------------------------
def test_raw_outputs_pass_through_only_because_the_plan_says_allow():
    plan = make_plan(("raw",) * 9)
    values = (None, "text", 5, True, 1.5, Decimal("1.50"), date(2026, 1, 2), datetime(2026, 1, 2, 3, 4, 5), time(3, 4))
    result = mask(plan, [values])
    assert result.rows == (values,) and result.masked_positions == () and result.masked_count == 0
    json.dumps(result.to_dict(), allow_nan=False)
    assert result.to_dict()["rows"][0][5] == "1.50" and result.to_dict()["rows"][0][6] == "2026-01-02"


def test_each_output_is_processed_by_its_own_positional_plan():
    plan = make_plan(("raw", "FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK", "HASH_MASK", ("derived", "FULL_MASK")))
    rows = [("keep-me", NAME, ID, EMAIL, ID, NAME + " " + EMAIL), ("also", NAME, ID, EMAIL, ID, "x")]
    result = mask(plan, list(rows))  # the masker empties the buffer it is given
    assert result.row_count == 2 and result.masked_positions == (1, 2, 3, 4, 5)
    assert [c.masked for c in result.columns] == [False, True, True, True, True, True]
    for r, row in zip(result.rows, rows):
        assert r[0] == row[0]
        for i in range(1, 6):
            assert r[i] == expected(plan, i, row[i]) and r[i] != row[i]
    blob = json.dumps(result.to_dict())
    assert EMAIL not in blob and NAME not in blob and ID not in blob  # nothing raw of a masked output survives
    assert result.rows[0][5] == ENGINE.plan("FULL_MASK").apply(rows[0][5]).value  # a derived output is FULL_MASK


def test_strategies_are_by_position_even_when_names_repeat():
    plan = make_plan(("FULL_MASK", "raw", "HASH_MASK", "raw"))
    for out in plan.outputs:
        object.__setattr__(out, "name", "same_name")  # names are display text only
    result = mask(plan, [(NAME, NAME, NAME, NAME)])
    row = result.rows[0]
    assert row[1] == NAME and row[3] == NAME  # the raw positions are untouched
    assert row[0] == expected(plan, 0, NAME) and row[2] == expected(plan, 2, NAME) and row[0] != row[2]


def test_null_and_empty_values_keep_their_shape():
    plan = make_plan(("FULL_MASK", "PARTIAL_MASK", "EMAIL_MASK"))
    result = mask(plan, [(None, "", None), ("", None, "")])
    assert result.rows == ((None, "", None), ("", None, ""))


def test_numbers_decimals_and_dates_are_masked_as_text():
    plan = make_plan(("FULL_MASK", "PARTIAL_MASK", "FULL_MASK", "FULL_MASK", "HASH_MASK"))
    values = (Decimal("1234.50"), 1234567, date(2026, 1, 2), datetime(2026, 1, 2, 3, 4, 5), 3.25)
    result = mask(plan, [values])
    for i, v in enumerate(values):
        assert type(result.rows[0][i]) is str
    assert "2026" not in result.rows[0][2] and "1234.50" not in result.rows[0][0]


def test_database_order_is_preserved():
    plan = make_plan(("raw", "FULL_MASK"))
    rows = [(i, f"name-{i}") for i in (5, 1, 9, 3)]
    assert [r[0] for r in mask(plan, rows).rows] == [5, 1, 9, 3]


def test_an_empty_result_is_a_valid_result():
    result = mask(make_plan(("raw", "FULL_MASK")), [])
    assert result.rows == () and result.row_count == 0 and result.column_count == 2


def test_json_values_are_frozen_and_serialisable():
    plan = make_plan(("raw",))
    result = mask(plan, [({"a": [1, 2, {"b": None}], "c": 1.5},)])
    value = result.rows[0][0]
    assert type(value) is MappingProxyType and value["a"] == (1, 2, MappingProxyType({"b": None}))
    assert json.loads(json.dumps(result.to_dict()))["rows"][0][0] == {"a": [1, 2, {"b": None}], "c": 1.5}


# ---- shape and plan problems ---------------------------------------------------------------------------------------------------
def test_wrong_column_count_in_the_buffer():
    plan = make_plan(("raw", "FULL_MASK"))
    assert refused(plan, [(1, "a")], width=3).error_code is C.QUERY_RESULT_SCHEMA_MISMATCH
    assert refused(plan, [(1, "a")], width=1).error_code is C.QUERY_RESULT_SCHEMA_MISMATCH


@pytest.mark.parametrize("bad", [(1,), (1, "a", "b"), [1, "a"], "ab", None, 5])
def test_a_malformed_row_discards_the_whole_result(bad):
    plan = make_plan(("raw", "FULL_MASK"))
    rows = [(1, NAME), (2, NAME), bad]
    assert refused(plan, rows).error_code is C.QUERY_RESULT_SCHEMA_MISMATCH


def test_rows_fetched_for_another_plan_are_refused():
    plan = make_plan(("raw", "FULL_MASK"))
    other = make_plan(("raw", "raw"), sql="SELECT c0, c1 FROM somewhere_else")
    assert refused(plan, [(1, NAME)], fingerprint=other.fingerprint).error_code is C.QUERY_PLAN_INTEGRITY_FAILED


@pytest.mark.parametrize("not_a_raw_set", [[("a",)], (("a",),), None, "rows"])
def test_only_a_raw_result_set_is_masked(not_a_raw_set):
    plan = make_plan(("FULL_MASK",))
    with pytest.raises(QueryExecutionError) as caught:
        masker().mask(plan, not_a_raw_set, connection_name="c", execution_id="e", duration_ms=lambda: 0)
    assert caught.value.error_code is C.QUERY_RESULT_SCHEMA_MISMATCH


def test_a_raw_result_set_can_be_masked_only_once():
    plan = make_plan(("FULL_MASK",))
    raw = build(plan, [(NAME,)])
    masker().mask(plan, raw, connection_name="c", execution_id="e", duration_ms=lambda: 0)
    with pytest.raises(QueryExecutionError) as caught:
        masker().mask(plan, raw, connection_name="c", execution_id="e", duration_ms=lambda: 0)
    assert caught.value.error_code is C.QUERY_RESULT_SCHEMA_MISMATCH


@pytest.mark.parametrize("what", ["missing", "invalid", "not_a_plan_object"])
def test_a_masked_output_needs_a_valid_masking_plan(what):
    plan = make_plan(("raw", "FULL_MASK"))
    object.__setattr__(plan.outputs[1], "plan", {"missing": None, "invalid": object(), "not_a_plan_object": "FULL_MASK"}[what])
    assert refused(plan, [(1, NAME)]).error_code is C.QUERY_PLAN_INVALID


def test_the_masker_rechecks_the_plan_it_is_given():
    plan = make_plan(("raw",))
    object.__setattr__(plan, "sql", "DELETE FROM t")  # tampering between execution and masking
    assert refused(plan, [(1,)]).error_code is C.QUERY_PLAN_INTEGRITY_FAILED


def test_the_masker_never_picks_a_strategy_for_an_allowed_output():
    plan = make_plan(("raw",))  # ALLOW: even a value that looks like an e-mail address is passed through, unchanged
    assert mask(plan, [(EMAIL,)]).rows == ((EMAIL,),)


# ---- whole-result failure --------------------------------------------------------------------------------------------------------
def broken_plan(transform):
    return MaskingPlan("FULL_MASK", {}, transform)


def _boom(text):
    raise RuntimeError(DRIVER_TEXT + text)


def test_a_failure_in_a_later_row_discards_the_earlier_rows():
    plan = make_plan(("raw", "FULL_MASK"))
    rows = [(1, NAME), (2, NAME), (3, b"bytes cannot be masked"), (4, NAME)]
    err = refused(plan, rows)
    assert err.error_code is C.QUERY_MASKING_FAILED and err.execution_id == "eid0123456789abc"


def test_one_failing_column_fails_everything():
    plan = make_plan(("FULL_MASK", "FULL_MASK", "raw"))
    object.__setattr__(plan.outputs[1], "plan", broken_plan(_boom))
    assert refused(plan, [(NAME, NAME, 1), (NAME, NAME, 2)]).error_code is C.QUERY_MASKING_FAILED


def test_a_transformation_exception_never_reaches_the_caller(caplog):
    caplog.set_level(logging.DEBUG)
    plan = make_plan(("FULL_MASK",))
    object.__setattr__(plan.outputs[0], "plan", broken_plan(_boom))
    err = refused(plan, [(NAME,)])
    assert err.error_code is C.QUERY_MASKING_FAILED
    assert DRIVER_TEXT not in str(err) and NAME not in str(err) and DRIVER_TEXT not in caplog.text and NAME not in caplog.text


@pytest.mark.parametrize("value", [True, False, b"x", bytearray(b"x"), memoryview(b"x"), {"a": 1}, [1], (1,), object(), float("nan"),
                                   float("inf"), Decimal("NaN"), Decimal("Infinity"), uuid.UUID(int=1), {1}])
def test_unsupported_values_cannot_be_masked(value):
    plan = make_plan(("raw", "FULL_MASK"))
    assert refused(plan, [(1, NAME), (2, value)]).error_code is C.QUERY_MASKING_FAILED


@pytest.mark.parametrize("value", [b"x", bytearray(b"x"), memoryview(b"x"), object(), uuid.UUID(int=1), {1}, float("nan"),
                                   float("-inf"), Decimal("NaN"), "a\ud800b", type("S", (str,), {})("x"), {1: 2},
                                   {"a": float("nan")}, [object()], {"a": {"b": b"x"}}])
def test_raw_outputs_only_allow_serialisable_values(value):
    plan = make_plan(("raw",))
    assert refused(plan, [("fine",), (value,)]).error_code is C.QUERY_RESULT_SERIALIZATION_FAILED


def test_a_very_deep_json_value_is_refused():
    deep = value = {}
    for _ in range(40):
        value["k"] = {}
        value = value["k"]
    assert refused(make_plan(("raw",)), [(deep,)]).error_code is C.QUERY_RESULT_SERIALIZATION_FAILED


def test_an_engine_answer_that_is_not_masked_text_is_refused(monkeypatch):
    plan = make_plan(("raw", "FULL_MASK"))
    for answer in (MaskResult(5, MaskStatus.MASKED, "FULL_MASK"), MaskResult(b"x", MaskStatus.MASKED, "FULL_MASK"),
                   "just a string", None, object()):
        monkeypatch.setattr(MaskingPlan, "apply", lambda self, value, _a=answer: _a)
        assert refused(plan, [(1, NAME)]).error_code is C.QUERY_MASKING_FAILED


def test_an_engine_answer_that_cannot_be_encoded_is_refused(monkeypatch):
    plan = make_plan(("FULL_MASK",))
    monkeypatch.setattr(MaskingPlan, "apply", lambda self, v: MaskResult("a\ud800", MaskStatus.MASKED, "FULL_MASK"))
    assert refused(plan, [(NAME,)]).error_code is C.QUERY_RESULT_SERIALIZATION_FAILED


def test_an_unexpected_engine_exception_is_sanitised(monkeypatch):
    plan = make_plan(("FULL_MASK",))

    def explode(self, value):
        raise KeyError(value)  # would quote the raw value

    monkeypatch.setattr(MaskingPlan, "apply", explode)
    err = refused(plan, [(NAME,)])
    assert err.error_code is C.QUERY_MASKING_FAILED and NAME not in str(err) and NAME not in repr(err)


def test_a_row_over_the_size_budget_discards_everything():
    plan = make_plan(("raw", "FULL_MASK"))
    rows = [(1, "a"), (2, "b"), ("x" * 3000, "c")]
    assert refused(plan, rows, limits=ExecutionLimits(max_row_bytes=1000)).error_code is C.QUERY_RESULT_LIMIT_EXCEEDED


def test_the_total_size_budget_applies_to_the_masked_output():
    plan = make_plan(("raw",))
    rows = [("x" * 400,)] * 20
    assert refused(plan, rows, limits=ExecutionLimits(max_total_bytes=2000)).error_code is C.QUERY_RESULT_LIMIT_EXCEEDED


def test_an_enormous_text_cell_is_refused():
    assert refused(make_plan(("raw",)), [("y" * 1_000_001,)], limits=ExecutionLimits(max_row_bytes=4 * 1024 * 1024)
                   ).error_code is C.QUERY_RESULT_LIMIT_EXCEEDED


def test_failure_logs_only_codes_and_ids(caplog):
    caplog.set_level(logging.DEBUG)
    plan = make_plan(("raw", "FULL_MASK"))
    refused(plan, [(1, EMAIL), (2, b"x")])
    text = caplog.text
    assert "QUERY_MASKING_FAILED" in text and "synthetic_conn" in text and "eid0123456789abc" in text
    assert EMAIL not in text and "SELECT" not in text


# ---- no raw reference survives -----------------------------------------------------------------------------------------------------
def test_the_raw_buffer_is_emptied_after_masking():
    plan = make_plan(("raw", "FULL_MASK"))
    buffer = [(1, NAME), (2, NAME)]
    raw = RawResultSet(buffer, 2, "e", plan.fingerprint)
    result = masker().mask(plan, raw, connection_name="c", execution_id="e", duration_ms=lambda: 0)
    assert buffer == [] and raw.row_count == 0
    assert all(NAME not in map(str, row[1:2]) for row in result.rows)


def test_the_raw_buffer_is_emptied_after_a_failure():
    plan = make_plan(("raw", "FULL_MASK"))
    buffer = [(1, NAME), (2, b"bad")]
    raw = RawResultSet(buffer, 2, "e", plan.fingerprint)
    with pytest.raises(QueryExecutionError):
        masker().mask(plan, raw, connection_name="c", execution_id="e", duration_ms=lambda: 0)
    assert buffer == [] and raw.row_count == 0


def test_the_raw_result_set_cannot_be_serialised_iterated_or_copied():
    raw = RawResultSet([(EMAIL,)], 1, "e", "f")
    for action in (lambda: list(raw), lambda: len(raw), lambda: raw[0], lambda: pickle.dumps(raw), lambda: copy.copy(raw),
                   lambda: copy.deepcopy(raw), lambda: json.dumps(raw), lambda: setattr(raw, "x", 1), lambda: vars(raw)):
        with pytest.raises((TypeError, AttributeError)):
            action()
    assert EMAIL not in repr(raw) and EMAIL not in str(raw) and EMAIL not in f"{raw}"
    assert raw.consume() == [(EMAIL,)]
    with pytest.raises(RuntimeError):
        raw.consume()


def test_the_package_does_not_export_the_raw_result_set():
    import app.services.query_execution as package

    assert "RawResultSet" not in package.__all__ and not hasattr(package, "RawResultSet")


# ---- the response model ------------------------------------------------------------------------------------------------------------
def test_a_query_result_is_immutable_and_hides_its_values():
    plan = make_plan(("raw", "FULL_MASK"))
    result = mask(plan, [(1, NAME)])
    assert isinstance(result.rows, tuple) and isinstance(result.rows[0], tuple)
    with pytest.raises(Exception):
        result.rows = ()  # frozen dataclass
    with pytest.raises(Exception):
        result.columns[0].masked = True
    text = repr(result) + str(result)
    assert "values=<hidden>" in text and NAME not in text
    assert result.connection_name == "synthetic_conn" and result.execution_id == "eid0123456789abc" and result.duration_ms == 7


def test_the_result_models_validate_their_shape():
    cols = (ColumnMeta(0, "a", False), ColumnMeta(1, "b", True))
    with pytest.raises(ValueError):
        QueryResult("c", "e", cols, ((1,),), 0)
    with pytest.raises(ValueError):
        QueryResult("c", "e", (ColumnMeta(1, "a", False),), (), 0)
    with pytest.raises(ValueError):
        QueryResult("c", "e", cols, [(1, 2)], 0)  # a list of rows is not a tuple of tuples? rows must be tuples
    assert QueryResult("c", "e", cols, ((1, "x"),), 0).masked_positions == (1,)


def test_the_response_has_no_sql_parameters_or_credentials():
    plan = make_plan(("raw",), sql="SELECT c0 FROM super_secret_table WHERE a = 1")
    result = mask(plan, [(1,)])
    blob = json.dumps(result.to_dict())
    assert "super_secret_table" not in blob and "SELECT" not in blob
    assert set(result.to_dict()) == {"execution_id", "connection", "columns", "rows", "row_count", "column_count",
                                     "masked_positions", "duration_ms"}
