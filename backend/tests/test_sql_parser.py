"""Phase 4B.3 - the SELECT-only parser. Synthetic SQL only; nothing is executed and no database is opened."""

from __future__ import annotations

import dataclasses
import logging

import pytest

from app.services.sqlanalysis import ParameterStyle, QueryAnalysisError, QueryErrorCode, parse_query
from app.services.sqlanalysis.parser import MAX_SQL_LENGTH

SENTINEL = "SENTINEL_LITERAL_4B3"
BOTH = ("sqlite", "postgres")

E = QueryErrorCode


def refused(sql, dialect="sqlite") -> QueryAnalysisError:
    with pytest.raises(QueryAnalysisError) as info:
        parse_query(sql, dialect)
    return info.value


# ---- accepted -----------------------------------------------------------------------------------------------------
VALID = [
    "SELECT 1",
    "SELECT a FROM t",
    "SELECT a, b AS c FROM t WHERE a > 1 AND b <> 'x' OR a IS NULL",
    "SELECT t.a FROM t AS t",
    "SELECT DISTINCT a FROM t ORDER BY a DESC LIMIT 10 OFFSET 5",
    "SELECT a, COUNT(*) FROM t GROUP BY a HAVING COUNT(*) > 1",
    "SELECT SUM(a), AVG(a), MIN(a), MAX(a) FROM t",
    "SELECT CASE WHEN a > 1 THEN 'x' ELSE 'y' END FROM t",
    "SELECT COALESCE(a, b), UPPER(a), LOWER(a), LENGTH(a), TRIM(a), ABS(a), ROUND(a, 2) FROM t",
    "SELECT a FROM t INNER JOIN u ON t.a = u.a",
    "SELECT a FROM t LEFT JOIN u ON t.a = u.a",
    "SELECT a FROM t RIGHT JOIN u ON t.a = u.a",
    "SELECT a FROM t FULL OUTER JOIN u ON t.a = u.a",
    "SELECT a FROM t CROSS JOIN u",
    "SELECT a FROM t JOIN u USING (a)",
    "SELECT a FROM (SELECT a FROM t) AS s",
    "SELECT a FROM t WHERE a IN (SELECT a FROM u)",
    "SELECT a FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.a = t.a)",
    "WITH x AS (SELECT a FROM t) SELECT a FROM x",
    "WITH x(c) AS (SELECT a FROM t), y AS (SELECT c FROM x) SELECT c FROM y",
    "SELECT a FROM main.t",
    'SELECT "A b" FROM "T x"',
    "SELECT a FROM t WHERE a BETWEEN 1 AND 3 AND b LIKE 'x%' AND c NOT IN (1, 2)",
    "SELECT CAST(a AS TEXT) FROM t",
    "SELECT a || b FROM t",
    "SELECT a + 1, a - 1, a * 2, a / 2, -a FROM t",
    "SELECT 1;",
    "SELECT a FROM t -- trailing comment",
]


@pytest.mark.parametrize("dialect", BOTH)
@pytest.mark.parametrize("sql", VALID)
def test_valid_select_is_accepted_and_canonical_is_stable(sql, dialect):
    parsed = parse_query(sql, dialect)
    assert parsed.dialect == dialect and parsed.canonical_sql
    again = parse_query(parsed.canonical_sql, dialect)
    assert again.canonical_sql == parsed.canonical_sql  # canonicalisation is idempotent
    assert again.parameters == parsed.parameters
    assert again.fingerprint == parsed.fingerprint


@pytest.mark.parametrize("dialect", BOTH)
def test_comments_never_reach_the_canonical_sql(dialect):
    parsed = parse_query(f"SELECT /* {SENTINEL} */ a FROM t -- {SENTINEL}", dialect)
    assert SENTINEL not in parsed.canonical_sql


@pytest.mark.parametrize("dialect", BOTH)
def test_quoted_identifiers_stay_quoted(dialect):
    parsed = parse_query('SELECT "Weird Name", "Select" FROM "My Table"', dialect)
    assert '"Weird Name"' in parsed.canonical_sql and '"My Table"' in parsed.canonical_sql
    assert '"Select"' in parsed.canonical_sql


def test_trailing_semicolons_are_one_statement():
    assert parse_query("SELECT 1;;", "sqlite").canonical_sql == "SELECT 1"


# ---- parse errors -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("dialect", BOTH)
@pytest.mark.parametrize("sql", ["SELEC 1", "SELECT FROM", "", "   ", "SELECT 'unterminated", "SELECT 1 FROM", "\n\t"])
def test_invalid_sql_is_a_parse_error(sql, dialect):
    assert refused(sql, dialect).error_code is E.SQL_PARSE_ERROR


@pytest.mark.parametrize("value", [None, 5, b"SELECT 1", ["SELECT 1"], object()])
def test_non_string_input_is_a_parse_error(value):
    assert refused(value).error_code is E.SQL_PARSE_ERROR


def test_nul_and_oversized_input_are_refused():
    assert refused("SELECT 1\x00").error_code in (E.SQL_PARSE_ERROR, E.SQL_UNSUPPORTED_FEATURE)
    assert refused("SELECT " + "1," * MAX_SQL_LENGTH + "1").error_code in (E.SQL_PARSE_ERROR, E.SQL_UNSUPPORTED_FEATURE)


def test_unknown_dialect_is_refused():
    assert refused("SELECT 1", "oracle").error_code in (E.SQL_UNSUPPORTED_FEATURE, E.SQL_PARSE_ERROR)


def test_excessive_nesting_is_refused_not_a_crash():
    deep = "SELECT " + "(" * 500 + "1" + ")" * 500
    assert refused(deep).error_code in (E.SQL_PARSE_ERROR, E.SQL_UNSUPPORTED_FEATURE)
    nested = "SELECT a FROM t"
    for _ in range(80):
        nested = f"SELECT a FROM ({nested}) AS s"
    assert refused(nested).error_code in (E.SQL_PARSE_ERROR, E.SQL_UNSUPPORTED_FEATURE)


# ---- statements that are not a single read-only SELECT ------------------------------------------------------------
NOT_ALLOWED = [
    "INSERT INTO t VALUES (1)",
    "INSERT INTO t SELECT * FROM u",
    "UPDATE t SET a = 1",
    "DELETE FROM t",
    "MERGE INTO t USING s ON t.a = s.a WHEN MATCHED THEN DELETE",
    "CREATE TABLE x (a int)",
    "ALTER TABLE t ADD COLUMN b int",
    "DROP TABLE t",
    "TRUNCATE TABLE t",
    "GRANT SELECT ON t TO u",
    "REVOKE SELECT ON t FROM u",
    "PRAGMA table_info(t)",
    "VACUUM",
    "SET x = 1",
    "COPY t TO '/tmp/x'",
    "EXPLAIN SELECT a FROM t",
    "BEGIN",
    "COMMIT",
    "CALL f()",
    "ANALYZE",
    "SELECT 1; SELECT 2",
    "SELECT 1; DROP TABLE x",
    "SELECT 1; -- harmless\nDELETE FROM t",
    "SELECT a INTO b FROM t",
    "SELECT a FROM t FOR UPDATE",
    "SELECT a FROM t FOR SHARE",
]


@pytest.mark.parametrize("dialect", BOTH)
@pytest.mark.parametrize("sql", NOT_ALLOWED)
def test_only_a_single_read_only_select_is_allowed(sql, dialect):
    assert refused(sql, dialect).error_code is E.SQL_STATEMENT_NOT_ALLOWED


@pytest.mark.parametrize("sql", ["ATTACH DATABASE 'x' AS y"])
def test_attach_is_refused_in_sqlite(sql):
    assert refused(sql, "sqlite").error_code is E.SQL_STATEMENT_NOT_ALLOWED


@pytest.mark.parametrize("dialect", BOTH)
@pytest.mark.parametrize(
    "sql",
    [
        "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
        "WITH x AS (INSERT INTO t VALUES (1) RETURNING a) SELECT a FROM x",
        "WITH x AS (UPDATE t SET a = 1 RETURNING a) SELECT a FROM x",
    ],
)
def test_data_modifying_cte_is_refused(sql, dialect):
    assert refused(sql, dialect).error_code in (E.SQL_STATEMENT_NOT_ALLOWED, E.SQL_UNSUPPORTED_FEATURE)


def test_a_statement_that_hides_behind_a_select_is_still_refused():
    # "starts with SELECT" is not the test: the whole input is parsed
    assert refused("SELECT 1; INSERT INTO t VALUES (1)").error_code is E.SQL_STATEMENT_NOT_ALLOWED
    assert refused("select 1 ;\n  update t set a = 1").error_code is E.SQL_STATEMENT_NOT_ALLOWED
    assert refused("/* SELECT */ DELETE FROM t").error_code is E.SQL_STATEMENT_NOT_ALLOWED


# ---- constructs outside the supported subset ----------------------------------------------------------------------
UNSUPPORTED = [
    "(SELECT a FROM t)",
    "SELECT a FROM t UNION SELECT b FROM u",
    "SELECT a FROM t INTERSECT SELECT b FROM u",
    "SELECT a FROM t EXCEPT SELECT b FROM u",
    "SELECT sum(a) OVER (PARTITION BY b) FROM t",
    "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT n FROM r",
    "SELECT a FROM generate_series(1,3) AS g(a)",
    "SELECT a FROM t, LATERAL (SELECT 1) l",
    "SELECT a FROM t NATURAL JOIN u",
    "SELECT a FROM t TABLESAMPLE (10 PERCENT)",
    "SELECT a FROM t FETCH FIRST 5 ROWS ONLY",
    "SELECT DISTINCT ON (a) a FROM t",
    "SELECT pg_read_file('x') FROM t",
    "SELECT load_extension('x')",
    "SELECT * FROM (VALUES (1,2)) AS v(a,b)",
    "SELECT a FROM db.public.t",
    "SELECT a->>'k' FROM t",
    "SELECT a FROM t LIMIT (SELECT 1)",
    "SELECT a FROM t WHERE a = ANY(ARRAY[1,2])",
    "SELECT * EXCLUDE (a) FROM t",
    "SELECT a FROM t GROUP BY ROLLUP(a)",
    "SELECT a FROM t WHERE a GLOB 'x*'",
    "SELECT a FROM t WHERE a REGEXP 'x'",
    "SELECT CURRENT_DATE",
    "SELECT now()",
    "SELECT random()",
]


@pytest.mark.parametrize("dialect", BOTH)
@pytest.mark.parametrize("sql", UNSUPPORTED)
def test_unsupported_constructs_have_a_fixed_category(sql, dialect):
    assert refused(sql, dialect).error_code is E.SQL_UNSUPPORTED_FEATURE


@pytest.mark.parametrize("dialect", BOTH)
def test_unknown_functions_are_never_allowed(dialect):
    assert refused("SELECT some_function(a) FROM t", dialect).error_code is E.SQL_UNSUPPORTED_FEATURE


# ---- dialect specific ---------------------------------------------------------------------------------------------
def test_postgres_cast_operator_is_canonicalised_and_ilike_kept():
    p = parse_query("SELECT a::text FROM t WHERE b ILIKE 'x%'", "postgres")
    assert "CAST(a AS TEXT)" in p.canonical_sql and "ILIKE" in p.canonical_sql


def test_sqlite_ilike_is_rewritten_to_a_portable_form():
    p = parse_query("SELECT a FROM t WHERE b ILIKE 'x%'", "sqlite")
    assert "ILIKE" not in p.canonical_sql


def test_limit_comma_form_is_normalised():
    assert parse_query("SELECT a FROM t LIMIT 1, 2", "sqlite").canonical_sql == "SELECT a FROM t LIMIT 2 OFFSET 1"


def test_dollar_and_at_names_are_not_identifiers_or_parameters():
    for dialect in BOTH:
        assert refused("SELECT a FROM t WHERE a = $1", dialect).error_code is E.SQL_UNSUPPORTED_FEATURE
    assert refused("SELECT a FROM t WHERE a = @p", "sqlite").error_code is E.SQL_UNSUPPORTED_FEATURE


# ---- bound parameters ---------------------------------------------------------------------------------------------
def test_positional_parameters_sqlite():
    p = parse_query("SELECT a FROM t WHERE a = ? AND b = ?", "sqlite")
    assert p.parameters.style is ParameterStyle.POSITIONAL and p.parameters.positional_count == 2
    assert p.canonical_sql.count("?") == 2


def test_named_parameters_sqlite_are_preserved_by_name():
    p = parse_query("SELECT a FROM t WHERE a = :low AND b = :high AND c = :low", "sqlite")
    assert p.parameters.style is ParameterStyle.NAMED and p.parameters.names == ("high", "low")
    assert ":low" in p.canonical_sql and ":high" in p.canonical_sql


def test_postgres_parameter_styles():
    named = parse_query("SELECT a FROM t WHERE a = %(n)s", "postgres")
    assert named.parameters.style is ParameterStyle.NAMED and named.parameters.names == ("n",)
    colon = parse_query("SELECT a FROM t WHERE a = :n AND b = :m", "postgres")
    assert colon.parameters.names == ("m", "n") and colon.parameters.style is ParameterStyle.NAMED
    assert ":n" not in colon.canonical_sql and "%(n)s" in colon.canonical_sql  # documented: names survive, spelling changes
    positional = parse_query("SELECT a FROM t WHERE a = %s AND b = %s", "postgres")
    assert positional.parameters.style is ParameterStyle.POSITIONAL and positional.parameters.positional_count == 2


@pytest.mark.parametrize(
    "sql,dialect",
    [
        ("SELECT a FROM t WHERE a = ? AND b = :x", "sqlite"),  # mixed styles
        ("SELECT a FROM t WHERE a = %s AND b = %(x)s", "postgres"),
        ("SELECT a FROM t WHERE a = ?", "postgres"),  # not a PostgreSQL marker
        ("SELECT a FROM t WHERE a = ? AND b = ?", "postgres"),
        ("SELECT a FROM t WHERE a = @p", "sqlite"),
        ("SELECT a FROM t WHERE a = $1", "postgres"),
    ],
)
def test_unsupported_or_mixed_parameter_styles_are_refused(sql, dialect):
    assert refused(sql, dialect).error_code is E.SQL_UNSUPPORTED_FEATURE


@pytest.mark.parametrize("dialect", BOTH)
def test_parameters_are_never_turned_into_literals(dialect):
    marker = ":city" if dialect == "sqlite" else "%(city)s"
    p = parse_query(f"SELECT a FROM t WHERE city = {marker} LIMIT 5", dialect)
    assert marker in p.canonical_sql
    assert "'" not in p.canonical_sql  # no quoted value was introduced
    assert p.parameters.names == ("city",)


def test_limit_and_offset_may_be_bound_parameters():
    p = parse_query("SELECT a FROM t LIMIT :n OFFSET :m", "sqlite")
    assert p.parameters.names == ("m", "n")


# ---- sanitised errors and logs --------------------------------------------------------------------------------------
HOSTILE = [
    f"SELECT '{SENTINEL}' FROM",
    f"DELETE FROM t WHERE a = '{SENTINEL}'",
    f"SELECT '{SENTINEL}'; SELECT 2",
    f"SELECT some_function('{SENTINEL}') FROM t",
    f"SELECT a FROM t UNION SELECT '{SENTINEL}'",
    f"SELECT '{SENTINEL}' INTO x FROM t",
    f"SELECT a FROM t WHERE a = '{SENTINEL}' AND b = ? AND c = :x",
    f"WITH x AS (DELETE FROM t WHERE a = '{SENTINEL}' RETURNING a) SELECT a FROM x",
]


@pytest.mark.parametrize("dialect", BOTH)
@pytest.mark.parametrize("sql", HOSTILE)
def test_errors_and_logs_never_contain_the_sql(sql, dialect, caplog):
    caplog.set_level(logging.DEBUG)
    logging.getLogger("sqlglot").setLevel(logging.DEBUG)
    err = refused(sql, dialect)
    text = " ".join([str(err), repr(err), err.code, str(err.status_code)])
    assert SENTINEL not in text and SENTINEL not in caplog.text
    assert err.__cause__ is None and err.__context__ is None
    assert not [r for r in caplog.records if SENTINEL in r.getMessage() or SENTINEL in str(r.args)]


def test_error_messages_are_the_fixed_catalogue_text():
    first = refused("SELEC 1")
    second = refused("SELECT FROM")
    assert str(first) == str(second) and first.error_code is E.SQL_PARSE_ERROR


def test_accepted_input_logs_nothing(caplog):
    caplog.set_level(logging.DEBUG)
    parse_query(f"SELECT a FROM t WHERE a = '{SENTINEL}'", "sqlite")
    assert caplog.records == []


def test_parsed_query_hides_the_sql_in_repr_and_str():
    p = parse_query(f"SELECT a FROM t WHERE a = '{SENTINEL}'", "sqlite")
    assert SENTINEL not in repr(p) and SENTINEL not in str(p)
    assert p.fingerprint[:12] in repr(p)


def test_parsed_query_is_immutable():
    p = parse_query("SELECT 1", "sqlite")
    with pytest.raises(dataclasses.FrozenInstanceError):
        p.canonical_sql = "DELETE FROM t"  # type: ignore[misc]


def test_every_error_code_has_a_fixed_message_and_status():
    from app.services.sqlanalysis.errors import fail

    expected = {
        "SQL_PARSE_ERROR", "SQL_STATEMENT_NOT_ALLOWED", "SQL_UNSUPPORTED_FEATURE", "SQL_UNKNOWN_TABLE",
        "SQL_UNKNOWN_COLUMN", "SQL_AMBIGUOUS_COLUMN", "SQL_LINEAGE_INCOMPLETE", "SQL_METADATA_UNAVAILABLE",
        "SQL_POLICY_DENIED", "SQL_MASKING_PLAN_FAILED",
    }
    assert {c.value for c in QueryErrorCode} == expected
    for code in QueryErrorCode:
        err = fail(code)
        assert str(err) and err.error_code is code and 400 <= err.status_code <= 503
