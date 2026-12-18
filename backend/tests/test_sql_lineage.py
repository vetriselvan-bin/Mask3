"""Phase 4B.3 - column lineage over synthetic catalogs (no database, no policy, no data)."""

from __future__ import annotations

import pytest

from app.services.sqlanalysis import (
    CatalogUnavailableError,
    OutputKind,
    QueryAnalysisError,
    QueryErrorCode,
    StaticCatalog,
    analyze_query,
    parse_query,
)
from app.services.sqlanalysis.catalog import CatalogColumn as C
from tests.sql_fixtures import CONN, col, pg_catalog, sqlite_catalog

E = QueryErrorCode
SQL = sqlite_catalog()
PG = pg_catalog()


def an(sql, catalog=SQL):
    return analyze_query(sql, catalog)


def srcs(analysis, position=0):
    return [f"{c.table_name}.{c.column_name}" for c in analysis.outputs[position].lineage.sources]


def kinds(analysis):
    return [o.lineage.kind for o in analysis.outputs]


def names(analysis):
    return [o.name for o in analysis.outputs]


def refs(analysis):
    return {f"{r.column.table_name}.{r.column.column_name}": set(r.clauses) for r in analysis.referenced}


def err(sql, catalog=SQL) -> E:
    with pytest.raises(QueryAnalysisError) as info:
        analyze_query(sql, catalog)
    return info.value.error_code


# ---- direct lineage -------------------------------------------------------------------------------------------------
def test_direct_column_keeps_labels_and_position():
    a = an("SELECT email, city FROM customers")
    assert kinds(a) == [OutputKind.DIRECT, OutputKind.DIRECT]
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["customers.city"]
    c = a.outputs[0].lineage.sources[0]
    assert (c.connection_name, c.schema_name, c.detected_type, c.classification) == (CONN, "main", "EMAIL", "PII_HIGH")
    assert [o.position for o in a.outputs] == [0, 1]


def test_alias_keeps_the_source_column_and_sensitivity():
    a = an("SELECT c.aadhaar_no AS identity FROM customers c")
    assert names(a) == ["identity"] and srcs(a) == ["customers.aadhaar_no"]
    assert a.outputs[0].lineage.sources[0].detected_type == "AADHAAR"


def test_alias_that_shadows_another_column_name_cannot_hide_the_source():
    a = an("SELECT aadhaar_no AS city, city AS aadhaar_no FROM customers")
    assert srcs(a, 0) == ["customers.aadhaar_no"] and srcs(a, 1) == ["customers.city"]


def test_qualified_and_unqualified_columns():
    a = an("SELECT c.email, city FROM customers c JOIN branches b ON c.branch_code = b.branch_code")
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["customers.city"]


def test_table_name_still_works_without_alias_and_with_schema():
    assert srcs(an("SELECT customers.email FROM customers")) == ["customers.email"]
    assert srcs(an("SELECT main.customers.email FROM main.customers")) == ["customers.email"]
    assert srcs(an("SELECT customers.email FROM main.customers")) == ["customers.email"]


# ---- joins ------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind", ["JOIN", "INNER JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL OUTER JOIN"])
def test_join_types_resolve_both_sides_and_track_join_columns(kind):
    a = an(f"SELECT c.email, a.balance FROM customers c {kind} accounts a ON a.customer_id = c.customer_id")
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["accounts.balance"]
    assert refs(a) == {"accounts.customer_id": {"JOIN"}, "customers.customer_id": {"JOIN"}}


def test_cross_join_and_comma_join():
    assert srcs(an("SELECT a.balance FROM customers c CROSS JOIN accounts a")) == ["accounts.balance"]
    assert srcs(an("SELECT a.balance FROM customers c, accounts a")) == ["accounts.balance"]


def test_join_using_with_a_qualified_projection():
    a = an("SELECT c.branch_code, b.branch_name FROM customers c JOIN branches b USING (branch_code)")
    assert srcs(a, 0) == ["customers.branch_code"] and srcs(a, 1) == ["branches.branch_name"]
    assert set(refs(a)) == {"customers.branch_code", "branches.branch_code"}


def test_unqualified_column_present_in_two_joined_tables_is_ambiguous():
    assert err("SELECT branch_code FROM customers c JOIN branches b ON c.branch_code = b.branch_code") is E.SQL_AMBIGUOUS_COLUMN
    assert err("SELECT customer_id FROM customers c JOIN accounts a ON c.customer_id = a.customer_id") is E.SQL_AMBIGUOUS_COLUMN


def test_self_join_needs_distinct_aliases_and_resolves_each_side():
    a = an("SELECT x.email, y.city FROM customers x JOIN customers y ON x.customer_id = y.customer_id")
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["customers.city"]
    assert err("SELECT email FROM customers x JOIN customers y ON x.customer_id = y.customer_id") is E.SQL_AMBIGUOUS_COLUMN
    assert err("SELECT x.email FROM customers x JOIN accounts x ON 1 = 1") is E.SQL_AMBIGUOUS_COLUMN


def test_join_condition_with_a_sensitive_column_is_recorded_as_referenced():
    a = an("SELECT b.branch_name FROM customers c JOIN branches b ON c.email = b.manager_email")
    assert refs(a) == {"customers.email": {"JOIN"}, "branches.manager_email": {"JOIN"}}


# ---- nested selects, CTEs, derived tables ------------------------------------------------------------------------------
def test_derived_table_keeps_lineage_through_renames():
    a = an("SELECT s.ident FROM (SELECT aadhaar_no AS ident FROM customers) AS s")
    assert kinds(a) == [OutputKind.DIRECT] and srcs(a) == ["customers.aadhaar_no"]


def test_nested_two_levels():
    a = an("SELECT z.q FROM (SELECT y.p AS q FROM (SELECT email AS p FROM customers) y) z")
    assert srcs(a) == ["customers.email"]


def test_cte_keeps_lineage_and_column_list_renames():
    a = an("WITH x AS (SELECT aadhaar_no AS a FROM customers) SELECT a AS who FROM x")
    assert names(a) == ["who"] and srcs(a) == ["customers.aadhaar_no"] and kinds(a) == [OutputKind.DIRECT]
    b = an("WITH x(p, q) AS (SELECT email, city FROM customers) SELECT p, q FROM x")
    assert srcs(b, 0) == ["customers.email"] and srcs(b, 1) == ["customers.city"]


def test_chained_ctes():
    a = an("WITH x AS (SELECT email AS e FROM customers), y AS (SELECT e AS f FROM x) SELECT f FROM y")
    assert srcs(a) == ["customers.email"]


def test_cte_shadows_a_real_table_of_the_same_name():
    a = an("WITH customers AS (SELECT account_type AS email FROM accounts) SELECT email FROM customers")
    assert srcs(a) == ["accounts.account_type"]  # NOT customers.email


def test_a_cte_cannot_see_a_sibling_declared_later_or_the_outer_scope():
    assert err("WITH a AS (SELECT x FROM b), b AS (SELECT email AS x FROM customers) SELECT x FROM a") is E.SQL_UNKNOWN_TABLE


def test_derived_table_cannot_see_sibling_sources():
    assert err("SELECT s.e FROM customers c, (SELECT c.email AS e) AS s") is E.SQL_UNKNOWN_COLUMN


def test_dependency_survives_an_expression_over_a_subquery_column():
    a = an("SELECT UPPER(s.e) AS shout FROM (SELECT email AS e FROM customers) s")
    assert kinds(a) == [OutputKind.DERIVED] and srcs(a) == ["customers.email"]


# ---- expressions ------------------------------------------------------------------------------------------------------
def test_function_and_cast_are_derived_with_the_dependency():
    a = an("SELECT UPPER(email), CAST(aadhaar_no AS TEXT), email || city FROM customers")
    assert kinds(a) == [OutputKind.DERIVED] * 3
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["customers.aadhaar_no"]
    assert srcs(a, 2) == ["customers.city", "customers.email"]


def test_case_keeps_every_branch_and_the_condition():
    a = an("SELECT CASE WHEN email IS NULL THEN city ELSE full_name END FROM customers")
    assert srcs(a) == ["customers.city", "customers.email", "customers.full_name"]


def test_aggregates_are_derived_and_count_star_is_constant():
    a = an("SELECT MAX(email), SUM(balance), COUNT(*), COUNT(email) FROM customers, accounts")
    assert kinds(a) == [OutputKind.DERIVED, OutputKind.DERIVED, OutputKind.CONSTANT, OutputKind.DERIVED]
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["accounts.balance"] and srcs(a, 3) == ["customers.email"]


def test_constants_and_parameters_depend_on_nothing():
    a = an("SELECT 1, 'x', :p FROM customers")
    assert kinds(a) == [OutputKind.CONSTANT] * 3 and all(not o.lineage.sources for o in a.outputs)


def test_scalar_subquery_in_the_select_list_keeps_its_dependencies():
    a = an("SELECT (SELECT MAX(a2.balance) FROM accounts a2 WHERE a2.customer_id = c.customer_id) FROM customers c")
    assert kinds(a) == [OutputKind.DERIVED]
    assert srcs(a) == ["accounts.balance"]  # the value; the filter columns are tracked as referenced (a filter is an oracle)
    assert refs(a) == {"accounts.customer_id": {"WHERE"}, "customers.customer_id": {"WHERE"}}


def test_unnamed_expressions_get_positional_names():
    assert names(an("SELECT UPPER(email), city, 1 FROM customers")) == ["column_1", "city", "column_3"]


def test_duplicate_output_names_are_kept_and_addressed_by_position():
    a = an("SELECT email AS x, aadhaar_no AS x FROM customers")
    assert names(a) == ["x", "x"] and not a.output_names_unique
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["customers.aadhaar_no"]


def test_distinct_order_group_limit_offset():
    a = an("SELECT DISTINCT city FROM customers GROUP BY city ORDER BY city DESC LIMIT 10 OFFSET 2")
    assert srcs(a) == ["customers.city"] and refs(a) == {"customers.city": {"GROUP BY", "ORDER BY"}}


# ---- predicates are tracked (a filter is an oracle) -----------------------------------------------------------------------
def test_where_having_group_order_columns_are_referenced_not_projected():
    a = an(
        "SELECT city FROM customers WHERE aadhaar_no LIKE '1%' GROUP BY city, email HAVING MAX(full_name) > 'a' "
        "ORDER BY branch_code"
    )
    assert refs(a) == {
        "customers.aadhaar_no": {"WHERE"}, "customers.email": {"GROUP BY"}, "customers.city": {"GROUP BY"},
        "customers.full_name": {"HAVING"}, "customers.branch_code": {"ORDER BY"},
    }
    assert srcs(a) == ["customers.city"]


def test_predicate_subquery_columns_are_referenced():
    a = an("SELECT city FROM customers WHERE customer_id IN (SELECT customer_id FROM accounts WHERE balance > :b)")
    assert refs(a) == {"customers.customer_id": {"WHERE"}, "accounts.customer_id": {"SUBQUERY"}, "accounts.balance": {"WHERE"}}


def test_order_by_and_group_by_ordinals_and_aliases():
    a = an("SELECT email AS e, city FROM customers ORDER BY 1, e")
    assert srcs(a, 0) == ["customers.email"]
    assert "customers.email" in refs(a) and "ORDER BY" in refs(a)["customers.email"]
    assert err("SELECT email FROM customers ORDER BY 2") is E.SQL_UNSUPPORTED_FEATURE
    assert err("SELECT email FROM customers GROUP BY 0") is E.SQL_UNSUPPORTED_FEATURE


def test_where_alias_cannot_hide_a_column():
    # in WHERE, ``city`` could mean the output alias or the source column: both dependencies are recorded
    a = an("SELECT aadhaar_no AS city FROM customers WHERE city = 'x'")
    assert set(refs(a)) == {"customers.aadhaar_no", "customers.city"}


# ---- wildcards --------------------------------------------------------------------------------------------------------
CUSTOMER_COLUMNS = ["customer_id", "full_name", "email", "aadhaar_no", "branch_code", "city"]


def test_star_expands_in_database_column_order():
    a = an("SELECT * FROM customers")
    assert names(a) == CUSTOMER_COLUMNS
    assert [srcs(a, i) for i in range(6)] == [[f"customers.{c}"] for c in CUSTOMER_COLUMNS]
    assert [o.position for o in a.outputs] == list(range(6))


def test_qualified_star_and_mixed_projection():
    a = an("SELECT c.*, a.balance FROM customers c JOIN accounts a ON a.customer_id = c.customer_id")
    assert names(a) == CUSTOMER_COLUMNS + ["balance"] and srcs(a, 6) == ["accounts.balance"]


def test_star_over_a_join_covers_every_table_in_order():
    a = an("SELECT * FROM branches b JOIN accounts a ON 1 = 1")
    assert names(a) == ["branch_code", "branch_name", "manager_email", "account_id", "customer_id", "account_type", "balance"]


def test_star_through_derived_table_and_cte():
    a = an("SELECT * FROM (SELECT email, city FROM customers) s")
    assert names(a) == ["email", "city"] and srcs(a, 0) == ["customers.email"]
    b = an("WITH x AS (SELECT * FROM customers) SELECT * FROM x")
    assert names(b) == CUSTOMER_COLUMNS and srcs(b, 3) == ["customers.aadhaar_no"]


def test_the_canonical_sql_of_a_wildcard_query_has_no_wildcard():
    for sql in (
        "SELECT * FROM customers",
        "SELECT c.* FROM customers c",
        "SELECT * FROM (SELECT * FROM customers) s",
        "WITH x AS (SELECT * FROM customers) SELECT * FROM x",
        "SELECT 1 FROM customers WHERE customer_id IN (SELECT customer_id FROM (SELECT * FROM accounts) q)",
    ):
        sql_out = an(sql).query.canonical_sql
        assert "*" not in sql_out.replace("COUNT(*)", ""), sql_out


def test_expanded_wildcard_is_explicit_quoted_and_qualified():
    p = an("SELECT * FROM customers").query.canonical_sql
    assert p.startswith('SELECT customers."customer_id", customers."full_name"') and 'customers."aadhaar_no"' in p
    q = an("SELECT c.* FROM customers c").query.canonical_sql
    assert 'c."email"' in q


def test_the_rewritten_sql_re_analyses_to_the_same_lineage():
    first = an("SELECT c.*, a.balance FROM customers c JOIN accounts a ON a.customer_id = c.customer_id WHERE c.email = ?")
    again = analyze_query(first.query.canonical_sql, SQL)
    assert again.query.canonical_sql == first.query.canonical_sql
    assert [(o.name, o.lineage.sources) for o in again.outputs] == [(o.name, o.lineage.sources) for o in first.outputs]
    assert again.query.parameters == first.query.parameters


def test_wildcard_over_a_column_added_after_analysis_cannot_return_it_unmasked():
    # the executed text lists exactly the columns that were analysed; a column added later is simply not selected
    sql = an("SELECT * FROM customers").query.canonical_sql
    assert "extra_column" not in sql and sql.count('customers."') == 6


def test_wildcard_cannot_be_spelled_for_an_unnamed_source_so_it_is_refused():
    assert err("SELECT * FROM (SELECT UPPER(email) FROM customers) s") is E.SQL_UNSUPPORTED_FEATURE  # unnamed expression column
    assert err("SELECT * FROM (SELECT c.email, d.email FROM customers c JOIN customers d ON 1 = 1) s") is E.SQL_UNSUPPORTED_FEATURE
    assert err("SELECT * FROM (SELECT email AS x, city AS x FROM customers) s") is E.SQL_UNSUPPORTED_FEATURE


def test_star_without_a_from_or_unknown_qualifier_is_refused():
    assert err("SELECT *") is E.SQL_LINEAGE_INCOMPLETE
    assert err("SELECT z.* FROM customers c") is E.SQL_UNKNOWN_TABLE


def test_star_anywhere_but_the_select_list_or_count_is_refused():
    assert err("SELECT UPPER(*) FROM customers") is E.SQL_UNSUPPORTED_FEATURE
    assert err("SELECT 1 FROM customers WHERE * = 1") is E.SQL_UNSUPPORTED_FEATURE


def test_star_with_modifiers_and_aliased_qualified_star_are_refused():
    assert err("SELECT * EXCLUDE (email) FROM customers", PG) is E.SQL_UNSUPPORTED_FEATURE
    assert err("SELECT c.* AS x FROM customers c") is E.SQL_UNSUPPORTED_FEATURE


def test_wildcard_query_parameters_survive_the_rewrite():
    a = an("SELECT * FROM customers WHERE city = :c AND email <> :e")
    assert a.query.parameters.names == ("c", "e") and ":c" in a.query.canonical_sql
    b = an("SELECT * FROM customers WHERE city = ? AND email <> ?")
    assert b.query.parameters.positional_count == 2 and b.query.canonical_sql.count("?") == 2


# ---- unknown / ambiguous --------------------------------------------------------------------------------------------------
def test_unknown_table_column_and_schema():
    assert err("SELECT email FROM nowhere") is E.SQL_UNKNOWN_TABLE
    assert err("SELECT nope FROM customers") is E.SQL_UNKNOWN_COLUMN
    assert err("SELECT c.nope FROM customers c") is E.SQL_UNKNOWN_COLUMN
    assert err("SELECT email FROM other_schema.customers") is E.SQL_UNKNOWN_TABLE
    assert err("SELECT email FROM main.nowhere") is E.SQL_UNKNOWN_TABLE


def test_unknown_qualifier_is_an_error_not_a_guess():
    assert err("SELECT z.email FROM customers c") is E.SQL_UNKNOWN_COLUMN
    assert err("SELECT customers.email FROM customers c") is E.SQL_UNKNOWN_COLUMN  # the alias hides the table name
    assert err("SELECT z.* FROM customers c") is E.SQL_UNKNOWN_TABLE


def test_a_reference_to_an_inner_alias_from_outside_is_refused():
    assert err("SELECT a.balance FROM customers c WHERE c.customer_id IN (SELECT a.customer_id FROM accounts a)") \
        is E.SQL_UNKNOWN_COLUMN


def test_correlated_subquery_resolves_outer_columns():
    a = an("SELECT c.city FROM customers c WHERE EXISTS (SELECT 1 FROM accounts a WHERE a.customer_id = c.customer_id)")
    assert {"accounts.customer_id", "customers.customer_id"} <= set(refs(a))
    assert srcs(a) == ["customers.city"]


def test_inner_names_shadow_outer_names_in_a_subquery():
    a = an("SELECT c.city FROM customers c WHERE c.customer_id IN (SELECT customer_id FROM accounts)")
    assert "accounts.customer_id" in refs(a)


# ---- identifier rules per dialect -----------------------------------------------------------------------------------------
def test_sqlite_identifiers_are_case_insensitive():
    a = an('SELECT EMAIL, "Email", CUSTOMERS.City FROM Customers')
    assert srcs(a, 0) == ["customers.email"] and srcs(a, 1) == ["customers.email"] and srcs(a, 2) == ["customers.city"]


def test_sqlite_two_catalog_names_differing_only_by_case_are_ambiguous():
    cat = StaticCatalog(CONN, "sqlite", "main", {"main": {"T": [col("A")], "t": [col("a", "EMAIL", "PII_HIGH")]}})
    assert err("SELECT a FROM t", cat) is E.SQL_UNKNOWN_TABLE  # refused rather than guessing which table was meant
    both = StaticCatalog(CONN, "sqlite", "main", {"main": {"t": [col("a"), col("A", "EMAIL", "PII_HIGH")]}})
    assert err("SELECT a FROM t", both) is E.SQL_AMBIGUOUS_COLUMN
    assert err("SELECT * FROM t", both) is E.SQL_UNSUPPORTED_FEATURE


def test_postgres_unquoted_folds_to_lower_and_quoted_is_exact():
    assert srcs(an('SELECT "CardNo" FROM public."Cards"', PG)) == ["Cards.CardNo"]
    assert srcs(an("SELECT EMAIL FROM CUSTOMERS", PG)) == ["customers.email"]
    assert err("SELECT cardno FROM public.\"Cards\"", PG) is E.SQL_UNKNOWN_COLUMN  # unquoted folds to cardno
    assert err('SELECT "CARDNO" FROM public."Cards"', PG) is E.SQL_UNKNOWN_COLUMN
    assert err("SELECT * FROM cards", PG) is E.SQL_UNKNOWN_TABLE  # folds to "cards"; only "Cards" exists
    assert err('SELECT "EMAIL" FROM customers', PG) is E.SQL_UNKNOWN_COLUMN


def test_postgres_schema_qualified_tables_and_default_schema():
    assert srcs(an("SELECT c.email FROM staging.customers c", PG)) == ["customers.email"]
    a = an("SELECT c.email FROM staging.customers c", PG)
    assert a.outputs[0].lineage.sources[0].schema_name == "staging"
    b = an("SELECT email FROM customers", PG)
    assert b.outputs[0].lineage.sources[0].schema_name == "public"
    assert [t.schema_name for t in an("SELECT s.email FROM staging.customers s JOIN public.customers p ON 1 = 1", PG).tables] \
        == ["staging", "public"]


def test_same_table_name_in_two_schemas_is_not_confused():
    a = an("SELECT s.email, p.email FROM staging.customers s JOIN public.customers p ON s.customer_id = p.customer_id", PG)
    assert {c.schema_name for o in a.outputs for c in o.lineage.sources} == {"staging", "public"}
    assert err("SELECT email FROM staging.customers s JOIN public.customers p ON 1 = 1", PG) is E.SQL_AMBIGUOUS_COLUMN


# ---- catalog problems -----------------------------------------------------------------------------------------------------
class _Broken:
    connection_name, dialect, default_schema = CONN, "sqlite", "main"

    def schema_names(self):
        raise CatalogUnavailableError()

    def table_names(self, schema):
        raise CatalogUnavailableError()

    def get_table(self, schema, table):
        raise CatalogUnavailableError()


def test_an_unavailable_catalog_is_a_fixed_metadata_error():
    assert err("SELECT email FROM customers", _Broken()) is E.SQL_METADATA_UNAVAILABLE


def test_a_hostile_catalog_exception_never_escapes_raw():
    class Hostile(_Broken):
        def schema_names(self):
            raise RuntimeError("SENTINEL driver text SELECT secret")

    with pytest.raises(QueryAnalysisError) as info:
        analyze_query("SELECT email FROM customers", Hostile())
    assert "SENTINEL" not in str(info.value) and info.value.error_code in (E.SQL_METADATA_UNAVAILABLE, E.SQL_LINEAGE_INCOMPLETE)


def test_not_a_catalog_and_a_dialect_mismatch_are_refused():
    assert err("SELECT 1", object()) is E.SQL_METADATA_UNAVAILABLE
    from app.services.sqlanalysis import analyze_parsed

    with pytest.raises(QueryAnalysisError) as info:
        analyze_parsed(parse_query("SELECT email FROM customers", "postgres"), SQL)
    assert info.value.error_code is E.SQL_UNSUPPORTED_FEATURE


def test_analysis_results_are_immutable_and_carry_no_sql_text_in_repr():
    import dataclasses

    a = an("SELECT email FROM customers WHERE city = 'SENTINEL_LITERAL'")
    assert "SENTINEL_LITERAL" not in repr(a.query)
    with pytest.raises(dataclasses.FrozenInstanceError):
        a.outputs = ()  # type: ignore[misc]


def test_the_callers_ast_is_not_modified_by_the_wildcard_rewrite():
    parsed = parse_query("SELECT * FROM customers", "sqlite")
    before = parsed.canonical_sql
    from app.services.sqlanalysis import analyze_parsed

    analyze_parsed(parsed, SQL)
    assert parsed.canonical_sql == before and "*" in parsed.canonical_sql and parsed.expression.sql().count("*") == 1


def test_a_table_with_no_columns_cannot_produce_a_wildcard_plan():
    cat = StaticCatalog(CONN, "sqlite", "main", {"main": {"empty": []}})
    assert err("SELECT * FROM empty", cat) in (
        E.SQL_UNSUPPORTED_FEATURE, E.SQL_LINEAGE_INCOMPLETE, E.SQL_UNKNOWN_TABLE, E.SQL_METADATA_UNAVAILABLE
    )
