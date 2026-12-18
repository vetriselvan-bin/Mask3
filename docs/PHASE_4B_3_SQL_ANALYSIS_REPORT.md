# Phase 4B.3 – SQL Query Parsing, Column Lineage & Safe Masking Integration

Status: **complete – stopped for review.** No query execution API was added. Phase 4B.4 was **not** started.

## 1. Summary

A new internal library, `backend/app/services/sqlanalysis/`, turns one SQL string into either

* a trusted `MaskingExecutionPlan` (the analysed canonical SQL, its declared bound parameters and, for every result
  column, "raw" or "masked with this `MaskingPlan`"), or
* a fixed, sanitised refusal (`QueryAnalysisError` with one of ten error codes).

It parses with SQLGlot (never regex or string splitting), resolves every output column to the real database columns it
depends on using trusted metadata, asks the existing Phase 4B.2 `PolicyMaskingService` for a decision on every one of
those columns, and refuses the **whole** query if any column is denied or anything is uncertain. It executes nothing
and registers no route.

## 2. Architecture and data flow

```
 sql (str)  ──►  parser.parse_query ──► ParsedQuery  (single SELECT, allow-listed AST, canonical SQL, parameter spec)
                  │  (dialect = the connection's: "sqlite" | "postgres")
 SchemaCatalog ─► lineage.analyze_parsed ─► QueryAnalysis
 (injected)        │   scopes, CTEs, derived tables, joins, aliases, wildcard expansion + explicit rewrite,
                   │   per-output ColumnLineage, referenced-only columns
                   ▼
 CurrentUser + Restriction ─► planner.QueryMaskingPlanner.plan
 (server-made)       │   ONE PolicyMaskingService.resolve_many for every real column
                     │   any DENY / unusable answer ⇒ QueryDeniedError / SQL_MASKING_PLAN_FAILED (no plan)
                     ▼
                MaskingExecutionPlan (immutable, token-protected)
```

| Module | Responsibility | Depends on |
|---|---|---|
| `errors.py` | the ten fixed error codes/messages, `QueryAnalysisError`, `QueryDeniedError` | `app.core.errors` |
| `catalog.py` | `SchemaCatalog` protocol, `StaticCatalog`, `IdentifierRules` (per-dialect identifier matching) | – (pure) |
| `types.py` | immutable models (`ParsedQuery`, `ResolvedTable`, `ResolvedColumn`, `ColumnLineage`, `OutputColumn`, `ReferencedColumn`, `QueryAnalysis`, `OutputTransform`, `MaskingExecutionPlan`) | masking engine / policy enums only |
| `parser.py` | SELECT-only validation, canonical SQL, parameter detection | SQLGlot (pure) |
| `lineage.py` | schema resolver + lineage analyser + wildcard rewrite | `catalog`, `parser`, `types` (pure; no DB session) |
| `planner.py` | policy integration and plan builder | `PolicyMaskingService`, `MaskingEngine`, `most_restrictive` |
| `metadata.py` | `ConnectorCatalog`: the trusted catalog backed by a `DatabaseConnector` + active `ColumnTag` rows | SQLAlchemy, models, connector |
| `service.py` | `SqlMaskingAnalyzer` facade (`analyze`, `plan`) – no execution | the above |

Parsing and lineage are independent of database sessions; the only thing that touches a database is
`ConnectorCatalog`, which is injected. The query executor (Phase 4B.4) is out of scope.

## 3. Files

Created (production): `backend/app/services/sqlanalysis/{__init__,catalog,errors,types,parser,lineage,planner,metadata,service}.py`.

Created (tests): `backend/tests/{sql_fixtures,test_sql_parser,test_sql_lineage,test_sql_planner_security,test_sql_metadata_catalog}.py`.

Created (docs): this report.

Modified: **none.** The policy evaluator, restriction logic, masking transformations, the Phase 4B.1/4B.2 modules, the
migrations, the existing tests and the frontend are unchanged (file timestamps checked; none of them is newer than the
first Phase 4B.3 file, and no module of `policy/`, `masking/`, `scanner/`, `database/` or `api/` references
`sqlanalysis` – a test enforces this). The scratch files created during development were deleted.

## 4. SQLGlot

Installed version **30.40.0**. APIs used: `sqlglot.parse(sql, read=dialect, error_level=ErrorLevel.RAISE)`, the
`sqlglot.expressions` node classes (`exp.Select`, `exp.Column`, `exp.Table`, `exp.Star`, `exp.Placeholder`, `exp.CTE`,
`exp.Subquery`, `exp.Alias`, `exp.Join`, …), `Expression.copy()` / `.args` / `.set()`, and
`Expression.sql(dialect=…, comments=False, unsupported_level=ErrorLevel.RAISE)`. SQLGlot logs the offending SQL when it
falls back to a generic `Command`; a drop-all filter is installed on the `sqlglot` logger so SQL never reaches a log,
and SQLGlot exceptions are never propagated (errors are raised fresh, outside `except` blocks, with no cause/context).

## 5. Supported subset

Exactly **one** `SELECT` statement (trailing `;` allowed), parsed with the connection's dialect, whose every AST node is
on an allow-list:

* projections: columns, `*`, `t.*`, aliases, constants, expressions, scalar subqueries
* `FROM`: tables (optionally `schema.table`, aliased), derived tables, CTEs (`WITH`, with column lists), comma/`CROSS`
  joins, `INNER`/`LEFT`/`RIGHT`/`FULL OUTER` joins with `ON` or `USING`
* `WHERE`, `GROUP BY`, `HAVING`, `ORDER BY` (names, aliases, ordinals), `DISTINCT`, `LIMIT`/`OFFSET` (literal or bound parameter)
* predicates and subqueries: `IN (SELECT …)`, `EXISTS`, correlated subqueries, `BETWEEN`, `LIKE`/`ILIKE`, `IS [NOT] NULL`
* operators: arithmetic, `||`, comparison, `AND`/`OR`/`NOT`, `CASE`, `CAST`/`::`
* functions: `COUNT SUM AVG MIN MAX GROUP_CONCAT LOWER UPPER LENGTH SUBSTRING TRIM COALESCE ABS ROUND NULLIF REPLACE CONCAT CEIL FLOOR`
* quoted identifiers, schema-qualified tables, per-dialect case rules (below)
* bound parameters: SQLite `?` or `:name`; PostgreSQL `%s` or `%(name)s` / `:name`; never mixed

### Unsupported (fixed category, never a fallback to raw SQL)

| Category | Constructs |
|---|---|
| `SQL_STATEMENT_NOT_ALLOWED` | `INSERT UPDATE DELETE MERGE REPLACE`, `CREATE ALTER DROP TRUNCATE`, `GRANT REVOKE`, `PRAGMA ATTACH VACUUM SET COPY EXPLAIN ANALYZE CALL BEGIN COMMIT`, multiple statements, `SELECT … INTO`, locking clauses (`FOR UPDATE/SHARE`) |
| `SQL_UNSUPPORTED_FEATURE` | data-modifying CTEs, `UNION/INTERSECT/EXCEPT`, window functions, recursive CTEs, table functions (`generate_series`), `LATERAL`, `NATURAL JOIN`, `TABLESAMPLE`, `FETCH FIRST`, `DISTINCT ON`, `VALUES`, `ROLLUP/CUBE`, `ANY/ARRAY`, JSON operators, three-part names, any function not listed above (incl. `pg_read_file`, `load_extension`, `now`, `random`, `CURRENT_DATE`), star modifiers (`EXCLUDE/EXCEPT/REPLACE`), non-literal `LIMIT`, mixed or unsupported parameter styles (`$1`, `@p`, PG `?`), unquoted identifiers that are not plain words, input over 20 000 characters / 4 000 nodes / depth 40 |
| `SQL_PARSE_ERROR` | syntactically invalid or empty input, non-string input |

## 6. Lineage behaviour and limitations

* Every relation is a list of columns, each with the set of real columns it depends on and whether it is a bare
  pass-through. **DIRECT** = a bare reference to exactly one real column (through any number of aliases, CTEs and
  derived tables); **DERIVED** = an expression with at least one dependency (all dependencies kept); **CONSTANT** = none
  (`1`, a parameter, `COUNT(*)`).
* A column used only in `WHERE`/`JOIN`/`GROUP BY`/`HAVING`/`ORDER BY` or a predicate subquery is recorded as *referenced*
  (a filter on a hidden column is an oracle for it).
* Select-list aliases are visible in `WHERE/GROUP/HAVING/ORDER`; `ORDER BY` prefers the alias, elsewhere the alias
  and the source column of the same name are *unioned*, so neither reading can hide a dependency.
* CTEs and derived tables see neither siblings nor the outer scope (fail closed); correlated subqueries see their
  enclosing scopes; a CTE shadows a real table of the same name.
* Identifier rules: PostgreSQL – unquoted folds to lower case, quoted is exact; SQLite – always case-insensitive, and two
  catalog names that differ only by case are *ambiguous* (refused).
* Ambiguous / unknown names are errors (`SQL_AMBIGUOUS_COLUMN`, `SQL_UNKNOWN_COLUMN`, `SQL_UNKNOWN_TABLE`). Unqualified
  `JOIN … USING` columns referenced without a qualifier are therefore ambiguous (qualify them).
* Unnamed expressions are named `column_N` (display only; outputs are addressed by **position**, duplicate names allowed).
* Limitations: no set operations, window functions or recursive CTEs (so no lineage through them); a scalar subquery in
  the select list contributes its value dependency to the output and its filter columns to the *referenced* set.

## 7. Wildcard expansion

`*` and `t.*` are expanded from trusted catalog metadata in database column order, one lineage entry and one policy
decision per expanded column. Because the executed text must not depend on a schema that may have changed since the
metadata was read, **every wildcard (at every nesting level) is rewritten into explicit, qualified, quoted columns**
(`customers."email"`); the rewritten SQL is re-parsed (same bound parameters required) and re-analysed, and the two
analyses must be identical, otherwise `SQL_LINEAGE_INCOMPLETE`. The plan's SQL therefore never contains a `*` (other
than `COUNT(*)`): a column added after the analysis is simply not selected. A wildcard that cannot be spelled out (an
unaliased derived table, an unnamed expression column, duplicate column names in one source, a table with no columns) is
refused (`SQL_UNSUPPORTED_FEATURE` / `SQL_METADATA_UNAVAILABLE`) – an unexpanded wildcard plan is never returned.

## 8. Metadata trust model

* **Structure** (schemas, tables, columns, order, types): `DatabaseConnector.list_schemas / list_tables /
  get_table_schema` of the registered connection – metadata queries only. A test records every statement the connector
  runs and asserts none reads a data row.
* **Labels** (detected type, classification): the active `column_tags` row for the column (`lower(connection_name)`,
  `schema_name`, `is_active`), selecting only the label columns. No tag ⇒ `None/None` (the policy layer fails closed:
  `UNCLASSIFIED_DENY`); several active tags (a broken invariant) ⇒ classification `UNAVAILABLE`; a store failure ⇒
  `CatalogUnavailableError` ⇒ `SQL_METADATA_UNAVAILABLE`. Stale/inactive tags and tags of other connections or schemas
  are never used.
* Nothing from the client (classification, detected type, table/column names as truth, masking decisions, roles, risk)
  is consulted: identifiers in the SQL are only *looked up* in the catalog and anything unknown is an error. No sample row
  is read anywhere.
* Existing Phase 4A behaviour is reused as is: when a policy's `detected_type` selector matches a column, that policy
  applies; when none applies, an unclassified / unavailable / unrecognised classification is a DENY for every role and
  nothing is ever assumed `NON_SENSITIVE`.

## 9. Policy integration

* `QueryMaskingPlanner` calls `PolicyMaskingService.resolve_many` **once per query** with a `ColumnContext` for every
  distinct real column (outputs and referenced), the authenticated server-side `CurrentUser` and a server-made
  `Restriction`. It contains no role, precedence or `most_restrictive` logic of its own (a test scans its source).
  Admin has no bypass: raw access needs an explicit ALLOW policy.
* **Any DENY** (policy, default, unknown principal, missing/malformed risk, store failure, failed plan) refuses the whole
  query (`QueryDeniedError`, `SQL_POLICY_DENIED`, with output positions and fixed reason labels only). A denied column is
  never dropped or replaced; there is no partial plan.
* **DIRECT** output: ALLOW ⇒ raw, MASK ⇒ that column's own `MaskingPlan`.
* **DERIVED** output: all sources ALLOW ⇒ raw; any MASK source ⇒ **FULL_MASK** (obtained through the existing
  `most_restrictive` with a FULL_MASK floor and `MaskingEngine.plan_for_decision`), because a partial/format-preserving
  strategy applied to a transformed value can reveal what the column's own masking hides (`SUBSTR(aadhaar, 1, 4)` under
  "keep last 4"). Sensitive mixed with non-sensitive therefore gets the strictest protection; if that plan cannot be built
  the query is refused (`SQL_MASKING_PLAN_FAILED`).
* **Referenced columns** must be ALLOW by default (`allow_masked_predicates=True` tolerates MASK, never DENY).
* A query with no real column (`SELECT 1`, `COUNT(*)`) needs no policy call.
* `MaskingExecutionPlan` can only be created by the planner (private token), is frozen, checks that its SQL matches its
  SHA-256 fingerprint, and hides SQL from `repr`/`str`.

## 10. Parameters

Bound parameters are declared (`QueryParameters`: style, names, count), never interpolated: no value ever enters this
layer. The plan SQL is the analysed **canonical** text regenerated from the validated AST (comments removed) and is
re-parsed to prove it is stable with identical parameters; consumers must execute only `plan.sql`. SQLite `?`/`:name`
are preserved verbatim; the PostgreSQL generator spells `:name` as `%(name)s` (names unchanged – documented). Tests
cover positional, named, mixed (refused), unsupported styles (refused) and that no literal is introduced.

## 11. Fail-closed behaviour and error categories

Every failure path ends in one of the fixed codes below; the message is the fixed catalogue text, raised without a
cause or context; neither errors nor logs contain SQL text, literals, parameter values, identifiers from the query,
PII, secrets, driver text or exception text.

| Code | HTTP-style status | Meaning |
|---|---|---|
| `SQL_PARSE_ERROR` | 400 | not parseable / empty / not a string |
| `SQL_STATEMENT_NOT_ALLOWED` | 400 | not a single read-only SELECT |
| `SQL_UNSUPPORTED_FEATURE` | 400 | outside the supported subset |
| `SQL_UNKNOWN_TABLE` | 400 | table not in the connected schema |
| `SQL_UNKNOWN_COLUMN` | 400 | column not resolvable |
| `SQL_AMBIGUOUS_COLUMN` | 400 | name matches more than one column |
| `SQL_LINEAGE_INCOMPLETE` | 400 | a source could not be established (also any unexpected analysis error) |
| `SQL_METADATA_UNAVAILABLE` | 503 | connector or tag store unavailable |
| `SQL_POLICY_DENIED` | 403 | at least one output/referenced column is denied |
| `SQL_MASKING_PLAN_FAILED` | 500 | policy service answer unusable or a plan could not be built |

## 12. Tests

Commands (from `backend/`, venv Python):

```
.\.venv\Scripts\python.exe -m pytest tests/test_sql_parser.py tests/test_sql_lineage.py tests/test_sql_planner_security.py tests/test_sql_metadata_catalog.py
.\.venv\Scripts\python.exe -m pytest
```

Results (as run):

| File | Tests | Result |
|---|---|---|
| `tests/test_sql_parser.py` | 234 | passed |
| `tests/test_sql_lineage.py` | 64 | passed |
| `tests/test_sql_planner_security.py` | 98 | passed |
| `tests/test_sql_metadata_catalog.py` | 24 | passed |
| **New total** | **420** | **passed** |
| **Full backend suite** | | **3184 passed, 4 skipped** in 123 s (baseline before this phase: 2764 passed, 4 skipped; 2764 + 420 = 3184; no existing test changed) |

Coverage highlights: valid/invalid SQL, multiple statements, every DML/DDL/admin class in both dialects, data-modifying
CTEs, `SELECT INTO`, locking clauses, unsupported syntax, dialect specifics, quoted identifiers, parameter styles;
direct/alias/qualified/unqualified lineage, all join types, nested selects, CTEs (column lists, shadowing, chains),
derived tables, aggregates, `CASE`, wildcards and qualified wildcards (order, rewrite, re-analysis, parameters),
ambiguous/unknown names, duplicate output names, case rules per dialect; security: alias rename, subquery, CTE,
mixed sensitive/non-sensitive, wildcard with sensitive columns, ambiguous lineage, missing scanner metadata, invalid or
unavailable classification, unknown role / look-alike principals, missing or malformed risk, policy-store failure,
masking-plan failure, one denied column among several, no plan on denial, no raw fallback, strict/relaxed predicates,
no secrets/literals/driver text in errors, plans, reprs or logs, no parameter interpolation, immutability, token-protected
plan construction; static checks: pure modules import no DB code, no dynamic code, no SQL execution, no route, no
dependency from policy/masking/scanner/database/api on this package.

## 13. Database and environment protection

Checked after the full run (SHA-256 / timestamps compared to the values recorded before the phase):

| Resource | Result |
|---|---|
| `data/saffron_bank.db` | unchanged (`8E7434D0…A68DCE`) |
| `Dataset/B1_Smart_Data_Masking_PII/sql/sqlite/saffron_bank.db` | unchanged (`8E7434D0…A68DCE`) |
| `data/maskx_meta.db` | unchanged (`3673EDBC…317142`) |
| `.env` | not opened; modification time unchanged (13 Dec 2026 03:09:56 PM) |
| PostgreSQL `saffron_bank` / `maskx_reader`, Docker | not contacted / not touched |
| Frontend | no file modified |

All tests use synthetic SQL/metadata and disposable files under pytest's `tmp_path` (`Settings(_env_file=None)`); no SQL was
run against any banking database and no INSERT/UPDATE/DELETE/DDL/migration was issued anywhere.

## 14. Known limitations

* Feature coverage is deliberately narrow (section 5): set operations, window functions, recursive CTEs, table functions,
  `NATURAL`/`LATERAL` joins and unlisted functions are refused. Security is preferred to coverage.
* Masked columns used in predicates are refused by default (they are an oracle); this is configurable per planner.
* Derived outputs over any masked source become FULL_MASK; aggregates such as `COUNT(masked_column)` are therefore fully
  masked as well (conservative).
* The PostgreSQL canonical SQL rewrites `:name` to `%(name)s` and `?`-style markers are SQLite-only.
* `ConnectorCatalog` snapshots metadata per instance (create one per request). A schema change between the snapshot and
  execution can make the *database* reject the explicit column list; it can never expose an unmasked extra column.
* The analysis proves lineage for the SQL it is given against the catalog it is given; making the executor run
  exactly `plan.sql` with the declared parameters, and apply `outputs[i].plan` to result column *i*, is the next phase's job.
* The metadata snapshot cannot detect a `column_tags` row that is simply wrong; that is the scanner's responsibility.

## 15. Scope statements

* **No query execution API, SQL endpoint or route was added** (a test asserts that no route path matches
  `sql|query|execute|analyse` and that nothing under `app/api` references the package). The library never executes SQL.
* **Phase 4B.4 was not started.**
