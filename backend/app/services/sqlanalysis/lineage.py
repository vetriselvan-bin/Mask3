"""Schema resolution and column lineage (Phase 4B.3): ``ParsedQuery`` + trusted catalog -> ``QueryAnalysis``.

Pure: the only input besides the AST is the injected ``SchemaCatalog``; there is no database session, no policy and no
value. Every table is matched against the catalog and every column against the catalog's columns; nothing is guessed.
Whatever cannot be resolved with certainty raises a fixed ``QueryAnalysisError`` and ends the analysis:

* unknown table / schema / column, ambiguous (several candidates) names, duplicate source aliases
* wildcards that cannot be expanded, CTE / derived-table column lists of the wrong size
* anything outside the supported subset (the parser already refuses everything not on its allow-list)

How lineage is tracked
----------------------
Every relation (a base table, a CTE, a derived table) is a list of columns, each knowing the REAL catalog columns it
depends on (``deps``) and whether it is a bare pass-through of exactly one real column (``direct``). A reference to a CTE
or derived-table column therefore inherits the lineage of the expression behind it, however many aliases, subqueries or
CTEs lie in between. An output is

* DIRECT   - a bare reference whose lineage is a pass-through of one real column,
* DERIVED  - any other expression with at least one real-column dependency (function, CASE, CAST, arithmetic,
             aggregate, scalar subquery ...): ALL of its dependencies are kept,
* CONSTANT - an expression without real-column dependency (literal, parameter, ``COUNT(*)``).

Columns used only OUTSIDE the result (WHERE / JOIN / GROUP BY / HAVING / ORDER BY / predicate subqueries) are collected
as ``referenced`` columns: they cannot appear in the result but can reveal data (a filter is an oracle), so the planner
treats them like sources.

Scoping: a correlated subquery sees the scopes around it; CTEs and derived tables do not see sibling FROM items (a
reference that would need that fails closed as unknown). Select-list aliases may be used in WHERE / GROUP BY / HAVING /
ORDER BY; when an alias and a source column share the name, BOTH are treated as dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from sqlglot import expressions as exp

from app.services.sqlanalysis.catalog import (
    CatalogTable,
    CatalogUnavailableError,
    IdentifierRules,
    SchemaCatalog,
)
from app.services.sqlanalysis.errors import QueryAnalysisError, QueryErrorCode, fail
from app.services.sqlanalysis.parser import generate_sql, parse_query
from app.services.sqlanalysis.types import (
    ColumnLineage,
    LineageStatus,
    OutputColumn,
    OutputKind,
    ParsedQuery,
    QueryAnalysis,
    ReferencedColumn,
    ResolvedColumn,
    ResolvedTable,
)

MAX_OUTPUT_COLUMNS = 1_000
MAX_SOURCES_PER_SCOPE = 30
MAX_TABLES = 40

SELECT, WHERE, JOIN, GROUP, HAVING, ORDER, SUBQUERY = "SELECT", "WHERE", "JOIN", "GROUP BY", "HAVING", "ORDER BY", "SUBQUERY"
_ALIAS_VISIBLE = {WHERE, GROUP, HAVING, ORDER}


@dataclass(frozen=True)
class _Col:
    name: str  # result-column name (display only)
    key: str | None  # comparison key; None: the column cannot be referenced by name
    deps: frozenset[ResolvedColumn]
    direct: bool  # a bare pass-through of exactly one real column


@dataclass(frozen=True)
class _Rel:
    columns: tuple[_Col, ...]


@dataclass
class _Source:
    key: str | None  # the name this source is referenced by (alias, else table name); None: unnamed derived table
    rel: _Rel
    schema_name: str | None = None  # base tables only (for ``schema.table.column`` references)
    qualifier: Any = None  # the identifier as written (alias, else table name); used to spell explicit columns


@dataclass
class _Scope:
    parent: "_Scope | None"
    sources: list[_Source]
    outputs: list[_Col] | None = None


@dataclass(frozen=True)
class _Ref:
    deps: frozenset[ResolvedColumn]
    direct: bool = False
    name: str | None = None
    key: str | None = None


def _unwrap(node: Any) -> Any:
    while isinstance(node, (exp.Paren, exp.Alias)):
        node = node.this
    return node


class _Analyzer:
    def __init__(self, catalog: SchemaCatalog, rules: IdentifierRules) -> None:
        self.catalog = catalog
        self.rules = rules
        self._tables: dict[tuple[str, str], tuple[tuple[ResolvedColumn, ...], str, str]] = {}
        self.table_order: list[ResolvedTable] = []
        self.referenced: dict[ResolvedColumn, set[str]] = {}
        self.rewrites: list[tuple[exp.Select, list[exp.Expression]]] = []  # selects whose wildcards become explicit

    # ------------------------------------------------------------------ catalog access
    def _catalog(self, fn: Callable[..., Any], *args: Any) -> Any:
        """Run a catalog call; ANY failure is a fixed ``SQL_METADATA_UNAVAILABLE`` (the catalog's text is discarded)."""
        ok = False
        result: Any = None
        try:
            result = fn(*args)
            ok = True
        except Exception:  # noqa: BLE001
            ok = False
        if not ok:
            raise fail(QueryErrorCode.SQL_METADATA_UNAVAILABLE)
        return result

    def _ident(self, node: exp.Identifier) -> tuple[str, bool]:
        return node.this, bool(node.args.get("quoted"))

    # ------------------------------------------------------------------ relations
    def _base_table(self, table: exp.Table, ctes: dict[str, _Rel]) -> _Source:
        name, quoted = self._ident(table.this)
        alias = table.args.get("alias")
        db = table.args.get("db")
        key = self.rules.written_key(name, quoted)
        qualifier = alias.this if alias is not None else table.this
        if db is None and key in ctes:  # a CTE shadows a real table of the same name
            return _Source(self._alias_key(alias) if alias is not None else key, ctes[key], qualifier=qualifier)
        if db is not None:
            schemas = self._catalog(lambda: list(self.catalog.schema_names()))
            schema, ambiguous = self.rules.match(*self._ident(db), schemas)
        else:
            schema, ambiguous = self._catalog(lambda: self.catalog.default_schema), False
        if schema is None or ambiguous:
            raise fail(QueryErrorCode.SQL_UNKNOWN_TABLE)
        names = self._catalog(lambda: list(self.catalog.table_names(schema)))
        actual, ambiguous = self.rules.match(name, quoted, names)
        if actual is None or ambiguous:
            raise fail(QueryErrorCode.SQL_UNKNOWN_TABLE)
        columns, schema_name, table_name = self._load_table(schema, actual)
        rel = _Rel(tuple(
            _Col(c.column_name, self.rules.stored_key(c.column_name), frozenset({c}), True) for c in columns
        ))
        source_key = self._alias_key(alias) if alias is not None else self.rules.stored_key(table_name)
        return _Source(source_key, rel, schema_name=schema_name, qualifier=qualifier)

    def _alias_key(self, alias: exp.TableAlias) -> str:
        ident = alias.this
        if not isinstance(ident, exp.Identifier):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        return self.rules.written_key(*self._ident(ident))

    def _load_table(self, schema: str, table: str) -> tuple[tuple[ResolvedColumn, ...], str, str]:
        cached = self._tables.get((schema, table))
        if cached is not None:
            return cached
        catalog_table = self._catalog(self.catalog.get_table, schema, table)
        if not isinstance(catalog_table, CatalogTable) or not catalog_table.columns:
            raise fail(QueryErrorCode.SQL_METADATA_UNAVAILABLE)
        if len(self._tables) >= MAX_TABLES:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        connection = self.catalog.connection_name
        columns = []
        for ordinal, c in enumerate(catalog_table.columns, start=1):
            if not isinstance(c.name, str) or not c.name:
                raise fail(QueryErrorCode.SQL_METADATA_UNAVAILABLE)
            columns.append(ResolvedColumn(
                connection, schema, table, c.name, ordinal, str(c.normalized_type), c.detected_type, c.classification,
            ))
        entry = (tuple(columns), schema, table)
        self._tables[(schema, table)] = entry
        self.table_order.append(ResolvedTable(connection, schema, table))
        return entry

    def _source(self, node: Any, ctes: dict[str, _Rel]) -> _Source:
        if isinstance(node, exp.Table):
            return self._base_table(node, ctes)
        if isinstance(node, exp.Subquery):  # derived table: sees no sibling FROM item and no outer scope (fails closed)
            rel = self.analyze_select(node.this, None, ctes)
            alias = node.args.get("alias")
            key = None
            if alias is not None:
                key = self._alias_key(alias)
                rel = self._rename(rel, alias)
            return _Source(key, rel, qualifier=alias.this if alias is not None else None)
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)

    def _rename(self, rel: _Rel, alias: exp.TableAlias) -> _Rel:
        names = alias.args.get("columns") or []
        if not names:
            return rel
        if len(names) != len(rel.columns) or any(not isinstance(n, exp.Identifier) for n in names):
            raise fail(QueryErrorCode.SQL_LINEAGE_INCOMPLETE)
        return _Rel(tuple(
            _Col(self.rules.display(*self._ident(n)), self.rules.written_key(*self._ident(n)), c.deps, c.direct)
            for n, c in zip(names, rel.columns)
        ))

    # ------------------------------------------------------------------ queries
    def analyze_select(self, select: exp.Select, parent: _Scope | None, ctes: dict[str, _Rel]) -> _Rel:
        env = dict(ctes)
        with_ = select.args.get("with_")
        if with_ is not None:
            seen: set[str] = set()
            for cte in with_.expressions:
                alias = cte.args["alias"]
                key = self._alias_key(alias)
                if key in seen:
                    raise fail(QueryErrorCode.SQL_LINEAGE_INCOMPLETE)
                seen.add(key)
                env[key] = self._rename(self.analyze_select(cte.this, None, env), alias)

        scope = _Scope(parent, [])
        from_ = select.args.get("from_")
        if from_ is not None:
            self._add_source(scope, self._source(from_.this, env))
        for join in select.args.get("joins") or []:
            source = self._source(join.this, env)
            self._add_source(scope, source)
            on = join.args.get("on")
            if on is not None:
                self._walk(on, scope, env, JOIN)
            for ident in join.args.get("using") or []:
                self._using(ident, scope, source)

        outputs: list[_Col] = []
        explicit: list[exp.Expression] = []
        has_wildcard = False
        for expression in select.args["expressions"]:
            cols, nodes = self._projection(expression, scope, env, len(outputs))
            outputs.extend(cols)
            explicit.extend(nodes)
            has_wildcard = has_wildcard or not (len(nodes) == 1 and nodes[0] is expression)
            if len(outputs) > MAX_OUTPUT_COLUMNS:
                raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        if has_wildcard:
            self.rewrites.append((select, explicit))
        if not outputs:
            raise fail(QueryErrorCode.SQL_LINEAGE_INCOMPLETE)
        scope.outputs = outputs

        where = select.args.get("where")
        if where is not None:
            self._walk(where.this, scope, env, WHERE)
        group = select.args.get("group")
        if group is not None:
            for e in group.expressions:
                self._ordinal_or_walk(e, scope, env, GROUP)
        having = select.args.get("having")
        if having is not None:
            self._walk(having.this, scope, env, HAVING)
        order = select.args.get("order")
        if order is not None:
            for e in order.expressions:
                self._ordinal_or_walk(e.this if isinstance(e, exp.Ordered) else e, scope, env, ORDER)
        return _Rel(tuple(outputs))

    def _add_source(self, scope: _Scope, source: _Source) -> None:
        if len(scope.sources) >= MAX_SOURCES_PER_SCOPE:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        if source.key is not None and any(s.key == source.key for s in scope.sources):
            raise fail(QueryErrorCode.SQL_AMBIGUOUS_COLUMN)  # two FROM items with the same name
        scope.sources.append(source)

    def _using(self, ident: Any, scope: _Scope, right: _Source) -> None:
        key = self.rules.written_key(*self._ident(ident))
        right_hits = [c for c in right.rel.columns if c.key == key]
        left_hits = [c for s in scope.sources if s is not right for c in s.rel.columns if c.key == key]
        if len(right_hits) > 1:
            raise fail(QueryErrorCode.SQL_AMBIGUOUS_COLUMN)
        if not right_hits or not left_hits:
            raise fail(QueryErrorCode.SQL_UNKNOWN_COLUMN)
        for hit in right_hits + left_hits:
            self._note(hit.deps, JOIN)

    # ------------------------------------------------------------------ projections
    def _explicit(self, source: _Source) -> tuple[list[_Col], list[exp.Expression]]:
        """The columns of ``source`` and the explicit, qualified, quoted column references that replace a wildcard.

        A column that cannot be spelled unambiguously (no name, a duplicated name, an unnamed source) makes the
        wildcard unsupported: the query is refused rather than left with a ``*`` whose expansion could change later."""
        keys = [c.key for c in source.rel.columns]
        if (
            source.qualifier is None
            or not source.rel.columns
            or any(k is None for k in keys)
            or len(set(keys)) != len(keys)
        ):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        nodes = [
            exp.Column(this=exp.Identifier(this=c.name, quoted=True), table=source.qualifier.copy())
            for c in source.rel.columns
        ]
        return list(source.rel.columns), nodes

    def _projection(
        self, node: Any, scope: _Scope, env: dict[str, _Rel], position: int
    ) -> tuple[list[_Col], list[exp.Expression]]:
        inner = _unwrap(node)
        if isinstance(inner, exp.Star) and node is inner:
            if not scope.sources:
                raise fail(QueryErrorCode.SQL_LINEAGE_INCOMPLETE)
            cols: list[_Col] = []
            nodes: list[exp.Expression] = []
            for s in scope.sources:
                c, n = self._explicit(s)
                cols.extend(c)
                nodes.extend(n)
            return cols, nodes
        if isinstance(inner, exp.Column) and isinstance(inner.this, exp.Star):
            if node is not inner:
                raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)  # (t.*) AS x
            return self._explicit(self._qualified_source(inner, scope))

        alias = node.args["alias"] if isinstance(node, exp.Alias) else None
        if isinstance(inner, exp.Column):
            ref = self._resolve_column(inner, scope, SELECT)
            name, key = ref.name, ref.key
            deps, direct = ref.deps, ref.direct
        else:
            deps, direct, name, key = self._walk(inner, scope, env, SELECT), False, None, None
        if alias is not None:
            name = self.rules.display(*self._ident(alias))
            key = self.rules.written_key(*self._ident(alias))
        if name is None:
            name = f"column_{position + 1}"
        return [_Col(name, key, frozenset(deps), direct)], [node]

    def _qualified_source(self, column: exp.Column, scope: _Scope) -> _Source:
        table = column.args.get("table")
        if table is None:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        found = self._find_sources(scope, table, column.args.get("db"))
        if len(found) != 1:
            raise fail(QueryErrorCode.SQL_UNKNOWN_TABLE if not found else QueryErrorCode.SQL_AMBIGUOUS_COLUMN)
        return found[0]

    def _find_sources(self, level: _Scope, table: exp.Identifier, db: Any) -> list[_Source]:
        key = self.rules.written_key(*self._ident(table))
        hits = [s for s in level.sources if s.key == key]
        if db is not None:
            hits = [
                s for s in hits
                if s.schema_name is not None and self.rules.match(*self._ident(db), [s.schema_name])[0] is not None
            ]
        return hits

    # ------------------------------------------------------------------ expressions
    def _note(self, deps: frozenset[ResolvedColumn] | set[ResolvedColumn], clause: str) -> None:
        for dep in deps:
            self.referenced.setdefault(dep, set()).add(clause)

    def _ordinal_or_walk(self, node: Any, scope: _Scope, env: dict[str, _Rel], clause: str) -> None:
        if isinstance(node, exp.Literal) and not node.is_string:  # GROUP BY 1 / ORDER BY 2: an output position
            try:
                index = int(node.this)
            except ValueError:
                raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE) from None
            outputs = scope.outputs or []
            if not 1 <= index <= len(outputs):
                raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
            self._note(outputs[index - 1].deps, clause)
            return
        self._walk(node, scope, env, clause)

    def _walk(self, node: Any, scope: _Scope, env: dict[str, _Rel], clause: str) -> frozenset[ResolvedColumn]:
        """Real columns ``node`` depends on. Outside the select list every dependency is also recorded as referenced."""
        if isinstance(node, exp.Column):
            if isinstance(node.this, exp.Star):
                raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
            return self._resolve_column(node, scope, clause).deps
        if isinstance(node, exp.Select) or isinstance(node, exp.Subquery):
            inner = node if isinstance(node, exp.Select) else node.this
            rel = self.analyze_select(inner, scope, env)
            deps = frozenset(d for c in rel.columns for d in c.deps)
            if clause != SELECT:
                self._note(deps, clause if clause != WHERE else SUBQUERY)
            return deps
        if isinstance(node, exp.Star):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)  # a wildcard anywhere but a projection or COUNT(*)
        deps: set[ResolvedColumn] = set()
        for child in self._children(node):
            if isinstance(node, exp.Count) and isinstance(child, exp.Star):
                continue  # COUNT(*) touches no column's value
            deps |= self._walk(child, scope, env, clause)
        return frozenset(deps)

    @staticmethod
    def _children(node: exp.Expression) -> list[exp.Expression]:
        out: list[exp.Expression] = []
        for value in node.args.values():
            if isinstance(value, exp.Expression):
                out.append(value)
            elif isinstance(value, list):
                out.extend(v for v in value if isinstance(v, exp.Expression))
        return out

    def _resolve_column(self, node: exp.Column, scope: _Scope, clause: str) -> _Ref:
        name, quoted = self._ident(node.this)
        key = self.rules.written_key(name, quoted)
        table, db = node.args.get("table"), node.args.get("db")
        if db is not None and table is None:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        level: _Scope | None = scope
        while level is not None:
            if table is not None:
                found = self._find_sources(level, table, db)
                if len(found) > 1:
                    raise fail(QueryErrorCode.SQL_AMBIGUOUS_COLUMN)
                if found:
                    hits = [c for c in found[0].rel.columns if c.key == key]
                    if not hits:
                        raise fail(QueryErrorCode.SQL_UNKNOWN_COLUMN)
                    if len(hits) > 1:
                        raise fail(QueryErrorCode.SQL_AMBIGUOUS_COLUMN)
                    return self._found(hits[0], clause)
            else:
                hits = [c for s in level.sources for c in s.rel.columns if c.key == key]
                alias_hits = (
                    [c for c in (level.outputs or []) if c.key == key]
                    if level is scope and clause in _ALIAS_VISIBLE else []
                )
                if alias_hits and (clause == ORDER or len(hits) <= 1):
                    # an output name wins in ORDER BY (even over several source columns); elsewhere it is combined with
                    # the single source column of the same name, so neither interpretation can hide a dependency
                    deps = frozenset(d for c in alias_hits for d in c.deps) | frozenset(d for c in hits for d in c.deps)
                    self._note(deps, clause)
                    return _Ref(deps)
                if len(hits) > 1:
                    raise fail(QueryErrorCode.SQL_AMBIGUOUS_COLUMN)
                if hits:
                    return self._found(hits[0], clause)
            level = level.parent
        raise fail(QueryErrorCode.SQL_UNKNOWN_COLUMN)

    def _found(self, col: _Col, clause: str) -> _Ref:
        if clause != SELECT:
            self._note(col.deps, clause)
        return _Ref(col.deps, col.direct, col.name, col.key)


def _unique_sorted(columns: Any) -> tuple[ResolvedColumn, ...]:
    return tuple(sorted(set(columns), key=lambda c: c.sort_key))


def _analyze(
    query: ParsedQuery, catalog: SchemaCatalog, expression: exp.Select
) -> tuple[QueryAnalysis, list[tuple[exp.Select, list[exp.Expression]]]]:
    analyzer = _Analyzer(catalog, IdentifierRules(query.dialect))
    rel: _Rel | None = None
    try:
        rel = analyzer.analyze_select(expression, None, {})
    except QueryAnalysisError:
        raise
    except Exception:  # noqa: BLE001 - a bug or a hostile catalog must never escape as a raw exception (or as a guess)
        rel = None
    if rel is None:
        raise fail(QueryErrorCode.SQL_LINEAGE_INCOMPLETE)
    outputs: list[OutputColumn] = []
    for position, col in enumerate(rel.columns):
        sources = _unique_sorted(col.deps)
        if col.direct and len(sources) == 1:
            kind = OutputKind.DIRECT
        elif sources:
            kind = OutputKind.DERIVED
        else:
            kind = OutputKind.CONSTANT
        outputs.append(OutputColumn(position, col.name, ColumnLineage(kind, sources, LineageStatus.COMPLETE)))
    referenced = tuple(
        ReferencedColumn(c, tuple(sorted(clauses)))
        for c, clauses in sorted(analyzer.referenced.items(), key=lambda kv: kv[0].sort_key)
    )
    analysis = QueryAnalysis(
        query=query, connection_name=catalog.connection_name, tables=tuple(analyzer.table_order),
        outputs=tuple(outputs), referenced=referenced,
    )
    return analysis, analyzer.rewrites


def _signature(a: QueryAnalysis) -> tuple:
    return (
        tuple((o.name, o.lineage.kind, o.lineage.sources) for o in a.outputs),
        a.referenced,
        a.tables,
    )


def analyze_parsed(query: ParsedQuery, catalog: SchemaCatalog) -> QueryAnalysis:
    """Resolve and trace ``query`` against ``catalog``. Raises a fixed ``QueryAnalysisError``; never returns a guess.

    A query with wildcards is rewritten so that EVERY wildcard (``*``, ``t.*``, at any nesting level) becomes the explicit,
    qualified, quoted column list the catalog says it expands to; the returned analysis (and its ``canonical_sql``) is
    that of the explicit query, which is re-parsed, re-validated (same bound parameters) and re-analysed and must give
    exactly the same lineage. A ``*`` whose expansion could differ at execution time (a column added after the
    metadata was read) therefore can never reach the database. A wildcard that cannot be spelled out is unsupported.
    """
    if not isinstance(catalog, SchemaCatalog):
        raise fail(QueryErrorCode.SQL_METADATA_UNAVAILABLE)
    if getattr(catalog, "dialect", None) != query.dialect:
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    work = query.expression.copy()  # the caller's AST is never modified
    analysis, rewrites = _analyze(query, catalog, work)
    if not rewrites:
        return analysis
    for select, explicit in rewrites:
        select.set("expressions", explicit)
    explicit_sql = generate_sql(work, query.dialect)
    again = parse_query(explicit_sql, query.dialect)
    if again.parameters != query.parameters:
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    second, leftover = _analyze(again, catalog, again.expression.copy())
    if leftover or _signature(second) != _signature(analysis):
        raise fail(QueryErrorCode.SQL_LINEAGE_INCOMPLETE)
    return second


def analyze_query(sql: object, catalog: SchemaCatalog) -> QueryAnalysis:
    """Parse ``sql`` with the catalog's dialect and trace every output column to real columns."""
    dialect = getattr(catalog, "dialect", None)
    if not isinstance(dialect, str):
        raise fail(QueryErrorCode.SQL_METADATA_UNAVAILABLE)
    return analyze_parsed(parse_query(sql, dialect), catalog)
