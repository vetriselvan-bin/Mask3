"""SQL parsing and allow-list validation (Phase 4B.3): text -> a validated single-SELECT ``ParsedQuery``.

The whole input is parsed by SQLGlot with the connection's dialect and the COMPLETE AST is checked against an explicit
allow-list of node types and arguments. Nothing is decided by looking at the first word, by regular expressions or by
splitting strings. Anything that is not on the list is refused:

* a write / DDL / admin / ``SELECT ... INTO`` / locking construct   -> ``SQL_STATEMENT_NOT_ALLOWED``
* anything else the analyser cannot prove it understands           -> ``SQL_UNSUPPORTED_FEATURE``
  (set operations, window functions, recursive CTEs, table functions, unknown (``Anonymous``) functions, NATURAL joins,
  LATERAL, TABLESAMPLE, ``FETCH``, ``DISTINCT ON``, wildcard modifiers, vendor operators ...)
* text SQLGlot cannot parse                                         -> ``SQL_PARSE_ERROR``
* more than one statement                                           -> ``SQL_STATEMENT_NOT_ALLOWED``

The SQL is never rewritten semantically. The only text this layer vouches for is ``canonical_sql``: the SQL regenerated
from the validated AST (comments removed). It is re-parsed and must be byte-for-byte stable with the same parameters,
which narrows the gap between "what was analysed" and "what a database would parse". Bound parameters stay markers
(``?`` / ``:name`` for SQLite, ``:name`` / ``%(name)s`` / ``%s`` for PostgreSQL); values never reach this module.

Errors are fixed categories (see ``errors``): SQLGlot's own messages quote the SQL and are discarded.
SQLGlot also *logs* the SQL when it falls back to a generic command; a filter on its logger drops those records.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import sqlglot
from sqlglot import expressions as exp
from sqlglot.errors import ErrorLevel

from app.services.sqlanalysis.catalog import POSTGRES, SQLITE, SUPPORTED_DIALECTS
from app.services.sqlanalysis.errors import QueryErrorCode, fail
from app.services.sqlanalysis.types import ParameterStyle, ParsedQuery, QueryParameters

MAX_SQL_LENGTH = 20_000
MAX_NODES = 4_000
MAX_DEPTH = 40

_PARAM_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_BARE_IDENTIFIER = re.compile(r"^[^\W\d]\w*$")  # a plain unquoted word (letters, digits, underscore)


class _DropAll(logging.Filter):
    """SQLGlot logs the offending SQL text; nothing of that may reach our logs."""

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: D401
        return False


def _silence_sqlglot_logger() -> None:
    logger = logging.getLogger("sqlglot")
    if not any(isinstance(f, _DropAll) for f in logger.filters):
        logger.addFilter(_DropAll())


_silence_sqlglot_logger()


def _cls(*names: str) -> tuple[type, ...]:
    return tuple(c for c in (getattr(exp, n, None) for n in names) if isinstance(c, type))


# Anything of these types, anywhere in the tree, makes the input "not a read-only SELECT".
_WRITE_OR_ADMIN = frozenset(_cls(
    "Insert", "Update", "Delete", "Merge", "Create", "Drop", "Alter", "TruncateTable", "Command", "Into", "Lock",
    "Grant", "Revoke", "Set", "Use", "Pragma", "Copy", "Transaction", "Commit", "Rollback", "Analyze", "Attach",
    "Detach", "Describe", "Show", "Kill", "LoadData", "Refresh", "Comment", "Declare", "Returning", "Cache",
    "Uncache", "Execute", "Call", "Rename", "Export", "Install", "Summarize", "Vacuum", "Reindex", "Detach",
))

_ALLOWED = frozenset(_cls(
    # structure
    "Select", "Subquery", "With", "CTE", "From", "Where", "Having", "Group", "Order", "Ordered", "Limit", "Offset",
    "Join", "Table", "TableAlias", "Alias", "Distinct", "Identifier", "Column", "Star",
    # values
    "Literal", "Null", "Boolean", "Placeholder", "Paren", "DataType", "DataTypeParam",
    # operators
    "Add", "Sub", "Mul", "Div", "IntDiv", "Mod", "Neg", "DPipe", "EQ", "NEQ", "GT", "GTE", "LT", "LTE", "And", "Or",
    "Not", "Like", "ILike", "Between", "In", "Is", "Exists", "Case", "If", "Cast",
    # aggregates and scalar functions (an explicit list: ``Anonymous`` - an unknown function - is never allowed)
    "Count", "Sum", "Avg", "Min", "Max", "GroupConcat", "Lower", "Upper", "Length", "Substring", "Trim", "Coalesce",
    "Abs", "Round", "Nullif", "Replace", "Concat", "Ceil", "Floor",
))

# Arguments each structural node may carry (a truthy argument outside the set is refused).
_KEYS: dict[type, frozenset[str]] = {
    exp.Select: frozenset({"expressions", "from_", "joins", "where", "group", "having", "order", "limit", "offset",
                           "distinct", "with_"}),
    exp.Subquery: frozenset({"this", "alias"}),
    exp.With: frozenset({"expressions"}),
    exp.CTE: frozenset({"this", "alias"}),
    exp.From: frozenset({"this"}),
    exp.Where: frozenset({"this"}),
    exp.Having: frozenset({"this"}),
    exp.Group: frozenset({"expressions"}),
    exp.Order: frozenset({"expressions"}),
    exp.Ordered: frozenset({"this", "desc", "nulls_first"}),
    exp.Limit: frozenset({"expression"}),
    exp.Offset: frozenset({"expression"}),
    exp.Join: frozenset({"this", "on", "using", "kind", "side"}),
    exp.Table: frozenset({"this", "db", "alias"}),
    exp.TableAlias: frozenset({"this", "columns"}),
    exp.Alias: frozenset({"this", "alias"}),
    exp.Column: frozenset({"this", "table", "db"}),
    exp.Distinct: frozenset({"expressions"}),
}

_JOIN_KINDS = {None, "INNER", "CROSS", "OUTER"}
_JOIN_SIDES = {None, "LEFT", "RIGHT", "FULL"}


def _present(value: Any) -> bool:
    return value is not None and value is not False and not (isinstance(value, (list, str)) and len(value) == 0)


def _children(node: exp.Expression) -> list[exp.Expression]:
    out: list[exp.Expression] = []
    for value in node.args.values():
        if isinstance(value, exp.Expression):
            out.append(value)
        elif isinstance(value, list):
            out.extend(v for v in value if isinstance(v, exp.Expression))
    return out


def _check_node(node: exp.Expression) -> None:
    """Per-node argument checks. Raises a fixed ``QueryAnalysisError``; never returns details."""
    t = type(node)
    keys = _KEYS.get(t)
    if keys is not None:
        for key, value in node.args.items():
            if key not in keys and _present(value):
                raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    if t is exp.Select:
        d = node.args.get("distinct")
        if isinstance(d, exp.Distinct) and _present(d.args.get("on")):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        limit = node.args.get("limit")
        if limit is not None and not isinstance(limit, exp.Limit):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t in (exp.Limit, exp.Offset):
        value = node.args.get("expression")
        ok = isinstance(value, exp.Placeholder) or (isinstance(value, exp.Literal) and not value.is_string)
        if not ok:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.With:
        if _present(node.args.get("recursive")):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.CTE:
        if not isinstance(node.args.get("this"), exp.Select) or not isinstance(node.args.get("alias"), exp.TableAlias):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Subquery:
        if not isinstance(node.args.get("this"), exp.Select):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Join:
        if _present(node.args.get("method")) or not isinstance(node.args.get("this"), (exp.Table, exp.Subquery)):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        kind = node.args.get("kind") or None
        side = node.args.get("side") or None
        if (kind.upper() if isinstance(kind, str) else kind) not in _JOIN_KINDS:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        if (side.upper() if isinstance(side, str) else side) not in _JOIN_SIDES:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Table:
        if not isinstance(node.args.get("this"), exp.Identifier) or _present(node.args.get("catalog")):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        alias = node.args.get("alias")
        if alias is not None and _present(alias.args.get("columns")):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Column:
        if _present(node.args.get("catalog")) or not isinstance(node.args.get("this"), (exp.Identifier, exp.Star)):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Star:
        if any(_present(v) for v in node.args.values()):  # EXCEPT / REPLACE / RENAME / ILIKE modifiers
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Alias:
        if not isinstance(node.args.get("alias"), exp.Identifier):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Identifier:
        value = node.args.get("this")
        if not isinstance(value, str) or value == "" or any(ord(ch) < 32 for ch in value):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        if not node.args.get("quoted") and not _BARE_IDENTIFIER.match(value):
            # an unquoted name that is not a plain word (``$1``, ``@x`` ...) could be read back as a bound parameter
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    elif t is exp.Cast:
        if _present(node.args.get("format")) or _present(node.args.get("safe")):
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)


def _parameter_of(node: exp.Placeholder, dialect: str) -> tuple[str, str | None]:
    """``("named", name)`` or ``("positional", None)`` for a supported marker; raises otherwise."""
    this = node.args.get("this")
    jdbc = _present(node.args.get("jdbc"))
    if isinstance(this, str) and _PARAM_NAME.match(this):
        return "named", this
    if isinstance(this, exp.Identifier) and dialect == POSTGRES:  # %(name)s
        name = this.args.get("this")
        if isinstance(name, str) and _PARAM_NAME.match(name):
            return "named", name
    if this is None:
        if dialect == SQLITE and not jdbc:  # ?
            return "positional", None
        if dialect == POSTGRES and not jdbc:  # %s
            return "positional", None
    raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)


def _validate(root: exp.Expression, dialect: str) -> QueryParameters:
    """Check the whole AST; returns the declared bound parameters."""
    if type(root) is not exp.Select:
        if type(root) in _WRITE_OR_ADMIN or not isinstance(root, exp.Query):
            raise fail(QueryErrorCode.SQL_STATEMENT_NOT_ALLOWED)
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)  # UNION / INTERSECT / EXCEPT, a bare subquery ...
    named: set[str] = set()
    positional = 0
    count = 0
    stack: list[tuple[exp.Expression, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH:
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        t = type(node)
        if t in _WRITE_OR_ADMIN:
            raise fail(QueryErrorCode.SQL_STATEMENT_NOT_ALLOWED)
        if t is exp.Select and (_present(node.args.get("into")) or _present(node.args.get("locks"))):
            raise fail(QueryErrorCode.SQL_STATEMENT_NOT_ALLOWED)
        if t not in _ALLOWED:
            if isinstance(node, exp.DML) or isinstance(node, exp.DDL):
                raise fail(QueryErrorCode.SQL_STATEMENT_NOT_ALLOWED)
            raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
        _check_node(node)
        if t is exp.Placeholder:
            kind, name = _parameter_of(node, dialect)
            if kind == "named":
                named.add(name)  # type: ignore[arg-type]
            else:
                positional += 1
        for child in _children(node):
            stack.append((child, depth + 1))
    if named and positional:
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)  # mixed parameter styles cannot be bound unambiguously
    if named:
        return QueryParameters(ParameterStyle.NAMED, tuple(sorted(named)), 0)
    if positional:
        return QueryParameters(ParameterStyle.POSITIONAL, (), positional)
    return QueryParameters()


def _parse_one(sql: str, dialect: str) -> exp.Expression:
    statements: list[Any] | None = None
    try:
        statements = sqlglot.parse(sql, read=dialect, error_level=ErrorLevel.RAISE)
    except Exception:  # noqa: BLE001 - ParseError / TokenError / RecursionError: one fixed category, text discarded
        statements = None
    if statements is None:
        raise fail(QueryErrorCode.SQL_PARSE_ERROR)
    real = [s for s in statements if s is not None]
    if not real:
        raise fail(QueryErrorCode.SQL_PARSE_ERROR)
    if len(real) > 1:
        raise fail(QueryErrorCode.SQL_STATEMENT_NOT_ALLOWED)
    return real[0]


def generate_sql(root: exp.Expression, dialect: str) -> str:
    return _generate(root, dialect)


def _generate(root: exp.Expression, dialect: str) -> str:
    text: str | None = None
    try:
        text = root.sql(dialect=dialect, comments=False, unsupported_level=ErrorLevel.RAISE)
    except Exception:  # noqa: BLE001
        text = None
    if not isinstance(text, str) or not text.strip():
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    return text


def parse_query(sql: object, dialect: str) -> ParsedQuery:
    """Parse and validate ``sql`` for ``dialect`` ("sqlite" or "postgres"). Raises a fixed ``QueryAnalysisError``."""
    if dialect not in SUPPORTED_DIALECTS:
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    if not isinstance(sql, str) or sql.strip() == "" or "\x00" in sql:
        raise fail(QueryErrorCode.SQL_PARSE_ERROR)
    if len(sql) > MAX_SQL_LENGTH:
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    root = _parse_one(sql, dialect)
    parameters = _validate(root, dialect)
    canonical = _generate(root, dialect)
    again = _parse_one(canonical, dialect)  # the regenerated text must mean exactly what was analysed
    if _validate(again, dialect) != parameters or _generate(again, dialect) != canonical:
        raise fail(QueryErrorCode.SQL_UNSUPPORTED_FEATURE)
    return ParsedQuery(dialect=dialect, parameters=parameters, canonical_sql=canonical, expression=again)
