"""Read-only structural validation of the metadata schema (Phase 4A.3 hardening).

How it works
------------
The *expected* schema is not hand-written a second time: it is derived from the SQLAlchemy models by creating every
metadata table once in a throw-away in-memory SQLite database and describing the result (``_reference``). The
*actual* database is then described by the very same function and the two descriptions are compared piece by piece.
A description of a table (``TableShape``) contains

* its columns - declared type, NOT NULL, default and primary-key position,
* its foreign keys - local columns, referenced table, referenced columns, ON UPDATE and ON DELETE behaviour,
* its CHECK constraints - parsed out of the stored ``CREATE TABLE`` text, by constraint name and normalised expression,
* its UNIQUE / PRIMARY KEY constraints (the automatic indexes SQLite creates for them),
* its explicitly created indexes - uniqueness, table, indexed columns **or expressions** and partial-index condition.

Expressions are compared after normalisation (whitespace, keyword case and identifier quoting are ignored; the
contents of string literals are compared verbatim), so a *weakened* CHECK (``<= 1000`` -> ``<= 100000``), a dropped
CHECK, a changed ON DELETE action, an index on the wrong column, a non-unique "unique" index, a missing or an extra
index are all reported. The three append-only triggers are compared against their exact expected SQL (whitespace
normalised), and any other trigger or any view is reported as unexpected.

Everything here only ever runs ``SELECT`` and ``PRAGMA`` read statements; nothing is created, repaired or altered. The
functions accept either a SQLAlchemy ``Connection`` or a plain ``sqlite3.Connection`` (e.g. one opened with
``mode=ro``) so that ``--check`` can validate a file without any chance of writing to it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

from sqlalchemy import create_engine

from app.core.database import MetaBase
from app.models.meta import (
    AUDIT_TABLE_NAMES,
    CURRENT_SCHEMA_VERSION,
    META_TABLE_NAMES,
    POLICY_TABLE_NAMES,
    POLICY_VERSION_TRIGGERS,
    QUERY_AUDIT_TRIGGERS,
    RISK_EVENT_TRIGGERS,
    RISK_POLICY_HISTORY_TRIGGERS,
    RISK_POLICY_TABLE_NAMES,
    RISK_POLICY_TRIGGERS,
    RISK_POLICY_TRIGGERS_V6,
    RISK_TABLE_NAMES,
)

LEGACY_TABLES = tuple(
    sorted(META_TABLE_NAMES - POLICY_TABLE_NAMES - AUDIT_TABLE_NAMES - RISK_TABLE_NAMES - RISK_POLICY_TABLE_NAMES)
)
POLICY_TABLES = tuple(sorted(POLICY_TABLE_NAMES))
AUDIT_TABLES = tuple(sorted(AUDIT_TABLE_NAMES))
RISK_TABLES = tuple(sorted(RISK_TABLE_NAMES))
RISK_POLICY_TABLES = tuple(sorted(RISK_POLICY_TABLE_NAMES))


# ---------------------------------------------------------------------------------------------------------------
# tiny SQL text helpers (string-literal aware)
# ---------------------------------------------------------------------------------------------------------------
def _rows(conn: Any, sql: str) -> list[tuple]:
    if hasattr(conn, "exec_driver_sql"):  # SQLAlchemy Connection
        return [tuple(r) for r in conn.exec_driver_sql(sql).fetchall()]
    return [tuple(r) for r in conn.execute(sql).fetchall()]  # sqlite3.Connection


def _literal_end(sql: str, start: int) -> int:
    """Index of the closing quote of the single-quoted literal that opens at ``start``."""
    i, n = start + 1, len(sql)
    while i < n:
        if sql[i] == "'":
            if i + 1 < n and sql[i + 1] == "'":
                i += 2
                continue
            return i
        i += 1
    return n - 1


def _split_literals(sql: str) -> list[tuple[bool, str]]:
    parts: list[tuple[bool, str]] = []
    buf: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        if sql[i] == "'":
            if buf:
                parts.append((False, "".join(buf)))
                buf = []
            end = _literal_end(sql, i)
            parts.append((True, sql[i : end + 1]))
            i = end + 1
        else:
            buf.append(sql[i])
            i += 1
    if buf:
        parts.append((False, "".join(buf)))
    return parts


def normalise(sql: str | None) -> str:
    """Canonical form for comparison: code is lower-cased, unquoted and whitespace-collapsed; literals are kept."""
    out: list[str] = []
    for is_literal, text in _split_literals(sql or ""):
        if is_literal:
            out.append(text)
        else:
            t = re.sub(r"\s+", " ", text.replace('"', "").lower())
            out.append(re.sub(r" ?([(),]) ?", r"\1", t))
    return "".join(out).strip()


def _match_paren(sql: str, start: int) -> int:
    depth, i, n = 0, start, len(sql)
    while i < n:
        c = sql[i]
        if c == "'":
            i = _literal_end(sql, i)
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced parentheses")


_CHECK_RE = re.compile(r"(?<![A-Za-z0-9_])CHECK\s*\(", re.IGNORECASE)
_CONSTRAINT_NAME_RE = re.compile(r'CONSTRAINT\s+("[^"]+"|\w+)\s*$', re.IGNORECASE)
_INDEX_RE = re.compile(
    r'^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"[^"]+"|\w+)\s+ON\s+("[^"]+"|\w+)\s*\(',
    re.IGNORECASE,
)


def _literal_spans(sql: str) -> list[tuple[int, int]]:
    spans, i, n = [], 0, len(sql)
    while i < n:
        if sql[i] == "'":
            end = _literal_end(sql, i)
            spans.append((i, end))
            i = end + 1
        else:
            i += 1
    return spans


def extract_checks(create_sql: str) -> list[tuple[str | None, str]]:
    """``[(constraint name or None, normalised expression), ...]`` for every CHECK in a CREATE TABLE statement."""
    spans = _literal_spans(create_sql)
    found: list[tuple[str | None, str]] = []
    pos = 0
    while True:
        m = _CHECK_RE.search(create_sql, pos)
        if m is None:
            return found
        if any(a <= m.start() <= b for a, b in spans):
            pos = m.start() + 1
            continue
        open_at = m.end() - 1
        try:
            close_at = _match_paren(create_sql, open_at)
        except ValueError:
            found.append((None, "<unparseable>"))
            return found
        named = _CONSTRAINT_NAME_RE.search(create_sql[: m.start()])
        name = normalise(named.group(1)) if named else None
        found.append((name, normalise(create_sql[open_at + 1 : close_at])))
        pos = close_at + 1


def parse_index(sql: str) -> tuple[bool, str, str, str | None]:
    """``(unique, table, normalised columns/expressions, normalised WHERE or None)`` of a CREATE INDEX statement."""
    m = _INDEX_RE.match(sql or "")
    if m is None:
        return (False, "?", "<unparseable: " + normalise(sql) + ">", None)
    start = m.end() - 1
    try:
        end = _match_paren(sql, start)
    except ValueError:
        return (False, "?", "<unparseable>", None)
    rest = sql[end + 1 :].strip()
    where = normalise(rest[5:]) if rest[:5].upper() == "WHERE" else (normalise(rest) or None)
    return (bool(m.group(1)), normalise(m.group(2)), normalise(sql[start + 1 : end]), where)


# ---------------------------------------------------------------------------------------------------------------
# describing a table
# ---------------------------------------------------------------------------------------------------------------
@dataclass
class TableShape:
    columns: dict[str, tuple] = field(default_factory=dict)  # name -> (type, notnull, default, pk position)
    foreign_keys: set[tuple] = field(default_factory=set)  # (from cols, ref table, to cols, on update, on delete)
    checks: list[tuple[str | None, str]] = field(default_factory=list)
    uniques: set[tuple] = field(default_factory=set)  # (origin 'u'|'pk', columns)
    indexes: dict[str, tuple] = field(default_factory=dict)  # name -> parse_index(...)


def describe_table(conn: Any, table: str) -> TableShape:
    shape = TableShape()
    for _cid, name, ctype, notnull, default, pk in _rows(conn, f'PRAGMA table_info("{table}")'):
        shape.columns[name] = (
            (ctype or "").upper(),
            int(notnull),
            normalise(default) if default is not None else None,
            int(pk),
        )

    grouped: dict[int, list[tuple]] = {}
    for fk_id, seq, ref_table, from_col, to_col, on_update, on_delete, _match in _rows(
        conn, f'PRAGMA foreign_key_list("{table}")'
    ):
        grouped.setdefault(fk_id, []).append((seq, from_col, ref_table, to_col, on_update, on_delete))
    for parts in grouped.values():
        parts.sort()
        shape.foreign_keys.add(
            (
                tuple(p[1] for p in parts),
                parts[0][2],
                tuple(p[3] for p in parts),
                (parts[0][4] or "").upper(),
                (parts[0][5] or "").upper(),
            )
        )

    for _seq, idx_name, _unique, origin, _partial in _rows(conn, f'PRAGMA index_list("{table}")'):
        if origin in ("u", "pk"):
            cols = tuple(r[2] for r in _rows(conn, f'PRAGMA index_info("{idx_name}")'))
            shape.uniques.add((origin, cols))

    for name, sql in _rows(
        conn, f"SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = '{table}' AND sql IS NOT NULL"
    ):
        shape.indexes[name] = parse_index(sql)

    row = _rows(conn, f"SELECT sql FROM sqlite_master WHERE type = 'table' AND name = '{table}'")
    shape.checks = sorted(extract_checks(row[0][0]), key=lambda c: (c[0] or "", c[1])) if row else []
    return shape


@lru_cache(maxsize=1)
def _reference() -> dict[str, TableShape]:
    """The expected shape of every metadata table, derived from the models in a throw-away in-memory database."""
    engine = create_engine("sqlite://")
    try:
        tables = [MetaBase.metadata.tables[n] for n in sorted(META_TABLE_NAMES)]
        MetaBase.metadata.create_all(engine, tables=tables)
        with engine.connect() as conn:
            return {t: describe_table(conn, t) for t in sorted(META_TABLE_NAMES)}
    finally:
        engine.dispose()


SCORING_SEMANTICS_COLUMN = "scoring_semantics"
SCORING_SEMANTICS_CHECK = "ck_rp_scoring_semantics"


def expected_shape(table: str, version: int = CURRENT_SCHEMA_VERSION) -> TableShape:
    """The expected shape of ``table`` at schema ``version``. The models describe the CURRENT schema; the only table
    that changed after it was introduced is ``risk_policies`` (version 7 added ``scoring_semantics`` and its CHECK), so
    its version-6 shape is the current one without exactly that column and constraint."""
    shape = _reference()[table]
    if table != "risk_policies" or version >= 7:
        return shape
    return TableShape(
        columns={k: v for k, v in shape.columns.items() if k != SCORING_SEMANTICS_COLUMN},
        foreign_keys=set(shape.foreign_keys),
        checks=[c for c in shape.checks if c[0] != SCORING_SEMANTICS_CHECK],
        uniques=set(shape.uniques),
        indexes=dict(shape.indexes),
    )


# ---------------------------------------------------------------------------------------------------------------
# comparing
# ---------------------------------------------------------------------------------------------------------------
def _fmt_fk(fk: tuple) -> str:
    cols, ref, to, _upd, on_delete = fk
    return f"({', '.join(cols)}) -> {ref}({', '.join(str(t) for t in to)}) ON DELETE {on_delete}"


def shape_problems(table: str, actual: TableShape, expected: TableShape) -> list[str]:
    p: list[str] = []
    t = f"table '{table}'"

    for name in sorted(expected.columns.keys() - actual.columns.keys()):
        p.append(f"{t} is missing column '{name}'")
    for name in sorted(actual.columns.keys() - expected.columns.keys()):
        p.append(f"{t} has unexpected column '{name}'")
    for name in sorted(expected.columns.keys() & actual.columns.keys()):
        if expected.columns[name] != actual.columns[name]:
            p.append(f"{t} column '{name}' differs (type, NOT NULL, default or primary key)")

    if actual.foreign_keys != expected.foreign_keys:
        p.append(
            f"{t} foreign keys differ: expected "
            f"[{'; '.join(sorted(_fmt_fk(f) for f in expected.foreign_keys)) or 'none'}], found "
            f"[{'; '.join(sorted(_fmt_fk(f) for f in actual.foreign_keys)) or 'none'}]"
        )

    exp_named = {n: e for n, e in expected.checks if n is not None}
    act_named: dict[str, str] = {}
    for n, e in actual.checks:
        if n is not None:
            act_named[n] = e
    for name in sorted(exp_named.keys() - act_named.keys()):
        p.append(f"{t} is missing CHECK constraint '{name}'")
    for name in sorted(act_named.keys() - exp_named.keys()):
        p.append(f"{t} has unexpected CHECK constraint '{name}'")
    for name in sorted(exp_named.keys() & act_named.keys()):
        if exp_named[name] != act_named[name]:
            p.append(f"{t} CHECK constraint '{name}' has been altered")
    if sorted(e for n, e in expected.checks if n is None) != sorted(e for n, e in actual.checks if n is None):
        p.append(f"{t} unnamed CHECK constraints differ")
    named_actual = [n for n, _ in actual.checks if n is not None]
    if len(named_actual) != len(set(named_actual)):
        p.append(f"{t} has duplicated CHECK constraint names")

    if actual.uniques != expected.uniques:
        p.append(
            f"{t} UNIQUE/PRIMARY KEY constraints differ: expected {sorted(expected.uniques)}, "
            f"found {sorted(actual.uniques)}"
        )

    for name in sorted(expected.indexes.keys() - actual.indexes.keys()):
        p.append(f"{t} is missing index '{name}'")
    for name in sorted(actual.indexes.keys() - expected.indexes.keys()):
        p.append(f"{t} has unexpected index '{name}'")
    for name in sorted(expected.indexes.keys() & actual.indexes.keys()):
        e_unique, e_tbl, e_cols, e_where = expected.indexes[name]
        a_unique, a_tbl, a_cols, a_where = actual.indexes[name]
        diffs = []
        if e_unique != a_unique:
            diffs.append("uniqueness")
        if e_cols != a_cols or e_tbl != a_tbl:
            diffs.append("indexed columns/expressions")
        if e_where != a_where:
            diffs.append("partial-index condition")
        if diffs:
            p.append(f"{t} index '{name}' has incorrect {' and '.join(diffs)}")
    return p


def _master(conn: Any) -> list[tuple[str, str, str, str | None]]:
    rows = _rows(
        conn,
        "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' "
        "ORDER BY type, name",
    )
    return [(r[0], r[1], r[2], r[3]) for r in rows]


def table_names(conn: Any) -> set[str]:
    return {name for kind, name, _, _ in _master(conn) if kind == "table"}


# ---------------------------------------------------------------------------------------------------------------
# public checks
# ---------------------------------------------------------------------------------------------------------------
def tables_problems(
    conn: Any, tables: Iterable[str], *, require_present: bool = True, version: int = CURRENT_SCHEMA_VERSION
) -> list[str]:
    present = table_names(conn)
    problems: list[str] = []
    for table in tables:
        if table not in present:
            if require_present:
                problems.append(f"table '{table}' is missing")
            continue
        problems += shape_problems(table, describe_table(conn, table), expected_shape(table, version))
    return problems


def trigger_problems(
    conn: Any,
    *,
    audit: bool | None = None,
    risk: bool | None = None,
    risk_policy: bool | None = None,
    version: int = CURRENT_SCHEMA_VERSION,
) -> list[str]:
    """The append-only triggers. ``audit=True``: policy triggers + audit-log triggers (the version-4 expectation);
    ``audit=False``: policy triggers only; ``audit=None`` (default): the audit-log triggers are expected exactly when
    the ``query_audit_log`` table exists. ``risk`` works the same way for ``risk_events`` (version 5): ``None`` means
    "expected exactly when the table exists". ``risk_policy`` works the same way for ``risk_policies`` /
    ``risk_policy_history`` (version 6). Any other trigger is reported."""
    master = _master(conn)
    triggers = {name: (tbl, sql) for kind, name, tbl, sql in master if kind == "trigger"}
    if audit is None:
        audit = any(kind == "table" and name == "query_audit_log" for kind, name, _, _ in master)
    if risk is None:
        risk = any(kind == "table" and name == "risk_events" for kind, name, _, _ in master)
    if risk_policy is None:
        risk_policy = any(kind == "table" and name == "risk_policies" for kind, name, _, _ in master)
    expected: dict[str, tuple[str, str]] = {
        name: ("masking_policy_versions", sql) for name, sql in POLICY_VERSION_TRIGGERS.items()
    }
    if audit:
        expected.update({name: ("query_audit_log", sql) for name, sql in QUERY_AUDIT_TRIGGERS.items()})
    if risk:
        expected.update({name: ("risk_events", sql) for name, sql in RISK_EVENT_TRIGGERS.items()})
    if risk_policy:
        # ``version`` 6: the frozen-content trigger as it was before ``scoring_semantics`` existed (see the models)
        policy_triggers = RISK_POLICY_TRIGGERS if version >= 7 else RISK_POLICY_TRIGGERS_V6
        expected.update({name: ("risk_policies", sql) for name, sql in policy_triggers.items()})
        expected.update({name: ("risk_policy_history", sql) for name, sql in RISK_POLICY_HISTORY_TRIGGERS.items()})
    problems: list[str] = []
    for name, (table, expected_sql) in expected.items():
        if name not in triggers:
            problems.append(f"append-only trigger '{name}' is missing")
        elif triggers[name][0] != table or " ".join((triggers[name][1] or "").split()) != " ".join(
            expected_sql.split()
        ):
            problems.append(f"append-only trigger '{name}' does not have the expected definition")
    extra = sorted(set(triggers) - set(expected))
    if extra:
        problems.append(f"unexpected trigger(s) present: {', '.join(extra)}")
    return problems


def unexpected_object_problems(conn: Any) -> list[str]:
    odd = sorted({f"{kind} '{name}'" for kind, name, _, _ in _master(conn) if kind not in ("table", "index", "trigger")})
    return [f"unexpected schema object(s): {', '.join(odd)}"] if odd else []


def policy_schema_problems(conn: Any) -> list[str]:
    """Everything wrong with the two policy tables and their append-only triggers (empty list = sound). Read-only."""
    return tables_problems(conn, POLICY_TABLES) + trigger_problems(conn) + unexpected_object_problems(conn)


def audit_schema_problems(conn: Any) -> list[str]:
    """Everything wrong with the version-4 layer as a whole: policy tables, ``query_audit_log``, every append-only
    trigger, and stray objects (empty list = sound). Read-only."""
    return (
        tables_problems(conn, POLICY_TABLES)
        + tables_problems(conn, AUDIT_TABLES)
        + trigger_problems(conn, audit=True)
        + unexpected_object_problems(conn)
    )


def risk_schema_problems(conn: Any, *, version: int = CURRENT_SCHEMA_VERSION) -> list[str]:
    """Everything wrong with the version-5 layer: the ``risk_events`` table (columns, CHECKs, foreign key, indexes), all
    append-only triggers, and stray objects (empty list = sound). Read-only. ``version`` selects which schema's
    risk-policy triggers are expected when those tables exist (6 = before ``scoring_semantics``)."""
    return (
        tables_problems(conn, RISK_TABLES, version=version)
        + trigger_problems(conn, audit=True, risk=True, version=version)
        + unexpected_object_problems(conn)
    )


def v5_layer_problems(conn: Any, *, version: int = CURRENT_SCHEMA_VERSION) -> list[str]:
    """Everything wrong with a version-5 database as a whole (policy tables, audit table, risk table, every trigger)."""
    return tables_problems(conn, POLICY_TABLES + AUDIT_TABLES, version=version) + risk_schema_problems(
        conn, version=version
    )


def risk_policy_schema_problems(conn: Any, *, version: int = CURRENT_SCHEMA_VERSION) -> list[str]:
    """Everything wrong with the risk policy tables (version 6): ``risk_policies`` and ``risk_policy_history`` (columns,
    CHECKs, foreign keys, the single-ACTIVE partial unique index). Their triggers are checked by ``trigger_problems``.
    At ``version`` 7 ``risk_policies`` must also carry ``scoring_semantics`` and its CHECK."""
    return tables_problems(conn, RISK_POLICY_TABLES, version=version)


def current_schema_problems(conn: Any, *, version: int = CURRENT_SCHEMA_VERSION) -> list[str]:
    """Everything wrong with a database as a whole at schema ``version`` (default: the current one, 7; 6 is accepted
    for the version-6 database that the v5 -> v6 migration produces): every table and every trigger."""
    return v5_layer_problems(conn, version=version) + risk_policy_schema_problems(conn, version=version)


def legacy_schema_problems(conn: Any, *, require_present: bool = True) -> list[str]:
    """Everything wrong with the version-1/2 tables (columns, foreign keys, CHECKs, indexes). Read-only."""
    return tables_problems(conn, LEGACY_TABLES, require_present=require_present)


__all__ = [
    "AUDIT_TABLES",
    "RISK_TABLES",
    "audit_schema_problems",
    "current_schema_problems",
    "risk_schema_problems",
    "risk_policy_schema_problems",
    "v5_layer_problems",
    "RISK_POLICY_TABLES",
    "LEGACY_TABLES",
    "POLICY_TABLES",
    "TableShape",
    "describe_table",
    "expected_shape",
    "extract_checks",
    "legacy_schema_problems",
    "normalise",
    "parse_index",
    "policy_schema_problems",
    "shape_problems",
    "tables_problems",
    "trigger_problems",
    "unexpected_object_problems",
]
