"""Tests for scripts/setup_postgres_reader.py.

SAFETY: these tests use fakes only. ``subprocess`` is hard-disabled for the whole module, so no test
can run docker/psql or touch the real PostgreSQL container, and no test opens a database connection.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "setup_postgres_reader.py"
spec = importlib.util.spec_from_file_location("setup_postgres_reader", SCRIPT)
sp = importlib.util.module_from_spec(spec)
sys.modules["setup_postgres_reader"] = sp
spec.loader.exec_module(sp)  # importing must have no side effects


@pytest.fixture(autouse=True)
def no_real_subprocess(monkeypatch):
    def _blocked(*a, **k):
        raise AssertionError("tests must never spawn a real process (docker/psql)")

    monkeypatch.setattr(subprocess, "run", _blocked)
    monkeypatch.setattr(subprocess, "Popen", _blocked)


@pytest.fixture(autouse=True)
def clean_process_env(monkeypatch):
    """The setup tool refuses to run when PG_USER/PG_PASSWORD are set in the process environment."""
    for key in ("PG_USER", "PG_PASSWORD", "pg_user", "pg_password"):
        monkeypatch.delenv(key, raising=False)


# --------------------------------------------------------------------------- fakes
COUNTS = {"branches": 60, "customers": 5000, "kyc_records": 5400, "international_customers": 300,
          "accounts": 8000, "cards": 6000, "transactions": 100000, "support_tickets": 3000,
          "loan_applications": 1500}


def good_audit() -> dict:
    rels = [{"schema": "public", "name": t, "kind": "r", "privileges": ["SELECT"]} for t in sp.TABLES]
    return {
        "role": {"rolsuper": False, "rolinherit": False, "rolcreaterole": False, "rolcreatedb": False,
                 "rolcanlogin": True, "rolreplication": False, "rolbypassrls": False,
                 "rolconnlimit": 10, "has_expiry": False},
        "member_of": [], "has_members": [],
        "settings": [{"database": 0, "config": [f"{k}={v}" for k, v in sp.EXPECTED_SETTINGS.items()]}],
        "owned_objects": 0, "default_acls": 0, "read_all_data": False, "write_all_data": False,
        "database_name": "saffron_bank",
        "database": {"connect": True, "create": False, "temporary": True},
        "schemas": [{"name": "public", "usage": True, "create": False}],
        "relations": rels,
        # DIRECT grants to maskx_reader: exactly the approved set
        "direct_grants": [{"kind": k, "object": o, "privilege": p, "grantable": False}
                          for (k, o, p) in sorted(sp.expected_direct_grants("saffron_bank"))],
        # PUBLIC (inherited) defaults: database CONNECT/TEMPORARY, schema USAGE, routine EXECUTE
        "public_grants": [
            {"kind": "database", "object": "saffron_bank", "privilege": "CONNECT"},
            {"kind": "database", "object": "saffron_bank", "privilege": "TEMPORARY"},
            {"kind": "schema", "object": "public", "privilege": "USAGE"},
            {"kind": "routine", "object": "public.helper()", "privilege": "EXECUTE"},
        ],
        "sequences": [{"schema": "public", "name": "ticket_seq", "privileges": []}],
        "routines": [{"schema": "public", "name": "helper()", "secdef": False, "execute": True}],
    }


def base_acl() -> list[list[str]]:
    rows = [["database", "saffron_bank", "PUBLIC", "CONNECT", "f"],
            ["database", "saffron_bank", "PUBLIC", "TEMPORARY", "f"],
            ["database", "saffron_bank", "saffron", "CREATE", "f"],
            ["schema", "public", "PUBLIC", "USAGE", "f"],
            ["schema", "public", "pg_database_owner", "CREATE", "f"]]
    rows += [["relation", f"public.{t}", "saffron", "SELECT", "f"] for t in sp.TABLES]
    return rows


class FakeExecutor:
    """Emulates `docker inspect` and `docker exec ... psql` responses keyed by the SQL marker comment."""

    def __init__(self, *, role_exists=False, container="running|healthy", docker_missing=False):
        self.calls: list[tuple[list[str], str | None]] = []
        self.role_exists = role_exists
        self.created = False
        self.rotated = False
        self.container = container
        self.docker_missing = docker_missing
        self.audit_mutator = None            # callable(dict) -> None, applied to the audit result
        self.drop_public_temp = False        # simulate PUBLIC TEMPORARY vanishing after creation
        self.probe_override: dict[str, str] = {}
        self.reader_counts = dict(COUNTS)

    # -- helpers
    def markers(self) -> list[str]:
        out = []
        for args, stdin in self.calls:
            m = re.match(r"-- maskx:(\S+)", stdin or "")
            if m:
                out.append(m.group(1))
        return out

    @property
    def exists_now(self) -> bool:
        return self.role_exists or self.created

    def run(self, args, stdin=None):
        self.calls.append((list(args), stdin))
        if self.docker_missing:
            raise sp.SetupError("Docker CLI not found on PATH.")
        if args[:2] == ["docker", "inspect"]:
            return sp.Result(0, self.container + "\n")
        assert args[:2] == ["docker", "exec"], args
        marker = re.match(r"-- maskx:(\S+)", stdin or "").group(1)
        user = args[args.index("-U") + 1]
        ok = lambda obj: sp.Result(0, json.dumps(obj))  # noqa: E731
        if marker == "preflight":
            return ok({"database": "saffron_bank", "user": "saffron", "is_superuser": True,
                       "version_num": 160015, "tables": sorted(sp.TABLES), "role_exists": self.exists_now})
        if marker in ("counts", "reader_counts"):
            return ok(COUNTS)
        if marker == "acl_snapshot":
            rows = base_acl()
            if self.drop_public_temp and self.created:
                rows = [r for r in rows if r[3] != "TEMPORARY"]
            if self.exists_now:
                rows += [list(r) for r in sp.expected_reader_acl("saffron_bank")]
            return sp.Result(0, "\n".join("|".join(r) for r in rows) + "\n")
        if marker == "audit":
            a = good_audit()
            if self.audit_mutator:
                self.audit_mutator(a)
            return ok(a)
        if marker == "create_role":
            self.created = True
            return sp.Result(0, "")
        if marker == "rotate_password":
            self.rotated = True
            return sp.Result(0, "")
        if marker == "reader_session":
            assert user == "maskx_reader"
            s = {"current_user": "maskx_reader", "session_user": "maskx_reader", "is_superuser": "off",
                 "counts": self.reader_counts}
            s.update(sp.EXPECTED_SETTINGS)
            return ok(s)
        if marker.startswith("probe:"):
            assert user == "maskx_reader"
            name = marker.split(":", 1)[1]
            probe = next(p for p in sp.build_probes("saffron") if p.name == name)
            state = self.probe_override.get(name, probe.expected_sqlstate)
            if state == "NONE":
                return sp.Result(0, "ROLLBACK\n", "")
            return sp.Result(0, "", f"ERROR:  {state}: simulated\nLOCATION:  x.c:1\n")
        raise AssertionError(f"unexpected marker {marker}")


def make_env(tmp_path: Path, pg_password: str = "") -> Path:
    p = tmp_path / ".env"
    text = ("# Local config\r\nAPP_ENV=development\r\nPG_HOST=127.0.0.1\r\nPG_USER=maskx_reader\r\n"
            f"# a comment mentioning PG_PASSWORD\r\nPG_PASSWORD={pg_password}\r\nJWT_SECRET=keep-this-jwt-secret\r\n"
            "HMAC_SECRET=keep-this-hmac-secret\r\n")
    p.write_bytes(text.encode("utf-8"))
    return p


def args_for(env: Path, *extra: str) -> argparse.Namespace:
    return sp.build_parser().parse_args(["--env-file", str(env), *extra])


def login_ok(env_path, counts):
    pass


def login_fail(env_path, counts):
    raise sp.SetupError("Host-side login test failed (OperationalError).", sp.EXIT_CREDENTIALS)


MUTATING = {"create_role", "rotate_password"}


# --------------------------------------------------------------------------- pure helpers
def test_import_has_no_side_effects_and_constants_match_design():
    assert sp.ROLE == "maskx_reader"
    assert len(sp.TABLES) == 9 and len(set(sp.TABLES)) == 9
    assert sp.EXPECTED_SETTINGS == {
        "default_transaction_read_only": "on", "statement_timeout": "15s",
        "idle_in_transaction_session_timeout": "30s", "lock_timeout": "3s", "search_path": "public"}
    assert sp.CONNECTION_LIMIT == 10


def test_generate_password_strength():
    pws = {sp.generate_password() for _ in range(50)}
    assert len(pws) == 50
    assert all(len(p) >= 40 and re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in pws)


def test_scram_verifier_format_and_correctness():
    pw = "correct horse battery staple"
    salt = bytes(range(16))
    v = sp.scram_sha256_verifier(pw, salt=salt)
    m = re.fullmatch(r"SCRAM-SHA-256\$4096:([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]+)", v)
    assert m
    assert base64.b64decode(m.group(1)) == salt
    salted = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 4096)
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    assert base64.b64decode(m.group(2)) == hashlib.sha256(client_key).digest()
    assert base64.b64decode(m.group(3)) == hmac.new(salted, b"Server Key", "sha256").digest()
    assert pw not in v
    assert sp.scram_sha256_verifier(pw) != sp.scram_sha256_verifier(pw)  # random salt


def test_redactor_removes_secrets_and_verifiers():
    r = sp.Redactor()
    r.add("hunter2-secret")
    out = r.clean("failed password 'hunter2-secret' SCRAM-SHA-256$4096:abc$def:ghi and hunter2-secret")
    assert "hunter2-secret" not in out and "SCRAM-SHA-256$4096" not in out


def test_ident_rejects_unsafe_names():
    assert sp.ident("maskx_reader") == '"maskx_reader"'
    for bad in ["x; DROP TABLE y", 'a"b', "Robert'); --", "", "1abc", "UPPER"]:
        with pytest.raises(sp.SetupError):
            sp.ident(bad)


# --------------------------------------------------------------------------- SQL review
def test_create_role_sql_is_exactly_the_approved_design():
    v = sp.scram_sha256_verifier("pw-for-test-only")
    sql = sp.create_role_sql(v)
    flat = " ".join(sql.split())
    assert flat.startswith("-- maskx:create_role BEGIN; CREATE ROLE")
    assert flat.endswith("COMMIT;")
    for must in ["LOGIN", "NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOINHERIT", "NOREPLICATION",
                 "NOBYPASSRLS", "CONNECTION LIMIT 10",
                 'GRANT CONNECT ON DATABASE "saffron_bank" TO "maskx_reader"',
                 'GRANT USAGE ON SCHEMA public TO "maskx_reader"',
                 'SET default_transaction_read_only = on', "SET statement_timeout = '15s'",
                 "SET idle_in_transaction_session_timeout = '30s'", "SET lock_timeout = '3s'",
                 "SET search_path = public"]:
        assert must in flat, must
    grant = re.search(r'GRANT SELECT ON TABLE (.*?) TO "maskx_reader";', flat).group(1)
    assert sorted(re.findall(r'public\."(\w+)"', grant)) == sorted(sp.TABLES)
    # forbidden things
    upper = flat.upper()
    for bad in ["REVOKE", " TO PUBLIC", "FROM PUBLIC", "TEMPORARY", "TEMP ", "DEFAULT PRIVILEGES", "INSERT", "UPDATE ", "DELETE",
                "TRUNCATE", "REFERENCES", "TRIGGER", "GRANT CREATE", " SUPERUSER ", "CREATEDB ", "PG_READ_ALL_DATA",
                "PG_WRITE_ALL_DATA", "DROP", "ALL TABLES"]:
        assert bad not in upper.replace("NOSUPERUSER", "").replace("NOCREATEDB", "").replace("NOCREATEROLE", ""), bad
    assert "pw-for-test-only" not in sql
    assert v in sql


def test_sql_rejects_malformed_verifier():
    with pytest.raises(sp.SetupError):
        sp.create_role_sql("plaintext-password'; DROP ROLE x; --")
    with pytest.raises(sp.SetupError):
        sp.rotate_password_sql("not-a-verifier")


def test_rotate_sql_only_changes_password():
    v = sp.scram_sha256_verifier("x" * 20)
    sql = sp.rotate_password_sql(v)
    assert sql.count(";") == 1 and "ALTER ROLE \"maskx_reader\" WITH PASSWORD" in sql
    assert "GRANT" not in sql and "REVOKE" not in sql


def test_all_generated_sql_parses_as_postgres():
    sqlglot = pytest.importorskip("sqlglot")
    v = sp.scram_sha256_verifier("parse-check-password")
    statements = [sp.preflight_sql(), sp.counts_sql(), sp.audit_sql(), sp.acl_snapshot_sql(),
                  sp.reader_session_sql(), sp.create_role_sql(v), sp.rotate_password_sql(v)]
    statements += [p.statement for p in sp.build_probes("saffron")]
    for sql in statements:
        parsed = sqlglot.parse(sql, read="postgres")
        assert parsed and parsed[0] is not None


def test_read_only_queries_contain_no_mutating_keywords():
    for sql in [sp.preflight_sql(), sp.counts_sql(), sp.audit_sql(), sp.acl_snapshot_sql(), sp.reader_session_sql()]:
        body = re.sub(r"--.*", "", sql).upper()
        for kw in ["INSERT ", "UPDATE ", "DELETE ", "CREATE ", "ALTER ", "DROP ", "GRANT ", "REVOKE ", "TRUNCATE "]:
            assert kw not in body, (kw, sql[:40])


def test_probes_are_rolled_back_and_dml_cannot_change_rows():
    probes = sp.build_probes("saffron")
    assert {p.name for p in probes} >= {"insert_denied", "update_denied", "delete_denied", "create_table_denied",
                                         "alter_table_denied"}
    for p in probes:
        sql = sp.probe_sql(p)
        assert sql.rstrip().endswith("ROLLBACK;") and "BEGIN;" in sql and "COMMIT" not in sql.upper()
        if p.statement.split()[0] in ("INSERT", "UPDATE", "DELETE"):
            assert p.statement.endswith("WHERE false")
        assert "TRUNCATE" not in p.statement.upper() and "DROP" not in p.statement.upper()


def test_parse_sqlstate():
    assert sp.parse_sqlstate("ERROR:  42501: permission denied for table x") == "42501"
    assert sp.parse_sqlstate("ERROR:  25006: cannot execute INSERT") == "25006"
    assert sp.parse_sqlstate("ROLLBACK") is None


# --------------------------------------------------------------------------- evaluation
def test_good_audit_has_no_findings():
    assert sp.evaluate_role_state(good_audit()) == []


@pytest.mark.parametrize("mutate,expect", [
    (lambda a: a["role"].update(rolsuper=True), "rolsuper"),
    (lambda a: a["role"].update(rolcreatedb=True), "rolcreatedb"),
    (lambda a: a["role"].update(rolcreaterole=True), "rolcreaterole"),
    (lambda a: a["role"].update(rolinherit=True), "rolinherit"),
    (lambda a: a["role"].update(rolreplication=True), "rolreplication"),
    (lambda a: a["role"].update(rolbypassrls=True), "rolbypassrls"),
    (lambda a: a["role"].update(rolconnlimit=-1), "connection limit"),
    (lambda a: a["role"].update(rolcanlogin=False), "rolcanlogin"),
    (lambda a: a["role"].update(has_expiry=True), "expiry"),
    (lambda a: a.update(member_of=["pg_read_all_data"]), "member of"),
    (lambda a: a.update(member_of=["pg_write_all_data"]), "member of"),
    (lambda a: a.update(has_members=["someone"]), "members of it"),
    (lambda a: a.update(read_all_data=True), "pg_read_all_data"),
    (lambda a: a.update(write_all_data=True), "pg_write_all_data"),
    (lambda a: a.update(owned_objects=1), "owns"),
    (lambda a: a.update(default_acls=1), "DEFAULT PRIVILEGES"),
    (lambda a: a["database"].update(create=True), "CREATE privilege on the database"),
    (lambda a: a["database"].update(connect=False), "CONNECT"),
    (lambda a: a["schemas"][0].update(create=True), "CREATE on schema"),
    (lambda a: a["schemas"][0].update(usage=False), "USAGE on schema"),
    (lambda a: a["relations"][0]["privileges"].append("INSERT"), "expected ['SELECT']"),
    (lambda a: a["relations"][0]["privileges"].append("TRUNCATE"), "expected ['SELECT']"),
    (lambda a: a["relations"][0].update(privileges=[]), "expected ['SELECT']"),
    (lambda a: a["relations"].append({"schema": "public", "name": "other", "kind": "r", "privileges": ["SELECT"]}),
     "unexpected privileges"),
    (lambda a: a["settings"][0]["config"].remove("lock_timeout=3s"), "missing role setting"),
    (lambda a: a["settings"][0]["config"].append("work_mem=1GB"), "unexpected role setting"),
    (lambda a: a["settings"][0]["config"].__setitem__(1, "statement_timeout=0"), "missing role setting"),
    (lambda a: a["settings"].append({"database": 16384, "config": ["statement_timeout=0"]}), "database-wide"),
    (lambda a: a["relations"].pop(), "not found in audit"),
])
def test_existing_role_deviations_are_detected(mutate, expect):
    a = good_audit()
    mutate(a)
    findings = sp.evaluate_role_state(a)
    assert findings, "deviation must be reported"
    assert any(expect in f for f in findings), findings


def test_missing_role_reports_not_exists():
    assert sp.evaluate_role_state({"role": None}) == ["role does not exist"]


# ---- expanded permission audit: direct grants vs. privileges inherited through PUBLIC ----------------
def _direct(kind, obj, priv, grantable=False):
    return {"kind": kind, "object": obj, "privilege": priv, "grantable": grantable}


@pytest.mark.parametrize("mutate,expect", [
    # any direct grant outside the approved set fails closed, whatever the object type
    (lambda a: a["direct_grants"].append(_direct("database", "saffron_bank", "CREATE")), "unexpected direct grant: database saffron_bank CREATE"),
    (lambda a: a["direct_grants"].append(_direct("database", "saffron_bank", "TEMPORARY")), "unexpected direct grant: database"),
    (lambda a: a["direct_grants"].append(_direct("schema", "public", "CREATE")), "unexpected direct grant: schema public CREATE"),
    (lambda a: a["direct_grants"].append(_direct("relation", "public.customers", "INSERT")), "unexpected direct grant: relation public.customers INSERT"),
    (lambda a: a["direct_grants"].append(_direct("relation", "public.other", "SELECT")), "unexpected direct grant: relation public.other"),
    (lambda a: a["direct_grants"].append(_direct("column", "public.customers.cust_nm", "UPDATE")), "unexpected direct grant: column"),
    (lambda a: a["direct_grants"].append(_direct("sequence", "public.ticket_seq", "USAGE")), "unexpected direct grant: sequence public.ticket_seq USAGE"),
    (lambda a: a["direct_grants"].append(_direct("sequence", "public.ticket_seq", "UPDATE")), "unexpected direct grant: sequence"),
    (lambda a: a["direct_grants"].append(_direct("sequence", "public.ticket_seq", "SELECT")), "unexpected direct grant: sequence"),
    (lambda a: a["direct_grants"].append(_direct("routine", "public.helper()", "EXECUTE")), "unexpected direct grant: routine public.helper() EXECUTE"),
    (lambda a: a["direct_grants"].append(_direct("type", "public.mood", "USAGE")), "unexpected direct grant: type"),
    (lambda a: a["direct_grants"].append(_direct("language", "plpgsql", "USAGE")), "unexpected direct grant: language"),
    (lambda a: a["direct_grants"].append(_direct("foreign_server", "srv", "USAGE")), "unexpected direct grant: foreign_server"),
    (lambda a: a["direct_grants"].append(_direct("foreign_data_wrapper", "fdw", "USAGE")), "unexpected direct grant: foreign_data_wrapper"),
    (lambda a: a["direct_grants"].append(_direct("tablespace", "ts", "CREATE")), "unexpected direct grant: tablespace"),
    (lambda a: a["direct_grants"].append(_direct("large_object", "16400", "SELECT")), "unexpected direct grant: large_object"),
    (lambda a: a["direct_grants"].append(_direct("parameter", "work_mem", "SET")), "unexpected direct grant: parameter"),
    # approved grants must all be present and never grantable
    (lambda a: a["direct_grants"].pop(0), "missing direct grant"),
    (lambda a: a["direct_grants"][0].update(grantable=True), "WITH GRANT OPTION"),
    (lambda a: a.pop("direct_grants"), "did not report direct grants"),
    # effective write-capable / dangerous access inherited through PUBLIC is labelled and fails
    (lambda a: a["sequences"][0].update(privileges=["USAGE"]), "write-capable privilege(s) ['USAGE'] inherited via PUBLIC"),
    (lambda a: a["sequences"][0].update(privileges=["UPDATE"]), "write-capable privilege(s) ['UPDATE'] inherited via PUBLIC"),
    (lambda a: a["routines"][0].update(secdef=True), "SECURITY DEFINER"),
    (lambda a: a["relations"][0]["privileges"].append("INSERT"), "INSERT [inherited via PUBLIC]"),
    (lambda a: (a["relations"][0]["privileges"].append("DELETE"),
                a["direct_grants"].append(_direct("relation", "public.branches", "DELETE"))), "DELETE [direct]"),
    (lambda a: a["relations"].append({"schema": "public", "name": "x", "kind": "v", "privileges": ["SELECT"]}),
     "SELECT [inherited via PUBLIC]"),
    (lambda a: a["relations"].append({"schema": "app", "name": "t", "kind": "r", "privileges": ["UPDATE"]}),
     "app.t: unexpected privileges"),
    (lambda a: a["schemas"][0].update(create=True), "has CREATE on schema public (inherited via PUBLIC)"),
    (lambda a: a["database"].update(create=True), "(inherited via PUBLIC)"),
])
def test_expanded_permission_audit_detects(mutate, expect):
    a = good_audit()
    mutate(a)
    findings = sp.evaluate_role_state(a)
    assert any(expect in f for f in findings), findings


def test_standard_public_defaults_are_reported_but_not_rejected():
    """TEMPORARY on the database, PUBLIC routine EXECUTE and PUBLIC USAGE on public are NOT failures."""
    a = good_audit()
    assert a["database"]["temporary"] is True
    assert any(g["kind"] == "routine" for g in a["public_grants"])
    assert sp.evaluate_role_state(a) == []
    info = sp.describe_privilege_sources(a)
    text = "\n".join(info)
    assert "database saffron_bank TEMPORARY: effective=True, source=PUBLIC only" in text
    assert "database saffron_bank CONNECT: effective=True, source=direct + PUBLIC" in text
    assert "schema public USAGE: effective=True, source=direct + PUBLIC" in text
    assert "executable by maskx_reader: 1 (1 via PUBLIC, 0 direct)" in text
    assert "direct grants to maskx_reader: 11 (expected 11" in text


def test_expected_direct_grants_are_exactly_the_approved_set():
    grants = sp.expected_direct_grants("saffron_bank")
    assert ("database", "saffron_bank", "CONNECT") in grants and ("schema", "public", "USAGE") in grants
    assert {g for g in grants if g[0] == "relation"} == {("relation", f"public.{t}", "SELECT") for t in sp.TABLES}
    assert len(grants) == 2 + 9


def test_audit_sql_covers_every_acl_catalog_and_sequences_and_routines():
    sql = sp.audit_sql()
    for catalog in ["pg_database", "pg_namespace", "pg_class", "pg_attribute", "pg_proc", "pg_type", "pg_language",
                    "pg_foreign_data_wrapper", "pg_foreign_server", "pg_tablespace", "pg_largeobject_metadata",
                    "pg_parameter_acl"]:
        assert catalog in sql, catalog
    for needle in ["has_sequence_privilege", "has_function_privilege", "'USAGE','SELECT','UPDATE'", "prosecdef",
                   "'direct_grants'", "'public_grants'", "a.grantee = 0"]:
        assert needle in sql, needle
    # direct grants never match PUBLIC: grantee is always the role's own oid
    assert sql.count("a.grantee = (SELECT oid FROM pg_roles WHERE rolname = 'maskx_reader')") == 12


def test_acl_snapshot_includes_sequences_and_routines():
    sql = sp.acl_snapshot_sql()
    assert "'sequence'" in sql and "'routine'" in sql and "acldefault('s'" in sql and "acldefault('f'" in sql


def test_acl_comparison_detects_sequence_and_routine_changes():
    db = "saffron_bank"
    before = {tuple(r) for r in base_acl()} | {("sequence", "public.s", "PUBLIC", "USAGE", "f"),
                                                ("routine", "public.helper()", "PUBLIC", "EXECUTE", "f")}
    after = before | sp.expected_reader_acl(db)
    assert sp.compare_acl_snapshots(before, after, db, False) == []
    assert any("unrelated" in p for p in sp.compare_acl_snapshots(before, after - {("sequence", "public.s", "PUBLIC", "USAGE", "f")}, db, False))
    assert any("unrelated" in p for p in sp.compare_acl_snapshots(before, after | {("routine", "public.helper()", "bob", "EXECUTE", "f")}, db, False))


def test_public_grants_are_never_modified_by_any_sql():
    v = sp.scram_sha256_verifier("pw-for-public-test")
    for sql in (sp.create_role_sql(v), sp.rotate_password_sql(v)):
        body = re.sub(r"--.*", "", sql).upper()
        assert not re.search(r"\b(TO|FROM) PUBLIC\b", body)
        assert "REVOKE" not in body and "TEMPORARY" not in body and "DEFAULT PRIVILEGES" not in body


def test_acl_comparison():
    db = "saffron_bank"
    before = {tuple(r) for r in base_acl()}
    after = before | sp.expected_reader_acl(db)
    assert sp.compare_acl_snapshots(before, after, db, role_existed=False) == []
    # PUBLIC TEMPORARY removed
    no_temp = {r for r in after if r[3] != "TEMPORARY"}
    assert any("TEMPORARY" in p for p in sp.compare_acl_snapshots(before, no_temp, db, False))
    # an unrelated ACL entry changed
    changed = set(after) | {("relation", "public.customers", "someone", "SELECT", "f")}
    assert any("unrelated" in p for p in sp.compare_acl_snapshots(before, changed, db, False))
    # reader got an extra privilege
    extra = set(after) | {("relation", "public.customers", sp.ROLE, "INSERT", "f")}
    assert any("differ from design" in p for p in sp.compare_acl_snapshots(before, extra, db, False))


def test_preflight_evaluation():
    good = {"database": "saffron_bank", "user": "saffron", "is_superuser": True, "version_num": 160015,
            "tables": list(sp.TABLES)}
    assert sp.evaluate_preflight(good, "saffron_bank", "saffron") == []
    assert sp.evaluate_preflight({**good, "database": "other"}, "saffron_bank", "saffron")
    assert sp.evaluate_preflight({**good, "is_superuser": False}, "saffron_bank", "saffron")
    assert sp.evaluate_preflight({**good, "tables": ["branches"]}, "saffron_bank", "saffron")
    assert sp.evaluate_preflight({**good, "version_num": 140012}, "saffron_bank", "saffron")


# --------------------------------------------------------------------------- .env handling
def test_render_env_changes_only_the_two_keys_and_preserves_newlines():
    original = ("# header\r\nAPP_ENV=development\r\nPG_USER=old_value\r\n# PG_PASSWORD note\r\nPG_PASSWORD=\r\n"
                "JWT_SECRET=abc\r\nPG_HOST=127.0.0.1\r\n")
    new = sp.render_env(original, {"PG_USER": "maskx_reader", "PG_PASSWORD": "NEWPW"})
    assert new == original.replace("PG_USER=old_value", "PG_USER=maskx_reader").replace(
        "\r\nPG_PASSWORD=\r\n", "\r\nPG_PASSWORD=NEWPW\r\n")
    assert "\n" not in new.replace("\r\n", "")  # newline style untouched


def test_render_env_appends_missing_keys_without_touching_others():
    new = sp.render_env("A=1\nB=2\n", {"PG_USER": "u", "PG_PASSWORD": "p"})
    assert new == "A=1\nB=2\nPG_USER=u\nPG_PASSWORD=p\n"


def test_update_env_file_is_atomic_on_failure(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    before = env.read_bytes()

    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(sp.os, "replace", boom)
    with pytest.raises(PermissionError):
        sp.update_env_file(env, {"PG_USER": "maskx_reader", "PG_PASSWORD": "secretvalue"})
    assert env.read_bytes() == before
    assert [p.name for p in tmp_path.iterdir()] == [".env"]  # temp file cleaned up


# --------------------------------------------------------------------------- end-to-end flows (fakes)
def _created_password(env: Path) -> str:
    return sp.read_env_values(env.read_bytes().decode(), ("PG_PASSWORD",))["PG_PASSWORD"]


def test_fresh_setup_flow_is_safe_and_updates_only_two_env_keys(tmp_path, capsys):
    env = make_env(tmp_path)
    original = env.read_bytes().decode()
    fake = FakeExecutor(role_exists=False)
    rc = sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok)
    assert rc == sp.EXIT_OK
    out = capsys.readouterr()

    # exactly one role-creating statement, executed once, as the admin over the local socket
    assert fake.markers().count("create_role") == 1
    assert "rotate_password" not in fake.markers()
    password = _created_password(env)
    assert len(password) >= 40

    # secrets never appear in arguments, stdin, stdout or stderr
    for args, stdin in fake.calls:
        assert password not in " ".join(args)
        assert password not in (stdin or "")
        assert "PASSWORD" not in " ".join(args).upper()
    assert password not in out.out and password not in out.err
    for args, _ in fake.calls:
        if args[:2] == ["docker", "exec"]:
            assert "-h" not in args  # local socket only
            assert "PGPASSWORD" not in " ".join(args)

    # the verifier sent to the server really corresponds to the generated password
    create_stdin = next(s for a, s in fake.calls if (s or "").startswith("-- maskx:create_role"))
    m = re.search(r"SCRAM-SHA-256\$(\d+):([^$]+)\$([^:]+):([^']+)'", create_stdin)
    expected = sp.scram_sha256_verifier(password, salt=base64.b64decode(m.group(2)), iterations=int(m.group(1)))
    assert expected in create_stdin

    # nothing ran before verification passed; admin vs reader sessions are as designed
    users = [a[a.index("-U") + 1] for a, _ in fake.calls if a[:2] == ["docker", "exec"]]
    assert set(users) == {"saffron", "maskx_reader"}
    probes = [m for m in fake.markers() if m.startswith("probe:")]
    assert len(probes) == len(sp.build_probes("saffron"))

    # .env: only PG_USER/PG_PASSWORD differ, line for line
    new_lines, old_lines = env.read_bytes().decode().split("\r\n"), original.split("\r\n")
    assert len(new_lines) == len(old_lines)
    changed = [(o, n) for o, n in zip(old_lines, new_lines) if o != n]
    assert changed == [("PG_PASSWORD=", f"PG_PASSWORD={password}")]
    assert "JWT_SECRET=keep-this-jwt-secret" in new_lines and "HMAC_SECRET=keep-this-hmac-secret" in new_lines

    # no SQL anywhere touches PUBLIC, TEMPORARY, data or other roles
    # (rolled-back, WHERE-false denial probes run as the reader are covered by their own test)
    all_sql = "\n".join(s or "" for _, s in fake.calls if not (s or "").startswith("-- maskx:probe:")).upper()
    for bad in ["REVOKE", "TEMPORARY ON", "TRUNCATE TABLE", "DROP ", "DELETE FROM", " TO PUBLIC"]:
        assert bad not in all_sql


def test_setup_with_wrong_pg_user_in_env_gets_corrected(tmp_path):
    env = make_env(tmp_path)
    env.write_bytes(env.read_bytes().replace(b"PG_USER=maskx_reader", b"PG_USER=something_else"))
    rc = sp.run_setup(args_for(env, "--yes"), executor=FakeExecutor(), login_check=login_ok)
    assert rc == sp.EXIT_OK
    assert sp.read_env_values(env.read_bytes().decode(), ("PG_USER",))["PG_USER"] == "maskx_reader"


def test_confirmation_declined_changes_nothing(tmp_path):
    env = make_env(tmp_path)
    before = env.read_bytes()
    fake = FakeExecutor()
    rc = sp.run_setup(args_for(env), executor=fake, login_check=login_ok, confirm=lambda prompt: False)
    assert rc == sp.EXIT_ABORT
    assert not (set(fake.markers()) & MUTATING)
    assert env.read_bytes() == before


def test_dry_run_changes_nothing(tmp_path):
    env = make_env(tmp_path)
    before = env.read_bytes()
    fake = FakeExecutor()
    assert sp.run_setup(args_for(env, "--dry-run"), executor=fake, login_check=login_ok) == sp.EXIT_OK
    assert not (set(fake.markers()) & MUTATING)
    assert not any(m.startswith("probe:") for m in fake.markers())
    assert env.read_bytes() == before


def test_existing_correct_role_with_working_env_is_only_verified(tmp_path):
    env = make_env(tmp_path, pg_password="existing-working-password")
    before = env.read_bytes()
    fake = FakeExecutor(role_exists=True)
    rc = sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok)
    assert rc == sp.EXIT_OK
    assert not (set(fake.markers()) & MUTATING)
    assert env.read_bytes() == before
    assert any(m.startswith("probe:") for m in fake.markers())  # still verified, incl. denied writes


def test_existing_role_with_elevated_privileges_fails_closed(tmp_path):
    for mutate in (lambda a: a["role"].update(rolsuper=True),
                   lambda a: a.update(member_of=["pg_read_all_data"]),
                   lambda a: a["relations"][0]["privileges"].append("UPDATE")):
        env = make_env(tmp_path, pg_password="existing-working-password")
        before = env.read_bytes()
        fake = FakeExecutor(role_exists=True)
        fake.audit_mutator = mutate
        rc = sp.run_setup(args_for(env, "--yes", "--rotate-password"), executor=fake, login_check=login_ok)
        assert rc == sp.EXIT_DRIFT
        assert not (set(fake.markers()) & MUTATING), "must not change anything when role drifted"
        assert not any(m.startswith("probe:") for m in fake.markers())
        assert env.read_bytes() == before


def test_existing_role_without_usable_password_requires_explicit_rotation(tmp_path):
    env = make_env(tmp_path, pg_password="")
    before = env.read_bytes()
    fake = FakeExecutor(role_exists=True)
    rc = sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_fail)
    assert rc == sp.EXIT_CREDENTIALS
    assert not (set(fake.markers()) & MUTATING)
    assert env.read_bytes() == before


def test_rotation_only_changes_password(tmp_path, capsys):
    env = make_env(tmp_path, pg_password="old-password-value")
    fake = FakeExecutor(role_exists=True)
    rc = sp.run_setup(args_for(env, "--yes", "--rotate-password"), executor=fake, login_check=login_ok)
    assert rc == sp.EXIT_OK
    assert fake.rotated and not fake.created
    assert "create_role" not in fake.markers()
    new_pw = _created_password(env)
    assert new_pw != "old-password-value" and len(new_pw) >= 40
    out = capsys.readouterr()
    assert new_pw not in out.out + out.err
    assert all(new_pw not in (s or "") for _, s in fake.calls)


def test_docker_unavailable_or_unhealthy_fails_before_any_sql(tmp_path):
    env = make_env(tmp_path)
    before = env.read_bytes()
    for fake in (FakeExecutor(docker_missing=True), FakeExecutor(container="running|unhealthy"),
                 FakeExecutor(container="exited|")):
        with pytest.raises(sp.SetupError):
            sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok)
        assert not any(a[:2] == ["docker", "exec"] for a, _ in fake.calls)
    assert env.read_bytes() == before


def test_probe_that_is_not_rejected_fails_verification_and_env_is_not_updated(tmp_path):
    env = make_env(tmp_path)
    before = env.read_bytes()
    fake = FakeExecutor()
    fake.probe_override["insert_denied"] = "NONE"  # simulate a write that was NOT denied
    rc = sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok)
    assert rc == sp.EXIT_VERIFY
    assert env.read_bytes() == before


def test_public_temporary_removed_is_detected_and_env_not_updated(tmp_path):
    env = make_env(tmp_path)
    before = env.read_bytes()
    fake = FakeExecutor()
    fake.drop_public_temp = True
    assert sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok) == sp.EXIT_VERIFY
    assert env.read_bytes() == before


def test_reader_count_mismatch_is_detected(tmp_path):
    env = make_env(tmp_path)
    fake = FakeExecutor()
    fake.reader_counts = {**COUNTS, "customers": 1}
    assert sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok) == sp.EXIT_VERIFY


def test_host_login_failure_restores_the_original_env_bytes(tmp_path, capsys):
    env = make_env(tmp_path)
    before = env.read_bytes()
    seen: dict = {}

    def failing_login(env_path, counts):
        seen["during"] = env_path.read_bytes()  # the new credentials were in place when the login was tried
        raise sp.SetupError("Host-side login test failed (OperationalError).", sp.EXIT_CREDENTIALS)

    fake = FakeExecutor()
    rc = sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=failing_login)
    assert rc == sp.EXIT_CREDENTIALS
    assert seen["during"] != before and b"PG_PASSWORD=" + b"\r\n" not in seen["during"]
    assert env.read_bytes() == before, "original .env must be restored byte for byte"
    assert [p.name for p in tmp_path.iterdir()] == [".env"], "no temp files left behind"
    new_password = sp.read_env_values(seen["during"].decode(), ("PG_PASSWORD",))["PG_PASSWORD"]
    out = capsys.readouterr()
    assert new_password not in out.out + out.err
    assert "SCRAM-SHA-256$" not in out.out.replace("SCRAM-SHA-256$[REDACTED]", "")
    assert "restored to its exact original bytes" in out.out
    assert "--rotate-password" in out.out  # explains that the role now has an unsaved password


def test_env_restore_preserves_unusual_original_bytes(tmp_path):
    env = make_env(tmp_path)
    original = env.read_bytes() + b"# trailing \xc3\xa9 comment without newline"  # valid UTF-8, no final newline
    env.write_bytes(original)
    rc = sp.run_setup(args_for(env, "--yes"), executor=FakeExecutor(), login_check=login_fail)
    assert rc == sp.EXIT_CREDENTIALS
    assert env.read_bytes() == original


def test_env_restore_failure_is_critical_and_never_prints_secrets(tmp_path, monkeypatch, capsys):
    env = make_env(tmp_path)
    before = env.read_bytes()
    real_replace = sp.os.replace
    calls = {"n": 0}

    def replace_then_fail(src, dst):
        calls["n"] += 1
        if calls["n"] == 1:
            return real_replace(src, dst)  # the update succeeds ...
        raise PermissionError("cannot restore")  # ... the restore does not

    monkeypatch.setattr(sp.os, "replace", replace_then_fail)
    rc = sp.run_setup(args_for(env, "--yes"), executor=FakeExecutor(), login_check=login_fail)
    assert rc == sp.EXIT_ENVFILE
    out = capsys.readouterr()
    assert "CRITICAL" in out.out and ".env could NOT be restored" in out.out
    password = sp.read_env_values(env.read_bytes().decode(), ("PG_PASSWORD",))["PG_PASSWORD"]
    assert password and env.read_bytes() != before  # file still holds the new value, so the user is told
    assert password not in out.out + out.err
    assert [p.name for p in tmp_path.iterdir()] == [".env"]  # failed restore cleaned up its temp file


def test_restore_refuses_to_overwrite_a_concurrent_edit(tmp_path):
    env = make_env(tmp_path)
    change = sp.update_env_file(env, {"PG_USER": "maskx_reader", "PG_PASSWORD": "pw-1234"})
    env.write_bytes(change.updated + b"# edited by someone else\r\n")
    with pytest.raises(sp.EnvConflictError):
        sp.restore_env_file(env, change)
    assert env.read_bytes().endswith(b"# edited by someone else\r\n")


def test_login_failure_with_concurrent_env_edit_is_critical_not_overwritten(tmp_path, capsys):
    env = make_env(tmp_path)

    def edit_then_fail(env_path, counts):
        env_path.write_bytes(env_path.read_bytes() + b"EXTRA=1\r\n")
        raise sp.SetupError("Host-side login test failed (OperationalError).", sp.EXIT_CREDENTIALS)

    rc = sp.run_setup(args_for(env, "--yes"), executor=FakeExecutor(), login_check=edit_then_fail)
    assert rc == sp.EXIT_ENVFILE
    assert env.read_bytes().endswith(b"EXTRA=1\r\n")
    assert "CRITICAL" in capsys.readouterr().out


def test_env_changed_during_setup_is_not_overwritten(tmp_path):
    env = make_env(tmp_path)

    class Racy(FakeExecutor):
        def run(self, args, stdin=None):
            if (stdin or "").startswith("-- maskx:counts") and self.created:
                env.write_bytes(env.read_bytes() + b"RACE=1\r\n")
            return super().run(args, stdin)

    rc = sp.run_setup(args_for(env, "--yes"), executor=Racy(), login_check=login_ok)
    assert rc == sp.EXIT_ENVFILE
    assert env.read_bytes().endswith(b"RACE=1\r\n")
    assert sp.read_env_values(env.read_bytes().decode(), ("PG_PASSWORD",))["PG_PASSWORD"] == ""


def test_successful_setup_keeps_new_env_when_login_works(tmp_path):
    env = make_env(tmp_path)
    before = env.read_bytes()
    assert sp.run_setup(args_for(env, "--yes"), executor=FakeExecutor(), login_check=login_ok) == sp.EXIT_OK
    assert env.read_bytes() != before


# ---- duplicate PG_USER / PG_PASSWORD keys ---------------------------------------------------------
def test_find_duplicate_keys():
    text = "PG_USER=a\r\n# PG_USER=commented\r\nPG_PASSWORD=x\r\nexport pg_user=b\r\nOTHER=1\r\nOTHER=2\r\n"
    assert sp.find_duplicate_keys(text, sp.ENV_KEYS) == {"PG_USER": [1, 4]}
    assert sp.find_duplicate_keys("PG_USER=a\nPG_PASSWORD=b\n", sp.ENV_KEYS) == {}
    assert sp.find_duplicate_keys("PG_PASSWORD=a\nPG_PASSWORD=b\nPG_PASSWORD=c\n", sp.ENV_KEYS) == {"PG_PASSWORD": [1, 2, 3]}


@pytest.mark.parametrize("extra", [b"PG_USER=again\r\n", b"PG_PASSWORD=another-secret-value\r\n",
                                   b"pg_password=lowercase-secret\r\n", b"export PG_USER=x\r\n"])
@pytest.mark.parametrize("flags", [("--yes",), ("--dry-run",), ("--verify-only",), ("--yes", "--rotate-password")])
def test_duplicate_env_keys_stop_before_any_database_access(tmp_path, extra, flags):
    env = make_env(tmp_path, pg_password="existing-password-value")
    env.write_bytes(env.read_bytes() + extra)
    before = env.read_bytes()
    fake = FakeExecutor(role_exists=True)
    with pytest.raises(sp.SetupError) as exc:
        sp.run_setup(args_for(env, *flags), executor=fake, login_check=login_ok)
    assert exc.value.code == sp.EXIT_ENV
    assert fake.calls == [], "no docker/psql call of any kind may happen"
    assert env.read_bytes() == before
    message = str(exc.value)
    assert "Duplicate definitions" in message and "lines" in message and "Nothing was changed" in message
    for secret in ("another-secret-value", "lowercase-secret", "existing-password-value", "again"):
        assert secret not in message


def test_duplicate_report_names_keys_and_lines_but_no_values(tmp_path):
    env = make_env(tmp_path)
    env.write_bytes(env.read_bytes() + b"PG_PASSWORD=hunter2hunter2\r\n")
    with pytest.raises(sp.SetupError) as exc:
        sp.inspect_env_file(env, {})
    assert "PG_PASSWORD defined 2 times (lines 6, 9)" in str(exc.value)
    assert "hunter2" not in str(exc.value)


def test_commented_keys_are_not_duplicates(tmp_path):
    env = make_env(tmp_path)  # contains "# a comment mentioning PG_PASSWORD"
    assert sp.inspect_env_file(env, {}) == env.read_bytes()


@pytest.mark.parametrize("key", ["PG_USER", "PG_PASSWORD", "pg_password"])
def test_process_environment_override_is_refused(tmp_path, key):
    env = make_env(tmp_path)
    fake = FakeExecutor()
    with pytest.raises(sp.SetupError) as exc:
        sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok, environ={key: "x-secret"})
    assert "process environment" in str(exc.value) and "x-secret" not in str(exc.value)
    assert fake.calls == []


def test_env_must_be_utf8_and_writable(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    env.write_bytes(b"PG_USER=\xff\xfe\r\n")
    with pytest.raises(sp.SetupError):
        sp.inspect_env_file(env, {})
    env.write_bytes(b"PG_USER=a\r\n")
    monkeypatch.setattr(sp.os, "access", lambda *a, **k: False)
    with pytest.raises(sp.SetupError):
        sp.inspect_env_file(env, {})


def test_verify_only_never_mutates_and_requires_role(tmp_path):
    env = make_env(tmp_path, pg_password="existing-working-password")
    before = env.read_bytes()
    fake = FakeExecutor(role_exists=True)
    assert sp.run_setup(args_for(env, "--verify-only"), executor=fake, login_check=login_ok) == sp.EXIT_OK
    assert not (set(fake.markers()) & MUTATING) and env.read_bytes() == before
    fake2 = FakeExecutor(role_exists=False)
    assert sp.run_setup(args_for(env, "--verify-only"), executor=fake2, login_check=login_ok) == sp.EXIT_VERIFY
    assert not (set(fake2.markers()) & MUTATING)


def test_option_conflicts_rejected(tmp_path):
    env = make_env(tmp_path)
    with pytest.raises(sp.SetupError):
        sp.run_setup(args_for(env, "--dry-run", "--verify-only"), executor=FakeExecutor())
    with pytest.raises(sp.SetupError):
        sp.run_setup(args_for(env, "--verify-only", "--rotate-password"), executor=FakeExecutor())
    with pytest.raises(sp.SetupError):
        sp.run_setup(args_for(env, "--admin-user", "maskx_reader"), executor=FakeExecutor())


def test_env_file_must_exist(tmp_path):
    with pytest.raises(sp.SetupError):
        sp.run_setup(args_for(tmp_path / "missing.env", "--yes"), executor=FakeExecutor(), login_check=login_ok)


def test_env_write_failure_reports_exit_code_5(tmp_path, monkeypatch):
    env = make_env(tmp_path)

    def boom(*a, **k):
        raise PermissionError("no")

    monkeypatch.setattr(sp.os, "replace", boom)
    rc = sp.run_setup(args_for(env, "--yes"), executor=FakeExecutor(), login_check=login_ok)
    assert rc == sp.EXIT_ENVFILE


def test_subprocess_executor_never_uses_a_shell(monkeypatch):
    seen = {}

    class Done:
        returncode, stdout, stderr = 0, "ok", ""

    def fake_run(args, **kw):
        seen.update(kw, args=args)
        return Done()

    monkeypatch.setattr(subprocess, "run", fake_run)
    r = sp.SubprocessExecutor().run(["docker", "exec", "-i", "c", "psql"], "SELECT 1;")
    assert r.stdout == "ok" and seen["shell"] is False and seen["input"] == "SELECT 1;"


def test_app_settings_reject_admin_role_for_application_use(monkeypatch):
    """Task B: the application selects its PostgreSQL user from PG_USER via Settings and refuses 'saffron'."""
    from pydantic import ValidationError

    from app.core.config import Settings
    from app.core.database import build_postgres_target_url

    monkeypatch.setenv("PG_USER", "maskx_reader")
    monkeypatch.setenv("PG_PASSWORD", "unit-test-only")
    url = build_postgres_target_url(Settings(_env_file=None))
    assert url.username == "maskx_reader"
    monkeypatch.setenv("PG_USER", "saffron")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


# --------------------------------------------------------------------------- effective SCHEMA privileges
def _schema(name, usage=False, create=False):
    return {"name": name, "usage": usage, "create": create}


def test_correct_standard_permissions_on_public_and_other_schemas_pass():
    a = good_audit()
    assert a["schemas"] == [_schema("public", usage=True, create=False)]
    assert sp.evaluate_role_state(a) == []
    a["schemas"] += [_schema("app"), _schema("audit"), _schema("reporting")]  # present but unusable: fine
    assert sp.evaluate_role_state(a) == []


@pytest.mark.parametrize("mutate,expect", [
    # another schema usable through PUBLIC (PUBLIC holds USAGE on it; the role has no direct grant)
    (lambda a: (a["schemas"].append(_schema("app", usage=True)),
                a["public_grants"].append({"kind": "schema", "object": "app", "privilege": "USAGE"})),
     "has USAGE on schema app (inherited via PUBLIC)"),
    # another schema usable through a DIRECT grant: labelled direct, and also reported as an unexpected direct grant
    (lambda a: (a["schemas"].append(_schema("app", usage=True)),
                a["direct_grants"].append(_direct("schema", "app", "USAGE"))),
     "has USAGE on schema app (direct)"),
    (lambda a: (a["schemas"].append(_schema("app", usage=True)),
                a["direct_grants"].append(_direct("schema", "app", "USAGE"))),
     "unexpected direct grant: schema app USAGE"),
    # CREATE on another schema, inherited and direct
    (lambda a: a["schemas"].append(_schema("app", create=True)), "has CREATE on schema app (inherited via PUBLIC)"),
    (lambda a: (a["schemas"].append(_schema("app", create=True)),
                a["direct_grants"].append(_direct("schema", "app", "CREATE"))),
     "has CREATE on schema app (direct)"),
    # USAGE and CREATE together on another schema: both reported
    (lambda a: a["schemas"].append(_schema("app", usage=True, create=True)), "has USAGE on schema app"),
    (lambda a: a["schemas"].append(_schema("app", usage=True, create=True)), "has CREATE on schema app"),
    # public itself: USAGE required, CREATE forbidden (labelled)
    (lambda a: a["schemas"][0].update(usage=False), "no USAGE on schema public"),
    (lambda a: a["schemas"][0].update(create=True), "has CREATE on schema public (inherited via PUBLIC)"),
    (lambda a: (a["schemas"][0].update(create=True),
                a["direct_grants"].append(_direct("schema", "public", "CREATE"))),
     "has CREATE on schema public (direct)"),
    # missing / non-boolean values are never treated as "fine"
    (lambda a: a["schemas"].clear(), "schema public not found in audit"),
    (lambda a: a["schemas"][0].pop("create"), "has CREATE on schema public"),
    (lambda a: a["schemas"].append({"name": "app", "usage": None, "create": False}), "has USAGE on schema app"),
])
def test_effective_schema_privileges_are_validated(mutate, expect):
    a = good_audit()
    mutate(a)
    findings = sp.evaluate_role_state(a)
    assert any(expect in f for f in findings), findings


def test_audit_sql_reports_effective_usage_and_create_for_every_non_system_schema():
    sql = sp.audit_sql()
    block = sql[sql.index("'schemas'"):sql.index("'relations'")]
    assert "has_schema_privilege('maskx_reader', n.oid, 'USAGE')" in block
    assert "has_schema_privilege('maskx_reader', n.oid, 'CREATE')" in block
    assert "nspname !~ '^pg_'" in block and "<> 'information_schema'" in block
    assert "'public'" not in block  # no schema is skipped: only system schemas are excluded


# ---- PUBLIC privileges are never modified, whatever the audit finds ---------------------------------
_PUBLIC_VIOLATIONS = [
    lambda a: (a["schemas"].append(_schema("app", usage=True)),
               a["public_grants"].append({"kind": "schema", "object": "app", "privilege": "USAGE"})),
    lambda a: a["schemas"].append(_schema("app", create=True)),
    lambda a: a["sequences"][0].update(privileges=["USAGE"]),
    lambda a: a["routines"][0].update(secdef=True),
    lambda a: a["relations"][0]["privileges"].append("INSERT"),
]
_FORBIDDEN_SQL = re.compile(r"\b(GRANT|REVOKE|ALTER|DROP|TRUNCATE|CREATE|INSERT|UPDATE|DELETE)\b")


@pytest.mark.parametrize("violation", _PUBLIC_VIOLATIONS)
def test_existing_role_with_inherited_public_violation_fails_closed_without_touching_public(tmp_path, violation):
    env = make_env(tmp_path, pg_password="existing-working-password")
    before = env.read_bytes()
    fake = FakeExecutor(role_exists=True)
    fake.audit_mutator = violation
    rc = sp.run_setup(args_for(env, "--yes", "--rotate-password"), executor=fake, login_check=login_ok)
    assert rc == sp.EXIT_DRIFT
    assert env.read_bytes() == before
    for _, stdin in fake.calls:
        body = re.sub(r"--.*|'[^']*'", "", (stdin or "")).upper()  # drop comments and string literals
        assert not _FORBIDDEN_SQL.search(body), body[:200]


@pytest.mark.parametrize("violation", _PUBLIC_VIOLATIONS)
def test_fresh_setup_with_public_violation_never_issues_public_statements(tmp_path, violation):
    env = make_env(tmp_path)
    before = env.read_bytes()
    fake = FakeExecutor(role_exists=False)
    fake.audit_mutator = violation
    rc = sp.run_setup(args_for(env, "--yes"), executor=fake, login_check=login_ok)
    assert rc == sp.EXIT_VERIFY and env.read_bytes() == before
    statements = [s for _, s in fake.calls if (s or "").startswith(("-- maskx:create_role", "-- maskx:rotate_password"))]
    assert len(statements) == 1  # the single approved create transaction, nothing else mutates
    sql = statements[0].upper()
    assert not re.search(r"\b(TO|FROM|ON)\s+PUBLIC\b", sql) and "REVOKE" not in sql and "TEMPORARY" not in sql
    assert "DEFAULT PRIVILEGES" not in sql and "FOR ROLE" not in sql


def test_evaluation_is_pure_and_does_not_modify_its_input():
    import copy

    a = good_audit()
    a["schemas"].append(_schema("app", usage=True, create=True))
    snapshot = copy.deepcopy(a)
    assert sp.evaluate_role_state(a)
    sp.describe_privilege_sources(a)
    assert a == snapshot


def test_describe_sources_labels_direct_and_public_schema_access():
    a = good_audit()
    a["schemas"].append(_schema("app", usage=True))
    text = "\n".join(sp.describe_privilege_sources(a))
    assert "schema public USAGE: effective=True, source=direct + PUBLIC" in text


# --------------------------------------------------------------------------- .env compare-and-swap (races)
def _only(tmp_path, prefix):
    return sorted(p.name for p in tmp_path.iterdir() if p.name.startswith(prefix))


def _racing_replace(monkeypatch, extra: bytes):
    """Simulates another process saving .env at the worst moment: right before our atomic rename-away."""
    real = sp.os.replace

    def racing(src, dst):
        if Path(dst).name.startswith(".env.quarantine-"):
            Path(src).write_bytes(Path(src).read_bytes() + extra)
        return real(src, dst)

    monkeypatch.setattr(sp.os, "replace", racing)


def test_update_race_between_check_and_swap_keeps_the_other_process_edit(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    before = env.read_bytes()
    _racing_replace(monkeypatch, b"# edited concurrently\r\n")
    with pytest.raises(sp.EnvConflictError):
        sp.update_env_file(env, {"PG_USER": "maskx_reader", "PG_PASSWORD": "pw-race-1"})
    assert env.read_bytes() == before + b"# edited concurrently\r\n"
    assert [p.name for p in tmp_path.iterdir()] == [".env"]


def test_restore_race_between_check_and_swap_keeps_the_other_process_edit(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    change = sp.update_env_file(env, {"PG_USER": "maskx_reader", "PG_PASSWORD": "pw-race-2"})
    _racing_replace(monkeypatch, b"# edited concurrently\r\n")
    with pytest.raises(sp.EnvConflictError):
        sp.restore_env_file(env, change)
    assert env.read_bytes() == change.updated + b"# edited concurrently\r\n"
    assert [p.name for p in tmp_path.iterdir()] == [".env"]


def test_swap_does_not_overwrite_a_file_recreated_during_the_swap(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    before = env.read_bytes()
    real_link = sp.os.link

    def link_after_someone_recreates(src, dst):
        if Path(dst).name == ".env":
            Path(dst).write_bytes(b"theirs\r\n")  # another process saved a brand-new .env in the window
        return real_link(src, dst)  # raises FileExistsError

    monkeypatch.setattr(sp.os, "link", link_after_someone_recreates)
    with pytest.raises(sp.EnvConflictError) as exc:
        sp.update_env_file(env, {"PG_USER": "maskx_reader", "PG_PASSWORD": "pw-race-3"})
    assert env.read_bytes() == b"theirs\r\n"  # their file wins
    quarantined = _only(tmp_path, ".env.quarantine-")
    assert len(quarantined) == 1 and quarantined[0] in str(exc.value)
    assert (tmp_path / quarantined[0]).read_bytes() == before  # nothing lost
    assert _only(tmp_path, ".env.tmp-") == []


def test_write_into_old_file_during_the_swap_is_preserved_in_quarantine(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    real_install = sp._install_no_overwrite

    def install_then_late_write(src, dst):
        real_install(src, dst)
        if Path(src).name.startswith(".env.tmp-"):  # a process with an old open handle writes now
            for q in tmp_path.glob(".env.quarantine-*"):
                q.write_bytes(q.read_bytes() + b"# late write\r\n")

    monkeypatch.setattr(sp, "_install_no_overwrite", install_then_late_write)
    with pytest.raises(sp.EnvConflictError) as exc:
        sp.update_env_file(env, {"PG_USER": "maskx_reader", "PG_PASSWORD": "pw-race-4"})
    quarantined = _only(tmp_path, ".env.quarantine-")
    assert len(quarantined) == 1 and quarantined[0] in str(exc.value)
    assert (tmp_path / quarantined[0]).read_bytes().endswith(b"# late write\r\n")  # their bytes are kept
    assert b"pw-race-4" in env.read_bytes()


def test_swap_success_leaves_no_temp_or_quarantine_files_and_exact_bytes(tmp_path):
    env = make_env(tmp_path)
    original = env.read_bytes()
    change = sp.update_env_file(env, {"PG_USER": "maskx_reader", "PG_PASSWORD": "pw-ok-1"})
    assert env.read_bytes() == change.updated != original
    assert [p.name for p in tmp_path.iterdir()] == [".env"]
    sp.restore_env_file(env, change)
    assert env.read_bytes() == original
    assert [p.name for p in tmp_path.iterdir()] == [".env"]


def test_swap_failure_before_any_move_leaves_everything_untouched(tmp_path, monkeypatch):
    env = make_env(tmp_path)
    before = env.read_bytes()

    def boom(*a, **k):
        raise PermissionError("locked by another process")  # e.g. Windows sharing violation

    monkeypatch.setattr(sp.os, "replace", boom)
    with pytest.raises(PermissionError):
        sp.compare_and_swap_file(env, before, b"new")
    assert env.read_bytes() == before and [p.name for p in tmp_path.iterdir()] == [".env"]


def test_setup_login_failure_with_race_during_restore_does_not_overwrite_and_is_critical(tmp_path, monkeypatch, capsys):
    env = make_env(tmp_path)
    real = sp.os.replace
    calls = {"quarantine": 0}

    def racing(src, dst):
        if Path(dst).name.startswith(".env.quarantine-"):
            calls["quarantine"] += 1
            if calls["quarantine"] == 2:  # the second swap is the restore
                Path(src).write_bytes(Path(src).read_bytes() + b"# edited during restore\r\n")
        return real(src, dst)

    monkeypatch.setattr(sp.os, "replace", racing)
    rc = sp.run_setup(args_for(env, "--yes"), executor=FakeExecutor(), login_check=login_fail)
    assert rc == sp.EXIT_ENVFILE
    assert env.read_bytes().endswith(b"# edited during restore\r\n")
    assert "CRITICAL" in capsys.readouterr().out
