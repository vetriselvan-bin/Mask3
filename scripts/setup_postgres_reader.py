#!/usr/bin/env python
"""MASKX Phase 2B - create / verify the least-privilege PostgreSQL role ``maskx_reader``.

STATUS: PREPARED FOR REVIEW. NOT YET EXECUTED against any database.

What it does (see docs/PHASE_2B_SETUP_REVIEW.md for the full explanation):

* Talks to PostgreSQL ONLY through ``docker exec -i <container> psql`` over the container's
  local unix socket (``pg_hba: local all all trust``). No admin password is used anywhere.
* Generates a random password, converts it to a SCRAM-SHA-256 verifier locally and sends only
  the verifier to the server (the plaintext never reaches psql, the server, logs or the console).
* Creates the role and its exact grants/settings in ONE transaction (all or nothing).
* If the role already exists it is only *audited*. Any deviation fails closed (nothing is changed).
* Audits DIRECT grants to the role across every ACL-bearing catalog (databases, schemas, relations,
  sequences, columns, routines, types, languages, FDWs, servers, tablespaces, large objects,
  parameters) and reports access inherited through PUBLIC separately (PUBLIC is never changed).
* Verifies attributes, memberships, ACLs, settings, SELECT access and that writes / DDL are denied
  (inside rolled-back transactions; DML probes use ``WHERE false``).
* Writes ``PG_USER`` and ``PG_PASSWORD`` (and nothing else) to the git-ignored root ``.env``,
  atomically, and restores the original bytes if the final host-side login test fails.
* Refuses to start if ``.env`` defines ``PG_USER``/``PG_PASSWORD`` more than once, or if either is
  set in the process environment (it would override ``.env``).
* Never touches table data, table definitions, PUBLIC privileges or the SQLite database.

Run with the backend virtualenv (it reuses the application's Settings / engine factory for the
final host-side login test):

    backend\\.venv\\Scripts\\python scripts\\setup_postgres_reader.py --dry-run
    backend\\.venv\\Scripts\\python scripts\\setup_postgres_reader.py
    backend\\.venv\\Scripts\\python scripts\\setup_postgres_reader.py --verify-only

Exit codes: 0 ok | 1 environment/preflight error | 2 existing role drift (fail closed)
            3 role OK but .env credentials unusable (use --rotate-password) | 4 verification failed
            5 .env could not be updated or restored | 130 aborted by user
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Protocol

ROOT = Path(__file__).resolve().parents[1]

ROLE = "maskx_reader"
DEFAULT_CONTAINER = "b1_smart_data_masking_pii-postgres-1"
DEFAULT_DATABASE = "saffron_bank"
DEFAULT_ADMIN_USER = "saffron"
SCHEMA = "public"
CONNECTION_LIMIT = 10
MIN_SERVER_VERSION_NUM = 150000  # pg_parameter_acl (PG15+) is part of the audit
ENV_KEYS = ("PG_USER", "PG_PASSWORD")

TABLES: tuple[str, ...] = (
    "branches",
    "customers",
    "kyc_records",
    "international_customers",
    "accounts",
    "cards",
    "transactions",
    "support_tickets",
    "loan_applications",
)

# role-level settings (pg_db_role_setting stores them as "name=value")
EXPECTED_SETTINGS: dict[str, str] = {
    "default_transaction_read_only": "on",
    "statement_timeout": "15s",
    "idle_in_transaction_session_timeout": "30s",
    "lock_timeout": "3s",
    "search_path": "public",
}

EXIT_OK, EXIT_ENV, EXIT_DRIFT, EXIT_CREDENTIALS, EXIT_VERIFY, EXIT_ENVFILE, EXIT_ABORT = 0, 1, 2, 3, 4, 5, 130

_IDENT = re.compile(r"^[a-z_][a-z0-9_]*$")
_SQLSTATE = re.compile(r"ERROR:\s+([0-9A-Z]{5})\b")
_VERIFIER = re.compile(r"SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+")


class SetupError(Exception):
    """Expected failure with a process exit code. The message must never contain secrets."""

    def __init__(self, message: str, code: int = EXIT_ENV):
        super().__init__(message)
        self.code = code


class EnvConflictError(Exception):
    """.env no longer has the bytes this run expects, so it must not be overwritten or restored."""


# --------------------------------------------------------------------------- helpers
def ident(name: str) -> str:
    """Validate and double-quote a SQL identifier (all identifiers here are fixed, simple names)."""
    if not _IDENT.match(name):
        raise SetupError(f"Refusing unsafe SQL identifier: {name!r}")
    return f'"{name}"'


def generate_password() -> str:
    """43 URL-safe characters (256 bits of entropy). Safe to embed anywhere; never printed."""
    return secrets.token_urlsafe(32)


def scram_sha256_verifier(password: str, *, salt: bytes | None = None, iterations: int = 4096) -> str:
    """PostgreSQL SCRAM-SHA-256 verifier (RFC 5802/7677), computed client-side.

    PostgreSQL accepts a pre-hashed verifier in ``PASSWORD '...'``, so the plaintext never reaches the
    server (and therefore never appears in server logs, even if a statement errors).
    The password is ASCII (token_urlsafe), so SASLprep is the identity function.
    """
    salt = salt if salt is not None else secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


class Redactor:
    """Removes registered secret values from any text before it is printed."""

    def __init__(self) -> None:
        self._secrets: list[str] = []

    def add(self, *values: str) -> None:
        self._secrets.extend(v for v in values if v)

    def clean(self, text: str) -> str:
        for s in self._secrets:
            text = text.replace(s, "[REDACTED]")
        text = re.sub(r"SCRAM-SHA-256\$[^\s'\"]+", "SCRAM-SHA-256$[REDACTED]", text)
        return re.sub(r"(?i)(password\s*(?:=|to)?\s*)'[^']*'", r"\1'[REDACTED]'", text)


# --------------------------------------------------------------------------- SQL
def _marker(name: str) -> str:
    return f"-- maskx:{name}\n"


def preflight_sql(role: str = ROLE) -> str:
    return _marker("preflight") + f"""SELECT json_build_object(
  'database', current_database(),
  'user', current_user,
  'is_superuser', (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
  'version_num', current_setting('server_version_num')::int,
  'tables', (SELECT COALESCE(json_agg(c.relname ORDER BY c.relname), '[]'::json)
             FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'),
  'role_exists', EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}')
)::text;
"""


def counts_sql(admin: bool = True) -> str:
    parts = ", ".join(f"'{t}', (SELECT count(*) FROM {SCHEMA}.{ident(t)})" for t in TABLES)
    return _marker("counts" if admin else "reader_counts") + f"SELECT json_build_object({parts})::text;\n"


_USER_SCHEMA = "n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'"


def _direct_grant_sources(role: str) -> str:
    """One SELECT per ACL-bearing catalog: grants whose grantee is the role itself (never PUBLIC).

    ``aclexplode(NULL)`` yields no rows, so objects with default (NULL) ACLs contribute nothing.
    """
    rid = f"(SELECT oid FROM pg_roles WHERE rolname = '{role}')"
    cols = "a.privilege_type::text AS privilege, a.is_grantable AS grantable"
    sources = [
        f"SELECT 'database'::text AS kind, d.datname::text AS object, {cols} "
        f"FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a WHERE a.grantee = {rid}",
        f"SELECT 'schema'::text, n.nspname::text, {cols} "
        f"FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a WHERE a.grantee = {rid}",
        f"SELECT (CASE c.relkind WHEN 'S' THEN 'sequence' ELSE 'relation' END)::text, "
        f"(n.nspname || '.' || c.relname)::text, {cols} "
        f"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        f"CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE a.grantee = {rid}",
        f"SELECT 'column'::text, (n.nspname || '.' || c.relname || '.' || t.attname)::text, {cols} "
        f"FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
        f"CROSS JOIN LATERAL aclexplode(t.attacl) a WHERE a.grantee = {rid}",
        f"SELECT 'routine'::text, "
        f"(n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')')::text, {cols} "
        f"FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        f"CROSS JOIN LATERAL aclexplode(p.proacl) a WHERE a.grantee = {rid}",
        f"SELECT 'type'::text, (n.nspname || '.' || t.typname)::text, {cols} "
        f"FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace "
        f"CROSS JOIN LATERAL aclexplode(t.typacl) a WHERE a.grantee = {rid}",
        f"SELECT 'language'::text, l.lanname::text, {cols} "
        f"FROM pg_language l CROSS JOIN LATERAL aclexplode(l.lanacl) a WHERE a.grantee = {rid}",
        f"SELECT 'foreign_data_wrapper'::text, w.fdwname::text, {cols} "
        f"FROM pg_foreign_data_wrapper w CROSS JOIN LATERAL aclexplode(w.fdwacl) a WHERE a.grantee = {rid}",
        f"SELECT 'foreign_server'::text, s.srvname::text, {cols} "
        f"FROM pg_foreign_server s CROSS JOIN LATERAL aclexplode(s.srvacl) a WHERE a.grantee = {rid}",
        f"SELECT 'tablespace'::text, s.spcname::text, {cols} "
        f"FROM pg_tablespace s CROSS JOIN LATERAL aclexplode(s.spcacl) a WHERE a.grantee = {rid}",
        f"SELECT 'large_object'::text, m.oid::text, {cols} "
        f"FROM pg_largeobject_metadata m CROSS JOIN LATERAL aclexplode(m.lomacl) a WHERE a.grantee = {rid}",
        f"SELECT 'parameter'::text, s.parname::text, {cols} "
        f"FROM pg_parameter_acl s CROSS JOIN LATERAL aclexplode(s.paracl) a WHERE a.grantee = {rid}",
    ]
    return "\n      UNION ALL\n      ".join(sources)


def _public_grant_sources() -> str:
    """Privileges held by PUBLIC (grantee 0, defaults expanded) on the database and user-schema objects."""
    cols = "a.privilege_type::text AS privilege"
    sources = [
        f"SELECT 'database'::text AS kind, d.datname::text AS object, {cols} "
        f"FROM pg_database d CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a "
        f"WHERE d.datname = current_database() AND a.grantee = 0",
        f"SELECT 'schema'::text, n.nspname::text, {cols} "
        f"FROM pg_namespace n CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a "
        f"WHERE {_USER_SCHEMA} AND a.grantee = 0",
        f"SELECT 'relation'::text, (n.nspname || '.' || c.relname)::text, {cols} "
        f"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        f"CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a "
        f"WHERE c.relkind IN ('r','p','v','m','f') AND {_USER_SCHEMA} AND a.grantee = 0",
        f"SELECT 'sequence'::text, (n.nspname || '.' || c.relname)::text, {cols} "
        f"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        f"CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('s', c.relowner))) a "
        f"WHERE c.relkind = 'S' AND {_USER_SCHEMA} AND a.grantee = 0",
        f"SELECT 'routine'::text, "
        f"(n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')')::text, {cols} "
        f"FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        f"CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a "
        f"WHERE {_USER_SCHEMA} AND a.grantee = 0",
    ]
    return "\n      UNION ALL\n      ".join(sources)


def audit_sql(role: str = ROLE) -> str:
    """Read-only audit: attributes, memberships, settings, DIRECT grants, PUBLIC grants, EFFECTIVE privileges."""
    return _marker("audit") + f"""SELECT json_build_object(
  'database_name', current_database(),
  'role', (SELECT row_to_json(r) FROM (
             SELECT rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication,
                    rolbypassrls, rolconnlimit, (rolvaliduntil IS NOT NULL) AS has_expiry
             FROM pg_roles WHERE rolname = '{role}') r),
  'member_of', (SELECT COALESCE(json_agg(g.rolname ORDER BY g.rolname), '[]'::json)
                FROM pg_auth_members m
                JOIN pg_roles g ON g.oid = m.roleid
                JOIN pg_roles u ON u.oid = m.member
                WHERE u.rolname = '{role}'),
  'has_members', (SELECT COALESCE(json_agg(u.rolname ORDER BY u.rolname), '[]'::json)
                  FROM pg_auth_members m
                  JOIN pg_roles g ON g.oid = m.roleid
                  JOIN pg_roles u ON u.oid = m.member
                  WHERE g.rolname = '{role}'),
  'settings', (SELECT COALESCE(json_agg(json_build_object('database', s.setdatabase::int, 'config', s.setconfig)), '[]'::json)
               FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole
               WHERE r.rolname = '{role}'),
  'owned_objects', (SELECT count(*) FROM pg_shdepend d JOIN pg_roles r ON r.oid = d.refobjid
                    WHERE d.refclassid = 'pg_authid'::regclass AND d.deptype = 'o' AND r.rolname = '{role}'),
  'default_acls', (SELECT count(*) FROM pg_default_acl a JOIN pg_roles r ON r.oid = a.defaclrole
                   WHERE r.rolname = '{role}'),
  'read_all_data', pg_has_role('{role}', 'pg_read_all_data', 'MEMBER'),
  'write_all_data', pg_has_role('{role}', 'pg_write_all_data', 'MEMBER'),
  'direct_grants', (SELECT COALESCE(json_agg(json_build_object(
                      'kind', g.kind, 'object', g.object, 'privilege', g.privilege, 'grantable', g.grantable)
                      ORDER BY g.kind, g.object, g.privilege), '[]'::json)
                    FROM (
      {_direct_grant_sources(role)}
                    ) g),
  'public_grants', (SELECT COALESCE(json_agg(json_build_object(
                      'kind', g.kind, 'object', g.object, 'privilege', g.privilege)
                      ORDER BY g.kind, g.object, g.privilege), '[]'::json)
                    FROM (
      {_public_grant_sources()}
                    ) g),
  'database', json_build_object(
      'connect', has_database_privilege('{role}', current_database(), 'CONNECT'),
      'create', has_database_privilege('{role}', current_database(), 'CREATE'),
      'temporary', has_database_privilege('{role}', current_database(), 'TEMPORARY')),
  'schemas', (SELECT COALESCE(json_agg(json_build_object(
                  'name', n.nspname,
                  'usage', has_schema_privilege('{role}', n.oid, 'USAGE'),
                  'create', has_schema_privilege('{role}', n.oid, 'CREATE')) ORDER BY n.nspname), '[]'::json)
              FROM pg_namespace n WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'),
  'relations', (SELECT COALESCE(json_agg(json_build_object(
                  'schema', n.nspname,
                  'name', c.relname,
                  'kind', c.relkind::text,
                  'privileges', (SELECT COALESCE(json_agg(p ORDER BY p), '[]'::json)
                                 FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) AS p
                                 WHERE has_table_privilege('{role}', c.oid, p)
                                    OR (p IN ('SELECT','INSERT','UPDATE','REFERENCES')
                                        AND has_any_column_privilege('{role}', c.oid, p)))
                ) ORDER BY n.nspname, c.relname), '[]'::json)
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                  AND c.relkind IN ('r','p','v','m','f')),
  'sequences', (SELECT COALESCE(json_agg(json_build_object(
                  'schema', n.nspname,
                  'name', c.relname,
                  'privileges', (SELECT COALESCE(json_agg(p ORDER BY p), '[]'::json)
                                 FROM unnest(ARRAY['USAGE','SELECT','UPDATE']) AS p
                                 WHERE has_sequence_privilege('{role}', c.oid, p))
                ) ORDER BY n.nspname, c.relname), '[]'::json)
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND c.relkind = 'S'),
  'routines', (SELECT COALESCE(json_agg(json_build_object(
                  'schema', n.nspname,
                  'name', p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
                  'secdef', p.prosecdef,
                  'execute', has_function_privilege('{role}', p.oid, 'EXECUTE')
                ) ORDER BY n.nspname, p.proname), '[]'::json)
               FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
               WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema')
)::text;
"""


def acl_snapshot_sql() -> str:
    """Effective ACL entries (defaults expanded) for the database, schemas, relations, sequences, routines."""
    entry = "CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END"
    return _marker("acl_snapshot") + f"""SELECT scope, object, grantee, privilege, grantable FROM (
  SELECT 'database' AS scope, d.datname::text AS object, {entry} AS grantee,
         a.privilege_type::text AS privilege, a.is_grantable AS grantable
  FROM pg_database d
  CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
  WHERE d.datname = current_database()
  UNION ALL
  SELECT 'schema', n.nspname::text, {entry}, a.privilege_type::text, a.is_grantable
  FROM pg_namespace n
  CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a
  WHERE {_USER_SCHEMA}
  UNION ALL
  SELECT 'relation', (n.nspname || '.' || c.relname)::text, {entry}, a.privilege_type::text, a.is_grantable
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
  WHERE c.relkind IN ('r','p','v','m','f') AND {_USER_SCHEMA}
  UNION ALL
  SELECT 'sequence', (n.nspname || '.' || c.relname)::text, {entry}, a.privilege_type::text, a.is_grantable
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('s', c.relowner))) a
  WHERE c.relkind = 'S' AND {_USER_SCHEMA}
  UNION ALL
  SELECT 'routine', (n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')')::text,
         {entry}, a.privilege_type::text, a.is_grantable
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
  WHERE {_USER_SCHEMA}
) s ORDER BY 1, 2, 3, 4;
"""


def create_role_sql(verifier: str, database: str = DEFAULT_DATABASE) -> str:
    """The ONLY statements that change the server. One transaction: all or nothing.

    Deliberately absent: any REVOKE, anything on PUBLIC, TEMPORARY, ALTER DEFAULT PRIVILEGES,
    INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER, CREATE, role memberships.
    """
    if not _VERIFIER.fullmatch(verifier):
        raise SetupError("Internal error: malformed password verifier.")
    tables = ", ".join(f"{SCHEMA}.{ident(t)}" for t in TABLES)
    settings = "\n".join(
        f"ALTER ROLE {ident(ROLE)} SET {name} = {_set_value(value)};" for name, value in EXPECTED_SETTINGS.items()
    )
    return _marker("create_role") + f"""BEGIN;
CREATE ROLE {ident(ROLE)} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  CONNECTION LIMIT {CONNECTION_LIMIT} PASSWORD '{verifier}';
GRANT CONNECT ON DATABASE {ident(database)} TO {ident(ROLE)};
GRANT USAGE ON SCHEMA {SCHEMA} TO {ident(ROLE)};
GRANT SELECT ON TABLE {tables} TO {ident(ROLE)};
{settings}
COMMIT;
"""


def _set_value(value: str) -> str:
    return value if value in ("on", "off") or value == "public" else f"'{value}'"


def rotate_password_sql(verifier: str) -> str:
    if not _VERIFIER.fullmatch(verifier):
        raise SetupError("Internal error: malformed password verifier.")
    return _marker("rotate_password") + f"ALTER ROLE {ident(ROLE)} WITH PASSWORD '{verifier}';\n"


def reader_session_sql() -> str:
    parts = ", ".join(f"'{t}', (SELECT count(*) FROM {SCHEMA}.{ident(t)})" for t in TABLES)
    return _marker("reader_session") + f"""SELECT json_build_object(
  'current_user', current_user,
  'session_user', session_user,
  'default_transaction_read_only', current_setting('default_transaction_read_only'),
  'statement_timeout', current_setting('statement_timeout'),
  'idle_in_transaction_session_timeout', current_setting('idle_in_transaction_session_timeout'),
  'lock_timeout', current_setting('lock_timeout'),
  'search_path', current_setting('search_path'),
  'is_superuser', current_setting('is_superuser'),
  'counts', json_build_object({parts})
)::text;
"""


@dataclass(frozen=True)
class Probe:
    name: str
    statement: str
    read_write: bool  # True: SET TRANSACTION READ WRITE first, so only PRIVILEGES can stop it
    expected_sqlstate: str


def build_probes(admin_user: str) -> list[Probe]:
    return [
        # role default: read-only transaction (25006 read_only_sql_transaction)
        Probe("default_read_only", "INSERT INTO public.branches SELECT * FROM public.branches WHERE false", False, "25006"),
        # privileges only (42501 insufficient_privilege); DML uses WHERE false so nothing could change
        Probe("insert_denied", "INSERT INTO public.branches SELECT * FROM public.branches WHERE false", True, "42501"),
        Probe("update_denied", "UPDATE public.customers SET cust_nm = cust_nm WHERE false", True, "42501"),
        Probe("delete_denied", "DELETE FROM public.customers WHERE false", True, "42501"),
        Probe("create_table_denied", "CREATE TABLE public.maskx_probe_tmp (id integer)", True, "42501"),
        Probe("alter_table_denied", "ALTER TABLE public.branches ADD COLUMN maskx_probe integer", True, "42501"),
        Probe("create_schema_denied", "CREATE SCHEMA maskx_probe_schema", True, "42501"),
        Probe("create_role_denied", "CREATE ROLE maskx_probe_role", True, "42501"),
        Probe("set_role_admin_denied", f"SET ROLE {ident(admin_user)}", True, "42501"),
    ]


def probe_sql(probe: Probe) -> str:
    rw = "SET TRANSACTION READ WRITE;\n" if probe.read_write else ""
    return (
        _marker(f"probe:{probe.name}")
        + "\\set VERBOSITY verbose\n"
        + "BEGIN;\n"
        + rw
        + probe.statement
        + ";\nROLLBACK;\n"
    )


# --------------------------------------------------------------------------- docker / psql
@dataclass
class Result:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class Executor(Protocol):
    def run(self, args: list[str], stdin: str | None = None) -> Result: ...


class SubprocessExecutor:
    """Runs a command without a shell. Secrets are never placed in ``args``; SQL goes via stdin."""

    def __init__(self, timeout: int = 90) -> None:
        self.timeout = timeout

    def run(self, args: list[str], stdin: str | None = None) -> Result:
        try:
            p = subprocess.run(
                args, input=stdin, capture_output=True, text=True, encoding="utf-8",
                timeout=self.timeout, check=False, shell=False,
            )
        except FileNotFoundError as e:
            raise SetupError("Docker CLI not found on PATH.") from e
        except subprocess.TimeoutExpired as e:
            raise SetupError(f"Command timed out after {self.timeout}s.") from e
        return Result(p.returncode, p.stdout or "", p.stderr or "")


class Postgres:
    """Thin wrapper: every statement goes to ``docker exec -i <container> psql`` via stdin."""

    def __init__(self, executor: Executor, container: str, database: str, admin_user: str, redactor: Redactor):
        self.executor, self.container, self.database = executor, container, database
        self.admin_user, self.redactor = admin_user, redactor

    def docker_state(self) -> str:
        r = self.executor.run(
            ["docker", "inspect", "--format",
             "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}", self.container]
        )
        if r.returncode != 0:
            raise SetupError(f"Container '{self.container}' not found or Docker not running.")
        return r.stdout.strip()

    def psql(self, sql: str, *, user: str | None = None, stop_on_error: bool = True) -> Result:
        args = ["docker", "exec", "-i", self.container, "psql", "-X", "-q",
                "-U", user or self.admin_user, "-d", self.database, "-At", "-F", "|"]
        if stop_on_error:
            args += ["-v", "ON_ERROR_STOP=1"]
        # NOTE: no -h => local unix socket => pg_hba "local ... trust"; no password involved.
        return self.executor.run(args, sql)

    def query_json(self, sql: str, *, user: str | None = None) -> dict:
        r = self.psql(sql, user=user)
        if r.returncode != 0:
            raise SetupError(self._err("SQL query failed", r))
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError as e:
            raise SetupError("Unexpected (non-JSON) output from psql.") from e

    def query_rows(self, sql: str) -> list[list[str]]:
        r = self.psql(sql)
        if r.returncode != 0:
            raise SetupError(self._err("SQL query failed", r))
        return [line.split("|") for line in r.stdout.splitlines() if line.strip()]

    def execute(self, sql: str, what: str) -> None:
        r = self.psql(sql)
        if r.returncode != 0:
            raise SetupError(self._err(f"{what} failed (transaction not committed)", r))

    def _err(self, prefix: str, r: Result) -> str:
        first = next((ln for ln in (r.stderr or "").splitlines() if ln.strip()), "no error text")
        return f"{prefix}: {self.redactor.clean(first)[:300]}"


# --------------------------------------------------------------------------- evaluation (pure)
def evaluate_preflight(info: dict, database: str, admin_user: str) -> list[str]:
    problems = []
    if info.get("database") != database:
        problems.append(f"connected database is {info.get('database')!r}, expected {database!r}")
    if info.get("user") != admin_user:
        problems.append(f"connected user is {info.get('user')!r}, expected {admin_user!r}")
    if not info.get("is_superuser"):
        problems.append("admin role is not a superuser (cannot create roles / grants)")
    if int(info.get("version_num", 0)) < MIN_SERVER_VERSION_NUM:
        problems.append("PostgreSQL < 15 (the audit reads pg_parameter_acl and pg_read_all_data membership)")
    missing = sorted(set(TABLES) - set(info.get("tables", [])))
    if missing:
        problems.append(f"expected tables missing in public: {', '.join(missing)}")
    return problems


def _norm_setting(entry: str) -> str:
    name, _, value = entry.partition("=")
    return f"{name.strip().lower()}={value.strip().strip(chr(34)).lower()}"


def expected_direct_grants(database: str) -> set[tuple[str, str, str]]:
    """The ONLY direct grants (grantee = the role itself) the role may hold."""
    grants = {("database", database, "CONNECT"), ("schema", SCHEMA, "USAGE")}
    grants |= {("relation", f"{SCHEMA}.{t}", "SELECT") for t in TABLES}
    return grants


def evaluate_role_state(state: dict, database: str | None = None) -> list[str]:
    """Compare an audit result with the approved design. Returns findings (empty list == exact match).

    * DIRECT grants (grantee = the role) must be exactly: CONNECT on the database, USAGE on schema public,
      SELECT on the nine tables, none with GRANT OPTION. Anything else fails closed.
    * Privileges merely INHERITED through PUBLIC are not failures by themselves (standard defaults such as
      database TEMPORARY or routine EXECUTE are reported separately by ``describe_privilege_sources``);
      they fail only where they would be dangerous: table/view access beyond SELECT on the nine tables,
      CREATE on the database or a schema, write-capable sequence access, or SECURITY DEFINER routines.
    """
    f: list[str] = []
    role = state.get("role")
    if not role:
        return ["role does not exist"]
    db_name = database or state.get("database_name") or DEFAULT_DATABASE
    expect_attrs = {
        "rolcanlogin": True, "rolsuper": False, "rolcreatedb": False, "rolcreaterole": False,
        "rolinherit": False, "rolreplication": False, "rolbypassrls": False,
    }
    for attr, want in expect_attrs.items():
        if role.get(attr) is not want:
            f.append(f"attribute {attr} is {role.get(attr)!r}, expected {want!r}")
    if role.get("rolconnlimit") != CONNECTION_LIMIT:
        f.append(f"connection limit is {role.get('rolconnlimit')!r}, expected {CONNECTION_LIMIT}")
    if role.get("has_expiry"):
        f.append("role has a password expiry (VALID UNTIL) set")

    if state.get("member_of"):
        f.append(f"role is a member of: {', '.join(state['member_of'])}")
    if state.get("has_members"):
        f.append(f"other roles are members of it: {', '.join(state['has_members'])}")
    if state.get("read_all_data"):
        f.append("effective member of pg_read_all_data")
    if state.get("write_all_data"):
        f.append("effective member of pg_write_all_data")
    if state.get("owned_objects"):
        f.append(f"role owns {state['owned_objects']} object(s)")
    if state.get("default_acls"):
        f.append(f"role has {state['default_acls']} ALTER DEFAULT PRIVILEGES entr(ies)")

    # role-level settings: exactly the approved five, all database-wide (setdatabase = 0)
    settings = state.get("settings", [])
    if len(settings) != 1 or settings[0].get("database") != 0:
        f.append("role settings are not a single database-wide set (per-database overrides present?)")
    got = {_norm_setting(s) for e in settings for s in (e.get("config") or [])}
    want = {_norm_setting(f"{k}={v}") for k, v in EXPECTED_SETTINGS.items()}
    for s in sorted(want - got):
        f.append(f"missing role setting: {s}")
    for s in sorted(got - want):
        f.append(f"unexpected role setting: {s}")

    # ---- DIRECT grants to the role (never PUBLIC): must be exactly the approved set --------------
    if "direct_grants" not in state:
        f.append("audit did not report direct grants (cannot verify)")
        direct_rows: list[dict] = []
    else:
        direct_rows = state["direct_grants"]
        direct_keys = {(g["kind"], g["object"], g["privilege"]) for g in direct_rows}
        for kind, obj, priv in sorted(direct_keys - expected_direct_grants(db_name)):
            f.append(f"unexpected direct grant: {kind} {obj} {priv}")
        for kind, obj, priv in sorted(expected_direct_grants(db_name) - direct_keys):
            f.append(f"missing direct grant: {kind} {obj} {priv}")
        for g in direct_rows:
            if g.get("grantable"):
                f.append(f"direct grant WITH GRANT OPTION: {g['kind']} {g['object']} {g['privilege']}")
    direct = {(g["kind"], g["object"], g["privilege"]) for g in direct_rows}

    def source(kind: str, obj: str, priv: str) -> str:
        return "direct" if (kind, obj, priv) in direct else "inherited via PUBLIC"

    # ---- EFFECTIVE privileges (direct + PUBLIC) ----------------------------------------------
    db = state.get("database", {})
    if db.get("connect") is not True:
        f.append("no CONNECT privilege on the database")
    if db.get("create") is not False:
        f.append(f"has CREATE privilege on the database ({source('database', db_name, 'CREATE')})")
    # db['temporary'] comes from PUBLIC (standard default): informational only.

    # Effective SCHEMA privileges (direct + PUBLIC), for every non-system schema (the audit query already
    # excludes pg_* and information_schema):
    #   public       -> USAGE must be true,  CREATE must be false
    #   any other    -> USAGE must be false, CREATE must be false
    # Each finding says whether the privilege is a direct grant to the role or inherited via PUBLIC.
    # PUBLIC itself is only reported, never changed.
    schemas = state.get("schemas", [])
    if not any(s.get("name") == SCHEMA for s in schemas):
        f.append(f"schema {SCHEMA} not found in audit")
    for sch in schemas:
        name = sch["name"]
        if name == SCHEMA:
            if sch.get("usage") is not True:
                f.append("no USAGE on schema public")
        elif sch.get("usage") is not False:
            f.append(f"has USAGE on schema {name} ({source('schema', name, 'USAGE')}); "
                     f"only schema {SCHEMA} may be usable")
        if sch.get("create") is not False:
            f.append(f"has CREATE on schema {name} ({source('schema', name, 'CREATE')})")

    seen: set[str] = set()
    for rel in state.get("relations", []):
        full = f"{rel['schema']}.{rel['name']}"
        privs = sorted(rel.get("privileges", []))
        if rel["schema"] == SCHEMA and rel["name"] in TABLES:
            seen.add(rel["name"])
            if privs != ["SELECT"]:
                extras = [p for p in privs if p != "SELECT"]
                detail = ", ".join(f"{p} [{source('relation', full, p)}]" for p in extras) or "SELECT missing"
                f.append(f"{full}: privileges {privs}, expected ['SELECT'] ({detail})")
        elif privs:
            detail = ", ".join(f"{p} [{source('relation', full, p)}]" for p in privs)
            f.append(f"{full}: unexpected privileges {privs} ({detail})")
    for t in sorted(set(TABLES) - seen):
        f.append(f"table public.{t} not found in audit")

    for seq in state.get("sequences", []):
        full = f"{seq['schema']}.{seq['name']}"
        inherited = {p for p in seq.get("privileges", []) if source("sequence", full, p) != "direct"}
        write_capable = sorted(inherited & {"USAGE", "UPDATE"})  # nextval()/setval() change sequence state
        if write_capable:
            f.append(f"sequence {full}: write-capable privilege(s) {write_capable} inherited via PUBLIC")

    for rt in state.get("routines", []):
        full = f"{rt['schema']}.{rt['name']}"
        if rt.get("execute") and rt.get("secdef"):
            f.append(f"routine {full}: SECURITY DEFINER and executable by the role ({source('routine', full, 'EXECUTE')})")
    return f


def describe_privilege_sources(state: dict, database: str | None = None) -> list[str]:
    """INFO lines separating privileges granted DIRECTLY to the role from those held through PUBLIC.

    PUBLIC is never changed by this tool; these lines only report what the role inherits.
    """
    db_name = database or state.get("database_name") or DEFAULT_DATABASE
    direct = {(g["kind"], g["object"], g["privilege"]) for g in state.get("direct_grants", [])}
    public = {(g["kind"], g["object"], g["privilege"]) for g in state.get("public_grants", [])}
    lines = [f"direct grants to {ROLE}: {len(direct)} (expected {len(expected_direct_grants(db_name))}: "
             f"CONNECT on {db_name}, USAGE on schema {SCHEMA}, SELECT on {len(TABLES)} tables)"]

    def both(kind: str, obj: str, priv: str) -> str:
        d, p = (kind, obj, priv) in direct, (kind, obj, priv) in public
        return "direct + PUBLIC" if d and p else "direct" if d else "PUBLIC only" if p else "none"

    db_eff = state.get("database", {})
    for priv, key in (("CONNECT", "connect"), ("TEMPORARY", "temporary"), ("CREATE", "create")):
        lines.append(f"database {db_name} {priv}: effective={bool(db_eff.get(key))}, source={both('database', db_name, priv)}")
    for sch in state.get("schemas", []):
        if sch["name"] == SCHEMA:
            lines.append(f"schema {SCHEMA} USAGE: effective={bool(sch.get('usage'))}, source={both('schema', SCHEMA, 'USAGE')}")
    routines = [r for r in state.get("routines", []) if r.get("execute")]
    inherited_routines = [r for r in routines if ("routine", f"{r['schema']}.{r['name']}", "EXECUTE") not in direct]
    lines.append(f"routines in user schemas executable by {ROLE}: {len(routines)} "
                 f"({len(inherited_routines)} via PUBLIC, {len(routines) - len(inherited_routines)} direct)")
    seqs = [s for s in state.get("sequences", []) if s.get("privileges")]
    lines.append(f"sequences in user schemas with any privilege for {ROLE}: {len(seqs)}")
    extra_public = sorted(f"{k} {o} {p}" for (k, o, p) in public if k in ("relation", "sequence"))
    if extra_public:
        lines.append("PUBLIC holds on user-schema relations/sequences (non-default): " + "; ".join(extra_public))
    return lines


def expected_reader_acl(database: str) -> set[tuple[str, str, str, str, str]]:
    acl = {("database", database, ROLE, "CONNECT", "f"), ("schema", SCHEMA, ROLE, "USAGE", "f")}
    acl |= {("relation", f"{SCHEMA}.{t}", ROLE, "SELECT", "f") for t in TABLES}
    return acl


def compare_acl_snapshots(before: set, after: set, database: str, role_existed: bool) -> list[str]:
    """Unrelated ACL entries must be identical; PUBLIC TEMPORARY must exist before and after."""
    problems = []
    b = {r for r in before if r[2] != ROLE}
    a = {r for r in after if r[2] != ROLE}
    if b != a:
        scopes = sorted({r[0] for r in (b - a) | (a - b)})
        problems.append(
            f"unrelated ACL entries changed (removed={len(b - a)}, added={len(a - b)}; scopes: {', '.join(scopes)})"
        )
    public_temp = ("database", database, "PUBLIC", "TEMPORARY", "f")
    if public_temp not in before:
        problems.append("PUBLIC TEMPORARY was not present before (unexpected starting state)")
    if public_temp not in after:
        problems.append("PUBLIC TEMPORARY missing after setup")
    reader_after = {r for r in after if r[2] == ROLE}
    if reader_after != expected_reader_acl(database):
        problems.append(
            f"{ROLE} ACL entries differ from design (extra={len(reader_after - expected_reader_acl(database))}, "
            f"missing={len(expected_reader_acl(database) - reader_after)})"
        )
    if not role_existed and any(r[2] == ROLE for r in before):
        problems.append("role ACL entries existed before creation (stale state)")
    return problems


def evaluate_reader_session(sess: dict, admin_counts: dict) -> list[str]:
    f = []
    if sess.get("current_user") != ROLE or sess.get("session_user") != ROLE:
        f.append(f"session user is {sess.get('session_user')!r}, expected {ROLE!r}")
    if sess.get("is_superuser") != "off":
        f.append("reader session reports is_superuser != off")
    for k, v in EXPECTED_SETTINGS.items():
        if str(sess.get(k)).lower() != v:
            f.append(f"effective setting {k} is {sess.get(k)!r}, expected {v!r}")
    if sess.get("counts") != admin_counts:
        f.append("SELECT counts as reader differ from admin counts (or a table is unreadable)")
    return f


def parse_sqlstate(text: str) -> str | None:
    m = _SQLSTATE.search(text or "")
    return m.group(1) if m else None


# --------------------------------------------------------------------------- .env handling
_KEY_LINE = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=)(.*?)(\r?)$")


def read_env_values(text: str, keys: tuple[str, ...]) -> dict[str, str]:
    """Values for the given keys (matched case-insensitively, like the application's settings)."""
    wanted = {k.upper() for k in keys}
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = _KEY_LINE.match(line)
        if m and m.group(2).upper() in wanted:
            out[m.group(2).upper()] = m.group(4).strip()
    return out


def find_duplicate_keys(text: str, keys: tuple[str, ...]) -> dict[str, list[int]]:
    """Keys defined more than once (case-insensitive, optional ``export``): key -> 1-based line numbers.

    Values are never returned. Commented-out lines are not definitions.
    """
    wanted = {k.upper() for k in keys}
    seen: dict[str, list[int]] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _KEY_LINE.match(line)
        if m and m.group(2).upper() in wanted:
            seen.setdefault(m.group(2).upper(), []).append(lineno)
    return {k: v for k, v in seen.items() if len(v) > 1}


def render_env(text: str, updates: dict[str, str]) -> str:
    """Replace ONLY the given keys (first occurrence, in place); append any that are missing.

    Every other byte (comments, ordering, other settings, newline style, the key's own spelling) is preserved.
    """
    wanted = {k.upper(): v for k, v in updates.items()}
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(newline)
    done: set[str] = set()
    for i, line in enumerate(lines):
        m = _KEY_LINE.match(line)
        if m and m.group(2).upper() in wanted and m.group(2).upper() not in done:
            lines[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}{wanted[m.group(2).upper()]}"
            done.add(m.group(2).upper())
    missing = [k for k in updates if k.upper() not in done]
    if missing:
        if lines and lines[-1] == "":
            lines.pop()
        lines += [f"{k}={updates[k]}" for k in missing] + [""]
    return newline.join(lines)


def inspect_env_file(path: Path, environ: Mapping[str, str]) -> bytes:
    """Validate .env BEFORE anything else happens and return its exact original bytes.

    Stops (no database access at all) if the file is unusable, defines PG_USER/PG_PASSWORD more than once,
    or if either key is also set in the process environment (which would override the file).
    """
    if not path.is_file():
        raise SetupError(f".env not found: {path}")
    if not os.access(path, os.R_OK | os.W_OK):
        raise SetupError(f".env is not readable and writable: {path}")
    original = path.read_bytes()
    try:
        text = original.decode("utf-8")
    except UnicodeDecodeError as e:
        raise SetupError(".env is not valid UTF-8.") from e
    dups = find_duplicate_keys(text, ENV_KEYS)
    if dups:
        where = "; ".join(f"{k} defined {len(v)} times (lines {', '.join(map(str, v))})" for k, v in sorted(dups.items()))
        raise SetupError(
            f"Duplicate definitions in .env ({where}). Values are not shown. Which duplicate wins depends on the "
            "parser, and this tool would update only the first one, leaving the application on a stale value. "
            "Remove the extra definitions by hand, then re-run. Nothing was changed."
        )
    env_upper = {k.upper() for k in environ}
    overridden = [k for k in ENV_KEYS if k in env_upper]
    if overridden:
        raise SetupError(
            f"{', '.join(overridden)} is set in the process environment and would override .env (the application "
            "and the final login test would not use the file). Unset it for this shell and re-run. Nothing was changed."
        )
    return original


@dataclass(frozen=True)
class EnvChange:
    original: bytes
    updated: bytes


def _install_no_overwrite(src: Path, dst: Path) -> None:
    """Move ``src`` to ``dst`` ONLY IF ``dst`` does not exist (never replaces anything).

    ``os.link`` fails with FileExistsError when the destination exists on both POSIX and Windows (NTFS).
    If hard links are unavailable, Windows' ``os.rename`` has the same no-overwrite behaviour.
    """
    try:
        os.link(src, dst)
    except FileExistsError as e:
        raise EnvConflictError(f"{dst.name} was (re)created by another process; not overwriting it") from e
    except OSError:
        if os.name != "nt":
            raise
        try:
            os.rename(src, dst)  # Windows: raises FileExistsError if dst exists
        except FileExistsError as e:
            raise EnvConflictError(f"{dst.name} was (re)created by another process; not overwriting it") from e
        return
    os.unlink(src)


def compare_and_swap_file(path: Path, expected: bytes, new: bytes) -> None:
    """Replace ``path`` with ``new`` only if it still contains exactly ``expected``; never lose another writer's data.

    A plain "read, compare, os.replace" has a race: another process can save the file between the compare and
    the replace, and its edit is silently destroyed. Instead:

    1. ``new`` is written to a temp file in the same directory.
    2. ``path`` is atomically RENAMED to a unique quarantine name. From this instant nobody can modify the
       content we are about to inspect through the normal save-by-replace/create path, because ``path`` no
       longer exists. (On Windows the rename fails if another process holds the file open, which also fails safe.)
    3. The quarantined bytes are compared with ``expected``. If they differ, someone edited the file after our last
       read: it is handed back untouched (renamed back only if ``path`` is still absent) and EnvConflictError is raised.
    4. Otherwise the temp file is installed at ``path`` with no-overwrite semantics. If another process created
       ``path`` in the meantime, theirs wins, our previous version is kept in quarantine, and EnvConflictError is raised.
    5. The quarantined file is re-read once more; if a process that still held an open handle wrote to it during the
       swap, the quarantine file is KEPT (nothing deleted) and EnvConflictError reports its name.

    Remaining limitations (documented in docs/PHASE_2B_SETUP_REVIEW.md): ``path`` does not exist for a few
    microseconds; and a POSIX process that kept the old file open and writes after step 5 cannot be detected.
    No user-written bytes are ever overwritten or deleted by this function.
    """
    fd, tmp = tempfile.mkstemp(prefix=".env.tmp-", dir=str(path.parent))
    tmp_path = Path(tmp)
    quarantine = path.with_name(f"{path.name}.quarantine-{secrets.token_hex(4)}")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(new)
        os.replace(path, quarantine)  # step 2 (nothing has moved yet if this raises)
        settled = False
        try:
            if quarantine.read_bytes() != expected:  # step 3
                raise EnvConflictError(f"{path.name} was modified by another process; left untouched")
            _install_no_overwrite(tmp_path, path)  # step 4
            settled = True
            if quarantine.read_bytes() != expected:  # step 5 (keep the quarantine file)
                raise EnvConflictError(
                    f"{path.name} changed while it was being swapped; the other process's version is preserved as "
                    f"{quarantine.name} (it may contain credentials). Merge manually."
                )
            quarantine.unlink()
        except BaseException:
            if not settled:
                # put the file we took back, unless someone created a new one meanwhile (then keep both)
                try:
                    _install_no_overwrite(quarantine, path)
                except EnvConflictError as e:
                    raise EnvConflictError(
                        f"{path.name} was recreated by another process while setup was swapping it; the previous file "
                        f"is preserved as {quarantine.name} (it may contain credentials)."
                    ) from e
            raise
    finally:
        try:
            tmp_path.unlink()
        except FileNotFoundError:
            pass


def update_env_file(path: Path, updates: dict[str, str], *, expected_original: bytes | None = None) -> EnvChange:
    """Update only the given keys (compare-and-swap). Returns the exact original and written bytes for rollback."""
    original = path.read_bytes()
    if expected_original is not None and original != expected_original:
        raise EnvConflictError(".env changed while setup was running")
    updated = render_env(original.decode("utf-8"), updates).encode("utf-8")
    compare_and_swap_file(path, original, updated)
    return EnvChange(original=original, updated=updated)


def restore_env_file(path: Path, change: EnvChange) -> None:
    """Put the exact original bytes back, but only if the file still contains exactly what setup wrote."""
    compare_and_swap_file(path, change.updated, change.original)
    if path.read_bytes() != change.original:
        raise OSError("restore verification failed")


def default_login_check(env_path: Path, expected_counts: dict) -> None:
    """Host-side login through the SAME code the application uses (Settings + engine factory).

    Uses the password from .env (never printed). Raises SetupError on any failure.
    """
    sys.path.insert(0, str(ROOT / "backend"))
    try:
        from sqlalchemy import text
        from app.core.config import Settings
        from app.core.database import build_postgres_target_engine

        settings = Settings(_env_file=env_path)
        if settings.pg_user != ROLE:
            raise SetupError(f"Application would use PG_USER={settings.pg_user!r}, expected {ROLE!r}.", EXIT_VERIFY)
        if not settings.pg_password.get_secret_value():
            raise SetupError("PG_PASSWORD is empty in .env.", EXIT_CREDENTIALS)
        engine = build_postgres_target_engine(settings)
        try:
            with engine.connect() as c:
                who, ro, sup = c.execute(
                    text("SELECT current_user, current_setting('default_transaction_read_only'), "
                         "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user)")
                ).one()
                if who != ROLE or ro != "on" or sup:
                    raise SetupError("Host login succeeded but session properties are wrong.", EXIT_VERIFY)
                counts = {t: c.execute(text(f"SELECT count(*) FROM public.{ident(t)}")).scalar() for t in TABLES}
        finally:
            engine.dispose()
        if counts != expected_counts:
            raise SetupError("Host-side row counts differ from admin counts.", EXIT_VERIFY)
    except SetupError:
        raise
    except Exception as e:  # driver errors can embed hosts/users - report the type only
        raise SetupError(f"Host-side login test failed ({type(e).__name__}).", EXIT_CREDENTIALS) from e


# --------------------------------------------------------------------------- orchestration
@dataclass
class Report:
    redactor: Redactor
    lines: list[tuple[str, str]] = field(default_factory=list)

    def say(self, status: str, msg: str) -> None:
        msg = self.redactor.clean(msg)
        self.lines.append((status, msg))
        print(f"[{status:<4}] {msg}")


def run_setup(
    args: argparse.Namespace,
    executor: Executor | None = None,
    login_check: Callable[[Path, dict], None] | None = None,
    confirm: Callable[[str], bool] | None = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    redactor = Redactor()
    rep = Report(redactor)
    executor = executor or SubprocessExecutor()
    login_check = login_check or default_login_check
    confirm = confirm or (lambda prompt: input(prompt).strip() == ROLE)
    environ = os.environ if environ is None else environ
    pg = Postgres(executor, args.container, args.database, args.admin_user, redactor)
    env_path = Path(args.env_file)

    if args.dry_run and args.verify_only:
        raise SetupError("--dry-run and --verify-only are mutually exclusive.")
    if args.verify_only and args.rotate_password:
        raise SetupError("--verify-only never changes anything, so it cannot be combined with --rotate-password.")
    ident(args.database)
    ident(args.admin_user)
    if args.admin_user == ROLE:
        raise SetupError("The admin user must not be the application role.")

    # ---- 0. .env checks come FIRST: no database access if the file is unusable or ambiguous ----------
    env_original = inspect_env_file(env_path, environ)
    env_values = read_env_values(env_original.decode("utf-8"), ENV_KEYS)
    rep.say("OK", ".env is readable/writable; PG_USER and PG_PASSWORD are each defined at most once; "
                  "neither is overridden by the process environment")

    # ---- 1. environment preflight (read-only) ------------------------------------------------
    state = pg.docker_state()
    status, _, health = state.partition("|")
    if status != "running" or health not in ("healthy", ""):
        raise SetupError(f"Container is not running/healthy (state: {state!r}).")
    rep.say("OK", f"Container {args.container}: {state}")

    info = pg.query_json(preflight_sql())
    problems = evaluate_preflight(info, args.database, args.admin_user)
    if problems:
        raise SetupError("Preflight failed: " + "; ".join(problems))
    rep.say("OK", f"Admin session via local socket as {args.admin_user} on {args.database}; all 9 tables present")

    admin_counts = pg.query_json(counts_sql())
    before_acl = {tuple(r) for r in pg.query_rows(acl_snapshot_sql())}
    rep.say("OK", "Baseline captured (row counts and effective ACL entries incl. sequences and routines)")

    role_exists = bool(info["role_exists"])

    # ---- 2. decide what to do -----------------------------------------------------------------
    if role_exists:
        audit = pg.query_json(audit_sql())
        findings = evaluate_role_state(audit, args.database)
        if findings:
            for item in findings:
                rep.say("FAIL", f"existing role {ROLE}: {item}")
            rep.say("FAIL", "Fail closed: the existing role does not match the approved design. NOTHING was changed.")
            return EXIT_DRIFT
        rep.say("OK", f"Existing role {ROLE} matches the approved design exactly (audit passed, no changes made)")
        for line in describe_privilege_sources(audit, args.database):
            rep.say("INFO", line)

        creds_ok = False
        if env_values.get("PG_USER") == ROLE and env_values.get("PG_PASSWORD"):
            try:
                login_check(env_path, admin_counts)
                creds_ok = True
                rep.say("OK", "Host-side login with the credentials in .env works")
            except SetupError as e:
                rep.say("WARN", f"Host-side login with .env credentials failed: {e}")
        else:
            rep.say("WARN", "PG_USER/PG_PASSWORD in .env are not set for this role")

        if not creds_ok and not args.rotate_password:
            rep.say("FAIL", "Role is fine but .env has no working password. Re-run with --rotate-password to reset it.")
            return EXIT_CREDENTIALS
        if args.dry_run:
            rep.say("PLAN", "would rotate the password and update .env" if not creds_ok else "no changes needed")
            return EXIT_OK
        if creds_ok and not args.rotate_password:
            rc = _post_checks(pg, args, admin_counts, before_acl, rep, role_existed=True)
            rep.say("OK" if rc == EXIT_OK else "FAIL", "Verification complete (nothing changed)")
            return rc
        action = "rotate"
    else:
        if args.verify_only:
            rep.say("FAIL", f"--verify-only: role {ROLE} does not exist.")
            return EXIT_VERIFY
        action = "create"

    # ---- 3. plan / confirmation ---------------------------------------------------------------
    if args.dry_run:
        rep.say("PLAN", f"would {action} role {ROLE}: LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, "
                        f"NOREPLICATION, NOBYPASSRLS, CONNECTION LIMIT {CONNECTION_LIMIT}")
        rep.say("PLAN", f"GRANT CONNECT ON DATABASE {args.database}; GRANT USAGE ON SCHEMA public; "
                        f"GRANT SELECT on {len(TABLES)} named tables")
        rep.say("PLAN", "ALTER ROLE ... SET " + ", ".join(f"{k}={v}" for k, v in EXPECTED_SETTINGS.items()))
        rep.say("PLAN", "then verify, and update only PG_USER and PG_PASSWORD in .env (restored if the final login "
                        "test fails). PUBLIC privileges are never changed.")
        return EXIT_OK
    if not args.yes and not confirm(f"Type '{ROLE}' to {action} the role and update .env: "):
        rep.say("FAIL", "Aborted by user. Nothing was changed.")
        return EXIT_ABORT

    # ---- 4. apply (the only mutating step) ----------------------------------------------------
    new_password = generate_password()
    redactor.add(new_password)
    new_verifier = scram_sha256_verifier(new_password)
    redactor.add(new_verifier)
    if action == "create":
        pg.execute(create_role_sql(new_verifier, args.database), "Role creation")
        rep.say("OK", f"Role {ROLE} created with exact grants and settings (single committed transaction)")
    else:
        pg.execute(rotate_password_sql(new_verifier), "Password rotation")
        rep.say("OK", f"Password for {ROLE} rotated (all other properties unchanged)")

    # ---- 5. verify BEFORE wiring the credentials into .env ---------------------------------
    rc = _post_checks(pg, args, admin_counts, before_acl, rep, role_existed=(action == "rotate"))
    if rc != EXIT_OK:
        rep.say("FAIL", ".env was NOT updated because verification failed.")
        rep.say("FAIL", f"Review manually. To remove a role created by this run: "
                        f"DROP OWNED BY {ROLE}; DROP ROLE {ROLE}; (not run automatically)")
        return rc

    # ---- 6. .env: only PG_USER and PG_PASSWORD, atomically, with the original bytes kept ------------
    try:
        change = update_env_file(env_path, {"PG_USER": ROLE, "PG_PASSWORD": new_password}, expected_original=env_original)
    except EnvConflictError:
        rep.say("FAIL", ".env was modified by something else while setup was running, so it was NOT overwritten. "
                        "The new password was not saved; re-run with --rotate-password.")
        return EXIT_ENVFILE
    except OSError as e:
        rep.say("FAIL", f"Could not update .env ({type(e).__name__}). The new password was not saved; "
                        f"re-run with --rotate-password after fixing file permissions.")
        return EXIT_ENVFILE
    rep.say("OK", "Updated PG_USER and PG_PASSWORD in .env (all other settings preserved)")

    try:
        login_check(env_path, admin_counts)
        rep.say("OK", "Host-side login through the application's Settings/engine works (read-only session, counts match)")
    except SetupError as e:
        rep.say("FAIL", f"Host-side login test failed: {e}")
        try:
            restore_env_file(env_path, change)
        except (EnvConflictError, OSError) as restore_error:
            rep.say("FAIL", f"CRITICAL: .env could NOT be restored ({type(restore_error).__name__}). It still contains "
                            "the new PG_USER/PG_PASSWORD. Inspect it manually. If the credentials are wrong, "
                            "re-run with --rotate-password.")
            return EXIT_ENVFILE
        rep.say("OK", ".env restored to its exact original bytes (the new password was discarded)")
        rep.say("WARN", f"Role {ROLE} now has a password that is stored nowhere. Re-run with --rotate-password "
                        "once the login problem is fixed.")
        return e.code if e.code in (EXIT_VERIFY, EXIT_CREDENTIALS) else EXIT_VERIFY
    return EXIT_OK


def _post_checks(pg: Postgres, args, admin_counts: dict, before_acl: set, rep: Report, *, role_existed: bool) -> int:
    ok = True

    audit = pg.query_json(audit_sql())
    audit_findings = evaluate_role_state(audit, args.database)
    for item in audit_findings:
        rep.say("FAIL", f"audit: {item}")
    ok &= not audit_findings
    rep.say("OK" if not audit_findings else "FAIL",
            "Role attributes, memberships, settings, direct grants and effective privileges match the design")
    for line in describe_privilege_sources(audit, args.database):
        rep.say("INFO", line)

    after_acl = {tuple(r) for r in pg.query_rows(acl_snapshot_sql())}
    acl_findings = compare_acl_snapshots(before_acl, after_acl, args.database, role_existed)
    for item in acl_findings:
        rep.say("FAIL", f"acl: {item}")
    ok &= not acl_findings
    rep.say("OK" if not acl_findings else "FAIL",
            "Unrelated ACLs unchanged (incl. sequences and routines); PUBLIC TEMPORARY preserved")

    sess = pg.query_json(reader_session_sql(), user=ROLE)
    sess_findings = evaluate_reader_session(sess, admin_counts)
    for item in sess_findings:
        rep.say("FAIL", f"reader session: {item}")
    ok &= not sess_findings
    rep.say("OK" if not sess_findings else "FAIL", "Reader can SELECT all 9 tables; effective settings correct")

    for probe in build_probes(args.admin_user):
        r = pg.psql(probe_sql(probe), user=ROLE, stop_on_error=False)
        got = parse_sqlstate(r.stderr + "\n" + r.stdout)
        passed = got == probe.expected_sqlstate
        ok &= passed
        rep.say("OK" if passed else "FAIL",
                f"probe {probe.name}: SQLSTATE {got or 'none (statement was NOT rejected)'} "
                f"(expected {probe.expected_sqlstate})")

    final_counts = pg.query_json(counts_sql())
    same = final_counts == admin_counts
    ok &= same
    rep.say("OK" if same else "FAIL", "Row counts identical before and after")
    return EXIT_OK if ok else EXIT_VERIFY


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Create/verify the least-privilege PostgreSQL role 'maskx_reader'.")
    p.add_argument("--container", default=DEFAULT_CONTAINER)
    p.add_argument("--database", default=DEFAULT_DATABASE)
    p.add_argument("--admin-user", default=DEFAULT_ADMIN_USER, help="admin role used over the local socket")
    p.add_argument("--env-file", default=str(ROOT / ".env"))
    p.add_argument("--dry-run", action="store_true", help="read-only checks and print the plan; change nothing")
    p.add_argument("--verify-only", action="store_true", help="audit and test an existing role; change nothing")
    p.add_argument("--rotate-password", action="store_true",
                   help="for an existing, verified role: set a new random password and update .env")
    p.add_argument("--yes", action="store_true", help="skip the interactive confirmation")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run_setup(args)
    except SetupError as e:
        print(f"[FAIL] {e}")
        return e.code
    except KeyboardInterrupt:
        print("[FAIL] interrupted")
        return EXIT_ABORT
    except Exception as e:  # never print raw exception text: it could contain connection details
        print(f"[FAIL] unexpected error ({type(e).__name__})")
        return EXIT_ENV


if __name__ == "__main__":
    sys.exit(main())
