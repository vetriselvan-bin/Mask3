"""Phase 2C tests: metadata database foundation.

Everything runs against temporary SQLite files. No test opens the banking databases or PostgreSQL, reads the
developer's .env, or touches data/maskx_meta.db.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import sqlite3
import sys
from pathlib import Path

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import database as core_database
from app.core.config import PROJECT_ROOT, Settings
from app.core.database import MetaBase, build_meta_engine
from app.models import meta as meta_models
from app.models.meta import AppCredential, AppUser, DbConnection, SchemaVersion
from app.services.metadata import bootstrap
from app.services.metadata.bootstrap import initialize_meta_database
from app.services.metadata.credentials import (
    CredentialError,
    hash_password,
    set_credential,
    verify_password,
)
from app.services.metadata.paths import (
    MetaDatabaseStateError,
    MetaPathError,
    inspect_existing_database,
    validate_meta_db_path,
)
from app.services.metadata.seed import (
    DEFAULT_USERS_CSV,
    SeedError,
    SeedUser,
    default_connection_descriptors,
    read_users_csv,
    seed_connection_descriptors,
    seed_users,
)

PHASE_TABLES = [
    "app_credentials", "app_users", "column_tags", "db_connections",
    "masking_policies", "masking_policy_versions",  # Phase 4A.3 (schema version 3)
    "query_audit_log",  # Phase 4B.5 (schema version 4)
    "risk_events",  # Phase 4C.1 (schema version 5)
    "risk_policies", "risk_policy_history",  # Phase 4C.5 (schema version 6)
    "scan_runs", "schema_version",
]
ROUNDS = 4  # bcrypt cost for tests only (scripts use 12)
GOOD_PW = "Correct-Horse-Battery-9"


# --------------------------------------------------------------------------- helpers
def make_settings(monkeypatch, meta: Path, target: Path | None = None) -> Settings:
    monkeypatch.setenv("META_DB_PATH", str(meta))
    if target is not None:
        monkeypatch.setenv("SQLITE_TARGET_PATH", str(target))
    return Settings(_env_file=None)


@pytest.fixture
def settings(monkeypatch, tmp_path) -> Settings:
    return make_settings(monkeypatch, tmp_path / "data" / "maskx_meta.db", tmp_path / "bank" / "saffron_bank.db")


@pytest.fixture
def engine(settings):
    initialize_meta_database(settings)
    eng = build_meta_engine(settings)
    yield eng
    eng.dispose()


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def add_user(session: Session, username="alice_admin", role="Admin", email=None) -> AppUser:
    user = AppUser(username=username, display_name=username.title(), role=role, email=email)
    session.add(user)
    session.flush()
    return user


# --------------------------------------------------------------------------- initialisation
def test_initialisation_creates_all_tables_and_schema_version(settings):
    report = initialize_meta_database(settings)
    assert report.created_file and report.version_row_created and report.schema_version == 7
    assert sorted(report.created_tables) == PHASE_TABLES
    eng = build_meta_engine(settings)
    try:
        insp = inspect(eng)
        assert set(insp.get_table_names()) == set(PHASE_TABLES)
        with Session(eng) as s:
            assert [(v.version) for v in s.query(SchemaVersion)] == [7]
    finally:
        eng.dispose()


def test_initialisation_check_only_creates_nothing(settings):
    report = initialize_meta_database(settings, check_only=True)
    assert report.check_only and not settings.meta_db_path.exists()
    assert not settings.meta_db_path.parent.exists()


def test_repeated_initialisation_keeps_all_data(settings):
    initialize_meta_database(settings)
    eng = build_meta_engine(settings)
    try:
        with Session(eng) as s, s.begin():
            user = add_user(s, "bob_analyst", "Analyst", "bob@example.test")
            s.add(AppCredential(user_id=user.id, password_hash=hash_password(GOOD_PW, rounds=ROUNDS)))
            seed_connection_descriptors(s, default_connection_descriptors(settings))
        before = sha256(settings.meta_db_path)
        r2 = initialize_meta_database(settings)
        r3 = initialize_meta_database(settings)
        assert not r2.created_file and r2.created_tables == [] and not r2.version_row_created
        assert r3.created_tables == [] and not r3.version_row_created
        with Session(eng) as s:
            assert s.query(AppUser).count() == 1 and s.query(AppCredential).count() == 1
            assert s.query(DbConnection).count() == 2 and s.query(SchemaVersion).count() == 1
    finally:
        eng.dispose()
    assert sha256(settings.meta_db_path) == before, "re-running must not change the file when nothing is missing"


def test_missing_table_is_added_without_touching_existing_data(settings):
    initialize_meta_database(settings)
    eng = build_meta_engine(settings)
    with Session(eng) as s, s.begin():
        add_user(s)
    with eng.begin() as c:
        c.execute(text("DROP TABLE db_connections"))
    eng.dispose()
    report = initialize_meta_database(settings)
    assert report.created_tables == ["db_connections"]
    eng = build_meta_engine(settings)
    try:
        with Session(eng) as s:
            assert s.query(AppUser).count() == 1
    finally:
        eng.dispose()


def test_existing_table_with_unexpected_columns_is_refused_not_migrated(settings):
    initialize_meta_database(settings)
    con = sqlite3.connect(settings.meta_db_path)
    con.execute("ALTER TABLE app_users ADD COLUMN password_plain TEXT")
    con.commit()
    con.close()
    with pytest.raises(MetaDatabaseStateError, match="does not match"):
        initialize_meta_database(settings)


def test_newer_schema_version_is_refused(settings):
    initialize_meta_database(settings)
    con = sqlite3.connect(settings.meta_db_path)
    con.execute("INSERT INTO schema_version (version, description) VALUES (99, 'future')")
    con.commit()
    con.close()
    before = sha256(settings.meta_db_path)
    with pytest.raises(MetaDatabaseStateError, match="newer"):
        initialize_meta_database(settings)
    assert sha256(settings.meta_db_path) == before


def test_initialisation_uses_the_shared_engine_factory():
    assert bootstrap.build_meta_engine is core_database.build_meta_engine
    assert bootstrap.MetaBase is core_database.MetaBase


def test_fastapi_startup_never_creates_or_migrates_the_metadata_database(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from app.main import app

    meta = tmp_path / "data" / "maskx_meta.db"
    monkeypatch.setenv("META_DB_PATH", str(meta))
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
    assert not meta.exists() and not meta.parent.exists()


# --------------------------------------------------------------------------- path validation
def test_default_path_is_accepted_and_touches_nothing(monkeypatch):
    s = Settings(_env_file=None)
    assert validate_meta_db_path(s) == (PROJECT_ROOT / "data" / "maskx_meta.db").resolve()


@pytest.mark.parametrize("relative", [
    "Dataset/x/maskx_meta.db",
    "Dataset/B1_Smart_Data_Masking_PII/sql/sqlite/maskx_meta.db",
    "dataset/maskx_meta.db",
])
def test_path_inside_dataset_directory_is_refused_and_nothing_is_created(monkeypatch, relative):
    s = make_settings(monkeypatch, PROJECT_ROOT / relative)
    with pytest.raises(MetaPathError, match="Dataset"):
        validate_meta_db_path(s)
    with pytest.raises(MetaPathError):
        initialize_meta_database(s)
    assert not (PROJECT_ROOT / relative).exists()


def test_any_directory_named_dataset_is_refused(monkeypatch, tmp_path):
    s = make_settings(monkeypatch, tmp_path / "Dataset" / "nested" / "meta.db", tmp_path / "bank" / "b.db")
    with pytest.raises(MetaPathError, match="Dataset"):
        validate_meta_db_path(s)
    assert not (tmp_path / "Dataset").exists()


def test_custom_project_root_dataset_dir_is_refused(monkeypatch, tmp_path):
    root = tmp_path / "proj"
    (root / "Dataset").mkdir(parents=True)
    s = make_settings(monkeypatch, root / "Dataset" / "meta.db", tmp_path / "bank.db")
    with pytest.raises(MetaPathError):
        validate_meta_db_path(s, project_root=root)


def test_banking_database_path_is_refused(monkeypatch, tmp_path):
    bank = tmp_path / "bank" / "saffron_bank.db"
    for meta in (bank.with_name("saffron_bank_copy.db"), bank.with_name("meta.db"), tmp_path / "saffron_bank.db"):
        s = Settings.model_construct(meta_db_path=meta, sqlite_target_path=bank)  # bypasses the config-level guard
        with pytest.raises(MetaPathError):
            validate_meta_db_path(s)
    s = Settings.model_construct(meta_db_path=bank, sqlite_target_path=bank)
    with pytest.raises(MetaPathError, match="banking"):
        validate_meta_db_path(s)


def test_hard_link_to_the_banking_database_is_refused(monkeypatch, tmp_path):
    bank = tmp_path / "bank" / "saffron_bank.db"
    bank.parent.mkdir()
    con = sqlite3.connect(bank)
    con.execute("CREATE TABLE t (x)")
    con.commit()
    con.close()
    alias = tmp_path / "elsewhere" / "alias.db"
    alias.parent.mkdir()
    try:
        import os

        os.link(bank, alias)
    except OSError:
        pytest.skip("hard links not supported here")
    s = Settings.model_construct(meta_db_path=alias, sqlite_target_path=bank)
    with pytest.raises(MetaPathError, match="same file"):
        validate_meta_db_path(s)


@pytest.mark.parametrize("name", ["meta.txt", "meta", "meta.csv"])
def test_bad_extension_is_refused(monkeypatch, tmp_path, name):
    s = make_settings(monkeypatch, tmp_path / name, tmp_path / "bank" / "b.db")
    with pytest.raises(MetaPathError, match="must end with"):
        validate_meta_db_path(s)


def test_directory_and_special_paths_are_refused(monkeypatch, tmp_path):
    (tmp_path / "dir.db").mkdir()
    s = make_settings(monkeypatch, tmp_path / "dir.db", tmp_path / "bank" / "b.db")
    with pytest.raises(MetaPathError, match="directory"):
        validate_meta_db_path(s)
    s2 = Settings.model_construct(meta_db_path=Path(":memory:"), sqlite_target_path=tmp_path / "b.db")
    with pytest.raises(MetaPathError):
        validate_meta_db_path(s2)


# --------------------------------------------------------------------------- refusing existing foreign databases
def _make_db(path: Path, *ddl: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    for stmt in ddl:
        con.execute(stmt)
    con.commit()
    con.close()


@pytest.mark.parametrize("table", ["customers", "accounts", "transactions", "branches", "CUSTOMERS"])
def test_database_with_banking_tables_is_refused_and_left_byte_identical(settings, table):
    _make_db(settings.meta_db_path, f"CREATE TABLE {table} (id INTEGER PRIMARY KEY, name TEXT)",
             f"INSERT INTO {table} (name) VALUES ('keep me')")
    before = sha256(settings.meta_db_path)
    with pytest.raises(MetaDatabaseStateError, match="banking tables"):
        initialize_meta_database(settings)
    assert sha256(settings.meta_db_path) == before
    with pytest.raises(MetaDatabaseStateError):
        inspect_existing_database(settings.meta_db_path)


def test_mixed_database_with_metadata_and_banking_tables_is_refused(settings):
    initialize_meta_database(settings)
    con = sqlite3.connect(settings.meta_db_path)
    con.execute("CREATE TABLE cards (id INTEGER)")
    con.commit()
    con.close()
    with pytest.raises(MetaDatabaseStateError, match="banking"):
        initialize_meta_database(settings)


def test_unknown_tables_and_non_sqlite_files_are_refused(settings):
    _make_db(settings.meta_db_path, "CREATE TABLE something_else (x)")
    with pytest.raises(MetaDatabaseStateError, match="not MASKX metadata tables"):
        initialize_meta_database(settings)
    settings.meta_db_path.write_bytes(b"this is not a sqlite database at all")
    with pytest.raises(MetaDatabaseStateError, match="not a SQLite"):
        initialize_meta_database(settings)
    assert settings.meta_db_path.read_bytes() == b"this is not a sqlite database at all"


def test_empty_existing_file_is_accepted(settings):
    settings.meta_db_path.parent.mkdir(parents=True)
    settings.meta_db_path.write_bytes(b"")
    report = initialize_meta_database(settings)
    assert not report.created_file and len(report.created_tables) == len(PHASE_TABLES)


# --------------------------------------------------------------------------- constraints
def test_foreign_keys_are_enforced_on_every_connection(engine):
    for _ in range(2):
        with engine.connect() as c:
            assert c.execute(text("PRAGMA foreign_keys")).scalar() == 1
    with pytest.raises(IntegrityError):
        with engine.begin() as c:
            c.execute(text("INSERT INTO app_credentials (user_id, password_hash) VALUES (999, :h)"),
                      {"h": hash_password(GOOD_PW, rounds=ROUNDS)})


def test_deleting_a_user_removes_the_credential_and_fk_check_is_clean(engine):
    with Session(engine) as s, s.begin():
        user = add_user(s)
        s.add(AppCredential(user_id=user.id, password_hash=hash_password(GOOD_PW, rounds=ROUNDS)))
    with engine.begin() as c:
        c.execute(text("DELETE FROM app_users"))
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM app_credentials")).scalar() == 0
        assert c.execute(text("PRAGMA foreign_key_check")).first() is None


def test_username_is_unique_and_normalised(engine):
    with Session(engine) as s, s.begin():
        add_user(s, "dup_user")
    with pytest.raises(IntegrityError):
        with Session(engine) as s, s.begin():
            add_user(s, "dup_user", "Support")
    with pytest.raises(IntegrityError):  # upper-case spelling of an existing name cannot be stored at all
        with Session(engine) as s, s.begin():
            add_user(s, "DUP_USER")


def test_email_unique_but_optional(engine):
    with Session(engine) as s, s.begin():
        add_user(s, "u_one", email=None)
        add_user(s, "u_two", email=None)
        add_user(s, "u_three", email="x@example.test")
    with pytest.raises(IntegrityError):
        with Session(engine) as s, s.begin():
            add_user(s, "u_four", email="x@example.test")


def test_connection_name_is_unique_case_insensitively(engine):
    with Session(engine) as s, s.begin():
        s.add(DbConnection(name="Main_DB", db_type="sqlite", sqlite_path="data/x.db"))
    for dup in ("Main_DB", "main_db"):
        with pytest.raises(IntegrityError):
            with Session(engine) as s, s.begin():
                s.add(DbConnection(name=dup, db_type="sqlite", sqlite_path="data/y.db"))


@pytest.mark.parametrize("kwargs", [
    dict(name="a", db_type="mysql", host="h", port=3306, database_name="d"),
    dict(name="b", db_type="postgresql", host=None, port=5432, database_name="d"),
    dict(name="c", db_type="postgresql", host="h", port=70000, database_name="d"),
    dict(name="d", db_type="postgresql", host="h", port=5432, database_name="d", sqlite_path="x.db"),
    dict(name="e", db_type="sqlite", sqlite_path=None),
    dict(name="f", db_type="sqlite", sqlite_path="x.db", host="h"),
    dict(name="  ", db_type="sqlite", sqlite_path="x.db"),
])
def test_connection_descriptor_shape_is_enforced(engine, kwargs):
    with pytest.raises(IntegrityError):
        with Session(engine) as s, s.begin():
            s.add(DbConnection(**kwargs))


def test_valid_descriptors_are_accepted_and_timestamped(engine):
    with Session(engine) as s, s.begin():
        s.add(DbConnection(name="pg", db_type="postgresql", host="127.0.0.1", port=55432, database_name="saffron_bank"))
        s.add(DbConnection(name="lite", db_type="sqlite", sqlite_path="Dataset/x.db", is_active=False))
    with Session(engine) as s:
        rows = {c.name: c for c in s.query(DbConnection)}
        assert rows["pg"].is_active is True and rows["lite"].is_active is False
        assert rows["pg"].created_at is not None and rows["pg"].updated_at >= rows["pg"].created_at


def test_role_and_active_flag_are_constrained(engine):
    for bad in (dict(role="Root"), dict(role="admin")):
        with pytest.raises(IntegrityError):
            with Session(engine) as s, s.begin():
                s.add(AppUser(username="bad_role", display_name="x", **bad))
    with pytest.raises(IntegrityError):
        with engine.begin() as c:
            c.execute(text("INSERT INTO app_users (username, display_name, role, is_active) VALUES ('flag_user','x','Admin',5)"))


def test_updated_at_changes_on_update(engine):
    with Session(engine) as s, s.begin():
        user = add_user(s)
        created = user.created_at
    with Session(engine) as s, s.begin():
        u = s.query(AppUser).one()
        u.display_name = "Changed"
    with Session(engine) as s:
        u = s.query(AppUser).one()
        assert u.updated_at >= created and u.display_name == "Changed"


def test_credential_table_rejects_anything_that_is_not_a_bcrypt_hash(engine):
    with Session(engine) as s, s.begin():
        add_user(s)
    for bad in (GOOD_PW, "x" * 60, "$1$" + "a" * 57, "$2b$12$short"):
        with pytest.raises(IntegrityError):
            with engine.begin() as c:
                c.execute(text("INSERT INTO app_credentials (user_id, password_hash) VALUES (1, :h)"), {"h": bad})


def test_one_credential_per_user(engine):
    with Session(engine) as s, s.begin():
        u = add_user(s)
        s.add(AppCredential(user_id=u.id, password_hash=hash_password(GOOD_PW, rounds=ROUNDS)))
    with pytest.raises(IntegrityError):
        with Session(engine) as s, s.begin():
            s.add(AppCredential(user_id=1, password_hash=hash_password(GOOD_PW + "2", rounds=ROUNDS)))


@pytest.mark.filterwarnings("ignore:Skipped unsupported reflection")
def test_indexes_exist(engine):
    insp = inspect(engine)
    users_idx = {i["name"] for i in insp.get_indexes("app_users")}
    assert {"ix_app_users_role", "ix_app_users_is_active"} <= users_idx
    conn_idx = {i["name"] for i in insp.get_indexes("db_connections")}
    assert {"ix_db_connections_db_type", "ix_db_connections_is_active"} <= conn_idx
    with engine.connect() as c:  # expression index is invisible to reflection; read it from sqlite_master
        sql = c.execute(text("SELECT sql FROM sqlite_master WHERE name = 'uq_db_connections_name_lower'")).scalar()
    assert sql and "UNIQUE" in sql.upper() and "lower(name)" in sql
    fks = insp.get_foreign_keys("app_credentials")
    assert fks and fks[0]["referred_table"] == "app_users" and fks[0]["options"].get("ondelete") == "CASCADE"


# --------------------------------------------------------------------------- hashing and credentials
def test_bcrypt_hash_format_verification_and_unique_salts():
    h1, h2 = hash_password(GOOD_PW, rounds=ROUNDS), hash_password(GOOD_PW, rounds=ROUNDS)
    assert re.fullmatch(r"\$2b\$04\$[./A-Za-z0-9]{53}", h1) and len(h1) == 60
    assert h1 != h2 and GOOD_PW not in h1
    assert verify_password(GOOD_PW, h1) and verify_password(GOOD_PW, h2)
    assert not verify_password(GOOD_PW + "x", h1) and not verify_password("", h1)
    assert not verify_password(GOOD_PW, "not-a-hash") and not verify_password(GOOD_PW, "")


def test_default_cost_is_at_least_12():
    import inspect as pyinspect

    assert pyinspect.signature(hash_password).parameters["rounds"].default >= 12


@pytest.mark.parametrize("bad", ["short1!", " " * 20, "a" * 73, "aaaaaaaaaaaaaaaa", "has\x00nul-char-12345", "é" * 40])
def test_weak_or_unhashable_passwords_are_rejected(bad):
    with pytest.raises(CredentialError):
        hash_password(bad, rounds=ROUNDS)


def test_password_may_not_contain_username(engine):
    with Session(engine) as s, s.begin():
        add_user(s, "carol_ops")
    with pytest.raises(CredentialError, match="username"):
        with Session(engine) as s, s.begin():
            set_credential(s, "carol_ops", "xx-CAROL_OPS-yy-123", rounds=ROUNDS)


def test_set_credential_create_refuse_duplicate_then_update(engine):
    with Session(engine) as s, s.begin():
        add_user(s, "dave_support", "Support")
    with Session(engine) as s, s.begin():
        assert set_credential(s, "Dave_Support", GOOD_PW, rounds=ROUNDS).action == "created"
    with Session(engine) as s:
        first_hash = s.query(AppCredential).one().password_hash
    with pytest.raises(CredentialError, match="--update"):
        with Session(engine) as s, s.begin():
            set_credential(s, "dave_support", "Another-Strong-Pass-1", rounds=ROUNDS)
    with Session(engine) as s:
        assert s.query(AppCredential).one().password_hash == first_hash
    with Session(engine) as s, s.begin():
        assert set_credential(s, "dave_support", "Another-Strong-Pass-1", allow_update=True, rounds=ROUNDS).action == "updated"
    with Session(engine) as s:
        cred = s.query(AppCredential).one()
        assert cred.password_hash != first_hash
        assert verify_password("Another-Strong-Pass-1", cred.password_hash) and not verify_password(GOOD_PW, cred.password_hash)
        assert s.query(AppCredential).count() == 1


def test_set_credential_requires_an_existing_active_user(engine):
    with pytest.raises(CredentialError, match="No such user"):
        with Session(engine) as s, s.begin():
            set_credential(s, "ghost_user", GOOD_PW, rounds=ROUNDS)
    with Session(engine) as s, s.begin():
        u = add_user(s, "erin_inactive")
        u.is_active = False
    with pytest.raises(CredentialError, match="inactive"):
        with Session(engine) as s, s.begin():
            set_credential(s, "erin_inactive", GOOD_PW, rounds=ROUNDS)
    with Session(engine) as s:
        assert s.query(AppCredential).count() == 0


def test_plaintext_password_is_never_written_to_the_database_file(engine, settings):
    secret = "Plaintext-Canary-Passw0rd!"
    with Session(engine) as s, s.begin():
        add_user(s, "frank_admin")
        set_credential(s, "frank_admin", secret, rounds=ROUNDS)
    engine.dispose()
    raw = settings.meta_db_path.read_bytes()
    assert secret.encode() not in raw and secret.lower().encode() not in raw
    con = sqlite3.connect(settings.meta_db_path)
    dump = "\n".join(con.iterdump())
    con.close()
    assert secret not in dump
    hashes = [r[0] for r in sqlite3.connect(settings.meta_db_path).execute("SELECT password_hash FROM app_credentials")]
    assert len(hashes) == 1 and verify_password(secret, hashes[0])


# --------------------------------------------------------------------------- schema content
_SECRET_NAME = re.compile(r"pass|pwd|secret|token|credential|api_?key|private", re.I)


def test_no_database_password_fields_in_any_metadata_model():
    for table in MetaBase.metadata.tables.values():
        for col in table.columns:
            if _SECRET_NAME.search(col.name):
                # the only credential material is the bcrypt hash (plus its change timestamp / algorithm label)
                assert table.name == "app_credentials" and col.name in {"password_hash", "password_changed_at"}, (
                    table.name, col.name)
    assert {c.name for c in AppCredential.__table__.columns} == {
        "id", "user_id", "password_hash", "hash_algorithm", "password_changed_at", "created_at", "updated_at"}
    conn_cols = {c.name for c in DbConnection.__table__.columns}
    assert conn_cols == {"id", "name", "db_type", "host", "port", "database_name", "sqlite_path",
                         "is_active", "created_at", "updated_at"}
    assert not any(_SECRET_NAME.search(c) for c in conn_cols)
    assert not any(_SECRET_NAME.search(c.name) for c in AppUser.__table__.columns)


def test_exactly_the_expected_tables_are_modelled():
    assert set(MetaBase.metadata.tables) == set(PHASE_TABLES)
    assert meta_models.META_TABLE_NAMES == frozenset(MetaBase.metadata.tables)


def test_connection_descriptors_contain_no_user_or_password(settings, monkeypatch):
    monkeypatch.setenv("PG_PASSWORD", "must-never-be-stored")
    s2 = Settings(_env_file=None)
    descriptors = default_connection_descriptors(s2)
    assert {d["db_type"] for d in descriptors} == {"sqlite", "postgresql"}
    flat = repr(descriptors)
    assert "must-never-be-stored" not in flat and "maskx_reader" not in flat and "user" not in flat
    pg = next(d for d in descriptors if d["db_type"] == "postgresql")
    assert (pg["host"], pg["port"], pg["database_name"]) == ("127.0.0.1", 55432, "saffron_bank")


# --------------------------------------------------------------------------- seeding
def write_csv(path: Path, text_: str) -> Path:
    path.write_text(text_, encoding="utf-8")
    return path


def test_real_users_csv_has_no_password_column_and_seeds_nine_users():
    if not DEFAULT_USERS_CSV.exists():
        pytest.skip("supplied users.csv not present")
    result = read_users_csv(DEFAULT_USERS_CSV)
    assert len(result.users) == 9 and result.sensitive_looking_columns == []
    assert {u.role for u in result.users} == {"Admin", "Support", "Analyst"}
    assert all(u.username == u.username.lower() for u in result.users)


def test_csv_password_like_columns_are_ignored_and_never_stored(tmp_path, engine, settings):
    canary = "CSV-Canary-Value-12345"
    f = write_csv(tmp_path / "u.csv",
                  f"username,display_name,role,email,password,pw_hash\nGrace_Admin,Grace,admin,Grace@Example.test,{canary},{canary}\n")
    result = read_users_csv(f)
    assert result.sensitive_looking_columns == ["password", "pw_hash"]
    assert result.users == [SeedUser("grace_admin", "Grace", "Admin", "grace@example.test")]
    with Session(engine) as s, s.begin():
        seed_users(s, result.users)
    engine.dispose()
    assert canary.encode() not in settings.meta_db_path.read_bytes()


def test_csv_without_optional_columns_works_and_defaults_display_name(tmp_path):
    result = read_users_csv(write_csv(tmp_path / "u.csv", "username,role\nhank_support,Support\n"))
    assert result.users == [SeedUser("hank_support", "hank_support", "Support", None)]


@pytest.mark.parametrize("content,msg", [
    ("", "empty"),
    ("username\nabc_def\n", "missing required"),
    ("username,role\nab,Admin\n", "invalid username"),
    ("username,role\nbad name!,Admin\n", "invalid username"),
    ("username,role\nuser_one,Root\n", "unknown role"),
    ("username,role\nuser_one,Admin\nUSER_ONE,Support\n", "duplicate username"),
    ("username,role,email\nuser_one,Admin,a@x.test\nuser_two,Admin,A@x.test\n", "duplicate email"),
    ("username,role,email\nuser_one,Admin,not-an-email\n", "invalid email"),
    ("username,role,username\nuser_one,Admin,x\n", "duplicate column"),
    ("username,role\n", "no users"),
])
def test_invalid_csv_is_rejected_entirely(tmp_path, content, msg):
    with pytest.raises(SeedError, match=msg):
        read_users_csv(write_csv(tmp_path / "u.csv", content))


def test_missing_and_non_utf8_csv_are_rejected(tmp_path):
    with pytest.raises(SeedError, match="not found"):
        read_users_csv(tmp_path / "nope.csv")
    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"username,role\n\xff\xfe,Admin\n")
    with pytest.raises(SeedError, match="UTF-8"):
        read_users_csv(bad)


def test_seeding_is_idempotent_and_never_overwrites(engine):
    users = [SeedUser("ivy_admin", "Ivy", "Admin", "ivy@x.test"), SeedUser("jack_analyst", "Jack", "Analyst", None)]
    with Session(engine) as s, s.begin():
        assert seed_users(s, users).created == 2
    with Session(engine) as s, s.begin():
        r = seed_users(s, users)
        assert (r.created, r.unchanged, r.differing) == (0, 2, 0)
    changed = [SeedUser("ivy_admin", "Different Name", "Support", "ivy@x.test")]
    with Session(engine) as s, s.begin():
        r = seed_users(s, changed)
        assert (r.created, r.unchanged, r.differing) == (0, 0, 1)
    with Session(engine) as s:
        ivy = s.query(AppUser).filter_by(username="ivy_admin").one()
        assert (ivy.display_name, ivy.role) == ("Ivy", "Admin")  # untouched
        assert s.query(AppUser).count() == 2


def test_connection_seeding_is_idempotent(engine, settings):
    d = default_connection_descriptors(settings)
    with Session(engine) as s, s.begin():
        assert seed_connection_descriptors(s, d) == (2, 0)
    with Session(engine) as s, s.begin():
        assert seed_connection_descriptors(s, d) == (0, 2)
    with Session(engine) as s:
        sqlite_row = s.query(DbConnection).filter_by(db_type="sqlite").one()
        assert sqlite_row.sqlite_path.endswith("saffron_bank.db") or "saffron_bank" in sqlite_row.sqlite_path


# --------------------------------------------------------------------------- the two scripts
def _load(name: str):
    path = PROJECT_ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def init_script():
    return _load("init_meta_db")


@pytest.fixture
def password_script():
    return _load("set_user_password")


def collect():
    lines: list[str] = []
    return lines, lines.append


def good_csv(tmp_path) -> Path:
    return write_csv(tmp_path / "users.csv", "username,display_name,role,email\n"
                     "admin_one,Admin One,Admin,a1@x.test\nsupport_one,Support One,Support,s1@x.test\n"
                     "analyst_one,Analyst One,Analyst,n1@x.test\n")


def test_init_script_end_to_end_and_repeatable(init_script, settings, tmp_path):
    csv_path = good_csv(tmp_path)
    args = init_script.build_parser().parse_args(["--users-csv", str(csv_path)])
    lines, out = collect()
    assert init_script.run(args, settings, out) == 0
    text_out = "\n".join(lines)
    assert "3 created" in text_out and "app_credentials" in text_out and "database file created" in text_out
    assert "$2b$" not in text_out
    lines2, out2 = collect()
    assert init_script.run(args, settings, out2) == 0
    assert "0 created, 3 already present" in "\n".join(lines2) and "none (all already present)" in "\n".join(lines2)
    con = sqlite3.connect(settings.meta_db_path)
    assert con.execute("SELECT count(*) FROM app_users").fetchone()[0] == 3
    assert con.execute("SELECT count(*) FROM app_credentials").fetchone()[0] == 0  # no passwords are ever created
    assert con.execute("SELECT count(*) FROM db_connections").fetchone()[0] == 2
    con.close()


def test_init_script_check_mode_and_bad_csv_create_nothing(init_script, settings, tmp_path):
    args = init_script.build_parser().parse_args(["--check", "--users-csv", str(good_csv(tmp_path))])
    assert init_script.run(args, settings, lambda *_: None) == 0
    assert not settings.meta_db_path.exists()
    bad = write_csv(tmp_path / "bad.csv", "username,role\nuser_one,Root\n")
    args = init_script.build_parser().parse_args(["--users-csv", str(bad)])
    with pytest.raises(SeedError):
        init_script.run(args, settings, lambda *_: None)
    assert not settings.meta_db_path.exists() and not settings.meta_db_path.parent.exists()


def test_init_script_main_refuses_a_banking_database(init_script, monkeypatch, tmp_path, capsys):
    meta = tmp_path / "data" / "maskx_meta.db"
    _make_db(meta, "CREATE TABLE customers (id INTEGER)")
    before = sha256(meta)
    monkeypatch.setenv("META_DB_PATH", str(meta))
    monkeypatch.setenv("SQLITE_TARGET_PATH", str(tmp_path / "bank" / "saffron_bank.db"))
    assert init_script.main(["--skip-users"]) == 1
    assert "banking tables" in capsys.readouterr().out
    assert sha256(meta) == before


def test_password_script_sets_a_credential_without_printing_secrets(init_script, password_script, settings, tmp_path):
    init_script.run(init_script.build_parser().parse_args(["--users-csv", str(good_csv(tmp_path))]),
                    settings, lambda *_: None)
    answers = iter([GOOD_PW, GOOD_PW])
    prompts: list[str] = []

    def fake_prompt(label):
        prompts.append(label)
        return next(answers)

    lines, out = collect()
    args = password_script.build_parser().parse_args(["--username", "Admin_One"])
    assert password_script.run(args, settings, prompt=fake_prompt, interactive=True, rounds=ROUNDS, out=out) == 0
    shown = "\n".join(lines + prompts)
    stored = sqlite3.connect(settings.meta_db_path).execute("SELECT password_hash FROM app_credentials").fetchone()[0]
    assert GOOD_PW not in shown and stored not in shown and "$2b$" not in shown
    assert verify_password(GOOD_PW, stored)


def test_password_script_refuses_without_update_flag_then_updates(init_script, password_script, settings, tmp_path):
    init_script.run(init_script.build_parser().parse_args(["--users-csv", str(good_csv(tmp_path))]),
                    settings, lambda *_: None)

    def run(pw, *extra):
        answers = iter([pw, pw])
        args = password_script.build_parser().parse_args(["--username", "support_one", *extra])
        return password_script.run(args, settings, prompt=lambda _l: next(answers), interactive=True,
                                   rounds=ROUNDS, out=lambda *_: None)

    assert run(GOOD_PW) == 0
    with pytest.raises(CredentialError):
        run("Second-Strong-Passw0rd")
    assert run("Second-Strong-Passw0rd", "--update") == 0
    stored = sqlite3.connect(settings.meta_db_path).execute("SELECT password_hash FROM app_credentials").fetchone()[0]
    assert verify_password("Second-Strong-Passw0rd", stored)


def test_password_script_rejects_mismatch_weak_nontty_and_uninitialised_db(init_script, password_script, settings, tmp_path):
    args = password_script.build_parser().parse_args(["--username", "admin_one"])
    # database not initialised: refuse and do NOT create the file
    with pytest.raises(MetaDatabaseStateError, match="not initialised"):
        password_script.run(args, settings, prompt=lambda _l: GOOD_PW, interactive=True, rounds=ROUNDS)
    assert not settings.meta_db_path.exists()
    init_script.run(init_script.build_parser().parse_args(["--users-csv", str(good_csv(tmp_path))]),
                    settings, lambda *_: None)
    # not an interactive terminal: refuse before even asking
    asked = []
    with pytest.raises(CredentialError, match="interactive"):
        password_script.run(args, settings, prompt=lambda l: asked.append(l), interactive=False, rounds=ROUNDS)
    assert asked == []
    # mismatch
    answers = iter([GOOD_PW, GOOD_PW + "x"])
    with pytest.raises(CredentialError, match="do not match"):
        password_script.run(args, settings, prompt=lambda _l: next(answers), interactive=True, rounds=ROUNDS)
    # weak
    with pytest.raises(CredentialError, match="at least"):
        password_script.run(args, settings, prompt=lambda _l: "short", interactive=True, rounds=ROUNDS)
    # unknown user
    answers = iter([GOOD_PW, GOOD_PW])
    bad_user = password_script.build_parser().parse_args(["--username", "nobody_here"])
    with pytest.raises(CredentialError, match="No such user"):
        password_script.run(bad_user, settings, prompt=lambda _l: next(answers), interactive=True, rounds=ROUNDS)
    assert sqlite3.connect(settings.meta_db_path).execute("SELECT count(*) FROM app_credentials").fetchone()[0] == 0


def test_password_script_has_no_password_argument_or_environment_source(password_script):
    parser = password_script.build_parser()
    option_names = {o for a in parser._actions for o in a.option_strings}
    assert option_names == {"-h", "--help", "--username", "--update"}
    source = (PROJECT_ROOT / "scripts" / "set_user_password.py").read_text(encoding="utf-8")
    assert "os.environ" not in source and "getenv" not in source and "sys.stdin.read" not in source


def test_scripts_never_log_hashes_or_passwords_by_construction():
    for name in ("init_meta_db", "set_user_password"):
        source = (PROJECT_ROOT / "scripts" / f"{name}.py").read_text(encoding="utf-8")
        for line in source.splitlines():
            if "print(" in line or "out(" in line:
                # no interpolated value in any output line may be a password / hash variable
                for expr in re.findall(r"\{([^}]*)\}", line):
                    assert not re.search(r"password|first|second|hash|secret", expr, re.I), (name, line)
