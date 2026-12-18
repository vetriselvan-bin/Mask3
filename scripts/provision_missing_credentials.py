"""Create bcrypt credentials for EXISTING users that have none.

Reuses ``set_credential`` / ``check_password_policy`` / DEFAULT_BCRYPT_ROUNDS from the same path as
``scripts/set_user_password.py``. Never updates an existing credential. Never creates users. Never prints
passwords, hashes or tokens.

Modes:
  --interactive   hidden getpass for each missing user (TTY required)
  --generate-once generate unique strong passwords and write them once to a file OUTSIDE the repo
                  (default delivery: %%USERPROFILE%%\\.maskx\\credentials-once-<timestamp>.txt)

    backend\\.venv\\Scripts\\python scripts\\provision_missing_credentials.py --generate-once
    backend\\.venv\\Scripts\\python scripts\\set_user_password.py --username support_neha   # single-user interactive
"""

from __future__ import annotations

import argparse
import getpass
import secrets
import string
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.database import build_meta_engine  # noqa: E402
from app.services.metadata.credentials import (  # noqa: E402
    DEFAULT_BCRYPT_ROUNDS,
    CredentialError,
    check_password_policy,
    set_credential,
)
from app.services.metadata.paths import (  # noqa: E402
    MetaDatabaseError,
    MetaDatabaseStateError,
    inspect_existing_database,
    validate_meta_db_path,
)

ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*-_=+"


def _unique_password(username: str) -> str:
    """Cryptographically strong password that passes policy and does not contain the username."""
    for _ in range(50):
        pwd = "".join(secrets.choice(ALPHABET) for _ in range(20))
        try:
            check_password_policy(pwd, username)
            return pwd
        except CredentialError:
            continue
    raise CredentialError("Could not generate a policy-compliant password.")


def _missing_users(session: Session) -> list[tuple[str, str]]:
    rows = session.execute(
        text(
            "SELECT u.username, u.role FROM app_users u "
            "LEFT JOIN app_credentials c ON c.user_id = u.id "
            "WHERE c.user_id IS NULL AND u.is_active = 1 "
            "ORDER BY u.role, u.username"
        )
    ).all()
    return [(r[0], r[1]) for r in rows]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Create credentials only for users that have none.")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--interactive", action="store_true", help="hidden getpass per missing user")
    mode.add_argument("--generate-once", action="store_true", help="generate unique passwords; write one-time file")
    p.add_argument(
        "--delivery-file",
        type=Path,
        default=None,
        help="override one-time password file path (must be outside the project tree)",
    )
    return p


def _default_delivery() -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = Path.home() / ".maskx"
    base.mkdir(parents=True, exist_ok=True)
    return base / f"credentials-once-{stamp}.txt"


def _assert_outside_repo(path: Path) -> Path:
    resolved = path.resolve()
    if ROOT.resolve() in resolved.parents or resolved == ROOT.resolve():
        raise CredentialError("Delivery file must be outside the MASKX project tree.")
    return resolved


def run(args: argparse.Namespace, settings: Settings | None = None, out=print) -> int:
    settings = settings or get_settings()
    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)
    if not state.exists or state.empty or not {"app_users", "app_credentials"} <= set(state.tables):
        raise MetaDatabaseStateError("The metadata database is not initialised. Run scripts/init_meta_db.py first.")

    if args.interactive and not sys.stdin.isatty():
        raise CredentialError("An interactive terminal is required for --interactive.")

    delivery: Path | None = None
    if args.generate_once:
        delivery = _assert_outside_repo(args.delivery_file or _default_delivery())

    engine = build_meta_engine(settings)
    created: list[tuple[str, str]] = []
    try:
        with Session(engine) as session:
            missing = _missing_users(session)
        if not missing:
            out("[OK  ] no missing credentials; nothing changed")
            return 0

        out(f"[INFO] missing credentials for {len(missing)} active user(s); existing credentials will not be touched")
        lines: list[str] = []
        if delivery is not None:
            lines.append("# MASKX one-time credential delivery — delete after recording passwords securely")
            lines.append("# Passwords are NOT stored in the database; only bcrypt hashes are.")
            lines.append("")

        # Collect passwords first (interactive or generated), then write hashes in one transaction.
        planned: list[tuple[str, str, str]] = []
        for username, role in missing:
            if args.interactive:
                first = getpass.getpass(f"New password for {username}: ")
                check_password_policy(first, username)
                second = getpass.getpass("Repeat password: ")
                if first != second:
                    raise CredentialError(f"The two entries do not match for {username}; nothing was changed.")
                del second
                password = first
                del first
            else:
                password = _unique_password(username)
            planned.append((username, role, password))

        with Session(engine) as session, session.begin():
            for username, role, password in planned:
                result = set_credential(session, username, password, allow_update=False, rounds=DEFAULT_BCRYPT_ROUNDS)
                if delivery is not None:
                    lines.append(f"{username}\t{role}\t{password}")
                created.append((result.username, role))
                out(f"[OK  ] credential {result.action} for '{result.username}' ({role})")

        for i in range(len(planned)):
            u, r, p = planned[i]
            planned[i] = (u, r, "")
            del p

        if delivery is not None:
            delivery.write_text("\n".join(lines) + "\n", encoding="utf-8")
            try:
                delivery.chmod(0o600)
            except OSError:
                pass
            out(f"[OK  ] one-time delivery file written (path not echoed); record count={len(created)}")
            lines.clear()
    finally:
        engine.dispose()

    out(f"[OK  ] configured={len(created)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except MetaDatabaseError as e:
        print(f"[FAIL] {e}")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("[FAIL] aborted")
        return 130
    except Exception:
        print(f"[FAIL] unexpected error ({type(sys.exc_info()[1]).__name__}); check whether any change was committed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
