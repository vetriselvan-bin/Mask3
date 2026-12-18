#!/usr/bin/env python
"""MASKX Phase 2C - create or update the bcrypt credential of an existing application user.

* The password is read with an INTERACTIVE hidden prompt (twice). It is never accepted on the command line,
  from an environment variable, from a file or from a pipe, so it cannot end up in shell history or logs.
* Only the bcrypt hash is stored (table app_credentials). Neither the password nor the hash is ever printed.
* Never creates the database or users: run scripts/init_meta_db.py first.

    backend\\.venv\\Scripts\\python scripts\\set_user_password.py --username admin_anita
    backend\\.venv\\Scripts\\python scripts\\set_user_password.py --username admin_anita --update   # replace

Exit codes: 0 ok | 1 refused or failed | 130 aborted
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Create/update a user's password hash (interactive prompt only).")
    p.add_argument("--username", required=True)
    p.add_argument("--update", action="store_true", help="replace an existing credential (default: refuse)")
    return p


def run(
    args: argparse.Namespace,
    settings: Settings | None = None,
    prompt: Callable[[str], str] = getpass.getpass,
    interactive: bool | None = None,
    rounds: int = DEFAULT_BCRYPT_ROUNDS,
    out=print,
) -> int:
    settings = settings or get_settings()
    interactive = sys.stdin.isatty() if interactive is None else interactive
    if not interactive:
        raise CredentialError("An interactive terminal is required: passwords are never read from pipes or arguments.")

    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)
    if not state.exists or state.empty or not {"app_users", "app_credentials"} <= set(state.tables):
        raise MetaDatabaseStateError("The metadata database is not initialised. Run scripts/init_meta_db.py first.")

    username = args.username.strip().lower()
    first = prompt(f"New password for {username}: ")
    check_password_policy(first, username)  # fail early, before asking for confirmation
    second = prompt("Repeat password: ")
    if first != second:
        raise CredentialError("The two entries do not match; nothing was changed.")
    del second

    engine = build_meta_engine(settings)  # file exists (checked above), so nothing is created
    try:
        with Session(engine) as session, session.begin():
            result = set_credential(session, username, first, allow_update=args.update, rounds=rounds)
    finally:
        engine.dispose()
    out(f"[OK  ] credential {result.action} for '{result.username}' (bcrypt hash stored; nothing was displayed)")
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
    except Exception as e:  # never print raw exception text
        print(f"[FAIL] unexpected error ({type(e).__name__}); nothing was changed")
        return 1


if __name__ == "__main__":
    sys.exit(main())
