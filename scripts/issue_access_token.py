#!/usr/bin/env python
"""MASKX Phase 2E - operator tool: issue a short-lived access token for an existing user.

There is no HTTP login endpoint yet (planned for a later phase), so this tool gives operators a way to obtain a
token for the metadata APIs. It is deliberately strict:

* The user's password is read with an INTERACTIVE hidden prompt and checked against the stored bcrypt hash
  (set it first with scripts/set_user_password.py). It is never accepted as an argument, env var, file or pipe.
* The user must exist and be active. The role is NOT put in the token (the backend re-reads it on every request).
* Requires a strong JWT_SECRET in .env (>= 32 chars). Nothing is written anywhere; the token is printed to
  stdout only. A token is a credential: do not paste it into chats, tickets or logs.

    backend\\.venv\\Scripts\\python scripts\\issue_access_token.py --username admin_anita [--minutes 60]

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

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.database import build_meta_engine  # noqa: E402
from app.core.errors import MaskxError  # noqa: E402
from app.core.security import create_access_token  # noqa: E402
from app.models.meta import AppCredential, AppUser  # noqa: E402
from app.services.metadata.credentials import CredentialError, verify_password  # noqa: E402
from app.services.metadata.paths import (  # noqa: E402
    MetaDatabaseError,
    MetaDatabaseStateError,
    inspect_existing_database,
    validate_meta_db_path,
)

MAX_MINUTES = 8 * 60


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Issue a short-lived access token (interactive password prompt only).")
    p.add_argument("--username", required=True)
    p.add_argument("--minutes", type=int, default=None, help=f"lifetime (1-{MAX_MINUTES}); default JWT_EXPIRE_MINUTES")
    return p


def run(
    args: argparse.Namespace,
    settings: Settings | None = None,
    prompt: Callable[[str], str] = getpass.getpass,
    interactive: bool | None = None,
    out=print,
) -> int:
    settings = settings or get_settings()
    interactive = sys.stdin.isatty() if interactive is None else interactive
    if not interactive:
        raise CredentialError("An interactive terminal is required: passwords are never read from pipes or arguments.")
    if args.minutes is not None and not 1 <= args.minutes <= MAX_MINUTES:
        raise CredentialError(f"--minutes must be between 1 and {MAX_MINUTES}.")

    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)
    if not state.exists or state.empty or not {"app_users", "app_credentials"} <= set(state.tables):
        raise MetaDatabaseStateError("The metadata database is not initialised. Run scripts/init_meta_db.py first.")

    username = args.username.strip().lower()
    password = prompt(f"Password for {username}: ")

    engine = build_meta_engine(settings)  # the file exists (checked above), so nothing is created
    try:
        with Session(engine) as session:
            user = session.scalar(select(AppUser).where(AppUser.username == username))
            credential = session.scalar(select(AppCredential).where(AppCredential.user_id == user.id)) if user else None
            ok = bool(user and credential and user.is_active and verify_password(password, credential.password_hash))
    finally:
        engine.dispose()
    del password
    if not ok:  # one message for every failure reason (unknown user, inactive, no credential, wrong password)
        raise CredentialError("Authentication failed. No token was issued.")

    token = create_access_token(username, settings, args.minutes)  # raises if JWT_SECRET is missing/weak
    out(token)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (MetaDatabaseError, MaskxError) as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("[FAIL] aborted", file=sys.stderr)
        return 130
    except Exception as e:  # never print raw exception text
        print(f"[FAIL] unexpected error ({type(e).__name__}); no token was issued", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
