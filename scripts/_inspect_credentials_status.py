"""Read-only: list usernames/roles and whether a credential row exists. Never prints hashes or passwords."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import build_meta_engine
from app.services.metadata.paths import inspect_existing_database, validate_meta_db_path


def main() -> int:
    settings = get_settings()
    path = validate_meta_db_path(settings)
    state = inspect_existing_database(path)
    print("meta_db_exists", state.exists)
    print("meta_db_empty", state.empty)
    print("has_users", "app_users" in state.tables)
    print("has_creds", "app_credentials" in state.tables)
    print("meta_path_basename", Path(path).name)

    engine = build_meta_engine(settings)
    try:
        with Session(engine) as session:
            users = session.execute(
                text(
                    "SELECT u.id, u.username, u.role, u.is_active, "
                    "CASE WHEN c.user_id IS NULL THEN 0 ELSE 1 END AS has_credential "
                    "FROM app_users u LEFT JOIN app_credentials c ON c.user_id = u.id "
                    "ORDER BY u.role, u.username"
                )
            ).mappings().all()
        print("total_users", len(users))
        print("with_credential", sum(1 for u in users if u["has_credential"] == 1))
        print("without_credential", sum(1 for u in users if u["has_credential"] == 0))
        print("---USERS---")
        for u in users:
            print(
                f"{u['id']}|{u['username']}|{u['role']}|"
                f"active={int(u['is_active'])}|cred={int(u['has_credential'])}"
            )
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
