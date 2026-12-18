"""Verify login + role + Admin-only API access. Never prints passwords, hashes or tokens.

Reads the one-time delivery file (username\\trole\\tpassword). Existing credential holders
must be supplied via a separate optional file with the same format, or skipped.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:8000"


def _post_login(username: str, password: str) -> tuple[int, dict]:
    body = json.dumps({"username": username, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}/api/auth/login",
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        return e.code, payload


def _get(path: str, token: str | None) -> tuple[int, dict | list | None]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{BASE}{path}", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, None


def _load_sheet(path: Path) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 3:
            raise SystemExit(f"bad sheet line format in {path.name}")
        rows.append((parts[0], parts[1], parts[2]))
    return rows


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: _verify_logins_rbac.py <delivery-file> [extra-sheet...]")
        return 2
    accounts: list[tuple[str, str, str]] = []
    for arg in sys.argv[1:]:
        accounts.extend(_load_sheet(Path(arg)))

    print("accounts_to_verify", len(accounts))
    ok = 0
    for username, expected_role, password in accounts:
        status, payload = _post_login(username, password)
        del password
        if status != 200 or "access_token" not in payload:
            print(f"FAIL|{username}|{expected_role}|login_status={status}")
            continue
        token = payload["access_token"]
        # drop other token fields from memory consideration
        payload.clear()

        me_status, me = _get("/api/auth/me", token)
        role = me.get("role") if isinstance(me, dict) else None
        audit_status, _ = _get("/api/audit-logs?page=1&page_size=1", token)
        policies_status, _ = _get("/api/policies?page=1&page_size=1", token)
        del token

        expect_admin_api = 200 if expected_role == "Admin" else 403
        role_ok = role == expected_role
        rbac_ok = audit_status == expect_admin_api and policies_status == expect_admin_api
        me_ok = me_status == 200 and role_ok
        passed = me_ok and rbac_ok
        if passed:
            ok += 1
        print(
            f"{'PASS' if passed else 'FAIL'}|{username}|role={role}|me={me_status}|"
            f"audit={audit_status}|policies={policies_status}|expect_admin_api={expect_admin_api}"
        )

    print(f"summary_passed={ok}/{len(accounts)}")
    return 0 if ok == len(accounts) else 1


if __name__ == "__main__":
    raise SystemExit(main())
