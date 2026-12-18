# MASKX – Smart Data Masking System for PII Protection

MASKX scans banking databases for sensitive columns and (in later phases) masks query results at execution time according to the querying user's role, without ever changing the original data.

**Current status: Phase 1 – project structure only.** The backend has a health endpoint and configuration; the frontend has the layout and placeholder pages. Scanning, masking, authentication, risk scoring and database integration are **not implemented yet**.

## Technology stack

| Layer | Technology |
|---|---|
| Frontend | React 19, TypeScript, Vite, Tailwind CSS 3.4, React Router, Recharts, Lucide React |
| Backend | Python, FastAPI, SQLAlchemy 2, Pydantic 2 / pydantic-settings, SQLGlot, PyJWT + bcrypt (for later phases) |
| Databases | Existing SQLite banking DB, existing PostgreSQL banking DB (Docker), separate SQLite metadata DB `data/maskx_meta.db` |

## Directory structure

```
MASKX/
├── frontend/                 React + TypeScript + Vite app
│   └── src/{components,pages,hooks,lib,config}
├── backend/
│   ├── app/
│   │   ├── api/              routers (/api/health)
│   │   ├── core/             config, logging, database, error handling
│   │   ├── middleware/       request id + safe access log
│   │   ├── models/           metadata ORM models (placeholder)
│   │   ├── schemas/          Pydantic schemas
│   │   ├── services/{scanner,masking,risk,database}/   placeholders
│   │   ├── utils/
│   │   └── main.py
│   ├── tests/
│   └── requirements.txt
├── data/                     local data (git-ignored); maskx_meta.db will live here; saffron_bank.db copy
├── Dataset/                  ORIGINAL supplied dataset - read-only, never modify
├── docs/                     ARCHITECTURE.md
├── scripts/                  run_backend.ps1, run_frontend.ps1, run_tests.ps1
├── PHASE_0_DATASET_REPORT.md
├── .env.example
├── .gitignore
└── README.md
```

## Prerequisites

- Python 3.11+ (tested on 3.14)
- Node.js 20+ and npm (tested on Node 25, npm 11)
- Docker Desktop, only for the PostgreSQL banking database (not needed in Phase 1)

## Environment configuration

All backend configuration comes from environment variables (loaded from `.env` in the project root).

```powershell
Copy-Item .env.example .env
# then edit .env: set JWT_SECRET and HMAC_SECRET to long random values, e.g.
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Notes:
- `.env` is git-ignored. Never commit it. Never put secrets in the frontend (`VITE_*` variables are public).
- `PG_USER` must be a dedicated **read-only** role (default `maskx_reader`). The app refuses to start if you set the superuser `saffron` or `postgres`. The role is created in Phase 2; until then `PG_PASSWORD` stays empty.
- `META_DB_PATH` (MASKX's own data) must differ from `SQLITE_TARGET_PATH` (banking data).

## Backend installation and startup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Or: `.\scripts\run_backend.ps1`. API docs: http://127.0.0.1:8000/api/docs

## Frontend installation and startup

```powershell
cd frontend
npm install
npm run dev          # http://localhost:5173
```

Or: `.\scripts\run_frontend.ps1`. In development Vite proxies `/api` to `http://127.0.0.1:8000` (override with `MASKX_BACKEND_URL`).

Production build: `npm run build` (output in `frontend/dist`).

## Health endpoint

`GET /api/health` returns, for example:

```json
{
  "status": "ok",
  "service": "MASKX",
  "version": "0.1.0",
  "environment": "development",
  "timestamp": "2026-12-13T08:34:58Z",
  "databases": {
    "metadata_sqlite":   { "configured": true,  "connectivity": "not_tested" },
    "target_sqlite":     { "configured": true,  "connectivity": "not_tested" },
    "target_postgresql": { "configured": false, "connectivity": "not_tested" }
  }
}
```

The endpoint reports whether databases are *configured*. It never connects to them, so `connectivity` is always `not_tested` in Phase 1.

## Running the tests

```powershell
cd backend ; .\.venv\Scripts\python -m pytest     # backend (no database connection is made)
cd frontend ; npm run build                        # type-check + production build
```

Or run `.\scripts\run_tests.ps1`.

## Metadata database (Phase 2C)

The internal SQLite metadata database (`data/maskx_meta.db`) is created only by an explicit script, never by the app:

```powershell
backend\.venv\Scripts\python scripts\init_meta_db.py --check   # validate only
backend\.venv\Scripts\python scripts\init_meta_db.py           # create tables, seed users and connection descriptors
backend\.venv\Scripts\python scripts\set_user_password.py --username admin_anita   # interactive, stores a bcrypt hash
```r

See `docs/PHASE_2C_REPORT.md`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Header shows "API offline" | Start the backend (port 8000). Check `http://127.0.0.1:8000/api/health`. |
| Backend fails with `PG_USER must be a dedicated ... role` | Set `PG_USER=maskx_reader` in `.env` (do not use `saffron`/`postgres`). |
| Backend fails with `META_DB_PATH must differ ...` | Point `META_DB_PATH` to `data/maskx_meta.db`. |
| `http://127.0.0.1:5173` refuses connection | Vite binds to `localhost`. Use `http://localhost:5173`. |
| Port 8000 or 5173 busy | Use another port: `--port 8001` and set `MASKX_BACKEND_URL=http://127.0.0.1:8001` for Vite. |
| Styles missing | Run `npm install` in `frontend`; Tailwind is pinned to 3.4 (`tailwind.config.js` + `postcss.config.js`). |
| `npm warn Unknown env config "devdir"` | Harmless warning from a local npm environment variable. |
| PowerShell blocks scripts | `Set-ExecutionPolicy -Scope Process Bypass`, or run the commands above directly. |

## Safety rules

- The original dataset in `Dataset/` and the copy `data/saffron_bank.db` are never modified.
- The application never connects to the banking databases in Phase 1.
- Logs are scrubbed of secrets, connection-string passwords and PII-shaped values.
