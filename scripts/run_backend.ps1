# Start the MASKX backend (FastAPI) with auto-reload. Run from anywhere.
$ErrorActionPreference = "Stop"
$backend = Join-Path $PSScriptRoot "..\backend"
Set-Location $backend
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Error "Virtual environment missing. Run: python -m venv .venv ; .\.venv\Scripts\pip install -r requirements.txt"
}
& .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
