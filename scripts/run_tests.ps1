# Run the Phase 1 automated checks: backend pytest + frontend type-check/build.
$ErrorActionPreference = "Stop"
$root = Join-Path $PSScriptRoot ".."
Push-Location (Join-Path $root "backend"); try { & .\.venv\Scripts\python.exe -m pytest } finally { Pop-Location }
Push-Location (Join-Path $root "frontend"); try { npm run build } finally { Pop-Location }
