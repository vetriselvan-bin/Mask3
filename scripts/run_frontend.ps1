# Start the MASKX frontend (Vite dev server on http://localhost:5173).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\frontend")
if (-not (Test-Path "node_modules")) { npm install }
npm run dev
