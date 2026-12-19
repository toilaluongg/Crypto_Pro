# One-command local start on Windows: creates .venv, installs KeyNonce Guard, opens the web UI.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not (Test-Path ".venv\Scripts\python.exe")) { python -m venv .venv }
.\.venv\Scripts\python -m pip install -q -e .
$port = if ($env:PORT) { $env:PORT } else { "8000" }
Write-Host "KeyNonce Guard: http://127.0.0.1:$port"
Start-Process "http://127.0.0.1:$port"
.\.venv\Scripts\python -m keynonce_guard.cli serve --port $port
