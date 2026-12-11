# Reliable Windows PowerShell dev launcher for preflight-mcp (Backend :8000 + Cockpit :3000)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PYTHONUTF8 = "1"
$env:PYTHONPATH = $Root

$BackendPython = Join-Path $Root "backend\.venv\Scripts\python.exe"
if (-not (Test-Path $BackendPython)) {
    Write-Error "Backend venv not found at $BackendPython. Run python -m venv backend\.venv and pip install -r backend\requirements.txt first."
}

Write-Host "Starting preflight-mcp Backend on http://127.0.0.1:8000 (MCP at /mcp)..." -ForegroundColor Cyan
$BackendProc = Start-Process -FilePath $BackendPython `
    -ArgumentList "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000" `
    -WorkingDirectory $Root `
    -PassThru

Write-Host "Starting preflight-mcp Cockpit on http://127.0.0.1:3000..." -ForegroundColor Cyan
$CockpitDir = Join-Path $Root "cockpit"
$FrontendProc = Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run", "dev", "--", "--port", "3000" `
    -WorkingDirectory $CockpitDir `
    -PassThru

Write-Host ""
Write-Host "preflight-mcp is running:" -ForegroundColor Green
Write-Host "  Cockpit UI:   http://localhost:3000"
Write-Host "  API Docs:     http://localhost:8000/docs"
Write-Host "  MCP Endpoint: http://localhost:8000/mcp"
Write-Host "Press Ctrl+C to stop both services."

try {
    Wait-Process -Id $BackendProc.Id, $FrontendProc.Id
} finally {
    if ($BackendProc -and -not $BackendProc.HasExited) { Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue }
    if ($FrontendProc -and -not $FrontendProc.HasExited) { Stop-Process -Id $FrontendProc.Id -Force -ErrorAction SilentlyContinue }
}
