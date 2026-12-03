# Deception Technology Platform - Local Development Launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendPython = Join-Path $Root "backend\.venv\Scripts\python.exe"

Write-Host "Starting Deception Technology FastAPI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
$BackendProc = Start-Process -FilePath $BackendPython -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory (Join-Path $Root "backend") -PassThru

Write-Host "Starting React SOC Dashboard on http://127.0.0.1:5173 ..." -ForegroundColor Green
$FrontendProc = Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev" -WorkingDirectory (Join-Path $Root "frontend") -PassThru

Write-Host "Both servers started!"
Write-Host "  Dashboard : http://127.0.0.1:5173"
Write-Host "  API Docs  : http://127.0.0.1:8000/docs"
Write-Host "  SSH Decoy : 127.0.0.1:2222"
Write-Host "  HTTP Decoy: 127.0.0.1:8888"
Write-Host "Press Enter to stop both servers..."
Read-Host | Out-Null

Stop-Process -Id $BackendProc.Id -ErrorAction SilentlyContinue
Stop-Process -Id $FrontendProc.Id -ErrorAction SilentlyContinue
