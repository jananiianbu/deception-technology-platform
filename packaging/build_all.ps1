# Rebuild Unified Single-Software EXE + MSI + Windows Setup EXE
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$VenvPy = Join-Path $Root "backend\.venv\Scripts\python.exe"

Write-Host "[1/4] Building React Web UI..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "frontend")
npm run build
Pop-Location

Write-Host "[2/4] Building Standalone DeceptionPlatform.exe..." -ForegroundColor Cyan
Push-Location $Root
& $VenvPy -m PyInstaller --noconfirm --distpath (Join-Path $Root "dist") --workpath (Join-Path $Root "packaging\build") (Join-Path $Root "packaging\DeceptionPlatform.spec")
Pop-Location

Write-Host "[3/4] Building Windows MSI Installer..." -ForegroundColor Cyan
$WixExe = (Get-Command wix -ErrorAction SilentlyContinue).Source
if (-not $WixExe) {
    $WixCand = "C:\Program Files\WiX Toolset v7.0\bin\wix.exe"
    if (Test-Path $WixCand) { $WixExe = $WixCand }
}
if ($WixExe) {
    & $WixExe build (Join-Path $Root "packaging\DeceptionTechnology.wxs") -o (Join-Path $Root "dist\DeceptionTechnology-Setup.msi")
} else {
    Write-Warning "wix.exe not found; skipping MSI build."
}

Write-Host "[4/4] Building Windows Setup EXE (Inno Setup)..." -ForegroundColor Cyan
$IsccCandidates = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
)
$IsccExe = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($IsccExe) {
    & $IsccExe (Join-Path $Root "packaging\DeceptionTechnology.iss")
} else {
    Write-Warning "ISCC.exe not found; skipping Setup EXE build."
}

Write-Host "Build outputs in $Root\dist :" -ForegroundColor Green
Get-ChildItem (Join-Path $Root "dist") | Format-Table Name, Length, LastWriteTime
