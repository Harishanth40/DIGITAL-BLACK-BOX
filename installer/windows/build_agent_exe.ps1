<#
.SYNOPSIS
    Build standalone DigitalBlackBoxAgent.exe using PyInstaller (Zero Embedded Secrets).
.DESCRIPTION
    Packages ONLY the standalone Python monitoring agent into dist\DigitalBlackBoxAgent.exe
    and generates dist\DigitalBlackBoxAgent.exe.sha256. Never includes .env, *.db, or credentials.
#>

[CmdletBinding()]
param(
    [string]$PythonExe = "python",
    [string]$OutDir = ".\dist"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SpecPath = Join-Path $ScriptDir "digital_black_box_agent.spec"

if (-not (Test-Path $SpecPath)) {
    throw "PyInstaller spec not found at $SpecPath"
}

Write-Host "[BUILD] Verifying PyInstaller availability..." -ForegroundColor Cyan
& $PythonExe -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[BUILD] PyInstaller not found. Install into your build venv with: pip install pyinstaller" -ForegroundColor Yellow
    exit 1
}

Write-Host "[BUILD] Building DigitalBlackBoxAgent.exe (clean, secret-free)..." -ForegroundColor Cyan
& $PythonExe -m PyInstaller --clean --noconfirm --distpath $OutDir $SpecPath
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller build failed with exit code $LASTEXITCODE"
}

$ExePath = Join-Path $OutDir "DigitalBlackBoxAgent.exe"
if (-not (Test-Path $ExePath)) {
    throw "Expected output executable not found at $ExePath"
}

$Hash = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
$ShaPath = "$ExePath.sha256"
Set-Content -Path $ShaPath -Value "$Hash  DigitalBlackBoxAgent.exe" -Encoding ASCII

Write-Host ""
Write-Host "[BUILD COMPLETE]" -ForegroundColor Green
Write-Host "  Executable : $ExePath"
Write-Host "  SHA-256    : $Hash"
Write-Host "  Checksum   : $ShaPath"
