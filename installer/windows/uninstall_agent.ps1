<#
.SYNOPSIS
    Digital Black Box — Windows Monitoring Agent Clean Uninstaller (v2.1.1)
.DESCRIPTION
    Safely uninstalls a specific Digital Black Box agent installation while
    preserving any other installation on the same machine:
    - Stops ONLY processes whose executable path or command line targets this
      specific $InstallDir.
    - Removes a Scheduled Task or Startup folder shortcut ONLY if it matches
      this installation's scoped name AND its action/command explicitly points
      to this specific $InstallDir.
    - Removes $InstallDir and optionally purges $DataDir when -PurgeData is passed.
#>

[CmdletBinding()]
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\DigitalBlackBox\Agent",
    [string]$DataDir = "$env:LOCALAPPDATA\DigitalBlackBox\Data",
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step([string]$msg) {
    Write-Host "[BLACK BOX UNINSTALLER] $msg" -ForegroundColor Cyan
}

function Get-NormalizedPath([string]$rawPath) {
    return [System.IO.Path]::GetFullPath($rawPath).TrimEnd('\')
}

function Get-InstallScopeMetadata([string]$resolvedInstallDir) {
    $defaultDir = Get-NormalizedPath "$env:LOCALAPPDATA\DigitalBlackBox\Agent"
    $isDefault = $resolvedInstallDir.Equals($defaultDir, [System.StringComparison]::OrdinalIgnoreCase)

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($resolvedInstallDir.ToLowerInvariant())
        $hashHex = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLowerInvariant().Substring(0, 8)
    } finally {
        $sha.Dispose()
    }

    if ($isDefault) {
        return [ordered]@{
            task_name    = "DigitalBlackBoxAgent"
            startup_file = "DigitalBlackBoxAgent.cmd"
        }
    }
    return [ordered]@{
        task_name    = "DigitalBlackBoxAgent-$hashHex"
        startup_file = "DigitalBlackBoxAgent-$hashHex.cmd"
    }
}

function Test-TaskBelongsToInstallDir($taskObj, [string]$resolvedInstallDir) {
    if ($null -eq $taskObj) { return $false }
    $needle = $resolvedInstallDir.ToLowerInvariant()
    foreach ($act in @($taskObj.Actions)) {
        $argsText = [string]$act.Arguments
        $execText = [string]$act.Execute
        if ($argsText.ToLowerInvariant().Contains($needle) -or $execText.ToLowerInvariant().Contains($needle)) {
            return $true
        }
    }
    return $false
}

$ResolvedInstallDir = Get-NormalizedPath $InstallDir
$ResolvedDataDir = Get-NormalizedPath $DataDir
$Scope = Get-InstallScopeMetadata $ResolvedInstallDir

$TaskName = $Scope.task_name
$StartupFileName = $Scope.startup_file

# Read ownership manifest when present so custom installations remove only their own entries
$ManifestPath = Join-Path $ResolvedInstallDir "install_manifest.json"
if (Test-Path $ManifestPath) {
    try {
        $Manifest = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json
        if ($Manifest.install_dir -and (Get-NormalizedPath $Manifest.install_dir).Equals($ResolvedInstallDir, [System.StringComparison]::OrdinalIgnoreCase)) {
            if ($Manifest.task_name) { $TaskName = [string]$Manifest.task_name }
            if ($Manifest.startup_file) { $StartupFileName = [string]$Manifest.startup_file }
            if (-not $PSBoundParameters.ContainsKey("DataDir") -and $Manifest.data_dir) {
                $ResolvedDataDir = Get-NormalizedPath ([string]$Manifest.data_dir)
            }
        }
    } catch {
        Write-Warning "Could not parse $ManifestPath; using derived install-scoped names."
    }
}

# 1. Stop ONLY agent processes explicitly tied to THIS $ResolvedInstallDir
Write-Step "Checking for running Digital Black Box agent processes under $ResolvedInstallDir..."
try {
    $NormInstall = $ResolvedInstallDir.ToLowerInvariant()
    $Procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        ($_.ProcessId -ne $PID) -and (
            ($_.CommandLine -and $_.CommandLine.ToLowerInvariant().Contains($NormInstall)) -or
            ($_.ExecutablePath -and $_.ExecutablePath.ToLowerInvariant().StartsWith($NormInstall))
        )
    }
    foreach ($p in $Procs) {
        Write-Step "Stopping agent process PID $($p.ProcessId) ($($p.Name))..."
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 500
} catch {
    Write-Warning "Could not enumerate running processes: $($_.Exception.Message)"
}

# 2. Remove Scheduled Task ONLY if owned by THIS $ResolvedInstallDir
try {
    $ExistingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($ExistingTask) {
        if (Test-TaskBelongsToInstallDir $ExistingTask $ResolvedInstallDir) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-Step "Removed Scheduled Task '$TaskName'."
        } else {
            Write-Step "Skipped Scheduled Task '$TaskName' (owned by a different installation directory)."
        }
    }
} catch {
    Write-Warning "Could not inspect/remove Scheduled Task '$TaskName': $($_.Exception.Message)"
}

# 3. Remove fallback Startup folder launcher ONLY if owned by THIS $ResolvedInstallDir
$StartupDir = [Environment]::GetFolderPath("Startup")
if (-not [string]::IsNullOrWhiteSpace($StartupDir)) {
    $StartupCmd = Join-Path $StartupDir $StartupFileName
    if (Test-Path $StartupCmd) {
        $cmdText = Get-Content -Path $StartupCmd -Raw -ErrorAction SilentlyContinue
        if ($cmdText -and $cmdText.ToLowerInvariant().Contains($ResolvedInstallDir.ToLowerInvariant())) {
            Remove-Item -Path $StartupCmd -Force
            Write-Step "Removed Startup folder launcher '$StartupFileName'."
        } else {
            Write-Step "Skipped Startup launcher '$StartupFileName' (owned by a different installation directory)."
        }
    }
}

# 4. Remove installed agent directory (step out first if CWD is inside it)
if (Test-Path $ResolvedInstallDir) {
    $curDir = Get-NormalizedPath (Get-Location).Path
    if ($curDir.StartsWith($ResolvedInstallDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        Set-Location $env:TEMP
    }
    Remove-Item -Path $ResolvedInstallDir -Recurse -Force
    Write-Step "Removed agent installation directory: $ResolvedInstallDir"
} else {
    Write-Step "Agent installation directory already absent: $ResolvedInstallDir"
}

# 5. Handle local data vault & device credentials
if ($PurgeData) {
    if (Test-Path $ResolvedDataDir) {
        Remove-Item -Path $ResolvedDataDir -Recurse -Force
        Write-Step "Purged local telemetry vault, identity, and device credentials: $ResolvedDataDir"
    }
    $ParentRoot = Split-Path -Parent $ResolvedInstallDir
    if ((Test-Path $ParentRoot) -and ((Get-ChildItem -Path $ParentRoot -Force | Measure-Object).Count -eq 0)) {
        Remove-Item -Path $ParentRoot -Force -ErrorAction SilentlyContinue
    }
} else {
    Write-Host "Local telemetry vault and credentials were preserved at: $ResolvedDataDir" -ForegroundColor Yellow
    Write-Host "Re-run with -PurgeData to delete local SQLite history and device credentials." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Digital Black Box Windows Agent uninstalled cleanly." -ForegroundColor Green
Write-Host "Reminder: Revoke the device in your Cloud Console if this endpoint is being decommissioned."
