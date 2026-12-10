<#
.SYNOPSIS
    Digital Black Box — Windows Monitoring Agent Installer (v2.1.1)
.DESCRIPTION
    Installs the standalone Digital Black Box telemetry agent into user-scoped
    %LOCALAPPDATA%\DigitalBlackBox\Agent (or a custom -InstallDir) without
    requiring administrator privileges.

    Security & Isolation Guarantees:
    - Enforces explicit informed monitoring consent before installing.
    - Cloud pairing and automatic Windows logon startup stay DISABLED unless
      explicitly requested via -PairingCode/-SupabaseUrl or -EnableStartup.
    - Custom installation directories use isolated, install-path-derived
      Scheduled Task and Startup shortcut names (`DigitalBlackBoxAgent-<hash>`)
      and verify target-path ownership before writing, so a custom installation
      never overwrites or alters another installation's startup entries.
    - Stores device credentials with user-only Windows NTFS ACLs and never
      embeds private credentials in distributable files.
#>

[CmdletBinding()]
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\DigitalBlackBox\Agent",
    [string]$DataDir = "$env:LOCALAPPDATA\DigitalBlackBox\Data",
    [string]$SupabaseUrl = "",
    [string]$PublishableKey = "",
    [string]$PairingCode = "",
    [string]$DeviceLabel = "Workstation",
    [string]$PythonExe = "",
    [switch]$AcceptConsent,
    [switch]$EnableStartup,
    [switch]$StartNow,
    [switch]$SkipVenv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$AgentBundleVersion = "2.1.1"

function Write-Step([string]$msg) {
    Write-Host "[BLACK BOX INSTALLER] $msg" -ForegroundColor Cyan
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
            is_default_dir = $true
            install_id     = "default"
            task_name      = "DigitalBlackBoxAgent"
            startup_file   = "DigitalBlackBoxAgent.cmd"
        }
    }
    return [ordered]@{
        is_default_dir = $false
        install_id     = $hashHex
        task_name      = "DigitalBlackBoxAgent-$hashHex"
        startup_file   = "DigitalBlackBoxAgent-$hashHex.cmd"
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

function Request-ExplicitConsent {
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Yellow
    Write-Host " DIGITAL BLACK BOX v$AgentBundleVersion // EXPLICIT MONITORING CONSENT" -ForegroundColor Yellow
    Write-Host "==================================================================" -ForegroundColor Yellow
    Write-Host "This monitoring agent is designed ONLY for devices you own or are"
    Write-Host "explicitly authorized to monitor."
    Write-Host ""
    Write-Host "COLLECTED (non-sensitive system reliability telemetry):" -ForegroundColor Green
    Write-Host "  + CPU, RAM, and primary disk utilization percentages"
    Write-Host "  + Network byte deltas and derived throughput (KB/s)"
    Write-Host "  + Top periodic process summaries (PID, name, CPU%, RAM%, status)"
    Write-Host "  + SHA-256 hashed hostname, OS platform, CPU count, boot time"
    Write-Host ""
    Write-Host "STRICTLY NEVER COLLECTED:" -ForegroundColor Red
    Write-Host "  - No passwords, API keys, credentials, or environment secrets"
    Write-Host "  - No keystrokes, clipboard contents, screenshots, or webcam/mic"
    Write-Host "  - No command-line arguments, files, or personal browsing data"
    Write-Host ""
    Write-Host "Cloud upload & logon startup remain DISABLED unless explicitly requested."
    Write-Host "==================================================================" -ForegroundColor Yellow

    if ($AcceptConsent) {
        Write-Step "Explicit consent acknowledged via -AcceptConsent parameter."
        return $true
    }

    $answer = Read-Host "Type 'I AGREE' to confirm you are authorized to monitor this device and accept"
    if ($answer.Trim().ToUpperInvariant() -ne "I AGREE") {
        Write-Host "Monitoring consent was declined. Installation cancelled with no changes." -ForegroundColor Red
        return $false
    }
    return $true
}

if (-not (Request-ExplicitConsent)) {
    exit 1
}

$ResolvedInstallDir = Get-NormalizedPath $InstallDir
$ResolvedDataDir = Get-NormalizedPath $DataDir
$Scope = Get-InstallScopeMetadata $ResolvedInstallDir

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AgentSrcRoot = Join-Path $ScriptDir "agent_src"
if (-not (Test-Path (Join-Path $AgentSrcRoot "agent\runner.py"))) {
    # Support running directly from repository installer/windows/ folder
    $RepoRoot = Split-Path -Parent (Split-Path -Parent $ScriptDir)
    if (Test-Path (Join-Path $RepoRoot "agent\runner.py")) {
        $AgentSrcRoot = $RepoRoot
    } else {
        throw "Could not locate agent source directory (`agent_src\agent\runner.py`). Extract the full installer archive first."
    }
}

Write-Step "Preparing isolated user-scoped directories..."
New-Item -ItemType Directory -Path $ResolvedInstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $ResolvedDataDir -Force | Out-Null

# Lock data directory permissions to current user account
try {
    & icacls $ResolvedDataDir /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)(F)" | Out-Null
} catch {
    Write-Warning "Unable to tighten NTFS ACLs on $ResolvedDataDir; continuing with user profile defaults."
}

# Persist explicit consent audit record (contains zero secrets)
$ConsentPath = Join-Path $ResolvedDataDir "monitoring_consent.json"
$ConsentRecord = [ordered]@{
    consent_accepted  = $true
    consent_version   = "5.0"
    agent_version     = $AgentBundleVersion
    accepted_at_utc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    install_dir       = $ResolvedInstallDir
    cloud_sync_opt_in = [bool]($PairingCode -and $SupabaseUrl)
}
$ConsentRecord | ConvertTo-Json -Depth 4 | Set-Content -Path $ConsentPath -Encoding UTF8

# Copy ONLY clean allowlisted standalone agent files (never server modules, .env, *.db, or credentials)
Write-Step "Installing clean standalone agent v$AgentBundleVersion to $ResolvedInstallDir..."
$AllowFiles = @(
    "database.py",
    "agent\__init__.py",
    "agent\__main__.py",
    "agent\aggregator.py",
    "agent\buffer.py",
    "agent\collector.py",
    "agent\config.py",
    "agent\credentials.py",
    "agent\detector.py",
    "agent\identity.py",
    "agent\instance_lock.py",
    "agent\runner.py",
    "agent\sync_buffer.py",
    "agent\sync_worker.py",
    "cloud\__init__.py",
    "cloud\config.py",
    "cloud\supabase_client.py"
)

foreach ($rel in $AllowFiles) {
    $src = Join-Path $AgentSrcRoot $rel
    if (-not (Test-Path $src)) {
        throw "Required agent module missing from package: $rel"
    }
    $dst = Join-Path $ResolvedInstallDir $rel
    $dstDir = Split-Path -Parent $dst
    if (-not (Test-Path $dstDir)) {
        New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    }
    Copy-Item -Path $src -Destination $dst -Force
}

$LauncherSrc = Join-Path $AgentSrcRoot "agent_launcher.py"
if (-not (Test-Path $LauncherSrc)) {
    $LauncherSrc = Join-Path $ScriptDir "agent_launcher.py"
}
if (Test-Path $LauncherSrc) {
    Copy-Item -Path $LauncherSrc -Destination (Join-Path $ResolvedInstallDir "agent_launcher.py") -Force
}

# Copy installer & uninstaller into InstallDir for clean maintenance and removal
$SelfPath = $MyInvocation.MyCommand.Path
$DstInstallScript = Join-Path $ResolvedInstallDir "install_agent.ps1"
if ((Get-NormalizedPath $SelfPath) -ine $DstInstallScript) {
    Copy-Item -Path $SelfPath -Destination $DstInstallScript -Force
}
$UninstallSrc = Join-Path $ScriptDir "uninstall_agent.ps1"
$DstUninstallScript = Join-Path $ResolvedInstallDir "uninstall_agent.ps1"
if (Test-Path $UninstallSrc) {
    if ((Get-NormalizedPath $UninstallSrc) -ine $DstUninstallScript) {
        Copy-Item -Path $UninstallSrc -Destination $DstUninstallScript -Force
    }
}

# Detect standalone packaged EXE or set up isolated Python virtual environment
$PackagedExe = Join-Path $ScriptDir "DigitalBlackBoxAgent.exe"
$InstalledExe = Join-Path $ResolvedInstallDir "DigitalBlackBoxAgent.exe"
$UseExe = $false
$ResolvedPython = ""

if (Test-Path $PackagedExe) {
    Copy-Item -Path $PackagedExe -Destination $InstalledExe -Force
    $UseExe = $true
    Write-Step "Installed standalone DigitalBlackBoxAgent.exe."
} elseif (Test-Path $InstalledExe) {
    $UseExe = $true
} elseif (-not $SkipVenv) {
    if ($PythonExe) {
        $ResolvedPython = $PythonExe
    } else {
        $PythonCmd = Get-Command python -ErrorAction SilentlyContinue
        if (-not $PythonCmd) {
            throw "Python 3.10+ was not found on PATH. Install Python 3.10+ or place DigitalBlackBoxAgent.exe beside install_agent.ps1."
        }
        $ResolvedPython = $PythonCmd.Source
    }
    $VenvDir = Join-Path $ResolvedInstallDir ".venv"
    $VenvPython = Join-Path $VenvDir "Scripts\python.exe"
    if (-not (Test-Path $VenvPython)) {
        Write-Step "Creating isolated Python virtual environment..."
        & $ResolvedPython -m venv $VenvDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to create Python virtual environment." }
    }
    Write-Step "Installing minimal agent dependencies (psutil, python-dotenv)..."
    & $VenvPython -m pip install --quiet --upgrade pip | Out-Null
    & $VenvPython -m pip install --quiet "psutil>=5.9.0" "python-dotenv>=1.0.0"
    if ($LASTEXITCODE -ne 0) { throw "Failed to install agent dependencies." }
} elseif ($PythonExe) {
    $ResolvedPython = $PythonExe
}

# Write clean runtime launcher (never embeds secrets or pairing codes; supports passthrough CLI flags)
$DbFile = Join-Path $ResolvedDataDir "blackbox.db"
$IdentityFile = Join-Path $ResolvedDataDir "device_identity.json"
$CredFile = Join-Path $ResolvedDataDir "device_credentials.json"
$RunScriptPath = Join-Path $ResolvedInstallDir "run_agent.ps1"

$FallbackPythonExpr = if ($ResolvedPython) { "`"$ResolvedPython`"" } else { '"python"' }
$RunScriptBody = @"
param(
    [Parameter(ValueFromRemainingArguments = `$true)]
    [string[]]`$AgentArgs = @()
)

Set-StrictMode -Version Latest
`$ErrorActionPreference = "Stop"

`$InstallDir = "$ResolvedInstallDir"
`$DataDir = "$ResolvedDataDir"
`$ScopedEnv = [ordered]@{
    "BLACKBOX_DB_PATH"                = "$DbFile"
    "BLACKBOX_IDENTITY_FILE"          = "$IdentityFile"
    "BLACKBOX_DEVICE_CREDENTIAL_FILE" = "$CredFile"
    "BLACKBOX_SAMPLING_INTERVAL"      = "1.0"
    "BLACKBOX_BUFFER_WINDOW_SECONDS"  = "300"
    "BLACKBOX_CLOUD_SYNC_ENABLED"     = if (Test-Path "$CredFile") { "1" } else { "0" }
    "PYTHONPATH"                      = `$InstallDir
}

# Snapshot caller environment & working directory so isolated runs NEVER leak
# DB, credential, or PYTHONPATH overrides into the calling PowerShell session.
`$SavedEnv = @{}
foreach (`$k in `$ScopedEnv.Keys) {
    `$SavedEnv[`$k] = [System.Environment]::GetEnvironmentVariable(`$k, "Process")
}

Push-Location `$InstallDir
`$ExitCode = 0
try {
    foreach (`$k in `$ScopedEnv.Keys) {
        [System.Environment]::SetEnvironmentVariable(`$k, `$ScopedEnv[`$k], "Process")
    }

    `$ExePath = Join-Path `$InstallDir "DigitalBlackBoxAgent.exe"
    `$VenvPy = Join-Path `$InstallDir ".venv\Scripts\python.exe"
    `$FallbackPy = $FallbackPythonExpr

    if (Test-Path `$ExePath) {
        if (`$AgentArgs -and `$AgentArgs.Count -gt 0) {
            & `$ExePath run @AgentArgs
        } else {
            & `$ExePath run
        }
    } elseif (Test-Path `$VenvPy) {
        if (`$AgentArgs -and `$AgentArgs.Count -gt 0) {
            & `$VenvPy -m agent @AgentArgs
        } else {
            & `$VenvPy -m agent
        }
    } else {
        if (`$AgentArgs -and `$AgentArgs.Count -gt 0) {
            & `$FallbackPy -m agent @AgentArgs
        } else {
            & `$FallbackPy -m agent
        }
    }
    `$ExitCode = `$LASTEXITCODE
} finally {
    foreach (`$k in `$SavedEnv.Keys) {
        [System.Environment]::SetEnvironmentVariable(`$k, `$SavedEnv[`$k], "Process")
    }
    Pop-Location
}
exit `$ExitCode
"@
Set-Content -Path $RunScriptPath -Value $RunScriptBody -Encoding UTF8

# Optional one-shot pairing using the user's short-lived single-use pairing code
$PairedNow = $false
if ($PairingCode -and $SupabaseUrl) {
    Write-Step "Exchanging single-use pairing code with Supabase Edge Function..."
    $PairArgs = @(
        "pair",
        "--code", $PairingCode,
        "--supabase-url", $SupabaseUrl,
        "--label", $DeviceLabel,
        "--db-path", $DbFile,
        "--identity-file", $IdentityFile,
        "--credential-file", $CredFile
    )
    if ($PublishableKey) {
        $PairArgs += @("--publishable-key", $PublishableKey)
    }

    Push-Location $ResolvedInstallDir
    try {
        if ($UseExe) {
            & $InstalledExe @PairArgs
        } elseif (-not $SkipVenv -and (Test-Path (Join-Path $ResolvedInstallDir ".venv\Scripts\python.exe"))) {
            & (Join-Path $ResolvedInstallDir ".venv\Scripts\python.exe") -m agent @PairArgs
        } elseif ($ResolvedPython) {
            & $ResolvedPython -m agent @PairArgs
        } else {
            & python -m agent @PairArgs
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Device pairing failed. Confirm the pairing code has not expired or been used."
        }
        $PairedNow = $true
    } finally {
        Pop-Location
    }

    if (Test-Path $CredFile) {
        try {
            & icacls $CredFile /inheritance:r /grant:r "${env:USERNAME}:(R,W)" | Out-Null
            Write-Step "Secured device credential file permissions (current user only)."
        } catch {
            Write-Warning "Could not update ACLs on $CredFile."
        }
    }
} elseif ($PairingCode -or $SupabaseUrl) {
    Write-Warning "Both -PairingCode and -SupabaseUrl are required for cloud pairing. Skipping pairing (cloud sync remains DISABLED)."
}

# Optional Windows user-logon startup registration (isolated per installation directory)
$StartupMechanism = "none"
$StartupRegistered = $false
$TaskName = $Scope.task_name
$StartupFileName = $Scope.startup_file

if ($EnableStartup) {
    Write-Step "Registering isolated user-scoped logon startup ('$TaskName')..."
    $PsArgs = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$RunScriptPath`""
    try {
        $ExistingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($ExistingTask -and -not (Test-TaskBelongsToInstallDir $ExistingTask $ResolvedInstallDir)) {
            throw "Refusing to overwrite existing Scheduled Task '$TaskName' owned by a different installation directory."
        }
        $Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $PsArgs
        $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Description "Digital Black Box Standalone System Telemetry Agent ($ResolvedInstallDir)" -Force | Out-Null
        $StartupMechanism = "scheduled_task"
        $StartupRegistered = $true
        Write-Step "Scheduled Task '$TaskName' registered for logon startup."
    } catch {
        # Fallback to isolated current-user Startup folder batch wrapper
        $StartupDir = [Environment]::GetFolderPath("Startup")
        if ([string]::IsNullOrWhiteSpace($StartupDir)) {
            throw "Unable to resolve Startup folder path for fallback logon registration."
        }
        $CmdPath = Join-Path $StartupDir $StartupFileName
        if (Test-Path $CmdPath) {
            $existingCmd = Get-Content -Path $CmdPath -Raw -ErrorAction SilentlyContinue
            if ($existingCmd -and -not $existingCmd.ToLowerInvariant().Contains($ResolvedInstallDir.ToLowerInvariant())) {
                throw "Refusing to overwrite existing Startup launcher '$CmdPath' owned by a different installation directory."
            }
        }
        Set-Content -Path $CmdPath -Value "@echo off`r`nrem DigitalBlackBoxAgent install=$ResolvedInstallDir`r`nstart `"`" /min powershell.exe $PsArgs" -Encoding ASCII
        $StartupMechanism = "startup_cmd"
        $StartupRegistered = $true
        Write-Step "Registered isolated Startup folder launcher at $CmdPath."
    }
}

# Persist installation ownership manifest (used by uninstall_agent.ps1 for safe isolation)
$ManifestPath = Join-Path $ResolvedInstallDir "install_manifest.json"
$Manifest = [ordered]@{
    agent_version      = $AgentBundleVersion
    install_id         = $Scope.install_id
    is_default_dir     = $Scope.is_default_dir
    install_dir        = $ResolvedInstallDir
    data_dir           = $ResolvedDataDir
    task_name          = $TaskName
    startup_file       = $StartupFileName
    startup_registered = $StartupRegistered
    startup_mechanism  = $StartupMechanism
    cloud_paired       = $PairedNow
    installed_at_utc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}
$Manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $ManifestPath -Encoding UTF8

if ($StartNow) {
    Write-Step "Starting Digital Black Box Agent in the background..."
    Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$RunScriptPath`"" -WindowStyle Hidden
}

Write-Host ""
Write-Host "Installation complete (Digital Black Box Agent v$AgentBundleVersion)." -ForegroundColor Green
Write-Host "  Agent Dir      : $ResolvedInstallDir"
Write-Host "  Data Vault     : $ResolvedDataDir"
Write-Host "  Startup Task   : $(if ($StartupRegistered) { "$TaskName ($StartupMechanism)" } else { 'DISABLED (pass -EnableStartup to register)' })"
Write-Host "  Cloud Pairing  : $(if ($PairedNow -or (Test-Path $CredFile)) { 'PAIRED' } else { 'DISABLED (local-only until paired)' })"
Write-Host "  Run Once Test  : powershell -ExecutionPolicy Bypass -File `"$RunScriptPath`" --once"
Write-Host "  Start Agent    : powershell -ExecutionPolicy Bypass -File `"$RunScriptPath`""
Write-Host "  Uninstall      : powershell -ExecutionPolicy Bypass -File `"$DstUninstallScript`""
