<# : BitLocker-C-Audit Standalone All-in-One Launcher
@echo off
setlocal
title BitLocker C: Audit Utility (Standalone)

:: Set console code page to UTF-8
chcp 65001 >nul

:: Check for Administrator privileges
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo.
    echo ========================================================
    echo  Requesting Administrator Privileges...
    echo ========================================================
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd.exe -ArgumentList '/c \"\"%~dpnx0\"\" %*' -Verb RunAs"
    exit /b
)

:: Elevated session starts here
cd /d "%~dp0"

echo ========================================================
echo  Starting BitLocker C: Audit ^& Completion Utility (Standalone)
echo  Directory: %~dp0
echo ========================================================
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $Script:PSScriptRoot = '%~dp0'.TrimEnd('\'); & ([scriptblock]::Create([System.IO.File]::ReadAllText('%~f0', [System.Text.Encoding]::UTF8))) %*"

echo.
echo ========================================================
echo  Process completed. Press any key to exit this window.
echo ========================================================
pause >nul
exit /b %errorLevel%
#>
<#
.SYNOPSIS
    Portable BitLocker C: Audit and Completion Script.
.DESCRIPTION
    Field utility designed to run from a USB Flash Drive on Windows customer machines.
    Audits and ensures that volume C: has a Recovery Password protector and achieves
    100% Fully Encrypted status with Protection On. Outputs a comprehensive TXT evidence log.
    
    Hard Safety Scope: Volume C: ONLY. Never modifies any other volume or drive.
    Source of Truth: Live Windows manage-bde output.
.PARAMETER OutputPath
    Optional explicit path to the output TXT evidence file.
    If supplied:
      - Uses path directly (validates path, blocks UNC/network drives).
      - If file exists: appends new audit evidence.
      - If file does not exist: creates new evidence file.
    If omitted:
      - Searches script directory for *<COMPUTERNAME>*.txt.
      - Exactly 1 matching file: appends to that exact file (never renames).
      - 0 matching files: creates <SITE>_<COMPUTERNAME>_ไม่ครบ.txt.
      - >1 matching files: stops execution with error requiring -OutputPath.

    "ไม่มี" is internal state only and MUST NEVER appear in a filename.
    The script NEVER renames an existing evidence file.
.PARAMETER Site
    Optional site code for new evidence file naming (default: "25S-XXX").
    If omitted or whitespace, defaults to "25S-XXX".
.PARAMETER PollIntervalSeconds
    Interval in seconds between status checks during encryption (default: 15).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [string]$Site = "25S-XXX",

    [Parameter(Mandatory = $false)]
    [int]$PollIntervalSeconds = 15
)

# ----------------------------------------------------------------------
# 1. HARDCODED CONFIGURATION & SAFETY SCOPE (C: ONLY)
# ----------------------------------------------------------------------
Set-Variable -Name TARGET_DRIVE -Value "C:" -Option ReadOnly -Scope Script
$Script:ActionLog = [System.Collections.Generic.List[string]]::new()
$Script:CommandTranscript = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:IsCancelled = $false

# Thai status label constants defined via explicit Unicode code points to guarantee
# 100% encoding independence on any Windows code page (Thai CP874, English CP1252, etc.)
$Script:STATUS_INCOMPLETE_TH = (-join [char[]]@(0x0E44, 0x0E21, 0x0E48, 0x0E04, 0x0E23, 0x0E1A)) # "ไม่ครบ"
$Script:STATUS_COMPLETE_TH   = (-join [char[]]@(0x0E04, 0x0E23, 0x0E1A))                         # "ครบ"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$OutputEncoding = [System.Text.Encoding]::UTF8

function Add-ActionLogEntry {
    param([string]$Message)
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Message"
    $Script:ActionLog.Add($entry)
    Write-Host $entry -ForegroundColor Cyan
}

# ----------------------------------------------------------------------
# 2. PRIVILEGE CHECK
# ----------------------------------------------------------------------
function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ----------------------------------------------------------------------
# 3. OUTPUT TXT RESOLUTION & VALIDATION
# ----------------------------------------------------------------------
function Resolve-OutputTxtPath {
    param(
        [string]$SpecifiedPath,
        [string]$ScriptDirectory,
        [string]$ComputerName = $env:COMPUTERNAME,
        [string]$Site = "25S-XXX"
    )

    if (-not [string]::IsNullOrWhiteSpace($SpecifiedPath)) {
        # SECURITY HARDENING: Explicitly block Network / UNC output paths (e.g. \\server\share\...)
        if ($SpecifiedPath -match '^[\\/]{2}') {
            throw "SECURITY ERROR: Network/UNC output paths are strictly prohibited: '$SpecifiedPath'."
        }

        # SECURITY HARDENING: Explicitly block mapped network drives (e.g. Z:\...)
        if ($SpecifiedPath -match '^([A-Za-z]):') {
            $specifiedDriveLetter = $Matches[1]
            try {
                $drive = [System.IO.DriveInfo]::new($specifiedDriveLetter)
                if ($drive.DriveType -eq [System.IO.DriveType]::Network) {
                    throw "SECURITY ERROR: Output drive '$specifiedDriveLetter`:' is a network drive. Network output is strictly prohibited."
                }
            }
            catch [System.IO.DriveNotFoundException] {
                throw "Specified output drive '$specifiedDriveLetter`:' does not exist."
            }
        }

        # Validate that the parent directory exists
        $parentDir = [System.IO.Path]::GetDirectoryName($SpecifiedPath)
        if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -Path $parentDir)) {
            throw "Specified output directory does not exist: '$parentDir'"
        }
        
        # Test write capability
        try {
            $testStream = [System.IO.File]::Open($SpecifiedPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
            $testStream.Close()
            $testStream.Dispose()
        }
        catch {
            throw "Cannot write to specified OutputPath '$SpecifiedPath': $($_.Exception.Message)"
        }
        return [System.IO.Path]::GetFullPath($SpecifiedPath)
    }

    # If OutputPath is omitted, inspect $ScriptDirectory for files matching *$ComputerName*.txt
    if ([string]::IsNullOrWhiteSpace($ScriptDirectory)) {
        $ScriptDirectory = (Get-Location).Path
    }

    # SECURITY HARDENING: Explicitly block running from or outputting default to Network / UNC path
    if ($ScriptDirectory -match '^[\\/]{2}') {
        throw "SECURITY ERROR: Script directory is a network/UNC path ('$ScriptDirectory'). Network execution is prohibited."
    }
    if ($ScriptDirectory -match '^([A-Za-z]):') {
        $scriptDriveLetter = $Matches[1]
        try {
            $scriptDrive = [System.IO.DriveInfo]::new($scriptDriveLetter)
            if ($scriptDrive.DriveType -eq [System.IO.DriveType]::Network) {
                throw "SECURITY ERROR: Script directory drive '$scriptDriveLetter`:' is a network drive. Network output is prohibited."
            }
        }
        catch [System.IO.DriveNotFoundException] {
            # Handled gracefully if mock path in test environment
        }
    }

    # Normalize Site (default: 25S-XXX if omitted, whitespace, or empty)
    $effectiveSite = if ([string]::IsNullOrWhiteSpace($Site)) { "25S-XXX" } else { $Site.Trim() }

    # Search specifically for TXT files matching this machine's ComputerName
    # Escape wildcard characters to prevent pattern broadening
    $safeCompFilter = "*$([System.Management.Automation.WildcardPattern]::Escape($ComputerName))*.txt"
    $matchingFiles = @(Get-ChildItem -Path $ScriptDirectory -Filter $safeCompFilter -File -ErrorAction SilentlyContinue)

    if ($matchingFiles.Count -eq 1) {
        # Exactly 1 matching file for this computer -> use existing file without renaming
        return $matchingFiles[0].FullName
    }
    elseif ($matchingFiles.Count -eq 0) {
        # No existing file found for this computer (Internal state: "ไม่มี")
        # Target filename uses Operator Review Label: <SITE>_<COMPUTERNAME>_ไม่ครบ.txt
        $defaultFileName = "${effectiveSite}_${ComputerName}_$($Script:STATUS_INCOMPLETE_TH).txt"
        $resolved = Join-Path -Path $ScriptDirectory -ChildPath $defaultFileName
        return $resolved
    }
    else {
        # Multiple TXT files found matching this computer name -> STOP. Do NOT guess.
        $foundNames = ($matchingFiles | Select-Object -ExpandProperty Name) -join ", "
        throw "ERROR: Multiple TXT files matching computer name '${ComputerName}' found in directory ($foundNames). Please specify -OutputPath to indicate the intended evidence file."
    }
}

# ----------------------------------------------------------------------
# 4. COMMAND RUNNER (C: ONLY ENFORCEMENT & TRUSTED BINARY PATH)
# ----------------------------------------------------------------------
function Invoke-ManageBdeSafe {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [Parameter(Mandatory = $false)]
        [switch]$IsPolling = $false
    )

    # Absolute hard check: Arguments must explicitly reference C: and no other drive
    $joinedArgs = $Arguments -join " "
    if ($joinedArgs -notmatch "(?i)\bC:(?!\w)") {
        throw "SECURITY VIOLATION: Command does not target volume C:. Execution blocked."
    }
    if ($joinedArgs -match "(?i)\b[D-Z]:(?!\w)") {
        throw "SECURITY VIOLATION: Attempted access to non-C: volume '$joinedArgs'. Execution blocked."
    }

    # ------------------------------------------------------------------
    # SECURITY HARDENING: Explicit Full Path Execution (%SystemRoot%\System32\manage-bde.exe)
    # Prevents binary hijacking / search order exploitation from USB or working directory.
    # ------------------------------------------------------------------
    $systemRoot = if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) { $env:SystemRoot } else { "C:\Windows" }
    $manageBdePath = Join-Path -Path $systemRoot -ChildPath "System32\manage-bde.exe"

    if (-not (Test-Path -LiteralPath $manageBdePath -PathType Leaf)) {
        throw "SECURITY ERROR: Trusted manage-bde.exe not found at '$manageBdePath'."
    }

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $manageBdePath
    $psi.Arguments = $joinedArgs
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $process = [System.Diagnostics.Process]::Start($psi)
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $process.WaitForExit()

    # Append authentic process execution record (separate stdout and stderr)
    if ($null -ne $Script:CommandTranscript) {
        $transcriptRecord = [PSCustomObject]@{
            CommandLine = "manage-bde $joinedArgs"
            Executable  = $manageBdePath
            Arguments   = $Arguments
            Stdout      = $stdout
            Stderr      = $stderr
            ExitCode    = $process.ExitCode
            Timestamp   = (Get-Date)
            IsPolling   = $IsPolling.IsPresent
        }
        $Script:CommandTranscript.Add($transcriptRecord)
    }

    return [PSCustomObject]@{
        ExitCode = $process.ExitCode
        Output   = $stdout
        Error    = $stderr
        Combined = "$stdout`n$stderr".Trim()
    }
}

# ----------------------------------------------------------------------
# 5. BITLOCKER STATUS & PROTECTOR PARSERS
# ----------------------------------------------------------------------
function Parse-BitLockerStatus {
    param([string]$RawText)

    if ([string]::IsNullOrWhiteSpace($RawText)) {
        return $null
    }

    # Verify target volume in output
    if ($RawText -notmatch "(?i)Volume\s+C:") {
        return $null
    }

    $status = [PSCustomObject]@{
        DriveLetter        = "C:"
        Size               = "Unknown"
        BitLockerVersion   = "Unknown"
        ConversionStatus   = "Unknown"
        PercentageEncrypted = 0.0
        EncryptionMethod   = "Unknown"
        ProtectionStatus   = "Unknown"
        LockStatus         = "Unknown"
        KeyProtectorsSummary = @()
        RawOutput          = $RawText
    }

    if ($RawText -match "(?im)^\s*Size:\s*(.+)$") {
        $status.Size = $Matches[1].Trim()
    }
    if ($RawText -match "(?im)^\s*BitLocker Version:\s*(.+)$") {
        $status.BitLockerVersion = $Matches[1].Trim()
    }
    if ($RawText -match "(?im)^\s*Conversion Status:\s*(.+)$") {
        $status.ConversionStatus = $Matches[1].Trim()
    }
    if ($RawText -match "(?im)^\s*Percentage Encrypted:\s*([0-9.]+)%") {
        $status.PercentageEncrypted = [double]$Matches[1]
    }
    if ($RawText -match "(?im)^\s*Encryption Method:\s*(.+)$") {
        $status.EncryptionMethod = $Matches[1].Trim()
    }
    if ($RawText -match "(?im)^\s*Protection Status:\s*(.+)$") {
        $status.ProtectionStatus = $Matches[1].Trim()
    }
    if ($RawText -match "(?im)^\s*Lock Status:\s*(.+)$") {
        $status.LockStatus = $Matches[1].Trim()
    }

    return $status
}

function Parse-BitLockerProtectors {
    param([string]$RawText)

    $protectors = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ([string]::IsNullOrWhiteSpace($RawText)) {
        return $protectors
    }

    # Match Numerical Password sections
    # Pattern looks for "Numerical Password:" followed by ID: {GUID} and Password: 48-digit string
    $pattern = '(?ims)Numerical Password:\s+ID:\s*(\{[0-9a-fA-F-]+\})\s+Password:\s+([0-9\s-]+)'
    $regexMatches = [regex]::Matches($RawText, $pattern)

    foreach ($m in $regexMatches) {
        $id = $m.Groups[1].Value.Trim()
        $pwdRaw = $m.Groups[2].Value.Trim()
        
        # Clean whitespace/newlines from password to standardize 6-digit x 8 groups
        $cleanPwd = ($pwdRaw -split '\s+' -join '').Trim()
        
        # Validate 48 digits (8 blocks of 6 digits separated by hyphens)
        if ($cleanPwd -match '^[0-9]{6}(-[0-9]{6}){7}$') {
            $protectors.Add([PSCustomObject]@{
                ID       = $id
                Password = $cleanPwd
            })
        }
    }

    return ,@($protectors)
}

function Get-SanitizedManageBdeError {
    param(
        [string]$RawOutput,
        [int]$ExitCode,
        [string]$Operation
    )

    # 1. Classify known safe error categories
    $safeCategory = "General Execution Error"
    if ($RawOutput -match "(?i)access was denied|administrative rights") {
        $safeCategory = "Access Denied (Admin Rights Required)"
    }
    elseif ($RawOutput -match "(?i)group policy") {
        $safeCategory = "Group Policy Conflict"
    }
    elseif ($RawOutput -match "(?i)TPM|Trusted Platform Module") {
        $safeCategory = "TPM Configuration Error"
    }
    elseif ($RawOutput -match "(?i)parameter is incorrect") {
        $safeCategory = "Invalid Parameter"
    }
    elseif ($RawOutput -match "(?i)volume is already encrypted") {
        $safeCategory = "Volume Already Encrypted"
    }
    elseif ($RawOutput -match "(?i)data error|I/O device error") {
        $safeCategory = "Disk I/O Error"
    }

    # 2. Aggressively redact any 48-digit numerical keys and GUIDs
    $redacted = $RawOutput -replace '[0-9]{6}(-[0-9]{6}){7}', '[REDACTED-KEY]'
    $redacted = $redacted -replace '\{[0-9a-fA-F-]{36}\}', '[REDACTED-ID]'

    # 3. Extract only single-line error detail if available, avoiding multi-line dumps
    $detail = ""
    if ($redacted -match "(?im)^\s*ERROR:\s*(.+)$") {
        $detail = " - Detail: $($Matches[1].Trim())"
    }

    return "$Operation failed (ExitCode: $ExitCode, Category: $safeCategory$detail)"
}

# ----------------------------------------------------------------------
# 6. EVIDENCE WRITER
# ----------------------------------------------------------------------
function Write-AuditEvidenceFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$InitialStatus,

        [Parameter(Mandatory = $true)]
        [array]$Protectors,

        [Parameter(Mandatory = $true)]
        [System.Collections.Generic.List[string]]$ActionLog,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$FinalStatus,

        [Parameter(Mandatory = $true)]
        [string]$FinalResult,

        [string]$Note = ""
    )

    $isExistingFile = Test-Path -LiteralPath $FilePath

    $sb = [System.Text.StringBuilder]::new()

    if ($isExistingFile) {
        # --------------------------------------------------------------
        # APPEND MODE: Add run divider and append new run transcript
        # --------------------------------------------------------------
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("============================================================")
        [void]$sb.AppendLine("NEW AUDIT RUN")
        [void]$sb.AppendLine("============================================================")
        [void]$sb.AppendLine("Timestamp: $((Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))")
        [void]$sb.AppendLine("")
    }
    else {
        # --------------------------------------------------------------
        # NEW FILE MODE: Full initial evidence header
        # --------------------------------------------------------------
        [void]$sb.AppendLine("========================================")
        [void]$sb.AppendLine("BitLocker C: Audit Evidence")
        [void]$sb.AppendLine("========================================")
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("Target Drive: C:")
        [void]$sb.AppendLine("Computer Name: $env:COMPUTERNAME")
        [void]$sb.AppendLine("Timestamp: $((Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))")
        [void]$sb.AppendLine("")
    }

    [void]$sb.AppendLine("[COMMAND TRANSCRIPT]")
    [void]$sb.AppendLine("----------------------------------------")

    # CMD-Style Presentation Banner (derived dynamically from environment)
    $osVer = [System.Environment]::OSVersion.Version
    [void]$sb.AppendLine("Microsoft Windows [Version $osVer]")
    [void]$sb.AppendLine("(c) Microsoft Corporation. All rights reserved.")
    [void]$sb.AppendLine("")

    # CMD-Style Prompt Prefix (derived dynamically with NO space after '>')
    $currentDir = (Get-Location).Path
    $promptPrefix = "$currentDir>"

    if ($null -ne $Script:CommandTranscript -and $Script:CommandTranscript.Count -gt 0) {
        foreach ($entry in $Script:CommandTranscript) {
            # Polling Presentation Policy: omit intermediate status polling cycles from evidence presentation
            if ($entry.IsPolling) {
                continue
            }

            [void]$sb.AppendLine("$promptPrefix$($entry.CommandLine)")

            # Output actual raw stdout stream verbatim without Trim() or synthetic mutations
            if (-not [string]::IsNullOrEmpty($entry.Stdout)) {
                [void]$sb.Append($entry.Stdout)
                if (-not $entry.Stdout.EndsWith("`n")) {
                    [void]$sb.AppendLine("")
                }
            }

            # Output actual raw stderr stream verbatim without Trim() if non-empty
            if (-not [string]::IsNullOrEmpty($entry.Stderr)) {
                [void]$sb.Append($entry.Stderr)
                if (-not $entry.Stderr.EndsWith("`n")) {
                    [void]$sb.AppendLine("")
                }
            }
            [void]$sb.AppendLine("")
        }
    }

    [void]$sb.AppendLine("[FINAL AUDIT VERIFICATION]")
    [void]$sb.AppendLine("----------------------------------------")
    [void]$sb.AppendLine("Target Drive: C:")
    [void]$sb.AppendLine("Percentage Encrypted: $($FinalStatus.PercentageEncrypted)%")
    [void]$sb.AppendLine("Conversion Status: $($FinalStatus.ConversionStatus)")
    $hasProtectorStr = if ($Protectors.Count -gt 0) { "YES" } else { "NO" }
    [void]$sb.AppendLine("Recovery Password Protector: $hasProtectorStr")
    [void]$sb.AppendLine("Recovery Password Count: $($Protectors.Count)")
    [void]$sb.AppendLine("Protection Status: $($FinalStatus.ProtectionStatus)")
    [void]$sb.AppendLine("")

    if (-not [string]::IsNullOrWhiteSpace($Note)) {
        [void]$sb.AppendLine("Audit Notes:")
        [void]$sb.AppendLine($Note)
        [void]$sb.AppendLine("")
    }

    [void]$sb.AppendLine("Final Result: $FinalResult")

    # Write or Append out with UTF-8 encoding without modifying file name
    try {
        if ($isExistingFile) {
            $prevSize = (Get-Item -LiteralPath $FilePath).Length
            [System.IO.File]::AppendAllText($FilePath, $sb.ToString(), [System.Text.Encoding]::UTF8)
            $newSize = (Get-Item -LiteralPath $FilePath).Length
            if ($newSize -le $prevSize) {
                throw "Appended evidence file size did not increase."
            }
            Write-Host "`nEvidence successfully verified and appended to: $FilePath ($newSize bytes)" -ForegroundColor Green
        }
        else {
            [System.IO.File]::WriteAllText($FilePath, $sb.ToString(), [System.Text.Encoding]::UTF8)
            if (-not (Test-Path -Path $FilePath)) {
                throw "Evidence file not found after write operation."
            }
            $writtenSize = (Get-Item -Path $FilePath).Length
            if ($writtenSize -eq 0) {
                throw "Written evidence file is empty (0 bytes)."
            }
            Write-Host "`nEvidence successfully verified and written to: $FilePath ($writtenSize bytes)" -ForegroundColor Green
        }
    }
    catch {
        Write-Error "CRITICAL: Failed to write or verify evidence file '$FilePath': $($_.Exception.Message)"
        throw
    }
}

# ----------------------------------------------------------------------
# 7. FINAL RESULT EVALUATOR
# ----------------------------------------------------------------------
function Evaluate-FinalAuditResult {
    param(
        [PSCustomObject]$Status,
        [array]$Protectors,
        [bool]$IsCancelled = $false
    )

    if ($IsCancelled) {
        return "CANCELLED / INCOMPLETE"
    }

    if ($null -eq $Status) {
        return "ERROR"
    }

    $is100 = ($Status.PercentageEncrypted -ge 100.0)
    $isFullyEncrypted = ($Status.ConversionStatus -eq "Fully Encrypted")
    $hasProtector = ($Protectors.Count -ge 1)
    $isProtectionOn = ($Status.ProtectionStatus -eq "Protection On")

    if ($is100 -and $isFullyEncrypted -and $hasProtector) {
        if ($isProtectionOn) {
            return "COMPLETE"
        }
        else {
            # 100% + Fully Encrypted + Key exists, but Protection Off
            return "INCOMPLETE (Protection Off)"
        }
    }

    return "INCOMPLETE"
}

# ----------------------------------------------------------------------
# 7.5 INTERACTIVE RESTART CONFIRMATION HANDLER
# ----------------------------------------------------------------------
function Wait-ForRestartConfirmation {
    param(
        [Parameter(Mandatory = $false)]
        [string]$SimulatedKey = $null
    )

    Write-Host "`n========================================================" -ForegroundColor Yellow
    Write-Host "ACTION REQUIRED`n" -ForegroundColor Yellow
    Write-Host "Windows requires a restart to perform the BitLocker" -ForegroundColor White
    Write-Host "hardware test before encryption can continue.`n" -ForegroundColor White
    Write-Host "Evidence has been saved successfully.`n" -ForegroundColor Green
    Write-Host "Please save any other work before continuing.`n" -ForegroundColor Yellow
    Write-Host "Press ENTER to restart now." -ForegroundColor Cyan
    Write-Host "Press Q to exit without restarting.`n" -ForegroundColor Gray
    Write-Host "========================================================`n" -ForegroundColor Yellow

    # If simulated key provided (test environment)
    if (-not [string]::IsNullOrWhiteSpace($SimulatedKey)) {
        if ($SimulatedKey -eq "ENTER") { return "RESTART" }
        if ($SimulatedKey -match "^(?i)q$") { return "EXIT" }
        return "IGNORED"
    }

    # If input is redirected (non-interactive batch / pipe execution), default to safe exit
    if ([Console]::IsInputRedirected) {
        return "EXIT"
    }

    # Interactive key loop: wait for ENTER or Q/q
    while ($true) {
        try {
            $keyInfo = [Console]::ReadKey($true)
            if ($keyInfo.Key -eq [ConsoleKey]::Enter) {
                return "RESTART"
            }
            elseif ($keyInfo.Key -eq [ConsoleKey]::Q) {
                return "EXIT"
            }
            # Any other key: ignore it and continue waiting
        }
        catch [System.Management.Automation.PipelineStoppedException] {
            return "EXIT"
        }
        catch {
            return "EXIT"
        }
    }
}

function Invoke-SystemRestart {
    param(
        [Parameter(Mandatory = $false)]
        [bool]$BypassActualRestart = $false
    )

    if ($BypassActualRestart -or $Script:BypassActualRestart) {
        Write-Host "[TEST MODE] System restart was requested (bypassed for test)." -ForegroundColor Cyan
        return
    }

    $systemRoot = if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) { $env:SystemRoot } else { "C:\Windows" }
    $shutdownExe = Join-Path -Path $systemRoot -ChildPath "System32\shutdown.exe"

    if (-not (Test-Path -LiteralPath $shutdownExe -PathType Leaf)) {
        throw "SECURITY ERROR: Trusted shutdown.exe not found at '$shutdownExe'."
    }

    & $shutdownExe /r /t 0 /c "BitLocker hardware test required"
}

# ----------------------------------------------------------------------
# 8. MAIN EXECUTION CONTROLLER
# ----------------------------------------------------------------------
function Start-BitLockerAudit {
    param(
        [string]$TargetOutputPath,
        [string]$Site = "25S-XXX",
        [int]$IntervalSeconds
    )

    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host " BitLocker C: Audit & Completion Utility (Field Tool)" -ForegroundColor Cyan
    Write-Host " Scope: Hardcoded to C: ONLY" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan

    # Step 1: Privilege Check
    if (-not (Test-IsAdministrator)) {
        Write-Host "`n[ERROR] Administrator privileges are required." -ForegroundColor Red
        Write-Host "Please right-click PowerShell and select 'Run as Administrator', or double-click 'Run-BitLocker-Audit.bat'.`n" -ForegroundColor Yellow
        if (-not [Console]::IsInputRedirected -and -not $Script:IsUnitTesting) {
            Write-Host "Press Enter to exit..." -ForegroundColor Gray
            [void][Console]::ReadLine()
        }
        exit 1
    }

    # Step 2: Output TXT Path Resolution
    try {
        $resolvedTxtPath = Resolve-OutputTxtPath -SpecifiedPath $TargetOutputPath -ScriptDirectory $PSScriptRoot -Site $Site
        Write-Host "Target Evidence File: $resolvedTxtPath" -ForegroundColor Gray
    }
    catch {
        Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red
        if (-not [Console]::IsInputRedirected -and -not $Script:IsUnitTesting) {
            Write-Host "`nPress Enter to exit..." -ForegroundColor Gray
            [void][Console]::ReadLine()
        }
        exit 1
    }

    # Trapping Ctrl+C / Pipeline Stopped
    trap [System.Management.Automation.PipelineStoppedException] {
        $Script:IsCancelled = $true
        Write-Host "`n`n[ABORT] Manual cancellation detected (Ctrl+C)." -ForegroundColor Yellow
        Add-ActionLogEntry "Operation cancelled manually by operator."
        
        # Re-fetch last known status if possible
        $lastStatus = try {
            $res = Invoke-ManageBdeSafe -Arguments @("-status", "C:")
            Parse-BitLockerStatus -RawText $res.Combined
        } catch { $currentStatus }

        if ($null -eq $lastStatus) { $lastStatus = $currentStatus }
        
        $finalRes = Evaluate-FinalAuditResult -Status $lastStatus -Protectors $currentProtectors -IsCancelled $true
        Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                                -InitialStatus $initialStatus `
                                -Protectors $currentProtectors `
                                -ActionLog $Script:ActionLog `
                                -FinalStatus $lastStatus `
                                -FinalResult $finalRes `
                                -Note "Operator interrupted the script during execution. Script does not issue any rollback, decrypt, disable, or additional BitLocker modification when cancelled. Existing Windows BitLocker encryption may continue in the background."
        exit 130
    }

    # Step 3: Initial Status Inspection
    Add-ActionLogEntry "Inspecting live BitLocker status for C:..."
    $statusResult = Invoke-ManageBdeSafe -Arguments @("-status", "C:")
    if ($statusResult.ExitCode -ne 0 -and $statusResult.Combined -match "(?i)access was denied") {
        Write-Error "ERROR: Access denied while querying manage-bde. Ensure elevated admin rights."
        exit 1
    }

    $initialStatus = Parse-BitLockerStatus -RawText $statusResult.Combined
    if ($null -eq $initialStatus) {
        Write-Error "ERROR: Unable to parse manage-bde -status C: output. Unexpected response:`n$($statusResult.Combined)"
        exit 1
    }

    Write-Host "  Initial Conversion Status: $($initialStatus.ConversionStatus)" -ForegroundColor White
    Write-Host "  Initial Percentage:        $($initialStatus.PercentageEncrypted)%" -ForegroundColor White
    Write-Host "  Initial Protection Status: $($initialStatus.ProtectionStatus)" -ForegroundColor White

    # Step 4: Inspect Existing Protectors
    Add-ActionLogEntry "Checking existing key protectors on C:..."
    $protectorsResult = Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "C:")
    $currentProtectors = Parse-BitLockerProtectors -RawText $protectorsResult.Combined

    # Step 5: Recovery Password Logic
    if ($currentProtectors.Count -eq 0) {
        Add-ActionLogEntry "No Recovery Password Protector found. Adding Numerical Password to C:..."
        $addResult = Invoke-ManageBdeSafe -Arguments @("-protectors", "-add", "C:", "-recoverypassword")
        
        if ($addResult.ExitCode -ne 0) {
            $errDetail = Get-SanitizedManageBdeError -RawOutput $addResult.Combined -ExitCode $addResult.ExitCode -Operation "Adding Recovery Password"
            Add-ActionLogEntry "ERROR: $errDetail"
            Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                                    -InitialStatus $initialStatus `
                                    -Protectors @() `
                                    -ActionLog $Script:ActionLog `
                                    -FinalStatus $initialStatus `
                                    -FinalResult "ERROR" `
                                    -Note "Failed to add Recovery Password Protector to C:."
            Write-Error "ERROR: Failed to add Recovery Password Protector."
            exit 1
        }

        # Parse newly added protector
        $currentProtectors = Parse-BitLockerProtectors -RawText $addResult.Combined
        if ($currentProtectors.Count -eq 0) {
            # Re-read protectors from C:
            $recheck = Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "C:")
            $currentProtectors = Parse-BitLockerProtectors -RawText $recheck.Combined
        }

        if ($currentProtectors.Count -gt 0) {
            Add-ActionLogEntry "Successfully added Recovery Password Protector (ID: $($currentProtectors[0].ID))."
        } else {
            Add-ActionLogEntry "WARNING: Protector added but could not be parsed from output."
        }
    }
    else {
        Add-ActionLogEntry "Found $($currentProtectors.Count) existing Recovery Password Protector(s). Preserving existing keys without duplicate addition."
    }

    # Step 6: Encryption Action Decision (Idempotency Check)
    $currentStatus = $initialStatus
    $needsPolling = $false

    if ($initialStatus.ConversionStatus -eq "Fully Encrypted" -and $initialStatus.PercentageEncrypted -ge 100.0) {
        Add-ActionLogEntry "C: is already 100% Fully Encrypted. No encryption command needed."
    }
    elseif ($initialStatus.ConversionStatus -eq "Encryption in Progress" -or ($initialStatus.PercentageEncrypted -gt 0 -and $initialStatus.PercentageEncrypted -lt 100)) {
        Add-ActionLogEntry "C: is currently encrypting ($($initialStatus.PercentageEncrypted)%). Proceeding directly to monitoring."
        $needsPolling = $true
    }
    else {
        # C: is not yet encrypting (e.g. Fully Decrypted / BitLocker Off)
        Add-ActionLogEntry "BitLocker encryption is not active on C:. Initiating manage-bde -on C:..."
        $onResult = Invoke-ManageBdeSafe -Arguments @("-on", "C:")

        # Check for Hardware Test / Restart Required
        if ($onResult.Combined -match "(?i)ACTIONS REQUIRED" -or $onResult.Combined -match "(?i)Restart the computer" -or $onResult.Combined -match "(?i)hardware test") {
            Add-ActionLogEntry "[ACTION REQUIRED] Windows requires a system restart to perform BitLocker hardware test."
            Add-ActionLogEntry "Per policy: Automatic reboot without explicit operator confirmation is prohibited."

            $finalResult = "INCOMPLETE (Awaiting Operator Restart)"

            # 1. EVIDENCE FIRST: Write and verify evidence file BEFORE prompting
            Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                                    -InitialStatus $initialStatus `
                                    -Protectors $currentProtectors `
                                    -ActionLog $Script:ActionLog `
                                    -FinalStatus $initialStatus `
                                    -FinalResult $finalResult `
                                    -Note "BitLocker initiated. Windows requires manual system restart for hardware test before encryption begins. Run this script again after reboot."

            # 2. INTERACTIVE CONFIRMATION PROMPT
            $decision = Wait-ForRestartConfirmation

            if ($decision -eq "RESTART") {
                Add-ActionLogEntry "Operator confirmed system restart (ENTER pressed). Initiating system restart..."
                Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                                        -InitialStatus $initialStatus `
                                        -Protectors $currentProtectors `
                                        -ActionLog $Script:ActionLog `
                                        -FinalStatus $initialStatus `
                                        -FinalResult $finalResult `
                                        -Note "BitLocker initiated. Windows requires system restart for hardware test before encryption begins. Restart initiated by operator."
                Invoke-SystemRestart
                exit 0
            }
            else {
                # Operator pressed Q/q or cancelled
                Add-ActionLogEntry "Operator chose to exit without restarting. System restart remains pending."
                Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                                        -InitialStatus $initialStatus `
                                        -Protectors $currentProtectors `
                                        -ActionLog $Script:ActionLog `
                                        -FinalStatus $initialStatus `
                                        -FinalResult $finalResult `
                                        -Note "BitLocker initiated. Windows requires system restart for hardware test before encryption begins. Run this script again after reboot."
                exit 0
            }
        }

        if ($onResult.ExitCode -ne 0) {
            $errDetail = Get-SanitizedManageBdeError -RawOutput $onResult.Combined -ExitCode $onResult.ExitCode -Operation "manage-bde -on C:"
            Add-ActionLogEntry "ERROR: $errDetail"
            Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                                    -InitialStatus $initialStatus `
                                    -Protectors $currentProtectors `
                                    -ActionLog $Script:ActionLog `
                                    -FinalStatus $initialStatus `
                                    -FinalResult "ERROR" `
                                    -Note "Failed to enable BitLocker on C:."
            Write-Error "ERROR: Failed to enable BitLocker on C:."
            exit 1
        }

        Add-ActionLogEntry "BitLocker successfully initiated on C:. Proceeding to monitoring."
        $needsPolling = $true
    }

    # Step 7: Polling Loop (until 100%)
    if ($needsPolling) {
        # Immediate Evidence Save: Commit initial evidence (including Recovery Key and in-progress status)
        # to disk before entering the long-running polling loop. Ensures Recovery Key is immediately secured.
        $initialInProgressResult = "INCOMPLETE (Encryption in Progress: $($initialStatus.PercentageEncrypted)%)"
        Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                                -InitialStatus $initialStatus `
                                -Protectors $currentProtectors `
                                -ActionLog $Script:ActionLog `
                                -FinalStatus $initialStatus `
                                -FinalResult $initialInProgressResult `
                                -Note "Initial evidence saved before monitoring. BitLocker encryption is actively progressing."

        $startTime = [System.DateTime]::UtcNow
        Write-Host "`n--- Beginning Polling Loop (Press Ctrl+C to cancel safely) ---" -ForegroundColor Yellow

        while ($true) {
            $statusCheck = Invoke-ManageBdeSafe -Arguments @("-status", "C:") -IsPolling
            $currentStatus = Parse-BitLockerStatus -RawText $statusCheck.Combined

            if ($null -ne $currentStatus) {
                $elapsed = [System.DateTime]::UtcNow - $startTime
                $elapsedStr = "{0:D2}:{1:D2}:{2:D2}" -f [int]$elapsed.TotalHours, $elapsed.Minutes, $elapsed.Seconds
                
                Write-Host ("[{0}] C: Progress: {1,5:F1}% | Status: {2,-24} | Elapsed: {3} | Next check in {4}s" -f `
                    (Get-Date -Format "HH:mm:ss"), $currentStatus.PercentageEncrypted, $currentStatus.ConversionStatus, $elapsedStr, $IntervalSeconds) -ForegroundColor White

                if ($currentStatus.PercentageEncrypted -ge 100.0 -and $currentStatus.ConversionStatus -eq "Fully Encrypted") {
                    Add-ActionLogEntry "Observed 100% Fully Encrypted in polling. Transitioning to Final Verification phase..."
                    break
                }
            }
            else {
                Write-Warning "Failed to parse manage-bde -status C: during polling. Retrying..."
            }

            # Sliced sleep to allow responsive interactive cancellation
            for ($s = 0; $s -lt $IntervalSeconds; $s++) {
                if ([Console]::IsInputRedirected -eq $false -and [Console]::KeyAvailable) {
                    $key = [Console]::ReadKey($true)
                    if ($key.Key -eq [ConsoleKey]::Q) {
                        throw [System.Management.Automation.PipelineStoppedException]::new("Cancelled by key press.")
                    }
                }
                Start-Sleep -Seconds 1
            }
        }
    }

    # Step 8: Comprehensive Final Verification Phase
    Add-ActionLogEntry "Executing Final Verification checks against live Windows state..."
    $finalStatusRes = Invoke-ManageBdeSafe -Arguments @("-status", "C:")
    $finalStatus = Parse-BitLockerStatus -RawText $finalStatusRes.Combined

    $finalProtectorsRes = Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "C:")
    $finalProtectors = Parse-BitLockerProtectors -RawText $finalProtectorsRes.Combined

    # Evaluate strict 5-point completion criteria
    $finalResult = Evaluate-FinalAuditResult -Status $finalStatus -Protectors $finalProtectors -IsCancelled $false

    Add-ActionLogEntry "Final Verification Result: $finalResult"
    Add-ActionLogEntry "  Target: $TARGET_DRIVE"
    Add-ActionLogEntry "  Percentage: $($finalStatus.PercentageEncrypted)%"
    Add-ActionLogEntry "  Conversion Status: $($finalStatus.ConversionStatus)"
    Add-ActionLogEntry "  Recovery Password Count: $($finalProtectors.Count)"
    Add-ActionLogEntry "  Protection Status: $($finalStatus.ProtectionStatus)"

    # Step 9: Write Final Evidence File
    Write-AuditEvidenceFile -FilePath $resolvedTxtPath `
                            -InitialStatus $initialStatus `
                            -Protectors $finalProtectors `
                            -ActionLog $Script:ActionLog `
                            -FinalStatus $finalStatus `
                            -FinalResult $finalResult

    Write-Host "`n==========================================================" -ForegroundColor Cyan
    Write-Host " AUDIT SUMMARY: $finalResult" -ForegroundColor $(if ($finalResult -eq "COMPLETE") { [ConsoleColor]::Green } else { [ConsoleColor]::Yellow })
    Write-Host "==========================================================" -ForegroundColor Cyan

    if ($finalResult -ne "COMPLETE") {
        exit 2
    }
}

# Execute main controller only when run as a script directly (allows dot-sourcing for unit testing)
if (-not $Script:IsUnitTesting) {
    Start-BitLockerAudit -TargetOutputPath $OutputPath -Site $Site -IntervalSeconds $PollIntervalSeconds
}
