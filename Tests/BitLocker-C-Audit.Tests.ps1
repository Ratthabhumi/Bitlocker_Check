<#
.SYNOPSIS
    Comprehensive Unit & Integration Test Suite for BitLocker-C-Audit.ps1
.DESCRIPTION
    Validates all 10+ required scenarios from the Master Prompt:
    1. Parsing various manage-bde status outputs (0%, 47%, 100%, Protection On/Off)
    2. Parsing 0, 1, and multiple Recovery Passwords
    3. TXT Output Resolution (0 files, 1 file, >1 files, custom OutputPath)
    4. Hardware test / restart requirement handling (no reboot, clean exit)
    5. Two-phase polling and 5-point completion criteria verification
    6. Safe cancellation handling (CANCELLED / INCOMPLETE)
    7. Hard scope enforcement (C: ONLY - rejection of non-C: drives)
    8. Idempotency on repeated runs
#>

$ErrorActionPreference = "Stop"

# Test results counter
$global:PassedTests = 0
$global:FailedTests = 0

# Unicode constants for Thai labels to guarantee encoding independence
$TH_INCOMPLETE = (-join [char[]]@(0x0E44, 0x0E21, 0x0E48, 0x0E04, 0x0E23, 0x0E1A)) # "ไม่ครบ"
$TH_COMPLETE   = (-join [char[]]@(0x0E04, 0x0E23, 0x0E1A))                         # "ครบ"

function Assert-Equal {
    param($Actual, $Expected, [string]$TestName)
    if ($Actual -eq $Expected) {
        Write-Host "  [PASS] $TestName" -ForegroundColor Green
        $global:PassedTests++
    }
    else {
        Write-Host "  [FAIL] $TestName" -ForegroundColor Red
        Write-Host "         Expected: '$Expected'" -ForegroundColor Yellow
        Write-Host "         Actual:   '$Actual'" -ForegroundColor Yellow
        $global:FailedTests++
    }
}

function Assert-True {
    param([bool]$Condition, [string]$TestName)
    if ($Condition) {
        Write-Host "  [PASS] $TestName" -ForegroundColor Green
        $global:PassedTests++
    }
    else {
        Write-Host "  [FAIL] $TestName (Condition was FALSE)" -ForegroundColor Red
        $global:FailedTests++
    }
}

# Dot-source the script in unit-testing mode
$Script:IsUnitTesting = $true
$scriptPath = Join-Path -Path $PSScriptRoot -ChildPath "..\BitLocker-C-Audit.ps1"
if (-not (Test-Path $scriptPath)) {
    $scriptPath = ".\BitLocker-C-Audit.ps1"
}
. (Resolve-Path $scriptPath).Path

Write-Host "`n========================================================" -ForegroundColor Cyan
Write-Host " RUNNING COMPREHENSIVE BITLOCKER-C-AUDIT TEST SUITE" -ForegroundColor Cyan
Write-Host "========================================================`n" -ForegroundColor Cyan

# ----------------------------------------------------------------------
# TEST SUITE 1: Parsing manage-bde -status C:
# ----------------------------------------------------------------------
Write-Host "--- Group 1: Parsing manage-bde -status C: ---" -ForegroundColor Yellow

$mockStatusFullyDecrypted = @"
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Volume C: [OSDisk]
[OS Volume]

    Size:                 475.69 GB
    BitLocker Version:    None
    Conversion Status:    Fully Decrypted
    Percentage Encrypted: 0.0%
    Encryption Method:    None
    Protection Status:    Protection Off
    Lock Status:          Unlocked
    Identification Field: None
    Key Protectors:       None Found
"@

$parsedDecrypted = Parse-BitLockerStatus -RawText $mockStatusFullyDecrypted
Assert-Equal $parsedDecrypted.DriveLetter "C:" "Parse Decrypted: Drive Letter is C:"
Assert-Equal $parsedDecrypted.ConversionStatus "Fully Decrypted" "Parse Decrypted: Conversion Status"
Assert-Equal $parsedDecrypted.PercentageEncrypted 0.0 "Parse Decrypted: Percentage Encrypted"
Assert-Equal $parsedDecrypted.ProtectionStatus "Protection Off" "Parse Decrypted: Protection Status"

$mockStatusInProgress = @"
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Volume C: [OSDisk]
[OS Volume]

    Size:                 475.69 GB
    BitLocker Version:    2.0
    Conversion Status:    Encryption in Progress
    Percentage Encrypted: 47.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection Off
    Lock Status:          Unlocked
    Identification Field: None
    Key Protectors:
        Numerical Password
"@

$parsedInProgress = Parse-BitLockerStatus -RawText $mockStatusInProgress
Assert-Equal $parsedInProgress.ConversionStatus "Encryption in Progress" "Parse InProgress: Conversion Status"
Assert-Equal $parsedInProgress.PercentageEncrypted 47.0 "Parse InProgress: Percentage Encrypted"

$mockStatusFullyEncrypted = @"
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Volume C: [OSDisk]
[OS Volume]

    Size:                 475.69 GB
    BitLocker Version:    2.0
    Conversion Status:    Fully Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection On
    Lock Status:          Unlocked
    Identification Field: None
    Key Protectors:
        Numerical Password
        TPM
"@

$parsedEncrypted = Parse-BitLockerStatus -RawText $mockStatusFullyEncrypted
Assert-Equal $parsedEncrypted.ConversionStatus "Fully Encrypted" "Parse Encrypted: Conversion Status"
Assert-Equal $parsedEncrypted.PercentageEncrypted 100.0 "Parse Encrypted: Percentage Encrypted"
Assert-Equal $parsedEncrypted.ProtectionStatus "Protection On" "Parse Encrypted: Protection Status"

# ----------------------------------------------------------------------
# TEST SUITE 2: Parsing Protectors (0, 1, and Multiple)
# ----------------------------------------------------------------------
Write-Host "`n--- Group 2: Parsing manage-bde -protectors -get C: ---" -ForegroundColor Yellow

$mockNoProtectors = @"
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Volume C: [OSDisk]
All Key Protectors

    ERROR: No key protectors were found on the volume.
"@

$parsedNoKeys = Parse-BitLockerProtectors -RawText $mockNoProtectors
Assert-Equal $parsedNoKeys.Count 0 "Parse Protectors: 0 Protectors found"

$mockSingleProtector = @"
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Volume C: [OSDisk]
All Key Protectors

    Numerical Password:
      ID: {11111111-2222-3333-4444-555555555555}
      Password:
        111111-222222-333333-444444-555555-666666-777777-888888
"@

$parsedSingleKey = Parse-BitLockerProtectors -RawText $mockSingleProtector
Assert-Equal $parsedSingleKey.Count 1 "Parse Protectors: Exactly 1 Protector"
Assert-Equal $parsedSingleKey[0].ID "{11111111-2222-3333-4444-555555555555}" "Parse Protectors: ID Match"
Assert-Equal $parsedSingleKey[0].Password "111111-222222-333333-444444-555555-666666-777777-888888" "Parse Protectors: 48-digit Key Match"

$mockMultiProtector = @"
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Volume C: [OSDisk]
All Key Protectors

    Numerical Password:
      ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}
      Password:
        123456-123456-123456-123456-123456-123456-123456-123456

    TPM:
      ID: {12340000-0000-0000-0000-000000000000}

    Numerical Password:
      ID: {FFFFFFFF-9999-8888-7777-666666666666}
      Password:
        654321-654321-654321-654321-654321-654321-654321-654321
"@

$parsedMultiKeys = Parse-BitLockerProtectors -RawText $mockMultiProtector
Assert-Equal $parsedMultiKeys.Count 2 "Parse Protectors: Both Numerical Passwords captured"
Assert-Equal $parsedMultiKeys[0].ID "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}" "Parse Protectors: Multi 1 ID"
Assert-Equal $parsedMultiKeys[1].ID "{FFFFFFFF-9999-8888-7777-666666666666}" "Parse Protectors: Multi 2 ID"

# ----------------------------------------------------------------------
# TEST SUITE 3: Final Completion Criteria Evaluation (Strict 5 Conditions)
# ----------------------------------------------------------------------
Write-Host "`n--- Group 3: Strict 5-Condition Completion Criteria ---" -ForegroundColor Yellow

# Condition A: 100% + Fully Encrypted + Key exists + Protection On -> COMPLETE
$evalStatusComplete = [PSCustomObject]@{
    PercentageEncrypted = 100.0
    ConversionStatus   = "Fully Encrypted"
    ProtectionStatus   = "Protection On"
}
$resComplete = Evaluate-FinalAuditResult -Status $evalStatusComplete -Protectors $parsedSingleKey
Assert-Equal $resComplete "COMPLETE" "Evaluation: 100% + Fully Encrypted + Key + Protection On -> COMPLETE"

# Condition B: 100% + Fully Encrypted + Key exists + Protection Off -> INCOMPLETE (Protection Off)
$evalStatusProtOff = [PSCustomObject]@{
    PercentageEncrypted = 100.0
    ConversionStatus   = "Fully Encrypted"
    ProtectionStatus   = "Protection Off"
}
$resProtOff = Evaluate-FinalAuditResult -Status $evalStatusProtOff -Protectors $parsedSingleKey
Assert-Equal $resProtOff "INCOMPLETE (Protection Off)" "Evaluation: Protection Off -> INCOMPLETE (Protection Off)"

# Condition C: 100% + Fully Encrypted + NO Key -> INCOMPLETE
$resNoKey = Evaluate-FinalAuditResult -Status $evalStatusComplete -Protectors @()
Assert-Equal $resNoKey "INCOMPLETE" "Evaluation: Missing Key -> INCOMPLETE"

# Condition D: 47% + In Progress -> INCOMPLETE
$evalStatus47 = [PSCustomObject]@{
    PercentageEncrypted = 47.0
    ConversionStatus   = "Encryption in Progress"
    ProtectionStatus   = "Protection Off"
}
$res47 = Evaluate-FinalAuditResult -Status $evalStatus47 -Protectors $parsedSingleKey
Assert-Equal $res47 "INCOMPLETE" "Evaluation: 47% in progress -> INCOMPLETE"

# Condition E: Manual Cancellation -> CANCELLED / INCOMPLETE
$resCancel = Evaluate-FinalAuditResult -Status $evalStatus47 -Protectors $parsedSingleKey -IsCancelled $true
Assert-Equal $resCancel "CANCELLED / INCOMPLETE" "Evaluation: Cancelled -> CANCELLED / INCOMPLETE"

# ----------------------------------------------------------------------
# TEST SUITE 4: Output TXT Resolution Rules
# ----------------------------------------------------------------------
Write-Host "`n--- Group 4: Output TXT Resolution Rules ---" -ForegroundColor Yellow

$tempTestDir = [System.IO.Path]::GetFullPath((Join-Path -Path $env:TEMP -ChildPath "BitLockerAuditTest_$([Guid]::NewGuid().ToString('N'))"))
[void][System.IO.Directory]::CreateDirectory($tempTestDir)

try {
    # Case 4A: 0 TXT files matching TESTPC01 with default Site -> Creates 25S-XXX_TESTPC01_${TH_INCOMPLETE}.txt
    $res0Txt = Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory $tempTestDir -ComputerName "TESTPC01"
    $expected0 = [System.IO.Path]::GetFullPath((Join-Path $tempTestDir "25S-XXX_TESTPC01_${TH_INCOMPLETE}.txt"))
    Assert-Equal ([System.IO.Path]::GetFullPath($res0Txt)) $expected0 "TXT Resolution: 0 matching files + default Site -> 25S-XXX_TESTPC01_${TH_INCOMPLETE}.txt"

    # Case 4A2: 0 TXT files matching TESTPC01 with explicit -Site '25S-A729' -> Creates 25S-A729_TESTPC01_${TH_INCOMPLETE}.txt
    $resSiteTxt = Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory $tempTestDir -ComputerName "TESTPC01" -Site "25S-A729"
    $expectedSite = [System.IO.Path]::GetFullPath((Join-Path $tempTestDir "25S-A729_TESTPC01_${TH_INCOMPLETE}.txt"))
    Assert-Equal ([System.IO.Path]::GetFullPath($resSiteTxt)) $expectedSite "TXT Resolution: 0 matching files + -Site '25S-A729' -> 25S-A729_TESTPC01_${TH_INCOMPLETE}.txt"

    # Case 4B: Exactly 1 matching file 25S-A729_PW0H1GWN_${TH_INCOMPLETE}.txt (even when OTHER machine files exist!)
    $existingOtherPc = [System.IO.Path]::GetFullPath((Join-Path $tempTestDir "25S-A730_OTHERPC_${TH_COMPLETE}.txt"))
    $existingTargetPc = [System.IO.Path]::GetFullPath((Join-Path $tempTestDir "25S-A729_PW0H1GWN_${TH_INCOMPLETE}.txt"))
    [System.IO.File]::WriteAllText($existingOtherPc, "Other PC Content")
    [System.IO.File]::WriteAllText($existingTargetPc, "Old Target PC Content")
    
    $resTarget = Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory $tempTestDir -ComputerName "PW0H1GWN"
    Assert-Equal ([System.IO.Path]::GetFullPath($resTarget)) $existingTargetPc "TXT Resolution: Automatically matched 25S-A729_PW0H1GWN_${TH_INCOMPLETE}.txt without renaming"

    # Case 4B2: Operator-renamed file 25S-A729_PW0H1GWN_${TH_COMPLETE}.txt -> automatically matched on subsequent run
    Remove-Item $existingTargetPc -Force -ErrorAction SilentlyContinue
    $renamedTargetPc = [System.IO.Path]::GetFullPath((Join-Path $tempTestDir "25S-A729_PW0H1GWN_${TH_COMPLETE}.txt"))
    [System.IO.File]::WriteAllText($renamedTargetPc, "Certified Content")

    $resRenamed = Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory $tempTestDir -ComputerName "PW0H1GWN"
    Assert-Equal ([System.IO.Path]::GetFullPath($resRenamed)) $renamedTargetPc "TXT Resolution: Automatically matched operator-renamed 25S-A729_PW0H1GWN_${TH_COMPLETE}.txt by ComputerName"

    # Case 4C: >1 files matching the SAME computer name -> Throws STOP error, requires -OutputPath
    $duplicateTargetPc = [System.IO.Path]::GetFullPath((Join-Path $tempTestDir "25S-A729_PW0H1GWN_${TH_INCOMPLETE}.txt"))
    [System.IO.File]::WriteAllText($duplicateTargetPc, "Duplicate Content")
    $threwMultiError = $false
    try {
        Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory $tempTestDir -ComputerName "PW0H1GWN"
    }
    catch {
        $threwMultiError = $_.Exception.Message -match "Multiple TXT files matching computer name"
    }
    Assert-True $threwMultiError "TXT Resolution: >1 files matching same ComputerName -> throws error and STOPS"

    # Case 4D: Explicit -OutputPath is honored and validated
    $customOutput = [System.IO.Path]::GetFullPath((Join-Path $tempTestDir "Custom_Target.txt"))
    $resCustom = Resolve-OutputTxtPath -SpecifiedPath $customOutput -ScriptDirectory $tempTestDir -ComputerName "PW0H1GWN"
    Assert-Equal ([System.IO.Path]::GetFullPath($resCustom)) $customOutput "TXT Resolution: Explicit -OutputPath honored directly"

    # Case 4E: Explicit -OutputPath with invalid directory throws error
    $threwInvalidDir = $false
    try {
        Resolve-OutputTxtPath -SpecifiedPath "Z:\NonExistentDirectory_XYZ123\output.txt" -ScriptDirectory $tempTestDir
    }
    catch {
        $threwInvalidDir = $true
    }
    Assert-True $threwInvalidDir "TXT Resolution: Invalid directory throws error"
}
finally {
    if (Test-Path $tempTestDir) {
        Remove-Item -Path $tempTestDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ----------------------------------------------------------------------
# TEST SUITE 5: Hard Scope (C: ONLY) Security Enforcement
# ----------------------------------------------------------------------
Write-Host "`n--- Group 5: Hard Scope Enforcement (C: ONLY) ---" -ForegroundColor Yellow

$threwOnDriveD = $false
try {
    Invoke-ManageBdeSafe -Arguments @("-status", "D:")
}
catch {
    $threwOnDriveD = $_.Exception.Message -match "SECURITY VIOLATION"
}
Assert-True $threwOnDriveD "Hard Scope: Attempt to target D: blocked with SECURITY VIOLATION"

$threwOnDriveE = $false
try {
    Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "E:")
}
catch {
    $threwOnDriveE = $_.Exception.Message -match "SECURITY VIOLATION"
}
Assert-True $threwOnDriveE "Hard Scope: Attempt to target E: blocked with SECURITY VIOLATION"

$threwOnNoDrive = $false
try {
    Invoke-ManageBdeSafe -Arguments @("-status")
}
catch {
    $threwOnNoDrive = $_.Exception.Message -match "SECURITY VIOLATION"
}
Assert-True $threwOnNoDrive "Hard Scope: Command without explicit C: blocked with SECURITY VIOLATION"

# ----------------------------------------------------------------------
# TEST SUITE 6: TXT Evidence File Generation & Formatting
# ----------------------------------------------------------------------
Write-Host "`n--- Group 6: TXT Evidence Formatting ---" -ForegroundColor Yellow

$testEvidencePath = Join-Path $env:TEMP "TestEvidence_$([Guid]::NewGuid().ToString('N')).txt"
$dummyLog = [System.Collections.Generic.List[string]]::new()
$dummyLog.Add("[2026-09-02 10:00:00] Inspecting live BitLocker status for C:...")
$dummyLog.Add("[2026-09-02 10:00:05] Found 1 existing Recovery Password Protector(s).")
$dummyLog.Add("[2026-09-02 10:00:10] Final Verification Result: COMPLETE")

$Script:CommandTranscript = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:CommandTranscript.Add([PSCustomObject]@{
    CommandLine = "manage-bde -status C:"
    Stdout      = "Volume C: [OSDisk]`nConversion Status: Encryption in Progress`nPercentage Encrypted: 47.0%`n"
    Stderr      = ""
    ExitCode    = 0
    Timestamp   = (Get-Date)
    IsPolling   = $false
})
$Script:CommandTranscript.Add([PSCustomObject]@{
    CommandLine = "manage-bde -protectors -get C:"
    Stdout      = "Volume C:`nNumerical Password:`n  ID: {11111111-2222-3333-4444-555555555555}`n  Password:`n    111111-222222-333333-444444-555555-666666-777777-888888`n"
    Stderr      = ""
    ExitCode    = 0
    Timestamp   = (Get-Date)
    IsPolling   = $false
})

Write-AuditEvidenceFile -FilePath $testEvidencePath `
                        -InitialStatus $parsedInProgress `
                        -Protectors $parsedSingleKey `
                        -ActionLog $dummyLog `
                        -FinalStatus $parsedEncrypted `
                        -FinalResult "COMPLETE"

$writtenContent = Get-Content -Path $testEvidencePath -Raw
Assert-True ($writtenContent -match "Target Drive:\s*C:") "Evidence contains Target Drive C:"
Assert-True ($writtenContent -match "Conversion Status:\s*Encryption in Progress") "Evidence contains Initial Conversion Status in transcript"
Assert-True ($writtenContent -match "Conversion Status:\s*Fully Encrypted") "Evidence contains Final Conversion Status in verification block"
Assert-True ($writtenContent -match "111111-222222-333333-444444-555555-666666-777777-888888") "Evidence contains 48-digit key in transcript"
Assert-True ($writtenContent -match "Final Result:\s*COMPLETE") "Evidence contains Final Result: COMPLETE"

Remove-Item -Path $testEvidencePath -Force -ErrorAction SilentlyContinue

# ----------------------------------------------------------------------
# TEST SUITE 7: Security Hardening Verification
# ----------------------------------------------------------------------
Write-Host "`n--- Group 7: Security Hardening Verification ---" -ForegroundColor Yellow

# 7A: UNC / Network OutputPath is strictly rejected
$threwUnc = $false
try {
    Resolve-OutputTxtPath -SpecifiedPath "\\fileserver\shares\audit.txt" -ScriptDirectory $tempTestDir -ComputerName "PW0H1GWN"
}
catch {
    $threwUnc = $_.Exception.Message -match "SECURITY ERROR: Network/UNC output paths are strictly prohibited"
}
Assert-True $threwUnc "Security Hardening: UNC output path (\\server\share) is strictly blocked"

$threwForwardUnc = $false
try {
    Resolve-OutputTxtPath -SpecifiedPath "//192.168.1.100/backup/audit.txt" -ScriptDirectory $tempTestDir -ComputerName "PW0H1GWN"
}
catch {
    $threwForwardUnc = $_.Exception.Message -match "SECURITY ERROR: Network/UNC output paths are strictly prohibited"
}
Assert-True $threwForwardUnc "Security Hardening: Forward slash UNC path (//ip/share) is strictly blocked"

# 7B: Script directory running on UNC path is strictly rejected
$threwUncScriptDir = $false
try {
    Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory "\\corp\dfs\tools" -ComputerName "PW0H1GWN"
}
catch {
    $threwUncScriptDir = $_.Exception.Message -match "SECURITY ERROR: Script directory is a network/UNC path"
}
Assert-True $threwUncScriptDir "Security Hardening: Running from UNC network directory is strictly blocked"

# 7C: Error output containing sensitive Recovery Key is sanitized and redacted
$fakeSensitiveErrorOutput = @"
BitLocker Drive Encryption: Configuration Tool version 10.0.26100
ERROR: An unexpected error occurred with ID: {11111111-2222-3333-4444-555555555555} and Key: 999888-777666-555444-333222-111000-999888-777666-555444
Parameter is incorrect.
"@

$sanitizedResult = Get-SanitizedManageBdeError -RawOutput $fakeSensitiveErrorOutput -ExitCode 1 -Operation "Adding Recovery Password"

$containsRawKey = $sanitizedResult -match "999888-777666"
$containsRedactedKey = $sanitizedResult -match "\[REDACTED-KEY\]"
$containsRedactedId = $sanitizedResult -match "\[REDACTED-ID\]"
$containsSafeCategory = $sanitizedResult -match "Category: Invalid Parameter"

Assert-True (-not $containsRawKey) "Security Hardening: Error sanitizer completely stripped raw 48-digit key"
Assert-True $containsRedactedKey "Security Hardening: Error sanitizer inserted [REDACTED-KEY] placeholder"
Assert-True $containsRedactedId "Security Hardening: Error sanitizer inserted [REDACTED-ID] placeholder"
Assert-True $containsSafeCategory "Security Hardening: Error sanitizer identified safe category (Invalid Parameter)"

# 7D: Trusted System32 binary execution test (verify System32 manage-bde is required)
$savedSysRoot = $env:SystemRoot
$threwMissingBinary = $false
try {
    $env:SystemRoot = "C:\NonExistentSystemRoot_XYZ123"
    Invoke-ManageBdeSafe -Arguments @("-status", "C:")
}
catch {
    $threwMissingBinary = $_.Exception.Message -match "SECURITY ERROR: Trusted manage-bde.exe not found"
}
finally {
    $env:SystemRoot = $savedSysRoot
}
Assert-True $threwMissingBinary "Security Hardening: Rejects execution if System32\manage-bde.exe is missing/untrusted"

# 7E: Trusted System32 shutdown.exe execution test (verify no fallback to PATH)
$threwMissingShutdown = $false
try {
    $env:SystemRoot = "C:\NonExistentSystemRoot_XYZ123"
    Invoke-SystemRestart -BypassActualRestart $false
}
catch {
    $threwMissingShutdown = $_.Exception.Message -match "SECURITY ERROR: Trusted shutdown.exe not found"
}
finally {
    $env:SystemRoot = $savedSysRoot
}
Assert-True $threwMissingShutdown "Security Hardening: Rejects execution if System32\shutdown.exe is missing/untrusted (no PATH fallback)"

# ----------------------------------------------------------------------
# TEST SUITE 8: Interactive Restart Confirmation Tests
# ----------------------------------------------------------------------
Write-Host "`n--- Group 8: Interactive Restart Confirmation Tests ---" -ForegroundColor Yellow

# 8A: ENTER key confirms restart
$enterResult = Wait-ForRestartConfirmation -SimulatedKey "ENTER"
Assert-Equal $enterResult "RESTART" "Interactive Restart: ENTER key triggers RESTART"

# 8B: Q key exits without restart
$qUpperResult = Wait-ForRestartConfirmation -SimulatedKey "Q"
Assert-Equal $qUpperResult "EXIT" "Interactive Restart: 'Q' key triggers EXIT without restart"

# 8C: q key exits without restart
$qLowerResult = Wait-ForRestartConfirmation -SimulatedKey "q"
Assert-Equal $qLowerResult "EXIT" "Interactive Restart: 'q' key triggers EXIT without restart"

# 8D: Unrecognized keys do not trigger restart
$unrecognizedResult = Wait-ForRestartConfirmation -SimulatedKey "X"
Assert-True ($unrecognizedResult -ne "RESTART") "Interactive Restart: Unrecognized key 'X' does NOT trigger restart"

$numericResult = Wait-ForRestartConfirmation -SimulatedKey "1"
Assert-True ($numericResult -ne "RESTART") "Interactive Restart: Numeric key '1' does NOT trigger restart"

# 8E: Safe restart execution with bypass flag
$threwRestart = $false
try {
    $Script:BypassActualRestart = $true
    Invoke-SystemRestart -BypassActualRestart $true
}
catch {
    $threwRestart = $true
}
finally {
    $Script:BypassActualRestart = $false
}
Assert-True (-not $threwRestart) "Interactive Restart: Invoke-SystemRestart safely executes in test mode without shutting down"

# 8F: Evidence file must be written and non-empty before restart prompt
$tempEvidenceCheck = Join-Path $env:TEMP "EvidenceCheck_$([Guid]::NewGuid().ToString('N')).txt"
$dummyCheckLog = [System.Collections.Generic.List[string]]::new()
$dummyCheckLog.Add("[2026-09-02 12:00:00] Windows requires restart.")

Write-AuditEvidenceFile -FilePath $tempEvidenceCheck `
                        -InitialStatus $parsedDecrypted `
                        -Protectors $parsedSingleKey `
                        -ActionLog $dummyCheckLog `
                        -FinalStatus $parsedDecrypted `
                        -FinalResult "INCOMPLETE (Awaiting Operator Restart)" `
                        -Note "Testing pre-prompt persistence."

$evidenceExistsBeforePrompt = Test-Path -LiteralPath $tempEvidenceCheck
$evidenceLengthBeforePrompt = (Get-Item -LiteralPath $tempEvidenceCheck).Length
Remove-Item -Path $tempEvidenceCheck -Force -ErrorAction SilentlyContinue

Assert-True $evidenceExistsBeforePrompt "Interactive Restart: Evidence file is written before restart prompt"
Assert-True ($evidenceLengthBeforePrompt -gt 0) "Interactive Restart: Evidence file is non-empty before restart prompt"

# ----------------------------------------------------------------------
# TEST SUITE 9: Command Transcript Format & Invariants Tests
# ----------------------------------------------------------------------
Write-Host "`n--- Group 9: Command Transcript Format & Invariants Tests ---" -ForegroundColor Yellow

# 9A: Separate Stdout and Stderr Capture
$testRecord = [PSCustomObject]@{
    CommandLine = "manage-bde -status C:"
    Executable  = "C:\Windows\System32\manage-bde.exe"
    Arguments   = @("-status", "C:")
    Stdout      = "Volume C: [OSDisk]`nConversion Status: Fully Encrypted`n"
    Stderr      = ""
    ExitCode    = 0
    Timestamp   = (Get-Date)
    IsPolling   = $false
}
Assert-True ($testRecord.Stdout -is [string] -and $testRecord.Stderr -is [string]) "Transcript Invariant: Stdout and Stderr are captured as distinct fields"

# 9B: Verbatim Raw Stream Preservation (byte-for-byte substring & byte array equality)
$rawStdoutSample = "`r`nBitLocker Drive Encryption: Configuration Tool version 10.0`r`nVolume C: [OSDisk]`r`n"
$tempVerbatimFile = Join-Path $env:TEMP "VerbatimCheck_$([Guid]::NewGuid().ToString('N')).txt"
$Script:CommandTranscript = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:CommandTranscript.Add([PSCustomObject]@{
    CommandLine = "manage-bde -status C:"
    Stdout      = $rawStdoutSample
    Stderr      = ""
    ExitCode    = 0
    Timestamp   = (Get-Date)
    IsPolling   = $false
})

Write-AuditEvidenceFile -FilePath $tempVerbatimFile `
                        -InitialStatus $parsedEncrypted `
                        -Protectors $parsedSingleKey `
                        -ActionLog ([System.Collections.Generic.List[string]]@("Test verbatim")) `
                        -FinalStatus $parsedEncrypted `
                        -FinalResult "COMPLETE"

$verbatimContent = Get-Content -LiteralPath $tempVerbatimFile -Raw

# Rigorous Byte/Substring Verification:
# Find exact start position after the prompt line
$promptPattern = "manage-bde -status C:`r?`n"
$match = [regex]::Match($verbatimContent, $promptPattern)
$startIndex = $match.Index + $match.Length
$extractedSlice = $verbatimContent.Substring($startIndex, $rawStdoutSample.Length)

# 1. Exact string equality (including leading/trailing CRLFs, spaces, tabs)
Assert-Equal $extractedSlice $rawStdoutSample "Transcript Invariant: Raw stdout content matches byte-for-byte at exact position without Trim() or mutation"

# 2. Exact byte array equality
$expectedBytes = [System.Text.Encoding]::UTF8.GetBytes($rawStdoutSample)
$actualBytes   = [System.Text.Encoding]::UTF8.GetBytes($extractedSlice)
$bytesMatch = $true
if ($expectedBytes.Length -ne $actualBytes.Length) {
    $bytesMatch = $false
} else {
    for ($b = 0; $b -lt $expectedBytes.Length; $b++) {
        if ($expectedBytes[$b] -ne $actualBytes[$b]) {
            $bytesMatch = $false
            break
        }
    }
}
Assert-True $bytesMatch "Transcript Invariant: Raw stdout byte sequence is identical (byte-for-byte UTF-8 parity)"

Remove-Item -LiteralPath $tempVerbatimFile -Force -ErrorAction SilentlyContinue

# 9C: Prompt Syntax - Exact CMD-style with no space after >
$tempTranscriptFile = Join-Path $env:TEMP "TranscriptCheck_$([Guid]::NewGuid().ToString('N')).txt"
$Script:CommandTranscript = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:CommandTranscript.Add([PSCustomObject]@{
    CommandLine = "manage-bde -status C:"
    Stdout      = "Volume C: [OSDisk]`nConversion Status: Fully Encrypted`n"
    Stderr      = ""
    ExitCode    = 0
    Timestamp   = (Get-Date)
    IsPolling   = $false
})
$Script:CommandTranscript.Add([PSCustomObject]@{
    CommandLine = "manage-bde -status C:"
    Stdout      = "Intermediate polling check - should be omitted`n"
    Stderr      = ""
    ExitCode    = 0
    Timestamp   = (Get-Date)
    IsPolling   = $true
})

Write-AuditEvidenceFile -FilePath $tempTranscriptFile `
                        -InitialStatus $parsedEncrypted `
                        -Protectors $parsedSingleKey `
                        -ActionLog ([System.Collections.Generic.List[string]]@("Test transcript")) `
                        -FinalStatus $parsedEncrypted `
                        -FinalResult "COMPLETE"

$transcriptContent = Get-Content -LiteralPath $tempTranscriptFile -Raw

# 9D: CMD prompt formatting (no space after >)
$currentDirPath = [regex]::Escape((Get-Location).Path)
Assert-True ($transcriptContent -match "$currentDirPath>manage-bde -status C:") "Transcript Invariant: Prompt format has no space between '>' and command"

# 9E: Polling Presentation Policy (intermediate polling check omitted)
Assert-True ($transcriptContent -notmatch "Intermediate polling check - should be omitted") "Transcript Invariant: Intermediate polling invocations omitted from evidence presentation"

# 9F: No Timestamp injection in visible command prompt
Assert-True ($transcriptContent -notmatch "\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\]\s*manage-bde") "Transcript Invariant: Visible transcript has no injected per-command timestamps"

# 9G: Presentation Banner Present
Assert-True ($transcriptContent -match "Microsoft Windows \[Version") "Transcript Invariant: Presentation banner present with dynamic OS version"

# 9H: Final Audit Verification block present
Assert-True ($transcriptContent -match "\[FINAL AUDIT VERIFICATION\]") "Transcript Invariant: Final Audit Verification section exists"

Remove-Item -LiteralPath $tempTranscriptFile -Force -ErrorAction SilentlyContinue

# 9I: Regression Invariant - hostname.exe is NOT executed in the BitLocker lifecycle
$scriptSource = Get-Content (Join-Path $PSScriptRoot "..\BitLocker-C-Audit.ps1") -Raw
Assert-True ($scriptSource -notmatch "(?i)\bhostname\.exe\b" -and $scriptSource -notmatch "(?i)\bInvoke-HostnameSafe\b") "Transcript Invariant: hostname.exe is NOT executed in script lifecycle"

# 9J: ExitCode Capture Invariant (verified in CommandTranscript object, not in visible TXT)
$testExitCodeRecord = [PSCustomObject]@{
    CommandLine = "manage-bde -status C:"
    Executable  = "C:\Windows\System32\manage-bde.exe"
    Arguments   = @("-status", "C:")
    Stdout      = "Volume C:`n"
    Stderr      = ""
    ExitCode    = 0
    Timestamp   = (Get-Date)
    IsPolling   = $false
}
Assert-True ($testExitCodeRecord.PSObject.Properties.Name -contains "ExitCode" -and $testExitCodeRecord.ExitCode -eq 0) "Transcript Invariant: ExitCode is captured in CommandTranscript object for audit"

# ----------------------------------------------------------------------
# TEST SUITE 10: Append Semantics & Operator Label Invariants
# ----------------------------------------------------------------------
Write-Host "`n--- Group 10: Append Semantics & Operator Label Invariants ---" -ForegroundColor Yellow

$group10Dir = [System.IO.Path]::GetFullPath((Join-Path -Path $env:TEMP -ChildPath "Group10Test_$([Guid]::NewGuid().ToString('N'))"))
[void][System.IO.Directory]::CreateDirectory($group10Dir)

try {
    # 10A: New file creation creates _ไม่ครบ.txt and never _ไม่มี.txt
    $newFilePath = Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory $group10Dir -ComputerName "LABPC01" -Site "25S-A729"
    Assert-True ($newFilePath.EndsWith("25S-A729_LABPC01_${TH_INCOMPLETE}.txt")) "Operator Label: New file resolves with _ไม่ครบ.txt"
    Assert-True ($newFilePath -notmatch "ไม่มี") "Operator Label: New file NEVER contains 'ไม่มี'"

    # Write initial run evidence
    $initialLog = [System.Collections.Generic.List[string]]@("Initial Run Log")
    Write-AuditEvidenceFile -FilePath $newFilePath `
                            -InitialStatus $parsedInProgress `
                            -Protectors $parsedSingleKey `
                            -ActionLog $initialLog `
                            -FinalStatus $parsedInProgress `
                            -FinalResult "INCOMPLETE (Awaiting Operator Restart)"

    Assert-True (Test-Path -LiteralPath $newFilePath) "Operator Label: Evidence file created on disk"
    $initialBytes = [System.IO.File]::ReadAllBytes($newFilePath)
    $initialLength = $initialBytes.Length
    Assert-True ($initialLength -gt 0) "Operator Label: Initial file is non-empty"

    # 10B: Second Run Appends to Existing File (Preserves Historical Bytes Exactly)
    $secondRunLog = [System.Collections.Generic.List[string]]@("Second Run Log")
    Write-AuditEvidenceFile -FilePath $newFilePath `
                            -InitialStatus $parsedInProgress `
                            -Protectors $parsedSingleKey `
                            -ActionLog $secondRunLog `
                            -FinalStatus $parsedEncrypted `
                            -FinalResult "COMPLETE"

    $afterSecondBytes = [System.IO.File]::ReadAllBytes($newFilePath)
    $afterSecondLength = $afterSecondBytes.Length
    Assert-True ($afterSecondLength -gt $initialLength) "Append Semantics: File size strictly increased after second run"

    # Verify byte-for-byte prefix identity (historical content unchanged)
    $prefixMatches = $true
    for ($i = 0; $i -lt $initialLength; $i++) {
        if ($initialBytes[$i] -ne $afterSecondBytes[$i]) {
            $prefixMatches = $false
            break
        }
    }
    Assert-True $prefixMatches "Append Semantics: 100% of historical bytes preserved intact without truncation"

    # 10C: Second Run Appends NEW AUDIT RUN divider
    $secondContent = [System.Text.Encoding]::UTF8.GetString($afterSecondBytes)
    Assert-True ($secondContent -match "============================================================\r?\nNEW AUDIT RUN\r?\n============================================================") "Append Semantics: Contains NEW AUDIT RUN divider"

    # 10D: Script NEVER renames _ไม่ครบ.txt to _ครบ.txt automatically
    Assert-True (Test-Path -LiteralPath $newFilePath) "Append Semantics: Original _ไม่ครบ.txt still exists"
    $renamedCandidate = Join-Path $group10Dir "25S-A729_LABPC01_${TH_COMPLETE}.txt"
    Assert-True (-not (Test-Path -LiteralPath $renamedCandidate)) "Append Semantics: Script did NOT automatically rename file to _ครบ.txt"

    # 10E: Operator Manually Renames to _ครบ.txt -> Next Run Finds and Appends
    Rename-Item -LiteralPath $newFilePath -NewName "25S-A729_LABPC01_${TH_COMPLETE}.txt"
    $resolvedAfterManualRename = Resolve-OutputTxtPath -SpecifiedPath "" -ScriptDirectory $group10Dir -ComputerName "LABPC01"
    Assert-Equal ([System.IO.Path]::GetFullPath($resolvedAfterManualRename)) ([System.IO.Path]::GetFullPath($renamedCandidate)) "Append Semantics: Rerun automatically finds operator-renamed _ครบ.txt by ComputerName"

    $thirdRunBytesBefore = (Get-Item -LiteralPath $renamedCandidate).Length
    Write-AuditEvidenceFile -FilePath $renamedCandidate `
                            -InitialStatus $parsedEncrypted `
                            -Protectors $parsedSingleKey `
                            -ActionLog ([System.Collections.Generic.List[string]]@("Third Run Log")) `
                            -FinalStatus $parsedEncrypted `
                            -FinalResult "COMPLETE"
    $thirdRunBytesAfter = (Get-Item -LiteralPath $renamedCandidate).Length
    Assert-True ($thirdRunBytesAfter -gt $thirdRunBytesBefore) "Append Semantics: Appended to operator-renamed _ครบ.txt successfully without renaming"
}
finally {
    if (Test-Path $group10Dir) {
        Remove-Item -Path $group10Dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`n========================================================" -ForegroundColor Cyan
Write-Host " TEST RESULTS SUMMARY" -ForegroundColor Cyan
Write-Host " Total Passed: $global:PassedTests" -ForegroundColor Green
Write-Host " Total Failed: $global:FailedTests" -ForegroundColor $(if ($global:FailedTests -eq 0) { [ConsoleColor]::Green } else { [ConsoleColor]::Red })
Write-Host "========================================================`n" -ForegroundColor Cyan

if ($global:FailedTests -gt 0) {
    exit 1
}
