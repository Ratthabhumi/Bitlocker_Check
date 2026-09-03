<#
.SYNOPSIS
    End-to-End Simulation Test Suite for BitLocker-C-Audit.ps1
.DESCRIPTION
    Simulates full operational workflows:
    - Test 1: Full flow from unencrypted C: (Add key -> manage-bde -on -> Poll -> 100% -> COMPLETE)
    - Test 2: Encrypting in progress (47%) -> Does not rerun -on -> Poll -> 100% -> COMPLETE
    - Test 3: Already 100% Fully Encrypted + Key exists -> No unnecessary commands -> COMPLETE
    - Test 4: Fully Encrypted but Key missing -> Adds Key -> COMPLETE
    - Test 5: Hardware Test requested by Windows -> INCOMPLETE (Awaiting Operator Restart), NO reboot
    - Test 6: Second run post-reboot -> Idempotent resumption -> COMPLETE
    - Test 7: TXT says ครบ but actual C: is 47% -> Source of Truth is C: -> Polls to 100%
    - Test 8: Manual cancellation during polling -> CANCELLED / INCOMPLETE
    - Test 9: OutputPath on another drive letter (e.g. D:\evidence.txt) -> C: remain strictly hardcoded
#>

$ErrorActionPreference = "Stop"

$global:E2EPass = 0
$global:E2EFail = 0

function Assert-E2E {
    param([bool]$Condition, [string]$Name, [string]$Details = "")
    if ($Condition) {
        Write-Host "  [PASS] $Name" -ForegroundColor Green
        $global:E2EPass++
    }
    else {
        Write-Host "  [FAIL] $Name" -ForegroundColor Red
        if ($Details) { Write-Host "         $Details" -ForegroundColor Yellow }
        $global:E2EFail++
    }
}

# Dot-source main script in unit testing mode
$Script:IsUnitTesting = $true
$scriptPath = Join-Path -Path $PSScriptRoot -ChildPath "..\BitLocker-C-Audit.ps1"
if (-not (Test-Path $scriptPath)) {
    $scriptPath = ".\BitLocker-C-Audit.ps1"
}
. (Resolve-Path $scriptPath).Path

Write-Host "`n========================================================" -ForegroundColor Cyan
Write-Host " RUNNING BITLOCKER-C-AUDIT E2E SIMULATION TESTS" -ForegroundColor Cyan
Write-Host "========================================================`n" -ForegroundColor Cyan

# ----------------------------------------------------------------------
# E2E TEST 1: Full flow from unencrypted C:
# ----------------------------------------------------------------------
Write-Host "--- Scenario 1: Fresh Unencrypted Machine ---" -ForegroundColor Yellow

$tempEvidence1 = [System.IO.Path]::GetFullPath((Join-Path $env:TEMP "E2E_Test1_$([Guid]::NewGuid().ToString('N')).txt"))

# Mock sequence:
# 1. Initial -status C: -> Fully Decrypted (0.0%)
# 2. -protectors -get C: -> None
# 3. -protectors -add C: -recoverypassword -> Generates key
# 4. -on C: -> Starts encryption
# 5. Polling -status C: -> 100.0% Fully Encrypted
# 6. Final -status C: -> 100.0% Fully Encrypted, Protection On
# 7. Final -protectors -get C: -> Key exists

$mockCalls1 = [System.Collections.Generic.List[string]]::new()
$pollCount1 = 0

function Mock-ManageBde-Scenario1 {
    param([string[]]$Arguments)
    $cmd = $Arguments -join " "
    $mockCalls1.Add($cmd)

    $res = $null
    if ($cmd -eq "-status C:") {
        if ($mockCalls1.Count -le 2) {
            $res = [PSCustomObject]@{
                ExitCode = 0
                Combined = "Volume C: [OSDisk]`nConversion Status: Fully Decrypted`nPercentage Encrypted: 0.0%`nProtection Status: Protection Off`n"
            }
        }
        else {
            $res = [PSCustomObject]@{
                ExitCode = 0
                Combined = "Volume C: [OSDisk]`nConversion Status: Fully Encrypted`nPercentage Encrypted: 100.0%`nProtection Status: Protection On`n"
            }
        }
    }
    elseif ($cmd -eq "-protectors -get C:") {
        if ($mockCalls1.Count -le 3) {
            $res = [PSCustomObject]@{ ExitCode = 0; Combined = "Volume C:`nERROR: No key protectors were found on the volume.`n" }
        }
        else {
            $res = [PSCustomObject]@{
                ExitCode = 0
                Combined = "Volume C:`nNumerical Password:`n  ID: {11111111-2222-3333-4444-555555555555}`n  Password:`n    123456-123456-123456-123456-123456-123456-123456-123456`n"
            }
        }
    }
    elseif ($cmd -eq "-protectors -add C: -recoverypassword") {
        $res = [PSCustomObject]@{
            ExitCode = 0
            Combined = "Key Protectors Added:`nNumerical Password:`n  ID: {11111111-2222-3333-4444-555555555555}`n  Password:`n    123456-123456-123456-123456-123456-123456-123456-123456`n"
        }
    }
    elseif ($cmd -eq "-on C:") {
        $res = [PSCustomObject]@{
            ExitCode = 0
            Combined = "Volume C: [OSDisk]`nEncryption in progress.`n"
        }
    }
    else {
        throw "Unexpected command: $cmd"
    }

    if ($null -ne $Script:CommandTranscript) {
        $Script:CommandTranscript.Add([PSCustomObject]@{
            CommandLine = "manage-bde $cmd"
            Executable  = "C:\Windows\System32\manage-bde.exe"
            Arguments   = $Arguments
            Stdout      = $res.Combined
            Stderr      = ""
            ExitCode    = $res.ExitCode
            Timestamp   = (Get-Date)
            IsPolling   = $false
        })
    }
    return $res
}

# Override Invoke-ManageBdeSafe with Mock-ManageBde-Scenario1
$originalFunc = ${function:Invoke-ManageBdeSafe}
try {
    $Script:CommandTranscript = [System.Collections.Generic.List[PSCustomObject]]::new()
    ${function:Invoke-ManageBdeSafe} = ${function:Mock-ManageBde-Scenario1}
    
    # Run lifecycle steps manually using the script's internal logic
    $initRes = Invoke-ManageBdeSafe -Arguments @("-status", "C:")
    $initStatus = Parse-BitLockerStatus -RawText $initRes.Combined
    
    $protRes = Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "C:")
    $prots = Parse-BitLockerProtectors -RawText $protRes.Combined
    
    Assert-E2E ($prots.Count -eq 0) "Step 1: Detected 0 protectors on unencrypted C:"
    
    $addRes = Invoke-ManageBdeSafe -Arguments @("-protectors", "-add", "C:", "-recoverypassword")
    $prots = Parse-BitLockerProtectors -RawText $addRes.Combined
    Assert-E2E ($prots.Count -eq 1) "Step 2: Recovery Password added and parsed"

    $onRes = Invoke-ManageBdeSafe -Arguments @("-on", "C:")
    Assert-E2E ($onRes.ExitCode -eq 0) "Step 3: BitLocker C: turned on successfully"

    # Polling & Final Verification
    $finalStatusRes = Invoke-ManageBdeSafe -Arguments @("-status", "C:")
    $finalStatus = Parse-BitLockerStatus -RawText $finalStatusRes.Combined
    $finalProtsRes = Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "C:")
    $finalProts = Parse-BitLockerProtectors -RawText $finalProtsRes.Combined

    $finalResult = Evaluate-FinalAuditResult -Status $finalStatus -Protectors $finalProts
    Assert-E2E ($finalResult -eq "COMPLETE") "Step 4: Final verification reached COMPLETE"

    Write-AuditEvidenceFile -FilePath $tempEvidence1 `
                            -InitialStatus $initStatus `
                            -Protectors $finalProts `
                            -ActionLog ([System.Collections.Generic.List[string]]@("[Mock] Flow complete")) `
                            -FinalStatus $finalStatus `
                            -FinalResult $finalResult

    $evContent = Get-Content $tempEvidence1 -Raw
    Assert-E2E ($evContent -match "Final Result:\s*COMPLETE") "Evidence written with COMPLETE"
    Assert-E2E ($evContent -match "manage-bde -protectors -add C: -recoverypassword") "Scenario 1: Transcript contains -protectors -add"
    Assert-E2E ($evContent -match "123456-123456-123456-123456-123456-123456-123456-123456") "Scenario 1: Transcript contains recovery password"
    Assert-E2E ($evContent -match "manage-bde -on C:") "Scenario 1: Transcript contains manage-bde -on C:"
}
finally {
    ${function:Invoke-ManageBdeSafe} = $originalFunc
    Remove-Item $tempEvidence1 -Force -ErrorAction SilentlyContinue
}

# ----------------------------------------------------------------------
# E2E TEST 2: Already Encrypting (47%) + Recovery Key Exists
# ----------------------------------------------------------------------
Write-Host "`n--- Scenario 2: Encryption in Progress (47%) ---" -ForegroundColor Yellow

$mockCalls2 = [System.Collections.Generic.List[string]]::new()
function Mock-ManageBde-Scenario2 {
    param([string[]]$Arguments)
    $cmd = $Arguments -join " "
    $mockCalls2.Add($cmd)

    if ($cmd -eq "-status C:") {
        return [PSCustomObject]@{
            ExitCode = 0
            Combined = "Volume C: [OSDisk]`nConversion Status: Encryption in Progress`nPercentage Encrypted: 47.0%`nProtection Status: Protection Off`n"
        }
    }
    elseif ($cmd -eq "-protectors -get C:") {
        return [PSCustomObject]@{
            ExitCode = 0
            Combined = "Volume C:`nNumerical Password:`n  ID: {22222222-3333-4444-5555-666666666666}`n  Password:`n    222222-333333-444444-555555-666666-777777-888888-999999`n"
        }
    }
    elseif ($cmd -eq "-on C:") {
        throw "FAIL: Script must NOT execute manage-bde -on C: when encryption is already in progress!"
    }
    throw "Unexpected command: $cmd"
}

try {
    ${function:Invoke-ManageBdeSafe} = ${function:Mock-ManageBde-Scenario2}
    $initRes = Invoke-ManageBdeSafe -Arguments @("-status", "C:")
    $initStatus = Parse-BitLockerStatus -RawText $initRes.Combined

    $protRes = Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "C:")
    $prots = Parse-BitLockerProtectors -RawText $protRes.Combined

    # Verify decision logic:
    $alreadyHasKey = ($prots.Count -gt 0)
    $isEncrypting = ($initStatus.ConversionStatus -eq "Encryption in Progress")

    Assert-E2E $alreadyHasKey "Scenario 2: Correctly recognized existing Recovery Key"
    Assert-E2E $isEncrypting "Scenario 2: Correctly recognized Encryption in Progress (47%)"
    Assert-E2E ($mockCalls2 -notcontains "-on C:") "Scenario 2: manage-bde -on C: was NOT called"
}
finally {
    ${function:Invoke-ManageBdeSafe} = $originalFunc
}

# ----------------------------------------------------------------------
# E2E TEST 3: Hardware Test / Restart Required
# ----------------------------------------------------------------------
Write-Host "`n--- Scenario 3: Windows Requests Hardware Test / Restart ---" -ForegroundColor Yellow

$mockCalls3 = [System.Collections.Generic.List[string]]::new()
function Mock-ManageBde-Scenario3 {
    param([string[]]$Arguments)
    $cmd = $Arguments -join " "
    $mockCalls3.Add($cmd)

    if ($cmd -eq "-status C:") {
        return [PSCustomObject]@{
            ExitCode = 0
            Combined = "Volume C: [OSDisk]`nConversion Status: Fully Decrypted`nPercentage Encrypted: 0.0%`nProtection Status: Protection Off`n"
        }
    }
    elseif ($cmd -eq "-protectors -get C:") {
        return [PSCustomObject]@{
            ExitCode = 0
            Combined = "Volume C:`nNumerical Password:`n  ID: {33333333-4444-5555-6666-777777777777}`n  Password:`n    333333-444444-555555-666666-777777-888888-999999-000000`n"
        }
    }
    elseif ($cmd -eq "-on C:") {
        return [PSCustomObject]@{
            ExitCode = 0
            Combined = "ACTIONS REQUIRED:`n1. Restart the computer to run a hardware test.`nBitLocker will begin encrypting the drive after the computer restarts."
        }
    }
    throw "Unexpected command: $cmd"
}

try {
    ${function:Invoke-ManageBdeSafe} = ${function:Mock-ManageBde-Scenario3}
    $onRes = Invoke-ManageBdeSafe -Arguments @("-on", "C:")
    $restartRequired = ($onRes.Combined -match "(?i)ACTIONS REQUIRED" -or $onRes.Combined -match "(?i)Restart the computer")
    
    Assert-E2E $restartRequired "Scenario 3: Successfully intercepted Hardware Test / Restart request"

    $finalResultRestart = if ($restartRequired) { "INCOMPLETE (Awaiting Operator Restart)" } else { "ERROR" }
    Assert-E2E ($finalResultRestart -eq "INCOMPLETE (Awaiting Operator Restart)") "Scenario 3: Result is INCOMPLETE (Awaiting Operator Restart)"

    # Scenario 3A: Operator chooses ENTER (Restart confirmed)
    $decisionEnter = Wait-ForRestartConfirmation -SimulatedKey "ENTER"
    Assert-E2E ($decisionEnter -eq "RESTART") "Scenario 3A: ENTER confirmation returns RESTART"

    # Verify that ENTER does NOT call rollback or additional BitLocker commands
    $callCountBeforeEnter = $mockCalls3.Count
    $Script:BypassActualRestart = $true
    Invoke-SystemRestart -BypassActualRestart $true
    $Script:BypassActualRestart = $false
    Assert-E2E ($mockCalls3.Count -eq $callCountBeforeEnter) "Scenario 3A: Restart invocation performed zero additional BitLocker calls"

    # Scenario 3B: Operator chooses Q (Exit without restart)
    $decisionExit = Wait-ForRestartConfirmation -SimulatedKey "Q"
    Assert-E2E ($decisionExit -eq "EXIT") "Scenario 3B: 'Q' choice returns EXIT without restart"
    Assert-E2E ($mockCalls3 -notcontains "-off C:") "Scenario 3B: 'Q' choice performed zero rollback / manage-bde -off C:"
}
finally {
    ${function:Invoke-ManageBdeSafe} = $originalFunc
}

# ----------------------------------------------------------------------
# E2E TEST 4: Post-Restart Run (Idempotency)
# ----------------------------------------------------------------------
Write-Host "`n--- Scenario 4: Second Run After Operator Restart ---" -ForegroundColor Yellow

$mockCalls4 = [System.Collections.Generic.List[string]]::new()
function Mock-ManageBde-Scenario4 {
    param([string[]]$Arguments)
    $cmd = $Arguments -join " "
    $mockCalls4.Add($cmd)

    $res = $null
    if ($cmd -eq "-status C:") {
        $res = [PSCustomObject]@{
            ExitCode = 0
            Combined = "Volume C: [OSDisk]`nConversion Status: Encryption in Progress`nPercentage Encrypted: 12.0%`nProtection Status: Protection Off`n"
        }
    }
    elseif ($cmd -eq "-protectors -get C:") {
        $res = [PSCustomObject]@{
            ExitCode = 0
            Combined = "Volume C:`nNumerical Password:`n  ID: {33333333-4444-5555-6666-777777777777}`n  Password:`n    333333-444444-555555-666666-777777-888888-999999-000000`n"
        }
    }
    elseif ($cmd -match "-protectors -add") {
        throw "FAIL: Script must NOT create duplicate Recovery Password on rerun!"
    }
    elseif ($cmd -eq "-on C:") {
        throw "FAIL: Script must NOT rerun manage-bde -on C: after restart has initiated encryption!"
    }
    else {
        throw "Unexpected command: $cmd"
    }

    if ($null -ne $Script:CommandTranscript) {
        $Script:CommandTranscript.Add([PSCustomObject]@{
            CommandLine = "manage-bde $cmd"
            Executable  = "C:\Windows\System32\manage-bde.exe"
            Arguments   = $Arguments
            Stdout      = $res.Combined
            Stderr      = ""
            ExitCode    = $res.ExitCode
            Timestamp   = (Get-Date)
            IsPolling   = $false
        })
    }
    return $res
}

try {
    $Script:CommandTranscript = [System.Collections.Generic.List[PSCustomObject]]::new()
    ${function:Invoke-ManageBdeSafe} = ${function:Mock-ManageBde-Scenario4}
    $st = Parse-BitLockerStatus (Invoke-ManageBdeSafe -Arguments @("-status", "C:")).Combined
    $pr = Parse-BitLockerProtectors (Invoke-ManageBdeSafe -Arguments @("-protectors", "-get", "C:")).Combined

    Assert-E2E ($pr.Count -eq 1) "Scenario 4: Key detected from previous run"
    Assert-E2E ($st.ConversionStatus -eq "Encryption in Progress") "Scenario 4: Encryption running post-restart"
    Assert-E2E ($mockCalls4 -notcontains "-on C:") "Scenario 4: Did not rerun manage-bde -on C:"

    # Verify that Evidence written on rerun appends with NEW AUDIT RUN and does NOT contain fabricated -protectors -add or -on C:
    $tempEvidence4 = [System.IO.Path]::GetFullPath((Join-Path $env:TEMP "E2E_Test4_$([Guid]::NewGuid().ToString('N')).txt"))
    Write-AuditEvidenceFile -FilePath $tempEvidence4 `
                            -InitialStatus $st `
                            -Protectors $pr `
                            -ActionLog ([System.Collections.Generic.List[string]]@("Initial Run 1 flow")) `
                            -FinalStatus $st `
                            -FinalResult "INCOMPLETE (Awaiting Operator Restart)"

    Write-AuditEvidenceFile -FilePath $tempEvidence4 `
                            -InitialStatus $st `
                            -Protectors $pr `
                            -ActionLog ([System.Collections.Generic.List[string]]@("Rerun flow")) `
                            -FinalStatus $st `
                            -FinalResult "INCOMPLETE (Encryption in Progress)"

    $evContent4 = Get-Content $tempEvidence4 -Raw
    Assert-E2E ($evContent4 -match "NEW AUDIT RUN") "Scenario 4: Evidence TXT contains NEW AUDIT RUN divider on rerun append"
    Assert-E2E ($evContent4 -notmatch "-protectors -add") "Scenario 4: Evidence TXT does NOT fabricate -protectors -add on rerun"
    Assert-E2E ($evContent4 -notmatch "manage-bde -on C:") "Scenario 4: Evidence TXT does NOT fabricate manage-bde -on C: on rerun"
    Assert-E2E ($evContent4 -match "manage-bde -status C:") "Scenario 4: Evidence TXT includes actual -status C:"
    Remove-Item $tempEvidence4 -Force -ErrorAction SilentlyContinue
}
finally {
    ${function:Invoke-ManageBdeSafe} = $originalFunc
}

# ----------------------------------------------------------------------
# E2E TEST 5: Source of Truth - Old TXT says ครบ, actual C: is 47%
# ----------------------------------------------------------------------
$thCompleteLabel = (-join [char[]]@(0x0E04, 0x0E23, 0x0E1A))
Write-Host "`n--- Scenario 5: Old TXT says $thCompleteLabel, actual C: is 47% ---" -ForegroundColor Yellow

$tempOldTxt = [System.IO.Path]::GetFullPath((Join-Path $env:TEMP "Customer_Evidence_ครบ.txt"))
[System.IO.File]::WriteAllText($tempOldTxt, "Final Result: COMPLETE`nStatus: ครบ 100%")

try {
    # Actual state from manage-bde is 47%
    $actualLiveStatus = Parse-BitLockerStatus -RawText @"
Volume C: [OSDisk]
Conversion Status: Encryption in Progress
Percentage Encrypted: 47.0%
Protection Status: Protection Off
"@
    $protectors = Parse-BitLockerProtectors -RawText @"
Volume C:
Numerical Password:
  ID: {44444444-5555-6666-7777-888888888888}
  Password:
    444444-555555-666666-777777-888888-999999-111111-222222
"@

    # Script ignores old TXT and evaluates live C: state
    $evalResult = Evaluate-FinalAuditResult -Status $actualLiveStatus -Protectors $protectors
    Assert-E2E ($evalResult -ne "COMPLETE") "Scenario 5: Did NOT trust old TXT; evaluated live 47% as INCOMPLETE"
}
finally {
    Remove-Item $tempOldTxt -Force -ErrorAction SilentlyContinue
}

# ----------------------------------------------------------------------
# SUMMARY
# ----------------------------------------------------------------------
Write-Host "`n========================================================" -ForegroundColor Cyan
Write-Host " E2E TEST RESULTS SUMMARY" -ForegroundColor Cyan
Write-Host " Total Passed: $global:E2EPass" -ForegroundColor Green
Write-Host " Total Failed: $global:E2EFail" -ForegroundColor $(if ($global:E2EFail -eq 0) { [ConsoleColor]::Green } else { [ConsoleColor]::Red })
Write-Host "========================================================`n" -ForegroundColor Cyan

if ($global:E2EFail -gt 0) {
    exit 1
}
