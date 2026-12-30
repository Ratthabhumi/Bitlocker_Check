# BitLocker C: audit

A Windows tool, run from a USB drive, that turns on BitLocker for drive `C:`, waits for encryption to finish, and saves a text file as evidence of the result.

## Problem

Encrypting a batch of customer machines by hand means repeating the same steps on each one: check the status, add a recovery password, start encryption, restart, check again, and write everything down. It is easy to miss a step or lose a recovery key. This tool does the steps in a fixed order and saves the evidence, including the recovery key, before the long wait begins.

## How it works

```mermaid
flowchart TD
    start["Run as administrator"] --> status["Read the live status of C:"]
    status --> key{"Recovery password<br>exists?"}
    key -->|no| add["Add one"]
    key -->|yes| state
    add --> state{"Already encrypted?"}
    state -->|yes| verify["Read the status again<br>and check five conditions"]
    state -->|encrypting| save
    state -->|no| on["Turn BitLocker on"]
    on -->|restart needed| ask["Save evidence, then ask<br>before restarting"]
    on -->|started| save["Save evidence"]
    save --> wait["Check progress until 100%"]
    wait --> verify
    verify --> result["Write the final result"]
```

A machine counts as **complete** only when all five are true: the drive is `C:`, it is 100% encrypted, its status is "Fully Encrypted", it has a recovery password, and protection is on.

## Safety rules

- It only works on `C:`. A command for any other drive is blocked with an error.
- It never restarts the computer by itself. The operator has to press Enter.
- Cancelling with `Q` or `Ctrl+C` stops the script. It does not decrypt the drive or turn protection off, and Windows may carry on encrypting in the background.
- An existing recovery password is kept. The tool does not add a second one.
- Evidence files are added to, never overwritten or renamed. New ones end in `_ไม่ครบ.txt` ("incomplete"), and the operator renames the file after checking the machine.

> **The evidence files contain real recovery keys.** Store them like passwords. `.gitignore` blocks every `.txt` file so they cannot be committed by accident.

## Requirements

Windows with BitLocker (`manage-bde`), Windows PowerShell, and administrator rights.

## Usage

**One file.** Copy `BitLocker-C-Audit.bat` to the USB drive and double-click it. It asks for administrator rights and needs no other file.

**Script version.** Run `Run-BitLocker-Audit.bat`, or from an elevated PowerShell window:

```powershell
.\BitLocker-C-Audit.ps1

# With a site code for the evidence file name (default: 25S-XXX)
.\BitLocker-C-Audit.ps1 -Site "SITE-01"

# With an exact file for the evidence
.\BitLocker-C-Audit.ps1 -OutputPath "D:\Audits\Audit_PC-01.txt"
```

## Tests

```powershell
powershell.exe -ExecutionPolicy Bypass -File ".\Tests\BitLocker-C-Audit.Tests.ps1"       # 74 unit and safety tests
powershell.exe -ExecutionPolicy Bypass -File ".\Tests\BitLocker-C-Audit.E2E.Tests.ps1"   # 25 simulated runs
```

The end-to-end tests simulate `manage-bde`, so they do not encrypt a real drive. There is no CI. Run both on Windows before changing the script.

## Limitations

- Only drive `C:`.
- The status is read from the text that `manage-bde` prints, which the parser expects in English.
- Evidence is a local text file. Nothing is sent to a server or to Active Directory.

## Files

| File | Purpose |
|---|---|
| `BitLocker-C-Audit.bat` | Everything in one file, for field use |
| `BitLocker-C-Audit.ps1` | The same audit as a script |
| `Run-BitLocker-Audit.bat` | Starts the script with administrator rights |
| `Tests/` | Unit tests and simulated runs |
