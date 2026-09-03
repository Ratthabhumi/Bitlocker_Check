# BitLocker C: Audit & Completion Utility

A portable field automation tool designed to audit, enforce, and verify BitLocker drive encryption on volume `C:` for Windows customer machines, deployable via USB Flash Drive.

---

## 🔒 Safety & Security Invariants

- **Strict Target Scope (C: ONLY):** Hardcoded and restricted to volume `C:`. Modifying any other drive (`D-Z:`) is strictly blocked with security exceptions.
- **5-Point Complete Criteria:**
  1. Target Drive: `C:`
  2. Percentage Encrypted: `100.0%`
  3. Conversion Status: `Fully Encrypted`
  4. Recovery Password Protector: `YES`
  5. Protection Status: `Protection On`
- **Interactive Restart Enforcement:** If Windows requires a hardware test, the script saves evidence first, prompts for confirmation, and requires an explicit `ENTER` keypress. Silent or automated reboots are strictly forbidden.
- **Zero Rollback Policy:** Exiting with `Q` or `Ctrl+C` cleanly aborts the script without modifying BitLocker state or disabling encryption.
- **Strict Append Semantics:** Existing evidence files are matched by ComputerName and appended with a `NEW AUDIT RUN` divider. Historical bytes are preserved intact without automated truncation or renaming.
- **Operator Review Label Architecture:** Newly created evidence files start with the suffix `_ไม่ครบ.txt`. The operator independently reviews live `manage-bde` status before manually renaming to `_ครบ.txt`.

---

## 📁 Repository Structure

```text
├── BitLocker-C-Audit.bat          # Standalone All-in-One launcher & audit engine (Single-file field deployment)
├── BitLocker-C-Audit.ps1          # Core BitLocker audit controller script (Modular)
├── Run-BitLocker-Audit.bat        # UAC elevation launcher for modular deployment
├── Tests/
│   ├── BitLocker-C-Audit.Tests.ps1     # Unit, logic, security, and invariant tests (74 tests)
│   └── BitLocker-C-Audit.E2E.Tests.ps1 # End-to-End lifecycle simulation scenarios (25 tests)
├── .gitattributes                 # Windows CRLF line-ending enforcement
├── .gitignore                     # Leak prevention (blocks *.txt evidence and logs)
└── README.md                      # Project documentation
```

---

## 🚀 Usage

### Option A: Standalone All-in-One (Recommended for Field Operators)
Copy only `BitLocker-C-Audit.bat` to your target directory (e.g. USB drive or log folder) and **Double-click** it.
It automatically requests Administrator elevation, sets UTF-8 encoding, commits the Recovery Key immediately, and executes the audit without needing any companion `.ps1` file.

### Option B: Modular Execution
Right-click `Run-BitLocker-Audit.bat` and select **Run as Administrator**, or launch from an elevated PowerShell console:

```powershell
.\BitLocker-C-Audit.ps1
```

#### Optional Parameters
```powershell
# Specify a known site identifier (defaults to 25S-XXX if omitted)
.\BitLocker-C-Audit.ps1 -Site "25S-A729"

# Specify an explicit output evidence path
.\BitLocker-C-Audit.ps1 -OutputPath "D:\Audits\Audit_PW0H1GWN.txt"
```

---

## 🧪 Running Automated Tests

Run the full 99-test regression suite locally:

```powershell
# Unit, Security, and Invariant Tests (74 tests)
powershell.exe -ExecutionPolicy Bypass -File ".\Tests\BitLocker-C-Audit.Tests.ps1"

# End-to-End Simulation Tests (25 tests)
powershell.exe -ExecutionPolicy Bypass -File ".\Tests\BitLocker-C-Audit.E2E.Tests.ps1"
```
