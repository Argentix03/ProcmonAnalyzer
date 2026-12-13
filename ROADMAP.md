# ProcmonAnalyzer: Master Research & Architecture Roadmap (Rev 4.2 — adds §4.0 Read-Side Surface)

This roadmap unifies the **Security Assumptions, Telemetry & MCP Architecture Roadmap** and the **Windows Permissions, ACLs & Subsystem Taxonomy Roadmap** into a single blueprint for evolving [ProcmonAnalyzer](.).

---

## 1. Architectural Overview & Pipeline Evolution (`Rev 3.3` → `Rev 4.0`)

Currently, `ProcmonAnalyzer` operates a 3-stage funnel ([CaptureNativeTrace.ps1](skills/Capture-NativeTrace/scripts/CaptureNativeTrace.ps1) → [ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1) → [AnalyzeExecutionLeads.ps1](skills/Analyze-ExecutionLeads/scripts/AnalyzeExecutionLeads.ps1)) that evaluates **File System** and **Registry** paths against three token perspectives (`LowPriv`, `MediumILAdmin`, `HighILAdmin`).

```mermaid
flowchart LR
    subgraph Current["Current Pipeline (Rev 3.3)"]
        A["Procmon CSV / NativeTrace ETW<br/>(File + Registry only)"] --> B["ParseProcmonTraceTestWritablePaths.ps1<br/>Mask: 0x6 (WriteData|AppendData)<br/>Perspectives: Low / MedAdmin / HighAdmin"]
        B --> C["AnalyzeExecutionLeads.ps1<br/>20+ Path/Reg Primitives"]
    end

    subgraph Proposed["Expanded Telemetry, Permission & Assumption Surface (Rev 4.0)"]
        D["Extended Rights & Ancestor Walk<br/>(WRITE_DAC, WRITE_OWNER, DELETE,<br/>FILE_DELETE_CHILD, KEY_CREATE_LINK,<br/>Live Pipe DACLs, True Mandatory Labels)"]
        E["IPC & RPC Subsystems<br/>(RPC Interfaces/Callbacks, ALPC Ports,<br/>DCOM Launch/Access SDs, WMI SDs)"]
        F["Kernel & Runtime Objects<br/>(Process/Thread/Token Handles, SCM/Task SDs,<br/>OM Sections/WNF, Device Objects, UIPI)"]
        G["Deep Trace Telemetry<br/>(Call Stacks/RVAs, Process Create/CmdLine,<br/>ShareMode/Disposition/Backup Flags,<br/>Intra-Thread TOCTOU Sequences)"]
        D --> C
        E --> C
        F --> C
        G --> C
    end

    subgraph Verification["Automated Static & Dynamic Verification (MCP Layer)"]
        C --> H["Static Pre-Verification<br/>(Official Hex-Rays IDA MCP +<br/>NtApiDotNet / OleViewDotNet)"]
        H --> I["Dynamic UI & Trigger Drive<br/>(Windows-MCP / UIA + SystemAccessMCP +<br/>Chrome DevTools MCP)"]
        I --> J["Live Breakpoint / TTD Proof<br/>(Official WinDbg MCP / x64dbg MCP)"]
    end
```

---

## 2. Unverified Security Assumptions (Turning Broken Assumptions into 0-Day Leads)

Both target software developers and our current heuristic engine make implicit security assumptions about filesystem, registry, and loader behavior. Automatically detecting where those assumptions fail is one of the highest-signal ways to uncover 0-day vulnerabilities.

### 2.1 Assumption: *"Opening the leaf with `FILE_FLAG_OPEN_REPARSE_POINT` prevents path redirection"*
- **Why developers assume it's safe:** The privileged service passes `FILE_FLAG_OPEN_REPARSE_POINT` (or `FILE_OPEN_REPARSE_POINT`) when opening `C:\ProgramData\Vendor\Logs\SubDir\app.log`, assuming the kernel will not follow a junction or symlink.
- **Why that assumption fails:** `FILE_OPEN_REPARSE_POINT` **only inhibits reparse behavior on the final path component (`app.log`)**. The NT Object Manager and I/O Manager still transparently traverse junctions and Object Manager symlinks on **every intermediate parent directory** (`Vendor\`, `Logs\`, `SubDir\`).
- **How our analyzer currently misses it:**
  - In [ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1) and [AnalyzeExecutionLeads.ps1](skills/Analyze-ExecutionLeads/scripts/AnalyzeExecutionLeads.ps1), if `AllOpenReparsePoint = $true` on the leaf path, the analyzer demotes the lead to the cognitive queue (`OpenReparsePoint_AlwaysSet`) as "mitigated."
  - **The Fix / New Lead Class (`Parent_Directory_Reparse_Bypass`):** Walk the ancestor chain of every privileged open. Even if `AllOpenReparsePoint = $true` on `C:\ProgramData\Vendor\Logs\SubDir\app.log`, if a non-admin can delete/rename or create `SubDir` (or `Logs`) and replace that **ancestor directory** with a junction to `\RPC Control`, the leaf's `FILE_OPEN_REPARSE_POINT` flag is completely bypassed.

### 2.2 Assumption: *"Verifying a binary's Authenticode signature before `LoadLibrary` / `CreateProcess` prevents tampering"*
- **Why developers assume it's safe:** An updater, service, or installer stages a DLL/EXE/MSI in a user-writable directory (`%TEMP%`, `C:\ProgramData\<Vendor>\Updates\`), calls `WinVerifyTrust` / `CryptQueryObject`, confirms a valid vendor signature, and then calls `CreateProcessAsUserW` or `LoadLibraryExW`.
- **Why that assumption fails:** Unless the privileged process holds an **exclusive lock (`ShareMode` without `Write`/`Delete`)** on the file handle from before `WinVerifyTrust` until *after* the image section is mapped by `NtCreateSection(SEC_IMAGE)`, a low-privileged user can place an opportunistic lock (oplock) or swap a junction/file between the verification read and the execution open.
- **How to detect it automatically (`Signature_TOCTOU_Bypass`):**
  - Detect paths in writable directories where a privileged process performs `CreateFile` + `ReadFile` (often accompanied by `CryptCATAdmin*` / catalog reads or `ShareMode: Read, Write, Delete`), followed by `CloseFile`, followed by `Load Image` or `Process Create` on the same path.

### 2.3 Assumption: *"Checking `GetFileAttributes` for `FILE_ATTRIBUTE_REPARSE_POINT` before opening is safe"*
- **Why developers assume it's safe:** Code calls `GetFileAttributesW(path)` (recorded in Procmon as `QueryOpen` or `CreateFile` with `Desired Access: Read Attributes, Options: Open Reparse Point`), checks `(attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0`, and then calls `CreateFileW(path, GENERIC_WRITE, ...)` without `FILE_FLAG_OPEN_REPARSE_POINT`.
- **Why that assumption fails:** Classic check-then-use race condition (won deterministically with a directory oplock).
- **How to detect it automatically (`CheckThenUse_Reparse_TOCTOU`):** With our `AnyOpenReparsePoint` vs `AllOpenReparsePoint` split, any path where `AnyOpenReparsePoint -eq $true -and AllOpenReparsePoint -eq $false` on the **same process/thread** within a short temporal window is a prime candidate for a Check-Then-Use Reparse Race — it should be **boosted** in priority rather than treated with a caveat.

### 2.4 Assumption: *"Recursive cleanup / deletion of temp or log files doesn't write attacker bytes, so it isn't LPE"*
- **Why developers assume it's safe:** A SYSTEM maintenance service deletes old `.tmp` / `.log` / `.etl` files in a writable directory (`DeleteFileW` / `RemoveDirectoryW` / `FILE_FLAG_DELETE_ON_CLOSE`).
- **Why that assumption fails:** Arbitrary file/folder deletion as SYSTEM is a **first-class LPE primitive** on Windows via the standard **`C:\Config.Msi` rollback chain** (redirecting a folder/file delete via `QueryDirectory` oplock + junction + `\RPC Control` symlink to delete `C:\Config.Msi::$INDEX_ALLOCATION`, recreating `C:\Config.Msi` with a weak DACL, and planting an `.rbs`/`.rbf` rollback script triggered by `msiexec`).
- **How our analyzer currently misses it:**
  - `Get-OperationDirection` in [AnalyzeExecutionLeads.ps1](skills/Analyze-ExecutionLeads/scripts/AnalyzeExecutionLeads.ps1#L71-L106) merges `SetDispositionInformationFile` / `SetDispositionInformationEx` into generic `"Write"` (`Rule 6: Oplock_ArbitraryWrite`), and ignores `Options: Delete On Close` and `Desired Access: Delete` inside `CreateFile`.
  - **The Fix / New Lead Class (`Arbitrary_Delete_ConfigMsi_LPE`):** Explicitly parse `Desired Access: Delete`, `Options: Delete On Close`, and `SetDispositionInformationFile` / `SetDispositionInformationEx` into a dedicated `Delete` operation direction and `Arbitrary_Delete_ConfigMsi_LPE` primitive.

### 2.5 Assumption: *"Setting ACLs (`SetSecurityFile` / `icacls`) on a file inside an app directory only modifies that app file"*
- **Why developers assume it's safe:** Many services and installers self-heal permissions on startup by calling `SetNamedSecurityInfoW` or `icacls` on `C:\ProgramData\Vendor\data.db` to grant `Users:(M)` or `Everyone:(F)`.
- **Why that assumption fails:** `SetNamedSecurityInfoW` opens the target path with `WRITE_DAC` **without `FILE_FLAG_OPEN_REPARSE_POINT`**. If a low-priv user can replace a parent folder with a junction + Object Manager symlink pointing to `C:\Windows\System32\WindowsCoreDeviceInfo.dll` (or a service binary), the privileged service overwrites the DACL of a `System32` binary to grant `Users:(M)`.
- **How our analyzer currently misses it:**
  - `SetSecurityFile` and `RegSetInfoKey` (`Desired Access: Write DAC / Write Owner`) are currently folded into generic `"Write"`.
  - **The Fix / New Lead Class (`Arbitrary_DACL_Overwrite`):** Flag any privileged `SetSecurityFile` or `Desired Access: Write DAC / Write Owner` on a path with a user-writable ancestor as **Critical (`Arbitrary_DACL_Overwrite`)**.

### 2.6 Assumption: *"Impersonating the client (`Impersonating: DOMAIN\User`) makes the file/registry operation safe"*
- **Why developers assume it's safe:** The service calls `ImpersonateNamedPipeClient` or `RpcImpersonateClient` before opening the path.
- **Where that assumption fails:**
  1. **`Open For Backup` (`FILE_OPEN_FOR_BACKUP_INTENT`):** If the thread token (or primary token after revert) holds `SeBackupPrivilege` or `SeRestorePrivilege` and passes `FILE_FLAG_BACKUP_SEMANTICS` / `FILE_OPEN_FOR_BACKUP_INTENT` (visible in Procmon `Detail` as `Open For Backup`), **the kernel bypasses the DACL check completely**.
  2. **Impersonation Drop (`Identification` → `SYSTEM` Fallback):** If the client connects with `SecurityIdentification` or `Anonymous` SQOS, or `RpcImpersonateClient` fails and the service does not check the return code, the thread falls back to its primary `SYSTEM` token; or the service reads a path while impersonating and performs the subsequent action after `RevertToSelf()`.
  3. **Same-Hive `REG_LINK` Pivot During Impersonation:** While impersonating `User`, the service writes a "trusted" status flag or policy value into `HKCU\Software\Vendor\State`. Because `User` owns `HKCU`, `User` can turn `HKCU\Software\Vendor\State` into a `REG_LINK` pointing to `HKCU\Environment` (`windir`) or `HKCU\Software\Classes\ms-settings\Shell\Open\command`, turning a restricted value write into an arbitrary `HKCU` write or UAC bypass.

### 2.7 Assumption: *"Loading a DLL by absolute path (`C:\Program Files\Vendor\app.dll`) prevents DLL hijacking"*
- **Why developers assume it's safe:** The caller passes a fully qualified path in `C:\Program Files\...` to `LoadLibraryW`.
- **Why that assumption fails:**
  1. **Transitive Imports Without `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`:** Unless `LoadLibraryExW` is called with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`, any secondary DLL imported by `app.dll` that is not in `System32` is searched in the process's **Current Working Directory (`CWD`)** and system/user **`PATH`**.
  2. **The `.local` DotLocal Trick:** Even when `app.exe` is in `C:\Program Files\Vendor\`, if `app.exe.local` exists (or the folder is writable to `MediumILAdmin` / `LowPriv`), `LoadLibrary` calls redirect first to `app.exe.local\`.
  3. **KnownDlls Exclusion:** Developers assume standard Windows DLLs (`version.dll`, `winhttp.dll`, `wtsapi32.dll`, `dbghelp.dll`, `cryptsp.dll`, `userenv.dll`, `profapi.dll`) are in `\KnownDlls`. They are **not** in `\KnownDlls`, so any privileged binary running from a writable directory or searching `PATH` will load them from the writable directory.

### 2.8 Assumption: *"Reading a registry value from a writable key is safe if the code only reads a string/number"*
- **Why developers assume it's safe:** The service reads `HKCU\Software\Vendor\Port` or a permissive `HKLM\SOFTWARE\Vendor\Config` value.
- **Why that assumption fails:**
  1. **`REG_SZ` → `REG_EXPAND_SZ` Type Confusion:** If the C/C++ service calls `RegQueryValueExW` (instead of `RegGetValueW(..., RRF_RT_REG_SZ | RRF_NOEXPAND, ...)`), or if a .NET/PowerShell service calls `RegistryKey.GetValue()`, changing a `REG_SZ` value to `REG_EXPAND_SZ` forces automatic environment variable expansion, or changing it to `REG_BINARY` / un-null-terminated `REG_SZ` triggers string over-reads in C/C++ callers.
  2. **TOCTOU Buffer Overflow on `BUFFER OVERFLOW` Size Queries:** In Procmon, C/C++ services almost always issue two consecutive `RegQueryValue` calls: the first returns `BUFFER OVERFLOW` with `Length: <N>` in `Detail`, the caller allocates `<N>` bytes on the heap, and the second `RegQueryValue` reads the data. If the key is user-writable, racing the two calls (expanding the value size between Call 1 and Call 2) leads to heap corruption in the privileged service.

---

## 3. Critical Blind Spots in Already-Collected Domains (File, Registry, Pipes & Perspectives)

Before adding a single new ETW provider, the existing parser ([ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1)) drops high-value leads inside the File, Registry, and Named Pipe data it already ingests:

1. **Narrow Access Mask (`0x6` Only) in `Invoke-DaclEvaluation` ([ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1#L622-L623))**:
   - Currently, the parser only tests `WriteData | AppendData` (`0x6` for FS) and `SetValue | CreateSubKey` (`0x6` for Registry).
   - **Missed Primitive — `WRITE_DAC` (`0x00040000`) & `WRITE_OWNER` (`0x00080000`)**: A principal with zero `0x6` write bits can still have `WriteDacl` or `WriteOwner` (or be the `Owner` in `$acl.Owner`, which implicitly grants `WRITE_DAC` unless restricted by an explicit `S-1-3-4` `OWNER_RIGHTS` ACE).
   - **Missed Primitive — Delete + Recreate (`DELETE` `0x00010000` on File + `FILE_ADD_FILE` `0x0002` on Parent, or `FILE_DELETE_CHILD` `0x0040` on Parent) & Full Ancestor Walk**: At [ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1#L920-L950), if `[System.IO.File]::Exists($TargetPath)` is true, the parser checks *only* the leaf file's DACL. In Windows:
     - If a low-priv user lacks `WriteData` on `C:\ProgramData\Vendor\app.dll`, but has `DELETE` on the file (or `FILE_DELETE_CHILD` `0x40` on `C:\ProgramData\Vendor\`) plus `CreateFiles` (`0x2`) on the directory, they can delete or rename-away the root-owned file and plant a malicious replacement!
     - Furthermore, if *any* ancestor directory (`C:\ProgramData\Vendor\SubDir`) is modifiable/deletable by a low-priv user, the user can rename or junction-swap the entire ancestor folder even when the leaf file is locked down to `SYSTEM:(F)`.
   - **Missed Primitive — `KEY_CREATE_LINK` (`0x0020`) on Registry Keys**: Planting a `REG_LINK` (`Registry_Coercion`, Rule 10) requires `KEY_CREATE_LINK` (`0x0020`) + `KEY_SET_VALUE` (`0x0002`).
   - **Missed Primitive — `FILE_WRITE_ATTRIBUTES` (`0x0100`)**: Required for timestamp/attribute manipulation and involved in certain reparse/oplock state transitions.

2. **Named Pipes Hardcoded as Writable ([ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1#L912-L925))**:
   - Every `\\.\pipe\*` path is currently stamped `WritableByLowPriv = $true` (`AclSource = "named-pipe-namespace"`).
   - This conflates two completely different primitives:
     - **Unbound Pipe (`Result = NAME NOT FOUND`)**: True server-plant candidate (governed by `\Device\NamedPipe\` granting `FILE_CREATE_PIPE_INSTANCE`).
     - **Active Pipe (`Result = SUCCESS`)**: Must query the **live pipe's DACL**:
       - **`FILE_CREATE_PIPE_INSTANCE` (`0x0004`) granted to LowPriv on an active SYSTEM pipe**: Allows a low-priv attacker to spin up a secondary server instance of a live SYSTEM pipe and hijack the next connecting client (`Pipe_Instance_Squat`).
       - **`FILE_WRITE_DATA` (`0x0002`) granted to LowPriv**: The attacker cannot squat the server, *but* can connect as a client and send arbitrary IPC/RPC payloads to the privileged pipe server (`Pipe_Client_IPC_Sink`).

3. **Path-Heuristic Integrity Labels vs. Real Mandatory Labels ([ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1#L658-L672))**:
   - While reading *audit* ACEs (`SACL_SECURITY_INFORMATION`) requires `SeSecurityPrivilege`, reading the **Mandatory Integrity Label** via `advapi32!GetNamedSecurityInfoW` with `LABEL_SECURITY_INFORMATION` (`0x00000010`) **does NOT require any special privilege**!
   - Querying `LABEL_SECURITY_INFORMATION` directly reveals:
     - Explicit `Low` (`S-1-16-4096`), `Medium` (`S-1-16-8192`), `High` (`S-1-16-12288`), or `System` (`S-1-16-16384`) integrity labels on custom vendor folders (`C:\ProgramData\...`) that the path heuristic misses.
     - The **Mandatory Policy flags**: `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP` (`0x1`), `NO_READ_UP` (`0x2`), and `NO_EXECUTE_UP` (`0x4`).

4. **Missing Perspectives (AppContainer / LPAC & Service SIDs)**:
   - Adding a 4th perspective — **`WritableByAppContainer`** (`ALL APPLICATION PACKAGES` `S-1-15-2-1`, `ALL RESTRICTED APPLICATION PACKAGES` `S-1-15-2-2`, and capability SIDs `S-1-15-3-*` + `Low` IL label check) — turns the pipeline into a **Sandbox Escape** lead generator (browser/Office/UWP escapes).
   - Tracking **`S-1-5-80-*` (`NT SERVICE\<Name>`)** grants (currently skipped in `Invoke-DaclEvaluation`) enables **multi-hop escalation leads** (e.g., `NETWORK SERVICE` or a compromised third-party service can write to a binary/key consumed by `SYSTEM`).

---

## 4. Deep-Dive: New Windows Subsystems & Permission Structures to Analyze

### 4.0 Read-Side Surface — Device Reads, HID Input Capture & Secret Disclosure *(new — zero-driver, zero-MCP)*

> Full design, evidence, PoC and false-positive classes: **[DEVICE_READ_ANGLE_PLAN.md](DEVICE_READ_ANGLE_PLAN.md)**. This section is the roadmap-level summary and the reason it belongs *here*, before the RPC/COM/device/driver deep-dives.

#### 4.0.1 The gap: the pipeline is write-only at the model level

`AnyRead` / `AnyPrivRead` exist, but only as *evidence that a privileged consumer touches a path* — never as a primitive. Consequences:

- A file readable by LowPriv but written by nobody is **dropped** at [ParseProcmonTraceTestWritablePaths.ps1#L2522](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1) (`if ($lowestPersp -eq "None" ...) { continue }`). Readable `unattend.xml`, `Groups.xml` (`cpassword`), IIS `web.config`, `*.rdp` and hive copies therefore never reach analysis.
- `Invoke-DaclEvaluation` tests only write masks (`0x6`, `WRITE_DAC`, `WRITE_OWNER`, delete/recreate). There is **no `ReadableFrom`** perspective and no `FILE_READ_DATA` / `SECTION_MAP_READ` / `PROCESS_VM_READ` evaluation.
- Device objects are evaluated as *driver/service names* against the **SCM service SD** ([#L2081](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1), mask `0x500C0006`) — the **FP-1 category error**. `\BaseNamedObjects\*` is stamped writable unconditionally ([#L2072](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1)). `DeviceIoControl` falls through `GetOpDir` ([#L434](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1)) with its IOCTL code unparsed.

This is cheap to fix, needs **no kernel driver, no MCP and no VM** for the static/probe half, and produces credential-capture leads (the highest-severity class the tool currently cannot express). Hence the early position.

#### 4.0.2 The doctrine: the usage page is the ACL

Windows HID access is keyed on the **top-level-collection usage**, not the DACL. Any analyzer that trusts an SDDL here is wrong (measured: the keyboard TLC DACL *grants* Everyone `0x1201bf`, yet `FILE_READ_DATA` returns `ERROR_ACCESS_DENIED (5)`).

| Surface class | Access mode | Consequence for the analyzer |
|---|---|---|
| `0x01/0x02` mouse, `0x01/0x06-0x07` keyboard/keypad, `0x0D/*` pen/touch | **Exclusive to the OS** (Raw Input Manager); read open denied regardless of DACL | Never report as readable. If it *does* open → invariant break, Critical canary (`Hid_InputCapture_SystemTLC`) |
| `0x0C/0x01` consumer, `0xFF00`–`0xFFFF` vendor, sensors, gamepads, barcode/POS | **Shared**; RW to the interactive user (often also AppContainer) | The real read/write analysis surface |
| `\Device\KeyboardClass0` (kbdclass) | `IRP_MJ_READ` privilege check ("Win32 subsystem is the only trusted subsystem") | Not a user-mode keylog source |
| `\Device\ConDrv` | Open to any user context (Project Zero, *In-Console-Able*) | Console **input injection** / cross-session console read — separate rule family |
| `\BaseNamedObjects\*`, process/token objects | `SECTION_MAP_READ/WRITE`, `PROCESS_VM_READ` | Memory/secret disclosure primitives |

#### 4.0.3 Confirmed instance: Corsair K55 RGB (`VID_1B1C/PID_1B3D`)

> **Measurement record only.** The rules, prompts and code paths below are device-agnostic: nothing keys off this VID/PID, this vendor, or this host. The instance documents what was verified; any HID collection matching the generic heuristics is treated the same way.

A vendor collection mirrors the **full physical key state as a bitmap**. It is readable by a Medium-IL standard user and yields a complete keylogger — not the keyboard collection (denied), the vendor one:

| Collection | Usage | `READ` | `WRITE` | In/Out/Feat | Btn/Val caps | Mirror sig |
|---|---|---|---|---|---|---|
| `MI_00&COL01` (HID Keyboard Device) | `0x0001/0x0006` | ⛔ 5 | ✅ | 21/2/0 | 2/0 | False |
| `MI_00&COL02` consumer | `0x000C/0x0001` | ✅ | ✅ | 5/0/0 | 1/0 | False |
| **`MI_00&COL03`** | `0xFFC0/0x0002` | ✅ | ✅ | **64/0/0** | **0/1** | **True** |
| **`MI_00&COL04`** | `0xFFC2/0x0003` | ✅ | ✅ | **64/0/0** | **0/1** | **True** |
| `MI_01` control | `0xFFC2/0x0004` | ✅ | ✅ | 65/65/65 | 0/1 | False |
| `PID_0C10` Commander PRO | `0x0084/0x0052` | ✅ | ✅ | 17/64/0 | 0/1 | False |

`MIRROR_SIG = UsagePage ≥ 0xFF00 && InputReportByteLength ≥ 60 && OutputReportByteLength == 0 && NumberInputButtonCaps == 0 && NumberInputValueCaps ≥ 1 && NumberLinkCollectionNodes == 1` — validated against live hardware using 0-access handles only. Report layout: ID `0x03`, 64 bytes, one bit per physical key (byte 2 = `1 2 3`, byte 3 = `4 … 0 -`, bytes 4-6 QWERTY, byte 7 = `LShift Z X C V B N`, byte 8 = `M , . / LCtrl LGui LAlt`, byte 12 = `RShift RCtrl arrows`). Reference implementation: an external read-only PoC corpus used as test data (**not** part of this repo).

**Measured 2026-12-13 (operator PoC):** the vendor collection mirrors normal-desktop input across sessions and integrity levels, but **not** secure-desktop input (UAC consent / Winlogon) — so the bitmap is not desktop-independent in practice. The remaining discriminator is whether the stream survives with iCUE stopped (firmware origin) or stops (iCUE re-emission).

#### 4.0.4 New primitives

| Proposed `ExploitPrimitive` | Trigger | `EscalationCategory` | Prompt |
|---|---|---|---|
| `Hid_InputCapture_SharedTLC` | Shared TLC + `MIRROR_SIG` + `FILE_READ_DATA` granted + one-bit-per-key verified | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `Hid_InputCapture_SystemTLC` | System TLC opens for `FILE_READ_DATA` (should be impossible; canary) | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `Hid_DeviceStateLeak` | Readable shared TLC that is not a mirror (macros, profiles, badge/ID, DPI/battery) | `Information_Disclosure` | `DeviceRead_Research_Prompt.md` |
| `Hid_CommandChannel_Write` | Writable **bidirectional** TLC (Out/Feat > 0) → vendor commands / on-board macro upload | `Persistence` | `DeviceRead_Research_Prompt.md` |
| `ConDrv_InputInjection` | `\Device\ConDrv*` writable from LowPriv/AppContainer | `UAC_Bypass` / `Sandbox_Escape` | `DeviceRead_Research_Prompt.md` |
| `ConDrv_ConsoleRead` | Console buffer readable cross-session/cross-IL | `Information_Disclosure` | `DeviceRead_Research_Prompt.md` |
| `ProcessMemory_Read_CrossIL` | `PROCESS_VM_READ` granted to LowPriv/AppContainer against High/SYSTEM/PPL | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `Section_Read_CrossIL` | `SECTION_MAP_READ`/`SECTION_MAP_WRITE` granted cross-IL | `Information_Disclosure` | `DeviceRead_Research_Prompt.md` |
| `CredentialFile_Readable` | LowPriv-readable file matches a credential pattern (unattend/sysprep/Groups.xml/web.config/rdp/kdbx/hive copies/SSH keys/browser DBs) | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `RegistrySecret_Readable` | LowPriv-readable secret value (`DefaultPassword`, `AutoAdminLogon`, SNMP communities, VNC/backup passwords) | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `DeviceDirectOpen_Bypass` | `\GLOBALROOT\Device\...` open succeeds where the interface path / SDDL suggests otherwise | `LPE` | `DeviceRead_Research_Prompt.md` |

Two new categories: **`Credential_Capture`** (input/secret → credential → LPE) and **`Information_Disclosure`** (data leak). New prompt `DeviceRead_Research_Prompt.md`, registered in `Get-ResearchPromptForPrimitive.ps1`, `ui/server.js`, `README.md`, `Analyze-ExecutionLeads/SKILL.md`.

#### 4.0.5 Deliverables and anchors

1. **Parser** — read-mask evaluation (`FILE_READ_DATA|READ_CONTROL|GENERIC_READ`) in `Invoke-DaclEvaluation`; emit `read_surfaces.json` instead of dropping read-only paths (`#L2522`); replace the SCM-SD device heuristic (`#L2081`) with real `_DEVICE_OBJECT` SD (kernel bridge when available) **plus** an empirical open probe; parse `DeviceIoControl` codes (`#L434`); evaluate real section map rights (`#L2072`).
2. **New skill `Enrich-ReadSurfaces`** (separate from `Enrich-SystemPermissions`, whose contract forbids opening devices): `CM_Get_Device_ID_List` (present only — 36/52 `DeviceClasses` entries were stale), `HidD_GetAttributes`/`GetPreparsedData`/`HidP_GetCaps` (work on a 0-access handle), per-mask open matrix with exact `Win32Error`, `MIRROR_SIG`, device-stack/virtual-device resolution.
3. **Analyzer rules R40–R51** + `ReadableFrom` perspective + `Credential_Capture`/`Information_Disclosure` categories + the FP-R1…R13 suppressions (SDDL ≠ access; system-TLC denial is by design; shared TLC without mirror signature; stale interfaces; mode-gated mirrors; …).
4. **Verification split** — `Verify-LeadStatically` gains a device branch (INF/service/filter stack, report descriptor via 0-access handle); a new VM-gated `Verify-DeviceReadDynamically` is the only stage allowed to read reports, and caps capture.
5. **UI** — "Read Surfaces" tab, `ReadableFrom` filter, `MIRROR_SIG` badge.
6. **Docs** — `ANALYSIS_FALSE_POSITIVES.md` gains FP-R1…R13; `PORTABILITY_TODO.md` notes RDP/Server Core (no physical HID).
7. **Not a pipeline stage:** the static audits above (credential scan, HID catalog, subsystem audit) are exposed through the **Miscellaneous Scans** side feature in section 9, not through the trace feed. They never merge into the lead queue implicitly.
8. **Measured telemetry gap (2026-12-09):** a 154 MB ETW capture (Kernel-File/Process/Registry/RPC/COM/WMI/Security, 1,276,114 CSV events) was taken while a process read the USB HID vendor interface (`\\?\HID#VID_...&COL03#...`, report ID `0x03`, 64 bytes). Result: **0 rows containing `\Device\HID#` or `HID#`**; the interface GUID appears only in registry values; the device open is at best one of 163 **unnamed** Kernel-File creates. The file-system ETW provider does not surface named device I/O, so a trace-only device rule needs a handle-open source (see Module 5 in Phase 4) or a capture tool that resolves device-object names.

---

### 4.A RPC (Remote Procedure Call) & ALPC (Advanced Local Procedure Call)

Privileged file/registry operations in Procmon traces (`svchost.exe`, `spoolsv.exe`, `lsass.exe`, third-party services) are frequently triggered by an incoming RPC or ALPC call. Analyzing RPC/ALPC permissions tells you **whether a low-priv user can trigger that privileged operation on demand and control its path arguments**.

| Permission Layer | Where It Lives | Access Rights / Flags to Analyze | Research Leads Surfaced |
|---|---|---|---|
| **ALPC Port Object DACL** | Object Manager `\RPC Control\*`, `\Sessions\*\BaseNamedObjects\*` (`ALPC Port` type) | `PORT_CONNECT` (`0x0001`), `WRITE_DAC` (`0x40000`), `WRITE_OWNER` (`0x80000`) | Identifies which ALPC endpoints a LowPriv or AppContainer token can connect to, or overwrite the DACL of. |
| **RPC Endpoint / Server SD** | Registered at runtime via `RpcServerUseProtseqEpEx(..., SecurityDescriptor)` | Generic Read/Write/Execute on endpoint transport (`ncalrpc`, `ncacn_np`, `ncacn_ip_tcp`) | Finds network-exposed (`ncacn_ip_tcp` / `ncacn_np`) RPC endpoints reachable for **RCE / Lateral Movement**. |
| **RPC Interface SD & Flags** | In-memory `RPC_SERVER_INTERFACE` (`rpcrt4.dll` runtime table) registered via `RpcServerRegisterIf2/Ex` | `SecurityDescriptor` blob + Interface Flags: `RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH` (`0x0010`), `RPC_IF_ALLOW_LOCAL_ONLY` (`0x0020`), `RPC_IF_SEC_NO_CACHE` (`0x0040`) | Surfaces SYSTEM RPC interfaces with **NULL Interface SD** or `RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH` (allowing unauthenticated/anonymous calls). |
| **RPC Security Callback (`RPC_IF_CALLBACK_FN`)** | Function pointer inside service DLL/EXE | Static/dynamic inspection of callback: Does it check caller SID? Does it call `RpcImpersonateClient`? | **High-value bug class**: (1) Callback missing entirely; (2) Handler executes file/reg ops as **Pure SYSTEM** without calling `RpcImpersonateClient`; (3) Handler calls `RpcImpersonateClient` *without checking the return code* (can be forced to fail via `Anonymous` token level, falling back to SYSTEM!). |

**How to correlate with Procmon traces:**
- Add `Microsoft-Windows-RPC` (`{6ad52b32-d609-4be9-ae07-ce8dae937e39}`) to [CaptureNativeTrace.ps1](skills/Capture-NativeTrace/scripts/CaptureNativeTrace.ps1).
- When a privileged process performs a file/registry operation at timestamp $T$ on thread `TID`, look up the active `RpcServerCall` event on `(PID, TID)` immediately preceding $T$ to extract the exact **`InterfaceUuid` + `OpNum`** that caused the I/O!

---

### 4.B DCOM / COM (Component Object Model)

COM/DCOM uses a multi-layered permission model combining registry key DACLs, serialized `REG_BINARY` security descriptors, and in-process runtime descriptors.

| Permission Structure | Location | Specific Bits / Values to Parse | Research Leads Surfaced |
|---|---|---|---|
| **AppID LaunchPermission** | `HKLM\SOFTWARE\Classes\AppID\{GUID}` → `LaunchPermission` (`REG_BINARY` SD) | `COM_RIGHTS_EXECUTE` (`0x1`), `EXECUTE_LOCAL` (`0x2`), `EXECUTE_REMOTE` (`0x4`), `ACTIVATE_LOCAL` (`0x8`), `ACTIVATE_REMOTE` (`0x10`) | Identifies privileged (`RunAs = Interactive User` or `LocalService` = SYSTEM) DCOM classes that a LowPriv or Service user can instantiate (Cross-Session / Potato / Lateral Movement leads). |
| **AppID AccessPermission** | `HKLM\SOFTWARE\Classes\AppID\{GUID}` → `AccessPermission` (`REG_BINARY` SD) | `COM_RIGHTS_EXECUTE` (`0x1`), `EXECUTE_LOCAL` (`0x2`), `EXECUTE_REMOTE` (`0x4`) | Identifies running COM servers whose methods can be called by a lower-IL process. |
| **Machine-Wide Restrictions** | `HKLM\SOFTWARE\Microsoft\Ole` → `MachineLaunchRestriction`, `MachineAccessRestriction`, `DefaultLaunchPermission`, `DefaultAccessPermission` | Same `COM_RIGHTS_*` masks (Machine restrictions act as a hard ceiling) | Prevents false positives where an AppID grants access that `MachineLaunchRestriction` globally blocks. |
| **Runtime Process COM Security** | `CoInitializeSecurity` parameters in live process (`combase!gSecDesc`, `gAuthnLevel`, `gCapabilities`) | `RPC_C_AUTHN_LEVEL_NONE`, `EOAC_DYNAMIC_CLOAKING`, `EOAC_STATIC_CLOAKING`, or `pSecDesc == NULL` | Processes calling `CoInitializeSecurity(NULL, ...)` allow any local user to invoke methods on their registered COM objects; `EOAC_DYNAMIC_CLOAKING` propagates impersonation tokens across outbound COM calls. |
| **UAC Auto-Elevation Metadata** | `HKLM\SOFTWARE\Classes\CLSID\{GUID}\Elevation` (`Enabled = 1`) + `VirtualServerObjects` | Cross-referenced with `InprocServer32` / `LocalServer32` / `TypeLib` DACLs | Discovers unhardened UAC auto-elevated COM classes (beyond `CMSTPLUA`) for `UAC_Bypass` leads. |
| **CLSID / ProgID / TypeLib / TreatAs DACLs & Dangling Targets** | `HKLM` & `HKCR` (`CLSID`, `Interface`, `TypeLib`, `AppID`) | Key DACLs (`SetValue`, `CreateSubKey`, `WriteDacl`) + missing `InprocServer32`/`LocalServer32` paths (`NAME NOT FOUND`) | Surfaces **HKLM COM Hijacks** (affecting all users/SYSTEM without needing `HKCU` impersonation) and **TypeLib/ProxyStub hijacks**. |

---

### 4.C WMI (Windows Management Instrumentation)

When `wmiprvse.exe` shows up in Procmon touching a writable path as `SYSTEM`, Procmon alone does not tell you *which WMI namespace, class, or provider* is responsible, nor *who is allowed to invoke it*.

| Permission Structure | Location | Specific Bits / Properties | Research Leads Surfaced |
|---|---|---|---|
| **WMI Namespace Security Descriptor** | CIM Repository (`__SystemSecurity::GetSecurityDescriptor` per namespace: `ROOT\CIMV2`, `ROOT\Subscription`, `ROOT\<Vendor>`) | `WBEM_ENABLE` (`0x1`), `WBEM_METHOD_EXECUTE` (`0x2`), `WBEM_FULL_WRITE_REP` (`0x4`), `WBEM_PARTIAL_WRITE_REP` (`0x8`), `WBEM_WRITE_PROVIDER` (`0x10`), `WBEM_REMOTE_ACCESS` (`0x20`), `WRITE_DAC` (`0x40000`) | Finds vendor-created WMI namespaces (`ROOT\Dell`, `ROOT\HP`, `ROOT\Lenovo`, etc.) that grant `WBEM_METHOD_EXECUTE` or `WBEM_PARTIAL_WRITE_REP` to `Authenticated Users`. |
| **`__Win32Provider` HostingModel & SD** | WMI `__Win32Provider` instances in each namespace | `HostingModel`: `LocalSystemHost` / `LocalSystemHostOrSelfHost` vs `NetworkServiceHost` vs `Decoupled:Com`; `SecurityDescriptor` SDDL on the provider | **`LocalSystemHost` Provider**: Runs as **Pure SYSTEM** without impersonating by default! If the provider doesn't call `CoImpersonateClient()`, any LowPriv user with `WBEM_METHOD_EXECUTE` gets SYSTEM execution.<br/>**`Decoupled:Com` Provider**: If the provider SD allows LowPriv, an attacker can register a rogue decoupled provider via `IWbemDecoupledRegistrar` to hijack WMI queries from SYSTEM processes! |
| **WMI Method Qualifiers** | Class MOF / CIM definition (`Get-CimClass`) | `Implemented`, `Privileges`, `Static`, parameter types (`string` file paths) | Identifies callable WMI methods that accept file paths, command lines, or registry paths. |

---

### 4.D Process, Thread & Token Security Descriptors (Handle & Memory Surface)

Procmon traces `Process Start` and `Process Create`, but ignores the **Kernel Object Security Descriptors** of running processes, threads, tokens, and their open handle tables.

| Target Object | Access Mask Bits / Properties to Audit | Research Leads Surfaced |
|---|---|---|
| **Process Object (`_EPROCESS`)** | `PROCESS_CREATE_PROCESS` (`0x0080`), `PROCESS_CREATE_THREAD` (`0x0002`), `PROCESS_VM_WRITE` (`0x0020`), `PROCESS_VM_OPERATION` (`0x0008`), `PROCESS_DUP_HANDLE` (`0x0040`), `PROCESS_SET_INFORMATION` (`0x0200`), `WRITE_DAC` (`0x40000`), `WRITE_OWNER` (`0x80000`) | **Direct Process Takeover**: Third-party services that call `SetSecurityInfo` with a permissive/NULL DACL on their own process handle allow a LowPriv user to inject a thread, spoof parent PID (`PROCESS_CREATE_PROCESS`), or duplicate its SYSTEM token handle. |
| **Process Mandatory Policy (SACL)** | `SYSTEM_MANDATORY_LABEL_NO_READ_UP` (`0x2`), `NO_EXECUTE_UP` (`0x4`), `NO_WRITE_UP` (`0x1`) | If a High-IL process lacks `NO_WRITE_UP` on its process SACL and has a permissive DACL, a Medium-IL process can open it for write despite MIC! |
| **Thread Object (`_ETHREAD`)** | `THREAD_DIRECT_IMPERSONATION` (`0x0200`), `THREAD_SET_CONTEXT` (`0x0010`), `THREAD_IMPERSONATE` (`0x0100`), `WRITE_DAC` (`0x40000`) | **`NtImpersonateThread` Token Theft**: If a privileged thread grants `THREAD_DIRECT_IMPERSONATION` to LowPriv, a low-priv thread can directly copy its SYSTEM/High token! |
| **Token Object (`_TOKEN`)** | `TOKEN_DUPLICATE` (`0x0002`), `TOKEN_IMPERSONATE` (`0x0004`), `TOKEN_ASSIGN_PRIMARY` (`0x0001`), `TOKEN_ADJUST_PRIVILEGES` (`0x0020`), `TOKEN_ADJUST_DEFAULT` (`0x0080`), `TokenDefaultDacl` | **Permissive `TokenDefaultDacl`**: Every object (pipe, section, event, file without inheritance) created by that token inherits `TokenDefaultDacl`. If a service's `TokenDefaultDacl` grants `GENERIC_ALL` to `Everyone`, every unnamed/named kernel object it creates is hijackable. |
| **Leaked / Inherited Handles (`SystemExtendedHandleInformation`)** | Enumerate all handles in Medium/Low-IL processes where the referenced kernel object belongs to a High/SYSTEM process or privileged File/Reg/Section/Token with Write/AllAccess `GrantedAccess` | **Inherited Handle LPE**: When a SYSTEM service or elevated installer spawns a user-session helper (e.g., OEM tray app, updater UI, browser helper) without `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` and leaves `bInheritHandles = TRUE`, the Medium-IL child inherits raw `PROCESS_ALL_ACCESS`, `TOKEN_ALL_ACCESS`, or `KEY_WRITE` handles! |

---

### 4.E Services (SCM), Scheduled Tasks & Trigger Surfaces

In [AnalyzeExecutionLeads.ps1](skills/Analyze-ExecutionLeads/scripts/AnalyzeExecutionLeads.ps1), many `Binary_Plant_HighPriv`, `Config_Poison`, and `Service_BinaryPath` leads require **triggering or restarting** a privileged consumer.

| Permission Structure | Location | Specific Bits / Triggers | Research Leads Surfaced |
|---|---|---|---|
| **Service Security Descriptor** | SCM Database (`QueryServiceObjectSecurity` / `sc.exe sdshow <svc>`) | `SERVICE_CHANGE_CONFIG` (`0x0002`), `SERVICE_START` (`0x0010`), `SERVICE_STOP` (`0x0020`), `SERVICE_USER_DEFINED_CONTROL` (`0x0100`), `WRITE_DAC` (`0x40000`), `WRITE_OWNER` (`0x80000`) | 1. **Direct LPE**: `SERVICE_CHANGE_CONFIG` or `WRITE_DAC` granted to LowPriv.<br/>2. **Lead Multiplier**: If a service has a DLL/Config plant lead in Procmon AND grants `SERVICE_START \| SERVICE_STOP` to `Authenticated Users` / `INTERACTIVE`, the lead upgrades from "requires reboot" to **instant on-demand LPE**!<br/>3. **Custom Control Code Attack Surface**: `SERVICE_USER_DEFINED_CONTROL` (`0x0100`) lets LowPriv send control codes `128..255` via `ControlService` to trigger privileged file/reg actions inside the service. |
| **Service Trigger Info** | `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\TriggerInfo\*` (`sc.exe qtriggerinfo`) | ETW Provider Trigger (`Type 5`), Named Pipe/RPC Trigger (`Type 2`), WNF State Trigger (`Type 8`), Device Interface Arrival (`Type 1`) | Even when `SERVICE_START` is denied to LowPriv, a LowPriv user can **start a `Manual` SYSTEM service on demand** by writing an ETW event to its trigger GUID or updating its WNF state name! |
| **ETW Provider Security Descriptors** | `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Security\<GUID>` (`REG_BINARY` SD) | `WMIGUID_NOTIFICATION` (`0x0004`), `TRACELOG_REGISTER_GUIDS` (`0x0008`), `TRACELOG_ACCESS_REALTIME` (`0x0400`) | Confirms whether a LowPriv user is permitted to fire an ETW Service Trigger (`TRACELOG_REGISTER_GUIDS`) or eavesdrop on sensitive real-time ETW telemetry (`TRACELOG_ACCESS_REALTIME`). |
| **Task Scheduler `TaskCache` SD** | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskPath>\SD` (`REG_BINARY`) | `TASK_EXECUTE` / `FILE_EXECUTE` (`0x0020`), `FILE_WRITE_DATA` (`0x0002`), `WRITE_DAC` (`0x40000`) | Rule 4 in `AnalyzeExecutionLeads.ps1` only checks `C:\Windows\System32\Tasks\*` file ACLs. Checking the `TaskCache\Tree\...\SD` registry blob reveals **which SYSTEM scheduled tasks a LowPriv user can manually trigger on demand (`schtasks /run`)**, or pass command-line arguments (`$(Arg0)`) to via `IRegisteredTask::RunEx`! |

---

### 4.F Object Manager Namespace, Shared Memory (`Section`), WNF & Kernel Drivers (`\Device\*`)

1. **Object Manager Directories & Symbolic Links (`\`, `\BaseNamedObjects`, `\RPC Control`, `\GLOBAL??`, `\Sessions\*\DosDevices`)**:
   - **Access Bits**: `DIRECTORY_CREATE_OBJECT` (`0x0004`), `DIRECTORY_CREATE_SUBDIRECTORY` (`0x0008`).
   - Surfaces non-standard Object Manager directories created by third-party drivers/services where LowPriv can plant `SymbolicLink` objects.
2. **Named Shared Memory (`Section` Objects in `\BaseNamedObjects\Global\*` and `\Sessions\*\BaseNamedObjects\*`)**:
   - **Access Bits**: `SECTION_MAP_WRITE` (`0x0002`), `SECTION_MAP_READ` (`0x0004`), `SECTION_EXTEND_SIZE` (`0x0010`).
   - When a SYSTEM process and a user process communicate via `CreateFileMapping` / `MapViewOfFile`, a Section DACL granting `SECTION_MAP_WRITE` to LowPriv allows shared-memory corruption (pointer/offset tampering, IPC command injection) inside the privileged process.
3. **WNF (Windows Notification Facility) State Names**:
   - **Location**: `HKLM\SYSTEM\CurrentControlSet\Control\Notifications` (`SecurityDescriptor` per 64-bit State Name).
   - **Access Bits**: `WNF_STATE_READ` (`0x1`), `WNF_STATE_WRITE` (`0x2`).
   - Allows LowPriv processes to broadcast arbitrary state buffers (`NtUpdateWnfStateData`) to SYSTEM subscribers.
4. **Kernel Driver Device Objects (`\Device\*` and `\GLOBAL??\*`)**:
   - **Current Gap**: [ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1#L180-L235) strips or skips `\Device\*` paths unless they are `\Device\HarddiskVolume*` or `\Device\NamedPipe*`.
   - **Access Bits & Flags**:
     - Device DACL granting `FILE_READ_DATA` (`0x1`), `FILE_WRITE_DATA` (`0x2`), or even `SYNCHRONIZE` / `0` access (because IOCTLs encoded with `FILE_ANY_ACCESS` (`0`) can be sent on *any* valid handle returned by `CreateFile`!).
     - **`FILE_DEVICE_SECURE_OPEN` (`0x00000100`) missing in `_DEVICE_OBJECT->Characteristics`**: If a driver omits `FILE_DEVICE_SECURE_OPEN`, opening `\Device\VulnDriver\foo` **bypasses the `\Device\VulnDriver` DACL check entirely** in the I/O Manager!

---

### 4.G Window Stations, Desktops & UIPI (`Win32k` / GUI Surface)

- **Window Station (`WinSta0`) & Desktop (`Default`, `Winlogon`) DACLs**:
  - `DESKTOP_HOOKCONTROL` (`0x0008`), `DESKTOP_JOURNALPLAYBACK` (`0x0004`), `DESKTOP_WRITEOBJECTS` (`0x0080`).
- **UIPI Exceptions (`ChangeWindowMessageFilterEx` & `uiAccess="true"`)**:
  - Enumerating top-level and message-only `HWND`s in the interactive session (`WinSta0\Default`) owned by **High-IL or SYSTEM processes** (e.g., OEM helpers, accessibility tools, auto-elevated `uiAccess` binaries, or services with `SERVICE_INTERACTIVE_PROCESS`).
  - Any High-IL window that calls `ChangeWindowMessageFilterEx(hwnd, msg, MSGFLT_ALLOW, ...)` exposes an IPC sink (`WM_COPYDATA`, `WM_DROPFILES`, `WM_USER+X`) to Medium-IL callers (`Shatter` attack surface).

---

## 5. Missing Data in Trace Collections (Procmon & ETW Telemetry Upgrades)

Right now, [ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1) only ingests 8 columns (`Time of Day`, `Process Name`, `PID`, `Operation`, `Path`, `Result`, `Detail`, `Integrity` / `Impersonating`) and collapses all events per path into a single representative event. Here is what we should extract next:

| Missing Data Source / Field | Where It Lives | Why It Unlocks More Leads |
|---|---|---|
| **Call Stacks (`Stack` / Module + RVA)** | Procmon `.PML` / `.XML` export & ETW `StackWalk` | Tells you the exact **DLL + function offset (`myservice.dll + 0x14A20`)** that made the vulnerable `NtCreateFile`/`NtOpenKeyEx` call. Eliminates hours of blind string-hunting in `svchost.exe` and feeds directly into the **Official IDA MCP**. |
| **`Process Create` & `Command Line` & `Parent PID`** | Procmon `Process Create` rows & `Command Line` column | Currently dropped because `Process Create` rows don't match `$isTargetOp`. Without `Command Line`, `svchost.exe` (which hosts 80+ services), `dllhost.exe` (`/Processid:{CLSID}`), `taskhostw.exe`, and `rundll32.exe` are opaque black boxes. |
| **Granular `Detail` Parsing (`Desired Access`, `Disposition`, `ShareMode`, `Options`)** | Already in the CSV `Detail` column (currently unparsed!) | <ul><li>**`Desired Access`:** Separates `Delete`, `Write DAC`, `Write Owner` from benign `Read Attributes` / `Synchronize`.</li><li>**`Disposition`:** `Create` / `Supersede` / `OverwriteIf` vs `Open` (tells you if the service will create a missing file or only open an existing one).</li><li>**`ShareMode`:** Tells you if an oplock or concurrent write race is allowed while the privileged handle is open.</li><li>**`Options`:** `Delete On Close`, `Open For Backup`, `Directory File` vs `Non-Directory File` (determines whether a pure NTFS junction works or if `\RPC Control` file symlink is required).</li></ul> |
| **Registry Value Type & Data Preview (`Data:` Path Extraction)** | Already in CSV `Detail` for `RegQueryValue` / `RegSetValue` | Extracting `Type: REG_SZ, Length: ..., Data: C:\...` from `Detail` lets the analyzer see when a *non-writable* `HKLM` registry key's `Data:` points to a *writable* `C:\ProgramData\...` file, missing folder, command line, or CLSID! |
| **Thread ID (`TID`) & Intra-Thread Event Sequences** | Procmon `TID` column | Enables automatic detection of **TOCTOU chains** on the exact same thread: e.g., `QueryOpen (Open Reparse Point)` → `CreateFile (no Open Reparse Point)`, `CreateFile(Read)` → `CloseFile` → `Load Image`, or `RegQueryValue (BUFFER OVERFLOW)` → `RegQueryValue (SUCCESS)`. |
| **Session ID (`Session`) & Virtualization (`Virtualized`)** | Procmon `Session` / `Virtualized` columns | Detects **Cross-Session (`Session 0` ↔ `Session 1+`)** interactions (e.g., a `Session 0` SYSTEM service touching a path in an interactive user's session, or a `High-IL` process running in `Session 1`). |

---

### 5.1 Measured gap: device I/O is invisible to file-system telemetry

A 154 MB ETW capture (Kernel-File, Kernel-Process, Kernel-Registry, Security-Auditing, RPC, COMRuntime, WMI-Activity; 1,276,114 decompiled events) was recorded while a standard-user process opened and read a USB HID vendor collection (`\\?\HID#VID_...&MI_00&COL03#...`, report ID `0x03`, 64 bytes, the key-state mirror). Findings:

- `Kernel-File` logged 133,731 events, including named file I/O for the reader's own script and history files.
- **Zero** events named the device (`\Device\HID#...`, `HID#...`, or the interface GUID outside registry values).
- 163 Kernel-File creates had an **empty** file name; a device open is likely among them but is unattributable.

Consequence: "which process read the keyboard-mirror device" cannot be answered from Kernel-File ETW. It requires a **handle-open** source that carries the device object name (ProcmonSecDrv Module 5, or a capture tool that resolves device objects). The parser and analyzer are already ready for the resulting `device_access.json`.

**Procmon confirms the same blind spot.** A 57,058-event Procmon capture was taken over the same operation (22:10:30-22:10:41; reader PID 20044 active 22:10:35-22:10:38). The reader produced 10 `CreateFile` + 22 `ReadFile` on its script, PSReadLine history and CLR images - **no `CreateFile`/`ReadFile` on any device path**; `VID_1B1C` appears only in `Enum\USB` registry reads, and the only device-style `DeviceIoControl` is `\Device\Mup` (a file-system redirector). Procmon records FSD device I/O but not HID device objects.

Verdict: **both available capture tools are blind to HID device reads.** The trace-driven device rule is correct but has no data source until Module 5 (or another handle-open source) exists.

**No-driver ETW path exhausted.** `Microsoft-Windows-Kernel-Audit-API-Calls` (`{E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23}`) exists on this build and fires (25,451 events, IDs 5/6) while the reader runs in the same capture (273 events from its PID), but its payload is a **single integer API-call code** - no object name, no path. It cannot identify the device.

Conclusion: all no-driver telemetry on this build (Procmon minifilter, Kernel-File, Kernel-Audit-API-Calls, Kernel-Object absent) is blind to HID device I/O. Module 5 (`ObRegisterCallbacks` on `IoFileObjectType`) is the required source for the device-read rule.

**HID WPP provides state, not attribution.** The HID class/miniport WPP providers (hidclass `{47c779cd-4efd-49d7-9b10-9f16e5c25d06}`, hidusb `{896f2806-9d0e-4d5f-aa25-7acdbf4eaf2c}`) were captured and decoded (PDBs from the Microsoft symbol server -> `tracepdb` TMFs -> `tracefmt`; note `tracefmt` takes the ETL as a positional argument, not `-i`). They emit a per-FDO/per-collection **rundown**: `InstancePath`, `Service`, `UpperFilters/LowerFilters`, and per collection `UsagePage/Usage`, `OpenCount`, `NumPendingReads`, `NumReadReports`, `LastReadReportTime`, `LastReadReportStatus`. They do **not** log per-open/per-read events and never carry a caller PID - the ETW header PID on a rundown line is whoever triggered the rundown, not the reader.

Measured snapshot of the K55 at capture start: keyboard TLC `0x0001/0x0006` OpenCount=1 / 95,248 reads; consumer `0x000c/0x0001` OpenCount=4 / 0 reads; **mirror `0xffc0/0x0002` OpenCount=1, NumPendingReads=1, 95,146 reads, last read 115 ms before capture**; `0xffc2/0x0003` OpenCount=1 / 6 reads; `0xffc2/0x0004` OpenCount=1 / 0 reads. So the mirror is held open and actively read by *some* process, but WPP cannot name it. The rundown also confirmed the virtual device stack: `Service=[CorsairVHidDriver]` on `CorsairBus\virtualdevice`.

Consequence: WPP is a **device-state/catalog enrichment** (open state, read counters, driver stack), not an access-attribution source. Process attribution is implemented as the point-in-time handle audit (`Get-DeviceHandleOwners.ps1`, Misc Scans `device-handles`; analyzer `-DeviceHandleAuditPath`, UI pre-analysis run) and remains available at trace level through Module 5.

**Measured capability of the vendor mirror (K55, operator PoC, 2026-12-13).** With the vendor collection open, input capture works for: the holder's own normal desktop; input typed into **higher-integrity windows in the same session**; and **a different user's input, including an administrator, from a standard-user session** (cross-session). It does **not** capture **secure-desktop** input (UAC consent / Winlogon): those keystrokes never reach the vendor collection. This matches the device-object model - the collection is session-agnostic at the object level (any process the DACL permits can read it), while secure-desktop input is delivered on a desktop the vendor stack does not mirror. Consequence for leads: rate cross-session/cross-user reads highly, and treat "reaches the secure desktop" as **not expected** (confirm per device, never assume it).

**Attribution boundary (state this wherever device leads are shown).** Point-in-time attribution is solved **without a driver**: the handle audit names the process holding each device handle, and the analyzer raises `Hid_Device_Handle_Read` / `Device_Handle_Read` from it. Trace-time attribution ("which process issued CreateFile/ReadFile at time T") is **not** solved by any no-driver source measured here (Procmon, Kernel-File, Kernel-Audit-API-Calls, HID WPP); it requires the Module 5 driver (handle-open callback or HID device-stack filter). That driver has **not** been loaded on the development host: test-signing is off and no kernel debugger is attached, so the VM/test-signing decision remains the operator's. A handle-audit result must be labelled point-in-time and never merged into trace evidence as if it were an observed I/O.

## 6. Next-Gen MCP Ecosystem (Reversing, Debugging, and Usermode UI)

Upgrading the agent's MCP toolbelt transforms `ProcmonAnalyzer` from a **trace triage tool** into an **autonomous vulnerability research & static+dynamic verification pipeline**.

### 6.1 Static Reversing: Official Hex-Rays IDA MCP (`HexRaysSA/ida-mcp`) & `mrexodia/ida-pro-mcp`
When `AnalyzeExecutionLeads.ps1` flags a lead, the research agent currently has to guess what the binary *actually does* with the file/registry handle.

- **Official Hex-Rays IDA MCP (`HexRaysSA/ida-mcp`):**
  - Built officially by Hex-Rays on top of **`idalib` (IDA Pro 9.0+)** and **IDA Nexus** (installable via `uvx ida-hcli mcp install`).
  - **Headless & Multi-Agent Ready:** Because it uses `idalib`, `ProcmonAnalyzer` can spawn headless IDA analysis workers in the background (no GUI required) for the top $N$ leads in `high_confidence_leads.json`.
  - **Automated Static Verification Workflow (`Verify-LeadStatically`):**
    1. Resolve the target binary (e.g., for `svchost.exe`, query `HKLM\SYSTEM\CurrentControlSet\Services\<Svc>\Parameters\ServiceDll`, or read the module from the Procmon call stack).
    2. Open the binary in `ida-mcp` with Microsoft Symbol Server PDB auto-loading enabled.
    3. Find XREFs to the file/registry string (or jump directly to the Procmon call stack RVA) and decompile the function + callers.
    4. **Answer 4 Questions Statically Before Touching the VM:**
       - *What flags are passed to `CreateFileW` / `NtCreateFile` / `RegOpenKeyExW`?* (Is `FILE_FLAG_OPEN_REPARSE_POINT` or `REG_OPTION_OPEN_LINK` missing in code?)
       - *Does the code check the return value of `RpcImpersonateClient` / `ImpersonateNamedPipeClient`?*
       - *What sink receives the handle or buffer?* (`LoadLibrary`, `CreateProcessAsUser`, `XmlReader`, `JsonSerializer`, `WriteFile`, `SetSecurityInfo`)
       - *How is the code path triggered?* (Walk XREFs upward to find the triggering RPC `OpNum`, COM method, named pipe command, WNF state name, or service control code.)
- **Community `mrexodia/ida-pro-mcp`:**
  - Ideal when a human researcher has IDA Pro open alongside the agent: supports live write-back annotations (`rename`, `set_comments`, type declarations) so the agent documents the vulnerability call chain directly inside the researcher's open `.i64` database.

### 6.2 Usermode Windows UI Interaction MCPs (Pairing with `SystemAccessMCP`)
In [skills/Research-Lead/SKILL.md](skills/Research-Lead/SKILL.md), `SystemAccessMCP` (`HostHyperV` + `GuestDesktop`) is the primary GUI driver. While `HostHyperV` is essential for the **Secure Desktop** (`consent.exe`, Winlogon, UAC prompts), driving complex **usermode desktop applications** (clicking through multi-tab vendor EDR/VPN settings UIs, triggering "Export Diagnostics" dialogs, or interacting with MMC/WinUI/WPF controls) via raw pixel screenshots + mouse coordinates is slow and brittle.

- **Recommended Three-Tier UI Architecture:**
  1. **Tier 1 — In-Guest Accessibility / UI Automation (UIA) MCP (Default for Usermode Apps):**
     - **[`CursorTouch/Windows-MCP`](https://github.com/CursorTouch/Windows-MCP)** (`uvx windows-mcp`) or **[`locomorange/uiautomation-mcp`](https://github.com/locomorange/uiautomation-mcp)** (.NET Native AOT implementation of Microsoft UI Automation).
     - **Why:** Exposes the exact Windows UI Automation control tree (`AutomationId`, `Name`, `ControlType`, `InvokePattern`, `ValuePattern`, `ExpandCollapsePattern`) for fast, deterministic UI driving without coordinate guessing.
     - **Research Unlock — Automated "UI Surface Fuzzing" During Trace Capture:** An agent can attach `Windows-MCP` / `uiautomation-mcp` to a target vendor application, systematically enumerate and invoke every button/menu item ("Check for Updates", "Repair Service", "Collect Logs", "Import Profile") while `Capture-NativeTrace` or Procmon runs in the background, and diff the trace against an idle baseline.
  2. **Tier 2 — `SystemAccessMCP` (`HostHyperV` Profile) for Secure Desktop & Session 0 / Winlogon:**
     - Dedicated to crossing the session/desktop boundary (`consent.exe` UAC prompts, Lock Screen, Credential Providers, Winlogon accessibility triggers, and VM snapshot orchestration).
  3. **Tier 3 — Chrome DevTools / Playwright MCP (`chrome-devtools-plugin`) for Electron & WebView2 Targets:**
     - Modern Windows apps (Teams, New Outlook, Widgets, OEM control centers, VPN clients) are frequently **Electron** or **WebView2** apps talking to a privileged native broker/service.
     - Attaching via `--remote-debugging-port` (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9222"`) with the **Chrome DevTools MCP** lets the agent inspect `window.chrome.webview.postMessage` / Electron `ipcRenderer` bridges and test `Config_Poison` / `Electron_AsarTamper` leads directly in the live DOM.

### 6.3 Dynamic Debugging & Time-Travel Debugging (TTD): Official WinDbg MCP & `x64dbg` MCP
- **Official Microsoft WinDbg MCP (built into WinDbg `1.2610+`) / `glslang/windbg-mcp`:**
  - Connects the agent directly to user-mode, kernel-mode, or **Time Travel Debugging (TTD)** sessions.
  - Recording a 5-second TTD trace (`ttd.exe -attach <PID>`) of the target service while triggering the operation lets the agent query every call to `ntdll!NtCreateFile` / `ntdll!NtOpenKeyEx` backward and forward in time, inspect `OBJECT_ATTRIBUTES.Attributes` (`OBJ_DONT_REPARSE` / `0x1000`), and verify the thread token (`!token`) at the exact instruction pointer.
- **`x64dbg-mcp-server` (`duty1g/x64dbg-mcp-server`) / `x64dbg-automate-mcp`:**
  - Lightweight alternative for stripped 3rd-party user-mode binaries when rapid conditional breakpoint scripting and memory inspection are needed inside the guest VM.

---

## 7. Tooling & Implementation Matrix (3 Tiers)

To integrate all of the above into `ProcmonAnalyzer`, capabilities split cleanly into **three implementation tiers**:

### Tier 1: Zero-Install Native Windows (PowerShell / C# P/Invoke + Built-in ETW)
*Can be added directly to `CaptureNativeTrace.ps1`, `ParseEtwTrace.ps1`, `ParseProcmonTraceTestWritablePaths.ps1`, and `AnalyzeExecutionLeads.ps1` with zero external dependencies.*

| Capability | Native API / Mechanism |
|---|---|
| **Extended File/Reg ACL Masks (`WRITE_DAC`, `WRITE_OWNER`, `DELETE`, `FILE_DELETE_CHILD`, `KEY_CREATE_LINK`, Owner SID, `S-1-15-2-*`, `S-1-5-80-*`) & Ancestor Walk** | Pure `.NET` `CommonSecurityDescriptor` + `GetOwner([SecurityIdentifier])` inside `Invoke-DaclEvaluation` + parent directory loop |
| **True Mandatory Integrity Label & Policy (`NO_WRITE_UP`, `NO_READ_UP`, `NO_EXECUTE_UP`)** | P/Invoke `advapi32!GetNamedSecurityInfoW` with `LABEL_SECURITY_INFORMATION` (`0x10`) — **works as standard unprivileged user!** |
| **Live Named Pipe DACLs (`\\.\pipe\*`)** | `[System.IO.Directory]::GetFiles("\\.\pipe\")` + `GetNamedSecurityInfoW` / `Get-Acl` on active pipes (`FILE_CREATE_PIPE_INSTANCE` vs `FILE_WRITE_DATA`) |
| **Granular `Detail` & `Process Create` / `TID` Sequence Parsing** | Regex/token extraction on Procmon `Detail` (`Desired Access`, `Disposition`, `ShareMode`, `Options`, Registry `Data:`) + per-`(PID, TID)` sliding window |
| **Service SDs, Triggers & TaskCache SDs** | `advapi32!QueryServiceObjectSecurity`, `QueryServiceConfig2W(SERVICE_CONFIG_TRIGGER_INFO)`, and `.NET` `RawSecurityDescriptor` on `HKLM\...\TaskCache\Tree\*\SD` |
| **DCOM/COM Registry Binary SDs (`LaunchPermission`, `AccessPermission`, `Elevation`)** | `.NET` `New-Object System.Security.AccessControl.RawSecurityDescriptor($bytes, 0)` evaluated against `COM_RIGHTS_*` masks |
| **WMI Namespace SDs & `HostingModel`** | Built-in `Invoke-CimMethod -ClassName __SystemSecurity -MethodName GetSecurityDescriptor` + `Get-CimInstance __Win32Provider` |
| **System-Wide Leaked Handle Scanner** | P/Invoke `ntdll!NtQuerySystemInformation(SystemExtendedHandleInformation = 64)` — returns all handles, PIDs, Object Type indices, and `GrantedAccess` masks from user mode! |
| **RPC, COM, WMI & Kernel Object Telemetry** | Add built-in ETW providers to `CaptureNativeTrace.ps1`:<br/>• `Microsoft-Windows-RPC` (`{6ad52b32-d609-4be9-ae07-ce8dae937e39}`)<br/>• `Microsoft-Windows-COMRuntime` (`{bf406804-6afa-46e7-8a48-6c357e1d6d61}`)<br/>• `Microsoft-Windows-WMI-Activity` (`{1418ef04-b0b4-4623-bf7e-d74ab47bbbd3}`)<br/>• `Microsoft-Windows-Kernel-Object` (`{89497f50-effe-4440-8cf2-ce6b1cdcaca7}`) |

---

### Tier 2: External User-Mode Security & Reversing Tooling (Install in Analysis Environment)
*Needed when static binary NDR/IDL parsing, decompilation, UI automation, or deep runtime COM/RPC introspection is required.*

| Tool / Library / MCP | Why It Is Needed (What Native OS Tools Can't Do) | How `ProcmonAnalyzer` Should Use It |
|---|---|---|
| **Official Hex-Rays IDA MCP (`HexRaysSA/ida-mcp`) & `mrexodia/ida-pro-mcp`** | Decompiles target binaries/DLLs headlessly (`idalib`) or interactively to verify `CreateFile`/`RegOpenKey` flags, impersonation checks, and data sinks statically. | Power the new `Verify-LeadStatically` skill between `Analyze-ExecutionLeads` and `Research-Lead`. |
| **NtObjectManager / NtApiDotNet** *(PowerShell Gallery / James Forshaw)* | Parses compiled `MIDL_SERVER_INFO` / NDR bytecode out of PE files (`Get-RpcServer`) to recover RPC procedure signatures (e.g., which `OpNum` takes a `wchar_t*` path!), extracts RPC `SecurityCallback` RVAs, and enumerates ALPC ports (`Get-NtAlpcPort`), Object Manager directories (`Get-NtDirectory`), and WNF descriptors. | Run a pre-analysis enrichment pass that dumps `rpc_endpoints.json` and `om_namespace_acls.json` for `AnalyzeExecutionLeads.ps1` to cross-reference by `ProcessName` / `PID`. |
| **OleViewDotNet** *(James Forshaw)* | Builds a unified COM/DCOM database resolving ProxyStubs, TypeLibs, `Elevation` flags, and parses live `CoInitializeSecurity` (`gSecDesc`) out of running non-PPL processes. | Export the host's COM database to JSON and join on CLSIDs observed in `HKCR\CLSID\{...}` registry events or `Microsoft-Windows-COMRuntime` ETW events. |
| **Windows UIA MCP (`CursorTouch/Windows-MCP` / `locomorange/uiautomation-mcp`) + `SystemAccessMCP`** | Fast, deterministic UI Automation tree traversal for usermode apps + `HostHyperV` for Secure Desktop (`consent.exe` / Winlogon). | Drive active UI surface fuzzing during trace capture (`Capture-AppSurfaceTrace`) and automate PoC reproduction in `Research-Lead`. |
| **Official WinDbg MCP (TTD) & `x64dbg-mcp-server`** | Time-Travel Debugging (`.run` traces) and live conditional breakpoint verification of race conditions and token states. | Prove `EXPLOITABLE` verdicts in `Research-Lead` with exact instruction/token evidence. |
| **RpcView** *(Optional CLI/GUI)* | Decompiles live registered RPC interfaces directly from `rpcrt4.dll` private heap structures in running processes (catches dynamically registered interfaces that static PE scanning misses). | Point at high-interest service PIDs identified in `high_confidence_leads.json`. |

---

### Tier 3: Custom Kernel Driver (`ProcmonSecDrv.sys`) — When & Why to Build One

Even an elevated Administrator with `SeDebugPrivilege` hits **three hard OS kernel walls** in modern Windows 10/11:

> [!IMPORTANT]
> **Why User-Mode Tooling Hits a Wall:**
> 1. **PPL (Protected Process Light) Memory Stripping**: User-mode tools (`NtApiDotNet`, `OleViewDotNet`, `RpcView`) cannot open `PROCESS_VM_READ` handles to PPL processes (`services.exe`, `lsass.exe`, `csrss.exe`, `smss.exe`, `MsMpEng.exe`, `WerFaultSecure.exe`). Thus, you cannot read their in-memory RPC interface tables, RPC security callbacks, or runtime `CoInitializeSecurity` descriptors from user mode.
> 2. **DACL Read Denials (`exact-file-denied` / `registry-denied`)**: When an object's DACL denies `READ_CONTROL` to the scanner, `Get-Acl` fails ([ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1#L1014)).
> 3. **Missing Kernel Callbacks in Procmon (`PROCMON24.SYS`)**: Procmon only hooks File (`FltRegisterFilter`), Registry (`CmRegisterCallbackEx`), and Process/Thread creation. It does **not** capture `OpenProcess`/`OpenThread` access checks, `Section`/`Mutant`/`Event`/`SymbolicLink` opens with caller impersonation context, or `_DEVICE_OBJECT` flags (`FILE_DEVICE_SECURE_OPEN`).

#### Proposed Custom Driver Architecture (`ProcmonSecDrv.sys`)
Since `ProcmonAnalyzer`'s research workflow already targets a **snapshotted Windows test VM** where `bcdedit /set testsigning on` is supported ([AdminToSystemKernel_Research_Prompt.md](AdminToSystemKernel_Research_Prompt.md#L22-L23)), a lightweight KMDF/WDM research driver unlocks 100% visibility:

```mermaid
flowchart TD
    subgraph UserMode["ProcmonAnalyzer User-Mode Pipeline"]
        Collector["CaptureNativeTrace / Enrich-Permissions.ps1"]
        Analyzer["AnalyzeExecutionLeads.ps1"]
    end

    subgraph KernelMode["Custom Research Driver (ProcmonSecDrv.sys)"]
        IOCTL["IOCTL Dispatcher (IRP_MJ_DEVICE_CONTROL)"]
        M1["Module 1: Universal SD & Label Reader<br/>(ObReferenceObjectByHandle/Name + ObGetObjectSecurity)<br/>Bypasses READ_CONTROL denials"]
        M2["Module 2: Device & Driver Auditor<br/>Walks \\Driver\\* & \\Device\\*<br/>Extracts _DEVICE_OBJECT.SecurityDescriptor,<br/>Characteristics (FILE_DEVICE_SECURE_OPEN),<br/>and IRP_MJ_DEVICE_CONTROL handler addresses"]
        M3["Module 3: PPL Memory & Handle Bridge<br/>(MmCopyVirtualMemory / KeStackAttachProcess)<br/>Lets NtApiDotNet & OleViewDotNet dump<br/>RPC & COM tables from PPL processes"]
        M4["Module 4: ObRegisterCallbacks + Handle Monitor<br/>Logs cross-IL OpenProcess / OpenThread /<br/>DuplicateHandle with DesiredAccess & Impersonation"]
    end

    Collector <-->|"DeviceIoControl"| IOCTL
    IOCTL --> M1
    IOCTL --> M2
    IOCTL --> M3
    M4 -->|"ETW / Ring Buffer"| Collector
    Collector --> Analyzer
```

---

## 8. Unified New `ExploitPrimitive` Taxonomy & Phased Implementation Plan

### 8.1 Complete Table of Proposed `ExploitPrimitive` Rules

| Proposed `ExploitPrimitive` | Trigger Condition | `EscalationCategory` | Target Research Prompt |
|---|---|---|---|
| `Parent_Directory_Reparse_Bypass` | Privileged open sets `FILE_OPEN_REPARSE_POINT` on leaf, but an intermediate parent directory is writable/deletable/junction-replaceable by LowPriv/MedIL | `LPE` | `LPE_Research_Prompt.md` |
| `File_DeleteChild_Recreate` | Existing non-writable file consumed by High/SYSTEM process, but LowPriv holds `DELETE` on file (or `FILE_DELETE_CHILD` `0x40` on parent dir) + `FILE_ADD_FILE` on parent dir | `LPE` | `LPE_Research_Prompt.md` |
| `Arbitrary_Delete_ConfigMsi_LPE` | Privileged `SetDispositionInformationFile` / `SetDispositionInformationEx` / `Delete On Close` / `Desired Access: Delete` on a LowPriv-writable path or ancestor | `LPE` | `LPE_Research_Prompt.md` |
| `Arbitrary_DACL_Overwrite` | Privileged `SetSecurityFile` / `RegSetInfoKey` (`Desired Access: Write DAC / Write Owner`) on a path with a LowPriv-writable/replaceable ancestor | `LPE` | `LPE_Research_Prompt.md` |
| `Arbitrary_Move_FileRename` | Privileged `SetRenameInformationFile` where source or destination resides in a user-writable directory | `LPE` | `LPE_Research_Prompt.md` |
| `ACL_WriteDac_WriteOwner` | Privileged consumer accesses File/Reg/Service/Pipe where LowPriv/MedIL holds `WRITE_DAC`, `WRITE_OWNER`, or is `Owner` (without `0x6` write bits) | `LPE` / `UAC_Bypass` | `LPE_Research_Prompt.md` |
| `Signature_TOCTOU_Bypass` | Privileged `CreateFile(Read)` / `WinVerifyTrust` → `CloseFile` → `Load Image` / `Process Create` on a writable path (or `ShareMode` allows concurrent `Write`/`Delete`) | `LPE` | `LPE_Research_Prompt.md` |
| `CheckThenUse_Reparse_TOCTOU` | Same process/thread performs `QueryOpen`/`CreateFile` with `Open Reparse Point` followed by `CreateFile` *without* `Open Reparse Point` on the same path | `LPE` | `LPE_Research_Prompt.md` |
| `BackupSemantics_DACL_Bypass` | Privileged or impersonated open with `Options: Open For Backup` (`FILE_OPEN_FOR_BACKUP_INTENT`) on a user-controllable namespace | `LPE` | `LPE_Research_Prompt.md` |
| `Registry_Data_Path_Reference` | Privileged `RegQueryValue` where `Detail` `Data:` contains a file path or command line resolving to a LowPriv-writable file or missing directory (even if the key itself is read-only) | `LPE` | `LPE_Research_Prompt.md` |
| `Registry_BufferOverflow_TOCTOU` | Privileged `RegQueryValue` with `Result = BUFFER OVERFLOW` on a LowPriv/MedIL-writable registry key | `LPE` | `LPE_Research_Prompt.md` |
| `Pipe_Instance_Squat` | Existing active Named Pipe (`Result = SUCCESS`) accessed by High/SYSTEM where live Pipe DACL grants `FILE_CREATE_PIPE_INSTANCE` (`0x4`) to LowPriv | `LPE` | `LPE_Research_Prompt.md` |
| `Pipe_Client_IPC_Sink` | Active SYSTEM Named Pipe where live Pipe DACL grants `FILE_WRITE_DATA` (`0x2`) to LowPriv (client-to-server IPC fuzzing/coercion lead) | `LPE` / `RCE_Lateral` | `LPE_Research_Prompt.md` |
| `RPC_Unauthenticated_PathSink` | Privileged File/Reg I/O correlated via ETW (`PID`+`TID`) to an RPC call on an interface reachable by LowPriv (especially if `Impersonating` is absent → Pure SYSTEM primitive!) | `LPE` / `RCE_Lateral` | `LPE_Research_Prompt.md` / `RCE_LateralMovement_Research_Prompt.md` |
| `DCOM_Privileged_Activation` | AppID with `RunAs = Interactive User` or `LocalService` (SYSTEM) whose `LaunchPermission`/`AccessPermission` grants `ACTIVATE_LOCAL` to LowPriv | `LPE` / `UAC_Bypass` | `LPE_Research_Prompt.md` / `UAC_Bypass_Research_Prompt.md` |
| `COM_HKLM_Hijack` | `HKLM\SOFTWARE\Classes\CLSID\{...}` accessed by privileged process where `InprocServer32`/`LocalServer32` is `NAME NOT FOUND` or key DACL is LowPriv-writable | `LPE` | `LPE_Research_Prompt.md` |
| `WMI_LocalSystemHost_Sink` | `wmiprvse.exe` (SYSTEM, non-impersonating) File/Reg I/O correlated via `WMI-Activity` ETW to a `__Win32Provider` with `HostingModel = LocalSystemHost` in a LowPriv-callable namespace | `LPE` | `LPE_Research_Prompt.md` |
| `Service_OnDemand_Trigger_Chain` | Any service with a `Binary_Plant` / `Config_Poison` / `DLL_Hijack` lead where Service SD grants `SERVICE_START\|SERVICE_STOP` to LowPriv OR has a LowPriv-writable ETW/WNF Trigger | `LPE` (Severity Boost + Auto-Trigger Flag) | `LPE_Research_Prompt.md` |
| `ScheduledTask_OnDemand_Run` | SYSTEM task touching a writable path whose `TaskCache\Tree\...\SD` grants `TASK_EXECUTE` to LowPriv (or takes `$(Arg0)` user arguments) | `LPE` (Severity Boost + Auto-Trigger Flag) | `LPE_Research_Prompt.md` |
| `Leaked_Privileged_Handle` | Medium-IL process holds an inherited handle (`PROCESS_VM_WRITE`, `PROCESS_DUP_HANDLE`, `TOKEN_DUPLICATE`, `KEY_WRITE`, `FILE_WRITE_DATA`) to a High/SYSTEM object | `LPE` | `LPE_Research_Prompt.md` |
| `Kernel_Device_IOCTL_Surface` | `\Device\<Driver>` opened or `DeviceIoControl` observed where Device DACL grants LowPriv/MedIL access or lacks `FILE_DEVICE_SECURE_OPEN` | `LPE` / `Admin_To_System` | `AdminToSystemKernel_Research_Prompt.md` |
| `SharedSection_MemoryTamper` | Privileged process opens/maps `\BaseNamedObjects\*` `Section` where DACL grants `SECTION_MAP_WRITE` to LowPriv | `LPE` | `LPE_Research_Prompt.md` |
| `Hid_InputCapture_SharedTLC` | Readable shared HID TLC (`0x0C`/`0xFF00`–`0xFFFF`) where `MIRROR_SIG` holds (In ≥ 60, Out = 0, no button caps, ≥1 value cap, 1 link collection) and a key-state bitmap is verified | `Credential_Capture` *(New Category)* | *(New)* `DeviceRead_Research_Prompt.md` |
| `Hid_InputCapture_SystemTLC` | System-class TLC (`0x01/0x02`, `0x01/0x06-0x07`, `0x0D/*`) opens for `FILE_READ_DATA` at LowPriv/MedIL — the OS-exclusive invariant is broken (canary; should never fire) | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `Hid_DeviceStateLeak` | Readable shared TLC that is not a keyboard mirror but exposes device state (on-board macros/profiles, badge/ID, DPI/battery, stored pairing) | `Information_Disclosure` *(New Category)* | `DeviceRead_Research_Prompt.md` |
| `Hid_CommandChannel_Write` | Writable **bidirectional** shared TLC (`Out`/`Feat` > 0) — vendor command channel, on-board macro/profile upload | `Persistence` | `DeviceRead_Research_Prompt.md` |
| `ConDrv_InputInjection` | `\Device\ConDrv*` writable by LowPriv/AppContainer (console input injection → privileged console code exec) | `UAC_Bypass` / `Sandbox_Escape` | `DeviceRead_Research_Prompt.md` |
| `ConDrv_ConsoleRead` | Console device/buffer readable across sessions or integrity levels | `Information_Disclosure` | `DeviceRead_Research_Prompt.md` |
| `ProcessMemory_Read_CrossIL` | Process/token DACL grants `PROCESS_VM_READ` to LowPriv/AppContainer where target IL ≥ High (PPL included) | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `Section_Read_CrossIL` | Named section (`\BaseNamedObjects\*`, `\Sessions\*\...`) grants `SECTION_MAP_READ`/`SECTION_MAP_WRITE` across IL | `Information_Disclosure` | `DeviceRead_Research_Prompt.md` |
| `CredentialFile_Readable` | LowPriv-readable file matches a credential pattern (`unattend.xml`/`sysprep.inf`/GPO `Groups.xml` `cpassword`/IIS config/`*.rdp`/`*.kdbx`/SSH keys/`SAM`+`SYSTEM` copies/`NTDS.dit`/browser DBs) | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `RegistrySecret_Readable` | LowPriv-readable secret value (`Winlogon\DefaultPassword`, `AutoAdminLogon`, SNMP `ValidCommunities`, VNC/backup passwords) | `Credential_Capture` | `DeviceRead_Research_Prompt.md` |
| `DeviceDirectOpen_Bypass` | `\GLOBALROOT\Device\...` open succeeds where the interface-symlink path or its SDDL suggests denial | `LPE` | `DeviceRead_Research_Prompt.md` |
| `UIPI_HighIL_MessageSink` | High-IL or SYSTEM process owns a window (`HWND`) in interactive `WinSta0\Default` with `ChangeWindowMessageFilterEx` exceptions or `uiAccess="true"` | `LPE` / `UAC_Bypass` | `UAC_Bypass_Research_Prompt.md` |
| `AppContainer_Sandbox_Escape` | Any of the above primitives where `WritableByAppContainer` (`S-1-15-2-1` / `S-1-15-2-2` + Low IL) is `true` | `Sandbox_Escape` *(New Category)* | *(New)* `SandboxEscape_Research_Prompt.md` |

---

### 8.2 Phased Implementation Order

1. **Phase 1 — Deep Parser & Static ACL Engine Upgrade (`Rev 3.4`, 100% Read-Only, Zero External Deps) — [COMPLETED]:**
   - ✅ **Comprehensive Multi-Layer Writability Model (`Invoke-DaclEvaluation` & `Get-PathWritability`)** in [ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1):
     - **Leaf Write & DACL/Ownership Rights (`AclSource = exact`):** Evaluates `WriteData | AppendData` (`0x6`), `SetValue | CreateSubKey` (`0x6`), `KEY_CREATE_LINK` (`0x20`), `WRITE_DAC` (`0x40000`), `WRITE_OWNER` (`0x80000`), and implicit `Owner` `WRITE_DAC` rights (respecting `S-1-3-4` `OWNER_RIGHTS` restrictions) across all 4 perspectives (`LowPriv`, `AppContainer`, `MediumILAdmin`, `HighILAdmin`).
     - **Parent Delete + Recreate on Existing Files (`AclSource = parent-delete-recreate`), Existing Directories (`AclSource = dir-delete-recreate`), & Existing Registry Keys (`AclSource = registry-parent-delete-recreate`):** Even when an existing file, folder, or registry key is read-only (`SYSTEM:(F)`), flags it as controllable if a principal holds `DELETE` (`0x10000`) on the child (or `FILE_DELETE_CHILD` `0x40` / `WRITE_DAC` on the parent) **plus** child-creation rights (`FILE_ADD_FILE` `0x2`, `FILE_ADD_SUBDIRECTORY` `0x4`, or `KEY_CREATE_SUB_KEY` `0x4`) on the parent.
     - **Missing Target & Missing Intermediate Directory Creation (`AclSource = ancestor`):** Walks up to the closest existing ancestor directory or registry key; if intermediate directories do not exist and the existing ancestor grants `FILE_ADD_SUBDIRECTORY` (`0x4`), sets `HasWritableAncestor = $true` and records the first missing subdirectory (`WritableAncestorPath`) as a junction-plant target.
     - **Existing Ancestor Directory / Key Replacement (`AclSource = ancestor-dir-replaceable` & `registry-ancestor-replaceable`):** Walks up to 8 ancestor levels even when the leaf exists and is root-owned, detecting both (a) **Parent Delete/Rename + Recreate** (`DELETE` on `$ancDir` or `FILE_DELETE_CHILD` on `$ancParent`, plus `FILE_ADD_SUBDIRECTORY` on `$ancParent`) and (b) **In-Place Directory Empty + Mount-Point Reparse** (`FILE_DELETE_CHILD` + `FILE_WRITE_DATA`/`WRITE_DAC` on `$ancDir` itself). Also mirrored in the C# fast pre-filter (`IsFsPathControllableFast`) for 1GB+ traces.
   - ✅ **Registry `Data:` Target Path Extraction & Full Writability Evaluation (`Registry_Data_Path_Reference`):** Extracts clean filesystem/UNC paths from `RegQueryValue`/`RegSetValue` `Detail` strings (handling quotes, environment variables, `\SystemRoot\`, `\??\`, and command-line arguments) and runs `Get-PathWritability` on the referenced target path (`RegistryDataTarget*`), catching **read-only `HKLM` keys** whose data points to controllable files or directories.
   - ✅ **Live Named Pipe DACL Queries (`Pipe_Instance_Squat` vs `Pipe_Client_IPC_Sink`):** Queries live `\\.\pipe\*` security descriptors to separate `FILE_CREATE_PIPE_INSTANCE` (`0x4`) server-squatting from `FILE_WRITE_DATA` (`0x2`) client IPC sinks and `NAME NOT FOUND` unbound pipe plants.
   - ✅ **Real Mandatory Integrity Labels (`NativeSaclReader`):** Queries `advapi32!GetNamedSecurityInfoW` with `LABEL_SECURITY_INFORMATION` (`0x10`) to read true `Low` / `Medium` / `High` / `System` mandatory labels without requiring `SeSecurityPrivilege`.
   - ✅ **4th Perspective (`WritableByAppContainer`), `SandboxEscape_Research_Prompt.md` & `S-1-5-80-*` Service SIDs:** Tracks `ALL APPLICATION PACKAGES` (`S-1-15-2-1`), `LPAC` (`S-1-15-2-2`), Capability SIDs (`S-1-15-3-*`), and per-service SIDs (`WritableServiceSids`), routing sandbox escape leads to [SandboxEscape_Research_Prompt.md](SandboxEscape_Research_Prompt.md).
   - ✅ **Temporal Sequence & Granular Detail Detection:** Tracks ordered per-path sequences for `Signature_TOCTOU_Bypass` (`SeenPrivReadOrVerify` → `Load Image`/`Process Create`) and `CheckThenUse_Reparse_TOCTOU` (`SeenPrivReparseCheck` with `Open Reparse Point` → subsequent privileged open without `Open Reparse Point`), plus `Parent_Directory_Reparse_Bypass`, `File_DeleteChild_Recreate`, `Arbitrary_Delete_ConfigMsi_LPE`, `Arbitrary_DACL_Overwrite`, `Arbitrary_Move_FileRename`, `BackupSemantics_DACL_Bypass`, `Registry_BufferOverflow_TOCTOU`, and `COM_HKLM_Hijack` in [AnalyzeExecutionLeads.ps1](skills/Analyze-ExecutionLeads/scripts/AnalyzeExecutionLeads.ps1).
2. **Phase 2 — Native Subsystem Permission Auditors & ETW Correlation (`Rev 3.5`, Zero External Deps) — [COMPLETED]:**
   - ✅ **Built [EnrichSystemPermissions.ps1](skills/Enrich-SystemPermissions/scripts/EnrichSystemPermissions.ps1) & [Enrich-SystemPermissions/SKILL.md](skills/Enrich-SystemPermissions/SKILL.md) (100% Read-Only, Zero External Deps):**
     - **SCM Services & TriggerInfo (`Service_OnDemand_Trigger_Chain`):** Audits Service Security Descriptors (`QueryServiceObjectSecurity` for `SERVICE_CHANGE_CONFIG`, `WRITE_DAC`, `WRITE_OWNER`, `SERVICE_START`, `SERVICE_STOP`, `SERVICE_USER_DEFINED_CONTROL`) and `TriggerInfo` subkeys (ETW Provider `Type 6` cross-referenced with `WMI\Security` GUID SDs, RPC/NamedPipe `Type 5`, WNF `Type 8`), mapping `ImagePath` and `ServiceDll` binaries to enrich File/Registry leads in `AnalyzeExecutionLeads.ps1`.
     - **Scheduled Tasks `TaskCache` SDs (`ScheduledTask_OnDemand_Run`):** Audits `HKLM\...\Schedule\TaskCache\Tree\*\SD` (`TASK_EXECUTE` `0x20`, `FILE_WRITE_DATA`, `WRITE_DAC`) and task XML metadata (`UserId`, `RunLevel`, `$(Arg0)` arguments).
     - **DCOM / COM Registry Binary SDs (`DCOM_Privileged_Activation`):** Evaluates `HKLM\SOFTWARE\Classes\AppID\{GUID}` (`LaunchPermission`, `AccessPermission`, `RunAs`, `LocalService`) against `MachineLaunchRestriction` / `MachineAccessRestriction` ceilings.
     - **WMI Namespace SDs & `HostingModel` (`WMI_LocalSystemHost_Sink`):** Recursively audits `__SystemSecurity::GetSecurityDescriptor` (`WBEM_METHOD_EXECUTE`, `WBEM_WRITE_PROVIDER`, `WRITE_DAC`) and `__Win32Provider` instances with `LocalSystemHost` / `Decoupled` hosting models.
     - **Process DACLs & System-Wide Leaked Handles (`Leaked_Privileged_Handle`):** Audits High/SYSTEM Process Security Descriptors (`GetSecurityInfo`) and queries `ntdll!NtQuerySystemInformation(SystemExtendedHandleInformation = 64)` for privileged kernel object handles leaked into lower-IL processes.
     - **UIPI High-IL Interactive Windows (`UIPI_HighIL_MessageSink`) & Kernel Devices/Sections (`Kernel_Device_IOCTL_Surface`, `SharedSection_MemoryTamper`):** Enumerates top-level and `HWND_MESSAGE` windows owned by High/SYSTEM processes in `WinSta0\Default`, plus `\Device\*` driver security descriptors and `\BaseNamedObjects\*` shared memory sections.
   - ✅ **Upgraded [CaptureNativeTrace.ps1](skills/Capture-NativeTrace/scripts/CaptureNativeTrace.ps1), [ParseEtwTrace.ps1](skills/Parse-NativeTrace/scripts/ParseEtwTrace.ps1), & [ui/public/NativeTrace.ps1](ui/public/NativeTrace.ps1):**
     - Added `Microsoft-Windows-RPC`, `Microsoft-Windows-COMRuntime`, `Microsoft-Windows-WMI-Activity`, and `Microsoft-Windows-Kernel-Object` providers and correlated per-`(PID, TID)` `RPC_Context`, `COM_Context`, and `WMI_Context` into the normalized CSV feed.
3. **Phase 2.5 — Read-Side Surface (`Rev 4.2`, Zero Driver / Zero MCP / Zero VM) — [COMPLETED - static/dynamic tooling shipped; K55-specific VM runs ruled out (no USB passthrough), Module 5 mechanism validation stays VM-gated]:**
   - **Delivered:** `skills/_shared/ReadAccess.ps1` (shared SID-based read perspectives); `Enrich-ReadSurfaces` (credential-file/registry-secret scan + `read_surfaces_audit.json`); `Probe-HidSurface.ps1` (present-only HID enumeration, caps/usage-page classification, empirical access matrix, `MIRROR_SIG`, `device_read_surfaces.json`); `Test-HidInputCapture.ps1` (two-phase VM-gated capture verifier, refuses non-VM hosts); parser `ReadableFrom` + `read_surfaces.json` emission + `DeviceIoControl` decoding; `Enrich-SystemPermissions` `PROCESS_VM_READ` audit; analyzer `-ReadSurfacePath` merge + read-side categories; `DeviceRead_Research_Prompt.md` wired into all four catalogs; FP-R1..FP-R13 documented.
   - **Trace-driven contract:** the probe builds `hid_device_catalog.json` (context only, no leads); the parser emits `device_access.json` (who opened/read which device); the analyzer joins them and only then emits `Hid_InputCapture_*` / `Device_Read_Observed`. `Test-ReadSurfaces.ps1` verifies exactly this with a synthetic trace (catalog alone produces zero device leads).
   - **Still manual:** the vendor-software-off discriminator and the macro upload run. Secure-desktop capture was measured on 2026-12-13 (operator PoC): vendor collections do **not** deliver UAC/Winlogon input. The UI Read Surfaces tab and the project "Re-analyze" action shipped in Rev 4.2.1.
   - **Parser:** read-mask evaluation (`FILE_READ_DATA` / `READ_CONTROL` / `GENERIC_READ`) in `Invoke-DaclEvaluation`; stop dropping read-only paths at [#L2522](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1) and emit `read_surfaces.json`; replace the SCM-SD device heuristic ([#L2081](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1)) with real `_DEVICE_OBJECT` SD + empirical open probe; decode `DeviceIoControl` control codes ([#L434](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1)); evaluate actual section map rights ([#L2072](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1)); add the credential-file/registry classifier.
   - **New skill `Enrich-ReadSurfaces`** (separate from `Enrich-SystemPermissions`, whose contract forbids opening devices): present-only enumeration (`CM_Get_Device_ID_List` — 36/52 `DeviceClasses` entries were stale), `HidD_GetPreparsedData`/`HidP_GetCaps` on 0-access handles, `MIRROR_SIG` classification, per-mask open matrix with exact `Win32Error`, device-stack / virtual-device resolution.
   - **Analyzer:** rules R40–R51, `ReadableFrom` perspective, `Credential_Capture` / `Information_Disclosure` categories, FP-R1…R13 suppressions.
   - **Context propagation:** the UI cognitive prompt receives a host-state context (device-handle holders, read-surface leads, subsystem DACL leads, mirror collections; `GET /api/host-context` for inspection), and `Research-Lead` stages a per-lead `host_context.json` (device handles + catalog entry + matching read-surface/DACL leads) referenced from `manifest.json`.
   - **Prompt preview / context mode:** `POST /api/preview-prompt` builds the exact prompt (shared `buildPrompt`), the confirmation modal renders it in a scrollable block with the real token estimate, and a compact/full toggle switches the host-context caps (20 rows/source vs everything up to 2000). Full is flagged "too large" above ~100k tokens with a compact recommendation.
   - **Research prompt:** `DeviceRead_Research_Prompt.md` + registration in `Get-ResearchPromptForPrimitive.ps1`, `ui/server.js`, `README.md`, `Analyze-ExecutionLeads/SKILL.md`.
   - **VM-only (semantic, not infrastructure):** vendor-software-off discriminator, macro upload (V3), `\Device\ConDrv` (V4). Secure-desktop capture was answered by the operator PoC (negative).
   - **Measured limitation (2026-12-10): the device-specific VM runs are NOT testable.** Hyper-V has no USB passthrough, and a Windows 11 guest exposes only its synthetic keyboard - no virtual HID collection mirrors the physical K55's input (verified on the guest: the probe finds only the VM's own HID devices, and typing on the host keyboard produces nothing in the guest). Consequence: vendor-software-off / COL04 / macro semantics are answered on the capture host read-only (handle audit + the reader proof) or over USB-over-IP, not in the VM; secure-desktop capture was answered by the operator PoC (negative). The VM is reserved for **Module 5 mechanism validation** (test-signed driver + any HID device, since the handle-open callback is device-agnostic).
   - **Exit:** the prober reproduces `MIRROR_SIG` on the reference device; no new false positives on the 1 GB `BootLogProcMonAll.CSV` benchmark; 31/31 existing `Test-Analyzer.ps1` cases green.
4. **Phase 3 — MCP Integration & `Verify-LeadStatically` Skill (`Rev 3.6`) — [COMPLETED]:**
   - ✅ **Built [VerifyLeadStatically.ps1](skills/Verify-LeadStatically/scripts/VerifyLeadStatically.ps1) & [Verify-LeadStatically/SKILL.md](skills/Verify-LeadStatically/SKILL.md) (100% Static & Read-Only):**
     - **Automated Target Binary & Module Resolution:** Resolves generic host processes (`svchost.exe`, `taskhostw.exe`, `dllhost.exe`, `ntoskrnl.exe`) to their true backing PE binary, DLL, script, or `.sys` driver via SCM `ServiceDll`/`ImagePath`, Scheduled Task XML `<Command>` & `<ComHandler><ClassId>{GUID}</ClassId></ComHandler>` $\rightarrow$ `CLSID\{GUID}\InprocServer32`/`LocalServer32`, DCOM `AppID` $\rightarrow$ `LocalService` / `CLSID` mapping, and Kernel Driver `\Device\<drv>` $\rightarrow$ `Services\<drv>\ImagePath`.
     - **Native C# PE Header, Import Table, Manifest & String RVA Analyzer (`StaticPeAnalyzer`):** Parses `.exe`/`.dll`/`.sys` binaries read-only to extract architecture, security mitigations (`ASLR`, `HighEntropyVA`, `NX`, `CFG`, `ForceIntegrity`), Authenticode status, embedded manifest flags (`AutoElevate`, `UiAccess`, `requestedExecutionLevel`), categorized dangerous imports (`ImpersonationApis`, `ExecutionSinkApis`, `DaclSecurityApis`, `FileRegSinkApis`, `RpcComIpcApis`), plain-text script sinks (`.vbs`/`.ps1`/`.bat`/`.cmd`), and exact UTF-16LE/ASCII string RVAs/VAs.
     - **Optional `NtObjectManager` / `NtApiDotNet` Integration & IDA MCP Playbook Generation:** Auto-detects `Get-RpcServer` when installed, answers the 4 static verification questions (`Q1_FlagCheck`, `Q2_ImpersonationCheck`, `Q3_SinkIdentification`, `Q4_TriggerReachability`), and generates `static_verification_results.json`, `ida_mcp_verification_queue.json`, and `Static_Verification_Report.md` for **Official Hex-Rays IDA MCP (`HexRaysSA/ida-mcp`)** and **`mrexodia/ida-pro-mcp`**.
   - ✅ **Upgraded [Research-Lead/SKILL.md](skills/Research-Lead/SKILL.md), [Start-LeadResearch.ps1](skills/Research-Lead/scripts/Start-LeadResearch.ps1), & Research Prompts ([LPE_Research_Prompt.md](LPE_Research_Prompt.md), [UAC_Bypass_Research_Prompt.md](UAC_Bypass_Research_Prompt.md), [AdminToSystemKernel_Research_Prompt.md](AdminToSystemKernel_Research_Prompt.md), [SandboxEscape_Research_Prompt.md](SandboxEscape_Research_Prompt.md)):**
     - Integrated pre-VM `Verify-LeadStatically` + IDA MCP enrichment directly into staged `Execution_Lead_N\manifest.json` and `README.md` workspaces, alongside the 3-tier GUI MCP architecture (`Windows-MCP`/`uiautomation-mcp` Tier 1 Usermode UIA, `SystemAccessMCP` Tier 2 Secure Desktop/Hyper-V, Chrome DevTools MCP Tier 3 Electron/WebView2) and **Official Microsoft WinDbg MCP (Time-Travel Debugging / TTD)**.
5. **Phase 4 — Custom Research Kernel Driver (`ProcmonSecDrv.sys`, `Rev 4.0`) — [COMPLETED]:**
   - ✅ **Built & Compiled [ProcmonSecDrv.c](driver/ProcmonSecDrv/ProcmonSecDrv.c), [ProcmonSecDrv.h](driver/ProcmonSecDrv/ProcmonSecDrv.h), [Build-ProcmonSecDrv.ps1](driver/ProcmonSecDrv/Build-ProcmonSecDrv.ps1), [Install-ProcmonSecDrvInVM.ps1](driver/ProcmonSecDrv/Install-ProcmonSecDrvInVM.ps1), & [Invoke-ProcmonSecDrvClient.ps1](driver/ProcmonSecDrv/Invoke-ProcmonSecDrvClient.ps1):**
     - **Module 1 (`IOCTL_PROCMONSEC_QUERY_OBJECT_SD`):** Reads raw self-relative `SECURITY_DESCRIPTOR` bytes via kernel-mode `ZwOpenFile`/`ZwOpenKey` (`KernelMode` access mode) + `ObGetObjectSecurity` and `PsLookupProcessByProcessId`, bypassing user-mode `READ_CONTROL` denials and PPL process restrictions.
     - **Module 2 (`IOCTL_PROCMONSEC_QUERY_DRIVER_DEVICES`):** Walks live `_DRIVER_OBJECT` / `_DEVICE_OBJECT` chains (`\Driver\*`) in kernel memory, extracting live `_DEVICE_OBJECT->SecurityDescriptor`, `Characteristics` (`FILE_DEVICE_SECURE_OPEN = 0x100`), and exact `MajorFunction[IRP_MJ_CREATE / IRP_MJ_DEVICE_CONTROL]` dispatch routine addresses.
     - **Module 3 (`IOCTL_PROCMONSEC_READ_PPL_MEM`):** Provides a `SeDebugPrivilege`-gated read-only `MmCopyVirtualMemory` bridge for inspecting RPC/COM structures inside PPL processes (`services.exe`, `lsass.exe`, `csrss.exe`).
     - **Module 4 (`IOCTL_PROCMONSEC_DRAIN_HANDLE_EVENTS`):** Links with `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`) and registers a passive `ObRegisterCallbacks` observer on `PsProcessType` logging cross-process handle creation/duplication requests into a spinlock-protected ring buffer automatically consumed by [EnrichSystemPermissions.ps1](skills/Enrich-SystemPermissions/scripts/EnrichSystemPermissions.ps1).
     - **Planned Module 5 (device-access telemetry) - the only remaining source:** the measured ETW/Procmon gap (section 5.1) means no user-mode telemetry names a HID device open. Two mechanisms, primary then fallback:
       1. **`ObRegisterCallbacks` on `IoFileObjectType`** with `OB_OPERATION_HANDLE_CREATE` only (handle-duplicate registration is rejected for file objects). Undocumented for file objects - Microsoft documents only process/thread/desktop - but reported working on Windows 10 by protector/EDR code. The pre-op receives the `PFILE_OBJECT`; `FileObject->DeviceObject` gives the device, and `ObQueryNameString` yields `\Device\HID#VID_...&COL03#...`. Must be validated on the test VM before relying on it. **The validation does not need the K55**: any HID device the guest exposes works, because the callback is device-agnostic - open the guest's synthetic keyboard from a user process and confirm the event carries PID + device name.
       2. **Fallback - HID device-stack filter:** create a filter device object and attach it to each `\Device\HID*` device (`IoAttachDeviceToDeviceStackSafe`), then observe `IRP_MJ_CREATE` / `IRP_MJ_READ` / `IRP_MJ_CLOSE`. This is what real HID filter drivers do; it is more code and needs PnP care, but it does not rely on undocumented behaviour.
     Either way the emitted event is the same: requestor PID, desired/granted access, operation, and device name - drained through the existing ring buffer and IOCTL client, converted to synthetic `CreateFile`/`ReadFile` rows that the parser already classifies into `device_access.json`. Gated on the same test-signing VM contract as the rest of `ProcmonSecDrv.sys`.
       **Status (2026-12-13): mechanism validated on the Windows 11 22621 test VM; host deployment not done.** Measured: `ObRegisterCallbacks(IoFileObjectType)` returns `STATUS_INVALID_PARAMETER` (`0xC000000D`) on this build - the undocumented path is closed, and `\Driver\HidClass` also fails to resolve (`0xC0000034`), so the shipped mechanism is the HID device-stack filter: `IoGetDeviceInterfaces(GUID_DEVINTERFACE_HID)` -> `IoGetDeviceObjectPointer` -> `IoAttachDeviceToDeviceStackSafe`. Events carry caller PID/TID, desired access, device type, device object name and interface symbolic link (the `HID#VID_...&COLxx` identity the catalog joins on). Measured: 1 Hyper-V input collection attached; 7-14 `IRP_MJ_CREATE` events drained per 30 s with the probe PID; `Convert-DeviceEventsToTrace.ps1` -> parser produced `device_access.json` and the analyzer emitted `Device_Read_Observed` (`Information_Disclosure`, NonPrivilegedRead=true). The hardware path form (`HID#VID_...&COLxx`) is covered by `Test-DeviceRead.ps1` section 4, which asserts the parser extracts `DeviceKey` so the catalog join works on a physical host. The same interface GUID reaches the K55 collections on a physical host; loading the driver on the capture host remains the operator decision.
6. **Phase 4.1 — Empirical False-Positive Hardening (`FP-1` through `FP-13`, `Rev 4.1`) — [COMPLETED]:**
   - ✅ **Phase 2 Subsystem FP-1 through FP-6 Fixed & Verified** in [EnrichSystemPermissions.ps1](skills/Enrich-SystemPermissions/scripts/EnrichSystemPermissions.ps1):
     - **FP-1 (SCM Service SD vs. Device SD):** Changed `Services\<drv>\Security` fallback from file mask `0x500C0003` (`Kernel_Device_IOCTL_Surface`) to SCM service mask `0x500C0002` (`SERVICE_CHANGE_CONFIG | WRITE_DAC | WRITE_OWNER` -> `Service_BinaryPath`). Eliminated all 21 false-positive driver IOCTL leads when running without the kernel bridge.
     - **FP-2 & FP-3 (Principal Derivation & Task `<GroupId>`):** Derived `EffectivePrincipal` / `Integrity` from real task `<UserId>` / DCOM `RunAs` / service `ObjectName` instead of hardcoding `"System"`, and stopped treating `<GroupId>` + `RunLevel=HighestAvailable` as SYSTEM.
     - **FP-4 (Protected `\Microsoft\Windows\` Task Tree & Action Binary Check):** Suppressed non-admin modification claims under `\Microsoft\Windows\**`, added `Test-TaskActionBinaryControllableLowPriv` so non-standard paths (e.g., Defender `MpCmdRun.exe`) only fire when actually writable/creatable by LowPriv, and calibrated severity (`Critical` for confirmed modifiable/creatable task binaries vs. `High` for `$(ArgN)` parameter-injection surfaces).
     - **FP-5 & FP-6 (DCOM `Interactive User` & Machine Activation Default):** Separated `Interactive User` from SYSTEM-backed AppIDs and gated direct DCOM LPE leads on writable AppID registry keys (`KEY_SET_VALUE`/`WRITE_DAC`/`WRITE_OWNER`) rather than machine-default `LaunchPermission`.
     - **Live Verification Result:** Reduced Phase 2 direct subsystem leads from **134 -> 3** (`1 Critical` = the 1 verified true-positive SYSTEM task binary-plant `MyTaskName`; `2 High` = genuine `SYSTEM` `$(ArgN)` surfaces `FamilySafetyRefreshTask` and `Automatic-Device-Join`).
   - ✅ **Phase 1 Trace FP-7 through FP-13 Fixed & Benchmarked** in [ParseProcmonTraceTestWritablePaths.ps1](skills/Parse-ProcmonWriteables/scripts/ParseProcmonTraceTestWritablePaths.ps1) and [AnalyzeExecutionLeads.ps1](skills/Analyze-ExecutionLeads/scripts/AnalyzeExecutionLeads.ps1):
     - Fixed `HKCR` merged-view resolution (`HKLM\SOFTWARE\Classes`) & protected COM containers (**FP-7**), immediate-parent / `FILE_ADD_FILE` vs `FILE_ADD_SUBDIRECTORY` / `KEY_SET_VALUE` vs `KEY_CREATE_SUB_KEY` masks (**FP-8**), user-session child principal attribution & benign reader isolation (**FP-9** / **FP-10**), own-profile/own-hive filtering & `Cert_Plant` `LowPriv`/`MediumILAdmin` perspective gating (**FP-11**), impersonation / High-IL auto-elevate gating for `HKCU` COM/Env/Registry coercion (**FP-12**), junction-convertibility & perspective separation (**FP-13**), and widened conditional-ACE (`XA`) pre-scan mask in `Invoke-DaclEvaluation` to cover all auxiliary bits.
     - **Unit Tests ([Test-Analyzer.ps1](Test-Analyzer.ps1)):** **31/31 primitives + Phase 3 + Phase 4 passing**.
     - **1GB `BootLogProcMonAll.CSV` Benchmark (6,054,550 events):** Parser reduced candidate canonical paths from `73,404 -> 20,723` (`20,576` writable, `868` conditional ACEs isolated, `152s`); analyzer reduced high-confidence leads from **9,517 raw (4,553 deduplicated) -> 91** (`98.0%` reduction from deduplicated / `99.0%` from raw: `73 LPE`, `13 Admin_To_System`, `3 RCE_Lateral`, `2 Proxy_Execution`), cleanly preserving both genuine `SYSTEM` ASUS `ROGLiveService` DLL probes (`Binary_Plant_HighPriv`), the `Everyone:FullControl` NVIDIA `ProgramData` tree, and genuine `LowPriv`-writable `HKLM` keys (`Tracing\*\FileDirectory`, `Wbem\Transports\Decoupled`).


### 8.3 Phase 5 - USB Device Layer (planned)

**Status: P1 SHIPPED 2026-12-13** (`Get-UsbInventory.ps1`: 18 rows on this host, joins the HID catalog by DeviceKey, auto-runs on upload as the `usb-inventory` misc scan). P2-P4 still planned. Separate from the process-attribution track: USB events are device-level and carry no PID. Do not merge them into `device_access.json` - they are a different evidence class, like the point-in-time handle audit.

**Measured on the development host (2026-12-10):** 13 USB ETW providers exist (`USB-UCX`, `USB-USBHUB3`, `USB-USBPORT`, `USB-USBXHCI`, `USB-USBHUB`, `USB-MAUSBHOST`, `USB-CCID`, `USBVideo`, `USB Storage Driver Tracing Provider`, `TerminalServices-Client/ServerUSBDevices`). A 6-second probe capture produced **4.25 MB / 16,235 events** (~2.7k/s with only a mouse polling). **`tracerpt` does not decode these providers** - `User Data` is raw (`DataSize=0`, pointer-looking values) - so the parser needs TMFs from the `usbxhci.sys` / `ucx01000.sys` / `usbhub3.sys` / `usbport.sys` PDBs through the existing symbol-server -> `tracepdb` -> `tracefmt` pipeline. Payload visibility (whether interrupt-IN report bytes are in the events) is unconfirmed and must be settled before P3's uncorrelated-input rule.

- **P1 - USB inventory (Misc Scan, no trace).** Devices (VID/PID/serial), composite topology, interfaces, endpoints, class/subclass/protocol, driver stack + versions, port path, power state. Feeds the HID catalog richer instance/port data. Cheapest and highest value.
- **P2 - USB ETW capture + parse (opt-in `-IncludeUsb`).** TMF extraction for the four stack binaries; parse URBs into `usb_events.json`: device key, interface, endpoint, transfer type, direction, length, status. Metadata by default; payload bytes opt-in, capped, and class-filtered (storage/network excluded by default).
- **P3 - USB leads (generic primitives).** `Usb_Vendor_Channel_Traffic` (bulk/interrupt to a vendor interface with no OS binding - firmware/macro channel), `Usb_Descriptor_Mismatch` (HID/keyboard claim with vendor bulk endpoints, class/subclass disagreement), `Usb_Device_Input_Uncorrelated` (HID interrupt IN with no matching local input - lab/VM only; depends on payload visibility), `Usb_Redirected_Device` (TerminalServices USB redirection), `Usb_Stack_Driver_Outdated` (inventory, not exploit).
- **P4 - `USB_Research_Prompt.md`.** Descriptor fuzzing, HID injection, DFU/vendor-channel abuse, hub/port swap, redirector abuse - registered in the prompt catalog like the other six.

**Exit criteria:** P1 catalog on the host; P2 decodes a 10-second bus capture with device/endpoint/transfer fields; P3 produces at least one vendor-channel lead on the K55 MI_01 control channel with a clean negative on the mouse; no payload leakage by default.

### 8.4 Phase 6 - Bluetooth & WLAN inventory (skeleton shipped)

**Status: skeleton shipped (`Get-WirelessInventory.ps1`).** Read-only, no trace, degrades to empty instead of failing.

- **Bluetooth:** adapters, paired/connected devices, transport (classic vs LE), service class (HID, HID-over-GATT, A2DP, AVRCP, OBEX, SPP, ...) and a stable `DeviceKey`. BT HID devices already flow through the HID layer, so they are probed and handle-audited like USB; the inventory adds bond/service context.
- **DeviceKey fix (shipped):** the key parsers only understood USB-style `VID_xxxx&PID_xxxx`. BT uses `VID&0002054C_PID&0F1E`, `DEV_VID&02046D_PID&B019` and `DEV_<MAC>`; all three parsers (probe, handle audit, trace parser) now emit `BT:VID&..._PID&...` / `BT:DEV_<MAC>`. Without this a BT mirror keyboard would have been catalogued keyless and mis-classified as non-mirror.
- **WLAN:** interfaces (state/SSID/BSSID/auth/cipher) and saved profiles (SSID, authentication, cipher, key presence, auto-connect). **Key material is never read** - only `KeyPresent`. Code-complete but untested on this host (no WLAN adapter); empty arrays plus a Note, fix-forward when real gear is attached.
- **Known limits:** BT service GUIDs are a curated subset; WLAN profile XML parsing depends on admin readability of `C:\ProgramData\Microsoft\Wlansvc\Profiles`.

### 8.5 Phase 7 - Bluetooth & WLAN behaviour trace (planned)

**Status: PLANNED.** Opt-in providers: `BTH-BTHPORT`, `BTH-BTHUSB`, `Bluetooth-Policy`, `Bluetooth-BthLEPrepairing`, `WLAN-AutoConfig`, `WLAN-Driver`, `NWiFi`, `WlanConn`. Events: pair/connect/disconnect, service activation, LE enumeration, association/roaming, 802.1X authentication. Device-level, no PID (same evidence class as USB); correlate with the Phase 6 inventory rather than merging into process attribution. No HCI/RF payloads - that needs hardware sniffing.

### 8.6 Phase 8 - Packet-level wireless/BT (out of scope)

Monitor mode / HCI sniffing (deauth floods, evil-twin BSSID analysis, PMKID capture, BT pairing sniffing) requires special drivers or hardware (nRF, Ubertooth, monitor-mode NICs). External tooling; this project stays at the Windows telemetry/inventory layer.

### 8.7 Phase 9 - Generic device attack-surface inventory (planned)

**Status: PLANNED.** One read-only scan over all PnP classes, per-class extractors, empty-safe, same envelope as `Get-WirelessInventory.ps1`. Script: `skills/Enrich-ReadSurfaces/scripts/Get-DeviceInventory.ps1 -Class <id>`. Output `device_inventory.json`.

**DeviceKey scheme (settle once, all scans and leads use it):** `USB:VID_..&PID_..[&MI_..][&COL..]`, `BT:VID&.._PID&..` / `BT:DEV_<MAC>`, `PRN:<port>`, `TPM:<instance>`, `PCI:<ven>:<dev>`, `NET:<ifGUID>`, `DISPLAY:<monitorId>`, `CAM:<instance>`, `FIRMWARE:<provider>`, `VIRT:<instance>`.

| # | Class | Inventory fields | Vulnerability classes to research | Research prompt id |
|---|---|---|---|---|
| 1 | Printers / spooler | printers, drivers (DLL paths, versions, signer), ports, spooler/Point-and-Print policy, WSD/IPP endpoints, SNMP config | SYSTEM-loaded third-party print drivers (PrintNightmare class), spooler RPC surface, PJL/PostScript injection, WSD/IPP auth, spool-file disclosure, driver DLL planting | `printer` |
| 2 | TPM / smartcard / Windows Hello | TPM presence/version, BitLocker key protectors, smartcard minidrivers (GIDS), PKCS#11 providers, credential providers, biometrics | key-protector extraction, TPM command abuse, smartcard PIN caching, credential-provider impersonation, Hello bypass | `tpm_smartcard` |
| 3 | Storage / removable | volumes, BitLocker/BitLocker-to-Go state, autorun/autoplay, VHD/VHDX, disk/filesystem drivers, NVMe admin | BitLocker-to-Go, autorun/autoplay, VHD mount, firmware (NVMe admin commands), removable-media exfil | `storage` |
| 4 | Cameras / audio | Media Foundation devices, virtual cameras, cameras/mic privacy settings, driver stack | virtual-camera injection, camera/mic capture without indicator, driver attack surface, Windows Hello IR | `camera_audio` |
| 5 | Network adapters | NDIS drivers/versions, WiFi Direct, Bluetooth PAN, VPN adapters, network profiles (public/private), bindings, PXE/WOL | NDIS driver attack surface, rogue profile/auto-connect, PXE/WOL, binding/filter hijack, WiFi Direct | `net_adapter` |
| 6 | Thunderbolt / PCIe / DMA | TB controllers, kernel DMA protection, IOMMU state, external PCIe devices | DMA attacks, TB firmware, IOMMU bypass, hotplug policy | `dma` |
| 7 | Display / GPU | adapters, monitors (EDID), virtual displays (IDD), drivers, HDCP | screen capture via IDD, EDID spoofing, HDCP, display-driver attack | `display` |
| 8 | HID extended | gamepads, precision touchpads, pens/digitizers, vendor HID usage pages | touchpad/pen injection, precision-touchpad gestures, vendor macro channels (extends `device_read`) | `hid_extended` |
| 9 | Firmware / UEFI | Secure Boot db/dbx, capsule updates, vendor updater services, firmware drivers | Secure Boot bypass, capsule injection, vendor updater abuse (admin->firmware), firmware persistence | `firmware` |
| 10 | Virtual devices | RDP/virtual HID, Hyper-V synthetic devices, virtual cameras/audio, redirected devices | virtual-device injection, remote-session data paths, redirected USB/printers, synthetic HID | `virtual_device` |

### 8.8 Phase 10 - Targeted device behaviour traces (planned)

**Status: PLANNED.** Opt-in switches alongside `-IncludeUsb` (Phase 5). Only where ETW is genuinely rich:

- **Spooler:** `Microsoft-Windows-PrintService` (+ `PrintService-USBMon`) - print job spooling, driver load, port usage.
- **Camera/audio:** Media Foundation / camera pipeline providers - device open/stream start, virtual-camera selection.
- **NDIS:** `Microsoft-Windows-NDIS` - adapter bindings, filter attachment, PXE/WOL activity.
- **Display:** `DxgKrnl` heavily filtered - only adapter/display attach events, never frame data.
- **Virtual:** `TerminalServices-ClientUSBDevices` / `ServerUSBDevices` plus RDP display/audio redirection.

Every trace remains device-level evidence; no PID correlation unless the provider itself carries one.

### 8.9 Phase 11 - Driver / IOCTL inventory and BYOVD matching (planned)

**Status: PLANNED.** Cross-cutting. Enumerate live device objects and their driver stack, IOCTL dispatch surface (from the driver images' `IRP_MJ_DEVICE_CONTROL` handlers where inspectable) and driver versions/signers; match against known-vulnerable driver lists (BYOVD) as *inventory, not exploit*. Reuses the kernel-side Module 2 (`IOCTL_PROCMONSEC_QUERY_DRIVER_DEVICES`) when the driver is loaded, with a user-mode SetupAPI/DeviceTree fallback so it works without a driver.

### 8.10 Phase 12 - Dedicated per-device-class research prompts (planned)

**Status: PLANNED.** Each of the ten classes gets its own prompt file: `Printer_Research_Prompt.md`, `TpmSmartcard_Research_Prompt.md`, `Storage_Research_Prompt.md`, `CameraAudio_Research_Prompt.md`, `NetworkAdapter_Research_Prompt.md`, `Dma_Research_Prompt.md`, `Display_Research_Prompt.md`, `HidExtended_Research_Prompt.md`, `Firmware_Research_Prompt.md`, `VirtualDevice_Research_Prompt.md`.

Each prompt follows the existing structure and must contain: threat model (the specific device class), what to capture on the VM/lab (exact tools/providers), the vulnerability classes from the table above with concrete primitives, analysis questions that turn telemetry into a verdict, false-positive classes for that device, and a "what would change the verdict" section. Registered in `Get-ResearchPromptForPrimitive.ps1`, `ui/server.js` `RESEARCH_PROMPTS`, `README.md`, and the analyzer's primitive -> prompt mapping.

**Exit criteria:** all ten prompt files exist and are reachable from the UI; each class has at least one inventory field, one lead primitive and one prompt; hosts without the hardware return empty, never fail.
---

## 9. Backlog - Miscellaneous Scans (active, opt-in side feature)

> **Status: IMPLEMENTED (dispatcher + registry + output tree + UI results).** `skills/Misc-Scans/{SKILL.md, scans.json, scripts/Invoke-MiscScan.ps1}` run the registered scans on demand and write `misc_scans/<id>/<utc>/<id>.json` + `scan.meta.json`. The UI lists them via `GET /api/misc-scans` and runs one through `POST /api/misc-scans/run`, which streams progress (`[*] Running scan...`) and returns a table summary (catalog / handle holders / leads). The Read Surfaces & Misc tab shows a progress bar and the result table; the sidebar button jumps there and reveals the scan menu on demand. All four are enrichment-class and also run in the upload pipeline; `system-permissions` (subsystem DACLs) was added to it. The product stays **capture -> parse -> analyze -> research**; this is a deliberate side door for host-state audits that no trace window can express, and nothing here merges into `high_confidence_leads.json`.

### 9.1 Why this exists

Some genuinely useful checks are **host-state**, not trace-observable: whether a credential file is readable by a standard user, which HID collections exist and what they expose, service/task/DCOM ACL anomalies, a device catalog used to classify a traced device path. Today `EnrichReadSurfaces.ps1`, `Probe-HidSurface.ps1` and `EnrichSystemPermissions.ps1` are run as ad-hoc enrichers with no home, no contract and no UI. Rather than delete them or let them pose as pipeline stages, they get one clearly-labelled side feature.

The rule that keeps the architecture honest:

- **Trace pipeline** = leads that exist because a process was seen doing something (`device_access.json`, `read_surfaces.json`, `writable_paths.json`).
- **Misc Scans** = "what does this host look like?" context. Never merged into the lead queue implicitly.

### 9.2 Shape

```
skills/Misc-Scans/
  SKILL.md                     # what a scan is, what it may/may not do
  scans.json                   # registry of available scans
  scripts/Invoke-MiscScan.ps1  # dispatcher (-Scan <id>), writes misc_scans/<id>/<utc>.json
  scripts/Register-MiscScan.ps1# optional: add a scan to the registry
misc_scans/                    # outputs (gitignored)
```

`scans.json` entry:

```jsonc
{
  "id": "credential-readability",
  "title": "Readable credential files / registry secrets",
  "script": "skills/Enrich-ReadSurfaces/scripts/EnrichReadSurfaces.ps1",
  "requiredPrivilege": "user",       // user | admin | system
  "mutating": false,                  // must be false to run from the UI
  "timeoutSec": 300,
  "outputShape": "ReadSurfaces",      // ReadSurfaces | DirectLeads | freeform
  "description": "..."
}
```

Initial registry (existing scripts, invoked as-is - no rewrite):

| id | script | privilege | mutating |
|---|---|---|---|
| `credential-readability` | `EnrichReadSurfaces.ps1` | user | no |
| `hid-catalog` | `Probe-HidSurface.ps1` | user | no |
| `system-permission-audit` | `EnrichSystemPermissions.ps1` | user (wider coverage as admin) | no |
| `device-handles` | `skills/Enrich-ReadSurfaces/scripts/Get-DeviceHandleOwners.ps1` - enumerate system handles to device objects, map PDO names to catalog DeviceKeys, report owning PID + integrity + granted access | user (admin for full coverage) | no | ReadSurfaces |
| *(future)* `acl-diff`, `lolbin-catalog`, `driver-catalog` | - | - | no |

### 9.3 UI

A **Misc Scans** panel (not a pipeline tab):

- one row per registry entry: title, `requiredPrivilege` badge, `mutating` badge, last-run time, **Run** button, result viewer/download;
- routes: `GET /api/misc-scans` (catalog), `POST /api/misc-scans/:id/run`, `GET /api/misc-scans/:id/latest`;
- the server runs the scan as its own user; if `requiredPrivilege` exceeds it, the panel reports "needs elevation" instead of failing silently;
- no scan may run on page load, on upload, or on a schedule.

### 9.4 Guardrails

1. **Explicit click only.** No auto-run, no scheduled scanning, no upload-triggered scan.
2. **`mutating: true` scans are refused** by the dispatcher and the UI unless a future explicit decision allows them (service restart, driver load, device write, file creation).
3. **Bounded**: per-scan timeout, output size cap, and a `misc_scans/manifest.json` recording who/when/what.
4. **Read-only by default**: the three initial scans never write to the host.
5. **No implicit merge**: `Analyze-ExecutionLeads` does **not** read `misc_scans/`. A result may be cited in a report as `Source = MiscScan:<id>` after explicit triage; an opt-in `-IncludeScanResults` switch can be added later if the workflow demands it.

### 9.5 Phasing (when picked up)

| Step | Work | Est. |
|---|---|---|
| 1 | Registry + dispatcher + `SKILL.md` + `misc_scans/` gitignore | 1 d |
| 2 | Migrate the three existing enrichers to registry entries (invoke as-is) | 0.5 d |
| 3 | UI panel + 3 routes + "needs elevation" handling | 1-2 d |
| 4 | Docs (README "Miscellaneous Scans" section, ROADMAP status) | 0.5 d |

Exit criteria: from the UI, a single click runs `hid-catalog` and shows the collection table; `credential-readability` shows the readable-secret table; neither modifies the lead queue; a `mutating` entry is refused.

### 9.6 Non-goals

- Not a continuous or scheduled scanner.
- Not counted in lead budgets or false-positive metrics.
- No network scanning, no exploitation, no host modification without a separate explicit decision.

## 10. Backlog (post-Rev 4.2.1)

> Regression coverage for this pass: `Test-UiApi.ps1` starts the server on a private port with a synthetic project and asserts the static UI, provider/pricing metadata, host-context payload, compact/full prompt preview, misc-scan streaming summaries and prompt routing.

Ordered, not committed. None of these are required for the current contract. Item 3 (signed distribution) is intentionally last: it adds packaging churn to every change, the audience handles SmartScreen/AV themselves, and signing does not remove the EV + Microsoft driver-verification requirement for kernel drivers.

1. **Multi-session correlation (read side) - [IMPLEMENTED 2026-12-13].** `Get-DeviceHandleOwners.ps1` now enumerates WTS sessions (`WTSEnumerateSessions` + `WTSQuerySessionInformation`) and records per handle `SessionName`, `SessionState`, `SessionUser`, `SameSessionAsConsole`, plus a `Sessions[]` block and `ConsoleSessionId`. The analyzer carries `HolderSessionUser` / `ConsoleSessionUser` / `CrossUser` and names "DIFFERENT USER" in `SessionScope`, so a lead can say "session 2 (DOM\\admin) reads the console device held by session 1 (DOM\\user)". Secure-desktop status is not applicable: the collection simply does not receive secure-desktop input.
2. **Streaming AI responses + cost accounting - [IMPLEMENTED 2026-12-13].** `callAI` streams (Gemini `generateContentStream`, OpenAI/DeepSeek chat completions with `stream_options.include_usage`, Anthropic messages stream), forwards delta progress to the browser, and reports `tokensIn` / `tokensOut` / `estimatedCostUsd` / provider / model in the `done` event. `GET /api/ai/pricing` exposes the list-price table; the settings modal shows accumulated estimated spend.
3. **Packaging (scripts) - [IMPLEMENTED 2026-12-13]; signed launcher - [DEFERRED, end of plan, likely never].** `Setup.ps1` checks PowerShell/Node/npm, installs UI dependencies when missing, counts skills, and reports the optional MSVC/WDK/signtool toolchain. `Start-UI.ps1` runs the check then serves the UI (`-Port` supported; the server reads `PORT`).

   **A signed launcher / MSIX distribution is deliberately pushed to the very end of the plan and is probably out of scope.** Rationale:
   - the audience is security researchers and developers who already handle execution policy, unsigned scripts, SmartScreen and AV allow-listing;
   - an executable wrapper plus signing would make every code change a packaging risk (rebuild, re-sign, re-test), slowing development for no functional gain;
   - signing does not solve driver distribution anyway: a kernel driver needs an EV certificate plus Microsoft's driver signing programme (attestation/WHQL), which is a separate, expensive track and not something a launcher changes.

   If this ever ships to a third party, the trust/allow-listing steps belong in that distribution project, not in the daily development loop.
4. **Misc-Scans dispatcher - [IMPLEMENTED 2026-12-13].** Section 9.2 shipped: `scans.json` + `Invoke-MiscScan.ps1` + `misc_scans/<id>/<utc>.json`, with the enrichers registered, UI listing/running with streamed progress and result tables, and `Test-MiscScans.ps1` coverage.
5. **VM validation runs** (section 8.2, phase 2.5) and **Module 5** (section 8.2, phase 4) stay VM-gated.
6. **WPP TMF decode automation - [IMPLEMENTED 2026-12-13].** `skills/Decode-HidWpp` automates the recipe: read the CodeView signature from `hidclass.sys`/`hidusb.sys`, download the PDBs from the Microsoft symbol server (cached), generate TMFs with `tracepdb`, decode with `tracefmt` (ETL is positional), and write `<etl>.decoded.txt` + `<etl>.decode.json` with TMF/unknown counts. `Test-WppDecode.ps1` covers capture+decode (skips unelevated). Measured: 9 TMFs, 897 `hidclass`/`hidusb` lines decoded from a 3 s capture.

   Follow-ups shipped in the same pass: **`-HidOnly`** capture (WPP providers only; 0.28 MB vs 60 MB for the same window), **auto-decode on `-Stop`** (a `<etl>.wpp` marker remembers intent; `-NoDecode` opts out), **UI decode** (`POST /api/wpp/decode`, Read Surfaces tab -> `Decode ETL`) with **streamed step status** ("Checking WDK toolchain", "Resolving PDB signatures", "Downloading public symbols: <pdb>", "Generating TMFs", "Decoding") and a preview of up to 120 hidclass/hidusb lines, a shared symbol/TMF cache under `projects/_wpp_decode/_work`, and the misc-scan runner moved into the Read Surfaces tab with an on-demand scan menu.
