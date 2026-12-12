# Analysis-phase false positives in `EnrichSystemPermissions.ps1`

Patterns found during empirical verification of the `7b39ef3` lead report that produce **high-confidence findings which are false**, and that were **accountable in the analysis phase** — i.e. fixable from data the auditor already reads (registry values, task XML, SD right-masks), *without* needing to reverse-engineer a target binary for a custom in-code check.

Explicitly **out of scope** here (legitimately "can't tell without reversing", not listed below): e.g. whether a planted DLL is Authenticode/cert-pinned before load, whether a reachable driver IOCTL/COM method has an internal `SeAccessCheck`, etc. Those require per-binary RE and are fair to surface as leads.

Scope: `skills/Enrich-SystemPermissions/scripts/EnrichSystemPermissions.ps1`. **No code changes made** — documentation only.

Empirical basis: `verified-leads/7b39ef3/` (leads #1–#134 verified or dropped with evidence; of 134, 1 verified true-positive, the rest dropped — the majority via the patterns below).

---

## FP-1 — Kernel: the **SCM service** SD is evaluated as a **device/file** SD  *(highest impact)*
**Where:** lines ~731–767 (`driver-registry-sd` fallback), mask at line 738.

The fallback reads `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Security` — the **SCM service** security descriptor — and evaluates it with a **file/device** access mask:
```
$drvEval = Evaluate-RawSecurityDescriptor -RawBytes $drvSdBytes -TargetMask 0x500C0003
```
then emits `Kernel_Device_IOCTL_Surface` at `Path = "\Device\$svcName"` with *"Any valid handle to this device allows sending FILE_ANY_ACCESS IOCTLs."* (line 756).

**Why it's false:** `0x500C0003` = `FILE_READ_DATA(0x1) | FILE_WRITE_DATA(0x2) | WRITE_DAC(0x40000) | WRITE_OWNER(0x80000) | GENERIC_ALL(0x10000000) | GENERIC_WRITE(0x40000000)`. Against a **service** SD those low bits mean service-control rights, which **collide** with file rights:
`SERVICE_QUERY_CONFIG = 0x1` (== `FILE_READ_DATA`), `SERVICE_CHANGE_CONFIG = 0x2` (== `FILE_WRITE_DATA`). Virtually every Windows service grants `BUILTIN\Users` `SERVICE_QUERY_CONFIG` (0x1), so the 0x1 bit matches and the driver is flagged as low-priv "device read access." The service SD says **nothing** about who may open `\Device\<x>` and send IOCTLs — that is the *device object* SD, set by the driver at runtime (`IoCreateDeviceSecure` / INF device SDDL), a different object entirely.

**Verified:** all 21 `Kernel_Device_IOCTL_Surface` leads (#16–#36) refuted — real device objects were either access-denied to non-admin, nonexistent (driver stopped / minifilter has no device object), or name-mismatched. See `verified-leads/7b39ef3/kernel-ioctl-16-36.md`.

**Analysis-phase fix:** do not derive device-IOCTL reachability from the service SD. Emit `Kernel_Device_IOCTL_Surface` only from the live-device path (lines ~683–730, which reads the actual `_DEVICE_OBJECT` SD via the kernel bridge). If the bridge is unavailable, do not fall back to the service SD for a device claim (or emit a clearly-separate, low-confidence "service-object permissions" finding evaluated against **service** right-masks, not `0x500C0003`). Also gate on driver **load state** (a stopped driver has no device object) and don't assume the device object name equals the service name.

---

## FP-2 — `Integrity`/`EffectivePrincipal` hard-coded to `"System"` regardless of the real principal  *(common root)*
**Where:** kernel 716–718; scheduled-task 1031–1033 and 1125–1127; DCOM 1238–1239 — all set `Integrity = "System"` / `EffectivePrincipal = "System"` / `HighestIntegrity = "System"` as literals.

**Why it's false:** the effective principal is asserted, not derived. This is what stamps "Integrity: System" onto leads that actually run as the invoking user (see FP-3, FP-5), inflating severity and the `LPE` categorization.

**Analysis-phase fix:** derive the effective principal from the real source (task `<Principal>`, DCOM `RunAs` / backing service `ObjectName`, device object owner) and only label `System` when it truly resolves to `S-1-5-18`/`19`/`20` (or another privileged account). This single change neutralizes FP-3 and FP-5 downstream.

---

## FP-3 — ScheduledTask: `RunLevel=HighestAvailable` treated as privileged even for a **user-group** principal
**Where:** `$runsAsPriv` at line 1068 (COM fallback) and the equivalent registry-path check:
```
$runsAsPriv = ($xmlText -match '...<UserId>(S-1-5-18|S-1-5-19|S-1-5-20|SYSTEM|LOCAL SERVICE|NETWORK SERVICE)</UserId>' -or $xmlText -match '<RunLevel>HighestAvailable</RunLevel>')
```

**Why it's false:** a task whose principal is a `<GroupId>` (e.g. `S-1-5-32-545` Users, `S-1-5-4` Interactive) with `RunLevel=HighestAvailable` runs **as the invoking user**, not SYSTEM. For a non-admin trigger, HighestAvailable = that user's own (medium) token → **no** privilege gain. The `-or HighestAvailable` clause flags these as privileged.

**Verified:** leads **#7** (`GatherNetworkInfo`, `<GroupId>S-1-5-32-545</GroupId>`) and **#9** (`CDSSync`, `<GroupId>S-1-5-4</GroupId>`) were labeled Integrity=System but run as the caller. See `verified-leads/7b39ef3/dropped-scheduled-tasks.md`.

**Analysis-phase fix:** treat a task as privileged only when the `<Principal>` is a `<UserId>` resolving to `S-1-5-18/19/20` (or other privileged account). A `<GroupId>` principal — or a `<UserId>` that is an ordinary user — is **not** privileged, regardless of `RunLevel`. (`HighestAvailable` alone is not a privilege signal.)

---

## FP-4 — ScheduledTask: permissive task SD treated as "grants modification rights" in service-protected folders
**Where:** lines 1019–1040 (registry path) and 1114–1135 (COM fallback); `DetailedReason` says *"grants task modification rights"* when the task SD grants low-priv write (mask `0x500C0006`).

**Why it's false:** the Task Scheduler service refuses **non-admin modification of tasks under `\Microsoft\Windows\**`** regardless of a permissive TaskCache/embedded SD. The SD read is authoritative for *read/run*, but not for *modify* in these protected trees.

**Verified:** leads **#1–#6** have task SDs granting `Users`/`Authenticated Users` write/full, yet the authoritative COM modify (`ITaskFolder.RegisterTaskDefinition(TASK_UPDATE)`) returned `E_ACCESSDENIED` for all six as a non-admin. See `dropped-scheduled-tasks.md`.

**Analysis-phase fix (medium confidence):** for tasks whose path is under the service-protected `\Microsoft\Windows\` tree, suppress or downgrade the "modification" claim (the "on-demand execute" angle may still stand). This is a documented service behavior, accountable with a path check — it needs no RE.

---

## FP-5 — DCOM: `RunAs = "Interactive User"` treated as a privileged COM target
**Where:** line 1179:
```
$isPrivComTarget = ($runAs -match "(?i)Interactive User")
```

**Why it's false:** `RunAs="Interactive User"` means the server runs **as the activating interactive user**. A medium-IL non-admin activating it gets a server at its **own** privilege → no LPE. (Interactive-User *is* relevant to the distinct AppContainer→medium "sandbox escape" angle — which the comment at 1222–1223 intends — but not to LPE from a non-admin, and the EffectivePrincipal should be the activating user, not `System` per FP-2.)

**Verified:** 44 of the 94 low-priv-activatable DCOM AppIDs (#37–#134) have `RunAs='Interactive User'` and run as the caller — no privesc. See `verified-leads/7b39ef3/dcom-activation-37-134.md`.

**Analysis-phase fix:** do not treat `Interactive User` as a privileged target for the `LPE` category. Count an AppID as a SYSTEM target only when it is backed by a SYSTEM `LocalService`/`RunAs=LocalSystem`. For `Interactive User`, restrict to the AppContainer-escape category and set the effective principal to the activating user.

---

## FP-6 — DCOM: low-priv local activation flagged as LPE without an abusable-method / `SeImpersonate` gate  *(exploit-model gap)*
**Where:** DCOM emission at 1226–1239; machine-ceiling logic at 1157–1164.

**Why it's weak:** (a) the machine-wide default already grants **Everyone** local activation (`MachineLaunchRestriction` on this host = `Everyone 0xB`), so "a low-priv user can locally activate" is the platform norm, not a finding; and (b) converting activation of a SYSTEM COM server into SYSTEM code execution generically requires **`SeImpersonatePrivilege`** in the attacker context (the Potato family). A plain standard user (the `LowPriv` perspective) does **not** have it, so activation alone is a *surface*, not an LPE, unless a specific abusable method exists.

**Verified:** `SeImpersonatePrivilege` absent on the standard-user token; none of the 54 SYSTEM-hosted AppIDs is LPE by activation alone. See `dcom-activation-37-134.md`.

**Analysis-phase fix:** for the `LowPriv` perspective, gate `DCOM_Privileged_Activation`→`LPE` on the attacker context actually holding `SeImpersonate`/`SeAssignPrimaryToken`; otherwise classify as "activation surface (needs abusable method)" rather than a high-confidence LPE. Treat the machine default as a baseline so per-AppID grants that merely match it are not independently flagged.

---

## Summary
| ID | Class | Root | Confidence | Fix is analysis-phase? | Status |
|----|-------|------|-----------|------------------------|--------|
| FP-1 | Kernel_Device_IOCTL_Surface | service SD evaluated with a file/device mask (`0x500C0003`); bit collisions | High | Yes — use device-object SD / load-state; don't key off service SD | ✅ Fixed (`0x500C0002` SCM mask -> `Service_BinaryPath`; live device path unchanged) |
| FP-2 | all three | `Integrity`/`EffectivePrincipal` hard-coded `System` | High | Yes — derive from real principal | ✅ Fixed (derived from Task XML `<UserId>`, DCOM `RunAs`/service `ObjectName`) |
| FP-3 | ScheduledTask | `HighestAvailable` + `GroupId` principal mislabeled SYSTEM | High | Yes — require privileged `<UserId>` | ✅ Fixed (requires privileged `<UserId>` or Admin `<GroupId>`, drops Users/Interactive `HighestAvailable`) |
| FP-4 | ScheduledTask | permissive SD = "modifiable" in `\Microsoft\Windows\` protected tree | Medium | Yes — path-based downgrade | ✅ Fixed (suppresses modify claim under `\Microsoft\Windows\**`; validates action binary writability via `Test-TaskActionBinaryControllableLowPriv`) |
| FP-5 | DCOM | `RunAs="Interactive User"` treated as privileged | High | Yes — only SYSTEM-backed is privileged for LPE | ✅ Fixed (separated `InteractiveUser`/`Medium` from SYSTEM-backed DCOM targets) |
| FP-6 | DCOM | activation flagged LPE without `SeImpersonate`/abusable-method gate | Medium | Yes — perspective/exploit-model gate | ✅ Fixed (direct DCOM leads gated on writable AppID key DACL; activation table kept in `DcomAppIds` for trace correlation) |

**Live Verification Result (`EnrichSystemPermissions.ps1`):** Direct subsystem leads reduced from **134 → 3** (retaining the 1 verified true-positive SYSTEM task binary-plant `MyTaskName` + 2 genuine `SYSTEM` `$(ArgN)` surfaces `FamilySafetyRefreshTask` and `Automatic-Device-Join`).

Net effect on the `7b39ef3` run: these patterns account for the bulk of the 133 dropped Phase-2 leads (21 kernel, ~48+ DCOM, ~14 scheduled-task), i.e. the large majority of the "134 Total Direct Subsystem Leads" were false positives attributable to FP-1/2/3/5.

---

# Phase-1 trace false positives (`AnalyzeExecutionLeads.ps1` + `ParseProcmonTraceTestWritablePaths.ps1`)

Found while verifying the **Phase-1** trace leads (regenerated from `BootLogProcMonAll.CSV`; see `verified-leads/7b39ef3/phase1-trace-leads.md`). Same discipline: only patterns **accountable in the analysis phase** (fixable from data the parser/analyzer already reads — ACL masks, the ProcMon operation and principal fields), not things that require reversing a target binary (e.g. ASUS's in-DLL `WinVerifyTrust` cert-pin, which legitimately needs RE and is fair to surface as a lead). Empirical basis: live std-user/registry ACL ground-truth + ProcMon consumer-principal resolution on the trace host.

## FP-7 — COM_HKLM_Hijack: a merged `HKEY_CLASSES_ROOT` ancestor read as a machine-wide hijack  *(highest impact — 4,695 leads, ~100% false)*
**Where:** `AnalyzeExecutionLeads.ps1` RULE 1.9b (line ~708, the `-or $hasWritableAncestor` disjunct); upstream in `ParseProcmonTraceTestWritablePaths.ps1` — `Get-RegistryHiveAndSubkey` maps `HKCR` → `Registry.ClassesRoot` (~line 1482), and `Test-TopLevelProtectedRegistryKey` (~1818-1825) protects only `SOFTWARE\Classes`.

**Why it's false:** `GetAccessControl()` on `HKCR\CLSID` (etc.) returns the **merged** `HKLM\Software\Classes` + `HKCU\Software\Classes` view. The per-user `HKCU\Software\Classes` branch is fully writable by its owner, so the merged container reads as non-admin-writable (**eff `0xF003F`**), while the machine-wide `HKLM\Software\Classes\CLSID` that a non-impersonating SYSTEM consumer actually resolves is admin/SYSTEM/TI-only (**eff `0x80020019`**, read/enumerate only). The protected-root guard is HKLM-shaped, so under an `HKCR` root the bare `CLSID`/`Interface`/`AppID`/`TypeLib` match no protected pattern; the ancestor-walk climbs to the top-level container, reads its merged (user-writable) ACL, sets `HasWritableAncestor=True`, and RULE 1.9b fires on `$hasWritableAncestor` alone without ever re-checking the real HKLM key.

**Verified:** sampled 95 of 4,695 across every `AclSource`×container cell; **0** had the real `HKLM\SOFTWARE\Classes\…` leaf or ancestor non-admin-writable; all 4,695 share the identical structural signature (`HasWritableAncestor=True`, ancestor ∈ the 7 top-level COM containers, `WritableFrom=LowPriv`, `Impersonating` empty) whose "writability" is a single shared merged-container artifact. → ~100% false.

**Analysis-phase fix:** resolve any `HKCR` COM path to its real `HKLM\SOFTWARE\Classes\…` (and `…\WOW6432Node\…`) equivalent before ACL evaluation — never evaluate via `Registry.ClassesRoot`; extend the protected-root guard so bare `CLSID`/`Interface`/`AppID`/`TypeLib` (+ `WOW6432Node` variants) stop the ancestor walk; and in RULE 1.9b drop `$hasWritableAncestor` as a standalone trigger for COM keys — require the HKLM key itself (or a true intermediate COM subkey) to be non-admin-writable, and only count a data-path hit when `RegistryDataTargetWritableFrom` is a genuine non-admin principal.

## FP-8 — file-plant / Service_BinaryPath: ancestor-walk over-credit for non-live targets, and AddSubdirectory/CreateSubkey credited as a file/value write  *(183 file leads + registry analogue)*
**Where:** `ParseProcmonTraceTestWritablePaths.ps1` `IsFsPathControllableFast` — missing-target branch lines ~927-935 (climbs past a missing immediate parent to any existing ancestor; line 932 selects the **dir** mask `addDirOrDacMask` for a file leaf) and ancestor rule lines ~944-945 (credits WRITE_DAC/DELETE_CHILD on a grand-ancestor across a restrictive intermediate); mask constant line ~982 carries `FileSystemRights.AppendData` (AddSubdirectory `0x4`).

**Why it's false:** for a target whose immediate parent no longer exists, writability is credited from a distant writable ancestor — but you cannot create a file in a directory that does not exist, and the flagged paths are one-shot transient trees (`…\Local\Temp\<guid>\…` VS/VS Code installer extraction, old `Discord\app-<ver>`, MSI `DismHost` temp) that are already gone and will never be revisited by a privileged consumer. Separately, the file-plant mask accepts AppendData/AddSubdirectory (`0x4`) — which only permits creating **subdirectories**, not files — as proof a *file* can be planted (classic `C:\` root case: `C:\OpenSSL\ssl\certs\*.0`, `C:\` grants AddSubdir but not AddFile). The **registry analogue**: `Service_BinaryPath` fired `LowPriv`/Critical on `HKLM\…\Services\EmbeddedMode\Parameters` where the std user holds only **CreateSubKey (`0x4`)**, not **SetValue (`0x2`)**/WriteDAC — so the `ImagePath`/`ServiceDll` value the exploit needs cannot be written.

**Verified:** 183 file leads had `WrLow=True` but true-std-user `CanReplace=False` (105 Binary_Plant_UserSpace, 56 Config_Poison, 10 AutoRun, 5 Cert_Plant, 4 Oplock, 2 Binary_Plant_HighPriv, 1 Electron); all 183 are `create-missing-in-parent` with 0/183 existing; 180 have a missing immediate parent, 3 (VS Code) are credited across a restrictive intermediate. Two (`C:\OpenSSL\…`) hinge solely on the AddSubdir-vs-AddFile bug. The `EmbeddedMode\Parameters` service lead confirmed live (`eff 0x8002001D` — CreateSubKey, no SetValue).

**Analysis-phase fix:** for a file-target plant, require the target's **immediate parent to currently exist** and grant the low-priv token **AddFile/WriteData (`0x2`)** (or WriteData/WRITE_DAC on the file, or DELETE_CHILD+AddFile on that same immediate parent); stop crediting a distant ancestor across a missing/restrictive intermediate; and **remove `AppendData` (`0x4`) from the file-plant mask**. For `Service_BinaryPath`, require **SetValue/WriteDAC on the value-holding key**, not CreateSubKey. If a "recreate deleted subtree" model is ever wanted, gate it behind a persistence signal (privileged consumer re-reads the exact path across reboots / stable search path), not transient temp dirs.

## FP-9 — consumer "Integrity" credited without the consumer's real principal (High-IL-as-the-same-user)  *(cross-cutting; dominant driver of the Phase-1 "candidates")*
**Where:** the analyzer treats `Integrity ∈ {System,High}` as a privileged LPE consumer (Binary_Plant Rule 2 line ~818; COM rules; the `isPrivileged` helper). The ProcMon row's actual user/owner is never bound to the lead.

**Why it's false:** a `High`-integrity process running **as the interactive user** is not a privilege boundary for a true non-admin — it is UAC territory (same root as Phase-2 FP-5 "Interactive User" and FP-2 hard-coded `System`). On the trace host every "High" consumer in the plant candidates — `NoiseCancelingEngine.exe`, `FileOperator.exe`, `ArmouryCrate.UserSessionHelper.exe`, `logioptionsplus_agent.exe`, `NVIDIA Overlay.exe`, the user `nvcontainer.exe` — runs as `Argentix`/`Argentix2` (verified live `GetOwner` + trace `Process Start` env). The `JitPI.dll`/`CommonPlugin.dll` DLL-search cluster is these user-context apps walking the **user's own `%PATH%`** (Python/npm/go/Sysinternals dirs the user owns). Planting there is code-exec **as the same user**, not LPE.

**Analysis-phase fix:** bind each lead to the consuming process's **actual user/SID** (ProcMon exposes it on the event / `Process Start` detail) and classify as privileged-LPE only when that principal is SYSTEM/LocalService/NetworkService or a **different, higher-privileged user** than the attacker — never from the integrity *level* alone. A non-impersonating `High`-IL consumer running as the acting user is UAC, not LPE.

## FP-10 — "loaded by a privileged process" credited from an AV-scan / metadata query, not an execute  *(Binary_Plant)*
**Where:** Binary_Plant Rule 2 (line ~799-822): `$isPrivileged`/`$isPrivilegedAny` is set from *any* privileged process that touched the path, regardless of operation.

**Why it's false:** Defender (`MsMpEng.exe`), `svchost`, `csrss`, Explorer routinely `QueryBasicInformationFile`/scan/section-map a binary without executing it. That SYSTEM "touch" is credited as "loaded by a privileged process → code execution at that integrity," producing Critical `Binary_Plant_HighPriv` on user binaries (`JagexLauncher.exe`, `ersc_launcher.exe`, Genshin/Wolfenstein launchers, `x64dbg.exe`) that no SYSTEM process ever loads. Confirmed by a trace-wide sweep: the only SYSTEM `Load Image` from a non-protected dir was Defender's own AMSI DLL (protected tree) and cert-pinned ASUS plugins.

**Analysis-phase fix:** for Binary_Plant, only count a consumer as a code-execution consumer when its operation is **`Load Image`** or **`Process Create`** (or a `Generic Read`/`CreateFileMapping` open by the same process that is immediately followed by a `Load Image` of that path). A metadata `Query*`/scan open must not set the "loaded by privileged process" flag.

## FP-11 — writable-because-it-is-the-user's-own-profile counted as a plant primitive  *(Binary_Plant_UserSpace / Config_Poison / Cert_Plant)*
**Why it's false:** many leads are the acting user's **own** files in their **own** profile (`…\atom\atom.exe`, `…\Teams\Update.exe`, Discord, `Desktop\*.ps1`, `…\Crypto\Keys`, `UsrClass.dat.LOG1/2`). They are "writable by low-priv" only because the low-priv user owns them; replacing your own binary that you later run is not escalation, and a SYSTEM service merely *reading* the user's own data (`svchost`→`ContentDeliveryManager\…\Tips\*.xml`; `lsass`→the user's DPAPI keys) is not a code-exec sink.

**Analysis-phase fix:** for the LowPriv perspective, exclude paths under the **acting user's own profile** (`%USERPROFILE%`, the user's `HKCU`) from plant/persistence primitives unless a **different-principal** privileged process loads/executes them (see FP-9/FP-10). Keep them only under a clearly-separate "same-user / cross-user persistence" category, not `LPE`.

## FP-12 — COM_Hijack_HKCU fired on an integrity label without the required impersonation event  *(180 leads, 0 valid)*
**Where:** RULE 1.9 (line ~692): fires when `($isPrivileged -or $isPrivilegedAny -or $anyImpersonating)` and the path is `HKCU\…\Classes\{CLSID|Interface}`.

**Why it's false:** a per-user `HKCU` COM registration only hijacks a privileged consumer if that consumer activates the CLSID **while impersonating the user** (so the user's hive is authoritative). A non-impersonating SYSTEM process resolves COM via `HKLM`, not the attacker's `HKCU`. Of 180 `COM_Hijack_HKCU` leads, **0** have `Impersonating`/`AnyImpersonating` set; consumers are same-user High-IL apps (UAC) or SYSTEM-without-impersonation. So the disjunct `-or $isPrivileged` (integrity label alone) emits the lead with no evidence of the required chain.

**Analysis-phase fix:** gate `COM_Hijack_HKCU` on an **actual impersonation event** (`AnyImpersonating=True` with the impersonated principal being the hive owner) — not merely a privileged integrity label on some process that touched the key. Without impersonation, an HKCU COM registration is same-user persistence, not LPE.

## FP-13 — coercion / TOCTOU / DACL primitives emitted on the user's own hive/profile, on integrity-label-only consumers, and for races a std user can't run  *(sweeps the remaining ~3,000+ leads)*
**Where:** the `Registry_Coercion`, `Registry_BufferOverflow_TOCTOU`, `Arbitrary_DACL_Overwrite`, `ACL_WriteDac_WriteOwner`, `File_DeleteChild_Recreate` (RULE 2.0b), `CheckThenUse_Reparse_TOCTOU` (2.0c), `Parent_Directory_Reparse_Bypass`, `SMB_Coercion`, `Oplock_ArbitraryWrite`, `BackupSemantics_DACL_Bypass` (RULE 1.11), and `AppContainer_Sandbox_Escape` rules — all fire when a privileged-*by-integrity-label* process touches a path the LowPriv perspective marks writable.

**Why it's false (as a LowPriv→SYSTEM LPE), quantified on the trace:**
- **Own-hive / own-profile.** The bulk target the acting user's **own `HKCU`** (`Registry_Coercion` 1,528 = 100% HKCU; `Registry_BufferOverflow_TOCTOU` 243/368; `Arbitrary_DACL_Overwrite` 58/82) or the user's **own profile files** (`File_DeleteChild_Recreate` 427/962 under `C:\Users\Argentix`; `SMB_Coercion` 278/414; `CheckThenUse_Reparse_TOCTOU` 135/240; `Parent_Directory_Reparse_Bypass` 133/159). Writable because the user owns them — not escalation (FP-11).
- **No impersonation.** Across `Registry_Coercion` + `Registry_BufferOverflow_TOCTOU` + `Arbitrary_DACL_Overwrite` + `ACL_WriteDac_WriteOwner` (2,125 leads) **0** have an impersonation event. A non-impersonating SYSTEM consumer resolves its config from `HKLM`, not the user's `HKCU`, so a privileged-by-label touch of the user's hive is not an LPE chain (FP-12/FP-9).
- **Merged-hive artifact.** The `HKCR` subsets (`ACL_WriteDac_WriteOwner` 131/147; parts of `File_DeleteChild_Recreate`/`Arbitrary_DACL_Overwrite`) are the FP-7 `HKEY_CLASSES_ROOT` merged-view artifact.
- **Race the std user can't run.** The reparse/oplock classes (`CheckThenUse_Reparse_TOCTOU`, `Parent_Directory_Reparse_Bypass`, `Oplock_ArbitraryWrite`, `SMB_Coercion`) need a **file symlink** (the token has **no `SeCreateSymbolicLinkPrivilege`**, verified) or a convertible/controlled directory in the target path to win; a true non-admin lacks both, so even the non-own-profile remainder is not weaponizable as emitted (matches the prior ASUS reparse→crash-not-coerce result).
- **Wrong perspective/privilege.** `AppContainer_Sandbox_Escape` (34) is the AppContainer→medium perspective, and `BackupSemantics_DACL_Bypass` (20) requires `SeBackup`/`SeRestore` (admin) — neither is a LowPriv→SYSTEM LPE and should not be scored under the LowPriv exec bar.

**Analysis-phase fix:** apply the FP-9/FP-11/FP-12 gates to these primitives too — exclude the acting user's own `HKCU`/profile unless a **different-principal** privileged consumer is involved, and require an **impersonation event** for any HKCU-coercion lead; route `HKCR` through the FP-7 real-`HKLM` resolution; for the reparse/oplock race classes, gate on the attacker context actually holding `SeCreateSymbolicLinkPrivilege` (or a controllable directory component in the target) before emitting as LowPriv; and keep the AppContainer / Backup-semantics perspectives in their own categories, not LowPriv.

## FP-14 — `RPC_Unauthenticated_PathSink` emitted from a sticky per-thread RPC stamp  *(keyboard-test: 43 leads, 39 of them tagged UAC and rated Critical)*
**Where:** `Parse-NativeTrace/scripts/ParseEtwTrace.ps1` (and the shipped `ui/public/NativeTrace.ps1`) — `$ThreadRpcContext["PID:TID"]` is set on every `Microsoft-Windows-RPC` event and **never cleared**; it is then appended as `RPC_Context:` to every later file/registry event on that `(PID,TID)`. `AnalyzeExecutionLeads.ps1` RULE 13 then fires on any SYSTEM consumer + writable path + non-empty `RPC_Context` and hard-codes `Severity = "Critical"`; with `Impersonating` hard-coded to `"Unknown"` for native ETW, the `-not $anyImpersonating` branch always overrode any more specific rule.

**Why it is overstated/false as emitted:** the map is last-seen-wins for the whole trace, so one RPC call on a pooled `svchost` thread taints thousands of unrelated registry probes. A thread-level correlation does **not** prove the path came from the RPC input, and no `OpNum` is captured (`OpNum=?` on all 43 leads) so there is no method-level attribution. The `Result` is ignored: 37/43 are `RegOpenKey` **NAME NOT FOUND** on `HKU\…_Classes\CLSID\…\LocalServer(32)` — COM activation resolving the per-user registration first and finding nothing (the same class FP-12 already gates on an impersonation event). `Impersonating="Unknown"` is reported as *"WITHOUT impersonating caller (Pure SYSTEM execution!)"*, an unsupported inference that is also inverted when the consumer reads another user's hive. Severity is hard-coded Critical independently of the category that is computed later, so a UAC-only boundary surfaced as Critical.

**Verified/quantified:** `projects/keyboard-test` — 43 `RPC Server Handler…` leads; 42 reads, 1 create; 37 `NAME NOT FOUND`; 35 CLSID/Interface/TypeLib keys; 0 impersonation evidence; 0 resolved OpNum; 0 COM context; 12 interface GUIDs. 39 are `WritableFrom=MediumILAdmin` (the trace user's own hive) → `UAC_Bypass`; 4 are LowPriv → LPE.

**Analysis-phase fix (implemented):** clear the RPC/COM/WMI thread context when the provider reports the call ending and when the owning process exits (best-effort); rate Rule 13 by the observed operation (privileged create/write SUCCESS → Critical, existing-path read → High, missing target → High as a plant/redirect surface); never assert impersonation when the trace source cannot capture it; keep a more specific rule's primitive and append the RPC correlation as an annotation instead of overriding; and apply the output-stage UAC-only ceiling (Medium) so no UAC-only lead can be surfaced Critical. Reordering/removing a lead is not part of the fix — the surface (plant/redirect/replace a writable path a privileged consumer touches) remains a lead; only the severity/attribution changes.

## Phase-1 Summary
| ID | Class | Root | Confidence | Leads affected | Status |
|----|-------|------|-----------|----------------|--------|
| FP-7 | COM_HKLM_Hijack | merged `HKEY_CLASSES_ROOT` ACL surfaces the user's own `HKCU\Software\Classes` write; `$hasWritableAncestor` trusted alone | High | ~4,695 (~100% FP) | ✅ Fixed (`HKCR` resolved to `HKLM\SOFTWARE\Classes`; protected COM roots; RULE 1.9b hardened) |
| FP-8 | Binary_Plant/Config/Service_BinaryPath | ancestor-walk over-credit for non-live targets; AddSubdirectory/CreateSubkey credited as file/value write | High | 183 file + registry analogue | ✅ Fixed (`_plantBits = 0x2`; immediate-parent / non-transient subtree check; `HasRegLowWrite` requires `SetValue`) |
| FP-9 | Binary_Plant / COM (cross-cutting) | consumer `Integrity` level credited without the real principal — High-IL-as-same-user mislabeled LPE | High | most Phase-1 "candidates" | ✅ Fixed (user-session `Process Start` env -> `Medium`; `AnySystemRead/Write/ExecuteOrLoad` separation) |
| FP-10 | Binary_Plant | "loaded by privileged process" set from an AV-scan/metadata query, not a Load Image/execute | High | the game/tool-launcher Binary_Plant_HighPriv set | ✅ Fixed (`AnyPrivExecuteOrLoad` / `AnySystemExecuteOrLoad` + benign reader isolation in parser) |
| FP-11 | Binary_Plant/Config/Cert | writable-because-own-profile counted as a plant primitive | Medium | large share of Binary_Plant_UserSpace | ✅ Fixed (own-profile / own-HKCU gated on non-impersonating SYSTEM consumer or impersonation) |
| FP-12 | COM_Hijack_HKCU | fired on integrity label without the required impersonation event | High | 180 (0 valid) | ✅ Fixed (RULE 1.9 & 1.10 gated on `$anyImpersonating` or verified auto-elevating UAC caller) |
| FP-13 | Registry_Coercion / *_TOCTOU / *_DACL_* / reparse / oplock / SMB_Coercion | own-hive/own-profile + no-impersonation + race needs symlink priv the std token lacks; wrong perspective for AppContainer/Backup | High | ~3,000+ (sweeps the coercion/TOCTOU remainder) | ✅ Fixed (`CanConvertDirToJunction`, `BackupSemantics -> Admin_To_System`, `S-1-15-3-*` removed from AppContainer, conditional ACE pre-scan widened, `Cert_Plant` gated to `LowPriv`/`MedIL`) |
| FP-14 | `RPC_Unauthenticated_PathSink` | sticky per-thread `RPC_Context` never cleared; thread correlation ≠ path flow; `OpNum=?`; `Impersonating=Unknown` read as "without impersonating"; hard-coded Critical | High | 43 (39 UAC) on `keyboard-test` | ✅ Fixed (clear on call end / process exit; operation-based severity; UAC-only ceiling Medium; specific-rule precedence; unknowns reported as unknowns) |

**Live Verification Result (`BootLogProcMonAll.CSV` — 6,054,550 events):** Candidate canonical paths reduced from **73,404 → 20,723** (`152s`); high-confidence trace leads reduced from **9,517 raw (4,553 deduplicated) → 91** (`98.0%` reduction from deduplicated / `99.0%` from raw: `73 LPE`, `13 Admin_To_System`, `3 RCE_Lateral`, `2 Proxy_Execution`), cleanly preserving both genuine `SYSTEM` ASUS `ROGLiveService` DLL probes (`Binary_Plant_HighPriv`), the `Everyone:FullControl` NVIDIA `ProgramData` tree, and genuine `LowPriv`-writable `HKLM` keys (`Tracing\*\FileDirectory`, `Wbem\Transports\Decoupled`).

Net effect on the Phase-1 run: the single largest primitive (`COM_HKLM_Hijack`, ~4,695) is ~100% false via FP-7; `COM_Hijack_HKCU` (180) is entirely unproven via FP-12; the file/registry **plant** classes that looked like genuine LPE candidates all resolve to FP-8/9/10/11; and the remaining ~3,000+ coercion/TOCTOU/DACL leads resolve to FP-13 (own-hive/profile, no impersonation, races needing a privilege the std token lacks). Together FP-7…FP-13 account for the overwhelming majority of the 9,517 regenerated Phase-1 leads, leaving **0 new standard-user→SYSTEM code-exec LPE** on this host (the only SYSTEM-executing surface, ASUS plugin loads, is closed by an in-binary cert-pin — a legitimate RE-only lead, not an analysis-phase FP). The one genuine real-world weakness surfaced (NVIDIA `C:\ProgramData\NVIDIA Corporation\**` = `Everyone:FullControl` + unsigned auto-loaded plugin) was flagged correctly by the analyzer; it is code-exec-as-user / cross-user persistence, not a trace-proven SYSTEM LPE on a single-user host.

---

## Read-Side False Positives (FP-R1 .. FP-R13)

The read-surface phase (Phase 2.5) adds disclosure primitives, which have their own FP classes. These are implemented in `Enrich-ReadSurfaces/SKILL.md` and must be applied before any read-side lead is reported.

| ID | Class | Why it is false | Mitigation implemented |
|----|-------|-----------------|------------------------|
| FP-R1 | **SDDL != access** | A HID collection SDDL that grants `Everyone 0x1201bf` can still refuse `FILE_READ_DATA` at create time (measured on a reference keyboard). A DACL-only device verdict is worthless. | Device read claims require `ProbeMethod=empirical-open`; the SDDL is recorded as context only. |
| FP-R2 | **System TLC denial is by design** | Keyboard/mouse/pen/touch collections are opened exclusively by the OS. The denial is the control, not a bug. | `Hid_InputCapture_SystemTLC` is a canary: it fires only when a system collection *accepts* `FILE_READ_DATA`. |
| FP-R3 | **Shared TLC without the mirror signature** | Most vendor/consumer collections are readable and carry only RGB/telemetry. | `Hid_InputCapture_SharedTLC` requires `MIRROR_SIG` (or a keyboard-usage descriptor); otherwise the lead is `Hid_DeviceStateLeak` at Low. |
| FP-R4 | **Same session / own data** | Reading your own console/clipboard/screen is not escalation. | Cross-IL, cross-session or secure-desktop reach required for High/Critical. |
| FP-R5 | **Stale device interfaces** | DeviceClasses registry keys outlive devices (36/52 dead on the dev host). | Present-only enumeration (`DIGCF_PRESENT`); `ERROR_FILE_NOT_FOUND` entries are dropped. |
| FP-R6 | **Virtual / absent device** | VM/RDP/headless hosts have no physical keyboard; phantom devnodes prove nothing. | `IsVirtualDevice` / `IsInputDevice` recorded; input-capture leads require a present input device. |
| FP-R7 | **Capability broker** | Camera/mic/AppContainer access is brokered; the device DACL is the wrong layer. | Device DACL never yields a Sandbox_Escape claim by itself. |
| FP-R8 | **Service-SID grant** | A read granted to `NT SERVICE\x` is not a user-readable surface. | Service SIDs are tracked separately (`WritableServiceSids`); not credited to LowPriv. |
| FP-R9 | **Device name != driver name** | The FP-1 category error: `\Device\X` and `Services\Y` are unrelated objects. | Device SDs are never derived from `Services\*\Security`. |
| FP-R10 | **Readable by SYSTEM only** | Not an escalation. | `ReadableFrom` must be LowPriv, AppContainer or MediumILAdmin. |
| FP-R11 | **Encrypted / keyed blob** | A DPAPI blob or EFS file is a chain item, not a standalone finding. | Classified as `KeePassDatabase` (Medium) or documented as a chain item. |
| FP-R12 | **Documented vendor interface** | RW on a vendor HID collection is the vendor's own API (their control utility, or an OpenRGB-style tool). | `Hid_CommandChannel_Write` fires only on input devices with output/feature reports; severity Medium, never credited as code exec. |
| FP-R13 | **Mode-gated mirror** | The vendor mirror may only stream while vendor software runs. | `Test-HidInputCapture.ps1` records the vendor-software-off result; a mode-dependent capture is downgraded to session-wide. |
