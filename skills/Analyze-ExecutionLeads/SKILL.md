---
name: Analyze-ExecutionLeads
description: Triages writable-path feeds via hybrid heuristic + cognitive model, covering 20+ exploitation primitives across LPE / UAC-Bypass / RCE-Lateral / Proxy-Execution / Admin-to-System families. Each lead is tagged with an EscalationCategory derived from the lowest writability perspective (LowPriv / MediumILAdmin / HighILAdmin) and the consumer integrity, so leads route to the right research prompt. Built-in suppression for the LPE-prompt false-positive classes.
---
# Analyze-ExecutionLeads

This skill processes ProcMon/ETW path dumps using a hybrid Script + Agent model. The analysis is framed from the perspective of a **standard low-privilege user with no special privileges** (no `SeImpersonatePrivilege`, no admin rights).

## Workflow (Agent-Driven)

1. **Run Subsystem Permission Enrichment (if not already generated):** Execute `skills/Enrich-SystemPermissions/scripts/EnrichSystemPermissions.ps1 -OutputPath system_permissions_audit.json` (100% read-only; automatically uses `\\.\ProcmonSecDrv` if running inside a test-signed VM).
   - **Also run the read-side enrichment:** `skills/Enrich-ReadSurfaces/scripts/EnrichReadSurfaces.ps1 -OutputPath read_surfaces_audit.json` (100% read-only) to find credential-bearing files/registry values a non-admin can read. The two audits are complementary: the first owns subsystem/process surfaces, the second owns secrets on disk.
   - **And the HID device CATALOG (context, not a lead source):** `skills/Enrich-ReadSurfaces/scripts/Probe-HidSurface.ps1 -OutputPath hid_device_catalog.json` (no report reads; empirical open probes + report-descriptor caps). It records, per collection, the usage page, caps, access matrix and mirror signature. Device leads are produced by the analyzer from `device_access.json` (parser output: who opened/read which device in the trace), joined to this catalog - never from the catalog alone.
   - **And the point-in-time handle audit:** `skills/Enrich-ReadSurfaces/scripts/Get-DeviceHandleOwners.ps1 -OutputPath device_handles.json -DeviceCatalogPath hid_device_catalog.json` - which processes hold a read handle to a device right now. Run elevated for full coverage. The analyzer consumes it via `-DeviceHandleAuditPath` and emits `Hid_Device_Handle_Read` / `Device_Handle_Read`.
2. **Invoke the heuristic triage script:** Execute `scripts/AnalyzeExecutionLeads.ps1 -JsonFeed writable_paths.json -SystemPermissionsPath system_permissions_audit.json -ReadSurfacePath read_surfaces_audit.json` to evaluate structurally obvious primitives across all rules. `-ReadSurfacePath` is optional (auto-detected next to the feed as `read_surfaces_audit.json`).
3. **Run Static Binary & IDA MCP Verification (`Verify-LeadStatically`):** Execute `skills/Verify-LeadStatically/scripts/VerifyLeadStatically.ps1 -LeadsJson high_confidence_leads.json -OutputPath static_verification_results.json` to resolve backing `.exe`/`.dll`/`.sys` binaries, extract PE imports/manifests/string RVAs, and generate `ida_mcp_verification_queue.json` + `Static_Verification_Report.md`. If `ida-pro-mcp` or `HexRaysSA/ida-mcp` is connected, run the generated IDA MCP steps on top leads to verify flags, impersonation, and sinks statically.
4. **Review high-confidence baseline:** `high_confidence_leads.json` — each finding includes `ExploitPrimitive`, `OperationDirection`, `SqosLevel`, `EffectivePrincipal`, `OpenReparsePoint`, `AllOpenReparsePoint`, `OpenLink`, `AllOpenLink`, `HighestIntegrity`, `AnyPrivRead`, `AnyPrivWrite`, `Severity`, `Type`, `DetailedReason`.
5. **Cognitive agent evaluation:** ambiguous items go to `cognitive_review_queue.json`. **YOUR JOB AS THE AGENT:**
   - Read `cognitive_review_queue.json` in chunks (≤500 lines).
   - Evaluate each entry against the **Exploitation Primitive Taxonomy** below.
   - Pay special attention to `OperationDirection`, `SqosLevel`, `EffectivePrincipal`, `OpenReparsePoint`, and `OpenLink`.
6. **Formulate the report.** Combine `high_confidence_leads.json`, `Static_Verification_Report.md`, and your cognitive findings into `Execution_Leads_Report.md`. Every finding MUST be formatted as an unchecked Markdown task list item. Example:

   ```markdown
   - [ ] [Critical] **Path:** `C:\Program Files\App\Core.dll`
     - **Exploit Primitive:** `Binary_Plant_HighPriv`
     - **Processes:** svchost.exe
     - **Trace Source:** BootLog.csv | **Time:** 12:44:01
     - **Event Context:** Operation: CreateFile (Read) | Result: NAME NOT FOUND | Integrity: System
     - **Effective Principal:** Pure SYSTEM (MACHINE$ NTLMv2 — uncrackable but relayable to LDAP/SMB)
     - **SQOS:** NotSpecified (dangerous default)
     - **Analysis:** Direct hijacking of an executable component inside a privileged hierarchy. No privileges required.
     - **Suggested Research Prompt:** `LPE_Research_Prompt.md`
   ```

5. **Recommend research follow-up.** For each `EXPLOITABLE`-suspect lead, point the operator at the matching Markdown research prompt at the project root (`LPE_Research_Prompt.md`, `UAC_Bypass_Research_Prompt.md`, `RCE_LateralMovement_Research_Prompt.md`, `ProxyExecution_LOLBin_Research_Prompt.md`, `AdminToSystemKernel_Research_Prompt.md`, `DeviceRead_Research_Prompt.md`). The UI also exposes a **Research Prompts** panel that lets the operator copy the prompt into a new agent context.

6. **Offer the OPTIONAL `Research-Lead` skill.** After producing the report, ask the user: *"Want me to run the optional `Research-Lead` skill on the top leads? It is destructive and must run on a snapshotted VM (ideally **not** the same host the trace was captured from). I will not start it without your explicit go-ahead."*
   - If the user confirms, hand off to `skills/Research-Lead/SKILL.md`. That skill enforces its own confirmation gate (warning text, snapshot reference, GUI-driver choice) before staging any per-lead workspace.
   - If the user declines, finish here. The report + JSON queues are sufficient for the operator to drive research themselves later.

---

## Low-Privilege Attacker Model

All analysis assumes the attacker is a **standard local user** with:

- ❌ No `SeImpersonatePrivilege`, no admin group membership, no debug privileges
- ✅ Can create NTFS junctions, OM symlinks (in `\RPC Control\`, per-session DosDevices)
- ✅ Can plant `REG_LINK`s in their own hive
- ✅ Can set oplocks on files they own
- ✅ Can run a named-pipe server, local SMB/HTTP listener, Responder
- ✅ Can crack captured Net-NTLMv2 hashes offline (hashcat -m 5600)

---

## EscalationCategory / EscalationCategories (rev 4.3)

Every high-confidence lead carries an ordered `EscalationCategories` array naming **all** the threat boundaries it crosses, plus `EscalationCategory` = the first (primary) entry for backward compatibility. Tags are computed from every writability perspective plus the privileged consumer's integrity, with primitive-specific overrides for families that are single-boundary by nature.

**A tag is only added when its own perspective flag is set** — never inferred from another tag. Because writability is monotonic (`LowPriv` ⊆ `MediumILAdmin` ⊆ `HighILAdmin`), a genuine low-priv LPE normally carries `["LPE","UAC_Bypass","Admin_To_System"]`; a path only an admin can write carries `["UAC_Bypass","Admin_To_System"]` or `["Admin_To_System"]`; a per-user COM/env/UIPI surface carries only `["UAC_Bypass"]`. Non-DACL pseudo-surfaces (`HWND://`, `Handle://`, `Process://`, `DeviceKey://`) and read-side/coercion/LOLBin families keep one explicit tag.

**Priority order (primary first):** `RCE_Lateral` > `Sandbox_Escape` > `LPE` > `UAC_Bypass` > `Admin_To_System` > `Proxy_Execution` > `Credential_Capture` > `Information_Disclosure`. Reorder `$script:EscalationPriority` in `AnalyzeExecutionLeads.ps1` to change the primary everywhere. `ResearchPromptId` / `ResearchPromptIds` map each tag to its prompt (same catalog as `/api/research-prompts` and `Get-ResearchPromptForPrimitive.ps1`).

| Category | When it fires | Maps to research prompt |
|---|---|---|
| `LPE` | LowPriv-writable + High/System consumer (low-priv → SYSTEM) | `LPE_Research_Prompt.md` |
| `UAC_Bypass` | MediumIL-admin-writable + High/System consumer; or any `COM_Hijack_HKCU` / `Env_Hijack_HKCU` / `UIPI_HighIL_MessageSink` | `UAC_Bypass_Research_Prompt.md` |
| `Admin_To_System` | HighIL-admin-writable + System/TI consumer; or any `Service_BinaryPath` / `IFEO_Debugger` / `AeDebug` / `ScheduledTask_Plant` | `AdminToSystemKernel_Research_Prompt.md` |
| `Sandbox_Escape` | AppContainer-writable (`S-1-15-2-1`, `S-1-15-2-2`, `S-1-15-3-*` / Low IL) + Medium/High/System consumer | `SandboxEscape_Research_Prompt.md` |
| `RCE_Lateral` | NTLM-coercion / web-shell / cert-plant family (primitive override) | `RCE_LateralMovement_Research_Prompt.md` |
| `Proxy_Execution` | LOLBin / autorun family (primitive override) | `ProxyExecution_LOLBin_Research_Prompt.md` |
| `Credential_Capture` | Read-side capture/disclosure primitives — readable secrets, HID key-state mirror, `PROCESS_VM_READ` cross-IL. Escalates by **credential reuse**, not code execution | `DeviceRead_Research_Prompt.md` |
| `Information_Disclosure` | Readable data with no direct escalation path (device state, console buffer, shared section) | `DeviceRead_Research_Prompt.md` |
| `Same_Level` | Writability and consumer at the same effective IL — not an escalation; routed to cognitive queue with hint |  |
| `Unknown` | Cannot determine (insufficient feed metadata) |  |

**Severity ceiling (rev 4.3).** A lead whose boundary set is `UAC_Bypass` (possibly alongside `Admin_To_System` — the same DACL seen from high IL) starts from a medium-IL local admin. That is not "no special privileges required", so the output stage caps it at **Medium** and records `SeverityCappedFrom` + `SeverityCapReason = "UAC_Bypass_only"`. A lead that also crosses a lower-privilege boundary (`LPE` / `Sandbox_Escape` / `RCE_Lateral`) is **not** capped; no individual rule can bypass the ceiling.

**RPC path sinks (rev 4.3).** `RPC_Context` is a thread-level correlation, not proof that the path came from the RPC input. Severity follows the observed operation: privileged create/write that succeeded → `Critical`; an existing-path read → `High`; a `NAME NOT FOUND` target → `High` (plant/redirect surface). Missing `OpNum` and unknown impersonation are reported as unknowns, never as "pure SYSTEM execution". A more specific rule that already fired keeps its primitive; the RPC context is appended as an annotation.

Re-tagged ACL-anomaly rules: `Service_BinaryPath`, `IFEO_Debugger`, `AeDebug`, `ScheduledTask_Plant` previously fired as `Critical` "ACL anomaly" leads whenever the path appeared in the writable feed. With perspective fields available, they now fire `Critical` only when LowPriv-writable (the genuine ACL anomaly); when only HighIL-admin-writable they downgrade to `High` and retag as the standard Admin → SYSTEM primitive (not an anomaly, just admin's documented elevation path).

---

## Built-in False-Positive Suppression (LPE prompt § 2 / § 9)

The script drops or demotes leads on the following patterns BEFORE writing the high-confidence queue:

1. **Paging-I/O / kernel-thread attribution** — Cache Manager dirty-page flush, attribution unreliable (LPE §2).
2. **Open Reparse Point set on every observed open** — consumer is using `FILE_FLAG_OPEN_REPARSE_POINT` correctly. Demoted to cognitive queue with hint "look elsewhere in the code path for an open missing the flag" (LPE §2).
3. **REG_OPTION_OPEN_LINK set on every observed open** — same logic for registry coercion candidates.
4. **User-only-consumer** — every observed actor is the current user's own session and no privileged actor touched the path. The redirect cannot reach anywhere the user can't reach already (LPE §9).
5. **Benign-readers-only** — when the only actors are AV/Search indexers (`MsMpEng.exe`, `SearchProtocolHost.exe`, `MsSense.exe`, etc.) and they only read, the lead is "Defender scanned the file" — demoted unless a non-indexer privileged process also touches the path.
6. **LOLBin extension mismatch** — `powershell.exe` → `~/Downloads/` no longer fires the LOLBin-proxy rule; only file extensions the LOLBin actually parses (`.ps1`/`.psm1`/`.psd1`/`.ps1xml` for PowerShell, `.dll`/`.ocx`/`.cpl` for rundll32, etc.) escalate severity.
7. **LPE-class read/write/pipe primitives gated by writability perspective + path family** (rev 3.1). `SMB_Coercion` (Rule 5), `Oplock_ArbitraryWrite` (Rule 6), and `Pipe_Plant_Redirect` (Rule 7) all require a low-priv user to plant the junction/oplock/symlink — they're LPE primitives, not Admin_To_System primitives. They now fire only when `WritableByLowPriv = true` AND (for Rules 5/6) the path is a filesystem path (you can't plant an NTFS junction on a registry key). Previous rev fired on `isPrivileged + Read/Write` alone, mislabeling admin-only HKLM reads (e.g. `HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemSKU` read by `taskhostw.exe`) as Critical `SMB_Coercion` candidates. Entries that fall out of these rules but still involve a privileged actor flow into the cognitive queue via the `PrivilegedActor_NoRuleMatched` catch-all (perspective-tagged), so Admin_To_System and supply-chain candidates aren't lost.
8. **Persistence-class binaries and scripts with no observed privileged consumer** (rev 3.2). Writable `.dll` / `.exe` / `.sys` / `.drv` / `.ocx` / `.cpl` / `.ax` / `.ps1` / `.psm1` / `.psd1` / `.bat` / `.cmd` / `.vbs` / `.js` / `.wsf` / `.hta` / `.jar` / `.war` / `.node` / `.pyd` / `.so` files that didn't match any primitive rule and weren't touched by a privileged process in the trace window used to vanish (the prior catch-all needed either a config-extension semantic, a registry path, or a privileged consumer). They now land in the cognitive queue tagged `PersistenceBinary_NoPrivilegedConsumer` with a hint pointing at the persistence / supply-chain / latent-LPE angles the analyst should chase (service `ImagePath`, scheduled-task action, Run/Startup, on-demand DLL load, auto-loaded module).
9. **Self-trace contamination** — already filtered upstream by `Parse-ProcmonWriteables`.

---

## Exploitation Primitive Taxonomy

### READ-PATH (privileged consumer reads from a writable path)

| Primitive | Trigger | Attack | Reference Prompt |
|---|---|---|---|
| `SMB_Coercion` | High-IL process reads writable dir | NTFS junction → drive-letter → UNC chain (LPE §3.5) | `LPE_Research_Prompt.md`, `RCE_LateralMovement_Research_Prompt.md` |
| `Binary_Plant_HighPriv` / `Binary_Plant_UserSpace` | `.exe`/`.dll`/`.sys` / etc. in writable dir | Replace; loaded by High/SYSTEM = code exec at integrity | `LPE_Research_Prompt.md` |
| `Pipe_Plant_Redirect` | NAME NOT FOUND from privileged process | Symlink → `\\.\pipe\<own>` for relay/Identification | `LPE_Research_Prompt.md`, `RCE_LateralMovement_Research_Prompt.md` |
| `Config_Poison` | `.config`/`.xml`/`.json` read by framework host | `assemblyBinding`, `machineKey`, XXE, type-confusion deserialization | `LPE_Research_Prompt.md`, `ProxyExecution_LOLBin_Research_Prompt.md` |
| `SxS_DotLocal` | `.manifest`/`.local` writable | DLL load-order hijack | `LPE_Research_Prompt.md` |
| `Dependency_Hijack` | writable `node_modules`/`site-packages`/`vendor`/`gems`/Cargo registry | Replace package | `LPE_Research_Prompt.md` |
| `Registry_Coercion` | High-IL `RegOpenKey` etc. on `HKCU` / `HKU\<SID>` without `REG_OPTION_OPEN_LINK` | Plant REG_LINK; CVE-2014-6322 archetype | `LPE_Research_Prompt.md`, `UAC_Bypass_Research_Prompt.md` |
| `COM_Hijack_HKCU` | `HKCU\Software\Classes\CLSID\{...}` | Plant `InprocServer32` | `UAC_Bypass_Research_Prompt.md` |
| `Env_Hijack_HKCU` | `HKCU\Environment` — esp. `windir`/`SystemRoot`/`Path`/`PSModulePath` | SilentCleanup-class auto-elevation hijack | `UAC_Bypass_Research_Prompt.md` |
| `AppExecAlias_Plant` | `%LocalAppData%\Microsoft\WindowsApps\` writable + on PATH | Drop `notepad.exe`/`wt.exe`/etc. shadow | `LPE_Research_Prompt.md` |
| `PowerShell_Profile` | `Documents\PowerShell\*.ps1` writable | Auto-loaded on every shell start | `LPE_Research_Prompt.md`, `AdminToSystemKernel_Research_Prompt.md` |
| `Electron_AsarTamper` | `\resources\app.asar` writable | Unpack/repack; Electron sig doesn't cover .asar | `LPE_Research_Prompt.md` |
| `URL_NTLM_Coerce` / `Theme_NTLM_Coerce` / `DesktopIni_Coerce` | writable shortcuts/themes/desktop.ini | Set Icon/Wallpaper to UNC for NTLM coercion | `RCE_LateralMovement_Research_Prompt.md` |

### WRITE-PATH (privileged consumer writes to a writable path)

| Primitive | Trigger | Attack | Reference Prompt |
|---|---|---|---|
| `Oplock_ArbitraryWrite` | High-IL process writes to writable path | Exclusive oplock + junction swap → write lands in System32/Tasks/etc. | `LPE_Research_Prompt.md`, `AdminToSystemKernel_Research_Prompt.md` |
| `Service_BinaryPath` | `HKLM\...\Services\<name>\ImagePath` writable (ACL anomaly) | Direct service hijack | `AdminToSystemKernel_Research_Prompt.md` |
| `IFEO_Debugger` / `AeDebug` | `HKLM\...\IFEO\<exe>\Debugger` or `AeDebug\Debugger` writable | Target EXE launches your debugger | `AdminToSystemKernel_Research_Prompt.md` |
| `ScheduledTask_Plant` | `\System32\Tasks\<task>` XML writable | Rewrite `<Command>`; runs at task's principal | `AdminToSystemKernel_Research_Prompt.md` |

### EXECUTION (no privileged consumer needed)

| Primitive | Trigger | Reference Prompt |
|---|---|---|
| `AutoRun_Persistence` | `.bat`/`.ps1`/`.vbs`/Startup/Run/Tasks | `ProxyExecution_LOLBin_Research_Prompt.md` |
| `WebShell_Plant` | webroot + script extension | `RCE_LateralMovement_Research_Prompt.md` |
| `LNK_Hijack` | writable `.lnk` | `RCE_LateralMovement_Research_Prompt.md` |
| `Cert_Plant` | `.cer`/`.pfx`/etc. or AuthRoot store | `RCE_LateralMovement_Research_Prompt.md` |
| `LOLBin_Proxy` | extension parsed by signed binary | `ProxyExecution_LOLBin_Research_Prompt.md` |

### DISCLOSURE (read-side — the attacker reads a secret, no privileged consumer needed)

| Primitive | Trigger | Reference Prompt |
|---|---|---|
| `CredentialFile_Readable` | non-admin-readable `unattend.xml`/`sysprep.inf`/GPO `cpassword`/web config/RDP file/hive copy/SSH key/kdbx | `DeviceRead_Research_Prompt.md` |
| `RegistrySecret_Readable` | non-admin-readable `DefaultPassword`, SNMP community, VNC password | `DeviceRead_Research_Prompt.md` |
| `ProcessMemory_Read_CrossIL` | `PROCESS_VM_READ` granted to LowPriv/AppContainer on a High/SYSTEM process | `DeviceRead_Research_Prompt.md` |
| `Hid_InputCapture_SharedTLC` | readable shared vendor/consumer HID collection matching `MIRROR_SIG` (key-state bitmap) | `DeviceRead_Research_Prompt.md` |
| `Hid_InputCapture_SystemTLC` | system keyboard/mouse TLC opens for `FILE_READ_DATA` (invariant break; canary) | `DeviceRead_Research_Prompt.md` |
| `Hid_DeviceStateLeak` | readable shared HID collection that is not a keyboard mirror | `DeviceRead_Research_Prompt.md` |
| `Hid_Device_Handle_Read` | a process holds a read handle to a catalogued key-state mirror at audit time (High when the holder is non-privileged) | `DeviceRead_Research_Prompt.md` |
| `Device_Handle_Read` | a process holds a read handle to a non-mirror device object | `DeviceRead_Research_Prompt.md` |

The two handle-audit primitives come from `device_handles.json`, which is **point-in-time** host state, not trace evidence. Trace-time device attribution (who opened/read the collection during the capture) requires the Module 5 driver - not installed on the development host (test-signing off, no kernel debugger; the load decision is the operator's). Keep `Provenance=handle-audit-*` on these leads so consumers can tell them apart from trace-derived findings.
| `Hid_CommandChannel_Write` | writable bidirectional shared HID collection (vendor command channel) | `DeviceRead_Research_Prompt.md` |
| `ConDrv_InputInjection` / `ConDrv_ConsoleRead` | `\Device\ConDrv*` writable/readable cross-session | `DeviceRead_Research_Prompt.md` |
| `Section_Read_CrossIL` | named section map-read/RW granted cross-IL | `DeviceRead_Research_Prompt.md` |
| `DeviceDirectOpen_Bypass` | `\GLOBALROOT\Device\...` opens where the interface path/SDDL suggests denial | `DeviceRead_Research_Prompt.md` |

---

## SQOS Analysis Guide

When reviewing findings, check the `SqosLevel` field:

| Value | Meaning | Low-Priv Exploitability |
|-------|---------|------------------------|
| `NotSpecified` | No SECURITY_SQOS_PRESENT flag. Default = Impersonation for local pipes | **HIGH** — full SMB relay, token access for service accounts |
| `Impersonation` | Explicitly allows impersonation | **HIGH** — same as above |
| `Delegation` | Allows delegation (most permissive) | **HIGHEST** — can forward credentials |
| `Identification` | Can query token info but not impersonate | **MEDIUM** — SMB relay still works, enum SIDs/groups |
| `Anonymous` | Minimal access | **LOW** — DoS, timing side-channels only |

Most Windows services do NOT set SQOS flags, meaning the dangerous default applies.

---

## Operation Direction Guide

| Direction | Low-Priv Kill Chain |
|-----------|-------------------|
| **Read** | SMB coercion, DLL hijack, config poison, pipe plant |
| **Write** | Oplock+junction arbitrary write, log/cache poisoning |
| **Read+Write (same path)** | TOCTOU race window — LPE §3.7 oplock primitive applies directly |

**Critical insight:** A privileged WRITE to a writable path is often MORE dangerous than a read because the oplock+junction primitive yields arbitrary file write as SYSTEM — the most powerful escalation primitive available to a standard user.

---

## Effective Principal — Whose NTLM Hits the Wire

The `EffectivePrincipal` field is computed once per lead and tells you exactly which credential class lands on the disk / registry / SMB share at the moment of I/O. This is **mandatory** for any credential-coercion verdict (LPE prompt §6).

| Effective Principal | What you capture |
|---|---|
| `Impersonating <user>` | User's NTLMv2 (crackable, relayable) |
| `Pure SYSTEM` | `MACHINE$` NTLMv2 (uncrackable; relayable to LDAP / SMB / HTTP) |
| `Token: High` | The launching user's NTLMv2 |
