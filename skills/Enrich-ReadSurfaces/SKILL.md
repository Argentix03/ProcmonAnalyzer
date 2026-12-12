---
name: Enrich-ReadSurfaces
description: Static, read-only audit of credential-bearing files and registry values that a NON-ADMIN (Medium integrity) user can read - the read-side complement of the write-oriented pipeline. Emits credential-disclosure direct leads for Analyze-ExecutionLeads (CredentialFile_Readable / RegistrySecret_Readable). Never prints or copies secret values.
---

# Enrich-ReadSurfaces

The write-side pipeline answers *"can a low-priv user plant bytes here?"*. This skill answers the complementary question: *"can a low-priv user READ a secret here?"* - credential disclosure that escalates by **credential reuse** (RunAs, SMB, WinRM, RDP, service accounts) instead of code execution.

**This is an OPTIONAL supplementary audit, not part of the default trace pipeline.** It is planned to be surfaced through the **Miscellaneous Scans** side feature (ROADMAP §9) - a skill + UI button that runs host-state scans on explicit request and never merges results into the lead queue. The framework flow is capture -> parse -> analyze: a credential file becomes a lead when a trace shows a process reading it (the parser emits `read_surfaces.json` and the analyzer classifies those entries). Run this enricher only when you also want the machine-wide view that no trace window can provide. The HID path below is a catalog only and never produces leads by itself.

100% static and read-only. No writes, no secret exfiltration: the audit records **existence + readability + secret class**, and redacts values.

## Usage

```powershell
# 1. Static secret scan (files + registry) - default well-known locations on this host
.\scripts\EnrichReadSurfaces.ps1 -OutputPath .\read_surfaces_audit.json

# Also scan an offline/mounted Windows image or a custom app directory
.\scripts\EnrichReadSurfaces.ps1 -IncludePath 'D:\mounted-os', 'C:\inetpub' -OutputPath .\read_surfaces_audit.json

# 2. HID device CATALOG (static context; generic: any peripheral, no VID/PID literals)
#    Emits no leads. The analyzer uses it to classify device paths seen in a trace.
.\scripts\Probe-HidSurface.ps1 -OutputPath .\hid_device_catalog.json

# 3. VM-only: capture reports and test input capture (refuses non-virtualised hosts)
.\scripts\Test-HidInputCapture.ps1 -InstanceId "HID\VID_xxxx&PID_xxxx&MI_00&COL03\8&...&0&0002" -Correlate -AcknowledgeSnapshottedVM
```

`Analyze-ExecutionLeads.ps1 -JsonFeed writable_paths.json` auto-detects `read_surfaces_audit.json` and `device_read_surfaces.json` next to the feed, or takes them explicitly via `-ReadSurfacePath`.

## HID device surfaces (`Probe-HidSurface.ps1`) - catalog, not a scan

`Probe-HidSurface.ps1` does **not** produce leads. It builds `hid_device_catalog.json`: a static
map of the collections this host exposes (usage page, caps, empirical read/write access, mirror
signature, device key). The catalog answers one question - *what kind of device is this path?* -
and the **trace** answers *did somebody read it?*. The analyzer joins the two:

```
Procmon/ETW trace --parser--> device_access.json      (who opened/read which device path)
                                     +
hid_device_catalog.json                               (what that device is)
                                     -
                     Analyze-ExecutionLeads          (Hid_InputCapture_* / Device_Read_Observed)
```

So a device lead exists only when a process is seen touching the device. The catalog alone yields
nothing. `-EmitLeads` is available for standalone demos but is off by default and not used by the
pipeline.

Windows does **not** decide HID access by DACL: keyboard/mouse/pen/touch top-level collections are opened **exclusively by the OS**, so a read open is refused regardless of a permissive SDDL, while vendor/consumer collections are shared and normally readable. The prober therefore relies on **empirical open probes**, never on an SDDL:

| Probe | Meaning |
|---|---|
| `FILE_READ_DATA` | can a standard user read input reports? |
| `FILE_WRITE_DATA` | can a standard user send commands/feature reports? |
| `READ_CONTROL` | can the SDDL be read (context only)? |
| `MAXIMUM_ALLOWED` | effective access hint |

Classification (from the report descriptor, via `HidP_GetCaps` / `HidP_GetValueCaps` on a **0-access handle** - no reports are read):

| `TlcClass` | Usage | Trace-time meaning |
|---|---|---|
| `System` | `0x01/0x01,0x02,0x06,0x07`, `0x0D/*` | exclusive to the OS. A traced, successful read here is a **broken invariant** -> `Hid_InputCapture_SystemTLC` (Critical canary) |
| `Shared` + `MIRROR_SIG` | vendor `0xFF00`-`0xFFFF`, consumer `0x0C/*` | a traced read by a **non-privileged** process -> `Hid_InputCapture_SharedTLC` (High); privileged-only readers -> Low |
| `Shared`, no signature | other vendor/consumer pages | traced read -> `Device_Read_Observed` (Low) |

`MIRROR_SIG = UsagePage >= 0xFF00 && InputReportByteLength >= 60 && OutputReportByteLength == 0 && NumberInputButtonCaps == 0 && NumberInputValueCaps >= 1 && NumberLinkCollectionNodes == 1` - a structural hint that a vendor collection mirrors key state. Severity is `High` from the signature alone (promote to Critical only after the VM-gated dynamic verifier proves one-bit-per-key capture). Keyboard-usage report descriptors (`0x07` among input value caps) are stronger static evidence.

`Hid_CommandChannel_Write` fires only on devices that also expose a System-class collection (i.e. real input devices) and declare output/feature reports - the vendor's control/RGB-class channel. A headset or fan-controller control channel is documented vendor API, not an escalation (FP-R12).

**The catalog builder never calls `ReadFile`, `HidD_GetFeature`, `SetFeature` or `SetOutputReport`.** Report capture and the secure-desktop test belong to the VM-gated dynamic verifier (`Test-HidInputCapture.ps1`), used only when a trace lead needs confirmation.

### Device-handle audit (`Get-DeviceHandleOwners.ps1`)

Live trace sources cannot name a HID device open (ROADMAP 5.1), so this audit answers "who has the key-state mirror open **right now**" from the system handle table:

1. `NtQuerySystemInformation(SystemExtendedHandleInformation)` - the handle table on this host is ~13.4M entries because one process leaks 13.2M handles, so the buffer is sized from the reported length and processes above `-MaxHandlesPerProcess` are skipped and reported;
2. keep `File` handles (type index resolved from a known file handle);
3. `DuplicateHandle` + `NtQueryObject(ObjectNameInformation)`.

A HID collection handle resolves to an **opaque PDO** (`\Device\00000086`), not to VID/PID, so the audit first opens each catalog interface with zero access, records its PDO name, and builds `PDO -> DeviceKey`. It then reports, per handle: process, PID, integrity, granted access, read/write, device key.

```powershell
# full coverage needs elevation; target processes to keep it fast
.\scripts\Get-DeviceHandleOwners.ps1 -ProcessName MyVendorApp -DeviceCatalogPath .\hid_device_catalog.json
```

- Standard user: only same-user processes are reachable (`PROCESS_DUP_HANDLE` denied elsewhere) - the JSON records `Elevated` and `Coverage` so a partial result is never read as "nothing found".
- Session context: each handle carries `SessionId`, `SessionName`, `SessionState`, `SessionUser`, `SameSessionAsConsole`; the JSON also has a `Sessions[]` block and `ConsoleSessionId`. The analyzer turns a different holder user into `CrossUser=true` and names it in `SessionScope`.
- **Attribution boundary:** this audit is **point-in-time** host state - it answers "who has it open right now". Naming the process that opens/reads a collection *during a live trace* still requires the Module 5 driver, which is not installed on the development host (test-signing off, no kernel debugger); the load/test-signing decision is the operator's. The analyzer keeps the distinction in `Provenance` (`handle-audit-*`); never present a handle-audit hit as a trace-observed I/O.
- `Analyze-ExecutionLeads` consumes it via `-DeviceHandleAuditPath` (auto-detected as `device_handles.json` next to the feed) and emits `Hid_Device_Handle_Read` (High when a non-privileged process holds a read handle to a mirror) or `Device_Handle_Read` (Low).
- The upload/analyze flow in the UI runs it automatically before analysis, and `POST /api/device-handles/audit` runs it on demand.

## What it scans (all environment-derived - no host literals)

| Family | Locations |
|---|---|
| Sysprep / unattend answer files | `%SystemRoot%\Panther\unattend.xml`, `%SystemRoot%\System32\Sysprep\{unattend.xml,sysprep.inf}`, `%SystemDrive%\{unattend,autounattend}.xml`, Panther caches |
| Registry hives and copies | `%SystemRoot%\System32\config\{SAM,SYSTEM,SECURITY}`, `-------\config\RegBack\*`, `%SystemRoot%\repair\*` |
| Group Policy Preferences | `%ProgramData%\Microsoft\Group Policy\**\*.xml`, `%SystemRoot%\System32\GroupPolicy\**\*.xml` (looks for `cpassword`) |
| Web / app configs | `%SystemRoot%\System32\inetsrv\config\applicationHost.config`, `%SystemDrive%\inetpub\**\{web.config,appsettings*.json}` (depth-bounded) |
| Registry secrets | `Winlogon\DefaultPassword`, SNMP `ValidCommunities`, RealVNC/TightVNC/ORL password values |

## Secret classes emitted

| SecretClass | Severity | Meaning |
|---|---|---|
| `Unattend_Credentials` | Critical | answer file carries an admin/local-account password or AutoLogon |
| `GPO_cpassword` | Critical | MS14-025 `cpassword`; AES key is public - decrypt to plaintext |
| `RegistryHiveCopy` | Critical | SAM/SYSTEM/SECURITY copy - offline NTLM hash extraction |
| `DomainDatabase` | Critical | `ntds.dit` |
| `RDP_SavedCredential` | High | `.rdp` with `password 51:b:` blob |
| `ApplicationConfig_Secret` | High | web/app config with password/connection-string/API-key markers |
| `SSHPrivateKey` | High | private key readable |
| `VNC_Password` | High | VNC password value |
| `SNMP_Community` | High | community string readable |
| `PlaintextLogon` | Critical | `Winlogon\DefaultPassword` |
| `Unattend_File` | High | answer file readable but no credential marker found |
| `KeePassDatabase` | Medium | `.kdbx` (needs master password; chain item) |

## Perspective model

Each surface is classified with the same SIDs the rest of the project uses:

- **LowPriv** - `Everyone` (`S-1-1-0`), `Authenticated Users`, `Users`, `INTERACTIVE`, `CONSOLE LOGON`, plus the current user's SID when the running token is a non-admin.
- **AppContainer** - `S-1-15-2-1/2/3` and capability SIDs (`S-1-15-3-*`).
- **MediumILAdmin / HighILAdmin** - admin group SIDs, so a file that is only admin-readable is *not* reported.

Read masks: files `FILE_READ_DATA (0x1)`; registry `KEY_QUERY_VALUE (0x1)`. `GENERIC_READ` / `GENERIC_ALL` are honoured, and a matching deny ACE removes the grant. `AclSource` records how the verdict was derived (`dacl-read`, `dacl-null`, `dacl-read-parse-error`).

## Regression test

`.\Test-ReadSurfaces.ps1` (repo root) runs the collectors against the live host and asserts the structural invariants: empirical probes only, mirror-lead coverage in both directions, the system-TLC canary consistency, credential-lead coverage, and the analyzer read-only merge. It has no device/vendor/path literals, so it passes on any host; it prints any input-capture candidates it finds with the VM verification command.

## Deliberately out of scope (owned elsewhere)

| Surface | Owner | Why |
|---|---|---|
| `PROCESS_VM_READ` cross-IL | `Enrich-SystemPermissions` (`ProcessMemory_Read_CrossIL`, `ProcessReadDacls`) | needs the process DACL collection already implemented there |
| Named sections (`\BaseNamedObjects\*`) | trace parser (`Section_Read_CrossIL`) | a section only matters when a privileged process actually maps it - the trace is the better source |
| Report capture / secure-desktop proof | VM-gated dynamic verifier (Slice 4) | reading reports must never happen on a production host |

## False positives to keep in mind

- **Same-user secrets are not escalation.** Browser `Login Data`, per-user `.rdp` files and DPAPI blobs under the user's own profile are readable by that user *by design*; this scan only reports machine-wide locations.
- **A readable file is not automatically a secret.** Classification requires a structural marker (`<-------Password>`, `cpassword=`, `password 51:b:`, `password=`), so an empty/unattend-without-creds reports at `High`, not `Critical`.
- **Hive copies may be locked.** A live `SAM` is normally unreadable; a `RegBack` copy is the realistic finding.
- **`AclSource` degradation.** `dacl-null` means a NULL DACL (report as a real ACL defect); `dacl-read-parse-error` means the verdict is best-effort.

## Output

`read_surfaces_audit.json`:

```jsonc
{
  "GeneratedAt": "...",
  "HostContext": { "SystemRoot": "...", "CurrentUserSid": "...", "IsAdminLatent": false },
  "ReadSurfaceCount": 2,
  "DirectLeadCount": 2,
  "ReadSurfaces":  [ { "Path": "...", "SurfaceKind": "File", "SecretClass": "...", "ReadableFrom": "LowPriv", "AclSource": "dacl-read", "Evidence": "..." } ],
  "DirectLeads":   [ { "Severity": "Critical", "ExploitPrimitive": "CredentialFile_Readable", "EscalationCategory": "Credential_Capture", ... } ]
}
```

Leads carry `ReadableFrom` / `ReadableBy*` (the read-side analogue of `WritableFrom`) and `ResearchPromptId: device_read`.
