# Procmon Analyzer

A Procmon / ETW trace triage pipeline that identifies user-writable filesystem and registry paths consumed by privileged Windows processes, classifies them across 20+ exploitation primitives (LPE, UAC bypass, RCE / Lateral, Proxy / LOLBin, Admin → SYSTEM / Kernel), and hands each lead off to a downstream agentic research workflow with a purpose-built prompt.

## What it does

Procmon Analyzer reads the trace, tells you **which paths a low-privilege user can plant into**, **which privileged processes consume those paths**, and **which exploitation primitive each lead matches** — then attaches a research prompt that an agent (Claude Code, Antigravity, etc.) can run against to produce a verdict.

It is built specifically to *not* miss good leads and *not* spam you with the well-known false-positive classes from the LPE-research playbook (Paging-I/O attribution, "user-already-has-it" reads, `Open Reparse Point` already correctly used, indexer-only readers, self-trace contamination).

## Pipeline at a glance

1. **Capture** — Procmon CSV (or `NativeTrace.ps1` ETW capture, included).
2. **Parse** (`Parse-ProcmonWriteables` skill) — best-event scoring per path; capture SQOS, Open Reparse Point, Open Link, Impersonating, Operations[]; canonicalize paths; filter self-trace contamination. **Classifies each path against three writability perspectives** (LowPriv / MediumILAdmin / HighILAdmin) so downstream rules don't conflate "low-priv can plant here" with "an admin running the parser can plant here".
3. **Analyze** (`Analyze-ExecutionLeads` skill) — heuristic primitives + cognitive queue. Each lead carries an ordered `EscalationCategories` set (LPE / UAC_Bypass / Admin_To_System / RCE_Lateral / Proxy_Execution / Sandbox_Escape / read-side) computed from every writability perspective + consumer integrity: a low-priv LPE that is also writable by an admin carries `["LPE","UAC_Bypass","Admin_To_System"]`, and the first entry is the primary tag. A lead whose highest boundary is `UAC_Bypass` is severity-capped at **Medium** (the attacker already needed a local admin). Suppresses Paging-I/O / kernel attribution, demotes `Open Reparse Point`/`Open Link` always-set, drops user-only-consumer and same-IL noise, gates LOLBin matches by extension. `RPC_Context` is treated as a thread-level correlation, not proof of path flow: severity follows the observed operation (privileged write/create → Critical, read / missing target → High).
4. **Triage in UI** — sortable lead lists with category (matches any tag) and perspective filters; per-lead modal showing effective principal, the ordered escalation boundaries, and a **multi-choice list of matching research prompts** (primary first).
5. **Research** *(optional, gated)* — `Research-Lead` skill stages per-lead workspaces and dispatches a research subagent against the matching prompt. **Destructive**: confirmed snapshotted-VM only.

## Features

- **Best-event scoring** — a single SYSTEM `WriteFile` is no longer buried by 100 prior `QueryDirectory` reads on the same path.
- **Multi-tag escalation** — a lead can cross more than one boundary (an LPE reachable from a standard user is also a UAC bypass and an admin→SYSTEM surface). The ordered tag set is exposed on every lead; the UI offers one research prompt per tag, while the automatic research pipeline uses only the primary (highest-priority) tag.
- **Severity that matches the boundary** — UAC-only leads are capped at Medium (they start from a local admin), and the RPC path-sink rule rates by observed operation instead of hard-coding Critical.
- **Effective-principal disclosure** — every lead states whose NTLMv2 hits the wire (user / `MACHINE$` / service account), per LPE prompt §6.
- **20+ exploitation primitives** including (new in rev 2): COM hijack, env-var hijack (SilentCleanup), App Execution Alias squat, PowerShell profile sinks, Electron `app.asar` tamper, `desktop.ini`/`.url`/`.theme` NTLM coercion, IFEO/AeDebug/Service-binary-path ACL anomalies, scheduled-task plant.
- **Six built-in research prompts** for downstream agents: LPE, UAC Bypass, RCE / Lateral, Proxy Execution / LOLBin, Admin -> SYSTEM / Kernel, Read-Side Disclosure. The privileged-consumer prompts include a **signature-only trust** section: a callee that authenticates callers by image signature alone is bypassable via a lower-integrity signed host, injection into a signed process, or a sideloaded DLL. Prompts open in a scrollable markdown modal (copy / download), and opening one from a lead **injects that lead's context** (fields, path event telemetry, analytical deduction including any AI analysis) at the top, with an "lead context injected" badge.
- **Project Workspaces** for isolating different traces.
- **Opt-in misc scans** (`skills/Misc-Scans`, CLI dispatcher + UI runner) for host-state context (credential readability, HID catalog, handle holders, subsystem DACLs) - never merged into the lead queue.
- **Lead context carries the trace**: opening a prompt from a lead injects the project, the resolved trace path (`/api/trace-path`, project dir or `ui_uploads`) and a trace-scope disclaimer (stale/filtered captures are pointers, not proof - the researcher is encouraged to produce focused traces). Uploaded traces are **kept in `ui_uploads`**, never copied into the project workspace. `Research-Lead` records `TraceFileAbsolute` and `ProjectRoot` in each manifest.
- **Re-analysis is clean**: a previous AI verdict is stripped from `Hint`/`DetailedReason` before a new request (the pre-AI text is reused when stored), so the model is not anchored on its own earlier answer. The research-prompt injection still includes the AI-updated deduction.
- **Read-side verdicts**: the AI prompt distinguishes disclosure from escalation - for device/read-surface leads it must evaluate whether a lower-integrity or different-session principal can read the data, treats a privileged holder as the normal steady state, and uses `[VERDICT: NEEDS DYNAMIC VERIFICATION]` when the trace cannot settle it.
- **Optional cognitive analysis** via the UI (Gemini, OpenAI, Claude, or DeepSeek - bring your own key; server-side env fallback: `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`). Responses are streamed and the run reports token counts plus an estimated cost at list prices. Each request carries a **host-state context** (device-handle holders, read-surface leads, subsystem DACL leads, mirror collections); the confirmation modal shows the exact prompt (scrollable) with a **compact / full** context toggle and the real token estimate before you send it.
- **Research workspaces carry context**: `Research-Lead` stages `host_context.json` next to `manifest.json` with the device handles / catalog entry / DACL leads that match the lead.
- **Skill-based usage** — works fully agent-driven via `skills/Parse-ProcmonWriteables/SKILL.md` even without the UI.

## PowerShell baseline

Every script targets **Windows PowerShell 5.1** (`#requires -Version 5.1`) and avoids PowerShell 7-only syntax, so it runs on a stock Windows host with no extra runtime. The UI server also invokes `powershell.exe` explicitly, never `pwsh`.
## UI Setup

```powershell
.\Setup.ps1      # checks PowerShell/Node, installs ui deps, reports optional driver toolchain
.\Start-UI.ps1   # serves http://localhost:3000 (use -Port 8080 to change)
```

Manual equivalent:

```bash
cd ui
npm install
node server.js
# open http://localhost:3000
```

The server must run **elevated** for full-coverage enrichment (the device-handle audit needs `PROCESS_DUP_HANDLE` on other users' processes). Without elevation it still runs, but only sees same-user processes and records `Elevated: false` in `device_handles.json`.

What the UI does on your behalf:

- **Upload** (CSV/JSON) -> parser -> **device-handle audit** (catalog bootstrap + point-in-time holders) -> read-surface enrichment -> analyzer.
- **Run enrichments** (sidebar or Read Surfaces tab) -> HID catalog, device handles, credential surfaces, system permissions into the active project, streaming per-step status with a progress bar.
- **Read Surfaces** tab -> embedded review page for the active project (HID collections, handle holders, credential surfaces), with **Run enrichments** and **Re-analyze project** actions.
- **AI providers**: Gemini / OpenAI / Claude / DeepSeek - paste a key in the settings card; keys stay in the browser.

## Capturing a trace

`NativeTrace.ps1` (download from the UI) is capture-only: it records ETW file/registry/process/security/RPC/COM/WMI events and writes `NativeWritablePaths.csv`. It does **not** run enrichments - those run when you upload the CSV.

For HID WPP research use `-HidOnly` (only hidclass/hidusb, small ETL; `-Stop` auto-decodes) or `-IncludeHidWpp` alongside the normal providers. Decode any WPP ETL with `skills/Decode-HidWpp/scripts/Decode-HidWppTrace.ps1 -EtlPath <etl>` (symbol server -> tracepdb -> tracefmt), or upload it in the UI's Read Surfaces tab (`Decode ETL`), which streams each step ("Downloading public symbols…", "Generating TMFs…").

The device-handle audit, HID catalog, credential scan and **subsystem DACL enrichment** (service/task/DCOM/WMI/process SDs) all run **automatically** before the analyzer when a trace is uploaded. The Read Surfaces & Misc tab can re-run any of them on demand (progress bar + results table), and WPP decode is separate device-state context, not part of the lead pipeline.

## Tests

```powershell
.\Test-Analyzer.ps1        # 31 analyzer primitives
.\Test-ReadSurfaces.ps1    # trace-device contract (12)
.\Test-DeviceRead.ps1      # handle-audit classification, enricher fixture, -IncludeHidWpp manifest
.\Test-MiscScans.ps1       # misc-scan registry, dispatcher run, meta record, refusals
.\Test-WppDecode.ps1       # capture -IncludeHidWpp + decode end to end (skips unelevated)
.\Test-UiApi.ps1           # UI API: prompt preview/context, misc scans, static assets (starts a private server)
```
```

Open `http://localhost:3000` and drop in your Procmon `.CSV` exports. (Convert `.PML` binary traces with Procmon's `File → Save As → CSV` first.)

## Recording a Procmon trace correctly

When recording in Procmon:

1. **Filter to file & registry activity.** Apply: `Operation is RegOpenKey / RegSetValue / RegCreateKey / RegQueryValue` AND `Class is File System` (alternative: filter by `Integrity is High` OR `System` to dramatically shrink the trace).
2. **Enable Registry Activity** (toolbar icon).
3. **Enable the optional columns** — Procmon's defaults DO NOT include the columns the analyzer reads:
   - `Options → Columns` → check **Detail**, **Integrity**, **Impersonating**, **Result**, **Operation**, **Process Name**, **Time of Day**, **Path**.
4. Capture, then `File → Save → CSV → All events`.

If you capture at boot time via Procmon's bootlog, expect noise from Paging-I/O attributions during the first seconds — the analyzer will mark and demote them automatically.

## Native ETW alternative

If you want a Procmon-free capture, the bundled `ui/public/NativeTrace.ps1` ships a tiny ETW pipeline that produces a CSV in the same shape:

```powershell
.\NativeTrace.ps1 -Start
# ... run your target workflow ...
.\NativeTrace.ps1 -Stop
```

Then upload the generated `NativeWritablePaths.csv` into the UI (or hand it to the parsing skill).

## Portability

The analyzer makes no assumptions about drive letters, account names, locales, or install paths:

- **Parse on the host that produced the trace.** ACL verdicts are computed live (`Get-Acl` / registry DACL reads) and `\Device\HarddiskVolumeN` is resolved through the *parsing* host's drive map. Parsing on a different machine describes that machine, not the traced one.
- **Unmapped volumes are skipped, never guessed.** `ParseEtwTrace` / `NativeTrace` drop events whose volume is absent from the local drive map and report them at the end, instead of silently remapping them to `C:` (which would attach ACL verdicts to the wrong disk).
- **Locale-safe principals.** `SYSTEM`, `LOCAL SERVICE` and `NETWORK SERVICE` are recognised by SID, by their English names, and by the localised names translated from their well-known SIDs — so a German/French/Japanese trace is not misread as "not privileged".
- **System paths come from the environment.** `%SystemRoot%` / `$env:SystemRoot` replaces hardcoded `C:\Windows`, and default capture/parse outputs go to `$env:TEMP`, not `C:\Temp`.
- **Profile assumptions are heuristic.** `%USERPROFILE%`-style paths are matched by pattern for severity heuristics only; relocated profiles or redirected `ProgramData` can change a verdict, so treat `IsUserOnlyConsumer` / own-profile filters as heuristics rather than facts.
- **Volume mapping at capture time.** If you capture with the ETW path, keep the generated `NativeWritablePaths.csv` with its `\Device\HarddiskVolumeN` mapping intact (the parser rebuilds it from `QueryDosDevice`), or re-capture on the target host.

## AI Provider Settings (UI)

Open the settings card in the top-right and choose a provider, paste its API key, then pick a model. Keys are stored in the browser (`localStorage`), never written to the project. If a key is omitted, the server falls back to the matching environment variable (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`).

| Provider | Endpoint | Notes |
|---|---|---|
| Google Gemini | `generativelanguage.googleapis.com` (SDK) | free tier; 429 back-off built in |
| OpenAI | `api.openai.com/v1` | chat completions, models listed live |
| Anthropic Claude | `api.anthropic.com/v1` | messages API, `max_tokens` 8192 |
| DeepSeek | `api.deepseek.com/v1` | OpenAI-compatible chat completions |

`GET /api/ai/providers` returns the provider/model catalog; `POST /api/models` and `POST /api/analyze-stream` take a `provider` field.
## Agent-Driven Local Workflow (no UI / no LLM key)

Point a terminal agent (Claude Code, Antigravity) at the parsing skill:

> *"Read `skills/Parse-ProcmonWriteables/SKILL.md` and run the pipeline on `C:\Path\To\trace.csv`."*

The agent runs the parser, follows the shell-output instruction to invoke `Analyze-ExecutionLeads`, semantically reviews the cognitive queue, and produces `Execution_Leads_Report.md`. It then picks the matching research prompt for each `EXPLOITABLE`-suspect lead — see § "Research prompts" below.

## Research prompts

Each lead's `ExploitPrimitive` maps to one of six Markdown research prompts at the project root (expanding to sixteen as the ten device classes land). Hand the relevant prompt to a research agent operating against a snapshotted Windows VM; the prompt frames the threat model, the primitives, the false-positive patterns, the PoC requirements, and the per-lead deliverables.

| Prompt | Primitives covered |
|---|---|
| `LPE_Research_Prompt.md` | `SMB_Coercion`, `Oplock_ArbitraryWrite`, `Pipe_Plant_Redirect`, `Pipe_Hijack`, `Registry_Coercion`, `Binary_Plant_*`, `SxS_DotLocal`, `Dependency_Hijack`, `Config_Poison`, `AppExecAlias_Plant`, `PowerShell_Profile`, `Electron_AsarTamper` |
| `UAC_Bypass_Research_Prompt.md` | `COM_Hijack_HKCU`, `Env_Hijack_HKCU` |
| `RCE_LateralMovement_Research_Prompt.md` | `URL_NTLM_Coerce`, `Theme_NTLM_Coerce`, `DesktopIni_Coerce`, `WebShell_Plant`, `LNK_Hijack`, `Cert_Plant` |
| `ProxyExecution_LOLBin_Research_Prompt.md` | `LOLBin_Proxy`, `AutoRun_Persistence` |
| `AdminToSystemKernel_Research_Prompt.md` | `Service_BinaryPath`, `IFEO_Debugger`, `AeDebug`, `ScheduledTask_Plant` |
| `DeviceRead_Research_Prompt.md` | `CredentialFile_Readable`, `RegistrySecret_Readable`, `Hid_InputCapture_SharedTLC`, `Hid_InputCapture_SystemTLC`, `Hid_DeviceStateLeak`, `Hid_CommandChannel_Write`, `ConDrv_InputInjection`, `ConDrv_ConsoleRead`, `ProcessMemory_Read_CrossIL`, `Section_Read_CrossIL`, `DeviceDirectOpen_Bypass` |

### Device & peripheral classes (Phases 9-12, planned)

Every class below gets three things: an **inventory** scan (read-only, empty-safe), **lead primitives**, and its **own dedicated research prompt** - threat model for that class, exact capture requirements (tools/providers), vulnerability classes, analysis questions that turn telemetry into a verdict, false-positive patterns, and what would change the verdict. Until a class prompt ships, its leads route to `DeviceRead_Research_Prompt.md` as the fallback.

| # | Class | Inventory source | Prompt (planned) | Status |
|---|---|---|---|---|
| 1 | Printers / spooler | printers, drivers, ports, spooler policy, WSD/IPP, SNMP | `Printer_Research_Prompt.md` (`printer`) | planned |
| 2 | TPM / smartcard / Hello | TPM version, BitLocker key protectors, minidrivers, credential providers | `TpmSmartcard_Research_Prompt.md` (`tpm_smartcard`) | planned |
| 3 | Storage / removable | volumes, BitLocker/To-Go, autorun, VHD, NVMe | `Storage_Research_Prompt.md` (`storage`) | planned |
| 4 | Cameras / audio | Media Foundation devices, virtual cameras, privacy settings | `CameraAudio_Research_Prompt.md` (`camera_audio`) | planned |
| 5 | Network adapters | NDIS drivers, WiFi Direct, BT PAN, VPN, profiles, bindings | `NetworkAdapter_Research_Prompt.md` (`net_adapter`) | planned |
| 6 | Thunderbolt / PCIe / DMA | controllers, kernel DMA protection, IOMMU, external PCIe | `Dma_Research_Prompt.md` (`dma`) | planned |
| 7 | Display / GPU | adapters, EDID, virtual displays (IDD), HDCP | `Display_Research_Prompt.md` (`display`) | planned |
| 8 | HID extended | gamepads, touchpads, pens, digitizers, vendor usage pages | `HidExtended_Research_Prompt.md` (`hid_extended`) | planned |
| 9 | Firmware / UEFI | Secure Boot db/dbx, capsules, updater services | `Firmware_Research_Prompt.md` (`firmware`) | planned |
| 10 | Virtual devices | RDP/virtual HID, Hyper-V synthetic, virtual cameras/audio | `VirtualDevice_Research_Prompt.md` (`virtual_device`) | planned |

Each class also gets a `DeviceKey` namespace so scans and leads join: `USB:`, `BT:`, `PRN:`, `TPM:`, `PCI:`, `NET:`, `DISPLAY:`, `CAM:`, `FIRMWARE:`, `VIRT:`. Shipped today: `USB:` (HID catalog + handle audit) and `BT:` (wireless inventory). See ROADMAP 8.7-8.10.
In the UI, the **Research Prompts** tab lists, displays, and copies these prompts. Each lead's details modal shows a **Suggested research prompts** list — one radio choice per escalation tag, primary first — and opens whichever prompt the operator selects. The automatic `Research-Lead` pipeline resolves only the primary tag (an `LPE` lead that is also `UAC_Bypass` is researched as LPE), because lower-severity tags are alternative starting points for the same surface, not separate leads.

## Optional final step: `Research-Lead` skill

After the report is produced, the agent-driven workflow can run the optional `skills/Research-Lead/SKILL.md`. It:

- **Asks for explicit confirmation** before doing anything (the skill is hard-gated; nothing happens without `-Confirmed` and a snapshot reference).
- **Stages `Execution_Lead_N\` workspaces** under the project root, each with a `manifest.json` carrying the lead record, the matched research prompt, the snapshot ID, and the GUI-driver choice. A research subagent then reads the prompt verbatim and produces the per-lead deliverables (`VERDICT_*.txt`, `Setup/Reproduce/Restore_LeadN.ps1`, `Evidence_LeadN.txt`, proof artefact).

> **WARNING — destructive workflow.** The research prompts plant junctions / OM symlinks / REG_LINKs / oplocks, attach debuggers, can disable AV, and (for the kernel prompt) load test-signed drivers that may BSOD. **Do not run on a production host.** The trace can be captured on any machine, but **parse it on that same host** (see [Portability](#portability)); the research must run on a **snapshotted Windows VM** with a known-good revert point — ideally not the same host the trace originated from. If it must be the same host, that host MUST itself be a snapshotted VM you control.

### GUI-driver MCPs (optional but recommended for secure-desktop work)

Several research tasks need to drive the **secure desktop** (UAC consent.exe, Winlogon, lock screen) — surfaces invisible to in-guest user-session automation.

| Option | Reaches secure desktop? | Notes |
|---|---|---|
| [`SystemAccessMCP`](https://github.com/Argentix03/SystemAccessMCP) | **Yes** — `HostHyperV` profile drives the guest VM through VMConnect from the host | Recommended. Two profiles (`GuestDesktop` / `HostHyperV`) are already referenced by name in `LPE_Research_Prompt.md`. Three transports (stdio, HTTP, MCP-over-HTTP). |
| [Windows-MCP](https://github.com/CursorTouch/Windows-MCP) | No — user session only | Strong fallback for in-guest work. Exposes the UI Automation tree (more reliable than blind screenshot+vision). |
| Claude Code Desktop **Computer Use** (built-in 2026, Pro/Max) | No — user session only | Lowest friction; toggle in **Settings → General → Desktop app → Computer use**. |

If no GUI-driver is available, the agent falls back to manual user steps for any secure-desktop interaction and notes those steps as `# MANUAL: …` in the lead's `Reproduce_LeadN.ps1`.

## Output JSON shapes (for agentic consumers)

`writable_paths.json` includes per-path: `Path`, `CanonicalPath`, `RelatedProcesses`, `Operations`, `EventCount`, `Operation` (best-event), `Result`, `Detail`, `Integrity`, `HighestIntegrity`, `Impersonating`, `BestProcess`, `DesiredAccess`, `SqosLevel`, `IsPagingIO`, `OpenReparsePoint`, `OpenLink`, `IsKernelAttribution`, `AnyWrite`, `AnyRead`, `AnyPrivWrite`, `AnyPrivRead`, `AnyImpersonating`, `AnyOpenReparsePoint`, `AllOpenReparsePoint`, `AnyOpenLink`, `AllOpenLink`, `AnyPagingIO`, `IsUserOnlyConsumer`, plus the perspective fields `WritableByLowPriv` / `WritableByMediumILAdmin` / `WritableByHighILAdmin` / `WritableFrom` / `IntegrityLabel` / `AclSource`, and the conditional-ACE fields `HasConditionalACE` / `ConditionalACEPrincipals` / `ConditionalACESddl` (set on paths whose DACL contains an `ACCESS_ALLOWED_CALLBACK_ACE` — Microsoft-restricted by SKU / capability / AppID; conditional-only grants are demoted from the `Writable*` flags so the analyst sees them as environment-dependent leads rather than unconditional FPs).

`high_confidence_leads.json` includes per-lead: `Severity`, `Type`, `ExploitPrimitive`, `EscalationCategory` (primary tag, back-compat), `EscalationCategories` (ordered tag set, primary first — e.g. `["LPE","UAC_Bypass","Admin_To_System"]`), `ResearchPromptId` (primary prompt, back-compat), `ResearchPromptIds` (one per tag), `WritableFrom`, `IntegrityLabel`, `WritableByLowPriv` / `WritableByMediumILAdmin` / `WritableByHighILAdmin`, `Path`, `Processes`, `Operations`, `DetailedReason`, `EffectivePrincipal`, `OperationDirection`, `SqosLevel`, `OpenReparsePoint`, `OpenLink`, `AnyPrivRead`, `AnyPrivWrite`, `AnyImpersonating`, plus the original `Detail`/`Integrity`/`Impersonating`/`TraceFile`/`Timestamp`/`Result`. Leads whose highest boundary is `UAC_Bypass` also carry `SeverityCappedFrom` and `SeverityCapReason: "UAC_Bypass_only"`; the cap is Medium because the attacker already holds a local admin account.

`cognitive_review_queue.json` items have a `Hint` field (free-form text describing what the agent should look for) plus the same telemetry context. `FilterReason` is set when the analyzer demoted a finding (`PagingIO_or_KernelAttribution`, `OpenReparsePoint_AlwaysSet`, `OpenLink_AlwaysSet`, `BenignReaderOnly`, `Same_Level`, `PrivilegedActor_NoRuleMatched`, `PersistenceBinary_NoPrivilegedConsumer`). The last two are the rev-3.2 catch-all branches that preserve (1) privileged-actor FS reads / writes that did not match any primitive rule (typical Admin_To_System / UAC_Bypass / supply-chain candidates), and (2) persistence-class binary/script files with no privileged consumer observed in the trace window (latent LPE, persistence vectors, supply-chain plants) — both perspective-tagged via `WritableFrom`.

`AclSource` on each `writable_paths.json` entry tells you how the writability verdict was derived: filesystem variants are `exact-file` / `exact-directory` / `ancestor` (with `-denied` / `-null` suffixes when DACL read failed); registry variants (new in rev 3.2 — registry now does a real DACL parse, no longer a coarse heuristic) are `registry-exact` / `registry-ancestor` / `registry-hive-root` / `registry-denied` / `registry-bad-path`. Treat the `-denied` and `-null` suffixes as "the writability flags are best-effort fallback heuristics rather than DACL-derived truth."
