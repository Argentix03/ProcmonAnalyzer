---
title: "Fishing for Leads: Vibe-Coding an Agentic Windows Research Pipeline"
date: 2026-12-13
authors: ["Hoshea Yarden"]
description: "An experiment in vibe-coding an agentic research platform that turns Procmon and ETW traces into ranked, exploitability-aware Windows vulnerability leads."
tags: ["Tool", "Windows", "Security Research", "Procmon", "ETW", "AI"]
---

# Fishing for Leads: Vibe-Coding an Agentic Windows Research Pipeline

An experiment in vibe-coding an agentic research platform that turns Procmon and ETW traces into ranked, exploitability focused Windows vulnerability leads.

**Hoshea Yarden (Argentix03)** | December 13, 2026 | ~15 min read

<sub>**Tags:** `Tool` | `Windows` | `Security Research` | `Procmon` | `ETW` | `AI`</sub>

## TL;DR

- I wanted to see what I could build by **vibe coding** during the current AI-for-security-research hype, so I wrote a small agentic auto-research platform for Windows traces: **TraceAnalyzeResearch**.
- It takes Procmon or ETW captures, finds **objects a low-privileged user can influence that privileged processes consume**, classifies them across **80+ exploitation primitives**, and produces triageable leads with research prompts an agent can execute against.
- One short device-restart Procmon bootlog plus **5 minutes** of the bundled ETW scripts produced **88 high-confidence leads**, and from those I have so far **confirmed 3 vulnerabilities** with working PoCs on a clean machine - each one verified by me with my own eyes, plus my own investigation until I personally understood the bug and the exploit the agent produced:
  - **TOCTOU race condition in the ASUS update service** (I have an ASUS monitor and motherboard): a timed replacement, in a staging download directory, of specific DLLs - after the signature and hash verifications - which are then copied over to a privileged installation directory.
  - **Arbitrary kernel read/write via weak signature verification** for service communication with ASUS processes: an IPC request to the service that exposes sensitive driver IOCTLs, including kernel memory read and write.
  - **System-wide keystroke data leak via a weakly enforced HID device** that mirrors the keystate of my very specific Corsair keyboard - a system-wide keylogger from a low-privileged user, including UAC/Winlogon secure desktop. I tried the other Corsair keyboards I have too, and that one was very specific to my model.

  **60+ leads** from that ~5 minute run are still open.
- The takeaway: Reversing software and finding low-hanging fruits is not the hard part anymore. Finding **good** leads, **triaging** them and **fighting false positives** is. The tool aims to help with automating that.

---

## Two ways to run it

The same pipeline has two front ends, and they are not equal.

| | Agentic CLI pipeline | Web UI |
|---|---|---|
| Best for | deep, per-lead research | exploration and triage by a human |
| Context available | the full original trace, the lead, the host context, and **access to the machine** (the research subagent can run commands, inspect the host, and reproduce) | the lead record, the uploaded traces, and the enrichments |
| Effort | one command per lead, or a batch; no clicking | click-through triage, filters, modals |
| Cost | can run on a subscription-based coding agent (Claude Code and friends), not just per-token API keys | per-call API keys for the AI panels |
| Output | `VERDICT`, repro/restore scripts, evidence | human understanding, with optional AI assist |

The agentic CLI path is the stronger one, and it is the path that produced the confirmed findings: the cognitive-review component has far more to work with - the full trace the lead was parsed from, the host context, and the machine itself - it needs fewer clicks, and it can ride a subscription instead of paying per token.  The agentic cli path is the recommended stronger option and if its lacking anything UI has than it shall be added.

The UI exists for the opposite reason: to make the lead pile explorable by a human, to see the evidence behind each lead, compare leads against each other, and decide what is worth researching next. That is why the rest of this post walks through the UI: it is the easiest way to showcase the system.

---

## Introduction

Like everyone else this year, I spent a lot of time watching agents write code. For small codebases, or anything that is mostly about code semantics, they are honestly fine - a script, a parser, a UI, and half the time the result is better than what I would have written by hand.

My mistrust was never about the code. It was about the assumptions *around* the code - and security research is nothing but assumptions around the code. No matter how carefully I prompted, unless I kept pushing assumptions that are contrary to the common reliable/best-practice in context or arguing with the agent every single step/turn (I literally kept re-injecting James Forshaw's write-ups so they stayed heavy in the model's attention), the agent would often drift to the lazy path: writing a plausible story about why the target is probably safe, or reward-hacking its way into a security finding that does not survive the test of reality. The alternative I had been using is the other extreme: hyper-refined task prompts, a narrow set of highly detailed checks, and orchestration with small subagents around them, each doing one thing well.

This time I wanted to try something different. If the security checks - and the assumptions behind them - can be written down, and I have a genuinely good coding agent to do the heavy work, why not bake those rules into a static analysis component? One that produces leads at the confidence level my own knowledge naively allows (with the hope friends and the general community can always improve it), and produces leads, each with enough detailed context for a later agent to research it properly.

This is basically the story of how it came to be.

So I picked the direction i had at the time: a friend who discovered a 0-day that we thought Microsoft should've/could've automatically find on live preview as soon as it happened - a high privileged software loading a dll from a low user accesible directory without any security checks. We discussed and agreed that it was one of **many** types of issues that could be easily flagged and found by even simple tools using common data sources we both have plenty of lying around : **Procmon traces**. We also have years of them lying around. They contain so much about how a system actually behaves, and many dont look at them as is system-wide without targeting a specific object or operation because they are huge, noisy, and boring.

The result is **TraceAnalyzeResearch**: an agentic pipeline that starts from a trace, produces a ranked set of leads that look like real vulnerabilities, each with the evidence that produced it, and ends with either a detailed prompt for an agent to research further or an automatic research producing a final POC and report.

This is a different angle of research, not a different kind of scanner. The usual approaches either take a target and try to cover every known weakness in it, or take one weakness and hunt its variants across many products. This one starts from the machine, and it is not trying to replace either of them.

It started out with a simple focus: find out which paths a low-privileged user can write to, which privileged processes consume those paths, and what that combination lets them do.

Everything else - the object types, the type of access, the primitives, the enrichment, the UI, the research loop - grew out of that one focus. Including:

<details>
<summary><strong>The primitives it looks for</strong> (click to expand)</summary>

- **Binaries and DLLs**
  - `Binary_Plant_HighPriv` - a high-IL process executes a binary from a directory writable by a lower-IL principal (plant and execute, no impersonation check on the consumer).
  - `Dependency_Hijack` - a high-IL image imports a DLL by name, and the loader resolves it from the application directory, CWD, or a DLL-search path writable by a lower-IL principal.
  - `Signature_TOCTOU_Bypass` - the file is Authenticode-verified and then re-resolved by path, so a symlink, junction/mount point, object-manager symlink (for example under `\RPC Control\`), or a `DefineDosDevice` DOS-device mapping swaps the signed image before the load (check-then-use on the signature).
  - `SxS_DotLocal` - a missing side-by-side assembly falls back to a `.local` redirection directory an attacker can create next to a high-IL image.
  - `Electron_AsarTamper` - a high-IL Electron app loads `app.asar`/`resources` from a user-writable install path, replacing the app code before V8 executes it.
  - `AppExecAlias_Plant` - an App Execution Alias (`WindowsApps\*.exe`) resolves through a reparse point or user-writable path the attacker can shadow.
  - `Service_BinaryPath` - a service `ImagePath` or `FailureCommand` resolves to a path writable by a lower-IL principal (unquoted path, writable directory, or junction redirection).
- **COM and registry**
  - `COM_HKLM_Hijack` - a high-IL consumer activates a CLSID whose `LocalServer32`/`InprocServer32` path is writable by a lower-IL principal (planted server or DLL substitution).
  - `COM_Hijack_HKCU` - a high-IL process resolves COM through HKCU (or a merged HKCR view backed by HKCU), letting a lower-IL user shadow the registration.
  - `Env_Hijack_HKCU` - a user-writable HKCU environment value (`windir`/`SystemRoot`/`Path`/`PSModulePath`) is consumed by an auto-elevating high-IL process (SilentCleanup-style) -> UAC bypass.
  - `Registry_Data_Path_Reference` - a high-IL process reads a path or command from a registry value writable by a lower-IL principal (config poisoning, unquoted command).
  - `Config_Poison` - a high-IL process parses an XML/INI/JSON config from a user-writable directory that selects a binary, plugin, or script path.
  - `IFEO_Debugger` - `Image File Execution Options\<image>\Debugger` points at a path writable by a lower-IL principal, so the debugger runs in place of the image.
  - `Registry_BufferOverflow_TOCTOU` - a registry value is read twice (size, then contents) and can change in between, so the consumer acts on attacker-controlled data.
- **Races and reparse points**
  - `CheckThenUse_Reparse_TOCTOU` - a high-IL process checks a path (existence, ACL, signature) and then re-opens it by name without `FILE_FLAG_OPEN_REPARSE_POINT`; a symlink (`CreateSymbolicLink`), directory junction/mount point (`IO_REPARSE_TAG_MOUNT_POINT`), object-manager symlink under `\RPC Control\`, or a `DefineDosDevice` mapping planted in the window redirects the second access into an attacker directory or a UNC path.
  - `File_DeleteChild_Recreate` - a high-IL process deletes a child object and recreates it by name in a directory where a lower-IL principal can pre-create it as a symlink or junction pointing elsewhere (delete/recreate race).
  - `Parent_Directory_Reparse_Bypass` - the parent directory is replaced with a junction/mount point or an object-manager symlink, so the high-IL create follows it into an attacker-controlled directory or a UNC path (`\\attacker\share`, WebDAV `\\attacker@80\DavWWWRoot`), bypassing the child ACL check.
  - `Oplock_ArbitraryWrite` - an oplock or lease on the target forces the high-IL process to re-open the file, giving the attacker a deterministic write window.
- **IPC**
  - `Pipe_Hijack` - a high-IL client connects to a named pipe whose name a lower-IL principal can pre-create (squatting), receiving the privileged connection and any payload.
  - `Pipe_Client_IPC_Sink` - a high-IL server accepts a path, command, or ID over a pipe and acts on it without validating the peer's token or integrity.
  - `Pipe_Client_Read` - a high-IL process reads from a named pipe whose server a lower-IL principal controls, so attacker-chosen bytes are consumed at high IL.
  - `Pipe_Instance_Squat` - the attacker wins the pipe instance/name race before the legitimate server creates it, so the privileged client talks to the attacker's instance.
  - `RPC_Unauthenticated_PathSink` - an RPC interface or method reachable without impersonation takes a UNC path or command the attacker controls.
  - `WMI_LocalSystemHost_Sink` - a WMI provider hosted in a SYSTEM process accepts a path or command from a lower-IL caller.
  - `DCOM_Privileged_Activation` - a DCOM class running as SYSTEM/LocalService is activatable by a lower-IL user (weak AppID launch or activation ACL).
  - `UIPI_HighIL_MessageSink` - a high-IL window or message-only window processes messages from a lower-IL sender, letting the attacker drive privileged behavior.
- **Coercion**
  - `SMB_Coercion` - a high-IL process is coerced into an SMB authentication to an attacker-controlled UNC path (`\\attacker\share`), including WebDAV (`\\attacker@80\DavWWWRoot`) as the relay target.
  - `URL_NTLM_Coerce` - a high-IL process resolves an attacker URL through a shell/COM handler, or a `.url`/`.scf` pointing at a UNC path instead of a URL, and leaks NTLM; a WebDAV endpoint (`\\host@80\DavWWWRoot`) is the usual listener.
  - `DesktopIni_Coerce` - a `desktop.ini` in an attacker-controlled folder points `IconResource`/`.ShellClassInfo` at a UNC path (`\\attacker\share\icon.ico`, or WebDAV), coercing Explorer into an outbound authentication.
  - `Theme_NTLM_Coerce` - a `.theme` or `.msstyles` file references a UNC path, coercing an authentication from the theme service.
- **Devices and HID**
  - `Device_Handle_Read` - a lower-IL process can open a device handle (weak DACL) that exposes privileged state or input.
  - `Hid_Device_Handle_Read` - a process holds a read handle to a catalogued key-state mirror at audit time (`device_handles.json`); High when the holder is non-privileged.
  - `Device_Read_Observed` - a lower-IL process opened a device and read from it in the trace (`device_access.json`), without a privileged consumer.
  - `Hid_DeviceStateLeak` - a HID collection exposes per-key keystate to a user-readable interface (shared memory, IOCTL, or report descriptor).
  - `Hid_InputCapture_SystemTLC` - a HID top-level collection is opened system-wide, so input from all sessions is mirrored to a lower-IL reader.
  - `Hid_InputCapture_SharedTLC` - a shared TLC (multi-session device) exposes another session's input.
  - `Hid_CommandChannel_Write` - the HID command/report channel is writable by a lower-IL process, allowing input injection or device reconfiguration.
  - `Kernel_Device_IOCTL_Surface` - a driver IOCTL is reachable through a device with a permissive DACL and insufficient caller validation (PID, signature, or impersonation trust).
  - `ConDrv_ConsoleRead` - a `\Device\ConDrv` read exposes another console or session input buffer.
  - `ConDrv_InputInjection` - a `\Device\ConDrv` write injects input into a privileged console (UAC/winlogon).
- **Secrets and disclosure**
  - `RegistrySecret_Readable` - a secret (password, token, key) sits in a registry key with a permissive DACL.
  - `ApplicationConfig_Secret` - a config file readable by a lower-IL principal contains a credential or key.
  - `ProcessMemory_Read_CrossIL` - a lower-IL process can open a higher-IL process with `PROCESS_VM_READ` (weak DACL or missing PPL).
  - `Section_Read_CrossIL` - a shared section (file mapping or section object) is mappable read across integrity levels.
  - `SharedSection_MemoryTamper` - a named section under `\BaseNamedObjects\` (or `\Sessions\<n>\BaseNamedObjects\`) is writable by a lower-IL principal and consumed by a higher-IL process.
  - `CredentialFile_Readable` - a credential store (SAM hive, LSA secrets, DPAPI blob) is readable by a lower-IL principal through the file ACL.
- **Execution and persistence**
  - `ScheduledTask_Plant` - a task definition (XML) or action binary is writable by a lower-IL principal, so the task executes attacker content.
  - `ScheduledTask_OnDemand_Run` - a task runnable on demand by a lower-IL user executes a path the user controls.
  - `Service_OnDemand_Trigger_Chain` - a privileged service can be started on demand by a lower-IL principal (service trigger / SCM rights), so its start path or trigger chain is reachable.
  - `LOLBin_Proxy` - a signed LOLBin (installer or utility) loads or executes an attacker-controlled file via command-line or path redirection.
  - `WebShell_Plant` - a web root writable by a lower-IL principal allows dropping a shell.
  - `AutoRun_Persistence` - an autorun or persistence key points at a user-writable path or reparse target.
  - `PowerShell_Profile` - a privileged PowerShell host loads a profile from a user-writable path (profile hijack).
  - `LNK_Hijack` - a privileged process resolves a `.lnk` whose target or working directory is user-writable.
- **ACL and handle abuse**
  - `Arbitrary_DACL_Overwrite` - a high-IL process applies an attacker-supplied security descriptor to an object, granting the attacker full control.
  - `ACL_WriteDac_WriteOwner` - a lower-IL principal holds `WRITE_DAC`/`WRITE_OWNER` on an object a high-IL process trusts.
  - `BackupSemantics_DACL_Bypass` - a high-IL process opens with `FILE_FLAG_BACKUP_SEMANTICS`/`SeBackupPrivilege`, bypassing the DACL on the target.
  - `Leaked_Privileged_Handle` - a high-IL process duplicates or leaks a handle into a lower-IL process (inheritance, `DuplicateHandle`).
  - `Arbitrary_Delete_ConfigMsi_LPE` - a high-IL process deletes an attacker-named config or MSI file, letting the attacker re-create it with different content.
  - `Arbitrary_Move_FileRename` - a high-IL process moves or renames an attacker-controlled file, redirecting the target path.
- **USB device layer**
  - `Usb_Vendor_Channel_Traffic` - vendor-type control requests, or bulk/interrupt traffic on a vendor-only interface (usage page >= 0xFF00 / class 0xFF, no generic-desktop collection).
  - `Usb_Descriptor_Mismatch` - a HID/input usage claim (or HID class 0x03) paired with a bulk endpoint, or a HID collection on a non-HID binding.
  - `Usb_Device_Input_Uncorrelated` - captured interrupt-IN payload on a vendor-only key-state mirror (`MirrorSignature=true`, no generic-desktop collection); payload-gated.
  - `Usb_Payload_Information_Disclosure` - clear-text credential/token/payment/PII markers in captured payload; categories and counts only, raw values stay in `usb_events.json`.
  - `Usb_Redirected_Device` - a TerminalServices USB redirection event (client/server device redirection path).
  - `Usb_Stack_Driver_Outdated` - the traced device uses a non-Microsoft driver or one older than the host OS (inventory context, not an exploit).
- **Sandbox and trust**
  - `AppContainer_Sandbox_Escape` - a resource controllable from an AppContainer / Low-IL sandbox is consumed by a Medium/High/System process.
  - `Cert_Plant` - a certificate (`.cer`/`.pfx` or AuthRoot store) can be planted where a privileged component trusts it.
</details>

This post is about the platform, what it can find, how to use it, and where it is still weak. I am deliberately not covering details of specific vulnerabilities it found; those are in vendor hands and may or may not get their own write-ups in the future.

---

## The hypothesis

Many times a local privilege escalation (or any type of security boundary cross) on Windows is not necessarily a classic software bug such as memory-corruption. It is a **trust mistake about an object**:

- a service writes to a directory a normal user can plant in;
- a privileged process loads a DLL from a path a user controls;
- a SYSTEM task opens a file you can replace between the check and the use;
- a driver accepts a PID, a handle, or a signature as proof of identity when it should not.

The common shape is:

```
low-privileged user sufficiently controls object X
        +
privileged process insecurely consumes object X
        =
potential boundary crossing
```

That is a *data* question, and traces are good at answering data questions. Procmon records, for many object operation, the **process**, its **integrity level**, whether it was **impersonating**, the **operation**, the **result**, the **path**, etc. ETW and WPP can add similar data for RPC, COM, WMI, and HID telemetry.

If you join that with the live **ACLs** of the paths involved, you can answer the three questions that matter:

1. **What kind of access does a low-privileged user have on this object?** (The analysis engine will also attempt certain types of access live to check against kernel level protections, as well as parse ACLs.)
2. **Does a privileged process actually consume it and how?** (Integrity Level, Impersonation, Follow Reparse, and other security sensitive flags - with evidence of a real operation from the trace)
3. **What primitive does that map to?** (plant, hijack, TOCTOU, coercion, IPC, device, sensitive data read...)

Everything in the platform is in service of those three questions.

---

## A different axis: the machine, not the target

Most Windows vulnerability research is target-first. You pick a product and go deep: here is product X, let me enumerate every angle on it. Every service, every IPC endpoint, every file it touches - until the attack surface is covered.  
The other common approach is class-first: find a specialized niche/novel bug variant in one component, then hunt the same pattern across every other product.

Both start from the software. This tool deliberately starts from the machine.

It does not ask "is product X vulnerable". It asks "**on this machine, at this point in time, which of the things that are actually running can a standard user influence, and what does that let them do?**" **The output is not a coverage report for a product; it is a focused coverage on a snapshot of the trust relationships that exist on one host right now** - which service reads which attacker-writable directory, which driver trusts which PID, which keyboard exposes which state.

That framing has consequences worth stating up front:

- **The result is host-specific.** A lead describes this machine, with these versions, these ACLs, this configuration. The same product on another host can be clean - or worse - because the weakness is in the configuration, not in the product in the abstract.
- **It is time-bound.** A trace is a point-in-time observation. A service that only touches a path during an update, or only after a reboot, may simply not appear in a five-minute capture. Absence of a lead is not proof of safety.
- **It complements target-first research rather than replacing it.** The machine-first pass tells you where this host's own trust boundaries are weak; target-first work tells you how deep the weakness goes. The confirmed findings in this post sit at the intersection of the two.

---

## What the platform does

At a high level, TraceAnalyzeResearch is a pipeline:

```
  capture             parse                    enrich                 analyze             triage            research
+---------+      +--------------+      +--------------------+      +------------+      +----------+      +-----------+
| Procmon |      | best-event   |      | device handles     |      | 80+        |      | category |      | per-lead  |
| WPP     |----->| scoring      |----->| HID                |----->| primitives |----->| filters  |----->| workspace |
| ETW     |      | ACL          |      | object sensitivity |      | severity   |      | prompt   |      | agent     |
| traces  |      | perspectives |      | credentials        |      | escalation |      | modal    |      | verdict   |
+---------+      +--------------+      +--------------------+      +------------+      +----------+      +-----------+
```

Each stage is a PowerShell skill (a `SKILL.md` plus scripts) so the whole thing runs from an agent as well as from the UI.

### 1. Capture

Two supported paths:

- **Procmon**: filter to file and registry activity, enable the optional columns the analyzer reads (`Detail`, `Integrity`, `Impersonating`, `Result`, `Operation`, `Process Name`, `Time of Day`, `Path`), then save as CSV. A bootlog works and is where the most interesting service behavior lives.
- **Native ETW**: a bundled `NativeTrace.ps1` records file, registry, process, security, RPC, COM, and WMI events and emits a CSV in the same shape, with no Procmon dependency. It also has a HID-only mode for device research (`-HidOnly`) and a WPP decode path for HID class/miniport traces.
- **USB device layer**: `-IncludeUsb` records URB headers and vendor requests (no payload); `-IncludeUsb -IncludeUsbPayload` adds payload (capped at 4 KB per event), and `-ExcludeClasses` withholds classes. `-Stop` decodes to `<etl>.usb.decoded.txt` and `usb_events.json` via `Parse-UsbTrace`.
- **Bluetooth / WLAN**: `-IncludeWireless` adds the eight wireless providers, or `-WirelessOnly` for a small ETL; `-Stop` decodes to `<etl>.wireless.decoded.txt` and `wireless_events.json` via `Parse-WirelessTrace`.

The capture layer is intentionally boring. Everything interesting happens after it.

<details>
<summary><strong>Technical details: the ETW capture</strong></summary>

**Names and defaults.**

| Thing | Value |
|---|---|
| ETW session | `NativeRedTeamTrace` |
| ETL | `<script dir>\RawTrace.etl` (UI script) / `%TEMP%\RawTrace.etl` (skill script) |
| provider manifest | `etw_providers.txt` next to the ETL - one line per provider: `<GUID> <flags> <level>` |
| raw decode | `RawTrace.raw.csv` next to the ETL |
| process snapshot | `ActiveProcessesSnapshot.json` next to the ETL - PID, image path and token integrity, written on `-Stop` |
| normalized CSV | `NativeWritablePaths.csv` (UI script) / the `-OutputPath` of `ParseEtwTrace.ps1` |
| parser feed | `writable_paths.json` next to the CSV |
| USB / wireless decode | `usb_events.json` / `wireless_events.json` next to the ETL, plus `<etl>.usb.decoded.txt` / `<etl>.wireless.decoded.txt` |

**Commands.** The UI script wraps these; this is what actually runs:

```powershell
# resolve each provider name to a GUID (missing providers are skipped and reported)
logman.exe query providers "Microsoft-Windows-Kernel-File"

# start and stop the session
logman.exe create trace NativeRedTeamTrace -pf "C:\cap\etw_providers.txt" -o "C:\cap\RawTrace.etl" -ets
logman.exe stop NativeRedTeamTrace -ets

# decompile the ETL to CSV
tracerpt.exe "C:\cap\RawTrace.etl" -o "C:\cap\RawTrace.raw.csv" -of CSV -y
```

```powershell
# end to end with the UI-downloaded script
.\NativeTrace.ps1 -Start -EtlPath "C:\cap\RawTrace.etl" -OutputPath "C:\cap\NativeWritablePaths.csv"
.\NativeTrace.ps1 -Stop  -EtlPath "C:\cap\RawTrace.etl" -OutputPath "C:\cap\NativeWritablePaths.csv"

# or the skill pair
.\CaptureNativeTrace.ps1 -Start -OutputPath "C:\cap\RawTrace.etl"
.\CaptureNativeTrace.ps1 -Stop  -OutputPath "C:\cap\RawTrace.etl"
.\ParseEtwTrace.ps1 -EtlPath "C:\cap\RawTrace.etl" -OutputPath "C:\cap\NativeWritablePaths.csv"

# USB / wireless layers
.\CaptureNativeTrace.ps1 -Start -OutputPath "C:\cap\usb.etl" -IncludeUsb -IncludeUsbPayload
.\CaptureNativeTrace.ps1 -Start -OutputPath "C:\cap\wlan.etl" -IncludeWireless
```

**Procmon instead.** The live capture and the PML-to-CSV conversion are two command lines:

```bat
Procmon64.exe /AcceptEula /Quiet /Minimized /BackingFile C:\cap\trace.pml
Procmon64.exe /Terminate
Procmon64.exe /AcceptEula /Quiet /OpenLog "C:\cap\trace.pml" /SaveAs "C:\cap\trace.csv"
```

Boot logging is toggled in the UI (Options -> Enable Boot Logging), then the boot log is saved after the reboot and converted with the same `/OpenLog` / `/SaveAs` pair. The CSV goes straight into the parser:

```powershell
.\ParseProcmonTraceTestWritablePaths.ps1 -CsvPath "C:\cap\trace.csv" -OutputPath "C:\cap\writable_paths.json"
```

**Providers.** All eight are enabled at the full keyword/level mask:

| Provider | Events we want | What the pipeline takes | How it is used later |
|---|---|---|---|
| `Microsoft-Windows-Kernel-File` | CreateFile, ReadFile, WriteFile, SetDispositionInformationFile, SetRenameInformationFile, QueryDirectory, image load | path, operation direction, result (`NAME NOT FOUND`, `PATH NOT FOUND`, `ACCESS DENIED`), PID/TID | the path rows: plant, hijack, TOCTOU, read-side. E.g. a SYSTEM `CreateFile` (Read) on `...\Vendor\plugin.dll` returning `NAME NOT FOUND` is the `Binary_Plant_HighPriv` candidate for the next run. |
| `Microsoft-Windows-Kernel-Registry` | RegOpenKey, RegQueryValue, RegSetValue, RegCreateKey, RegDeleteKey/Value | full key path, result, PID/TID | registry-driven leads: service `ImagePath`, IFEO, CLSID `InprocServer32`, Run keys. E.g. `RegQueryValue` on `HKLM\...\Services\vgc\ImagePath` -> `Service_BinaryPath`. |
| `Microsoft-Windows-Kernel-Process` | process start/stop, image load | PID/PPID, image path | the PID -> process map the normalizer joins `Process Name` on (and the fallback when the snapshot is missing); image loads tie a binary to the process that loaded it. |
| `Microsoft-Windows-Kernel-Object` | object manager handle/object events | object namespace paths (`\BaseNamedObjects\...`, `\Sessions\<n>\BaseNamedObjects\...`) | section/mutex/symlink rows -> cross-IL section and handle-based leads (`Section_Read_CrossIL`, handle leaks). |
| `Microsoft-Windows-Security-Auditing` | token/handle audit | audit records in the ETL | captured for the audit record, not turned into path rows today (there is no file path to normalize). |
| `Microsoft-Windows-RPC` | RPC client/server call start/stop | interface UUID + opnum per call, keyed by PID/TID | the normalizer attaches `RPC_Context: Interface=... OpNum=...` to the thread's I/O rows between call start and stop -> `RPC_Unauthenticated_PathSink` context. |
| `Microsoft-Windows-COMRuntime` | COM activation | CLSID / activation, per thread | `COM_Context` on the same rows -> COM hijack context (`COM_HKLM_Hijack`, `COM_Hijack_HKCU`). |
| `Microsoft-Windows-WMI-Activity` | WMI provider activity | namespace + provider (and PID attribution for `wmiprvse.exe`) | `WMI_Context` -> `WMILocalSystemHost_Sink` context. |

**USB and wireless providers (opt-in).** `-IncludeUsb` adds the USB stack providers (USB-USBXHCI, -UCX, -USBHUB3, -MAUSBHOST, -USBPORT, -USBHUB, -CCID, -USBVideo, TerminalServices-ClientUSBDevices, TerminalServices-ServerUSBDevices, USB Storage Driver Tracing Provider); header/transfer keywords by default, `FullDataBusTrace` when `-IncludeUsbPayload` is set. `-IncludeWireless` / `-WirelessOnly` add eight Bluetooth/WLAN providers (BTHPORT, BTHUSB, Bluetooth-Policy, BthLEPrepairing, WLAN-AutoConfig, WLAN-Driver, NWiFi, WlanConn). Both layers are device-level evidence (no client PID); on stop they decode into `usb_events.json` / `wireless_events.json` via `Parse-UsbTrace` / `Parse-WirelessTrace`. Payload is capped at 4 KB per event and `-ExcludeClasses` withholds device classes.

The two HID providers (`hidclass.sys`, `hidusb.sys`) are WPP, not manifest providers; the next block covers them.

</details>

<details>
<summary><strong>Technical details: ETW vs WPP, and the HID trace decode</strong></summary>

**ETW vs WPP in brief.** ETW is Windows' built-in event tracing. A manifest-based provider describes its events in a schema - provider GUID, event ID, level, typed fields - so a consumer can print every field by name. WPP (Windows software trace preprocessor) is the older, compile-time facility many kernel drivers still use: the driver is instrumented with tracing macros and emits compact binary messages whose format is described not by a manifest but by the driver's **PDB symbols**. The ETW machinery carries those bytes fine, but a normal consumer has nothing to decode them against, which is why `tracerpt` prints `Unknown` for WPP events.

**TMF.** A Trace Message Format file is the missing description: generated from the driver's PDB, it holds the message strings and field types for each WPP trace point. `tracefmt` reads the ETL against a directory of TMFs and prints the events in readable form.

**The decode chain.**

1. Read the CodeView (`RSDS`) record from the driver image - GUID, age, PDB name.
2. Download the matching PDB from the Microsoft symbol server (cached under `wpp_decode\symbols\`).
3. `tracepdb -f <pdb> -p <tmfdir>` generates the TMFs.
4. `tracefmt <etl> -o <txt> -p <tmfdir>` decodes the ETL. The ETL is a positional argument; `-i` means "resolve images" and is a common wrong turn.
5. Count decoded vs. `Unknown(...)` lines - a remainder usually means a missing TMF for that driver build.

**Why HID needs it.** `hidclass.sys` and `hidusb.sys` are WPP providers. `-HidOnly` records just those two (small ETL); `-IncludeHidWpp` adds them to the normal trace; `-NoDecode` (skill script) suppresses the automatic decode on `-Stop`. What the events give you, per HID class/miniport operation: the collection's **FDO** - the Functional Device Object, i.e. the device object the function driver creates on top of the bus driver's Physical Device Object; for HID that is the `\Device\HID#VID_...&COLxx` collection - with its identity (`InstancePath`, `Service`, `UpperFilters`/`LowerFilters`, `UsagePage`/`Usage`), plus `OpenCount`, `NumPendingReads`, `NumReadReports`, `LastReadReportTime`/`Status`.

These are state snapshots (rundown), not per-open attribution. "Who opened this device" comes from the point-in-time handle audit, or the optional `ProcmonSecDrv` device-access bridge.

</details>

### 2. Parse - and the part many gets wrong

The parser (`Parse-ProcmonWriteables`) is where many naive tools miss out, because it is easy to answer the wrong question. "Is this path writable?" is ambiguous. Writability (or more accurately accessibility) depends on **who** and **what** it's asking:

- **LowPriv** - a standard user token (medium integrity, UAC-filtered). A path writable from here can cross a real security boundary.
- **MediumILAdmin** - an administrator running with the default filtered token (medium integrity). Writable from here means the attacker already needs local admin, so the lead is a UAC bypass at best.
- **HighILAdmin** - an elevated administrator token (high integrity). Writable from here means the attacker already holds admin-to-kernel reach, so the lead is an Admin -> SYSTEM / kernel concern, not an LPE.

The parser computes **three writability perspectives** for every path and never conflates them. A lead that is only writable by an admin is not a low-privilege LPE, and pretending otherwise is how you generate hundreds of worthless leads.

On the **what** side, every lead is keyed to the research prompt it feeds:

- **LPE** - standard user -> privileged process; the prompt hunts for the plant, hijack, or check-then-use that crosses the boundary.
- **UAC bypass** - filtered admin token -> full admin token; auto-elevation, COM, scheduled task, and registry paths that skip the consent prompt.
- **RCE / Lateral** - execution as another principal or on another host; remote path sinks, service/COM/WMI activation, and network-facing IPC.
- **Proxy execution / LOLBin** - a signed binary loads or launches attacker content, so execution is attributed to a trusted image.
- **Admin -> SYSTEM / kernel** - local admin -> SYSTEM or ring 0; driver IOCTL surfaces, service trust boundaries, and PPL gaps.
- **Read-side disclosure** - no escalation; privileged state or secrets readable across the boundary (process memory, handles, HID input, credential stores).
- **Sandbox escape** - AppContainer / LPAC / Low-IL -> Medium / High / System; objects and IPC reachable from inside a restricted token.
- **USB device layer** - device-level USB evidence (vendor channels, descriptor mismatches, redirected devices) without client-PID attribution.

It also does some boring early triage work:

- **best-event scoring** per path, so one SYSTEM `WriteFile` is not buried by 100 earlier reads;
- **path canonicalization** (case, short names, junctions, `\Device\HarddiskVolumeN` mapping);
- **self-trace contamination filtering**, so the analyzer's own I/O does not become a lead;
- **locale-safe principal recognition** (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE` recognized by SID, English name, and localized names);
- **no guessing on volume mappings**: events from volumes absent from the local drive map are dropped and reported, never silently remapped to `C:`.

That last point matters: **parse on the host that produced the trace.** ACLs are read live; parsing on a different machine describes that machine, not the traced one. Parsing on another host may produce leads that are much less accurate.

### 3. Enrichment

Traces only see what the process did. They do not see what else the host exposes. Before analysis, the pipeline runs a set of enrichments:

- **device-handle audit** - which processes hold handles to interesting devices, and what kind of device (catalog bootstrap + point-in-time holders);
- **HID catalog** - HID collections, their top-level collections, and who owns them;
- **credential surfaces** - readable credential stores, DPAPI material, saved credentials;
- **device inventories** - USB devices (`Get-UsbInventory.ps1`), Bluetooth/WLAN adapters and paired devices (`Get-WirelessInventory.ps1`), and a generic class inventory (`Get-DeviceInventory.ps1 -Class <id>|all`: printers/spooler, TPM/smartcard, storage/removable, camera/audio, network adapters, Thunderbolt/PCIe/DMA, display/GPU, HID-extended, firmware/UEFI, virtual devices) into `device_inventory.json`;
- **subsystem DACLs** - service, scheduled task, DCOM, WMI, and process security descriptors;
- **misc scans** (opt-in) - host-state context that is *never* merged into the lead queue.

These run automatically on upload (and can be re-run from the UI). They are what let the analyzer say "this pipe has a permissive DACL" or "this device can be opened by a low-integrity process", rather than guessing from the trace alone.

### 4. Analyze - 80+ primitives, one severity model

The analyzer (`Analyze-ExecutionLeads`) is a rule engine over the parsed paths and the enriched context. Each rule is a named primitive; each lead carries:

- the **path**, the **consumer process**, and security context such as its **integrity** and **impersonation** state;
- the **observations** that triggered it (operation, result, count, first/last time);
- an ordered set of **escalation categories**.

The categories are the important abstraction:

| Category | Meaning |
|---|---|
| `LPE` | standard user -> privileged process |
| `UAC_Bypass` | medium-IL admin -> high-IL admin |
| `Admin_To_System` | local admin -> SYSTEM / kernel |
| `RCE_Lateral` | execution as another principal / remote |
| `Proxy_Execution` | signed binary / LOLBin abuse |
| `Sandbox_Escape` | AppContainer / restricted token escape |
| *read-side* | sensitive information disclosure |

A lead can cross more than one boundary: a path writable by a standard user and consumed by SYSTEM is simultaneously an LPE, a UAC bypass, and an admin->SYSTEM surface. The pipeline exposes the whole ordered set, and the UI offers a research prompt per category. **Severity follows the boundary**: a lead whose highest boundary is `UAC_Bypass` is capped at Medium, because the attacker already had to be a local admin.

The primitive list has grown well past the original "plant a DLL" case. Grouped roughly:

| Area | Examples |
|---|---|
| Binary / DLL planting | `Binary_Plant_HighPriv`, `Dependency_Hijack`, `Signature_TOCTOU_Bypass`, `SxS_DotLocal`, `Electron_AsarTamper` |
| COM & registry | `COM_HKLM_Hijack`, `COM_Hijack_HKCU`, `Env_Hijack_HKCU`, `Registry_Data_Path_Reference`, `Config_Poison`, `Service_BinaryPath`, `IFEO_Debugger` |
| Races & reparse | `CheckThenUse_Reparse_TOCTOU`, `File_DeleteChild_Recreate`, `Parent_Directory_Reparse_Bypass`, `Oplock_ArbitraryWrite` |
| IPC | `Pipe_Hijack`, `Pipe_Client_IPC_Sink`, `Pipe_Client_Read`, `Pipe_Instance_Squat`, `RPC_Unauthenticated_PathSink`, `WMI_LocalSystemHost_Sink`, `DCOM_Privileged_Activation` |
| Coercion | `SMB_Coercion`, `URL_NTLM_Coerce`, `DesktopIni_Coerce`, `Theme_NTLM_Coerce` |
| Device / HID | `Device_Handle_Read`, `Hid_Device_Handle_Read`, `Device_Read_Observed`, `Hid_DeviceStateLeak`, `Hid_InputCapture_SystemTLC`, `Hid_CommandChannel_Write`, `Kernel_Device_IOCTL_Surface` |
| Secrets | `CredentialFile_Readable`, `RegistrySecret_Readable`, `ApplicationConfig_Secret`, `ProcessMemory_Read_CrossIL`, `Section_Read_CrossIL`, `SharedSection_MemoryTamper` |
| Execution / persistence | `ScheduledTask_Plant`, `ScheduledTask_OnDemand_Run`, `Service_OnDemand_Trigger_Chain`, `LOLBin_Proxy`, `WebShell_Plant`, `AutoRun_Persistence` |
| ACL abuse | `Arbitrary_DACL_Overwrite`, `ACL_WriteDac_WriteOwner`, `BackupSemantics_DACL_Bypass`, `Leaked_Privileged_Handle` |
| USB / device layer | `Usb_Vendor_Channel_Traffic`, `Usb_Descriptor_Mismatch`, `Usb_Device_Input_Uncorrelated`, `Usb_Payload_Information_Disclosure`, `Usb_Redirected_Device`, `Usb_Stack_Driver_Outdated` |
| Sandbox / trust | `AppContainer_Sandbox_Escape`, `Cert_Plant` |

There is also a kernel-audit driver in the tree (`ProcmonSecDrv`) for the cases where a trace cannot attribute a device read - an optional, research-grade component, not required for the normal pipeline.

<details>
<summary><strong>Technical details: how one event wins the path (best-event scoring)</strong></summary>

The parser streams the CSV through a native C# aggregator that keeps one record per canonical path and replaces it whenever a higher-scoring event arrives. The score is a weighted sum, not a rule:

| Signal | Weight |
|---|---|
| Consumer integrity SYSTEM / Protected (rank >= 5) | +220 |
| Consumer integrity High (rank 4) | +180 |
| Operation direction is Write (including a write-access `DeviceIoControl`) | +100 |
| Result `NAME NOT FOUND` | +25 |
| Result `PATH NOT FOUND` | +20 |
| Result mentions `REPARSE` | +10 |
| Operation `Load Image` | +60 |
| `IsPagingIO` (Cache Manager dirty-page flush) | -80 |
| Kernel/cache-manager attribution | -30 |
| `OpenReparsePoint` / `OpenLink` already set | -5 each |

So one SYSTEM `WriteFile` that returned `NAME NOT FOUND` outranks a hundred earlier medium-IL reads of the same path. The winning event is what the lead displays - `Operation`, `Result`, `Integrity`, `Impersonating`, `Detail`, `Time`, `Source` - and the rest survive only as counters.

</details>

<details>
<summary><strong>Technical details: the three perspectives</strong></summary>

Writability is evaluated against three hypothetical tokens, all sharing the same ACL walk:

- **LowPriv** - a standard-user token with no admin SID.
- **MediumILAdmin** - the filtered admin token (admin SID is deny-only, medium integrity).
- **HighILAdmin** - an elevated admin token at high integrity.

Details that matter for correctness:

- Only **pure write bits** count: `WriteData | AppendData` for files, `FILE_ADD_FILE` vs `FILE_ADD_SUBDIRECTORY` for directories, `KEY_SET_VALUE` vs `KEY_CREATE_SUB_KEY` for registry keys. The earlier rev ANDed against `Modify`/`FullControl` union masks (which contain read bits) and produced dozens of false plants across the Windows tree.
- **Conditional ACEs (`XA`)** are pre-scanned with the full auxiliary-bit mask, so a conditional allow is not missed.
- **Integrity labels**: paths under `\Windows\System32`, `\Program Files`, `\WinSxS` are tagged high-label, because MIC no-write-up blocks a medium-IL admin regardless of the ACL.
- **Own SID**: the running user's own grants count for whichever perspective applies, and the parser propagates whether its own token is admin-latent (admin SID present, filtered) or admin-elevated.
- **Monotonicity**: `LowPriv` is a subset of `MediumILAdmin`, which is a subset of `HighILAdmin`. A path writable from LowPriv is therefore also writable from the other two; the reverse is not true.
- **`HKCR` is a merged view** - it is resolved to the real hive before any verdict, and protected COM containers are excluded.

</details>

<details>
<summary><strong>Technical details: the lead object and its tag set</strong></summary>

Every high-confidence lead carries, at minimum:

- `ExploitPrimitive`, `OperationDirection`, `SqosLevel`
- `EffectivePrincipal` (whose NTLMv2 would hit the wire: user / `MACHINE$` / service account)
- `Integrity`, `HighestIntegrity`, `Impersonating`
- `OpenReparsePoint` / `AllOpenReparsePoint`, `OpenLink` / `AllOpenLink`
- `AnyPrivRead`, `AnyPrivWrite`
- `Severity`, `Type`, `DetailedReason`
- `EscalationCategories` (ordered) and `EscalationCategory` (primary, kept for compatibility)

The tag set is computed from **every** writability perspective plus the consumer's integrity, with primitive-specific overrides for single-boundary families (coercion, LOLBin, read-side). A tag is added only when its own perspective flag is set - never inferred from another. Priority order (primary first):

`RCE_Lateral` > `Sandbox_Escape` > `LPE` > `UAC_Bypass` > `Admin_To_System` > `Proxy_Execution` > `Credential_Capture` > `Information_Disclosure` > `Persistence` > `Same_Level` > `Unknown`

So a genuine low-priv LPE on a SYSTEM consumer usually carries `["LPE", "UAC_Bypass", "Admin_To_System"]`; an admin-only path carries `["UAC_Bypass", "Admin_To_System"]` or just `["Admin_To_System"]`; a per-user COM/env/UIPI surface carries only `["UAC_Bypass"]`. Non-DACL pseudo-paths (`HWND://`, `Handle://`, `Process://`, `DeviceKey://`) keep one explicit tag.

`RPC_Context` is recorded as a **thread-level correlation**, not proof that a path flowed through the call, and severity follows the observed operation.

</details>

<details>
<summary><strong>Technical details: severity, suppression and the numbers</strong></summary>

**Severity follows the boundary.** A lead whose highest boundary is `UAC_Bypass` is capped at Medium, because the attacker already needed local admin. `RCE_Lateral` and confirmed `LPE` reach Critical/High; read-side findings rank below escalation.

**Suppression** is a first-class list, each entry with an investigation behind it. Among the rules: paging-I/O and kernel/cache-manager attribution are not execution; scan-not-load; same-user/own-profile and own-hive writes are not escalation; a non-impersonating consumer touching `HKCU` proves nothing; parent-directory write does not imply child-target write; `OpenReparsePoint`/`OpenLink` correctly set by the service is not a weakness; LOLBin matches are gated by the extensions a LOLBin actually executes; protected `\Microsoft\Windows\` task trees and DCOM `Interactive User` AppIDs do not fire; a service's SCM security descriptor is not confused with a device security descriptor. Phase 4.1 fixed thirteen of these (FP-1..FP-13).

**Where things go:** confirmed-by-heuristic leads -> `high_confidence_leads.json`; ambiguous cases -> `cognitive_review_queue.json` (the UI's Cognitive Review Queue); static follow-up -> `ida_mcp_verification_queue.json` + `Static_Verification_Report.md`.

**Benchmarks.** A 1 GB Procmon bootlog with 6,054,550 events: parser reduced 73,404 candidate canonical paths to 20,723; the analyzer reduced 9,517 raw leads (4,553 after dedup) to **91** (`73 LPE`, `13 Admin_To_System`, `3 RCE_Lateral`, `2 Proxy_Execution`). Subsystem enrichment after FP-1..FP-6 went from 134 direct leads to 3. Analyzer test suite: 31/31 primitives passing. The run described in the post - one device reboot plus five minutes of the bundled ETW scripts - produced **88** high-confidence leads.

</details>

### 5. Triage

The UI is a local web app (Node/Express, no cloud) built around one job: **getting through leads fast**.

- **Projects** isolate traces from different hosts or experiments.
- **Filters** by escalation category and by writability perspective (the "is this actually low-priv?" question, one click).
- A **lead modal** shows the effective principal, the ordered escalation boundaries, the raw observations, and a multi-choice list of research prompts with the host-state context attached (handle holders, read-surface leads, DACL leads).
- **AI analysis** (bring your own key: Gemini, OpenAI, Claude, DeepSeek) runs *per lead*, also with the host-state context attached, and a very bad token/cost estimate before sending.

The AI can be used here for isolated quick analysis of a lead, proposing a fast verdict on a likely False Positive or Inconclusivity with focus on what needs to be tested. It does not have access to the device nor to the original trace when used in the UI.  
In the CLI pipeline the agent here has the full context and access to the machine for a much better verdict but (for now) is automatic and does not give you isolated pick options.

### 6. Research

Each lead can be handed to a research agent with a purpose-built prompt. The `Research-Lead` skill stages a workspace per lead containing:

- `manifest.json` - the lead, its fields, the trace path, the project root;
- `host_context.json` - the matching device handles, HID catalog entries, and DACL leads;
- the injected prompt, with the lead's telemetry and analysis at the top.

There are eight prompts: LPE, UAC bypass, RCE/lateral, proxy execution/LOLBin, admin->SYSTEM/kernel, read-side disclosure, Sandbox Escape (AppContainer / LPAC / Low-IL), and the USB device layer. They share a structure: establish the trust boundary, enumerate the attacker's controlled inputs, look for the security assumption gaps, and produce a verdict with evidence (POC) - not a narrative.

Beyond here, the agent gets a small toolbelt:

- **Static analysis** - `Verify-LeadStatically` drives IDA (headless or MCP) or Ghidra (MCP) to analyze statically.
- **Dynamic / UI** - a custom built, shaky and inefficient Hyper-V "external UI" MCP for clicks through the **Secure Desktop** (UAC consent, winlogon) from outside the guest, which in-guest automation cannot touch.
- A regular Windows MCP that handles ordinary windows far more efficiently than screenshot coordinates.
- **Autoresearch** - a dedicated VM per lead, started from a clean snapshot: stage the workspace, run static and dynamic verification, produce a verdict, PoC, and report, then restore the snapshot for the next lead.

---

## A quick tour of the UI

The UI is a local Node app (`Start-UI.ps1`, `http://localhost:3000`) over the same skills. It is not required - the agentic path does not need it - but it is the fastest way to understand what the pipeline produces and navigate the results.

![Project upload](/images/01-upload.png)

**Upload.** A project is one trace or one experiment. Drag a Procmon CSV, an ETW CSV, a JSON lead set, or a raw PML onto the drop zone, pick the workspace, and the offline engine runs parse, enrich, and analyze server-side.

![Lead queue](/images/02-leads.png)

**Lead queue.** The main working view: one row per lead with severity, title, the consumer process, and the tags (`LPE`, `UAC_Bypass`, ...). The left column keeps the project counters (86 high-confidence and 180 in the cognitive queue in this run), and the filters at the top are the important part: free-text search, **category**, and **perspective**. The `AI ANALYZED` badge marks leads that have a "cognitive review" verdict. This is not the same as sending an agent with a research prompt.

![Cognitive review queue](/images/02b-cognitive-queue.png)

**Cognitive review queue.** Not every lead makes the high-confidence cut. Entries that where ambiguous and did not catch in any of the static analyzer rules land here as cognitive review targets instead of being promoted or dropped. It is the triage backlog: search it, pick a target, and send an AI on it to clea the ambiguity and promoted/drop the lead.

![Lead detail](/images/03-lead-detail.png)

**Lead detail.** Everything the analyzer saw: the vulnerable path, the event telemetry (operation, result, integrity, impersonation, detail), the primitive (`Service_BinaryPath`), the escalation boundary (`Admin_To_System` primary), who can write it (`HighILAdmin`), the related processes, and the analytical deduction.

![AI verdict](/images/04-lead-ai.png)

**AI verdict.** The per-lead analysis can come back with an explicit `[VERDICT: AMBIGUOUS - NEEDS REVERSING]` plus the list of required tests, instead of a confident story. Here a high-IL window class is a UIPI message-sink *candidate*; the model says what would have to be true for it to be a UAC bypass, and what to reverse to find out.

![Prompt with lead context](/images/05-prompt-context.png)

**Prompt with lead context.** Opening the selected prompt stages the workspace: the lead's fields are injected as a table (path, type, severity, primitive, escalation, processes, operations, integrity, writability, effective principal, project, trace path) above the prompt text, and the result can be copied or downloaded as Markdown for the agent.

![Prompt body](/images/06-prompt-body.png)

**Prompt body.** The prompts are research methodology, not templates: archetype hints (WoW64 redirector confusion, disk-cleanup/WMIC search-order), references (UACME, James Forshaw, Microsoft Learn), a section on why "a signature check is not authentication", and the PoC requirements a lead must satisfy before anyone calls it exploitable.

![Research prompts page](/images/07-prompts-page.png)

**Prompt library.** Eight prompts, one per boundary: LPE, Sandbox Escape (AppContainer / LPAC / Low-IL), UAC Bypass, RCE / Lateral Movement, Proxy Execution / LOLBins, Admin -> SYSTEM / Kernel, Read-Side Disclosure, and the USB Device Layer. Each card lists the primitives it covers, so the same taxonomy drives both the analyzer and the research queue. (This capture predates the USB card.)

![AI analysis cost](/images/08-ai-analyze.png)

**Before anything is sent.** The analysis modal shows a very bad and innacurate billing/quota estimate for the exact prompt (~3,301 tokens here), lets you choose how much host-state context to attach (compact or full), and previews the prompt with its character and token counts. Nothing is sent until you acknowledge.

![AI provider settings](/images/09-ai-config.png)

**Provider settings.** Bring your own key (DeepSeek, OpenAI, Claude, Gemini, ...), pick the model, and keep an eye on local token usage and estimated spend. Keys are stored in the browser and sent only to the selected provider.

![Read surfaces](/images/10-read-surfaces.png)

**Read surfaces.** The read-side enrichment: the HID catalog (20 collections here - device, usage, class, whether it mirrors, whether a user can read it, product) and the device-handle list (process, integrity, session, access, device), plus an ETL decode box for HID WPP traces. This is where the device and HID primitives get their context; the `Mirror` and `Can read` columns are the interesting ones.

### The relationship graph

![Relationship graph](/images/11-graph.png)

**The graph.** The lead list answers "what is wrong here"; the graph answers "what is related". You choose which fields to project into it (type, process, severity, integrity, operation, path, filename, extension, directory, ATT&CK, exploit primitive, escalation category, writability), the graph type (network, matrix, flow, chord), and the layout (spring, layered, radial, circular, grid), then select a node to inspect it: appearances, connections, and its top partners.

That view is where clusters show up: one privileged consumer that keeps appearing next to many writable paths is a single fix that kills a whole family of leads, and a path or device that connects processes you did not expect is usually the start of the next research thread.

![Capture script](/images/12-capture-script.png)

**Capture.** The bundled `NativeTrace.ps1` records Kernel-File/Registry/Process, Security-Auditing, RPC, COM, and WMI events and writes `NativeWritablePaths.csv`; the modal gives the exact start/stop/upload sequence, the HID-only mode, and where to decode an ETL. No Procmon required.

*(Images live in `research/blog/images/`; switch to `/media/...` paths or a page bundle when publishing.)*

---

## The false-positive problem

This is the part I care most about, and the part that makes the tool useful rather than noisy.

A trace-driven analyzer has a built-in bias: **everything looks suspicious** if you only look at the path. The analyzer therefore encodes a taxonomy of false positives *and* the investigation that produced them:

- **Paging-I/O attribution** - the kernel "touches" a binary during boot without loading it; crediting that as execution is wrong.
- **Scan, not load** - Defender, indexers, and EDR scanning a file is not the same as executing it.
- **Same user, different integrity** - "High" integrity *as the same user* is UAC territory, not a security boundary.
- **Own hive / own profile** - a low-priv user writing their own `HKCU` or profile is not escalation.
- **No impersonation** - a non-impersonating SYSTEM consumer reads `HKLM`, not the user's `HKCU`; touching the user's hive proves nothing.
- **Ancestor over-credit** - inheriting write on a parent does not mean the child target is writable.
- **Merged `HKCR`** - `HKEY_CLASSES_ROOT` is a merged view; resolve to the real hive before deciding who can write.
- **Races the attacker cannot run** - a TOCTOU that needs `SeCreateSymbolicLinkPrivilege` is not necessarily a standard-user primitive.
- **Correctly used mitigations** - `Open Reparse Point` / `Open Link` set by a well-written service is not always a weakness.

The hard part is not writing these rules; it is **not over-assuming safety**. An agent asked to "reduce false positives" will happily suppress exactly the cases that turn out to be real. The rules above are conservative: they suppress only when the evidence is unambiguous, and they keep as much of the raw observation for the researcher.

Even so: the last run still produced **88 high-confidence leads** from a device reboot plus five minutes of ETW. That is the honest state of this approach - the tool is a **lead generator**, and the human is still the filter.

---

## What it has found so far

From the latest run (one device restart, Procmon bootlog, plus five minutes of the bundled ETW scripts):

- **88 high-confidence leads** after filtering.
- **3 confirmed vulnerabilities**, each with a working PoC reproduced on a clean machine:
  1. a **TOCTOU** in an update service that lets a timed replacement of a file survive the signature/hash checks and land in a privileged install directory;
  2. **arbitrary kernel read/write** reached through weak identity verification between a service and a signed helper, exposing driver IOCTLs;
  3. a **system-wide keystroke leak** through a weakly enforced HID interface, specific to one keyboard model, that reaches the secure desktop.

All three are in vendor disclosure. They may end up as CVEs, duplicates, or (hopefully not) false positives - the verification I did says otherwise, but vendors are busy and time will tell.

**60+ leads remain open** from the same run. That is the real story: a five-minute trace is worth months of triage.

---

## How to use it

The pipeline runs entirely on a stock Windows host (PowerShell 5.1, Node for the UI). No cloud dependency; keys for AI providers stay in the browser.

```powershell
# 1. one-time setup
.\Setup.ps1
.\Start-UI.ps1          # http://localhost:3000

# 2. capture
#    Procmon: filter to file+registry, enable Detail/Integrity/Impersonating/Result/Operation/
#    Process Name/Time of Day/Path, save as CSV.
#    or the bundled ETW script (ui/public/NativeTrace.ps1, also downloadable from the UI):
.\NativeTrace.ps1 -Start
# ... exercise the target ...
.\NativeTrace.ps1 -Stop

# 3. upload the CSV in the UI (or run the skills directly)
#    parse -> enrich -> analyze happens on upload
```

The UI's job is to make step 3 bearable: filter by `LPE`, by LowPriv perspective, open a lead, read the observations, and either dismiss it with a reason or send it to the research prompt.

For agent-driven use, the skills are self-describing:

```
skills/
  Parse-ProcmonWriteables/   parse + ACL perspectives
  Analyze-ExecutionLeads/    primitives + lead queue
  Capture-NativeTrace/       ETW capture
  Parse-NativeTrace/         ETL -> CSV
  Decode-HidWpp/             HID WPP ETL -> TMF decode
  Parse-UsbTrace/            USB ETL -> usb_events.json
  Parse-WirelessTrace/       wireless ETL -> wireless_events.json
  Enrich-SystemPermissions/  service/task/DCOM/WMI DACLs
  Enrich-ReadSurfaces/       device handles, HID, credentials
  Misc-Scans/                opt-in host context
  Research-Lead/             per-lead workspace + prompt
  Verify-LeadStatically/     IDA headless / MCP verification
```

A lead is a JSON object, roughly:

```json
{
  "Path": "C:\\ProgramData\\Vendor\\Updates\\plugin.dll",
  "Consumer": "VendorService.exe",
  "ConsumerIntegrity": "System",
  "EscalationCategories": ["LPE", "UAC_Bypass", "Admin_To_System"],
  "Primitive": "Binary_Plant_HighPriv",
  "Observations": [{ "Operation": "WriteFile", "Result": "SUCCESS", "Count": 3 }],
  "Severity": "Critical"
}
```

There is a test suite (`Test-Analyzer.ps1`, `Test-ReadSurfaces.ps1`, `Test-DeviceRead.ps1`, `Test-MiscScans.ps1`, `Test-WppDecode.ps1`, `Test-UiApi.ps1`) covering the analyzer primitives and the trace/device contract, because a lead generator that silently regresses is worse than no tool at all.

---

## Limitations

- **It produces too many leads.** 88 high confidence leads (and many more inconclusive sent to cognitive review queue) over five minutes (after lots of work filtering out false positives) is a lot. Long duration traces are also very heavy.
- **It is trace-bound.** A trace is a point-in-time view. A service that only touches a path on update, or only as a different user, will might not show up in a five-minute capture. The prompts say this explicitly.
- **ACLs are host-specific.** Parse on the machine that produced the trace; relocated profiles and redirected `ProgramData` can change a verdict.
- **It is not an oracle.** Every lead is a hypothesis. The three confirmed findings took human verification, IDA, and a clean test machine.
- **The AI layer is assistive, not authoritative.** It is good at summarizing and at suggesting the next experiment. It is useful for automating research too but it is still far from perfect and the framework lacks robust validation steps in the pipeline to help with that.

---

## What's next

- **Better Ranking** - Over time usage and feedback improves lead scoring from manual verification of leads and putting that feedback back into the analysis pipeline.
- **More object types** - the pipeline already moved from files to registry, devices, pipes, COM, etc. Plenty more object types are in the backlog.
- **Better auto research tooling** - improving the helper driver for use in research VMs and overall agent research toolings such as MCPs. This did not get enough focus compared to capturing traces and analysis. Lead production was the major focus until now.

---

## Conclusion

The interesting result of this experiment is not that an agent can write a parser. It is that **the trace-driven model of vulnerability research is sound, and it scales surprisingly well with automation** - as long as you keep the human in the loop for verification and you treat false-positive suppression as a first-class engineering problem rather than a post-processing afterthought.

TraceAnalyzeResearch is not going to replace a researcher. It is going to make sure the researcher never runs out of leads, and that the leads arrive with enough evidence to be worth an afternoon.

If you want to try it, break it, or contribute primitives, the repository and the skill definitions are the place to start - and if you find something real with it, I would love to hear about it.

---

## Research notes

- The original version only handled files. The registry, device, pipe, COM, and scheduled-task rules were added after the first run produced leads the file-only model could not represent.
- The three confirmed findings came from *different* stages: one from the plant rules, one from the IPC/service-trust prompt, and one from the HID enrichment - which is a good argument for keeping the object model broad.
- The most valuable false-positive rule so far is "scan, not load". It removes a huge amount of noise from security products touching files. However there was an interesting case where a specific lead on Defender's scan was dismissed as false positive where's as soon as fix and CVE and a blog for a vuln got released re-running the pipeline with a fresh trace showed that "FP" completely dissappeared which is a good reminder to not over filter and never assume safety even in thought to be safe operation or we can lose good leads.




