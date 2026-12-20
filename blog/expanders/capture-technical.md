<!--
  EXPANDABLE TECHNICAL DETAILS - CAPTURE
  Extracted from blog/traceanalyzresearch.md.
-->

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
