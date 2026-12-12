# Decode-HidWpp Skill

Turns a HID WPP capture into readable text. `hidclass.sys` / `hidusb.sys` emit **WPP**, not
manifest ETW, so `tracerpt` shows their events as `Unknown`; decoding needs the TMF files
generated from the driver PDBs.

## Usage

```powershell
# capture HID-only (small ETL) - -Stop decodes automatically
.\skills\Capture-NativeTrace\scripts\CaptureNativeTrace.ps1 -Start -HidOnly -OutputPath C:\cap\hid.etl
.\skills\Capture-NativeTrace\scripts\CaptureNativeTrace.ps1 -Stop  -OutputPath C:\cap\hid.etl

# or decode an existing ETL
.\skills\Decode-HidWpp\scripts\Decode-HidWppTrace.ps1 -EtlPath C:\cap\hid.etl
```

The UI can also decode an uploaded ETL: Read Surfaces tab -> `Decode ETL` (POST `/api/wpp/decode`).

Outputs next to the ETL:

```
hid.decoded.txt      # tracefmt text (one line per event, provider tag in brackets)
hid.decode.json      # summary: binaries/PDBs resolved, TMF count, byte size, tracefmt exit
wpp_decode\symbols\  # cached PDBs
wpp_decode\tmf\      # generated TMFs
```

## Pipeline

1. Read the CodeView (RSDS) signature from each driver image (`hidclass.sys`, `hidusb.sys` by
   default) - GUID + age + PDB name.
2. Download the matching PDB from the Microsoft symbol server (cached under `wpp_decode\symbols`).
3. Generate TMFs with `tracepdb -f <pdb> -p <tmfdir>`.
4. Decode with `tracefmt <etl> -o <txt> -p <tmfdir>` - **the ETL is a positional argument**;
   `-i` means "resolve images", which is a common wrong turn.
5. Report decoded vs `Unknown(...)` lines. Unknowns usually mean a TMF is missing (other driver
   version or a WPP variant not in the PDB).

## Requirements

- Windows SDK / WDK tools: `tracepdb.exe`, `tracefmt.exe` (any `Windows Kits\10\bin\*\x64`).
- Outbound HTTPS to `msdl.microsoft.com` for the first decode of a driver version.
- No elevation required for decoding; the capture did.

## What the events give you

Per HID class/miniport operation: FDO/collection identity (`InstancePath`, `Service`,
`UpperFilters`/`LowerFilters`, `UsagePage`/`Usage`), `OpenCount`, `NumPendingReads`,
`NumReadReports`, `LastReadReportTime`/`Status`. These are **state snapshots** (rundown), not
per-open attribution - see ROADMAP 5.1. For "who opened the device", use the device-handle audit
or Module 5.

## Files

| File | Purpose |
|---|---|
| `scripts/Decode-HidWppTrace.ps1` | the end-to-end decoder |
| `Test-WppDecode.ps1` (repo root) | capture + decode regression (skips when not elevated) |
