# Misc-Scans Skill

Opt-in, **host-state** scans for ProcmonAnalyzer. They answer a different question than the trace
pipeline:

- **Trace pipeline** (`Parse-ProcmonWriteables` -> `Analyze-ExecutionLeads`) = leads that exist
  because a process was *observed* doing something in a capture.
- **Misc scans** = "what does this host look like **right now**?" Context only. Nothing here is
  merged into `high_confidence_leads.json` automatically, and no scan is required for an analysis.

This is the deliberate side door described in ROADMAP section 9.

## Usage

```powershell
# see what is registered
.\scripts\Invoke-MiscScan.ps1 -List

# run one or more scans (elevated for full coverage of admin-class scans)
.\scripts\Invoke-MiscScan.ps1 -Scan hid-surface,device-handles

# offline image / fixtures: forward an extra path to scans that support it
.\scripts\Invoke-MiscScan.ps1 -Scan credential-readability -IncludePath D:\mount
```

Output layout:

```
misc_scans/
  <scan-id>/
    <utc>/
      <scan-id>.json      # the scan's own output
      scan.meta.json      # id, script, duration, exit code, elevation, host, args
```

Exit codes: `0` all requested scans completed, `1` one or more failed/were refused, `2` registry
missing. `misc_scans/` is gitignored.

## Enrichment vs context

All four registered scans are **enrichment-class**: they produce artifacts the analyzer can consume
(`device_handles.json`, `hid_device_catalog.json`, `read_surfaces_audit.json`,
`system_permissions_audit.json`). They also run automatically in the UI upload pipeline; the
dispatcher is for re-running them on demand or on another host. Classification and the automatic
flag live in `scans.json` (`classification`, `autoOnUpload`) and are surfaced in the UI badges.

A scan must:

- be **read-only** (`mutating: false`); the dispatcher refuses `mutating: true` unless `-Force`;
- declare `requiredPrivilege` (`user` / `admin` / `system`); the dispatcher refuses when the token
  is below it unless `-Force` (a refused run is recorded as a failure, never silently partial);
- write a single JSON artifact to the `-OutputPath` it is given;
- never call `ReadFile`/`HidD_GetFeature`/`SetFeature`/`SetOutputReport` on a device. Report reads
  belong to the VM-gated verifier (`Test-HidInputCapture.ps1`), not to a scan;
- never write to the host it inspects.

Scans are **not** findings. To turn a scan result into a lead, feed it to the analyzer explicitly
(`-ReadSurfacePath`, `-DeviceCatalogPath`, `-DeviceHandleAuditPath`) and let the existing rules
decide - the scan itself never emits `high_confidence_leads.json`.

## Registry (`scans.json`)

```jsonc
{
  "id": "hid-surface",
  "title": "HID collection catalog (caps, access matrix, mirror signature)",
  "description": "structural only - no report reads",
  "script": "skills/Enrich-ReadSurfaces/scripts/Probe-HidSurface.ps1",
  "requiredPrivilege": "user",   // user | admin | system
  "mutating": false,
  "outputArg": "-OutputPath",
  "additionalArgs": []
}
```

Paths are relative to the repository root. `outputArg` is the parameter the dispatcher fills with
the per-run output path; everything else is passed through as-is via `additionalArgs`.

## Registered scans

| id | script | privilege | what it answers |
|---|---|---|---|
| `credential-readability` | `EnrichReadSurfaces.ps1` | user | readable credential files / registry secrets |
| `hid-surface` | `Probe-HidSurface.ps1` | user | which HID collections exist and what they expose |
| `device-handles` | `Get-DeviceHandleOwners.ps1` | admin (full coverage) | which processes hold a device handle right now |
| `system-permissions` | `EnrichSystemPermissions.ps1` | admin | service/task/DCOM/WMI/process DACL anomalies |

## Adding a scan

1. Write a read-only script that takes `-OutputPath` and writes one JSON file.
2. Add an entry to `scans.json` with `requiredPrivilege` and `mutating: false`.
3. Run it through the dispatcher once and inspect `scan.meta.json`.

Do not add a scan that needs to modify the host, install anything, or read user input. Those are
not host-state audits.
