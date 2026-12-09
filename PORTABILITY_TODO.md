# Portability TODO — host-specific leaks

Audit opened 2026-11-14; **updated 2026-12-09** (most items resolved — see status markers).
Guiding rule: the tool must describe *any* Windows host; the dev host's traces/devices are test data only.

## 1. Host-specific artifacts committed to git — RESOLVED (staged)

- [x] `7b39ef3-leads.md` — untracked (`git rm --cached`) and gitignored; file kept on disk.
- [x] `TestTrace.etl` — untracked; `*.etl` was already ignored.
- [x] `183723319.png` — untracked and gitignored.
- [x] `test_upload.js` — untracked and gitignored (still requires a local CSV + hardcodes `localhost:3000`).
- [x] `ROADMAP.md` — all `file:///D:/Projects/ProcmonAnalyzer/...` links converted to repo-relative paths (54 links); same for `windows_permissions_analysis_roadmap.md` (23 links).
- [ ] **History rewrite** — the files above still exist in past commits. A `git filter-repo`/BFG rewrite + force-push is required if the repo must be clean retroactively; deliberately **not** done here (destructive, rewrites public history).

## 2. Code assumptions that break on other hosts

- [x] **Unmapped volume -> `C:` fallback**: `skills/Parse-NativeTrace/scripts/ParseEtwTrace.ps1` and `ui/public/NativeTrace.ps1` now **skip** an event whose `\Device\HarddiskVolumeN` is absent from the local drive map, count it, and warn at the end (with the missing volume list). They no longer fabricate `C:\...` when the map is populated. When the map is completely empty they warn up front and skip.
  - `ParseProcmonTraceTestWritablePaths.ps1` `NormalizePath`/`ConvertTo-NormalizedDisplayPath` still fall back to `C:` **only when the map is empty** — accepted (documented in README › Portability).
- [x] `skills/Enrich-SystemPermissions/scripts/EnrichSystemPermissions.ps1` hardcoded `C:\Windows\System32\Tasks`: already used `$env:SystemRoot` (the 946/1025 note was stale); the remaining hardcoded `^c:\windows\...` task-binary regex now derives from `%SystemRoot%` (`$script:_systemRootRegex`).
- [x] Defaults `C:\Temp\...` -> `$env:TEMP`: `CaptureNativeTrace.ps1`, `ParseEtwTrace.ps1` (`EtlPath`/`OutputPath`).
- [x] **Localized account names**: `NT AUTHORITY\SYSTEM` / `LOCAL SERVICE` / `NETWORK SERVICE` are now matched by (a) well-known SID, (b) English spelling, (c) the **localised** spelling translated from `S-1-5-18/19/20` on the parsing host, (d) the post-backslash token. Implemented in `ParseProcmonTraceTestWritablePaths.ps1` (`IsPrivilegedAccountName`, applied to both the `Impersonating` column and the `Detail` `Impersonating:` field) and in `EnrichSystemPermissions.ps1` (`Test-PrivilegedAccountName`, used for service `ObjectName`, task `<UserId>`, DCOM `RunAs`).
- [ ] Default profile layout assumed (`X:\Users\<name>\...`): `AnalyzeExecutionLeads.ps1:1643`, `ParseProcmonTraceTestWritablePaths.ps1:509, 862-863, 1813-1814` — accepted as a **documented heuristic** (README › Portability); relocated profiles can change severity, not correctness of the ACL verdict.
- [ ] `driver/ProcmonSecDrv/Build-ProcmonSecDrv.ps1` probes fixed VS 2022/2019 install paths and `C:\Program Files (x86)\Windows Kits\10`; these are legitimate install-location candidates, but the Kits root should prefer `$env:ProgramFiles(x86)`.

## 3. Undocumented same-host requirement — RESOLVED (documented)

- [x] `README.md` previously implied "capture anywhere, parse anywhere". Added a **Portability** section stating: parse on the host that produced the trace (live ACL evaluation + drive map), unmapped volumes are skipped (never guessed), locale-safe principals, environment-derived system paths, profile heuristics caveat, and the volume-map-at-capture-time note. The destructive-research warning now also says "parse it on that same host".

## Fine as-is (checked)

- `Test-Analyzer.ps1` synthetic `C:\Users\Alice\...` fixtures.
- Procmon CSV headers / result strings (Procmon isn't localized); tracerpt provider names.
- Rule logic uses well-known SIDs, not group names; no vendor-specific tailoring in rules.
- UI server resolves script paths relative to `__dirname`.
- `ui/public/NativeTrace.ps1` defaults to `$PSScriptRoot` (portable when downloaded next to the trace).
