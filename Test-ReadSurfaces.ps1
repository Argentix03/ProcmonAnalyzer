#requires -Version 5.1
<#
.SYNOPSIS
    Structural regression test for the read-surface skills (generic, host-agnostic).

.DESCRIPTION
    Runs the static collectors against the live host and asserts the invariants that the
    analyzer depends on. It does NOT hardcode any device, vendor, PID or path, so it passes
    on any Windows host:

      1. Probe-HidSurface: every present collection is probed empirically (CanRead == ErrRead==0),
         never from an SDDL.
      2. Every readable shared collection with MIRROR_SIG has exactly one matching
         Hid_InputCapture_SharedTLC lead (and no mirror lead exists without a matching surface).
      3. A Hid_InputCapture_SystemTLC lead exists only if a System-class surface actually opened
         for read (the canary cannot fire on its own).
      4. EnrichReadSurfaces: every DirectLead path has a matching ReadSurfaces entry, and every
         such entry is readable by LowPriv or AppContainer.
      5. The analyzer merges both feeds with an empty write feed (read-only run).

    Exit code 0 = pass, 1 = failure. Use on the host under test (read-only).

.EXAMPLE
    .\Test-ReadSurfaces.ps1
#>
[CmdletBinding()]
param(
    [string]$WorkDir,
    [switch]$KeepOutput
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$pass = 0; $fail = 0
function Assert([bool]$cond, [string]$name) {
    if ($cond) { $script:pass++; Write-Host "  [PASS] $name" -ForegroundColor Green }
    else { $script:fail++; Write-Host "  [FAIL] $name" -ForegroundColor Red }
}

if ([string]::IsNullOrWhiteSpace($WorkDir)) { $WorkDir = Join-Path $env:TEMP ('pma_readsurface_test_' + [guid]::NewGuid().ToString('N').Substring(0,8)) }
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
Write-Host "[*] Work dir: $WorkDir" -ForegroundColor Cyan

# 1) HID probe
$probeScript = Join-Path $root 'skills\Enrich-ReadSurfaces\scripts\Probe-HidSurface.ps1'
$deviceJson = Join-Path $WorkDir 'device_read_surfaces.json'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $probeScript -OutputPath $deviceJson -Silent | Out-Null
Assert (Test-Path $deviceJson) 'Probe-HidSurface produced device_read_surfaces.json'
$dev = Get-Content $deviceJson -Raw | ConvertFrom-Json
Assert ($dev.CollectionsTotal -ge 0) 'device feed has CollectionsTotal'
Assert ($null -ne $dev.ReadSurfaces) 'device feed has ReadSurfaces array'

$surfaces = @($dev.ReadSurfaces)
$leads = @($dev.DirectLeads)
Write-Host "    present collections: $($dev.CollectionsPresent), surfaces: $($surfaces.Count), leads: $($leads.Count)" -ForegroundColor Gray

# 2) empirical probe invariants
$badProbe = @($surfaces | Where-Object { $_.ProbeMethod -ne 'empirical-open' -or ([bool]$_.CanRead -ne ([int]$_.ReadOpenError -eq 0)) })
Assert ($badProbe.Count -eq 0) 'every surface: ProbeMethod=empirical-open and CanRead == (ReadOpenError == 0)'

# 3) mirror coverage (bidirectional)
$mirrorSurfaces = @($surfaces | Where-Object { $_.MirrorSignature -eq $true -and $_.TlcClass -eq 'Shared' -and $_.CanRead -eq $true })
$mirrorLeads = @($leads | Where-Object { $_.ExploitPrimitive -eq 'Hid_InputCapture_SharedTLC' })
$missing = @($mirrorSurfaces | Where-Object { $ms = $_.InterfacePath; -not ($mirrorLeads | Where-Object { $_.Path -eq $ms }) })
$orphan = @($mirrorLeads | Where-Object { $ml = $_.Path; -not ($mirrorSurfaces | Where-Object { $_.InterfacePath -eq $ml }) })
Assert ($missing.Count -eq 0) 'every readable shared MIRROR_SIG collection has a Hid_InputCapture_SharedTLC lead'
Assert ($orphan.Count -eq 0) 'no Hid_InputCapture_SharedTLC lead without a matching readable mirror surface'
if ($mirrorSurfaces.Count -gt 0) {
    Write-Host "    input-capture candidates on this host: $($mirrorSurfaces.Count)" -ForegroundColor Yellow
    $mirrorSurfaces | ForEach-Object { Write-Host "      $($_.UsagePage)/$($_.Usage)  $($_.InterfacePath)" -ForegroundColor DarkYellow }
}

# 4) system-TLC canary must never fire without a readable system surface
$systemReadable = @($surfaces | Where-Object { $_.TlcClass -eq 'System' -and $_.CanRead -eq $true })
$systemLeads = @($leads | Where-Object { $_.ExploitPrimitive -eq 'Hid_InputCapture_SystemTLC' })
Assert (($systemLeads.Count -eq 0) -or ($systemReadable.Count -gt 0)) 'Hid_InputCapture_SystemTLC only when a System TLC actually opened for read'

# 5) static enricher invariants
$enrichScript = Join-Path $root 'skills\Enrich-ReadSurfaces\scripts\EnrichReadSurfaces.ps1'
$readJson = Join-Path $WorkDir 'read_surfaces_audit.json'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $enrichScript -OutputPath $readJson -Silent | Out-Null
Assert (Test-Path $readJson) 'EnrichReadSurfaces produced read_surfaces_audit.json'
$read = Get-Content $readJson -Raw | ConvertFrom-Json
$readSurfaces = @($read.ReadSurfaces)
$readLeads = @($read.DirectLeads)
$readLeadsWithoutSurface = @($readLeads | Where-Object { $rl = $_.Path; -not ($readSurfaces | Where-Object { $_.Path -eq $rl }) })
$unreadableLeads = @($readLeads | Where-Object { -not ($_.ReadableByLowPriv -eq $true -or $_.ReadableByAppContainer -eq $true) })
Assert ($readLeadsWithoutSurface.Count -eq 0) 'every credential/secret lead has a matching ReadSurfaces entry'
Assert ($unreadableLeads.Count -eq 0) 'every credential/secret lead is readable by LowPriv or AppContainer'
Write-Host "    credential/secret surfaces: $($readSurfaces.Count), leads: $($readLeads.Count)" -ForegroundColor Gray

# 6) analyzer read-only run merges both feeds with an empty write feed
$feed = Join-Path $WorkDir 'writable_paths.json'
'[]' | Set-Content -Path $feed -Encoding UTF8
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'skills\Analyze-ExecutionLeads\scripts\AnalyzeExecutionLeads.ps1') `
    -JsonFeed $feed -OutputPath $WorkDir -Silent | Out-Null
$leadsJson = Join-Path $WorkDir 'high_confidence_leads.json'
Assert (Test-Path $leadsJson) 'analyzer wrote high_confidence_leads.json for a read-only run'
# ConvertFrom-Json may hand back a single array object; normalise before counting.
$mergedParsed = Get-Content $leadsJson -Raw | ConvertFrom-Json
$merged = if ($mergedParsed -is [array]) { $mergedParsed } else { @($mergedParsed) }
$mergedMirror = @($merged | Where-Object { $_.ExploitPrimitive -eq 'Hid_InputCapture_SharedTLC' })
Assert ($mergedMirror.Count -eq $mirrorLeads.Count) ("analyzer merged exactly the device mirror leads (empty write feed): merged=$($mergedMirror.Count) expected=$($mirrorLeads.Count)")

# 7) report
Write-Host ""
Write-Host "Read-surface regression: $pass passed, $fail failed" -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Red' })
if ($mirrorSurfaces.Count -gt 0) {
    Write-Host "Guide: $($mirrorSurfaces.Count) input-capture candidate collection(s) found. Verify on a snapshotted VM with:" -ForegroundColor Yellow
    Write-Host "  .\skills\Enrich-ReadSurfaces\scripts\Test-HidInputCapture.ps1 -InstanceId '<the instance id above>' -Correlate -AcknowledgeSnapshottedVM" -ForegroundColor Yellow
}
if (-not $KeepOutput -and $fail -eq 0) { Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue }
exit $(if ($fail -eq 0) { 0 } else { 1 })
