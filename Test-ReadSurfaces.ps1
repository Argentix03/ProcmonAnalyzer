#requires -Version 5.1
<#
.SYNOPSIS
    Regression test for the TRACE-DRIVEN device-access path (no host scanning).

.DESCRIPTION
    ProcmonAnalyzer is a capture -> parse -> analyze framework: leads must come from a trace,
    not from a vulnerability scan. This test builds a synthetic Procmon CSV and a synthetic
    device catalog (fake VID/PID so nothing is host-specific), runs the real parser and analyzer,
    and asserts the contract:

      1. The parser turns device opens/reads into device_access.json observations (with a
         DeviceKey extracted from the path) and does not evaluate them as writable paths.
      2. The analyzer emits leads ONLY for devices that the trace shows being read.
      3. A traced read of a system-exclusive collection (catalog: TlcClass=System) is the
         invariant-break canary -> Critical Hid_InputCapture_SystemTLC.
      4. A traced read of a mirror collection (catalog: MirrorSignature) by a non-privileged
         process -> High Hid_InputCapture_SharedTLC; privileged-only readers -> Low.
      5. A traced read of a non-mirror shared collection -> Low Device_Read_Observed.
      6. A catalog with no matching trace produces ZERO device leads (the catalog is context,
         not a finding).
      7. An unclassified device read still surfaces (Medium Device_Read_Observed).

    Exit code 0 = pass, 1 = failure.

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

if ([string]::IsNullOrWhiteSpace($WorkDir)) { $WorkDir = Join-Path $env:TEMP ('pma_trace_test_' + [guid]::NewGuid().ToString('N').Substring(0,8)) }
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
Write-Host "[*] Work dir: $WorkDir" -ForegroundColor Cyan

$parserScript  = Join-Path $root 'skills\Parse-ProcmonWriteables\scripts\ParseProcmonTraceTestWritablePaths.ps1'
$analyzerScript = Join-Path $root 'skills\Analyze-ExecutionLeads\scripts\AnalyzeExecutionLeads.ps1'

# Synthetic device names (not a real vendor): key format mirrors what Windows uses.
$sysKey  = 'VID_FFFF&PID_FFFF&MI_00&COL01'   # system keyboard-class collection
$mirKey  = 'VID_FFFF&PID_FFFF&MI_00&COL03'   # vendor mirror collection
$flatKey = 'VID_FFFF&PID_FFFF&MI_01'         # shared, non-mirror
$unkKey  = 'VID_EEEE&PID_EEEE&MI_00&COL02'   # not in the catalog

function DevPath([string]$key) { '\Device\HID#' + ($key -replace '&PID_', '&PID_').Replace('&', '&') + '#8&deadbeef&0&0000' }

$traceCsv = Join-Path $WorkDir 'trace.csv'
@"
"Time of Day","Process Name","PID","Operation","Path","Result","Detail","Integrity","Impersonating"
"10:00:00.0000000","evil.exe","6001","CreateFile","$(DevPath $sysKey)","SUCCESS","Desired Access: Read Data, Disposition: Open, Options: , Attributes: n/a, ShareMode: Read, Write, AllocationSize: n/a","Medium",""
"10:00:00.1000000","evil.exe","6001","ReadFile","$(DevPath $sysKey)","SUCCESS","Offset: 0, Length: 21","Medium",""
"10:00:01.0000000","evil.exe","6001","ReadFile","$(DevPath $mirKey)","SUCCESS","Offset: 0, Length: 64","Medium",""
"10:00:02.0000000","vendoragent.exe","7001","ReadFile","$(DevPath $mirKey)","SUCCESS","Offset: 0, Length: 64","High",""
"10:00:03.0000000","evil.exe","6001","ReadFile","$(DevPath $flatKey)","SUCCESS","Offset: 0, Length: 5","Medium",""
"10:00:04.0000000","evil.exe","6001","ReadFile","$(DevPath $unkKey)","SUCCESS","Offset: 0, Length: 3","Medium",""
"10:00:05.0000000","svchost.exe","1234","WriteFile","C:\Users\Public\evil.txt","SUCCESS","Offset: 0, Length: 4","System",""
"@ | Set-Content -Path $traceCsv -Encoding UTF8

# Synthetic device catalog: static context only (this is what Probe-HidSurface produces).
$catalog = @(
    [PSCustomObject]@{ DeviceKey = $sysKey;  TlcClass = 'System'; UsagePage = '0x0001'; Usage = '0x0006'; MirrorSignature = $false; CanRead = $false; ReadableFrom = 'None'; Product = 'Synthetic Keyboard' },
    [PSCustomObject]@{ DeviceKey = $mirKey;  TlcClass = 'Shared'; UsagePage = '0xFFC0'; Usage = '0x0002'; MirrorSignature = $true;  CanRead = $true;  ReadableFrom = 'LowPriv'; Product = 'Synthetic Vendor Mirror' },
    [PSCustomObject]@{ DeviceKey = $flatKey; TlcClass = 'Shared'; UsagePage = '0xFFC2'; Usage = '0x0004'; MirrorSignature = $false; CanRead = $true;  ReadableFrom = 'LowPriv'; Product = 'Synthetic Control' }
)
$catalogPath = Join-Path $WorkDir 'hid_device_catalog.json'
$catalog | ConvertTo-Json -Depth 4 | Set-Content -Path $catalogPath -Encoding UTF8

# 1) Parse the trace
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $parserScript -CsvPath $traceCsv -OutputPath $WorkDir -Silent | Out-Null
$devPath = Join-Path $WorkDir 'device_access.json'
Assert (Test-Path $devPath) 'parser produced device_access.json'
$devRaw = Get-Content $devPath -Raw | ConvertFrom-Json
$devices = if ($devRaw -is [array]) { $devRaw } else { @($devRaw) }
Assert ($devices.Count -eq 4) "device_access.json has 4 observations (got $($devices.Count))"
Assert (@($devices | Where-Object { $_.DeviceKey -eq $sysKey }).Count -eq 1) 'DeviceKey extracted for the system collection'
Assert (@($devices | Where-Object { $_.NonPrivilegedRead -eq $true }).Count -ge 3) 'non-privileged readers tracked'

# 2) Analyze with the catalog
'[]' | Set-Content -Path (Join-Path $WorkDir 'writable_paths.json') -Encoding UTF8
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $analyzerScript -JsonFeed (Join-Path $WorkDir 'writable_paths.json') -OutputPath $WorkDir -DeviceCatalogPath $catalogPath -Silent | Out-Null
$leadsRaw = Get-Content (Join-Path $WorkDir 'high_confidence_leads.json') -Raw | ConvertFrom-Json
$leads = if ($leadsRaw -is [array]) { $leadsRaw } else { @($leadsRaw) }
$devLeads = @($leads | Where-Object { $_.ExploitPrimitive -in @('Hid_InputCapture_SystemTLC','Hid_InputCapture_SharedTLC','Device_Read_Observed') })
Assert ($devLeads.Count -eq 4) "4 device leads from 4 traced observations (got $($devLeads.Count))"

$sysLead = @($devLeads | Where-Object ExploitPrimitive -eq 'Hid_InputCapture_SystemTLC')
Assert ($sysLead.Count -eq 1 -and $sysLead[0].Severity -eq 'Critical') 'traced successful read of a system collection -> Critical canary'
Assert ($sysLead[0].Path -match [regex]::Escape($sysKey)) 'canary lead points at the system collection'

$mirLead = @($devLeads | Where-Object ExploitPrimitive -eq 'Hid_InputCapture_SharedTLC')
Assert ($mirLead.Count -eq 1 -and $mirLead[0].Severity -eq 'High') 'traced mirror read by a non-privileged process -> High mirror lead'
Assert ($mirLead[0].Processes -match 'evil\.exe') 'mirror lead names the non-privileged reader'

$flatLead = @($devLeads | Where-Object { $_.DeviceKey -eq $flatKey })
Assert ($flatLead.Count -eq 1 -and $flatLead[0].Severity -eq 'Low') 'non-mirror shared collection read -> Low Device_Read_Observed'

$unkLead = @($devLeads | Where-Object { $_.DeviceKey -eq $unkKey })
Assert ($unkLead.Count -eq 1 -and $unkLead[0].Severity -eq 'Medium') 'unclassified device read still surfaces (Medium)'

# 3) The catalog alone must not produce device leads (context is not a finding)
$clean = Join-Path $WorkDir 'catalog_only'
New-Item -ItemType Directory -Force -Path $clean | Out-Null
'[]' | Set-Content -Path (Join-Path $clean 'writable_paths.json') -Encoding UTF8
Copy-Item $catalogPath (Join-Path $clean 'hid_device_catalog.json')
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $analyzerScript -JsonFeed (Join-Path $clean 'writable_paths.json') -OutputPath $clean -Silent | Out-Null
$cleanRaw = Get-Content (Join-Path $clean 'high_confidence_leads.json') -Raw | ConvertFrom-Json
$cleanLeads = if ($null -eq $cleanRaw) { @() } elseif ($cleanRaw -is [array]) { $cleanRaw } else { @($cleanRaw) }
$cleanDev = @($cleanLeads | Where-Object { $_.ExploitPrimitive -in @('Hid_InputCapture_SystemTLC','Hid_InputCapture_SharedTLC','Device_Read_Observed') })
Assert ($cleanDev.Count -eq 0) 'catalog without a matching trace produces zero device leads'

Write-Host ""
Write-Host "Trace-device regression: $pass passed, $fail failed" -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Red' })
if (-not $KeepOutput -and $fail -eq 0) { Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue }
exit $(if ($fail -eq 0) { 0 } else { 1 })
