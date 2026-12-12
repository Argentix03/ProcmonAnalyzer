#requires -Version 5.1
<#
.SYNOPSIS
    Regression tests for the device-read lead path (point-in-time handle audit) and the
    read-surface enricher fixtures. No host scanning, no live devices required.

.DESCRIPTION
    Covers what the Rev 4.2 handle-audit work added:
      1. Analyzer classification of device_handles.json (mirror vs non-mirror, same-session vs
         cross-session severity, session/usage fields, generic investigation wording).
      2. EnrichReadSurfaces fixture discovery through -IncludePath (SSH key shape).
      3. Capture-NativeTrace -IncludeHidWpp manifest contents (skipped when not elevated).

.EXAMPLE
    .\Test-DeviceRead.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ('tdr_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $root | Out-Null
$script:fails = 0
function Check([bool]$cond, [string]$msg) {
    if ($cond) { Write-Host "  PASS  $msg" -ForegroundColor Green }
    else { Write-Host "  FAIL  $msg" -ForegroundColor Red; $script:fails++ }
}

try {
    # ---------------------------------------------------------------------------
    # 1. Analyzer: device_handles.json classification
    # ---------------------------------------------------------------------------
    Write-Host "[1] Analyzer classification of device_handles.json" -ForegroundColor Cyan
    $run = Join-Path $root 'analyzer'
    New-Item -ItemType Directory -Force -Path $run | Out-Null
    '[]' | Set-Content (Join-Path $run 'writable_paths.json') -Encoding UTF8

    $catalog = @{
        ReadSurfaces = @(
            @{ DeviceKey = 'VID_AAAA&PID_0001&MI_00&COL03'; UsagePage = 0xFFC0; Usage = 2; MirrorSignature = $true;  CanRead = $true; TlcClass = 'Shared'; Product = '' },
            @{ DeviceKey = 'VID_AAAA&PID_0001&MI_00&COL02'; UsagePage = 0x0C;   Usage = 1; MirrorSignature = $false; CanRead = $true; TlcClass = 'Shared'; Product = '' }
        )
    } | ConvertTo-Json -Depth 5
    $catalog | Set-Content (Join-Path $run 'hid_device_catalog.json') -Encoding UTF8

    $dha = @{
        GeneratedAt = '2026-01-01T00:00:00Z'
        Elevated = $true
        ConsoleSessionId = 1
        Sessions = @(
            @{ Id = 1; Name = 'Console'; State = 'Active'; User = 'TEST\console' },
            @{ Id = 2; Name = 'RDP-Tcp#3'; State = 'Active'; User = 'TEST\admin' }
        )
        DeviceHandles = @(
            @{ ProcessName = 'same.exe';   ProcessId = 101; Integrity = 'Medium'; SessionId = 1; SessionUser = 'TEST\console'; SameSessionAsConsole = $true;  GrantedAccess = '0x0012019F'; ReadAccess = $true;  DeviceKey = 'VID_AAAA&PID_0001&MI_00&COL03'; ObjectName = '\Device\00000001' },
            @{ ProcessName = 'cross.exe';  ProcessId = 102; Integrity = 'Medium'; SessionId = 2; SessionUser = 'TEST\admin';   SameSessionAsConsole = $false; GrantedAccess = '0x0012019F'; ReadAccess = $true;  DeviceKey = 'VID_AAAA&PID_0001&MI_00&COL03'; ObjectName = '\Device\00000001' },
            @{ ProcessName = 'system.exe'; ProcessId = 4;   Integrity = 'System'; SessionId = 1; SessionUser = 'TEST\console'; SameSessionAsConsole = $true;  GrantedAccess = '0x0012019F'; ReadAccess = $true;  DeviceKey = 'VID_AAAA&PID_0001&MI_00&COL03'; ObjectName = '\Device\00000001' },
            @{ ProcessName = 'other.exe';  ProcessId = 103; Integrity = 'Medium'; SessionId = 1; SessionUser = 'TEST\console'; SameSessionAsConsole = $true;  GrantedAccess = '0x00120089'; ReadAccess = $true;  DeviceKey = 'VID_AAAA&PID_0001&MI_00&COL02'; ObjectName = '\Device\00000002' }
        )
    } | ConvertTo-Json -Depth 5
    $dha | Set-Content (Join-Path $run 'device_handles.json') -Encoding UTF8

    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'skills\Analyze-ExecutionLeads\scripts\AnalyzeExecutionLeads.ps1') -JsonFeed (Join-Path $run 'writable_paths.json') -OutputPath $run -Silent | Out-Null
    Check ($LASTEXITCODE -eq 0) 'analyzer exited 0'
    # PS 5.1 ConvertFrom-Json returns the array as one object; normalise before counting.
    $leadsRaw = Get-Content (Join-Path $run 'high_confidence_leads.json') -Raw | ConvertFrom-Json
    $leads = @($leadsRaw)
    if ($leads.Count -eq 1 -and $leads[0] -is [array]) { $leads = @($leads[0]) }
    Check ($leads.Count -eq 4) ('4 device leads emitted (got ' + $leads.Count + ')')

    $same  = $leads | Where-Object { $_.Processes -like 'same.exe*' } | Select-Object -First 1
    $cross = $leads | Where-Object { $_.Processes -like 'cross.exe*' } | Select-Object -First 1
    $sys   = $leads | Where-Object { $_.Processes -like 'system.exe*' } | Select-Object -First 1
    $other = $leads | Where-Object { $_.Processes -like 'other.exe*' } | Select-Object -First 1

    Check ($same.ExploitPrimitive -eq 'Hid_Device_Handle_Read') 'mirror handle -> Hid_Device_Handle_Read'
    Check ($same.Severity -eq 'Medium') 'same-session non-privileged mirror -> Medium'
    Check ($cross.Severity -eq 'High') 'cross-session mirror -> High'
    Check ($sys.Severity -eq 'Low') 'privileged mirror holder -> Low'
    Check ($other.ExploitPrimitive -eq 'Device_Handle_Read') 'non-mirror -> Device_Handle_Read'
    Check ($same.SessionScope -like 'Same session*') 'SessionScope names same-session'
    Check ($cross.SessionScope -like 'Cross-session*') 'SessionScope names cross-session'
    Check ($same.InputClass -like '*mirror heuristic*') 'InputClass classifies the vendor mirror'
    Check ($same.DeviceUsagePage -eq '0xFFC0' -and $same.DeviceUsage -eq '0x0002') 'usage page/usage carried on the lead'
    Check ($same.HolderSessionId -eq 1 -and $same.ConsoleSessionId -eq 1) 'holder/console session ids carried'
    Check ($same.HolderSessionUser -eq 'TEST\console' -and $same.ConsoleSessionUser -eq 'TEST\console') 'session users carried'
    Check ($cross.CrossUser -eq $true) 'cross-user flag set for a different session user'
    Check ($cross.SessionScope -match 'DIFFERENT USER') 'cross-user named in SessionScope'
    Check ($same.DetailedReason -match 'DATA CLASS' -and $same.DetailedReason -match 'SCOPE' -and $same.DetailedReason -match 'BOUNDARY') 'reasoning asks data-class/scope/boundary'
    Check ($same.DetailedReason -notmatch '(?i)malicious') 'reasoning does not ask about malware intent'
    Check ($same.Provenance -eq 'handle-audit-elevated') 'provenance labels the evidence class'

    # Catalog alone must produce zero device leads (trace-driven contract).
    $solo = Join-Path $root 'catalog-only'
    New-Item -ItemType Directory -Force -Path $solo | Out-Null
    '[]' | Set-Content (Join-Path $solo 'writable_paths.json') -Encoding UTF8
    Copy-Item (Join-Path $run 'hid_device_catalog.json') $solo -Force
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'skills\Analyze-ExecutionLeads\scripts\AnalyzeExecutionLeads.ps1') -JsonFeed (Join-Path $solo 'writable_paths.json') -OutputPath $solo -Silent | Out-Null
    $soloRaw = Get-Content (Join-Path $solo 'high_confidence_leads.json') -Raw | ConvertFrom-Json
    $soloLeads = @($soloRaw)
    if ($soloLeads.Count -eq 1 -and $soloLeads[0] -is [array]) { $soloLeads = @($soloLeads[0]) }
    Check ($soloLeads.Count -eq 0) 'catalog alone yields zero leads'

    # ---------------------------------------------------------------------------
    # 2. Enricher: fixture discovery through -IncludePath
    # ---------------------------------------------------------------------------
    Write-Host "[2] EnrichReadSurfaces fixture discovery" -ForegroundColor Cyan
    $fx = Join-Path $root 'fixture'
    New-Item -ItemType Directory -Force -Path $fx | Out-Null
    $key = Join-Path $fx 'id_rsa'
    "-----BEGIN RSA PRIVATE KEY-----`nMIIEowIBAAKCAQEAfixture`n-----END RSA PRIVATE KEY-----" | Set-Content $key -Encoding ascii
    & icacls.exe $fx /grant '*S-1-1-0:(OI)(CI)R' /T 2>&1 | Out-Null
    $audit = Join-Path $root 'audit.json'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'skills\Enrich-ReadSurfaces\scripts\EnrichReadSurfaces.ps1') -OutputPath $audit -IncludePath $fx -SkipRegistry -Silent | Out-Null
    $a = Get-Content $audit -Raw | ConvertFrom-Json
    $hit = @($a.ReadSurfaces) | Where-Object { $_.SecretClass -eq 'SSHPrivateKey' } | Select-Object -First 1
    Check ($null -ne $hit) 'SSH key fixture classified as SSHPrivateKey'
    Check ($a.DirectLeadCount -ge 1) 'fixture produced a direct lead'

    # ---------------------------------------------------------------------------
    # 3. Capture script: -IncludeHidWpp manifest
    # ---------------------------------------------------------------------------
    Write-Host "[3] Capture-NativeTrace -IncludeHidWpp" -ForegroundColor Cyan
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $elevated) {
        Write-Host "  SKIP  not elevated" -ForegroundColor Yellow
    } else {
        $etl = Join-Path $root 'cap.etl'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'skills\Capture-NativeTrace\scripts\CaptureNativeTrace.ps1') -Start -IncludeHidWpp -OutputPath $etl -TraceName 'DeviceReadTestTrace' | Out-Null
        $manifest = Get-Content (Join-Path $root 'etw_providers.txt') -Raw -ErrorAction SilentlyContinue
        Check ($manifest -match '47c779cd-4efd-49d7-9b10-9f16e5c25d06') 'hidclass WPP GUID in manifest'
        Check ($manifest -match '896f2806-9d0e-4d5f-aa25-7acdbf4eaf2c') 'hidusb WPP GUID in manifest'
        Check ((Test-Path $etl) -and (Get-Item $etl).Length -gt 0) 'ETL written'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'skills\Capture-NativeTrace\scripts\CaptureNativeTrace.ps1') -Stop -OutputPath $etl -TraceName 'DeviceReadTestTrace' | Out-Null
    }

    # ---------------------------------------------------------------------------
    # 4. Parser: Module 5 CSV with a HID interface path joins by DeviceKey
    # ---------------------------------------------------------------------------
    Write-Host "[4] Parser device path with VID/PID" -ForegroundColor Cyan
    $pdir = Join-Path $root 'parser'
    New-Item -ItemType Directory -Force -Path $pdir | Out-Null
    $csvPath = Join-Path $pdir 'DeviceTrace.csv'
    $hdr = '"Time of Day","Process Name","PID","Operation","Path","Result","Detail","Integrity","Impersonating"'
    $row = '"12:00:00.0000000","test.exe","1234","CreateFile","HID#VID_AAAA&PID_0001&MI_00&COL03#8&1&0&0002#{4d1e55b2-f16f-11cf-88cb-001111000030}","SUCCESS","Integrity: Unknown | Module5 HID filter create","Unknown","Unknown"'
    @($hdr, $row) | Set-Content $csvPath -Encoding UTF8
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'skills\Parse-ProcmonWriteables\scripts\ParseProcmonTraceTestWritablePaths.ps1') -CsvPath $csvPath -OutputPath $pdir -Silent | Out-Null
    $da = Join-Path $pdir 'device_access.json'
    $entry = $null
    if (Test-Path $da) {
        $raw = Get-Content $da -Raw | ConvertFrom-Json
        $arr = @($raw); if ($arr.Count -eq 1 -and $arr[0] -is [array]) { $arr = @($arr[0]) }
        $entry = $arr | Where-Object { $_.DeviceKey } | Select-Object -First 1
    }
    Check ($null -ne $entry) 'device_access entry produced for HID interface path'
    if ($null -ne $entry) {
        Check ($entry.DeviceKey -eq 'VID_AAAA&PID_0001&MI_00&COL03') ('DeviceKey extracted (' + $entry.DeviceKey + ')')
        Check ($entry.AnyRead -eq $true) 'device entry marked as a read'
    }

    Write-Host ""
    if ($script:fails -eq 0) { Write-Host "Device-read regression: all passed" -ForegroundColor Green; exit 0 }
    Write-Host ("Device-read regression: {0} failed" -f $script:fails) -ForegroundColor Red
    exit 1
}
finally {
    Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
}
