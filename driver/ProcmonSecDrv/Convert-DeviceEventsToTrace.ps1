#requires -Version 5.1
<#
.SYNOPSIS
    Drain Module 5 device-handle events from ProcmonSecDrv.sys and write them as a Procmon-style
    CSV that the parser already understands (Operation=CreateFile, Path=\Device\HID#...), plus
    the raw event JSON.

.DESCRIPTION
    Module 5 registers ObRegisterCallbacks on IoFileObjectType for OB_OPERATION_HANDLE_CREATE and
    records HID-class device opens (caller PID/TID, desired access, device type, device name).
    This script drains the ring buffer for a bounded window and converts the records into
    synthetic trace rows so `ParseProcmonTraceTestWritablePaths.ps1` can classify them into
    `device_access.json` exactly like a real Procmon capture.

    Requires the driver to be loaded (see Install-ProcmonSecDrvInVM.ps1) and the caller to hold
    SeDebugPrivilege (the driver's IRP_MJ_CREATE gate).

.PARAMETER Seconds
    Collection window. Default 15.

.PARAMETER CsvPath
    Output CSV (Procmon-compatible columns). Default .\DeviceTrace.csv

.PARAMETER JsonPath
    Raw event JSON. Default .\device_events.json

.EXAMPLE
    .\Convert-DeviceEventsToTrace.ps1 -Seconds 20 -CsvPath .\DeviceTrace.csv
#>
[CmdletBinding()]
param(
    [int]$Seconds = 15,
    [string]$CsvPath = '.\DeviceTrace.csv',
    [string]$JsonPath = '.\device_events.json'
)

$ErrorActionPreference = 'Stop'
$client = Join-Path $PSScriptRoot 'Invoke-ProcmonSecDrvClient.ps1'
if (-not (Test-Path $client)) { throw "Client script not found: $client" }
. $client

$ping = Test-ProcmonSecDrvConnection
if (-not $ping.Connected) { throw "Driver not reachable (\.\ProcmonSecDrv). Load ProcmonSecDrv.sys first." }
if (-not $ping.FileCallbacksActive -and $ping.FilterDeviceCount -le 0) {
    Write-Host ("[!] Module 5 telemetry inactive: ObRegisterCallbacks status 0x{0:X8}; HID filters attached {1}." -f $ping.FileCallbackStatus, $ping.FilterDeviceCount) -ForegroundColor Red
    Write-Host ("    driver lookup \Driver\HidClass: 0x{0:X8}; device objects found: {1}; attach failures: {2}" -f $ping.FilterDriverStatus, $ping.FilterDevicesFound, $ping.FilterAttachFailures) -ForegroundColor Yellow
    Write-Host "    If 'device objects found' is 0, this guest exposes no HidClass devices (Get-PnpDevice -Class HIDClass)." -ForegroundColor Yellow
    exit 2
}
if ($ping.FilterDeviceCount -gt 0) {
    Write-Host ("[*] Module 5 via HID filters: {0} device(s) attached (IoFileObjectType rejected, status 0x{1:X8})." -f $ping.FilterDeviceCount, $ping.FileCallbackStatus) -ForegroundColor Cyan
}

Write-Host ("[*] Draining device-handle events for {0}s (Module 5 active)..." -f $Seconds) -ForegroundColor Cyan
$all = New-Object System.Collections.Generic.List[object]
$deadline = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $deadline) {
    foreach ($ev in @(Receive-KernelDeviceEvents)) { $all.Add($ev) }
    Start-Sleep -Milliseconds 250
}
Write-Host ("[+] Collected {0} device-open event(s)." -f $all.Count) -ForegroundColor Green

$names = @{}
function Get-Name([uint32]$id) {
    if ($names.ContainsKey($id)) { return $names[$id] }
    $n = "PID_$id"
    try { $n = (Get-Process -Id $id -ErrorAction Stop).ProcessName + ".exe" } catch { }
    $names[$id] = $n
    return $n
}

$rows = foreach ($e in $all) {
    $ts = try { [DateTime]::FromFileTime([int64]$e.TimestampFileTime).ToString('HH:mm:ss.fffffff') } catch { '' }
    # Prefer the interface symbolic link (it carries HID#VID_...&COLxx on real hardware) so the
    # parser can join the event to the catalog by DeviceKey; fall back to the device object name.
    $iface = [string]$e.InterfacePath
    $devName = [string]$e.DeviceName
    # Prefer the interface link when it carries VID/PID (real hardware: HID#VID_...&COLxx),
    # because that is what the catalog joins on. Otherwise the device-object name is used.
    $ifaceStripped = $iface -replace '^\\\?\?\\', ''
    if ($iface -match '(?i)VID_[0-9A-F]{4}&PID_[0-9A-F]{4}') {
        $path = $ifaceStripped
    } elseif ($devName -match '^\\Device\\') {
        $path = $devName
    } elseif ($iface) {
        $path = ($iface -replace '^\\\?\?\\', '\\?\')
    } else {
        $path = $devName
    }
    [PSCustomObject]@{
        'Time of Day'   = $ts
        'Process Name'  = (Get-Name ([uint32]$e.CallerPid))
        'PID'           = $e.CallerPid
        'Operation'     = 'CreateFile'
        'Path'          = $path
        'Result'        = 'SUCCESS'
        'Detail'        = ('Integrity: Unknown | Module5 HID filter create | DesiredAccess=0x{0:X8} DeviceType=0x{1:X} DeviceObject={2} Interface={3}' -f $e.DesiredAccess, $e.DeviceType, $devName, $iface)
        'Integrity'     = 'Unknown'
        'Impersonating' = 'Unknown'
    }
}

if ($rows) {
    $rows | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "[+] CSV: $CsvPath ($(@($rows).Count) rows)" -ForegroundColor Green
} else {
    Write-Host "[!] No events captured. Open a HID device (e.g. Probe-HidSurface) while this runs." -ForegroundColor Yellow
}
if ($all.Count -gt 0) {
    $all | ConvertTo-Json -Depth 4 | Out-File -FilePath $JsonPath -Encoding UTF8
    Write-Host "[+] Raw events: $JsonPath" -ForegroundColor Green
}
