<#
.SYNOPSIS
    Read-only USB device inventory (Phase 5 P1): devices, composite interfaces, drivers, port location.
.DESCRIPTION
    Enumerates present USB PnP devices via CIM, extracts VID/PID/serial/interface, joins the signed
    driver (version/provider/INF) and the PnP location string, and writes usb_inventory.json.
    No device handles are opened, no reports read, nothing is modified. Degrades to an empty list
    instead of failing on hosts without USB or WMI access.

    DeviceKey matches the HID catalog convention (VID_xxxx&PID_xxxx[&MI_xx][&COLxx]) so inventory
    rows join to hid_device_catalog.json and device_handles.json.
.PARAMETER OutputPath
    Where to write usb_inventory.json. Default: .\usb_inventory.json
.PARAMETER Silent
    Suppress console output (used by the pipeline).
.EXAMPLE
    .\Get-UsbInventory.ps1 -OutputPath D:\project\usb_inventory.json -Silent
#>
#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) 'usb_inventory.json'),
    [switch]$Silent
)

$ErrorActionPreference = 'Stop'

function Write-Status([string]$Message) {
    if (-not $Silent) { Write-Host "[*] $Message" -ForegroundColor Cyan }
}

function Get-SerialFromInstance([string]$InstanceId) {
    $tail = ($InstanceId -split '\\')[-1]
    if ([string]::IsNullOrWhiteSpace($tail)) { return '' }
    # Composite instance ids look like 7&1a2b3c&0&0000 - not a serial.
    if ($tail -match '&') { return '' }
    if ($tail.Length -lt 4) { return '' }
    return $tail
}

Write-Status 'Enumerating USB PnP devices...'

$devices = New-Object System.Collections.Generic.List[object]
$pnps = @()
try {
    $pnps = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop)
} catch {
    Write-Status ('WMI enumeration failed: ' + $_.Exception.Message)
}

$drivers = @{}
try {
    foreach ($d in @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction Stop)) {
        if ($d.DeviceID) { $drivers[[string]$d.DeviceID] = $d }
    }
} catch {
    Write-Status 'Signed-driver details unavailable.'
}

$hasPnpProperty = $null -ne (Get-Command -Name Get-PnpDeviceProperty -ErrorAction SilentlyContinue)

foreach ($pnp in $pnps) {
    $instanceId = [string]$pnp.PNPDeviceID
    if ($instanceId -notmatch '^(?i)USB\\') { continue }

    $vid = ''
    $pidValue = ''
    $mi = ''
    $col = ''
    if ($instanceId -match 'VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})') {
        $vid = $matches[1].ToUpperInvariant()
        $pidValue = $matches[2].ToUpperInvariant()
    }
    if ($instanceId -match '&MI_([0-9A-Fa-f]{2})') { $mi = $matches[1].ToUpperInvariant() }
    if ($instanceId -match '&COL([0-9A-Fa-f]{2})') { $col = $matches[1].ToUpperInvariant() }

    $deviceKey = ''
    if ($vid -and $pidValue) {
        $deviceKey = 'VID_' + $vid + '&PID_' + $pidValue
        if ($mi) { $deviceKey += '&MI_' + $mi }
        if ($col) { $deviceKey += '&COL' + $col }
    }

    $location = ''
    if ($hasPnpProperty) {
        try {
            $prop = Get-PnpDeviceProperty -InstanceId $instanceId -KeyName 'DEVPKEY_Device_LocationInfo' -ErrorAction Stop
            if ($null -ne $prop -and $null -ne $prop.Data) { $location = [string]$prop.Data }
        } catch { }
    }

    $driver = $null
    if ($drivers.ContainsKey($instanceId)) { $driver = $drivers[$instanceId] }

    $row = [ordered]@{
        DeviceKey      = $deviceKey
        InstanceId     = $instanceId
        FriendlyName   = [string]$pnp.Name
        Manufacturer   = [string]$pnp.Manufacturer
        Vid            = $vid
        Pid            = $pidValue
        Serial         = (Get-SerialFromInstance $instanceId)
        Interface      = $mi
        Collection     = $col
        PnpClass       = [string]$pnp.PNPClass
        Service        = [string]$pnp.Service
        Status         = [string]$pnp.Status
        LocationInfo   = $location
        DriverVersion  = if ($driver) { [string]$driver.DriverVersion } else { '' }
        DriverProvider = if ($driver) { [string]$driver.DriverProviderName } else { '' }
        InfName        = if ($driver) { [string]$driver.InfName } else { '' }
    }
    $devices.Add([PSCustomObject]$row)
}

$byClass = [ordered]@{}
foreach ($group in ($devices | Group-Object PnpClass | Sort-Object Name)) {
    $name = [string]$group.Name
    if ([string]::IsNullOrWhiteSpace($name)) { $name = 'Unknown' }
    $byClass[$name] = $group.Count
}

$compositeCount = 0
$pairSet = @{}
foreach ($d in $devices) {
    if (-not [string]::IsNullOrWhiteSpace([string]$d.Interface)) { $compositeCount = $compositeCount + 1 }
    $k = [string]$d.DeviceKey
    if (-not [string]::IsNullOrWhiteSpace($k)) { $pairSet[$k] = 1 }
}

$deviceArray = $devices.ToArray()
$payload = [ordered]@{
    GeneratedAt = (Get-Date).ToUniversalTime().ToString('o')
    Host        = $env:COMPUTERNAME
    Count       = $devices.Count
    Composite   = $compositeCount
    Summary     = [ordered]@{
        ByClass = $byClass
        VendorProductPairs = $pairSet.Keys.Count
    }
    Devices     = $deviceArray
}

$payload | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding UTF8
Write-Status ("USB inventory: {0} device row(s) -> {1}" -f $devices.Count, $OutputPath)
