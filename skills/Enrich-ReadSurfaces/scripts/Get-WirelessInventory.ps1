#requires -Version 5.1
<#
.SYNOPSIS
    Bluetooth / WLAN inventory (read-only, no trace).

.DESCRIPTION
    Host-state inventory that is useful on its own and feeds the device read-surface work:

      Bluetooth - adapters, paired/connected devices, transport (classic vs LE) and the
                  Bluetooth service class (HID, audio, OBEX, SPP, ...). BT HID devices are
                  also HID collections, so they appear in the HID catalog; this inventory adds
                  the bond/service context the HID layer does not see.
      WLAN      - interfaces and saved profiles: SSID, authentication, cipher, whether key
                  material is present (never the key itself), auto-connect settings.

    Designed to degrade to EMPTY, never to fail: a host without Bluetooth or WiFi returns
    empty arrays plus a Note, and the caller keeps working. WiFi parsing is code-complete but
    untested on this host (no WLAN adapter); fix-forward when real gear is present.

.PARAMETER OutputPath
    JSON output. Default: .\wireless_inventory.json

.EXAMPLE
    .\Get-WirelessInventory.ps1 -OutputPath .\wireless_inventory.json
#>
[CmdletBinding()]
param(
    [string]$OutputPath = '.\wireless_inventory.json',
    [switch]$Silent
)

$ErrorActionPreference = 'SilentlyContinue'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$notes = New-Object System.Collections.Generic.List[string]

# Bluetooth service class GUIDs (subset that matters for a security review).
$btServices = @{
    '00001124' = 'HID'
    '00001812' = 'HID over GATT'
    '00001105' = 'OBEX Object Push'
    '00001106' = 'OBEX File Transfer'
    '00001101' = 'Serial Port (SPP)'
    '0000110A' = 'Audio Source'
    '0000110B' = 'Audio Sink'
    '0000110C' = 'A/V Remote Control Target'
    '0000110D' = 'A2DP'
    '0000110E' = 'A/V Remote Control'
    '00001108' = 'Headset'
    '00001112' = 'Headset Audio Gateway'
    '0000111E' = 'Handsfree'
    '0000111F' = 'Handsfree Audio Gateway'
    '00001200' = 'PnP Information'
    '00001800' = 'Generic Access'
    '00001801' = 'Generic Attribute'
    '0000180A' = 'Device Information'
    '0000180F' = 'Battery'
}

function Get-BtDeviceKey([string]$id) {
    if ($id -match '(?i)VID&([0-9A-F]{6,8})_PID&([0-9A-F]{4})') { return 'BT:VID&' + $matches[1].ToUpperInvariant() + '_PID&' + $matches[2].ToUpperInvariant() }
    if ($id -match '(?i)(?:DEV_|_)([0-9A-F]{12})(?:\\|$)') { return 'BT:DEV_' + $matches[1].ToUpperInvariant() }
    return ''
}

$btDevices = New-Object System.Collections.Generic.List[PSCustomObject]
$btAdapter = $null
try {
    $bt = @(Get-PnpDevice -Class Bluetooth -ErrorAction Stop)
    foreach ($d in $bt) {
        $id = [string]$d.InstanceId
        if ([string]::IsNullOrWhiteSpace($id)) { continue }
        $kind = if ($id -match '(?i)^BTHLE\\|^BTHLEDEVICE\\') { 'LE' } elseif ($id -match '(?i)^BTHENUM\\') { 'Classic' } elseif ($id -match '(?i)^USB\\') { 'Adapter' } else { 'Other' }
        if ($kind -eq 'Adapter') {
            if ($null -eq $btAdapter) { $btAdapter = [PSCustomObject]@{ Name = [string]$d.FriendlyName; InstanceId = $id; Status = [string]$d.Status } }
            continue
        }
        if ($kind -eq 'Other') { continue }
        $svc = ''
        if ($id -match '(?i)\{([0-9A-F]{8})-0000-1000-8000-00805F9B34FB\}') {
            $g = $matches[1].ToUpperInvariant()
            if ($btServices.ContainsKey($g)) { $svc = $btServices[$g] }
        }
        $btDevices.Add([PSCustomObject]@{
            Name      = [string]$d.FriendlyName
            Status    = [string]$d.Status
            Transport = $kind
            Service   = $svc
            DeviceKey = (Get-BtDeviceKey $id)
            InstanceId = $id
        })
    }
} catch {
    $notes.Add('Bluetooth enumeration failed: ' + $_.Exception.Message)
}

# WLAN: netsh is present on every Windows, but a host without a wireless adapter returns nothing.
$wlanInterfaces = New-Object System.Collections.Generic.List[PSCustomObject]
$wlanProfiles = New-Object System.Collections.Generic.List[PSCustomObject]
try {
    $ifText = & netsh.exe wlan show interfaces 2>$null | Out-String
    if ($ifText -match '(?i)There is no wireless interface') {
        $notes.Add('No wireless interface on this host (netsh reported none).')
    } else {
        foreach ($block in ($ifText -split "`r?`n`r?`n")) {
            if ($block -notmatch '(?i)Name\s*:\s*(.+)') { continue }
            $iface = [PSCustomObject]@{
                Name = $matches[1].Trim(); State = ''; SSID = ''; BSSID = ''; Authentication = ''; Cipher = ''
            }
            if ($block -match '(?i)State\s*:\s*(.+)') { $iface.State = $matches[1].Trim() }
            if ($block -match '(?i)SSID\s*:\s*(.+)') { $iface.SSID = $matches[1].Trim() }
            if ($block -match '(?i)BSSID\s*:\s*(.+)') { $iface.BSSID = $matches[1].Trim() }
            if ($block -match '(?i)Authentication\s*:\s*(.+)') { $iface.Authentication = $matches[1].Trim() }
            if ($block -match '(?i)Cipher\s*:\s*(.+)') { $iface.Cipher = $matches[1].Trim() }
            if ($iface.Name -and $iface.Name -notmatch '^\s*$') { $wlanInterfaces.Add($iface) }
        }
    }

    $profText = & netsh.exe wlan show profiles 2>$null | Out-String
    $names = [regex]::Matches($profText, '(?im)All User Profile\s*:\s*(.+)$') | ForEach-Object { $_.Groups[1].Value.Trim() }
    foreach ($n in ($names | Sort-Object -Unique)) {
        if ([string]::IsNullOrWhiteSpace($n)) { continue }
        $p = [PSCustomObject]@{
            SSID = $n; Authentication = ''; Cipher = ''; KeyPresent = $null; AutoConnect = $null; ProfileXml = ''
        }
        $detail = & netsh.exe wlan show profile name="$n" 2>$null | Out-String
        if ($detail -match '(?i)Authentication\s*:\s*(.+)') { $p.Authentication = $matches[1].Trim() }
        if ($detail -match '(?i)Cipher\s*:\s*(.+)') { $p.Cipher = $matches[1].Trim() }
        if ($detail -match '(?i)Security key\s*:\s*(Present|Absent)') { $p.KeyPresent = ($matches[1] -eq 'Present') }
        # Profile XML carries autoConnect/connectionType; XML is usually admin-readable only.
        try {
            $xmlPath = Get-ChildItem 'C:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces' -Recurse -Filter '*.xml' -ErrorAction SilentlyContinue |
                Where-Object { (Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue) -match [regex]::Escape('<name>' + $n + '</name>') } |
                Select-Object -First 1
            if ($xmlPath) {
                $p.ProfileXml = $xmlPath.FullName
                $x = [xml](Get-Content $xmlPath.FullName -Raw)
                $ac = $x.WLANProfile.MSM.connectivity.autoConnect
                if ($ac) { $p.AutoConnect = ($ac -match '(?i)true') }
            }
        } catch { }
        $wlanProfiles.Add($p)
    }
} catch {
    $notes.Add('WLAN enumeration failed: ' + $_.Exception.Message)
}

if ($wlanInterfaces.Count -eq 0 -and $wlanProfiles.Count -eq 0 -and -not ($notes -match 'No wireless')) {
    $notes.Add('No WLAN data returned (no adapter or WLAN service stopped).')
}
if ($btDevices.Count -eq 0 -and $null -eq $btAdapter) { $notes.Add('No Bluetooth adapter or paired devices found.') }

$sw.Stop()
$out = [PSCustomObject]@{
    GeneratedAt = (Get-Date).ToString('o')
    ElapsedSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    Bluetooth = [PSCustomObject]@{
        Adapter = $btAdapter
        Devices = @($btDevices)
        Count = $btDevices.Count
    }
    Wlan = [PSCustomObject]@{
        Interfaces = @($wlanInterfaces)
        Profiles = @($wlanProfiles)
        InterfaceCount = $wlanInterfaces.Count
        ProfileCount = $wlanProfiles.Count
    }
    Notes = @($notes)
    Note = 'Read-only inventory. WLAN key material is never read; KeyPresent only reports whether a key exists.'
}

$dir = Split-Path -Parent $OutputPath
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$out | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding UTF8

if (-not $Silent) {
    Write-Host ("[+] Wireless inventory: {0} BT device(s), {1} WLAN interface(s), {2} profile(s)." -f $btDevices.Count, $wlanInterfaces.Count, $wlanProfiles.Count) -ForegroundColor Green
    foreach ($n in $notes) { Write-Host "    $n" -ForegroundColor Yellow }
    Write-Host "    Exported to: $OutputPath" -ForegroundColor Cyan
}
