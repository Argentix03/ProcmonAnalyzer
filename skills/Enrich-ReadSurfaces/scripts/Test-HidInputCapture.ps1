#requires -Version 5.1
<#
.SYNOPSIS
    VM-GATED dynamic HID capture verifier. Proves (or refutes) that a readable HID collection
    emits input reports, and that those reports change while keys are pressed.

.DESCRIPTION
    This is the ONLY script in the read-surface family allowed to READ device reports. It is
    therefore hard-gated:

      1. It refuses to run without -AcknowledgeSnapshottedVM.
      2. It detects whether the host looks virtualised and refuses on a physical host unless
         -Force is supplied (it still prints a warning).
      3. Capture is bounded by -DurationSeconds and -MaxBytes.
      4. It never decodes keystrokes into text. It records report IDs, lengths and hex payloads
         so a human can verify; the hex is the evidence, not a keymap.

    Use it on a snapshotted test VM with SYNTHETIC input only (e.g. type "zzq-test-1234").
    Never run it on a host where real credentials are typed.

.PARAMETER InstanceId
    HID device instance id, e.g. "HID\VID_xxxx&PID_xxxx&MI_00&COL03\8&...&0&0002".
    Mutually exclusive with -InterfacePath.

.PARAMETER InterfacePath
    Full device interface path (\\?\HID#...#{guid}) if you already have it.

.PARAMETER DurationSeconds
    Capture window per phase. Default 20.

.PARAMETER MaxBytes
    Hard cap on captured payload bytes. Default 8192.

.PARAMETER Correlate
    Two-phase mode: capture a quiet baseline, prompt you to type, capture again, and report
    whether the payload set changed. This is the one-bit-per-key / mirror test.

.PARAMETER CsvPath
    Optional CSV of each report (timestamp, phase, reportId, length, hex).

.EXAMPLE
    .\Test-HidInputCapture.ps1 -InstanceId 'HID\VID_xxxx&PID_xxxx&MI_00&COL03\8&...&0&0002' -Correlate -AcknowledgeSnapshottedVM
#>
[CmdletBinding(DefaultParameterSetName = 'ById')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'ById')]
    [string]$InstanceId,

    [Parameter(Mandatory = $true, ParameterSetName = 'ByPath')]
    [string]$InterfacePath,

    [int]$DurationSeconds = 20,
    [int]$MaxBytes = 8192,
    [switch]$Correlate,
    [string]$CsvPath,
    [string]$OutputPath = '.\hid_capture_evidence.json',
    [switch]$AcknowledgeSnapshottedVM,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# ── Safety gates ───────────────────────────────────────────────────────────────
if (-not $AcknowledgeSnapshottedVM) {
    Write-Host "[!] Refusing to run: this script reads device input reports." -ForegroundColor Red
    Write-Host "    Run it only on a snapshotted test VM with synthetic input, then re-run with" -ForegroundColor Yellow
    Write-Host "    -AcknowledgeSnapshottedVM." -ForegroundColor Yellow
    exit 2
}

$vmHint = ''
try {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $vmHint = "$($cs.Manufacturer) $($cs.Model) $($bios.SerialNumber)"
} catch {}
$looksVirtual = $vmHint -match '(?i)(vmware|virtualbox|virtual machine|hyper-v|qemu|xen|parallels|kvm|innotek)'
if (-not $looksVirtual -and -not $Force) {
    Write-Host "[!] Refusing to run: host does not look virtualised ($vmHint)." -ForegroundColor Red
    Write-Host "    This capture can record real input. Use a VM, or pass -Force only on a disposable host." -ForegroundColor Yellow
    exit 3
}
if (-not $looksVirtual -and $Force) {
    Write-Host "[!] WARNING: -Force on a non-virtualised host. Capture is bounded but input is real." -ForegroundColor Red
}

# ── Resolve the interface path ─────────────────────────────────────────────────
$cs2 = @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class HidCaptureNative {
    [DllImport("hid.dll")] public static extern void HidD_GetHidGuid(out Guid g);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr SetupDiGetClassDevs(ref Guid g, IntPtr e, IntPtr h, uint f);
    [DllImport("setupapi.dll", SetLastError=true)] public static extern bool SetupDiDestroyDeviceInfoList(IntPtr h);
    [DllImport("setupapi.dll", SetLastError=true)]
    public static extern bool SetupDiEnumDeviceInterfaces(IntPtr h, IntPtr d, ref Guid g, uint i, ref SP_DEVICE_INTERFACE_DATA data);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr h, ref SP_DEVICE_INTERFACE_DATA d, IntPtr det, uint sz, out uint need, IntPtr devInfo);
    [StructLayout(LayoutKind.Sequential)]
    public struct SP_DEVICE_INTERFACE_DATA { public uint cbSize; public Guid InterfaceClassGuid; public uint Flags; public IntPtr Reserved; }

    public static string FindByInstance(string instance) {
        Guid hid; HidD_GetHidGuid(out hid);
        IntPtr h = SetupDiGetClassDevs(ref hid, IntPtr.Zero, IntPtr.Zero, 0x12);
        if (h == new IntPtr(-1)) return "";
        try {
            for (uint i = 0; ; i++) {
                var d = new SP_DEVICE_INTERFACE_DATA();
                d.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVICE_INTERFACE_DATA));
                if (!SetupDiEnumDeviceInterfaces(h, IntPtr.Zero, ref hid, i, ref d)) break;
                uint need; SetupDiGetDeviceInterfaceDetail(h, ref d, IntPtr.Zero, 0, out need, IntPtr.Zero);
                if (need == 0) continue;
                IntPtr buf = Marshal.AllocHGlobal((int)need);
                try {
                    Marshal.WriteInt32(buf, 0, IntPtr.Size == 8 ? 8 : 6);
                    if (!SetupDiGetDeviceInterfaceDetail(h, ref d, buf, need, out need, IntPtr.Zero)) continue;
                    string p = Marshal.PtrToStringUni(new IntPtr(buf.ToInt64() + 4));
                    string s = p.StartsWith(@"\\?\") ? p.Substring(4) : p;
                    int gpos = s.LastIndexOf('#');
                    if (gpos > 0) s = s.Substring(0, gpos);
                    string[] parts = s.Split('#');
                    if (parts.Length >= 3) {
                        string inst = parts[0] + "\\" + parts[1] + "\\" + parts[2];
                        if (string.Equals(inst, instance, StringComparison.OrdinalIgnoreCase)) return p;
                    }
                } finally { Marshal.FreeHGlobal(buf); }
            }
            return "";
        } finally { SetupDiDestroyDeviceInfoList(h); }
    }
}
"@
Add-Type -TypeDefinition $cs2 -Language CSharp

$targetPath = if ($PSCmdlet.ParameterSetName -eq 'ByPath') { $InterfacePath } else { [HidCaptureNative]::FindByInstance($InstanceId) }
if ([string]::IsNullOrWhiteSpace($targetPath)) {
    Write-Host "[!] Device interface not found for the supplied identifier." -ForegroundColor Red
    exit 4
}

Write-Host "[*] Target collection: $targetPath" -ForegroundColor Cyan
Write-Host "[*] Capture window: ${DurationSeconds}s per phase, max $MaxBytes bytes, no key decoding." -ForegroundColor Cyan

# ── Capture engine ────────────────────────────────────────────────────────────
function Read-HidReports {
    param([string]$Path, [int]$Seconds, [int]$ByteCap, [string]$Phase)
    $fs = New-Object System.IO.FileStream(
        $Path,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite,
        4096,
        [System.IO.FileOptions]::Asynchronous)
    $buf = New-Object byte[] 1024
    $reports = New-Object System.Collections.Generic.List[object]
    $captured = 0
    $deadline = (Get-Date).AddSeconds($Seconds)
    try {
        $task = $null
        while ((Get-Date) -lt $deadline -and $captured -lt $ByteCap) {
            if ($null -eq $task) { $task = $fs.ReadAsync($buf, 0, $buf.Length) }
            if (-not $task.Wait(250)) { continue }
            $n = $task.Result
            $task = $null
            if ($n -le 0) { continue }
            $hex = -join ($buf[0..([Math]::Min($n,64)-1)] | ForEach-Object { $_.ToString('x2') })
            $reports.Add([PSCustomObject]@{ Phase = $Phase; Timestamp = (Get-Date).ToString('o'); ReportId = ('0x{0:x2}' -f $buf[0]); Length = $n; Hex = $hex })
            $captured += $n
        }
        if ($null -ne $task) { try { $fs.Dispose() } catch {} }
    } finally {
        try { $fs.Dispose() } catch {}
    }
    return [PSCustomObject]@{ Reports = $reports; CapturedBytes = $captured }
}

$all = New-Object System.Collections.Generic.List[object]
if ($Correlate) {
    Write-Host "[*] Phase 1/2: quiet baseline. Do NOT type." -ForegroundColor Yellow
    $p1 = Read-HidReports -Path $targetPath -Seconds $DurationSeconds -ByteCap ([int]($MaxBytes/2)) -Phase 'baseline'
    $all.AddRange($p1.Reports)
    Write-Host "[*] Phase 2/2: TYPE a synthetic string now (e.g. zzq-test-1234), and only that." -ForegroundColor Yellow
    Start-Sleep -Seconds 2
    $p2 = Read-HidReports -Path $targetPath -Seconds $DurationSeconds -ByteCap ([int]($MaxBytes/2)) -Phase 'typed'
    $all.AddRange($p2.Reports)
} else {
    $p1 = Read-HidReports -Path $targetPath -Seconds $DurationSeconds -ByteCap $MaxBytes -Phase 'capture'
    $all.AddRange($p1.Reports)
}

$baselineSet = @($all | Where-Object Phase -eq 'baseline' | Select-Object -ExpandProperty Hex -Unique)
$typedSet    = @($all | Where-Object Phase -eq 'typed'    | Select-Object -ExpandProperty Hex -Unique)
$changed = if ($Correlate) { (@($typedSet | Where-Object { $baselineSet -notcontains $_ }).Count -gt 0) } else { $null }

$summary = [PSCustomObject]@{
    GeneratedAt      = (Get-Date).ToString('o')
    Host             = $vmHint
    TargetPath       = $targetPath
    Phases           = if ($Correlate) { @('baseline','typed') } else { @('capture') }
    ReportCount      = $all.Count
    DistinctPayloads = @($all | Select-Object -ExpandProperty Hex -Unique).Count
    ReportIds        = @($all | Select-Object -ExpandProperty ReportId -Unique)
    Lengths          = @($all | Select-Object -ExpandProperty Length -Unique)
    BaselineDistinct = $baselineSet.Count
    TypedDistinct    = $typedSet.Count
    ReportsChangedWhileTyping = $changed
    Verdict          = if ($Correlate) {
                           if ($changed) { 'INPUT-CAPTURE-CONFIRMED (payload set changed while typing)' }
                           else { 'NOT-CONFIRMED (no payload change observed; retry with a longer window or a different collection)' }
                       } else { 'CAPTURED-ONLY (run with -Correlate to test input capture)' }
    Note             = 'Payloads are raw report bytes; no keystroke decoding was attempted. Synthetic input only.'
    Reports          = @($all)
}

$summary | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutputPath -Encoding UTF8
if ($CsvPath) { $all | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8 }

Write-Host ""
Write-Host "[+] Evidence written to $OutputPath" -ForegroundColor Green
Write-Host "    Reports: $($summary.ReportCount)  distinct payloads: $($summary.DistinctPayloads)  ids: $($summary.ReportIds -join ',')" -ForegroundColor Cyan
Write-Host "    Verdict: $($summary.Verdict)" -ForegroundColor $(if ($changed) { 'Red' } else { 'Yellow' })
Write-Host ""
Write-Host "Secure-desktop test (manual, on the VM):" -ForegroundColor Yellow
Write-Host "  1. Re-run without -Correlate for a longer window in one console."
Write-Host "  2. Trigger a UAC prompt (launch an elevated app) and type a SYNTHETIC password."
Write-Host "  3. If reports keep changing while the consent dialog is focused, the capture reaches the secure desktop."
Write-Host "  4. Repeat over the Winlogon/Ctrl+Alt+Del screen if your VM supports it."
