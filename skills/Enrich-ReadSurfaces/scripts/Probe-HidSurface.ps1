#requires -Version 5.1
<#
.SYNOPSIS
    Generic HID read-surface prober. Enumerates present HID top-level collections, classifies
    them by usage page (system vs shared/vendor), probes the ACCESS MATRIX empirically
    (FILE_READ_DATA / FILE_WRITE_DATA / READ_CONTROL / MAXIMUM_ALLOWED), reads the report
    descriptor caps, and emits read-side leads.

.DESCRIPTION
    Why this exists: the DACL on a HID collection does not predict whether it can be opened.
    Windows grants "system" collections (keyboard, mouse, pen/touch) exclusively to the OS, so a
    read open is refused regardless of a permissive SDDL; vendor/consumer collections are shared
    and usually readable. A DACL-only analyzer therefore misses vendor-collection input capture
    and would misreport the keyboard.

    No device report is ever READ by this script. It opens handles (0 access, plus short-lived
    probes for FILE_READ_DATA / FILE_WRITE_DATA / READ_CONTROL / MAXIMUM_ALLOWED) and queries
    caps/SDDL only. Report capture is deliberately delegated to a VM-gated dynamic verifier.

    No VID/PID or device-name literals: everything is derived from the live device tree, so the
    same script works for any HID peripheral on any Windows host.

.PARAMETER OutputPath
    JSON output. Default: .\device_read_surfaces.json

.PARAMETER IncludeSystemCollections
    Also emit leads for system-class collections that unexpectedly allow a read open (canary).
    Default: on.

.PARAMETER Silent
    Suppress progress output.

.EXAMPLE
    .\Probe-HidSurface.ps1 -OutputPath .\device_read_surfaces.json

.NOTES
    Read-only w.r.t. device state: no ReadFile, no SetFeature, no SetOutputReport.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ".\device_read_surfaces.json",

    [Parameter(Mandatory = $false)]
    [switch]$IncludeSystemCollections = $true,

    # Emit standalone leads from the catalog. OFF by default: this script builds the DEVICE
    # CATALOG (static context). Leads must come from trace analysis, not from a host scan.
    [switch]$EmitLeads,

    [switch]$Silent
)

$ErrorActionPreference = 'SilentlyContinue'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
function Write-Status([string]$m) { if (-not $Silent) { Write-Host $m -ForegroundColor Cyan } }

# -------------------------------------------------------------------------------
#  Native HID / SetupAPI / cfgmgr32 probe
# -------------------------------------------------------------------------------
$cs = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace ReadSurface {
    public class HidCollection {
        public string InterfacePath = "";
        public string InstanceId = "";
        public string ParentInstance = "";
        public string Product = "";
        public string Service = "";
        public string UpperFilters = "";
        public string LowerFilters = "";
        public string HardwareIds = "";
        public string Sddl = "";
        public int Vid, Pid, Version;
        public int UsagePage, Usage;
        public int InputLen, OutputLen, FeatureLen;
        public int LinkCollections, InputButtonCaps, InputValueCaps;
        public string InputValueUsagePages = "";   // distinct usage pages of input VALUE caps
        public bool HasKeyboardUsagePage;          // 0x07 present among input value caps
        public int ErrOpen0 = -1, ErrRead = -1, ErrWrite = -1, ErrReadControl = -1, ErrMax = -1;
        public bool Present;
    }

    public static class HidProbe {
        [DllImport("hid.dll")] public static extern void HidD_GetHidGuid(out Guid g);
        [DllImport("hid.dll", CharSet=CharSet.Unicode)] public static extern bool HidD_GetProductString(IntPtr h, StringBuilder b, int len);
        [DllImport("hid.dll")] public static extern bool HidD_GetAttributes(IntPtr h, byte[] a);
        [DllImport("hid.dll")] public static extern bool HidD_GetPreparsedData(IntPtr h, out IntPtr ppd);
        [DllImport("hid.dll")] public static extern bool HidD_FreePreparsedData(IntPtr ppd);
        [DllImport("hid.dll")] public static extern int HidP_GetCaps(IntPtr ppd, byte[] caps);
        [DllImport("hid.dll")] public static extern int HidP_GetValueCaps(int reportType, byte[] valueCaps, ref ushort length, IntPtr ppd);

        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern IntPtr SetupDiGetClassDevs(ref Guid classGuid, IntPtr enumerator, IntPtr hwndParent, uint flags);
        [DllImport("setupapi.dll", SetLastError=true)] public static extern bool SetupDiDestroyDeviceInfoList(IntPtr h);
        [DllImport("setupapi.dll", SetLastError=true)]
        public static extern bool SetupDiEnumDeviceInterfaces(IntPtr h, IntPtr devInfo, ref Guid guid, uint index, ref SP_DEVICE_INTERFACE_DATA data);
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr h, ref SP_DEVICE_INTERFACE_DATA data, IntPtr detail, uint detailSize, out uint required, IntPtr devInfo);

        [StructLayout(LayoutKind.Sequential)]
        public struct SP_DEVICE_INTERFACE_DATA {
            public uint cbSize; public Guid InterfaceClassGuid; public uint Flags; public IntPtr Reserved;
        }

        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)]
        public static extern int CM_Get_Device_ID(uint devInst, StringBuilder buf, uint len, uint flags);
        [DllImport("cfgmgr32.dll")]
        public static extern int CM_Get_Parent(out uint parent, uint devInst, uint flags);

        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern IntPtr CreateFileW(string p, uint acc, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);

        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern uint GetSecurityInfo(IntPtr h, int ot, uint si, out IntPtr o, out IntPtr g, out IntPtr d, out IntPtr s, out IntPtr sd);
        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, uint si, out IntPtr str, out uint len);
        [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr h);

        const uint DIGCF_PRESENT = 0x02, DIGCF_DEVICEINTERFACE = 0x10;
        const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000, FILE_READ_DATA = 0x1,
                   FILE_WRITE_DATA = 0x2, READ_CONTROL = 0x20000, MAXIMUM_ALLOWED = 0x02000000;
        const int HIDP_INPUT = 0;
        const int HIDP_STATUS_SUCCESS = 0x00110000;
        const int HIDP_STATUS_BUFFER_TOO_SMALL = unchecked((int)0xC0110004);

        static int TryOpen(string path, uint access) {
            IntPtr h = CreateFileW(path, access, 0x3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == new IntPtr(-1)) return Marshal.GetLastWin32Error();
            CloseHandle(h);
            return 0;
        }

        static string QuerySddl(string path) {
            IntPtr h = CreateFileW(path, READ_CONTROL, 0x3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == new IntPtr(-1)) return "";
            try {
                IntPtr o, g, d, s, sd;
                if (GetSecurityInfo(h, 1, 7, out o, out g, out d, out s, out sd) != 0 || sd == IntPtr.Zero) return "";
                try {
                    IntPtr str; uint len;
                    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 7, out str, out len)) {
                        string r = Marshal.PtrToStringUni(str); LocalFree(str); return r;
                    }
                    return "";
                } finally { LocalFree(sd); }
            } finally { CloseHandle(h); }
        }

        public static List<HidCollection> Enumerate() {
            var list = new List<HidCollection>();
            Guid hidGuid; HidD_GetHidGuid(out hidGuid);
            IntPtr hDev = SetupDiGetClassDevs(ref hidGuid, IntPtr.Zero, IntPtr.Zero, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
            if (hDev == new IntPtr(-1)) return list;
            try {
                for (uint i = 0; ; i++) {
                    var ifd = new SP_DEVICE_INTERFACE_DATA();
                    ifd.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVICE_INTERFACE_DATA));
                    if (!SetupDiEnumDeviceInterfaces(hDev, IntPtr.Zero, ref hidGuid, i, ref ifd)) break;

                    uint need; SetupDiGetDeviceInterfaceDetail(hDev, ref ifd, IntPtr.Zero, 0, out need, IntPtr.Zero);
                    if (need == 0) continue;
                    IntPtr buf = Marshal.AllocHGlobal((int)need);
                    try {
                        // cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W: 8 on x64, 6 on x86
                        Marshal.WriteInt32(buf, 0, IntPtr.Size == 8 ? 8 : 6);
                        if (!SetupDiGetDeviceInterfaceDetail(hDev, ref ifd, buf, need, out need, IntPtr.Zero)) continue;
                        string devPath = Marshal.PtrToStringUni(new IntPtr(buf.ToInt64() + 4));

                        var c = new HidCollection();
                        c.InterfacePath = devPath;
                        c.InstanceId = InstanceFromInterfacePath(devPath);   // opaque, only for stack lookup
                        c.ErrOpen0 = TryOpen(devPath, 0);
                        c.ErrRead = TryOpen(devPath, FILE_READ_DATA);
                        c.ErrWrite = TryOpen(devPath, FILE_WRITE_DATA);
                        c.ErrReadControl = TryOpen(devPath, READ_CONTROL);
                        c.ErrMax = TryOpen(devPath, MAXIMUM_ALLOWED);
                        c.Sddl = QuerySddl(devPath);
                        c.Present = (c.ErrOpen0 == 0);

                        IntPtr h = CreateFileW(devPath, 0, 0x3, IntPtr.Zero, 3, 0, IntPtr.Zero);
                        if (h != new IntPtr(-1)) {
                            try {
                                byte[] attrs = new byte[12];
                                if (HidD_GetAttributes(h, attrs)) {
                                    c.Vid = BitConverter.ToUInt16(attrs, 4);
                                    c.Pid = BitConverter.ToUInt16(attrs, 6);
                                    c.Version = BitConverter.ToUInt16(attrs, 8);
                                }
                                var sb = new StringBuilder(512);
                                if (HidD_GetProductString(h, sb, 1024)) c.Product = sb.ToString();

                                IntPtr ppd;
                                if (HidD_GetPreparsedData(h, out ppd)) {
                                    try {
                                        byte[] caps = new byte[64];
                                        if (HidP_GetCaps(ppd, caps) == HIDP_STATUS_SUCCESS) {
                                            c.Usage = BitConverter.ToUInt16(caps, 0);
                                            c.UsagePage = BitConverter.ToUInt16(caps, 2);
                                            c.InputLen = BitConverter.ToUInt16(caps, 4);
                                            c.OutputLen = BitConverter.ToUInt16(caps, 6);
                                            c.FeatureLen = BitConverter.ToUInt16(caps, 8);
                                            c.LinkCollections = BitConverter.ToUInt16(caps, 44);
                                            c.InputButtonCaps = BitConverter.ToUInt16(caps, 46);
                                            c.InputValueCaps = BitConverter.ToUInt16(caps, 48);
                                        }
                                        // Distinct usage pages of the INPUT value caps (stride = sizeof(HIDP_VALUE_CAPS) = 72).
                                        if (c.InputValueCaps > 0 && c.InputValueCaps < 512) {
                                            ushort vlen = (ushort)(c.InputValueCaps * 72);
                                            byte[] vcaps = new byte[vlen];
                                            int st = HidP_GetValueCaps(HIDP_INPUT, vcaps, ref vlen, ppd);
                                            if (st == HIDP_STATUS_SUCCESS) {
                                                var pages = new HashSet<int>();
                                                for (int k = 0; k < c.InputValueCaps; k++) pages.Add(BitConverter.ToUInt16(vcaps, k * 72));
                                                var arr = new List<string>();
                                                foreach (int p in pages) { arr.Add("0x" + p.ToString("X4")); if (p == 0x0007) c.HasKeyboardUsagePage = true; }
                                                arr.Sort();
                                                c.InputValueUsagePages = string.Join(",", arr.ToArray());
                                            }
                                        }
                                    } finally { HidD_FreePreparsedData(ppd); }
                                }
                            } finally { CloseHandle(h); }
                        }
                        list.Add(c);
                    } finally { Marshal.FreeHGlobal(buf); }
                }
            } finally { SetupDiDestroyDeviceInfoList(hDev); }
            return list;
        }

        // "\\?\HID#VID_..&COL03#8&xxxx&0&0002#{guid}" -> "HID\VID_..&COL03\8&xxxx&0&0002"
        // Interface paths are documented as opaque; this is only a best-effort hint for registry lookup.
        static string InstanceFromInterfacePath(string p) {
            if (string.IsNullOrEmpty(p)) return "";
            string s = p;
            if (s.StartsWith(@"\\?\")) s = s.Substring(4);
            int hashGuid = s.LastIndexOf('#');
            if (hashGuid > 0) s = s.Substring(0, hashGuid);
            string[] parts = s.Split('#');
            if (parts.Length < 3) return "";
            return parts[0] + "\\" + parts[1] + "\\" + parts[2];
        }

        public static string GetParentInstance(uint devInst) {
            uint parent;
            if (CM_Get_Parent(out parent, devInst, 0) != 0) return "";
            var sb = new StringBuilder(512);
            if (CM_Get_Device_ID(parent, sb, 512, 0) != 0) return "";
            return sb.ToString();
        }
    }
}
"@

try { Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop }
catch { Write-Warning "Failed to compile HID probe: $($_.Exception.Message)"; exit 1 }

Write-Status "[*] Enumerating present HID collections (present-only, caps + access matrix)..."
$collections = @([ReadSurface.HidProbe]::Enumerate())

# Devices that expose a System-class collection are physical input devices (keyboard/mouse/pen).
# Vendor control channels only matter on those devices; a headset or fan controller RGB channel
# is documented vendor API, not an escalation (FP-R12).
$inputDeviceKeys = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
foreach ($cc in $collections) {
    if (-not $cc.Present) { continue }
    $up = $cc.UsagePage; $u = $cc.Usage
    $isSystemTlc = ($up -eq 0x01 -and ($u -eq 0x01 -or $u -eq 0x02 -or $u -eq 0x06 -or $u -eq 0x07)) -or ($up -eq 0x0D)
    if ($isSystemTlc) { [void]$inputDeviceKeys.Add("$($cc.Vid):$($cc.Pid)") }
}

# Resolve the device stack from the registry (Service / filters / hardware ids), and the parent.
function Resolve-DeviceStack {
    param([string]$InstanceId)
    $out = @{ Service = ''; UpperFilters = ''; LowerFilters = ''; HardwareIds = ''; ParentInstance = '' }
    if ([string]::IsNullOrWhiteSpace($InstanceId)) { return $out }
    $reg = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($InstanceId -replace '/', '\')"
    $item = Get-Item -Path $reg -ErrorAction SilentlyContinue
    if ($null -ne $item) {
        $out.Service = [string]$item.GetValue('Service', '')
        $out.HardwareIds = (@($item.GetValue('HardwareID', @())) -join ',')
        # Class filters live on the driver key, but per-device filters may be present too.
        $out.UpperFilters = (@($item.GetValue('UpperFilters', @())) -join ',')
        $out.LowerFilters = (@($item.GetValue('LowerFilters', @())) -join ',')
    }
    return $out
}

# System vs shared classification by TOP-LEVEL usage (this is what Windows enforces).
function Get-TlcClass {
    param([int]$UsagePage, [int]$Usage)
    $up = $UsagePage
    $u = $Usage
    if ($up -eq 0x01 -and ($u -eq 0x01 -or $u -eq 0x02 -or $u -eq 0x06 -or $u -eq 0x07)) { return 'System' }
    if ($up -eq 0x0D) { return 'System' }                      # pen / touch / PTP
    if ($up -eq 0x01 -and $u -ge 0x80 -and $u -le 0x83) { return 'Shared' }  # system control
    return 'Shared'
}

# The validated "key-state mirror" structural signature.
function Test-MirrorSignature {
    param($c)
    return ($c.UsagePage -ge 0xFF00 -and $c.InputLen -ge 60 -and $c.OutputLen -eq 0 -and
            $c.InputButtonCaps -eq 0 -and $c.InputValueCaps -ge 1 -and $c.LinkCollections -eq 1)
}

$surfaces = New-Object System.Collections.Generic.List[PSCustomObject]
$leads    = New-Object System.Collections.Generic.List[PSCustomObject]

function New-HidLead {
    param($c, [string]$Primitive, [string]$Type, [string]$Severity, [string]$Category,
          [string]$Reason, [string]$ReadableFrom, [string]$Evidence)
    return [PSCustomObject]@{
        Severity           = $Severity
        Type               = $Type
        ExploitPrimitive   = $Primitive
        EscalationCategory = $Category
        ResearchPromptId   = 'device_read'
        Path               = $c.InterfacePath
        Processes          = 'n/a (device probe)'
        Operations         = 'CreateFile / HidD_GetPreparsedData'
        OperationDirection = 'Read'
        DetailedReason     = $Reason
        EffectivePrincipal = 'Token: Medium (standard user)'
        TraceFile          = 'device_read_surfaces.json'
        Timestamp          = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Operation          = 'DeviceOpenProbe'
        Result             = 'SUCCESS'
        Detail             = "UsagePage=0x$($c.UsagePage.ToString('X4')) Usage=0x$($c.Usage.ToString('X4')) In=$($c.InputLen) Out=$($c.OutputLen) Feat=$($c.FeatureLen) Mirror=$(Test-MirrorSignature $c) Evidence=$Evidence"
        Integrity          = 'Medium'
        HighestIntegrity   = 'Medium'
        Impersonating      = ''
        ReadableFrom       = $ReadableFrom
        ReadableByLowPriv  = ($c.ErrRead -eq 0)
        ReadableByMediumILAdmin = ($c.ErrRead -eq 0)
        ReadableByHighILAdmin   = ($c.ErrRead -eq 0)
        ReadableByAppContainer  = $null
        AclSource          = 'empirical-open'
        TlcClass           = Get-TlcClass -UsagePage $c.UsagePage -Usage $c.Usage
        MirrorSignature    = (Test-MirrorSignature $c)
        InputValueUsagePages = $c.InputValueUsagePages
        VendorId           = ('0x{0:X4}' -f $c.Vid)
        ProductId          = ('0x{0:X4}' -f $c.Pid)
        DeviceProduct      = $c.Product
    }
}

$presentCount = 0
foreach ($c in $collections) {
    if (-not $c.Present) { continue }          # stale interface: device is gone
    $presentCount++
    $stack = Resolve-DeviceStack -InstanceId $c.InstanceId
    $isInputDevice = $inputDeviceKeys.Contains("$($c.Vid):$($c.Pid)")
    # Stable key used to correlate a traced device path with this catalog entry.
    # Both the instance id and the interface path contain "VID_xxxx&PID_xxxx[&MI_xx][&COLxx]".
    $devKey = ''
    if ($c.InstanceId -match '(?i)(VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?(&COL[0-9A-F]{2})?)') { $devKey = $matches[1].ToUpperInvariant() }
    elseif ($c.InterfacePath -match '(?i)(VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?(&COL[0-9A-F]{2})?)') { $devKey = $matches[1].ToUpperInvariant() }
    $isVirtual = $null
    if ($c.InstanceId -match '(?i)^(ROOT|SWD)\\|VIRTUALDEVICE') { $isVirtual = $true }
    elseif ($stack.HardwareIds -match '(?i)(^|,)(ROOT|SWD)\\') { $isVirtual = $true }
    $tlc = Get-TlcClass -UsagePage $c.UsagePage -Usage $c.Usage
    $mirror = Test-MirrorSignature $c
    $readable = ($c.ErrRead -eq 0)
    $writable = ($c.ErrWrite -eq 0)

    $surfaces.Add([PSCustomObject]@{
        InterfacePath   = $c.InterfacePath
        InstanceId      = $c.InstanceId
        DeviceKey       = $devKey
        Product         = $c.Product
        Vid             = ('0x{0:X4}' -f $c.Vid)
        Pid             = ('0x{0:X4}' -f $c.Pid)
        Version         = ('0x{0:X4}' -f $c.Version)
        UsagePage       = ('0x{0:X4}' -f $c.UsagePage)
        Usage           = ('0x{0:X4}' -f $c.Usage)
        TlcClass        = $tlc
        InputLen        = $c.InputLen
        OutputLen       = $c.OutputLen
        FeatureLen      = $c.FeatureLen
        InputButtonCaps = $c.InputButtonCaps
        InputValueCaps  = $c.InputValueCaps
        LinkCollections = $c.LinkCollections
        InputValueUsagePages = $c.InputValueUsagePages
        HasKeyboardUsagePage = $c.HasKeyboardUsagePage
        MirrorSignature = $mirror
        ReadOpenError   = $c.ErrRead
        WriteOpenError  = $c.ErrWrite
        ReadControlError = $c.ErrReadControl
        MaxAllowedError = $c.ErrMax
        CanRead         = $readable
        CanWrite        = $writable
        Service         = $stack.Service
        UpperFilters    = $stack.UpperFilters
        LowerFilters    = $stack.LowerFilters
        HardwareIds     = $stack.HardwareIds
        Sddl            = $c.Sddl
        IsVirtualDevice = $isVirtual
        IsInputDevice   = $isInputDevice
        ProbeMethod     = 'empirical-open'
        Evidence        = if ($c.HasKeyboardUsagePage) { 'report-descriptor:keyboard-usage' } elseif ($mirror) { 'report-descriptor:mirror-structure' } else { 'report-descriptor:other' }
    })

    # -- System-class TLC that opens for read: the OS-exclusive invariant is broken (canary) --
    if ($IncludeSystemCollections -and $tlc -eq 'System' -and $readable) {
        $leads.Add((New-HidLead $c 'Hid_InputCapture_SystemTLC' 'System HID Collection Opened for Read (Exclusivity Invariant Broken)' 'Critical' 'Credential_Capture' `
            "System-class HID collection (UsagePage=0x$($c.UsagePage.ToString('X4')) Usage=0x$($c.Usage.ToString('X4'))) accepted a FILE_READ_DATA open from a standard user. Windows normally grants these collections exclusively to the OS input stack (Raw Input Manager), so this is a broken invariant - raw input reports are readable, including input destined for the secure desktop." 'LowPriv' 'empirical-open'))
    }

    # -- Shared/vendor collection readable: input-capture candidate --
    if ($tlc -ne 'System' -and $readable) {
        $sigText = if ($c.HasKeyboardUsagePage) { 'a keyboard-usage report descriptor' } else { 'the key-state-mirror structure (MIRROR_SIG)' }
        $strength = if ($c.HasKeyboardUsagePage) { 'High' } elseif ($mirror) { 'High' } else { 'Low' }
        $primitive = if ($mirror -or $c.HasKeyboardUsagePage) { 'Hid_InputCapture_SharedTLC' } else { 'Hid_DeviceStateLeak' }
        $cat = if ($primitive -eq 'Hid_InputCapture_SharedTLC') { 'Credential_Capture' } else { 'Information_Disclosure' }
        $sev = if ($primitive -eq 'Hid_InputCapture_SharedTLC') { $strength } else { 'Low' }
        $why = if ($primitive -eq 'Hid_InputCapture_SharedTLC') {
            "Readable shared HID collection matching $sigText. Vendor collections are readable by any interactive user; if the firmware mirrors key state onto this collection, a standard user has a system-wide keylogger (HID sits below win32k, so the secure desktop is in scope). Verify one-bit-per-key on a snapshotted VM before treating as confirmed."
        } else {
            "Readable shared HID collection that is not a keyboard mirror. Audit its reports for device state (profiles/macros/IDs) - disclosure only, no direct escalation."
        }
        $structuredData = ($c.InputLen -ge 16)
        if ($primitive -eq 'Hid_DeviceStateLeak' -and -not $structuredData) { $sev = 'None' }
        if ($sev -ne 'None' -and ($sev -ne 'Low' -or $c.OutputLen -gt 0 -or $c.FeatureLen -gt 0)) {
            $leads.Add((New-HidLead $c $primitive "Readable Shared HID Collection ($($c.Product))" $sev $cat $why 'LowPriv' $(if ($c.HasKeyboardUsagePage) { 'report-descriptor:keyboard-usage' } elseif ($mirror) { 'report-descriptor:mirror-structure' } else { 'report-descriptor:other' })))
        }
    }

    # -- Bidirectional writable control channel: device-side persistence/command surface --
    if ($writable -and ($c.OutputLen -gt 0 -or $c.FeatureLen -gt 0) -and $tlc -ne 'System' -and $isInputDevice) {
        $leads.Add((New-HidLead $c 'Hid_CommandChannel_Write' "Writable HID Command Channel ($($c.Product))" 'Medium' 'Persistence' `
            "Shared HID collection accepts FILE_WRITE_DATA and declares report lengths (Out=$($c.OutputLen), Feature=$($c.FeatureLen)). A standard user can send vendor commands / feature reports: RGB or profile control, and potentially on-board macro upload (device-side persistence that survives OS reinstall). Not host-driven input injection." 'LowPriv' 'empirical-open-write'))
    }
}

$sw.Stop()
$out = [PSCustomObject]@{
    GeneratedAt      = (Get-Date).ToString('o')
    ElapsedSeconds   = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    CollectionsTotal = $collections.Count
    CollectionsPresent = $presentCount
    CapabilityCount  = $surfaces.Count
    ReadSurfaceCount = $surfaces.Count
    DirectLeadCount  = if ($EmitLeads) { $leads.Count } else { 0 }
    Mode             = if ($EmitLeads) { 'catalog+leads' } else { 'catalog-only' }
    Note             = 'DEVICE CATALOG: static context for trace analysis. SDDL is recorded for context only; CanRead/CanWrite come from empirical open probes. No device reports were read. Leads are NOT emitted unless -EmitLeads is passed.'
    ReadSurfaces     = @($surfaces)
    DirectLeads      = if ($EmitLeads) { @($leads) } else { @() }
}

$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$out | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding UTF8

if (-not $Silent) {
    Write-Host "[+] HID surface probe complete in $($out.ElapsedSeconds)s" -ForegroundColor Green
    Write-Host ("    Interfaces: $($collections.Count) found / $presentCount present  |  Catalog entries: $($out.CapabilityCount)  |  Leads: $($out.DirectLeadCount) ($($out.Mode))") -ForegroundColor Cyan
    Write-Host "    Exported to: $OutputPath" -ForegroundColor Cyan
}
