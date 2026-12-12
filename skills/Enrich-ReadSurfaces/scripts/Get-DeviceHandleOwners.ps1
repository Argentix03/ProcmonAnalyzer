#requires -Version 5.1
<#
.SYNOPSIS
    Device-handle audit: which processes hold handles to device objects (HID collections,
    console, raw devices), what access, and which device each handle belongs to.

.DESCRIPTION
    POINT-IN-TIME host-state enrichment, not a trace. Live trace sources cannot name a HID
    device open (ROADMAP 5.1: Procmon, Kernel-File, Kernel-Audit-API-Calls and HID WPP were
    measured), so this audit answers "who has the key-state mirror open right now".

    How it identifies the device: a HID collection handle resolves to an opaque PDO name
    (e.g. \Device\00000086), not to VID/PID. So the audit first opens each catalog interface
    with zero access, reads its PDO name, and builds PDO -> DeviceKey. Handle names are then
    matched against that map. Without a catalog it still reports device handles by name.

    Scope: PROCESS_DUP_HANDLE is denied across users, so as a standard user only same-user
    processes are reachable. Use -ProcessId / -ProcessName to target (fast and avoids blocking
    name queries on unrelated pipe handles). Processes owning more than -MaxHandlesPerProcess
    handles are skipped and reported (measured: one process held 13.2M).

    Read-only: duplicates handles, queries names, closes them. No reads, writes or injection.

.PARAMETER OutputPath
    JSON output. Default: .\device_handles.json

.PARAMETER ProcessId / ProcessName
    Restrict the scan to specific processes (recommended; avoids very large handle tables).

.PARAMETER DeviceCatalogPath
    hid_device_catalog.json. Used to map PDO names to device keys.

.PARAMETER IncludeNonHid
    Record non-HID device handles too.

.EXAMPLE
    .\Get-DeviceHandleOwners.ps1 -ProcessName MyVendorApp -DeviceCatalogPath .\hid_device_catalog.json
#>
[CmdletBinding()]
param(
    [string]$OutputPath = '.\device_handles.json',
    [int[]]$ProcessId = @(),
    [string[]]$ProcessName = @(),
    [string]$DeviceCatalogPath = '',
    [switch]$IncludeNonHid,
    [int]$MaxHandlesPerProcess = 200000,

    # Per-handle name-query timeout (ms). NtQueryObject blocks on some pipe handles.
    [int]$QueryTimeoutMs = 50,

    # Hard wall-clock budget for the whole audit (seconds). Partial results are marked Truncated.
    [int]$TimeoutSeconds = 90,
    [switch]$Silent
)

$ErrorActionPreference = 'Stop'
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$cs = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class Dha {
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
    [DllImport("ntdll.dll")] static extern int NtQueryObject(IntPtr h, int cls, IntPtr buf, int len, out int ret);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DuplicateHandle(IntPtr sp, IntPtr sh, IntPtr dp, out IntPtr dh, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr t, int c, IntPtr b, uint l, out uint r);
    [DllImport("advapi32.dll")] static extern IntPtr GetSidSubAuthority(IntPtr s, uint n);
    [DllImport("advapi32.dll")] static extern byte GetSidSubAuthorityCount(IntPtr s);
    [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
    public static int ActiveConsoleSession() { return (int)WTSGetActiveConsoleSessionId(); }

    // WTS session enumeration: maps a holder's session id to a user/state.
    public class SessionInfo { public int Id; public string Name = ""; public string State = ""; public string User = ""; }

    [StructLayout(LayoutKind.Sequential)]
    struct WTS_SESSION_INFO { public int SessionId; public IntPtr pWinStationName; public int State; }

    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);
    [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")]
    static extern void WTSFreeMemory(IntPtr memory);

    static string WtsString(int sessionId, int infoClass) {
        IntPtr buf; int bytes;
        if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out buf, out bytes)) return "";
        try { return buf == IntPtr.Zero ? "" : Marshal.PtrToStringUni(buf); }
        finally { WTSFreeMemory(buf); }
    }

    public static SessionInfo[] ListSessions() {
        var list = new List<SessionInfo>();
        IntPtr buf; int count;
        if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out buf, out count)) return list.ToArray();
        try {
            int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
            for (int i = 0; i < count; i++) {
                var si = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(buf.ToInt64() + i * size), typeof(WTS_SESSION_INFO));
                var info = new SessionInfo();
                info.Id = si.SessionId;
                info.Name = si.pWinStationName == IntPtr.Zero ? "" : Marshal.PtrToStringUni(si.pWinStationName);
                switch (si.State) {
                    case 0: info.State = "Active"; break;
                    case 1: info.State = "Connected"; break;
                    case 2: info.State = "ConnectQuery"; break;
                    case 3: info.State = "Shadow"; break;
                    case 4: info.State = "Disconnected"; break;
                    case 5: info.State = "Idle"; break;
                    case 6: info.State = "Listen"; break;
                    case 7: info.State = "Reset"; break;
                    case 8: info.State = "Down"; break;
                    default: info.State = "Unknown"; break;
                }
                string user = WtsString(si.SessionId, 5);   // WTSUserName
                string domain = WtsString(si.SessionId, 7); // WTSDomainName
                info.User = string.IsNullOrEmpty(user) ? "" : (string.IsNullOrEmpty(domain) ? user : domain + "\\" + user);
                list.Add(info);
            }
        } finally { WTSFreeMemory(buf); }
        return list.ToArray();
    }

    public class Entry { public int Pid; public long Handle; public uint Access; public string Name = ""; public string Integrity = "Unknown"; public int SessionId = -1; }

    const int SysExtHandleInfo = 64;
    const uint PROCESS_DUP_HANDLE = 0x0040;
    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    const uint TOKEN_QUERY = 0x0008;

    public static string NameOfHandle(IntPtr h) {
        int size = 64 * 1024;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try {
            int ret;
            if (NtQueryObject(h, 1, buf, size, out ret) != 0) return "";
            int len = Marshal.ReadInt16(buf);
            IntPtr sp = Marshal.ReadIntPtr(buf, 8);
            if (sp == IntPtr.Zero || len <= 0) return "";
            return Marshal.PtrToStringUni(sp, len / 2);
        } catch { return ""; } finally { Marshal.FreeHGlobal(buf); }
    }

    // NtQueryObject can block indefinitely on some file/pipe handles. Run each query on a
    // short-lived background thread and abandon it on timeout (the thread stays blocked but is
    // isolated), which keeps the audit bounded.
    public static string NameOfHandleTimeout(IntPtr h, int ms, out bool timedOut) {
        timedOut = false;
        string result = null;
        var t = new System.Threading.Thread(() => { try { result = NameOfHandle(h); } catch { } });
        t.IsBackground = true;
        t.Start();
        if (t.Join(ms)) return result ?? "";
        timedOut = true;
        return "";
    }

    // Open an interface path with zero access and read its PDO object name.
    public static string ProbeDeviceName(string path) {
        IntPtr h = CreateFileW(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return "";
        try { return NameOfHandle(h); } finally { CloseHandle(h); }
    }

    static ushort ResolveFileTypeIndex(IntPtr buf, long count) {
        long me = System.Diagnostics.Process.GetCurrentProcess().Id;
        string tmp = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "dha_probe_" + me + ".tmp");
        IntPtr h = CreateFileW(tmp, 0x40000000, 0x7, IntPtr.Zero, 2, 0x80, IntPtr.Zero);
        if (h == new IntPtr(-1)) return 0;
        try {
            for (long i = 0; i < count; i++) {
                int o = (int)(16 + i * 40);
                long pid = Marshal.ReadIntPtr(buf, o + 8).ToInt64();
                long hv = Marshal.ReadIntPtr(buf, o + 16).ToInt64();
                if (pid == me && hv == h.ToInt64()) return (ushort)Marshal.ReadInt16(buf, o + 30);
            }
            return 0;
        } finally { CloseHandle(h); try { System.IO.File.Delete(tmp); } catch {} }
    }

    static string IntegrityOf(IntPtr proc) {
        IntPtr tok;
        if (!OpenProcessToken(proc, TOKEN_QUERY, out tok)) return "Unknown";
        try {
            uint need = 0; GetTokenInformation(tok, 25, IntPtr.Zero, 0, out need);
            if (need == 0) return "Unknown";
            IntPtr b = Marshal.AllocHGlobal((int)need);
            try {
                if (!GetTokenInformation(tok, 25, b, need, out need)) return "Unknown";
                IntPtr sid = Marshal.ReadIntPtr(b);
                if (sid == IntPtr.Zero) return "Unknown";
                // Parse the SID directly: Revision(1), SubAuthorityCount(1), IdentifierAuthority(6),
                // then DWORD subauthorities. The GetSidSubAuthorityCount P/Invoke returned garbage
                // here, while the raw layout is unambiguous.
                byte c = Marshal.ReadByte(sid, 1);
                if (c < 1 || c > 15) return "Unknown";
                uint rid = (uint)Marshal.ReadInt32(sid, 8 + (c - 1) * 4);
                if (rid < 0x1000) return "Untrusted";
                if (rid < 0x2000) return "Low";
                if (rid < 0x2010) return "Medium";
                if (rid < 0x3000) return "Medium Plus";
                if (rid < 0x4000) return "High";
                if (rid < 0x5000) return "System";
                return "Protected Process";
            } finally { Marshal.FreeHGlobal(b); }
        } catch { return "Unknown"; } finally { CloseHandle(tok); }
    }

    public static Entry[] Enumerate(int[] pids, bool includeNonHid, string[] mappedPdos, int maxPerProcess,
        int queryTimeoutMs, long deadlineTicks, out int totalHandles, out int scanned, out string skipped,
        out bool truncated, out int timedOutQueries) {
        totalHandles = 0; scanned = 0; skipped = ""; truncated = false; timedOutQueries = 0;
        var pidSet = new HashSet<int>();
        if (pids != null) foreach (int p in pids) pidSet.Add(p);
        var pdoSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (mappedPdos != null) foreach (string s in mappedPdos) if (!string.IsNullOrEmpty(s)) pdoSet.Add(s);

        int size = 1 << 20;
        IntPtr buf = Marshal.AllocHGlobal(size);
        int ret;
        int st;
        while ((st = NtQuerySystemInformation(SysExtHandleInfo, buf, size, out ret)) == unchecked((int)0xC0000004)) {
            Marshal.FreeHGlobal(buf);
            size = ret + (1 << 20);
            if (size <= 0 || size > (1 << 30)) return new Entry[0];
            buf = Marshal.AllocHGlobal(size);
        }
        if (st != 0) { Marshal.FreeHGlobal(buf); return new Entry[0]; }
        try {
            long count = Marshal.ReadIntPtr(buf, 0).ToInt64();
            totalHandles = (int)count;
            ushort fileType = ResolveFileTypeIndex(buf, count);

            var perPid = new Dictionary<int, int>();
            for (long i = 0; i < count; i++) {
                int o = (int)(16 + i * 40);
                int pp = (int)Marshal.ReadIntPtr(buf, o + 8).ToInt64();
                if (pidSet.Count > 0 && !pidSet.Contains(pp)) continue;
                int cur; perPid.TryGetValue(pp, out cur); perPid[pp] = cur + 1;
            }
            var skip = new HashSet<int>();
            var skipList = new List<string>();
            if (maxPerProcess > 0) {
                foreach (var kv in perPid) if (kv.Value > maxPerProcess) { skip.Add(kv.Key); skipList.Add(kv.Key + ":" + kv.Value); }
            }
            skipped = string.Join(",", skipList.ToArray());

            var results = new List<Entry>();
            var procCache = new Dictionary<int, IntPtr>();
            var intCache = new Dictionary<int, string>();
            var sessCache = new Dictionary<int, int>();
            IntPtr self = GetCurrentProcess();
            for (long i = 0; i < count; i++) {
                int o = (int)(16 + i * 40);
                int pid = (int)Marshal.ReadIntPtr(buf, o + 8).ToInt64();
                if (pidSet.Count > 0 && !pidSet.Contains(pid)) continue;
                if (skip.Contains(pid)) continue;
                long hv = Marshal.ReadIntPtr(buf, o + 16).ToInt64();
                uint access = (uint)Marshal.ReadInt32(buf, o + 24);
                ushort typeIdx = (ushort)Marshal.ReadInt16(buf, o + 30);
                if (fileType != 0 && typeIdx != fileType) continue;
                scanned++;
                IntPtr ph;
                if (!procCache.TryGetValue(pid, out ph)) { ph = OpenProcess(PROCESS_DUP_HANDLE, false, pid); procCache[pid] = ph; }
                if (ph == IntPtr.Zero) continue;
                IntPtr dup;
                if (!DuplicateHandle(ph, new IntPtr(hv), self, out dup, 0, false, 2)) continue;
                try {
                    if (deadlineTicks > 0 && DateTime.UtcNow.Ticks > deadlineTicks) { truncated = true; break; }
                    bool qTo = false;
                    string name = queryTimeoutMs > 0 ? NameOfHandleTimeout(dup, queryTimeoutMs, out qTo) : NameOfHandle(dup);
                    if (qTo) { timedOutQueries++; if (timedOutQueries > 40) { truncated = true; break; } continue; }
                    if (string.IsNullOrEmpty(name)) continue;
                    if (!name.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) continue;
                    bool isHid = name.IndexOf("HID#", StringComparison.OrdinalIgnoreCase) >= 0;
                    // A HID collection handle resolves to an opaque PDO (\Device\00000086), so the
                    // catalog-derived PDO map is part of the identity test, not just "HID#".
                    if (!isHid && !includeNonHid && !pdoSet.Contains(name)) continue;
                    string integ;
                    if (!intCache.TryGetValue(pid, out integ)) {
                        IntPtr q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                        integ = q == IntPtr.Zero ? "Unknown" : IntegrityOf(q);
                        if (q != IntPtr.Zero) CloseHandle(q);
                        intCache[pid] = integ;
                    }
                    int sess;
                    if (!sessCache.TryGetValue(pid, out sess)) {
                        try { sess = System.Diagnostics.Process.GetProcessById(pid).SessionId; } catch { sess = -1; }
                        sessCache[pid] = sess;
                    }
                    results.Add(new Entry { Pid = pid, Handle = hv, Access = access, Name = name, Integrity = integ, SessionId = sess });
                } finally { CloseHandle(dup); }
            }
            foreach (var kv in procCache) if (kv.Value != IntPtr.Zero) CloseHandle(kv.Value);
            return results.ToArray();
        } finally { Marshal.FreeHGlobal(buf); }
    }
}
'@

try { Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop }
catch { Write-Host "[!] Failed to compile handle audit: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }

# ── PDO -> DeviceKey map from the catalog (a HID handle resolves to \Device\NNNNNN, not VID/PID) ──
$deviceMap = @{}
$catalogUsed = ''
if (-not [string]::IsNullOrWhiteSpace($DeviceCatalogPath) -and (Test-Path $DeviceCatalogPath)) {
    $catalogUsed = $DeviceCatalogPath
    try {
        $cat = Get-Content $DeviceCatalogPath -Raw | ConvertFrom-Json
        foreach ($e in @($cat.ReadSurfaces)) {
            if ($null -eq $e -or [string]::IsNullOrWhiteSpace($e.InterfacePath)) { continue }
            $pdo = [Dha]::ProbeDeviceName([string]$e.InterfacePath)
            if (-not [string]::IsNullOrWhiteSpace($pdo) -and -not $deviceMap.ContainsKey($pdo)) { $deviceMap[$pdo] = [string]$e.DeviceKey }
        }
    } catch { }
}

$targets = @()
if ($ProcessId.Count -gt 0) { $targets += $ProcessId }
if ($ProcessName.Count -gt 0) {
    foreach ($n in $ProcessName) {
        $leaf = $n -replace '\.exe$', ''
        Get-Process -Name $leaf -ErrorAction SilentlyContinue | ForEach-Object { $targets += $_.Id }
    }
}
$targets = @($targets | Sort-Object -Unique)

if (-not $Silent) {
    Write-Host "[*] Device-handle audit ($(if ($elevated) { 'elevated' } else { 'standard user: own processes' }))$(if ($targets.Count) { ", target PIDs: $($targets -join ',')" })..." -ForegroundColor Cyan
}
$totalHandles = 0; $scanned = 0; $skipped = ''; $truncated = $false; $timedOut = 0
$deadlineTicks = if ($TimeoutSeconds -gt 0) { [DateTime]::UtcNow.AddSeconds($TimeoutSeconds).Ticks } else { 0 }
$script:consoleSession = [Dha]::ActiveConsoleSession()
$sessions = [Dha]::ListSessions()
$sessionMap = @{}
foreach ($s in $sessions) { $sessionMap[[int]$s.Id] = $s }
$entries = [Dha]::Enumerate([int[]]$targets, [bool]$IncludeNonHid, [string[]]@($deviceMap.Keys), $MaxHandlesPerProcess, $QueryTimeoutMs, $deadlineTicks, [ref]$totalHandles, [ref]$scanned, [ref]$skipped, [ref]$truncated, [ref]$timedOut)

$procNames = @{}
function Get-ProcName([int]$id) {
    if ($procNames.ContainsKey($id)) { return $procNames[$id] }
    $n = "PID_$id"
    try { $n = (Get-Process -Id $id -ErrorAction Stop).ProcessName + ".exe" } catch {}
    $procNames[$id] = $n
    return $n
}

$handles = New-Object System.Collections.Generic.List[PSCustomObject]
foreach ($e in $entries) {
    $devKey = ''
    if ($deviceMap.ContainsKey($e.Name)) { $devKey = $deviceMap[$e.Name] }
    elseif ($e.Name -match '(?i)(VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?(&COL[0-9A-F]{2})?)') { $devKey = $matches[1].ToUpperInvariant() }
    elseif ($e.Name -match '(?i)VID&([0-9A-F]{6,8})_PID&([0-9A-F]{4})') { $devKey = 'BT:VID&' + $matches[1].ToUpperInvariant() + '_PID&' + $matches[2].ToUpperInvariant() }
    elseif ($e.Name -match '(?i)(?:DEV_|_)([0-9A-F]{12})(?:\\|$)') { $devKey = 'BT:DEV_' + $matches[1].ToUpperInvariant() }
    $read  = (($e.Access -band 0x1) -ne 0) -or (($e.Access -band 0x20000) -ne 0) -or (($e.Access -band 0x80000000) -ne 0) -or (($e.Access -band 0x100000) -ne 0)
    $write = (($e.Access -band 0x2) -ne 0) -or (($e.Access -band 0x40000000) -ne 0)
    $handles.Add([PSCustomObject]@{
        ProcessId     = $e.Pid
        ProcessName   = (Get-ProcName $e.Pid)
        Integrity     = $e.Integrity
        SessionId     = $e.SessionId
        SameSessionAsConsole = ($script:consoleSession -ge 0 -and $e.SessionId -eq $script:consoleSession)
        SessionName   = if ($sessionMap.ContainsKey([int]$e.SessionId)) { $sessionMap[[int]$e.SessionId].Name } else { '' }
        SessionState  = if ($sessionMap.ContainsKey([int]$e.SessionId)) { $sessionMap[[int]$e.SessionId].State } else { 'Unknown' }
        SessionUser   = if ($sessionMap.ContainsKey([int]$e.SessionId)) { $sessionMap[[int]$e.SessionId].User } else { '' }
        Handle        = ('0x{0:X}' -f $e.Handle)
        GrantedAccess = ('0x{0:X8}' -f $e.Access)
        ReadAccess    = $read
        WriteAccess   = $write
        ObjectName    = $e.Name
        DeviceKey     = $devKey
        IsHid         = ($e.Name -match '(?i)HID#') -or ($devKey -ne '')
    })
}

$sw.Stop()
$out = [PSCustomObject]@{
    GeneratedAt       = (Get-Date).ToString('o')
    ElapsedSeconds    = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    Elevated          = $elevated
    Coverage          = if ($elevated) { 'all processes' } else { 'current user processes only' }
    TargetProcesses   = @($targets)
    CatalogUsed       = $catalogUsed
    PdoDeviceMapCount = $deviceMap.Count
    ConsoleSessionId  = $script:consoleSession
    Sessions          = @($sessions | ForEach-Object { [PSCustomObject]@{ Id = $_.Id; Name = $_.Name; State = $_.State; User = $_.User } })
    TotalHandles      = $totalHandles
    FileHandlesScanned = $scanned
    SkippedProcesses  = $skipped
    Truncated         = $truncated
    TimedOutQueries   = $timedOut
    DeviceHandleCount = $handles.Count
    DeviceHandles     = @($handles)
    Note              = 'Point-in-time host-state snapshot, not a trace. Device identity comes from opening catalog interfaces and matching PDO names. Elevation widens coverage.'
}
$dir = Split-Path -Parent $OutputPath
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$out | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutputPath -Encoding UTF8

if (-not $Silent) {
    Write-Host "[+] Scanned $scanned file handle(s) of $totalHandles; $($handles.Count) device handle(s); PDO map entries: $($deviceMap.Count)." -ForegroundColor Green
    if ($skipped) { Write-Host "    Skipped (too many handles): $skipped" -ForegroundColor Yellow }
    Write-Host "    Exported to: $OutputPath" -ForegroundColor Cyan
}
