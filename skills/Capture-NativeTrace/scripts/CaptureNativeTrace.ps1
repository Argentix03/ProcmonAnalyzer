param(
    [switch]$Start,
    [switch]$Stop,
    [string]$TraceName = "NativeRedTeamTrace",
    [string]$OutputPath = (Join-Path $env:TEMP 'RawTrace.etl')
)

if (-not $Start -and -not $Stop) {
    Write-Host "Please specify -Start or -Stop." -ForegroundColor Yellow
    exit 1
}

# Ensure running as Administrator
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[!] ERROR: This script must be run as Administrator to bind ETW telemetry providers." -ForegroundColor Red
    exit 1
}

$csharpCode = @"
using System;
using System.Runtime.InteropServices;

namespace Win32Security {
    public class ProcessToken {
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, uint TokenInformationLength, out uint ReturnLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern IntPtr GetSidSubAuthority(IntPtr pSid, uint nSubAuthority);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern IntPtr GetSidSubAuthorityCount(IntPtr pSid);

        public static string GetIntegrityLevel(int processId) {
            IntPtr hProcess = OpenProcess(0x1000, false, processId); // PROCESS_QUERY_LIMITED_INFORMATION
            if (hProcess == IntPtr.Zero) hProcess = OpenProcess(0x0400, false, processId);
            if (hProcess == IntPtr.Zero) return "System";

            IntPtr hToken;
            if (!OpenProcessToken(hProcess, 0x0008, out hToken)) { // TOKEN_QUERY
                CloseHandle(hProcess);
                return "Unknown";
            }

            uint returnLength = 0;
            GetTokenInformation(hToken, 25, IntPtr.Zero, 0, out returnLength);
            if (returnLength == 0) {
                CloseHandle(hToken);
                CloseHandle(hProcess);
                return "Unknown";
            }

            IntPtr tokenInfo = Marshal.AllocHGlobal((int)returnLength);
            bool result = GetTokenInformation(hToken, 25, tokenInfo, returnLength, out returnLength);

            string integrity = "Unknown";
            if (result) {
                IntPtr pSid = Marshal.ReadIntPtr(tokenInfo);
                IntPtr countPtr = GetSidSubAuthorityCount(pSid);
                byte count = Marshal.ReadByte(countPtr);
                IntPtr authPtr = GetSidSubAuthority(pSid, (uint)(count - 1));
                uint authVal = (uint)Marshal.ReadInt32(authPtr);

                if (authVal == 0x0000) integrity = "Untrusted";
                else if (authVal < 0x2000) integrity = "Low";
                else if (authVal < 0x2010) integrity = "Medium";
                else if (authVal < 0x3000) integrity = "Medium Plus";
                else if (authVal < 0x4000) integrity = "High";
                else if (authVal < 0x5000) integrity = "System";
                else integrity = "Protected Process";
            }

            Marshal.FreeHGlobal(tokenInfo);
            CloseHandle(hToken);
            CloseHandle(hProcess);

            return integrity;
        }
    }
}
"@
try {
    Add-Type -TypeDefinition $csharpCode -Language CSharp -ErrorAction SilentlyContinue
} catch {}

function Get-ProcessSnapshotMap {
    param([hashtable]$Existing = @{})
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        $pidStr = $p.Id.ToString()
        $integrity = "Unknown"
        try { $integrity = [Win32Security.ProcessToken]::GetIntegrityLevel($p.Id) } catch {}
        $Existing[$pidStr] = @{
            "ProcessName" = $p.ProcessName + ".exe"
            "Integrity"   = $integrity
        }
    }
    return $Existing
}

$OutDir = Split-Path $OutputPath
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = "." }
$DumpOutput = Join-Path $OutDir "ActiveProcessesSnapshot.json"

if ($Start) {
    Write-Host "[+] Initializing Native ETW Telemetry Engine..." -ForegroundColor Cyan

    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }

    logman stop $TraceName -ets 2>$null | Out-Null

    $InitialSnapshot = Get-ProcessSnapshotMap
    $InitialSnapshot | ConvertTo-Json -Depth 3 -Compress | Out-File $DumpOutput -Encoding UTF8

    Write-Host "[+] Generating ETW Provider Manifest..."
    $ManifestPath = Join-Path $OutDir "etw_providers.txt"
    $Providers = @(
        "Microsoft-Windows-Kernel-File 0xffffffffffffffff 0xff"
        "Microsoft-Windows-Kernel-Process 0xffffffffffffffff 0xff"
        "Microsoft-Windows-Security-Auditing 0xffffffffffffffff 0xff"
        "Microsoft-Windows-Kernel-Registry 0xffffffffffffffff 0xff"
        "Microsoft-Windows-RPC 0xffffffffffffffff 0xff"
        "Microsoft-Windows-COMRuntime 0xffffffffffffffff 0xff"
        "Microsoft-Windows-WMI-Activity 0xffffffffffffffff 0xff"
        "Microsoft-Windows-Kernel-Object 0xffffffffffffffff 0xff"
    )
    $Providers | Out-File $ManifestPath -Encoding ascii

    Write-Host "[+] Binding Kernel & Subsystem Providers: File, Process, Auditing, Registry, RPC, COM, WMI, Object..."
    # Use -p by provider NAME rather than -pf with a manifest: logman's -pf parser is picky
    # about provider-file syntax and fails with "Element not found" on some builds, silently
    # producing no ETL. -p accepts names or GUIDs and fails loudly, which we now check.
    $logmanArgs = @('create', 'trace', $TraceName)
    foreach ($prov in $Providers) {
        $parts = $prov -split '\s+', 3
        if ($parts.Count -eq 3) { $logmanArgs += @('-p', $parts[0], $parts[1], $parts[2]) }
    }
    $logmanArgs += @('-o', "$OutputPath", '-ets')
    & logman.exe @logmanArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] ERROR: logman failed to create the ETW session (exit $LASTEXITCODE). No trace will be captured." -ForegroundColor Red
        Write-Host "    Try an elevated (Administrator) PowerShell, and verify with: logman query -ets" -ForegroundColor Yellow
        exit 1
    }

    Write-Host "[+] ETW Trace '$TraceName' is actively running and locked securely to OS." -ForegroundColor Green

    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
        $balloon = New-Object System.Windows.Forms.NotifyIcon
        $balloon.Icon = [System.Drawing.SystemIcons]::Information
        $balloon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Info
        $balloon.BalloonTipTitle = "ETW Tracer"
        $balloon.BalloonTipText = "Native ETW Telemetry Capture has Started!"
        $balloon.Visible = $true
        $balloon.ShowBalloonTip(3000)
        Start-Sleep -Milliseconds 500
        $balloon.Dispose()
    } catch {}
    exit 0
}

if ($Stop) {
    Write-Host "[+] Attempting to terminate trace '$TraceName'..." -ForegroundColor Cyan
    logman stop $TraceName -ets 2>$null | Out-Null

    Write-Host "[+] Native ETW Socket Closed safely." -ForegroundColor Green

    Write-Host "[+] Generating Hybrid Real-Time Process Snapshot..." -ForegroundColor Yellow
    $Snapshot = @{}
    if (Test-Path $DumpOutput) {
        try {
            $loaded = Get-Content $DumpOutput -Raw | ConvertFrom-Json
            foreach ($prop in $loaded.PSObject.Properties) {
                $Snapshot[$prop.Name] = @{
                    "ProcessName" = $prop.Value.ProcessName
                    "Integrity"   = $prop.Value.Integrity
                }
            }
        } catch {}
    }
    $Snapshot = Get-ProcessSnapshotMap -Existing $Snapshot
    $Snapshot | ConvertTo-Json -Depth 3 -Compress | Out-File $DumpOutput -Encoding UTF8
    Write-Host "[+] Secure Snapshot generated containing $($Snapshot.Count) entries at: $DumpOutput" -ForegroundColor Green

    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
        $balloon = New-Object System.Windows.Forms.NotifyIcon
        $balloon.Icon = [System.Drawing.SystemIcons]::Information
        $balloon.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Info
        $balloon.BalloonTipTitle = "ETW Tracer"
        $balloon.BalloonTipText = "ETW Capture Stopped Successfully!`nGenerated Snapshot with $($Snapshot.Count) active PIDs."
        $balloon.Visible = $true
        $balloon.ShowBalloonTip(3000)
        Start-Sleep -Milliseconds 500
        $balloon.Dispose()
    } catch {}
}
