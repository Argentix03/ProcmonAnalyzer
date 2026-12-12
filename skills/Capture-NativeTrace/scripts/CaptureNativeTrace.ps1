#requires -Version 5.1
param(
    [switch]$Start,
    [switch]$Stop,
    [string]$TraceName = "NativeRedTeamTrace",
    [string]$OutputPath = (Join-Path $env:TEMP 'RawTrace.etl'),
    # Also record HID class/miniport WPP events (hidclass/hidusb). Captured by GUID;
    # tracerpt cannot decode WPP without TMFs - decode later with tracefmt + tracepdb.
    [switch]$IncludeHidWpp,
    # Record ONLY the HID class/miniport WPP providers (small ETL; implies the WPP set).
    [switch]$HidOnly,
    # Skip the automatic decode on -Stop.
    [switch]$NoDecode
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
                // Parse the SID directly (Revision/Count/Authority/subauthorities). The
                // GetSidSubAuthorityCount P/Invoke returned garbage, mislabelling processes.
                byte count = Marshal.ReadByte(pSid, 1);
                if (count < 1 || count > 15) { integrity = "Unknown"; }
                else {
                    uint authVal = (uint)Marshal.ReadInt32(pSid, 8 + (count - 1) * 4);
                    if (authVal == 0x0000) integrity = "Untrusted";
                    else if (authVal < 0x2000) integrity = "Low";
                    else if (authVal < 0x2010) integrity = "Medium";
                    else if (authVal < 0x3000) integrity = "Medium Plus";
                    else if (authVal < 0x4000) integrity = "High";
                    else if (authVal < 0x5000) integrity = "System";
                    else integrity = "Protected Process";
                }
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
    # Resolve each provider NAME to its GUID and skip providers this build does not expose.
    # A single unknown name makes logman reject the whole manifest ("Element not found"), and
    # multiple -p options are invalid ("Argument 'p' has been defined too many times"), so the
    # manifest is written with resolved GUIDs and exactly one -pf is passed.
    $manifestLines = New-Object System.Collections.Generic.List[string]
    $skipped = New-Object System.Collections.Generic.List[string]
    if (-not $HidOnly) {
    foreach ($prov in $Providers) {
        $parts = $prov -split '\s+', 3
        $name = $parts[0]
        $flags = if ($parts.Count -ge 2) { $parts[1] } else { '0xffffffffffffffff' }
        $level = if ($parts.Count -ge 3) { $parts[2] } else { '0xff' }
        $q = & logman.exe query providers $name 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or $q -notmatch '(\{[0-9A-Fa-f-]{36}\})') {
            [void]$skipped.Add($name)
            continue
        }
        $manifestLines.Add("$($matches[1]) $flags $level")
    }
    }
    if ($manifestLines.Count -eq 0 -and -not ($HidOnly -or $IncludeHidWpp)) {
        Write-Host "[!] ERROR: none of the configured ETW providers exist on this build. No trace will be captured." -ForegroundColor Red
        exit 1
    }
    if ($HidOnly -or $IncludeHidWpp) {
        $manifestLines.Add('{47c779cd-4efd-49d7-9b10-9f16e5c25d06} 0x7FFFFFFF 0xFF')  # hidclass
        $manifestLines.Add('{896f2806-9d0e-4d5f-aa25-7acdbf4eaf2c} 0x7FFFFFFF 0xFF')  # hidusb
        if ($HidOnly) { Write-Host "[+] HID-only capture: WPP providers only (small ETL)." -ForegroundColor Gray }
        else { Write-Host "[+] HID WPP providers enabled (decode with tracefmt; see ROADMAP 5.1)." -ForegroundColor Gray }
    }
    $manifestLines | Out-File $ManifestPath -Encoding ascii

    Write-Host "[+] Binding $($manifestLines.Count) ETW provider(s)$(if ($skipped.Count) { ", unavailable: $($skipped -join ', ')" })..." -ForegroundColor Gray
    & logman.exe create trace $TraceName -pf "$ManifestPath" -o "$OutputPath" -ets | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] ERROR: logman failed to create the ETW session (exit $LASTEXITCODE). No trace will be captured." -ForegroundColor Red
        Write-Host "    Run this command from an elevated (Administrator) PowerShell, then verify with: logman query -ets" -ForegroundColor Yellow
        exit 1
    }
    $verify = & logman.exe query $TraceName -ets 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $verify -notmatch [regex]::Escape($TraceName)) {
        Write-Host "[!] ERROR: session '$TraceName' was not found after creation." -ForegroundColor Red
        exit 1
    }

    if ($HidOnly -or $IncludeHidWpp) {
        # Remember that this ETL carries WPP so -Stop can auto-decode it.
        Set-Content -LiteralPath "$OutputPath.wpp" -Value 'wpp' -Encoding ascii -Force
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

    # Prove the capture actually happened instead of silently reporting success.
    if (-not (Test-Path $OutputPath) -or (Get-Item $OutputPath -ErrorAction SilentlyContinue).Length -eq 0) {
        Write-Host "[!] ERROR: no ETL was written to $OutputPath." -ForegroundColor Red
        Write-Host "    The ETW session was most likely never created. Run -Start elevated and confirm:" -ForegroundColor Yellow
        Write-Host "      logman query -ets | findstr $TraceName" -ForegroundColor Yellow
        exit 1
    }
    Write-Host ("[+] ETL written: {0} ({1:N2} MB)" -f $OutputPath, ((Get-Item $OutputPath).Length / 1MB)) -ForegroundColor Green

    $wppMarker = "$OutputPath.wpp"
    if (($HidOnly -or $IncludeHidWpp -or (Test-Path -LiteralPath $wppMarker)) -and -not $NoDecode) {
        $repoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
        $decoder = Join-Path $repoRoot 'skills\Decode-HidWpp\scripts\Decode-HidWppTrace.ps1'
        if (Test-Path $decoder) {
            Write-Host "[+] Decoding WPP trace..." -ForegroundColor Cyan
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $decoder -EtlPath $OutputPath
            if ($LASTEXITCODE -ne 0) { Write-Host "[!] Decode failed; ETL is still available." -ForegroundColor Yellow }
            Remove-Item -LiteralPath $wppMarker -Force -ErrorAction SilentlyContinue
        } else {
            Write-Host "    Decoder not found at $decoder - decode manually with Decode-HidWppTrace.ps1." -ForegroundColor Yellow
        }
    }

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
