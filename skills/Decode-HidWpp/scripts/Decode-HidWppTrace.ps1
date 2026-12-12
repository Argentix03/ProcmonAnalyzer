#requires -Version 5.1
<#
.SYNOPSIS
    Decode a HID WPP trace (hidclass / hidusb) end to end: PDB signatures -> symbol server ->
    tracepdb TMFs -> tracefmt text.

.DESCRIPTION
    The HID class/miniport drivers emit WPP (not manifest ETW). `tracerpt` shows those events as
    unknown; decoding needs the TMF files generated from the driver PDBs. This script automates
    the recipe:

      1. read the CodeView (RSDS) signature from hidclass.sys / hidusb.sys,
      2. download the matching PDBs from the Microsoft symbol server (cached),
      3. generate TMFs with `tracepdb`,
      4. decode the ETL with `tracefmt` (the ETL is a positional argument),
      5. write <etl>.decoded.txt and a JSON summary.

    Captured ETLs from `NativeTrace.ps1 -IncludeHidWpp` / `CaptureNativeTrace.ps1 -IncludeHidWpp`
    are the expected input. Requires the Windows SDK/WDK tools (tracepdb.exe, tracefmt.exe); the
    script fails with a clear message when they are absent.

.PARAMETER EtlPath
    The captured .etl.

.PARAMETER OutputPath
    Decoded text file. Default: <etl dir>\<base>.decoded.txt

.PARAMETER WorkDir
    Cache root for PDBs/TMFs. Default: <etl dir>\wpp_decode

.PARAMETER Binaries
    Driver images to resolve PDBs for. Default: hidclass.sys + hidusb.sys from System32\drivers.

.PARAMETER SymbolServer
    Symbol server URL. Default: https://msdl.microsoft.com/download/symbols

.EXAMPLE
    .\Decode-HidWppTrace.ps1 -EtlPath C:\captures\hid_wpp.etl
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$EtlPath,
    [string]$OutputPath = '',
    [string]$WorkDir = '',
    [string[]]$Binaries = @(),
    [string]$SymbolServer = 'https://msdl.microsoft.com/download/symbols'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $EtlPath)) { Write-Host "[!] ETL not found: $EtlPath" -ForegroundColor Red; exit 1 }
$EtlPath = (Resolve-Path -LiteralPath $EtlPath).Path
$etlDir = Split-Path -Parent $EtlPath
$etlBase = [System.IO.Path]::GetFileNameWithoutExtension($EtlPath)
if (-not $OutputPath) { $OutputPath = Join-Path $etlDir "$etlBase.decoded.txt" }
if (-not $WorkDir) { $WorkDir = Join-Path $etlDir 'wpp_decode' }
if ($Binaries.Count -eq 0) {
    $Binaries = @(
        (Join-Path $env:SystemRoot 'System32\drivers\hidclass.sys'),
        (Join-Path $env:SystemRoot 'System32\drivers\hidusb.sys')
    )
}

$symbolDir = Join-Path $WorkDir 'symbols'
$tmfDir = Join-Path $WorkDir 'tmf'
New-Item -ItemType Directory -Force -Path $symbolDir, $tmfDir | Out-Null

function Find-WdkTool([string]$Name) {
    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
        (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    foreach ($root in $roots) {
        $hit = Get-ChildItem -LiteralPath $root -Recurse -Filter $Name -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    return $null
}

Write-Host "[*] Checking WDK toolchain (tracepdb/tracefmt)..." -ForegroundColor Gray
$tracepdb = Find-WdkTool 'tracepdb.exe'
$tracefmt = Find-WdkTool 'tracefmt.exe'
if (-not $tracepdb -or -not $tracefmt) {
    Write-Host "[!] tracepdb.exe / tracefmt.exe not found (Windows SDK or WDK required)." -ForegroundColor Red
    Write-Host "    Install the Windows SDK (Windows Performance Toolkit / Debugging Tools) and retry." -ForegroundColor Yellow
    exit 1
}

# CodeView signature reader (RSDS): GUID + age + PDB name.
$cs = @'
using System;
using System.IO;
using System.Text;
public static class WppPdbSig {
    public static string Get(string path) {
        if (!File.Exists(path)) return "";
        byte[] b = File.ReadAllBytes(path);
        if (b.Length < 64) return "";
        int peOff = BitConverter.ToInt32(b, 0x3C);
        if (peOff <= 0 || peOff + 24 > b.Length) return "";
        if (BitConverter.ToUInt32(b, peOff) != 0x00004550) return "";
        int opt = peOff + 24;
        ushort magic = BitConverter.ToUInt16(b, opt);
        int ddOff = (magic == 0x20b) ? opt + 112 : opt + 96;
        int debugRva = BitConverter.ToInt32(b, ddOff + 6 * 8);
        int debugSize = BitConverter.ToInt32(b, ddOff + 6 * 8 + 4);
        if (debugRva == 0 || debugSize == 0) return "";
        int nSec = BitConverter.ToUInt16(b, peOff + 6);
        int optSize = BitConverter.ToUInt16(b, peOff + 20);
        int secOff = opt + optSize;
        int fileOff = -1;
        for (int i = 0; i < nSec; i++) {
            int s = secOff + i * 40;
            uint va = BitConverter.ToUInt32(b, s + 12);
            uint vs = BitConverter.ToUInt32(b, s + 8);
            uint raw = BitConverter.ToUInt32(b, s + 20);
            uint rawSize = BitConverter.ToUInt32(b, s + 16);
            if (debugRva >= va && debugRva < va + Math.Max(vs, rawSize)) { fileOff = (int)(raw + (debugRva - va)); break; }
        }
        if (fileOff < 0) return "";
        int count = debugSize / 28;
        for (int i = 0; i < count; i++) {
            int e = fileOff + i * 28;
            if (e + 28 > b.Length) break;
            uint type = BitConverter.ToUInt32(b, e + 12);
            uint addr = BitConverter.ToUInt32(b, e + 24);
            if (type != 2 || addr == 0) continue;
            int cv = (int)addr;
            if (cv + 24 > b.Length) continue;
            if (Encoding.ASCII.GetString(b, cv, 4) != "RSDS") continue;
            Guid g = new Guid(new byte[] { b[cv+4],b[cv+5],b[cv+6],b[cv+7],b[cv+8],b[cv+9],b[cv+10],b[cv+11],b[cv+12],b[cv+13],b[cv+14],b[cv+15],b[cv+16],b[cv+17],b[cv+18],b[cv+19] });
            uint age = BitConverter.ToUInt32(b, cv + 20);
            int nameOff = cv + 24; int end = nameOff;
            while (end < b.Length && b[end] != 0) end++;
            string name = Encoding.ASCII.GetString(b, nameOff, end - nameOff);
            int slash = name.LastIndexOf('\\'); if (slash >= 0) name = name.Substring(slash + 1);
            return g.ToString("N").ToUpper() + age.ToString("X") + "|" + name;
        }
        return "";
    }
}
'@
try { Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop } catch { }

Write-Host "[*] Resolving PDB signatures from $($Binaries.Count) binary(ies)..." -ForegroundColor Cyan
$resolved = New-Object System.Collections.Generic.List[object]
foreach ($bin in $Binaries) {
    if (-not (Test-Path -LiteralPath $bin)) { Write-Host "[!] Binary missing: $bin" -ForegroundColor Yellow; continue }
    $sig = [WppPdbSig]::Get($bin)
    if (-not $sig) { Write-Host "[!] No CodeView signature in $bin" -ForegroundColor Yellow; continue }
    $parts = $sig.Split('|')
    $id = $parts[0]; $pdbName = $parts[1]
    $url = ($SymbolServer.TrimEnd('/')) + "/$pdbName/$id/$pdbName"
    $pdbPath = Join-Path $symbolDir $pdbName
    if (-not (Test-Path $pdbPath) -or (Get-Item $pdbPath).Length -eq 0) {
        Write-Host "[*] Downloading public symbols: $pdbName ($id)..." -ForegroundColor Cyan
        try {
            Invoke-WebRequest -Uri $url -OutFile $pdbPath -UseBasicParsing -TimeoutSec 120
        } catch {
            Write-Host "[!] PDB download failed: $($_.Exception.Message)" -ForegroundColor Red
            continue
        }
    }
    Write-Host "[*] Generating TMFs from $pdbName..." -ForegroundColor Cyan
    # Native tools write informational text to stderr; with EAP=Stop that raises a
    # NativeCommandError, so relax it around the call only.
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $tracepdb -f $pdbPath -p $tmfDir 2>&1 | Out-Null
    $ErrorActionPreference = $prevEap
    $resolved.Add([PSCustomObject]@{ Binary = $bin; Pdb = $pdbPath; Signature = $id })
}

$tmfCount = (Get-ChildItem -LiteralPath $tmfDir -Filter *.tmf -ErrorAction SilentlyContinue | Measure-Object).Count
$binaryArr = $resolved.ToArray()
if ($tmfCount -eq 0) {
    Write-Host "[!] No TMF files generated; nothing to decode with." -ForegroundColor Red
    exit 1
}
Write-Host "[*] Decoding $etlBase with $tmfCount TMF(s)..." -ForegroundColor Cyan

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$tfOut = & $tracefmt $EtlPath -o $OutputPath -p $tmfDir 2>&1 | Out-String
$tfExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap

$outputBytes = 0
if (Test-Path $OutputPath) { $outputBytes = (Get-Item $OutputPath).Length }
$summary = [PSCustomObject]@{
    etl          = $EtlPath
    decoded      = $OutputPath
    decodedExists = (Test-Path $OutputPath)
    tmfCount     = $tmfCount
    tracefmtExit = $tfExit
    binaries     = $binaryArr
    outputBytes  = $outputBytes
}
$summaryPath = Join-Path $etlDir "$etlBase.decode.json"
$summary | ConvertTo-Json -Depth 4 | Out-File -FilePath $summaryPath -Encoding UTF8

if (-not (Test-Path $OutputPath) -or (Get-Item $OutputPath).Length -eq 0) {
    Write-Host "[!] tracefmt produced no output." -ForegroundColor Red
    $tfOut.Trim() -split "`n" | Select-Object -Last 8 | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
    exit 1
}

# Report decoded providers and unknown share in a single streaming pass.
$knownCount = 0
$unknownCount = 0
$totalLines = 0
$rxKnown = [regex]'\[(hidclass|hidusb)\]'
$rxUnknown = [regex]'^Unknown\('
foreach ($line in [System.IO.File]::ReadLines($OutputPath)) {
    $totalLines++
    if ($rxKnown.IsMatch($line)) { $knownCount++ }
    if ($rxUnknown.IsMatch($line)) { $unknownCount++ }
}
Write-Host ("[+] Decoded {0} line(s): {1} hidclass/hidusb, {2} unknown." -f $totalLines, $knownCount, $unknownCount) -ForegroundColor Green
Write-Host "    Text:    $OutputPath" -ForegroundColor Cyan
Write-Host "    Summary: $summaryPath" -ForegroundColor Cyan
if ($unknown.Count -gt 0) {
    Write-Host "    Unknown events usually mean a missing TMF (other driver version or WPP variant)." -ForegroundColor Yellow
}
exit 0
