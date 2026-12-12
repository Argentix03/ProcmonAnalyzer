#requires -Version 5.1
<#
.SYNOPSIS
    Dispatcher for opt-in, host-state "miscellaneous scans" (ROADMAP section 9).

.DESCRIPTION
    Misc scans answer "what does this host look like right now?" - they are context, not
    trace evidence. This dispatcher:

      - reads skills/Misc-Scans/scans.json (the registry),
      - refuses mutating scans unless -Force,
      - refuses scans whose requiredPrivilege is above the current token unless -Force,
      - writes misc_scans/<id>/<utc>.json plus a <utc>.meta.json record,
      - never merges anything into high_confidence_leads.json.

    Exit codes: 0 all requested scans completed, 1 one or more failed, 2 usage/registry error.

.PARAMETER Scan
    One or more scan ids. Omit with -List to see the registry.

.PARAMETER List
    Print the registry and exit.

.PARAMETER OutputDirectory
    Root for scan output. Default: <current dir>\misc_scans

.PARAMETER IncludePath
    Forwarded to scans that accept -IncludePath (offline images, fixtures).

.PARAMETER Force
    Run mutating scans and scans whose privilege requirement is not met.

.PARAMETER Quiet
    Suppress progress output.

.EXAMPLE
    .\Invoke-MiscScan.ps1 -List

.EXAMPLE
    .\Invoke-MiscScan.ps1 -Scan hid-surface,device-handles
#>
[CmdletBinding()]
param(
    [string[]]$Scan = @(),
    [switch]$List,
    [string]$OutputDirectory = (Join-Path (Get-Location) 'misc_scans'),
    [string[]]$IncludePath = @(),
    [switch]$Force,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'
$skillRoot = Split-Path -Parent $PSScriptRoot          # skills\Misc-Scans
$repoRoot  = Split-Path -Parent (Split-Path -Parent $skillRoot)
$registryPath = Join-Path $skillRoot 'scans.json'

function Write-Status([string]$Message) {
    if (-not $Quiet) { Write-Host $Message -ForegroundColor Cyan }
}

if (-not (Test-Path $registryPath)) { Write-Host "[!] Registry not found: $registryPath" -ForegroundColor Red; exit 2 }
$registry = Get-Content $registryPath -Raw | ConvertFrom-Json
$entries = @($registry.scans)
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if ($List -or $Scan.Count -eq 0) {
    $entries | Select-Object id, title, requiredPrivilege, mutating, script | Format-Table -AutoSize
    exit 0
}

$utc = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$results = New-Object System.Collections.Generic.List[object]
$failed = 0

foreach ($id in $Scan) {
    $entry = $entries | Where-Object { $_.id -eq $id } | Select-Object -First 1
    if ($null -eq $entry) { Write-Host "[!] Unknown scan id: $id" -ForegroundColor Red; $failed++; continue }

    if ($entry.mutating -eq $true -and -not $Force) {
        Write-Host "[!] '$id' is marked mutating; pass -Force to run it deliberately." -ForegroundColor Yellow
        $failed++
        continue
    }
    if ($entry.requiredPrivilege -ne 'user' -and -not $elevated -and -not $Force) {
        Write-Host "[!] '$id' needs $($entry.requiredPrivilege) privilege; re-run elevated or pass -Force for a partial result." -ForegroundColor Yellow
        $failed++
        continue
    }

    $scriptPath = Join-Path $repoRoot $entry.script
    if (-not (Test-Path $scriptPath)) { Write-Host "[!] Scan script missing: $scriptPath" -ForegroundColor Red; $failed++; continue }

    $scanDir = Join-Path (Join-Path $OutputDirectory $entry.id) $utc
    New-Item -ItemType Directory -Force -Path $scanDir | Out-Null
    $outPath = Join-Path $scanDir "$($entry.id).json"
    $metaPath = Join-Path $scanDir 'scan.meta.json'

    $argList = @('-OutputPath', $outPath, '-Silent')
    foreach ($a in @($entry.additionalArgs)) { if ($a) { $argList += $a } }
    if ($IncludePath.Count -gt 0) {
        $supportsInclude = (Get-Content $scriptPath -Raw) -match 'IncludePath'
        if ($supportsInclude) { $argList += '-IncludePath'; $argList += $IncludePath }
    }
    # Device-handle audit wants a catalog if one is handy; harmless when absent.
    if ($entry.id -eq 'device-handles') {
        $candidateCatalog = Join-Path $repoRoot 'hid_device_catalog.json'
        if (Test-Path $candidateCatalog) { $argList += '-DeviceCatalogPath'; $argList += $candidateCatalog }
    }

    Write-Status "[*] Running scan '$($entry.id)' -> $outPath"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $exit = 0
    try {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath @argList | Out-Null
        $exit = $LASTEXITCODE
    } catch {
        $exit = 1
        Write-Host "[!] $($entry.id) threw: $($_.Exception.Message)" -ForegroundColor Red
    }
    $sw.Stop()

    $meta = [PSCustomObject]@{
        scan        = $entry.id
        title       = $entry.title
        script      = $entry.script
        startedUtc  = $utc
        durationSec = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
        exitCode    = $exit
        elevated    = $elevated
        host        = $env:COMPUTERNAME
        output      = $outPath
        outputExists = (Test-Path $outPath)
        args        = $argList
    }
    $meta | ConvertTo-Json -Depth 4 | Out-File -FilePath $metaPath -Encoding UTF8

    if ($exit -ne 0 -or -not (Test-Path $outPath)) { $failed++ }
    $results.Add($meta)
}

$results | Select-Object scan, durationSec, exitCode, outputExists, output | Format-Table -AutoSize
if ($failed -gt 0) {
    Write-Host "[!] $failed scan(s) failed or were refused." -ForegroundColor Red
    exit 1
}
Write-Status "[+] All requested scans completed."
exit 0
