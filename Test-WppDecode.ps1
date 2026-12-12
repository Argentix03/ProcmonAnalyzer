#requires -Version 5.1
<#
.SYNOPSIS
    Regression for the WPP decode pipeline: capture with -IncludeHidWpp, decode with
    Decode-HidWppTrace.ps1, assert decoded text and summary.

.DESCRIPTION
    Capture requires elevation; when not elevated the test reports SKIP and exits 0.
    Uses a short 3-second capture and a throwaway work directory.
#>
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ('wppdec_' + [guid]::NewGuid().ToString('N'))
$script:fails = 0
function Check([bool]$cond, [string]$msg) {
    if ($cond) { Write-Host "  PASS  $msg" -ForegroundColor Green }
    else { Write-Host "  FAIL  $msg" -ForegroundColor Red; $script:fails++ }
}
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

try {
    if (-not $elevated) {
        Write-Host "[!] Not elevated - WPP capture needs admin. SKIP." -ForegroundColor Yellow
        exit 0
    }
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    $etl = Join-Path $root 'wpp.etl'
    $traceName = 'WppDecodeTest_' + ([guid]::NewGuid().ToString('N').Substring(0,6))
    $capture = Join-Path $PSScriptRoot 'skills\Capture-NativeTrace\scripts\CaptureNativeTrace.ps1'
    $decoder = Join-Path $PSScriptRoot 'skills\Decode-HidWpp\scripts\Decode-HidWppTrace.ps1'

    Write-Host "[1] HidOnly capture + auto-decode" -ForegroundColor Cyan
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $capture -Start -HidOnly -OutputPath $etl -TraceName $traceName | Out-Null
    Start-Sleep -Seconds 3
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $capture -Stop -OutputPath $etl -TraceName $traceName | Out-Null
    Check ((Test-Path $etl) -and (Get-Item $etl).Length -gt 0) 'ETL captured'
    Check ((Get-Item $etl).Length -lt 5MB) ('HidOnly ETL is small (' + [math]::Round((Get-Item $etl).Length/1MB,2) + ' MB)')

    Write-Host "[2] Auto-decode on -Stop" -ForegroundColor Cyan
    $decoded = Join-Path $root 'wpp.decoded.txt'
    $summary = Join-Path $root 'wpp.decode.json'
    Check (Test-Path $decoded) 'decoded text written (auto-decode)'
    Check (Test-Path $summary) 'decode summary written'
    if (Test-Path $summary) {
        $s = Get-Content $summary -Raw | ConvertFrom-Json
        Check ($s.tmfCount -ge 1) ('TMFs generated (' + $s.tmfCount + ')')
        Check ($s.binaries.Count -ge 1) 'driver PDB resolved'
    }
    if (Test-Path $decoded) {
        $size = (Get-Item $decoded).Length
        Check ($size -gt 0) ('decoded output non-empty (' + $size + ' bytes)')
    }

    Write-Host ""
    if ($script:fails -eq 0) { Write-Host "WPP decode regression: all passed" -ForegroundColor Green; exit 0 }
    Write-Host ("WPP decode regression: {0} failed" -f $script:fails) -ForegroundColor Red
    exit 1
}
finally {
    Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
}
