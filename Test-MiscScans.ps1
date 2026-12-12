#requires -Version 5.1
<#
.SYNOPSIS
    Regression tests for the Misc-Scans dispatcher (ROADMAP section 9).
.DESCRIPTION
    Checks the registry, a real scan run into a temp tree, the meta record, and refusal of an
    unknown scan id. No host mutation, no device report reads.
#>
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ('miscscan_' + [guid]::NewGuid().ToString('N'))
$script:fails = 0
function Check([bool]$cond, [string]$msg) {
    if ($cond) { Write-Host "  PASS  $msg" -ForegroundColor Green }
    else { Write-Host "  FAIL  $msg" -ForegroundColor Red; $script:fails++ }
}
$dispatcher = Join-Path $PSScriptRoot 'skills\Misc-Scans\scripts\Invoke-MiscScan.ps1'

try {
    Write-Host "[1] Registry" -ForegroundColor Cyan
    $list = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $dispatcher -List 2>&1) | Out-String
    Check ($LASTEXITCODE -eq 0) 'dispatcher -List exits 0'
    foreach ($id in 'credential-readability','hid-surface','device-handles','system-permissions') {
        Check ($list -match [regex]::Escape($id)) "registry contains $id"
    }

    Write-Host "[2] Run hid-surface" -ForegroundColor Cyan
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $dispatcher -Scan hid-surface -OutputDirectory $root -Quiet | Out-Null
    Check ($LASTEXITCODE -eq 0) 'hid-surface scan exits 0'
    $scanDir = Get-ChildItem (Join-Path $root 'hid-surface') -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
    Check ($null -ne $scanDir) 'scan output directory created'
    if ($null -ne $scanDir) {
        $outFile = Join-Path $scanDir.FullName 'hid-surface.json'
        $metaFile = Join-Path $scanDir.FullName 'scan.meta.json'
        Check (Test-Path $outFile) 'scan JSON written'
        Check (Test-Path $metaFile) 'scan meta written'
        if (Test-Path $metaFile) {
            $meta = Get-Content $metaFile -Raw | ConvertFrom-Json
            Check ($meta.scan -eq 'hid-surface') 'meta records the scan id'
            Check ($meta.exitCode -eq 0) 'meta records exit code 0'
            Check ($meta.outputExists -eq $true) 'meta records outputExists'
            Check ($meta.elevated -is [bool]) 'meta records elevation'
        }
        if (Test-Path $outFile) {
            $json = Get-Content $outFile -Raw | ConvertFrom-Json
            Check ($null -ne $json.ReadSurfaces) 'HID catalog shape preserved'
        }
    }

    Write-Host "[3] Refusals" -ForegroundColor Cyan
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $dispatcher -Scan does-not-exist -OutputDirectory $root -Quiet | Out-Null
    Check ($LASTEXITCODE -eq 1) 'unknown scan id exits 1'

    Write-Host ""
    if ($script:fails -eq 0) { Write-Host "Misc-scan regression: all passed" -ForegroundColor Green; exit 0 }
    Write-Host ("Misc-scan regression: {0} failed" -f $script:fails) -ForegroundColor Red
    exit 1
}
finally {
    Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
}
