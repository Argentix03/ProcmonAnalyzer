#requires -Version 5.1
<#
.SYNOPSIS
    One-command environment check / setup for ProcmonAnalyzer.

.DESCRIPTION
    Verifies PowerShell, Node.js and npm, installs the UI dependencies when missing, counts the
    registered skills, and reports whether the optional toolchains (MSVC + WDK for the research
    driver, signtool) are available.

    Nothing here needs elevation. Nothing here touches a device.

.PARAMETER SkipUiInstall
    Only check; do not run npm install even if node_modules is missing.

.PARAMETER CheckOnly
    Same as -SkipUiInstall (kept for readability in scripts).

.EXAMPLE
    .\Setup.ps1
    .\Setup.ps1 -CheckOnly
#>
[CmdletBinding()]
param(
    [switch]$SkipUiInstall,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$script:fail = 0

function Ok([string]$m)   { Write-Host "  [ok]   $m" -ForegroundColor Green }
function Bad([string]$m)  { Write-Host "  [miss] $m" -ForegroundColor Red; $script:fail++ }
function Warn([string]$m) { Write-Host "  [warn] $m" -ForegroundColor Yellow }

Write-Host "[*] ProcmonAnalyzer setup check" -ForegroundColor Cyan

# PowerShell
if ($PSVersionTable.PSVersion -ge [version]'5.1') { Ok "PowerShell $($PSVersionTable.PSVersion)" }
else { Bad "PowerShell 5.1+ required (found $($PSVersionTable.PSVersion))" }

# Node / npm
$node = Get-Command node -ErrorAction SilentlyContinue
if ($node) {
    $nodeVersion = (& node --version) -replace '^v', ''
    try {
        if ([version]$nodeVersion -ge [version]'18.0') { Ok "Node.js $nodeVersion" }
        else { Warn "Node.js $nodeVersion found; 18+ recommended (global fetch is used by the AI providers)" }
    } catch { Ok "Node.js $nodeVersion" }
} else { Bad "Node.js not found (18+ required for the UI)" }

$npm = Get-Command npm -ErrorAction SilentlyContinue
if ($npm) { Ok "npm $(npm --version)" } else { Bad "npm not found" }

# UI dependencies
$uiDir = Join-Path $PSScriptRoot 'ui'
$modules = Join-Path $uiDir 'node_modules'
if (Test-Path $modules) {
    Ok "UI dependencies present"
} elseif ($CheckOnly -or $SkipUiInstall) {
    Warn "UI dependencies missing (run .\Setup.ps1 without -CheckOnly)"
} else {
    Write-Host "  [..] installing UI dependencies (npm install)..." -ForegroundColor Gray
    & npm --prefix $uiDir install --no-audit --no-fund | Out-Null
    if ($LASTEXITCODE -eq 0 -and (Test-Path $modules)) { Ok "UI dependencies installed" }
    else { Bad "npm install failed (exit $LASTEXITCODE)" }
}

# Skills
$skillsDir = Join-Path $PSScriptRoot 'skills'
if (Test-Path $skillsDir) {
    $skills = @(Get-ChildItem $skillsDir -Directory)
    Ok "$($skills.Count) skills present"
} else { Bad "skills/ directory missing" }

# Optional: MSVC + WDK for the research driver
$cl = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\2022' -Recurse -Filter cl.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if ($cl) { Ok "MSVC compiler found (driver build available)" }
else { Warn "MSVC not found - ProcmonSecDrv.sys cannot be built here" }

$wdk = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.19041.0\km'
if (Test-Path $wdk) { Ok "WDK headers found" } else { Warn "WDK (km headers) not found - driver build unavailable" }

# Optional: signtool
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if ($signtool) { Ok "signtool found (test-signing available)" } else { Warn "signtool not found - driver signing needs the Windows SDK" }

Write-Host ""
if ($script:fail -gt 0) {
    Write-Host "Setup incomplete: $($script:fail) required item(s) missing." -ForegroundColor Red
    exit 1
}
Write-Host "Ready. Start the UI with: .\Start-UI.ps1" -ForegroundColor Green
exit 0
