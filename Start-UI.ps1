#requires -Version 5.1
<#
.SYNOPSIS
    Start the ProcmonAnalyzer web UI.

.DESCRIPTION
    Runs the setup check (installing UI dependencies if needed) and then serves ui/server.js.
    The server must run ELEVATED for full-coverage enrichment (the device-handle audit needs
    PROCESS_DUP_HANDLE on other users' processes); without elevation it still runs with partial
    coverage and records Elevated=false.

.PARAMETER Port
    TCP port for the UI. Default 3000. Passed to the server via the PORT environment variable.

.PARAMETER CheckOnly
    Run the setup check and exit without starting the server.

.EXAMPLE
    .\Start-UI.ps1
    .\Start-UI.ps1 -Port 8080
#>
[CmdletBinding()]
param(
    [int]$Port = 3000,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'Setup.ps1') -CheckOnly
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] Setup check failed; fix the missing items first." -ForegroundColor Red
    exit 1
}
if ($CheckOnly) { exit 0 }

$uiDir = Join-Path $PSScriptRoot 'ui'
$env:PORT = [string]$Port
Write-Host "[*] Starting ProcmonAnalyzer UI on http://localhost:$Port" -ForegroundColor Cyan
Write-Host "    (Ctrl+C to stop)" -ForegroundColor Gray
Push-Location $uiDir
try {
    & node server.js
} finally {
    Pop-Location
}
