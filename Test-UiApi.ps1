#requires -Version 5.1
<#
.SYNOPSIS
    Regression tests for the ProcmonAnalyzer UI API (context, prompt preview, misc scans).
.DESCRIPTION
    Starts ui/server.js on a private port with a synthetic project, exercises the endpoints the
    recent UI work added, then stops the server and removes the fixture. Skips when Node is absent.

    Read-only against the host: the fixture project lives under projects/ (gitignored) and the
    misc-scan run uses hid-surface (no device report reads).
#>
$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
$port = 31999
$baseUrl = "http://localhost:$port"
$proj = 'apitest_' + ([guid]::NewGuid().ToString('N').Substring(0,6))
$projDir = Join-Path $repo "projects\$proj"
$script:fails = 0
function Check([bool]$cond, [string]$msg) {
    if ($cond) { Write-Host "  PASS  $msg" -ForegroundColor Green }
    else { Write-Host "  FAIL  $msg" -ForegroundColor Red; $script:fails++ }
}

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host "[!] Node.js not found - SKIP." -ForegroundColor Yellow
    exit 0
}

New-Item -ItemType Directory -Force -Path $projDir | Out-Null
@'
{
  "GeneratedAt": "2026-01-01T00:00:00Z",
  "Elevated": true,
  "ConsoleSessionId": 1,
  "Sessions": [ { "Id": 1, "Name": "Console", "State": "Active", "User": "TEST\\console" } ],
  "DeviceHandles": [
    { "ProcessName": "vendor.exe", "ProcessId": 42, "Integrity": "Medium", "SessionId": 1, "SessionUser": "TEST\\console", "SameSessionAsConsole": true, "GrantedAccess": "0x0012019F", "ReadAccess": true, "DeviceKey": "VID_AAAA&PID_0001&MI_00&COL03", "ObjectName": "\\Device\\00000001" }
  ]
}
'@ | Set-Content (Join-Path $projDir 'device_handles.json') -Encoding UTF8
@'
{ "ReadSurfaceCount": 1, "DirectLeadCount": 1,
  "ReadSurfaces": [],
  "DirectLeads": [ { "Severity": "High", "ExploitPrimitive": "CredentialFile_Readable", "ReadableFrom": "LowPriv", "Path": "C:\\test\\creds.txt" } ] }
'@ | Set-Content (Join-Path $projDir 'read_surfaces_audit.json') -Encoding UTF8
@'
{ "ReadSurfaces": [ { "DeviceKey": "VID_AAAA&PID_0001&MI_00&COL03", "UsagePage": "0xFFC0", "Usage": "0x0002", "MirrorSignature": true, "CanRead": true, "TlcClass": "Shared" } ] }
'@ | Set-Content (Join-Path $projDir 'hid_device_catalog.json') -Encoding UTF8
@'
{ "DirectLeads": [ { "Severity": "High", "ExploitPrimitive": "ScheduledTask_OnDemand_Run", "Path": "C:\\test\\task", "EffectivePrincipal": "SYSTEM" } ] }
'@ | Set-Content (Join-Path $projDir 'system_permissions_audit.json') -Encoding UTF8

$prevPort = $env:PORT
$env:PORT = [string]$port
$server = Start-Process node -ArgumentList 'server.js' -WorkingDirectory (Join-Path $repo 'ui') -PassThru -WindowStyle Hidden
try {
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 400
        try { $r = Invoke-WebRequest $baseUrl -UseBasicParsing -TimeoutSec 2; if ($r.StatusCode -eq 200) { $ready = $true; break } } catch { }
    }
    Check $ready 'server started'
    if (-not $ready) { exit 1 }

    Write-Host "[1] Static UI" -ForegroundColor Cyan
    $html = (Invoke-WebRequest $baseUrl -UseBasicParsing).Content
    Check ($html -match 'id="promptModal"') 'prompt modal present'
    Check ($html -match 'id="miscScanSelect"') 'misc scan select present'
    Check ($html -match 'id="promptPreview"') 'prompt preview present'
    Check ($html -match 'id="enrichProgressBar"') 'enrich progress bar present'
    $iframe = (Invoke-WebRequest "$baseUrl/read-surfaces.html?v=2" -UseBasicParsing).Content
    Check ($iframe -match 'id="enrichProgressBar"') 'read-surfaces progress bar present'

    Write-Host "[2] AI provider metadata" -ForegroundColor Cyan
    $prov = Invoke-RestMethod "$baseUrl/api/ai/providers"
    Check (@($prov.providers).Count -ge 4) 'four providers listed'
    $pricing = Invoke-RestMethod "$baseUrl/api/ai/pricing"
    Check ($pricing.success -eq $true -and $null -ne $pricing.pricing.deepseek) 'pricing table served'

    Write-Host "[3] Host context" -ForegroundColor Cyan
    $ctx = Invoke-RestMethod "$baseUrl/api/host-context?project=$proj"
    Check ($ctx.success -eq $true) 'host-context success'
    Check (@($ctx.context.deviceHandles).Count -eq 1) 'device handle present'
    Check (@($ctx.context.readSurfaceLeads).Count -eq 1) 'read-surface lead present'
    Check (@($ctx.context.systemPermissionLeads).Count -eq 1) 'DACL lead present'
    Check (@($ctx.context.hidMirrorCollections).Count -eq 1) 'mirror collection present'

    'x' | Set-Content (Join-Path $projDir 'trace.csv') -Encoding ASCII
    $tp = Invoke-RestMethod "$baseUrl/api/trace-path?project=$proj&file=trace.csv"
    Check ($tp.success -eq $true -and $tp.exists -eq $true) 'trace path resolves'
    $tpBad = Invoke-RestMethod "$baseUrl/api/trace-path?project=$proj&file=..%2F..%2Fwindows%2Fwin.ini"
    Check ($tpBad.file -eq 'win.ini') 'trace path rejects traversal'
    Write-Host "[4] Prompt preview (compact vs full)" -ForegroundColor Cyan
    $queue = @(@{ Path = 'C:\test\target'; OrigIdx = 0 })
    $body = @{ queue = $queue; project = $proj; contextMode = 'compact' } | ConvertTo-Json -Depth 8
    $pc = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/preview-prompt" -ContentType 'application/json' -Body $body
    Check ($pc.success -eq $true) 'compact preview success'
    Check ($pc.prompt -match 'HOST-STATE CONTEXT') 'compact prompt carries host context'
    $bodyFull = @{ queue = $queue; project = $proj; contextMode = 'full' } | ConvertTo-Json -Depth 8
    $pf = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/preview-prompt" -ContentType 'application/json' -Body $bodyFull
    Check ($pf.mode -eq 'full') 'full mode honoured'
    Check ($pf.chars -ge $pc.chars) 'full prompt not smaller than compact'

    Write-Host "[5] Misc scans" -ForegroundColor Cyan
    $scans = Invoke-RestMethod "$baseUrl/api/misc-scans"
    Check (@($scans.scans).Count -ge 4) 'registry lists scans'
    $bodyRun = @{ id = 'hid-surface'; project = $proj } | ConvertTo-Json
    $run = Invoke-WebRequest -Method Post -Uri "$baseUrl/api/misc-scans/run" -ContentType 'application/json' -Body $bodyRun -TimeoutSec 120 -UseBasicParsing
    $text = [System.Text.Encoding]::UTF8.GetString($run.Content)
    $lines = ($text -split "`n") | Where-Object { $_.Trim() }
    $last = ($lines | Select-Object -Last 1) | ConvertFrom-Json
    Check ($last.done -eq $true -and $last.success -eq $true) 'scan run completes'
    Check ($last.summary.kind -eq 'hid-catalog') 'scan summary is a catalog table'

    Write-Host "[6] Prompt routing" -ForegroundColor Cyan
    $match = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/research-prompts/match" -ContentType 'application/json' -Body (@{ primitive = 'Hid_Device_Handle_Read' } | ConvertTo-Json)
    Check ($match.id -eq 'device_read') 'device primitive maps to device_read prompt'

    Write-Host ""
    if ($script:fails -eq 0) { Write-Host "UI API regression: all passed" -ForegroundColor Green; exit 0 }
    Write-Host ("UI API regression: {0} failed" -f $script:fails) -ForegroundColor Red
    exit 1
}
finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }
    $env:PORT = $prevPort
    Remove-Item -Recurse -Force $projDir -ErrorAction SilentlyContinue
}
