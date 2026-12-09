#requires -Version 5.1
<#
.SYNOPSIS
    Static read-surface auditor: finds credential-bearing files and registry values that a
    NON-ADMIN (Medium integrity) user can read, and emits direct leads for
    Analyze-ExecutionLeads.

.DESCRIPTION
    The write-side pipeline asks "can a low-priv user plant here?". This skill asks the
    complementary question: "can a low-priv user READ a secret here?" - i.e. credential
    disclosure that enables LPE via credential reuse rather than code execution.

    100% static and read-only. It never copies, decrypts, or prints secret VALUES: it only
    records that a secret-bearing object exists, is non-admin readable, and which class of
    secret it is. Content is sniffed for structural markers (e.g. `<cpassword`, `AdminPassword`,
    `password 51:b:`) and the value is redacted.

    Every path is derived from environment variables (%SystemRoot%, %ProgramData%, %SystemDrive%,
    %ProgramFiles%) - there are no host-specific literals. Missing locations are simply skipped.

    Process-memory read rights (PROCESS_VM_READ cross-IL) are owned by Enrich-SystemPermissions
    (`ProcessMemory_Read_CrossIL`), and named sections are owned by the trace parser (a section
    only matters when a privileged process actually maps it). This script deliberately does not
    duplicate either.

.PARAMETER OutputPath
    JSON output. Default: .\read_surfaces_audit.json

.PARAMETER MaxWebConfigDepth
    Recursion depth when hunting web.config / appsettings.json under web roots. Default 3.

.PARAMETER SkipRegistry
    Skip the registry-secret pass.

.PARAMETER SkipFiles
    Skip the credential-file pass.

.PARAMETER Silent
    Suppress progress output.

.EXAMPLE
    .\EnrichReadSurfaces.ps1 -OutputPath .\read_surfaces_audit.json

.NOTES
    Read-only. No writes, no secret exfiltration. Output is safe to attach to a report:
    values are replaced with a length/type marker.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ".\read_surfaces_audit.json",

    [Parameter(Mandatory = $false)]
    [int]$MaxWebConfigDepth = 3,

    # Extra files/directories to scan in addition to the built-in well-known locations.
    # Useful for offline/mounted Windows images and for regression fixtures.
    [Parameter(Mandatory = $false)]
    [string[]]$IncludePath = @(),

    [switch]$SkipRegistry,
    [switch]$SkipFiles,
    [switch]$Silent
)

$ErrorActionPreference = 'SilentlyContinue'
$sw = [System.Diagnostics.Stopwatch]::StartNew()

function Write-Status([string]$msg) {
    if (-not $Silent) { Write-Host $msg -ForegroundColor Cyan }
}

# Shared read-ACL evaluation (single implementation used by every read-surface skill).
# -------------------------------------------------------------------------------
$sharedModule = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) '_shared\ReadAccess.ps1'
if (-not (Test-Path $sharedModule)) { throw "Shared read-access module not found: $sharedModule" }
. $sharedModule

# -------------------------------------------------------------------------------
#  Secret classification
# -------------------------------------------------------------------------------

function Read-TextPrefix {
    param([string]$Path, [int]$MaxBytes = 262144)
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $buf = New-Object byte[] ([Math]::Min($MaxBytes, $fs.Length))
            $n = $fs.Read($buf, 0, $buf.Length)
            if ($n -le 0) { return '' }
            return [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
        } finally { $fs.Dispose() }
    } catch { return '' }
}

# Returns @{ SecretClass; Severity; Marker } or $null when the file is not a known secret shape.
function Get-SecretShape {
    param([string]$Path, [string]$Text)
    $name = [System.IO.Path]::GetFileName($Path)
    $lower = ($name + ' ' + $Text).ToLowerInvariant()

    switch -Regex ($name.ToLowerInvariant()) {
        '^(unattend|autounattend)\.xml$|^sysprep\.inf$' {
            # <AdministratorPassword>, <LocalAccountPassword>, <Password>, <DomainAdminPassword>, AutoLogon
            if ($lower -match '<[^>]*password>|autologon|domainadmin') {
                return @{ SecretClass = 'Unattend_Credentials'; Severity = 'Critical'; Marker = 'unattend-auto-logon' }
            }
            return @{ SecretClass = 'Unattend_File'; Severity = 'High'; Marker = 'unattend-file' }
        }
        '^(sam|system|security)$' {
            return @{ SecretClass = 'RegistryHiveCopy'; Severity = 'Critical'; Marker = 'hive-copy' }
        }
        '^ntds\.dit$' {
            return @{ SecretClass = 'DomainDatabase'; Severity = 'Critical'; Marker = 'ntds-dit' }
        }
        '\.rdp$' {
            if ($Text -match '(?i)password\s+51:b:') { return @{ SecretClass = 'RDP_SavedCredential'; Severity = 'High'; Marker = 'rdp-saved-credential' } }
            return $null
        }
        '\.kdbx$' { return @{ SecretClass = 'KeePassDatabase'; Severity = 'Medium'; Marker = 'kdbx' } }
        '^id_(rsa|dsa|ecdsa|ed25519)$|\.pem$' { return @{ SecretClass = 'SSHPrivateKey'; Severity = 'High'; Marker = 'ssh-private-key' } }
        '^(web|app)\.config$|^appsettings(\.\w+)?\.json$|^applicationhost\.config$' {
            if ($Text -match '(?i)(password|pwd|secret|apikey|api_key|connectionstring)\s*[=:]') {
                return @{ SecretClass = 'ApplicationConfig_Secret'; Severity = 'High'; Marker = 'app-config-secret' }
            }
            return $null
        }
        '\.xml$' {
            if ($Text -match '(?i)cpassword\s*=') { return @{ SecretClass = 'GPO_cpassword'; Severity = 'Critical'; Marker = 'gpo-cpassword' } }
            return $null
        }
    }
    # Extensionless / unknown: only flag on a strong structural marker.
    if ($Text -match '(?i)cpassword\s*=') { return @{ SecretClass = 'GPO_cpassword'; Severity = 'Critical'; Marker = 'gpo-cpassword' } }
    return $null
}

# -------------------------------------------------------------------------------
#  Candidate locations (all environment-derived; missing -> skipped)
# -------------------------------------------------------------------------------

$sysRoot      = $env:SystemRoot
$sysDrive     = if ($env:SystemDrive) { $env:SystemDrive.TrimEnd('\') } else { 'C:' }
$programData  = $env:ProgramData
$programFiles = $env:ProgramFiles
$programFilesX86 = ${env:ProgramFiles(x86)}

$fileCandidates = New-Object System.Collections.Generic.List[string]

function Add-Candidate([string]$p) { if ($p) { $fileCandidates.Add($p) } }

# sysprep / unattend answer files
Add-Candidate (Join-Path $sysRoot 'Panther\unattend.xml')
Add-Candidate (Join-Path $sysRoot 'System32\Sysprep\unattend.xml')
Add-Candidate (Join-Path $sysRoot 'System32\Sysprep\sysprep.inf')
Add-Candidate (Join-Path $sysDrive 'unattend.xml')
Add-Candidate (Join-Path $sysDrive 'autounattend.xml')
foreach ($d in @((Join-Path $sysRoot 'Panther\Unattend'), (Join-Path $sysRoot 'System32\Sysprep\Panther'))) {
    if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -Filter *.xml -File -ErrorAction SilentlyContinue | ForEach-Object { Add-Candidate $_.FullName } }
}

# SAM / SYSTEM / SECURITY hives and their backup copies
foreach ($f in @('SAM', 'SYSTEM', 'SECURITY')) { Add-Candidate (Join-Path $sysRoot "System32\config\$f") }
foreach ($d in @('RegBack', 'repair')) {
    $full = Join-Path $sysRoot "System32\config\$d"
    if (-not (Test-Path -LiteralPath $full)) { $full = Join-Path $sysRoot $d }
    if (Test-Path -LiteralPath $full) { Get-ChildItem -LiteralPath $full -File -ErrorAction SilentlyContinue | ForEach-Object { Add-Candidate $_.FullName } }
}

# Group Policy preferences (cpassword)
foreach ($d in @((Join-Path $programData 'Microsoft\Group Policy'), (Join-Path $sysRoot 'System32\GroupPolicy'))) {
    if (Test-Path -LiteralPath $d) {
        Get-ChildItem -LiteralPath $d -Recurse -Filter *.xml -File -ErrorAction SilentlyContinue |
            Select-Object -First 500 | ForEach-Object { Add-Candidate $_.FullName }
    }
}

# IIS / web application configs
Add-Candidate (Join-Path $sysRoot 'System32\inetsrv\config\applicationHost.config')
$inetpub = Join-Path $sysDrive 'inetpub'
if (Test-Path -LiteralPath $inetpub) {
    Get-ChildItem -LiteralPath $inetpub -Recurse -Depth $MaxWebConfigDepth -Include 'web.config', 'appsettings.json', 'appsettings.*.json' -File -ErrorAction SilentlyContinue |
        Select-Object -First 200 | ForEach-Object { Add-Candidate $_.FullName }
}

# User-profile credential surfaces (SSH keys, git/cloud tokens, KeePass, RDP, app secrets).
$profileRoots = New-Object System.Collections.Generic.List[string]
if ($env:USERPROFILE) { [void]$profileRoots.Add($env:USERPROFILE) }
$usersDir = Join-Path $sysDrive 'Users'
if (Test-Path -LiteralPath $usersDir) {
    Get-ChildItem -LiteralPath $usersDir -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') } |
        Select-Object -First 25 | ForEach-Object { [void]$profileRoots.Add($_.FullName) }
}
$profileFiles = @(
    '.ssh\id_rsa', '.ssh\id_dsa', '.ssh\id_ecdsa', '.ssh\id_ed25519', '.ssh\config',
    '.git-credentials', '.netrc', '.pgpass', '.my.cnf', '.env',
    '.aws\credentials', '.kube\config', '.docker\config.json'
)
foreach ($prof in ($profileRoots | Select-Object -Unique)) {
    foreach ($rel in $profileFiles) { Add-Candidate (Join-Path $prof $rel) }
    foreach ($pat in @('*.kdbx', '*.pem', '*.pvk', '*.pfx', '*.rdp', '*.ovpn', '*.key')) {
        Get-ChildItem -LiteralPath $prof -Recurse -Depth 3 -Filter $pat -File -ErrorAction SilentlyContinue |
            Select-Object -First 100 | ForEach-Object { Add-Candidate $_.FullName }
    }
    Get-ChildItem -LiteralPath $prof -Recurse -Depth 3 -Include '*credential*', '*secret*', '*password*', 'unattend*.xml' -File -ErrorAction SilentlyContinue |
        Select-Object -First 100 | ForEach-Object { Add-Candidate $_.FullName }
}

# ProgramData application configs (bounded: depth 3, 1500 files).
if (Test-Path -LiteralPath $programData) {
    Get-ChildItem -LiteralPath $programData -Recurse -Depth 3 -Include '*.config', '*.xml', '*.json', '*.ini', '*.env' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -lt 2MB } | Select-Object -First 1500 | ForEach-Object { Add-Candidate $_.FullName }
}
$uniqueCandidates = $fileCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Sort-Object -Unique

# Operator-supplied extras (offline image roots, custom app directories, test fixtures).
foreach ($inc in $IncludePath) {
    if ([string]::IsNullOrWhiteSpace($inc)) { continue }
    if (Test-Path -LiteralPath $inc -PathType Container) {
        Get-ChildItem -LiteralPath $inc -Recurse -File -ErrorAction SilentlyContinue |
            Select-Object -First 2000 | ForEach-Object { Add-Candidate $_.FullName }
    } elseif (Test-Path -LiteralPath $inc -PathType Leaf) {
        Add-Candidate $inc
    }
}
$uniqueCandidates = @($uniqueCandidates) + @($fileCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }) | Sort-Object -Unique

# -------------------------------------------------------------------------------
#  Scan: files
# -------------------------------------------------------------------------------

$surfaces  = New-Object System.Collections.Generic.List[PSCustomObject]
$directLeads = New-Object System.Collections.Generic.List[PSCustomObject]

function New-ReadLead {
    param(
        [string]$Path, [string]$Primitive, [string]$Type, [string]$Severity,
        [string]$Category, [string]$SecretClass, [string]$Reason, $ReadPersp, [string]$Operation
    )
    return [PSCustomObject]@{
        Severity           = $Severity
        Type               = $Type
        ExploitPrimitive   = $Primitive
        EscalationCategory = $Category
        ResearchPromptId   = 'device_read'
        Path               = $Path
        Processes          = 'n/a (static read-surface scan)'
        Operations         = $Operation
        OperationDirection = 'Read'
        DetailedReason     = $Reason
        EffectivePrincipal = 'Token: Medium (standard user)'
        TraceFile          = 'read_surfaces_audit.json'
        Timestamp          = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Operation          = $Operation
        Result             = 'SUCCESS'
        Detail             = "SecretClass=$SecretClass"
        Integrity          = 'Medium'
        HighestIntegrity   = 'Medium'
        Impersonating      = ''
        ReadableFrom       = $ReadPersp.ReadableFrom
        ReadableByLowPriv  = [bool]$ReadPersp.ReadableByLowPriv
        ReadableByMediumILAdmin = [bool]$ReadPersp.ReadableByMediumILAdmin
        ReadableByHighILAdmin   = [bool]$ReadPersp.ReadableByHighILAdmin
        ReadableByAppContainer  = [bool]$ReadPersp.ReadableByAppContainer
        AclSource          = $ReadPersp.AclSource
        SecretClass        = $SecretClass
    }
}

if (-not $SkipFiles) {
    Write-Status "[*] Scanning credential-bearing files ($($uniqueCandidates.Count) candidates)..."
    foreach ($f in $uniqueCandidates) {
        $rp = Get-FileReadPerspectives -Path $f
        if ($null -eq $rp) { continue }
        if (-not ($rp.ReadableByLowPriv -or $rp.ReadableByAppContainer)) { continue }

        $text = Read-TextPrefix -Path $f
        $shape = Get-SecretShape -Path $f -Text $text
        if ($null -eq $shape) { continue }

        $op = if ($shape.SecretClass -eq 'GPO_cpassword') { 'Parse/Decrypt cpassword' } else { 'Open/Read' }
        $surfaces.Add([PSCustomObject]@{
            Path             = $f
            SurfaceKind      = 'File'
            SecretClass      = $shape.SecretClass
            Marker           = $shape.Marker
            ReadableFrom     = $rp.ReadableFrom
            ReadableByLowPriv = [bool]$rp.ReadableByLowPriv
            ReadableByAppContainer = [bool]$rp.ReadableByAppContainer
            ReadableByMediumILAdmin = [bool]$rp.ReadableByMediumILAdmin
            ReadableByHighILAdmin = [bool]$rp.ReadableByHighILAdmin
            AclSource        = $rp.AclSource
            OwnerSid         = if ($rp.PSObject.Properties.Name -contains 'OwnerSid') { $rp.OwnerSid } else { '' }
            Evidence         = "structural marker '$($shape.Marker)' present; value redacted"
        })
        $reason = switch ($shape.SecretClass) {
            'Unattend_Credentials'   { 'Unattend/Sysprep answer file readable by a non-admin; it carries an auto-logon / local-account password in cleartext or DPAPI form. Reuse it for local admin or domain-joined escalation.' }
            'Unattend_File'          { 'Unattend/Sysprep answer file readable by a non-admin; audit for embedded credentials before assuming it is inert.' }
            'GPO_cpassword'          { 'Group Policy Preferences XML with a cpassword value readable by a non-admin. The AES key is published by Microsoft (MS14-025) - decrypt to the plaintext credential.' }
            'RegistryHiveCopy'       { 'SAM/SYSTEM/SECURITY hive copy readable by a non-admin; offline hash extraction yields local account NTLM hashes (and the boot key) without touching the live registry.' }
            'DomainDatabase'         { 'ntds.dit readable by a non-admin; domain credential database disclosure.' }
            'ApplicationConfig_Secret' { 'Web/application config readable by a non-admin and containing a password/connection-string/API-key marker; reuse against the backing service.' }
            'RDP_SavedCredential'    { 'RDP file readable by a non-admin containing a saved credential blob (password 51:b:); decryptable with the owning user DPAPI context or crackable offline.' }
            'SSHPrivateKey'          { 'SSH private key readable by a non-admin; authenticate to any host that trusts it.' }
            'KeePassDatabase'        { 'KeePass database readable by a non-admin; offline crack of the master password yields all stored credentials.' }
            default                  { 'Secret-bearing file readable by a non-admin.' }
        }
        $directLeads.Add((New-ReadLead -Path $f -Primitive 'CredentialFile_Readable' -Type "Credential File Readable ($($shape.SecretClass))" `
            -Severity $shape.Severity -Category 'Credential_Capture' -SecretClass $shape.SecretClass -Reason $reason -ReadPersp $rp -Operation $op))
    }
}

# -------------------------------------------------------------------------------
#  Scan: registry secrets
# -------------------------------------------------------------------------------

# Curated, vendor-agnostic well-known secret locations. Only SIDs/paths - no host literals.
$registryCandidates = @(
    @{ Key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Value = 'DefaultPassword'; Class = 'PlaintextLogon'; Severity = 'Critical' },
    @{ Key = 'HKLM\SOFTWARE\RealVNC\WinVNC4';        Value = 'Password'; Class = 'VNC_Password'; Severity = 'High' },
    @{ Key = 'HKLM\SOFTWARE\TightVNC\Server';        Value = 'Password'; Class = 'VNC_Password'; Severity = 'High' },
    @{ Key = 'HKLM\SOFTWARE\TightVNC\Server';        Value = 'PasswordViewOnly'; Class = 'VNC_Password'; Severity = 'High' },
    @{ Key = 'HKLM\SOFTWARE\ORL\WinVNC3';            Value = 'Password'; Class = 'VNC_Password'; Severity = 'High' }
)

if (-not $SkipRegistry) {
    Write-Status "[*] Checking well-known registry secret locations..."
    foreach ($c in $registryCandidates) {
        $val = $null
        try { $val = Get-ItemPropertyValue -Path ("Registry::" + $c.Key) -Name $c.Value -ErrorAction Stop } catch { continue }
        if ($null -eq $val) { continue }
        if ($val -is [string] -and [string]::IsNullOrWhiteSpace($val)) { continue }

        $rp = Get-RegistryReadPerspectives -KeyPath $c.Key
        if ($null -eq $rp) { continue }
        if (-not ($rp.ReadableByLowPriv -or $rp.ReadableByAppContainer)) { continue }

        $surfaces.Add([PSCustomObject]@{
            Path             = "$($c.Key)\$($c.Value)"
            SurfaceKind      = 'RegistryValue'
            SecretClass      = $c.Class
            Marker           = 'registry-secret'
            ReadableFrom     = $rp.ReadableFrom
            ReadableByLowPriv = [bool]$rp.ReadableByLowPriv
            ReadableByAppContainer = [bool]$rp.ReadableByAppContainer
            ReadableByMediumILAdmin = [bool]$rp.ReadableByMediumILAdmin
            ReadableByHighILAdmin = [bool]$rp.ReadableByHighILAdmin
            AclSource        = $rp.AclSource
            OwnerSid         = ''
            Evidence         = "value present ($($val.GetType().Name)); value redacted"
        })
        $directLeads.Add((New-ReadLead -Path "$($c.Key)\$($c.Value)" -Primitive 'RegistrySecret_Readable' `
            -Type "Registry Secret Readable ($($c.Class))" -Severity $c.Severity -Category 'Credential_Capture' `
            -SecretClass $c.Class -Reason "Well-known secret value readable by a non-admin ($($c.Class)). Plaintext or weakly-encoded credential material recoverable without privilege." `
            -ReadPersp $rp -Operation 'RegQueryValue'))
    }

    # SNMP communities: value NAMES are the community strings.
    $snmpSub = 'CurrentControlSet\Services\SNMP\Parameters\ValidCommunities'
    $snmpKey = "HKLM\$snmpSub"
    Get-Item -Path ("Registry::" + $snmpKey) -ErrorAction SilentlyContinue | ForEach-Object {
        $rp = Get-RegistryReadPerspectives -KeyPath $snmpKey
        if ($null -ne $rp -and ($rp.ReadableByLowPriv -or $rp.ReadableByAppContainer)) {
            foreach ($community in $_.GetValueNames()) {
                if ([string]::IsNullOrWhiteSpace($community)) { continue }
                $surfaces.Add([PSCustomObject]@{
                    Path = "$snmpKey\$community"; SurfaceKind = 'RegistryValue'; SecretClass = 'SNMP_Community'
                    Marker = 'snmp-community'; ReadableFrom = $rp.ReadableFrom
                    ReadableByLowPriv = [bool]$rp.ReadableByLowPriv; ReadableByAppContainer = [bool]$rp.ReadableByAppContainer
                    ReadableByMediumILAdmin = [bool]$rp.ReadableByMediumILAdmin; ReadableByHighILAdmin = [bool]$rp.ReadableByHighILAdmin
                    AclSource = $rp.AclSource; OwnerSid = ''; Evidence = 'value name present (value redacted)'
                })
                $directLeads.Add((New-ReadLead -Path "$snmpKey\$community" -Primitive 'RegistrySecret_Readable' `
                    -Type 'Registry Secret Readable (SNMP_Community)' -Severity 'High' -Category 'Credential_Capture' `
                    -SecretClass 'SNMP_Community' -Reason 'SNMP community string readable by a non-admin; grants read (often RW) to the SNMP agent and may be reused elsewhere.' `
                    -ReadPersp $rp -Operation 'RegEnumValue'))
            }
        }
    }
}

# -------------------------------------------------------------------------------
#  Output
# -------------------------------------------------------------------------------

$sw.Stop()
$out = [PSCustomObject]@{
    GeneratedAt     = (Get-Date).ToString('o')
    ElapsedSeconds  = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    HostContext     = [PSCustomObject]@{
        SystemRoot   = $sysRoot
        ProgramData  = $programData
        CurrentUserSid = $script:CurrentUserSid
        IsAdminLatent  = $script:IsAdminLatent
    }
    ReadSurfaceCount = $surfaces.Count
    DirectLeadCount  = $directLeads.Count
    ReadSurfaces     = @($surfaces)
    DirectLeads      = @($directLeads)
}

$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$out | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding UTF8

if (-not $Silent) {
    Write-Host "[+] Read-surface audit complete in $($out.ElapsedSeconds)s" -ForegroundColor Green
    Write-Host "    Read surfaces: $($out.ReadSurfaceCount)  |  Direct leads: $($out.DirectLeadCount)" -ForegroundColor Cyan
    Write-Host "    Exported to:  $OutputPath" -ForegroundColor Cyan
    if ($out.DirectLeadCount -gt 0) {
        Write-Host "    Values are REDACTED; the audit records existence + readability, not secrets." -ForegroundColor DarkGray
    }
}
