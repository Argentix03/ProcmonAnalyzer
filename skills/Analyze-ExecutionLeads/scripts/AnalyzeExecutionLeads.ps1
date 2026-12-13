#requires -Version 5.1
param (
    [Parameter(Mandatory=$true)]
    [string]$JsonFeed,

    [Parameter(Mandatory=$false)]
    [string]$OutputPath,

    [Parameter(Mandatory=$false)]
    [string]$SystemPermissionsPath,

    # Optional static read-surface audits (Enrich-ReadSurfaces). Auto-detected next to the feed
    # as read_surfaces_audit.json and device_read_surfaces.json when omitted.
    [Parameter(Mandatory=$false)]
    [string[]]$ReadSurfacePath = @(),

    # Device CATALOG produced by Probe-HidSurface (static device knowledge, not a scan result).
    # Auto-detected next to the feed as hid_device_catalog.json / device_read_surfaces.json.
    [Parameter(Mandatory=$false)]
    [string[]]$DeviceCatalogPath = @(),

    # Point-in-time device-handle audit (Get-DeviceHandleOwners.ps1). Auto-detected next to the
    # feed as device_handles.json.
    [Parameter(Mandatory=$false)]
    [string]$DeviceHandleAuditPath = '',

    [switch]$Silent
)

# ═══════════════════════════════════════════════════════════════════════════════
#  Analyze-ExecutionLeads (rev 3.3)
#
#  Reads a writable_paths.json feed (from Parse-ProcmonWriteables rev 3.3) and
#  emits two queues:
#    high_confidence_leads.json    — heuristic matches, structured per primitive
#    cognitive_review_queue.json   — items that need agent semantic review
#
#  Threat model: perspective-aware across LowPriv (medium-IL standard user),
#  MediumILAdmin (UAC-filtered split-token admin), and HighILAdmin (elevated
#  admin targeting SYSTEM / TrustedInstaller).
# ═══════════════════════════════════════════════════════════════════════════════

$feedDir = if (-not [string]::IsNullOrWhiteSpace($OutputPath)) { $OutputPath } else { Split-Path $JsonFeed }
if ([string]::IsNullOrWhiteSpace($feedDir)) { $feedDir = ".\" }

Write-Host "[*] Initiating Advanced Execution Lead Analysis on: $JsonFeed" -ForegroundColor Cyan
Write-Host "    Mode: Perspective-Aware Attacker Model (LowPriv / MediumILAdmin / HighILAdmin)" -ForegroundColor Gray

if (-not (Test-Path $JsonFeed)) {
    Write-Host "[-] JSON feed not found" -ForegroundColor Red
    exit 1
}

$hardcodedJsonPath = Join-Path $feedDir "high_confidence_leads.json"
$cognitiveJsonPath = Join-Path $feedDir "cognitive_review_queue.json"

$rawContent = Get-Content $JsonFeed -Raw
$parsedJson = if (-not [string]::IsNullOrWhiteSpace($rawContent)) { $rawContent | ConvertFrom-Json } else { $null }
$rawData = @($parsedJson | Where-Object { $null -ne $_ })
if ($rawData.Count -eq 0) {
    # A read-only run is valid: read-surface audits (static enrichers, HID prober, parser
    # read_surfaces.json) can produce disclosure leads with no write-side paths at all.
    Write-Host "[!] JSON feed contains no paths. Continuing: read-surface audits may still produce leads." -ForegroundColor Yellow
}

# ═══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

function Get-FieldValue {
    param($Obj, [string]$Name, $Default = "")
    if ($null -eq $Obj) { return $Default }
    if ($Obj.PSObject.Properties.Name -contains $Name) {
        $v = $Obj.$Name
        if ($null -eq $v) { return $Default }
        return $v
    }
    return $Default
}

# Parse SQOS impersonation level from Procmon Detail string.
function Get-SqosLevel {
    param([string]$Detail, [string]$Existing)
    if (-not [string]::IsNullOrWhiteSpace($Existing) -and $Existing -ne "NotSpecified") { return $Existing }
    if ([string]::IsNullOrWhiteSpace($Detail)) { return "NotSpecified" }
    if ($Detail -match '(?i)Impersonation(?:\s*Level)?:\s*(Impersonation|Delegation|Identification|Anonymous)') {
        return $matches[1]
    }
    return "NotSpecified"
}

function Get-OperationDirection {
    param([string]$Operation)
    $op = if ($Operation) { $Operation.Trim() } else { "" }
    $writeOps = @(
        "WriteFile","SetDispositionInformationFile","SetRenameInformationFile",
        "SetBasicInformationFile","SetEndOfFileInformationFile","SetAllocationInformationFile",
        "WriteConfig","RegSetValue","SetSecurityFile","RegCreateKey","RegDeleteKey","RegDeleteValue"
    )
    $readOps  = @(
        "CreateFile","ReadFile","QueryDirectory","QueryBasicInformationFile",
        "QueryStandardInformationFile","QueryNameInformationFile","Load Image",
        "QueryOpen","RegQueryValue","CreateFileMapping","RegOpenKey","RegEnumKey","RegEnumValue"
    )
    if ($writeOps -contains $op) { return "Write" }
    if ($readOps  -contains $op) { return "Read" }
    if ($op -match "(?i)(write|set|create|delete|rename)") { return "Write" }
    return "Read"
}

function Test-PrivilegedIntegrity {
    param([string]$Integrity)
    $i = if ($Integrity) { $Integrity.Trim().ToLower() } else { "unknown" }
    return ($i -eq "system" -or $i -eq "high" -or $i -eq "protected process")
}

# Compute the escalation category for a lead. Used to map leads to the right
# research prompt and decide severity adjustments.
#
# Inputs:
#   $writableFrom        : "LowPriv" | "MediumILAdmin" | "HighILAdmin" | "None"
#                          (lowest perspective at which the path is writable)
#   $consumerIntegrity   : process integrity of the privileged consumer ("System","High","Medium",...)
#   $primitive           : the matched ExploitPrimitive string
#   $anyImpersonating    : whether the consumer impersonates the user at any point
#
# Categories:
#   LPE             — low-priv user can plant; consumer at High/System
#   UAC_Bypass      — only medium-IL admin can plant; consumer at High (auto-elevating)
#   Admin_To_System — only high-IL admin can plant; consumer is System / TI
#   RCE_Lateral     — primitive is a coercion / web / cert family
#   Proxy_Execution — primitive is a LOLBin / autorun family
#   Same_Level      — writability and consumer at the same effective IL; no escalation
#   Unknown         — cannot determine
function Get-EscalationCategory {
    param(
        [string]$writableFrom,
        [string]$consumerIntegrity,
        [string]$primitive,
        [bool]$anyImpersonating = $false
    )

    $consumerHighIL   = $consumerIntegrity -in @('High','System','Protected Process')
    $consumerSystemTI = $consumerIntegrity -in @('System','Protected Process')
    $consumerUnknown  = [string]::IsNullOrWhiteSpace($consumerIntegrity) -or ($consumerIntegrity -eq 'Unknown')

    # Primitive overrides — some primitives are inherently a specific category,
    # gated by the writability perspective so HighILAdmin-only paths are never
    # misclassified as low-priv LPEs.
    if ($primitive -eq 'AppContainer_Sandbox_Escape' -or $writableFrom -eq 'AppContainer') {
        return 'Sandbox_Escape'
    }
    if ($primitive -eq 'BackupSemantics_DACL_Bypass') {
        return 'Admin_To_System'
    }
    if ($primitive -in @('COM_Hijack_HKCU','Env_Hijack_HKCU','UIPI_HighIL_MessageSink')) { return 'UAC_Bypass' }
    if ($primitive -in @('Service_BinaryPath','IFEO_Debugger','AeDebug','ScheduledTask_Plant','Kernel_Device_IOCTL_Surface')) {
        if ($writableFrom -eq 'LowPriv')       { return 'LPE' }
        if ($writableFrom -eq 'AppContainer')  { return 'Sandbox_Escape' }
        if ($writableFrom -eq 'MediumILAdmin') { return 'UAC_Bypass' }
        return 'Admin_To_System'
    }
    if ($primitive -in @('URL_NTLM_Coerce','Theme_NTLM_Coerce','DesktopIni_Coerce','WebShell_Plant','LNK_Hijack','Cert_Plant')) {
        return 'RCE_Lateral'
    }
    # Read-side (disclosure/capture) primitives. They escalate by credential reuse, not code exec.
    if ($primitive -in @('CredentialFile_Readable','RegistrySecret_Readable','Hid_InputCapture_SharedTLC','Hid_InputCapture_SystemTLC','ProcessMemory_Read_CrossIL','Pipe_Client_Read')) {
        return 'Credential_Capture'
    }
    if ($primitive -in @('Hid_DeviceStateLeak','ConDrv_ConsoleRead','Section_Read_CrossIL')) {
        return 'Information_Disclosure'
    }
    if ($primitive -in @('Hid_CommandChannel_Write')) { return 'Persistence' }
    if ($primitive -in @('ConDrv_InputInjection')) { return 'UAC_Bypass' }
    if ($primitive -in @('LOLBin_Proxy','AutoRun_Persistence')) {
        return 'Proxy_Execution'
    }
    if ($primitive -in @('AppExecAlias_Plant','PowerShell_Profile','Electron_AsarTamper','SxS_DotLocal','Dependency_Hijack','Binary_Plant_HighPriv','Pipe_Hijack','Pipe_Instance_Squat','Pipe_Client_IPC_Sink','Config_Poison','Parent_Directory_Reparse_Bypass','File_DeleteChild_Recreate','Arbitrary_Delete_ConfigMsi_LPE','Arbitrary_DACL_Overwrite','Arbitrary_Move_FileRename','ACL_WriteDac_WriteOwner','Signature_TOCTOU_Bypass','CheckThenUse_Reparse_TOCTOU','BackupSemantics_DACL_Bypass','Registry_BufferOverflow_TOCTOU','Registry_Data_Path_Reference','COM_HKLM_Hijack','RPC_Unauthenticated_PathSink','DCOM_Privileged_Activation','WMI_LocalSystemHost_Sink','Service_OnDemand_Trigger_Chain','ScheduledTask_OnDemand_Run','Leaked_Privileged_Handle','SharedSection_MemoryTamper')) {
        switch ($writableFrom) {
            'LowPriv'       { if ($consumerHighIL -or $consumerUnknown) { return 'LPE' }             else { return 'Same_Level' } }
            'AppContainer'  { return 'Sandbox_Escape' }
            'MediumILAdmin' { if ($consumerHighIL -or $consumerUnknown) { return 'UAC_Bypass' }      else { return 'Same_Level' } }
            'HighILAdmin'   { if ($consumerSystemTI -or $consumerUnknown) { return 'Admin_To_System' } else { return 'Same_Level' } }
            default         { return 'LPE' }
        }
    }

    switch ($writableFrom) {
        'LowPriv'        { if ($consumerHighIL -or $consumerUnknown) { return 'LPE' }             else { return 'Same_Level' } }
        'AppContainer'   { return 'Sandbox_Escape' }
        'MediumILAdmin'  { if ($consumerHighIL -or $consumerUnknown) { return 'UAC_Bypass' }      else { return 'Same_Level' } }
        'HighILAdmin'    { if ($consumerSystemTI)                    { return 'Admin_To_System' } else { return 'Same_Level' } }
        default          { return 'Unknown' }
    }
}

# Map an escalation category to the matching research-prompt id (mirror of
# the catalog in ui/server.js and skills/Research-Lead/scripts/Get-ResearchPromptForPrimitive.ps1).
function Get-ResearchPromptIdForCategory {
    param([string]$category, [string]$primitive)
    switch ($category) {
        'LPE'              { return 'lpe' }
        'Sandbox_Escape'   { return 'sandbox_escape' }
        'UAC_Bypass'       { return 'uac' }
        'Admin_To_System'  { return 'admin_kernel' }
        'RCE_Lateral'      { return 'rce_lateral' }
        'Proxy_Execution'  { return 'proxy' }
        'Credential_Capture' { return 'device_read' }
        'Information_Disclosure' { return 'device_read' }
        'Persistence'      { return 'device_read' }
        default            { return 'lpe' }   # fallback
    }
}

# Ordered escalation-tag priority (index 0 = highest priority / most dangerous).
# RCE > Sandbox > LPE > UAC > Admin -> SYSTEM > Proxy > Credential > Info.
#
# Why UAC sits above Admin_To_System: a UAC bypass starts from a *medium-IL
# local admin*, while Admin_To_System starts from an already-elevated admin.
# The lower starting principal is the more accessible boundary, so it is the
# more dangerous lead and becomes the primary tag when both apply. The output
# stage separately caps a lead whose top boundary is UAC at Medium (see
# $severityOrder post-pass), because the attacker already needed an admin
# account. Reorder this array to change the primary tag everywhere.
$script:EscalationPriority = @(
    'RCE_Lateral',
    'Sandbox_Escape',
    'LPE',
    'UAC_Bypass',
    'Admin_To_System',
    'Proxy_Execution',
    'Credential_Capture',
    'Information_Disclosure',
    'Persistence',
    'Same_Level',
    'Unknown'
)

function Get-EscalationRank {
    param([string]$Category)
    if ([string]::IsNullOrWhiteSpace($Category)) { return 99 }
    $idx = [array]::IndexOf($script:EscalationPriority, $Category)
    if ($idx -lt 0) { return 99 }
    return $idx
}

function Sort-EscalationTags {
    param([string[]]$Tags)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $out  = New-Object System.Collections.Generic.List[string]
    foreach ($t in @($Tags)) {
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        if ($seen.Add($t)) { $out.Add($t) }
    }
    return @($out | Sort-Object { Get-EscalationRank $_ })
}

# Compute the full set of escalation boundaries a lead crosses, ordered by
# $EscalationPriority (index 0 = primary). This is the multi-tag replacement for
# the single-category Get-EscalationCategory.
#
# Perspective flags are independent: a LowPriv-writable path is (almost always)
# also MediumIL-admin- and HighIL-admin-writable, so a genuine low-priv LPE
# carries LPE + UAC_Bypass + Admin_To_System. A tag is only ever added when its
# OWN perspective flag is set — it is never inferred from another tag — so the
# "not every LPE implies a UAC bypass" caveat is enforced by construction.
#
# Families that are single-boundary by nature (coercion/RCE, LOLBin, read-side,
# UIPI, inherited-UAC primitives) return one tag and never ladder. Non-DACL
# pseudo-surfaces (window/process handles, device keys) carry synthetic
# perspective flags and keep their pre-multi-tag single category.
function Get-EscalationTags {
    param(
        [bool]$writableLow = $false,
        [bool]$writableMed = $false,
        [bool]$writableHigh = $false,
        [bool]$writableAppContainer = $false,
        [string]$writableFrom = 'None',
        [string]$consumerIntegrity = 'Unknown',
        [string]$primitive = '',
        [bool]$anyImpersonating = $false,
        [string]$path = '',
        [string]$aclSource = ''
    )

    $consumerHighIL   = $consumerIntegrity -in @('High','System','Protected Process')
    $consumerSystemTI = $consumerIntegrity -in @('System','Protected Process')
    $consumerUnknown  = [string]::IsNullOrWhiteSpace($consumerIntegrity) -or ($consumerIntegrity -eq 'Unknown')

    # ── Single-boundary primitive families ──────────────────────────────────
    if ($primitive -in @('URL_NTLM_Coerce','Theme_NTLM_Coerce','DesktopIni_Coerce','WebShell_Plant','LNK_Hijack','Cert_Plant')) {
        return @('RCE_Lateral')
    }
    if ($primitive -in @('LOLBin_Proxy','AutoRun_Persistence')) { return @('Proxy_Execution') }
    if ($primitive -in @('CredentialFile_Readable','RegistrySecret_Readable','Hid_InputCapture_SharedTLC','Hid_InputCapture_SystemTLC','ProcessMemory_Read_CrossIL','Pipe_Client_Read')) {
        return @('Credential_Capture')
    }
    if ($primitive -in @('Hid_DeviceStateLeak','ConDrv_ConsoleRead','Section_Read_CrossIL')) {
        return @('Information_Disclosure')
    }
    if ($primitive -in @('Hid_CommandChannel_Write')) { return @('Persistence') }
    # Backup semantics needs SeBackup/SeRestore (admin), regardless of the
    # path's DACL perspective — keep the original Admin_To_System override.
    if ($primitive -eq 'BackupSemantics_DACL_Bypass') { return @('Admin_To_System') }
    if ($primitive -in @('COM_Hijack_HKCU','Env_Hijack_HKCU','UIPI_HighIL_MessageSink','ConDrv_InputInjection')) {
        return @('UAC_Bypass')
    }

    # ── Non-DACL pseudo-surfaces: keep one explicit category ────────────────
    $nonDaclAclSources = @('uipi-session-window','process-dacl','system-handle-table','handle-audit')
    if (($path -match '^(?i)(HWND|Handle|Process|DeviceKey|Device)://') -or ($aclSource -in $nonDaclAclSources)) {
        $single = Get-EscalationCategory -writableFrom $writableFrom -consumerIntegrity $consumerIntegrity `
                                         -primitive $primitive -anyImpersonating $anyImpersonating
        return @($single)
    }

    # ── DACL-backed escalation surfaces: ladder every writable perspective ──
    $tags = New-Object System.Collections.Generic.List[string]
    if ($writableAppContainer -and ($consumerHighIL -or $consumerIntegrity -eq 'Medium')) { $tags.Add('Sandbox_Escape') }
    if ($writableLow  -and ($consumerHighIL -or $consumerUnknown))                     { $tags.Add('LPE') }
    if ($writableMed  -and ($consumerHighIL -or $consumerUnknown))                     { $tags.Add('UAC_Bypass') }
    if ($writableHigh -and ($consumerSystemTI -or $consumerUnknown))                   { $tags.Add('Admin_To_System') }

    if ($tags.Count -eq 0) {
        $single = Get-EscalationCategory -writableFrom $writableFrom -consumerIntegrity $consumerIntegrity `
                                         -primitive $primitive -anyImpersonating $anyImpersonating
        return @($single)
    }
    return @(Sort-EscalationTags -Tags $tags.ToArray())
}

# Returns the user/principal whose token actually hits the I/O. Critical for
# credential-coercion verdicts (LPE prompt §6).
function Get-EffectivePrincipal {
    param([string]$Integrity, [string]$Impersonating)
    if (-not [string]::IsNullOrWhiteSpace($Impersonating) -and $Impersonating -ne "Unknown") {
        return "Impersonating $Impersonating (NTLM hits the wire as the impersonated user)"
    }
    if ($Integrity -and $Integrity.ToLower() -eq "system") {
        return "Pure SYSTEM (MACHINE`$ NTLMv2 — uncrackable but relayable to LDAP/SMB)"
    }
    if ($Integrity) {
        return "Token: $Integrity"
    }
    return "Unknown principal"
}

# ═══════════════════════════════════════════════════════════════════════════════
# PATTERNS / KNOWN STRINGS
# ═══════════════════════════════════════════════════════════════════════════════

# LOLBin → file extensions that LOLBin natively executes/parses. Used to gate
# the LOLBin-proxy classifier so powershell.exe touching ~/Downloads/ doesn't
# trigger the rule.
$lolBinExtensions = @{
    "powershell.exe"   = @(".ps1", ".psm1", ".psd1", ".ps1xml")
    "pwsh.exe"         = @(".ps1", ".psm1", ".psd1", ".ps1xml")
    "cscript.exe"      = @(".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh")
    "wscript.exe"      = @(".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh")
    "mshta.exe"        = @(".hta", ".html", ".htm")
    "rundll32.exe"     = @(".dll", ".cpl", ".ocx")
    "regsvr32.exe"     = @(".dll", ".sct", ".ocx")
    "regasm.exe"       = @(".dll", ".exe")
    "regsvcs.exe"      = @(".dll")
    "installutil.exe"  = @(".exe", ".dll")
    "msbuild.exe"      = @(".csproj", ".vbproj", ".proj", ".targets", ".xml")
    "csc.exe"          = @(".cs", ".csproj")
    "certutil.exe"     = @(".cer", ".crt", ".pfx", ".p12", ".p7b")
    "wmic.exe"         = @(".xsl", ".mof", ".xml")
    "cmstp.exe"        = @(".inf", ".cmp")
    "control.exe"      = @(".cpl", ".dll")
    "schtasks.exe"     = @(".xml")
    "bitsadmin.exe"    = @(".exe", ".dll", ".bat", ".cmd")
    "mavinject.exe"    = @(".dll")
    "esentutl.exe"     = @(".db", ".edb", ".chk")
    "forfiles.exe"     = @(".bat", ".cmd")
    "bash.exe"         = @(".sh")
    "pcalua.exe"       = @(".exe", ".bat", ".cmd")
    "certreq.exe"      = @(".inf", ".cer")
    "wuauclt.exe"      = @()
    "netsh.exe"        = @(".dll")
    "vssadmin.exe"     = @()
    "bginfo.exe"       = @(".bgi")
    "cmd.exe"          = @(".bat", ".cmd")
}

$frameworkHosts = @(
    "w3wp.exe","svchost.exe","dotnet.exe","aspnet_compiler.exe",
    "mmc.exe","dllhost.exe","wmiprvse.exe","services.exe",
    "taskhost.exe","taskhostw.exe","spoolsv.exe","lsass.exe",
    "msiexec.exe","TrustedInstaller.exe"
)

$exploitableConfigPatterns = @(
    "machine\.config", "web\.config", "app\.config", "applicationHost\.config",
    "\.settings$", "devenv\.exe\.config", "mmc\.exe\.config",
    "assemblyBinding", "runtime"
)

# Components that index/scan filesystem broadly (Defender, Search). Their
# Read-only access to user-writable files is NOT, on its own, a privileged
# consumer of attacker-controlled data — they map the file to scan it.
# Used to demote LOLBin/SMB-coercion findings when these are the ONLY readers.
$benignReaders = @(
    "MsMpEng.exe","MpDefenderCoreService.exe","MsSense.exe","SenseCnCProxy.exe",
    "SearchProtocolHost.exe","SearchIndexer.exe","SearchFilterHost.exe",
    "MpUxAgent.exe","HealthService.exe","SgrmBroker.exe","WdFilter",
    "AppHostRegistrationVerifier.exe","CompatTelRunner.exe","csrss.exe"
)

# ═══════════════════════════════════════════════════════════════════════════════
# OPTIONAL PHASE 2 SUBSYSTEM PERMISSIONS ENRICHMENT (Rev 3.5)
# ═══════════════════════════════════════════════════════════════════════════════
$sysAudit = $null
$sysServicesByBinary = @{}
$sysServicesByName   = @{}
$sysScheduledTasks   = @{}
if ([string]::IsNullOrWhiteSpace($SystemPermissionsPath)) {
    $autoSysPath = Join-Path $feedDir "system_permissions_audit.json"
    if (Test-Path $autoSysPath) { $SystemPermissionsPath = $autoSysPath }
}
if (-not [string]::IsNullOrWhiteSpace($SystemPermissionsPath) -and (Test-Path $SystemPermissionsPath)) {
    try {
        Write-Host "[*] Loading Phase 2 Subsystem Permissions Audit: $SystemPermissionsPath" -ForegroundColor Cyan
        $sysAudit = Get-Content $SystemPermissionsPath -Raw | ConvertFrom-Json
        if ($null -ne $sysAudit.ServicesByBinary) {
            foreach ($prop in $sysAudit.ServicesByBinary.PSObject.Properties) {
                $sysServicesByBinary[$prop.Name.ToLowerInvariant()] = @($prop.Value)
            }
        }
        if ($null -ne $sysAudit.ServicesByName) {
            foreach ($prop in $sysAudit.ServicesByName.PSObject.Properties) {
                $sysServicesByName[$prop.Name.ToLowerInvariant()] = $prop.Value
            }
        }
        if ($null -ne $sysAudit.ScheduledTasks) {
            foreach ($prop in $sysAudit.ScheduledTasks.PSObject.Properties) {
                $sysScheduledTasks[$prop.Name.ToLowerInvariant()] = $prop.Value
            }
        }
    } catch {
        Write-Warning "Failed to parse SystemPermissionsPath '$SystemPermissionsPath': $($_.Exception.Message)"
    }
}

# ═══════════════════════════════════════════════════════════════════════════════
# RULE BODY
# ═══════════════════════════════════════════════════════════════════════════════

$hardcodedLeads = New-Object System.Collections.Generic.List[PSCustomObject]
$cognitiveQueue = New-Object System.Collections.Generic.List[PSCustomObject]

Write-Host "[*] Analyzing $($rawData.Count) verifiable paths via heuristic security engine..." -ForegroundColor Gray

$dropPagingIO       = 0
$dropOpenReparse    = 0
$dropOpenLink       = 0
$dropUserOnly       = 0
$dropBenignReaderOnly = 0

foreach ($entry in $rawData) {
    $path      = Get-FieldValue $entry "Path"
    $procs     = Get-FieldValue $entry "RelatedProcesses"
    $operations = Get-FieldValue $entry "Operations"
    $operation = Get-FieldValue $entry "Operation"
    $result    = Get-FieldValue $entry "Result"
    $detail    = Get-FieldValue $entry "Detail"
    $integrity = Get-FieldValue $entry "Integrity" "Unknown"
    $impersonating = Get-FieldValue $entry "Impersonating" "Unknown"
    $isPaging  = [bool](Get-FieldValue $entry "IsPagingIO" $false)
    $openRP    = [bool](Get-FieldValue $entry "OpenReparsePoint" $false)
    $openLink  = [bool](Get-FieldValue $entry "OpenLink" $false)
    $isKernelAttrib = [bool](Get-FieldValue $entry "IsKernelAttribution" $false)
    $anyWrite  = [bool](Get-FieldValue $entry "AnyWrite" $false)
    $anyRead   = [bool](Get-FieldValue $entry "AnyRead"  $false)
    $anyPrivWrite  = [bool](Get-FieldValue $entry "AnyPrivWrite" $false)
    $anyPrivRead   = [bool](Get-FieldValue $entry "AnyPrivRead"  $false)
    $anyImpersonating = [bool](Get-FieldValue $entry "AnyImpersonating" $false)
    $anyOpenRP        = [bool](Get-FieldValue $entry "AnyOpenReparsePoint" $false)
    $anyOpenLink      = [bool](Get-FieldValue $entry "AnyOpenLink" $false)
    $hasAllOpenRP     = ($null -ne (Get-FieldValue $entry "AllOpenReparsePoint" $null))
    $allOpenRP        = if ($hasAllOpenRP) { [bool](Get-FieldValue $entry "AllOpenReparsePoint" $false) } else { $openRP -and $anyOpenRP }
    $hasAllOpenLink   = ($null -ne (Get-FieldValue $entry "AllOpenLink" $null))
    $allOpenLink      = if ($hasAllOpenLink) { [bool](Get-FieldValue $entry "AllOpenLink" $false) } else { $openLink -and $anyOpenLink }
    $highestIntegrity = Get-FieldValue $entry "HighestIntegrity" $integrity
    $isUserOnly       = [bool](Get-FieldValue $entry "IsUserOnlyConsumer" $false)
    $sqosFromFeed     = Get-FieldValue $entry "SqosLevel" "NotSpecified"
    $procCmdLines     = Get-FieldValue $entry "ProcessCommandLines" ""
    $aclSource        = Get-FieldValue $entry "AclSource" "none"
    $hasDeleteOp      = [bool](Get-FieldValue $entry "HasDeleteOp" $false) -or ($operation -in @("SetDispositionInformationFile","SetDispositionInformationEx","RegDeleteKey","RegDeleteValue")) -or [bool](Get-FieldValue $entry "DeleteOnClose" $false) -or ($detail -match '(?i)Delete\s*On\s*Close|Desired\s*Access:[^\r\n,]*\bDelete\b')
    $hasSetSecurityOp = [bool](Get-FieldValue $entry "HasSetSecurityOp" $false) -or ($operation -in @("SetSecurityFile","RegSetInfoKey")) -or ($detail -match '(?i)Desired\s*Access:[^\r\n,]*Write\s*(DAC|Owner)')
    $hasRenameOp      = [bool](Get-FieldValue $entry "HasRenameOp" $false) -or ($operation -eq "SetRenameInformationFile")
    $hasOpenForBackup = [bool](Get-FieldValue $entry "HasOpenForBackup" $false) -or [bool](Get-FieldValue $entry "OpenForBackup" $false) -or ($detail -match '(?i)Open\s*For\s*Backup')
    $hasBufferOverflow = [bool](Get-FieldValue $entry "HasBufferOverflow" $false) -or ($result -match '(?i)BUFFER OVERFLOW|MORE DATA')
    $hasVerifyThenLoad = [bool](Get-FieldValue $entry "HasVerifyThenLoad" $false)
    $hasReparseCheckThenUse = [bool](Get-FieldValue $entry "HasReparseCheckThenUse" $false)
    $canWriteDacOrOwner = [bool](Get-FieldValue $entry "CanWriteDacOrOwner" $false)
    $canDeleteOrReplace = [bool](Get-FieldValue $entry "CanDeleteOrReplace" $false)
    $hasWritableAncestor = [bool](Get-FieldValue $entry "HasWritableAncestor" $false)
    $writableAncestorPath = Get-FieldValue $entry "WritableAncestorPath" ""
    $hasPipeInstField  = ($null -ne (Get-FieldValue $entry "CanCreatePipeInstance" $null))
    $canCreatePipeInst = if ($hasPipeInstField) { [bool](Get-FieldValue $entry "CanCreatePipeInstance" $true) } else { $true }
    $canWritePipeClient = [bool](Get-FieldValue $entry "CanWritePipeClient" $true)
    $writableAppContainer = [bool](Get-FieldValue $entry "WritableByAppContainer" $false)
    $writableServiceSids  = @(Get-FieldValue $entry "WritableServiceSids" @() | Where-Object { $_ })
    $regDataPath       = Get-FieldValue $entry "RegistryDataPath" ""
    if ([string]::IsNullOrWhiteSpace($regDataPath) -and $detail -match '(?i)\bData:\s*"?([a-zA-Z]:\\[^"\r\n,;]+|\\\\[^"\r\n,;]+|%[a-zA-Z0-9_()]+%\\[^"\r\n,;]+)') {
        $regDataPath = $matches[1].Trim()
    }
    $regDataTarget                     = Get-FieldValue $entry "RegistryDataTarget" ""
    $regDataTargetExists               = [bool](Get-FieldValue $entry "RegistryDataTargetExists" $false)
    $regDataTargetWritableLow          = [bool](Get-FieldValue $entry "RegistryDataTargetWritableByLowPriv" $false)
    $regDataTargetWritableMed          = [bool](Get-FieldValue $entry "RegistryDataTargetWritableByMediumILAdmin" $false)
    $regDataTargetWritableHigh         = [bool](Get-FieldValue $entry "RegistryDataTargetWritableByHighILAdmin" $false)
    $regDataTargetWritableAC           = [bool](Get-FieldValue $entry "RegistryDataTargetWritableByAppContainer" $false)
    $regDataTargetWritableFrom         = Get-FieldValue $entry "RegistryDataTargetWritableFrom" ""
    $regDataTargetAclSource            = Get-FieldValue $entry "RegistryDataTargetAclSource" "none"
    $regDataTargetCanDeleteOrReplace   = [bool](Get-FieldValue $entry "RegistryDataTargetCanDeleteOrReplace" $false)
    $regDataTargetHasWritableAncestor  = [bool](Get-FieldValue $entry "RegistryDataTargetHasWritableAncestor" $false)
    $regDataTargetWritableAncestorPath = Get-FieldValue $entry "RegistryDataTargetWritableAncestorPath" ""
    $regDataTargetCanWriteDacOrOwner   = [bool](Get-FieldValue $entry "RegistryDataTargetCanWriteDacOrOwner" $false)

    # Phase 2 (Rev 3.5) ETW & Subsystem Correlation Fields
    $rpcContext = Get-FieldValue $entry "RpcContext" ""
    if ([string]::IsNullOrWhiteSpace($rpcContext) -and $detail -match '(?i)RPC_Context:\s*([^|\r\n]+)') {
        $rpcContext = $matches[1].Trim()
    }
    $comContext = Get-FieldValue $entry "ComContext" ""
    if ([string]::IsNullOrWhiteSpace($comContext) -and $detail -match '(?i)COM_Context:\s*([^|\r\n]+)') {
        $comContext = $matches[1].Trim()
    }
    $wmiContext = Get-FieldValue $entry "WmiContext" ""
    if ([string]::IsNullOrWhiteSpace($wmiContext) -and $detail -match '(?i)WMI_Context:\s*([^|\r\n]+)') {
        $wmiContext = $matches[1].Trim()
    }

    if ([string]::IsNullOrWhiteSpace($regDataTarget) -and -not [string]::IsNullOrWhiteSpace($regDataPath)) {
        $candRdp = ($regDataPath -split ';')[0].Trim().Trim('"')
        if ($candRdp -match '%') {
            try { $candRdp = [Environment]::ExpandEnvironmentVariables($candRdp) } catch {}
        }
        if ($candRdp -match '^(?i)([a-z]:\\.+?\.(?:exe|dll|sys|bat|cmd|ps1|psm1|vbs|js|wsf|hta|msi|msp|ocx|cpl|scr|msc|com|jar|config|xml|json|ini|inf|cer|crt|pfx|lnk|url)|\\\\.+?\.(?:exe|dll|sys|bat|cmd|ps1|psm1|vbs|js|wsf|hta|msi|msp|ocx|cpl|scr|msc|com|jar|config|xml|json|ini|inf|cer|crt|pfx|lnk|url))(?:\s+.*)?$') {
            $candRdp = $matches[1].Trim()
        }
        $regDataTarget = $candRdp
    }
    if (-not [string]::IsNullOrWhiteSpace($regDataTarget) -and [string]::IsNullOrWhiteSpace($regDataTargetWritableFrom)) {
        $isProtectedSysTarget = ($regDataTarget -match '^(?i)[a-z]:\\(Windows\\(System32|SysWOW64|WinSxS|servicing|Boot|Fonts)|Program Files|Program Files \(x86\))\\')
        if (-not $isProtectedSysTarget) {
            $regDataTargetWritableLow  = $true
            $regDataTargetWritableMed  = $true
            $regDataTargetWritableHigh = $true
            $regDataTargetWritableFrom = "LowPriv"
            if ($regDataTargetAclSource -eq "none") { $regDataTargetAclSource = "referenced-target" }
        } else {
            $regDataTargetWritableHigh = $true
            $regDataTargetWritableFrom = "HighILAdmin"
        }
    }

    # Perspective-aware writability fields (rev 3 parser). Backwards compat:
    # if the feed predates rev 3, every path defaults to LowPriv-writable
    # (the rev-2 parser only emitted LowPriv-writable paths anyway).
    $hasPerspectiveFields = ($null -ne (Get-FieldValue $entry "WritableFrom" $null))
    if ($hasPerspectiveFields) {
        $writableLow  = [bool](Get-FieldValue $entry "WritableByLowPriv" $false)
        $writableMed  = [bool](Get-FieldValue $entry "WritableByMediumILAdmin" $false)
        $writableHigh = [bool](Get-FieldValue $entry "WritableByHighILAdmin" $false)
        $writableFrom = Get-FieldValue $entry "WritableFrom" "LowPriv"
        $intLabel     = Get-FieldValue $entry "IntegrityLabel" "Default"
    } else {
        $writableLow  = $true
        $writableMed  = $true
        $writableHigh = $true
        $writableFrom = "LowPriv"
        $intLabel     = "Default"
    }

    $isDirectLead     = $false
    $severity         = "Low"
    $type             = "Unknown"
    $reason           = ""
    $exploitPrimitive = ""

    $opDirection   = Get-OperationDirection -Operation $operation
    $sqos          = Get-SqosLevel -Detail $detail -Existing $sqosFromFeed
    $effectiveIntegrity = if (Test-PrivilegedIntegrity -Integrity $integrity) {
        $integrity
    } elseif (Test-PrivilegedIntegrity -Integrity $highestIntegrity) {
        $highestIntegrity
    } else {
        $integrity
    }
    $isPrivileged    = (Test-PrivilegedIntegrity -Integrity $effectiveIntegrity) -or $anyPrivRead -or $anyPrivWrite
    $isPrivilegedAny = $isPrivileged
    $isNameNotFound  = ($result -match "(?i)NAME NOT FOUND")
    # Filesystem vs registry — gates the FS-only LPE primitives (Rules 5/6/7).
    # NTFS junction / oplock / pipe-symlink plants require an actual FS path;
    # they can't be planted on a registry key. Mirrors the parser's path class.
    $isFsPath        = ($path -match "^[a-zA-Z]:\\") -or ($path -match "^\\\\")
    $effectivePrincipal = Get-EffectivePrincipal -Integrity $effectiveIntegrity -Impersonating $impersonating

    # FP-7..FP-13 Precision Gates (Principal vs. Integrity Level, Execute vs. Scan, Own-Profile/Hive, Junction Convertibility)
    $hasConvDirField = ($null -ne (Get-FieldValue $entry "CanConvertDirToJunction" $null))
    $canConvertDirToJunction = if ($hasConvDirField) {
        [bool](Get-FieldValue $entry "CanConvertDirToJunction" $false)
    } else {
        ($writableLow -or $hasWritableAncestor)
    }
    $hasPrivExecField = ($null -ne (Get-FieldValue $entry "AnyPrivExecuteOrLoad" $null))
    $anyPrivExecOrLoad = if ($hasPrivExecField) {
        [bool](Get-FieldValue $entry "AnyPrivExecuteOrLoad" $false)
    } else {
        ($operation -in @("Load Image", "Process Create", "Process Start") -or ($result -match "(?i)(NAME|PATH) NOT FOUND"))
    }
    $hasSysExecField = ($null -ne (Get-FieldValue $entry "AnySystemExecuteOrLoad" $null))
    $anySystemExecOrLoad = if ($hasSysExecField) {
        [bool](Get-FieldValue $entry "AnySystemExecuteOrLoad" $false)
    } else {
        (($effectiveIntegrity -in @("System", "Protected Process")) -and $anyPrivExecOrLoad)
    }
    $hasSysRwField = ($null -ne (Get-FieldValue $entry "AnySystemRead" $null))
    $anySystemRead = if ($hasSysRwField) {
        [bool](Get-FieldValue $entry "AnySystemRead" $false)
    } else {
        (($effectiveIntegrity -in @("System", "Protected Process")) -and $anyPrivRead)
    }
    $anySystemWrite = if ($hasSysRwField) {
        [bool](Get-FieldValue $entry "AnySystemWrite" $false)
    } else {
        (($effectiveIntegrity -in @("System", "Protected Process")) -and $anyPrivWrite)
    }
    $isSystemConsumer = ($effectiveIntegrity -in @("System", "Protected Process")) -or $anySystemRead -or $anySystemWrite -or $anySystemExecOrLoad
    $isUserProfilePath = ($path -match '^(?i)[a-z]:\\Users\\(?!(Public|Default|Default User|All Users)\\)[^\\]+\\')
    $isUserTempPath    = ($isUserProfilePath -and ($path -match '(?i)\\AppData\\Local\\Temp\\'))
    $isHkcuPath        = ($path -match '^(?i)(HKCU|HKEY_CURRENT_USER)\\' -or ($path -match '^(?i)(HKU|HKEY_USERS)\\S-1-5-21-'))
    $isUserOwnProfileOrHive = ($isUserProfilePath -or $isHkcuPath)

    # ─────────────────────────────────────────────────────────────────────────
    # FALSE-POSITIVE FILTERS (LPE prompt § 2 / § 9)
    # ─────────────────────────────────────────────────────────────────────────

    # LPE §2: Paging-I/O attribution is Cache Manager dirty-page flush — the
    # process column is whatever thread the Memory Manager scheduled, NOT the
    # actual writer. Drop for write-primitive analysis. Surface in cognitive
    # queue for awareness.
    if ($isPaging -or $isKernelAttrib) {
        $dropPagingIO++
        $cognitiveQueue.Add([PSCustomObject]@{
            Path = $path
            Processes = $procs
            Hint = "[FILTERED — Paging-I/O / kernel attribution] LPE prompt §2: process attribution unreliable for Paging-I/O / Cache-Manager flushes. Re-derive truth from a fresh local trace before treating this as a privileged-write primitive."
            TraceFile = (Get-FieldValue $entry "TraceFile")
            Timestamp = (Get-FieldValue $entry "Timestamp")
            Operation = $operation
            Result = $result
            Detail = $detail
            Integrity = $effectiveIntegrity
            Impersonating = $impersonating
            OperationDirection = $opDirection
            SqosLevel = $sqos
            FilterReason = "PagingIO_or_KernelAttribution"
        })
        continue
    }

    # When EVERY observed event already had Open Reparse Point set, the
    # consumer is using FILE_FLAG_OPEN_REPARSE_POINT on the leaf. However,
    # FILE_OPEN_REPARSE_POINT only protects the final path component — if an
    # intermediate ancestor directory is modifiable/replaceable ($hasWritableAncestor),
    # keep it in the main pipeline so Rule 5.1 (Parent_Directory_Reparse_Bypass) fires.
    if ($allOpenRP -and (-not $anyWrite) -and (-not $hasWritableAncestor)) {
        $dropOpenReparse++
        $cognitiveQueue.Add([PSCustomObject]@{
            Path = $path
            Processes = $procs
            Hint = "[DEMOTED — Open Reparse Point present on every observed open] LPE §2: this is informative not disqualifying. Look for OTHER opens of the same path (different code paths, TOCTOU races) that may be missing the flag. Worth a focused look only if the consumer is high-value."
            TraceFile = (Get-FieldValue $entry "TraceFile")
            Timestamp = (Get-FieldValue $entry "Timestamp")
            Operation = $operation
            Result = $result
            Detail = $detail
            Integrity = $effectiveIntegrity
            Impersonating = $impersonating
            OperationDirection = $opDirection
            SqosLevel = $sqos
            FilterReason = "OpenReparsePoint_AlwaysSet"
        })
        continue
    }
    # Same logic for registry: every observed open had REG_OPTION_OPEN_LINK.
    if ($allOpenLink -and ($path -match "^HK")) {
        $dropOpenLink++
        $cognitiveQueue.Add([PSCustomObject]@{
            Path = $path
            Processes = $procs
            Hint = "[DEMOTED — REG_OPTION_OPEN_LINK present on every observed open] LPE §4.1: this consumer is opening the link key itself. Lead remains live ONLY if you find a separate open of the same key elsewhere that omits the flag."
            TraceFile = (Get-FieldValue $entry "TraceFile")
            Timestamp = (Get-FieldValue $entry "Timestamp")
            Operation = $operation
            Result = $result
            Detail = $detail
            Integrity = $effectiveIntegrity
            Impersonating = $impersonating
            OperationDirection = $opDirection
            SqosLevel = $sqos
            FilterReason = "OpenLink_AlwaysSet"
        })
        continue
    }

    # If the only observed actors are benign-reader processes (Defender / Search
    # indexers) and they only Read, the lead is mostly "MsMpEng scanned the
    # file" — not a privileged consumption of attacker-controlled bytes.
    $procList = ($procs -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $allBenign = $true
    foreach ($p in $procList) {
        if (-not ($benignReaders -contains $p)) { $allBenign = $false; break }
    }
    if ($allBenign -and (-not $anyPrivWrite) -and ($procList.Count -gt 0)) {
        $dropBenignReaderOnly++
        $cognitiveQueue.Add([PSCustomObject]@{
            Path = $path
            Processes = $procs
            Hint = "[DEMOTED — only benign indexer/scanner readers observed (Defender/Search)] These map files to scan, not to load/execute attacker bytes. Only relevant if a SECOND, non-indexer privileged process consumes the same file."
            TraceFile = (Get-FieldValue $entry "TraceFile")
            Timestamp = (Get-FieldValue $entry "Timestamp")
            Operation = $operation
            Result = $result
            Detail = $detail
            Integrity = $effectiveIntegrity
            Impersonating = $impersonating
            OperationDirection = $opDirection
            SqosLevel = $sqos
            FilterReason = "BenignReaderOnly"
        })
        continue
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1: Named Pipe Hijacking / Instance Squatting / Client IPC Sink
    # ─────────────────────────────────────────────────────────────────────────
    if ($path -match "^\\\\\.\\pipe\\" -and ($writableLow -or $writableMed)) {
        if ($aclSource -in @("named-pipe-live-dacl", "pipe-dacl") -or ($hasPipeInstField -and -not $canCreatePipeInst)) {
            if ($canCreatePipeInst) {
                $severity = "Critical"
                $type = "Active Named Pipe Instance Squatting"
                $exploitPrimitive = "Pipe_Instance_Squat"
                $reason = "Active named pipe DACL grants FILE_CREATE_PIPE_INSTANCE (0x4) to a standard user. A medium-IL process can create a secondary pipe server instance to intercept subsequent clients."
            } else {
                $severity = "High"
                $type = "Named Pipe Client IPC Sink"
                $exploitPrimitive = "Pipe_Client_IPC_Sink"
                $reason = "Active named pipe DACL denies instance creation but grants FILE_WRITE_DATA (0x2) to a standard user. Audit the pipe server's message handler for unauthenticated IPC commands or path-processing sinks."
            }
        } else {
            $severity = "Critical"
            $type = "Named Pipe Hijacking / Impersonation"
            $exploitPrimitive = "Pipe_Hijack"
            $reason = "Direct named-pipe endpoint at a writable location. A medium-IL attacker can plant a pipe server here and capture connecting clients."
        }
        if ($isPrivileged) {
            $reason += " PRIVILEGED ACTOR ($effectiveIntegrity) interacts with pipe → token or IPC surface available."
        }
        if ($sqos -in @("NotSpecified","Impersonation","Delegation")) {
            $reason += " SQOS=$sqos → impersonation-safe for service accounts; SMB relay viable for standard users."
        } elseif ($sqos -eq "Identification") {
            $severity = "High"
            $reason += " SQOS=Identification → token query only, no impersonation. Still useful for SMB relay."
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.5: AppExecLink Squatting (HIGH VALUE — explicit in the
    # Security_Research_Addendum §2 for this project; FP-9/FP-11: require a
    # SYSTEM consumer so user-session DLL search probes in %LOCALAPPDATA% are
    # not misclassified as LPE)
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and ($writableLow -or $writableMed) -and $path -match "(?i)\\AppData\\Local\\Microsoft\\WindowsApps\\") {
        $severity = "High"
        $type = "App Execution Alias Squatting"
        $exploitPrimitive = "AppExecAlias_Plant"
        $reason = "Path lives under %LOCALAPPDATA%\\Microsoft\\WindowsApps — an App Execution Alias folder that is on the user's PATH. Dropping a binary here that shadows an unqualified command ('notepad', 'wt', 'winget', 'bash', etc.) hijacks subsequent invocations. ACL anomaly note: Microsoft default is TrustedInstaller-owned with conditional WIN://SYSAPPID ACEs; a user-FullControl ACE here is non-default and is itself worth flagging."
        if ($isPrivileged) {
            $reason += " A privileged consumer ($effectiveIntegrity) was observed touching this folder — chain potentially elevates beyond user-scope squatting."
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.6: PowerShell profile sinks (auto-loaded on every shell start)
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and ((-not $isUserOwnProfileOrHive) -or $isSystemConsumer) -and ($writableLow -or $writableMed) -and $path -match "(?i)\\(Documents\\(WindowsPowerShell|PowerShell)\\(Microsoft\.)?(PowerShell_)?profile\.ps1|Documents\\(WindowsPowerShell|PowerShell)\\Modules\\.+\.(psm1|ps1))$") {
        $severity = "High"
        $type = "PowerShell Profile Auto-Load Sink"
        $exploitPrimitive = "PowerShell_Profile"
        $reason = "Writable PowerShell profile / auto-loaded module. Every interactive PS session sources this on launch. Drop 'Invoke-Expression'/payload here for execution at the integrity level of whatever account opens PowerShell next (including admin-RunAs, scheduled tasks, or DSC pulls)."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.7: Electron app.asar tamper surface (FP-11: exclude user's own
    # profile apps like Discord unless executed by a SYSTEM consumer)
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and ((-not $isUserOwnProfileOrHive) -or $isSystemConsumer) -and ($writableLow -or $writableMed -or ($writableHigh -and $isPrivilegedAny)) -and $path -match "(?i)\\resources\\app\.asar(\.unpacked)?(\\|$)") {
        $severity = "High"
        $type = "Electron app.asar Tamper"
        $exploitPrimitive = "Electron_AsarTamper"
        $reason = "User-writable Electron 'app.asar' archive. Even when the EXE is AuthentiCode-signed, Electron's signature DOES NOT cover the '.asar' payload. Unpack/repack with '@electron/asar' to inject 'require('child_process').exec(...)' for in-process RCE at the Electron host's integrity. Verify 'EnableEmbeddedAsarIntegrityValidation' fuse with 'npx @electron/fuses read --app <exe>'; if OFF, plain extract-repack works (CVE-2024-46992 / CVE-2025-55305 cover the on-fuse cases)."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.8: Service Binary Path / IFEO debugger / AeDebug surfaces
    #
    # These keys are admin-only-write by default. The interpretation depends
    # on which perspective made the path appear in the writable feed:
    #
    #   * LowPriv-writable      => ACL ANOMALY. A non-admin user can rewrite
    #                              this value; that's a non-default ACL bug
    #                              that should be flagged Critical.
    #   * HighILAdmin-only       => Standard admin -> SYSTEM primitive. Not an
    #                              anomaly, just the well-known elevation
    #                              path. Still relevant for admin -> SYSTEM
    #                              research. Tagged High severity and routed
    #                              to AdminToSystemKernel_Research_Prompt.
    # ─────────────────────────────────────────────────────────────────────────
    $isSvcValuePath = ($path -match "(?i)^HKLM\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\.+\\(ImagePath|ServiceDll|FailureCommand)$")
    $isSvcKeyAnomaly = (($writableLow -or $writableMed) -and ($aclSource -ne "service-scm-sd") -and ($path -match "(?i)^HKLM\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\[^\\]+(\\Parameters)?$"))
    if (-not $isDirectLead -and ($isSvcValuePath -or $isSvcKeyAnomaly)) {
        $exploitPrimitive = "Service_BinaryPath"
        if ($writableLow) {
            $severity = "Critical"
            $type = "Service Binary Path Hijack (ACL anomaly)"
            $reason = "Service key or ImagePath/ServiceDll under HKLM is writable by a NON-ADMIN user. Non-default ACL; direct LPE primitive: rewrite the value, restart the service, run as the service account."
        } else {
            $severity = "High"
            $type = "Service Binary Path Hijack (admin -> SYSTEM)"
            $reason = "Service ImagePath/ServiceDll under HKLM. Standard admin -> SYSTEM primitive: as elevated admin, rewrite the value, stop+start the service, code runs as SYSTEM (or whichever account the service is configured to run as). Not an anomaly; documented technique."
        }
        $isDirectLead = $true
    }
    $isIfeoValuePath = ($path -match "(?i)^HKLM\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\.+\\(Debugger|GlobalFlag|VerifierDlls)$")
    $isIfeoKeyAnomaly = (($writableLow -or $writableMed) -and ($path -match "(?i)^HKLM\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\[^\\]+$"))
    if (-not $isDirectLead -and ($isIfeoValuePath -or $isIfeoKeyAnomaly)) {
        $exploitPrimitive = "IFEO_Debugger"
        if ($writableLow) {
            $severity = "Critical"
            $type = "IFEO Debugger Hijack (ACL anomaly)"
            $reason = "IFEO Debugger key/value writable to a NON-ADMIN user. Non-default ACL; plant your binary here; whenever the targeted EXE is launched, the OS spawns YOUR debugger as the parent."
        } else {
            $severity = "High"
            $type = "IFEO Debugger Hijack (admin -> SYSTEM)"
            $reason = "IFEO Debugger key. As admin you can plant a debugger that runs at whatever integrity the launching process eventually reaches. Standard admin -> SYSTEM persistence + execution surface."
        }
        $isDirectLead = $true
    }
    $isAeDebugValuePath = ($path -match "(?i)^HKLM\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\AeDebug\\(Debugger|Auto)$")
    $isAeDebugKeyAnomaly = (($writableLow -or $writableMed) -and ($path -match "(?i)^HKLM\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\AeDebug$"))
    if (-not $isDirectLead -and ($isAeDebugValuePath -or $isAeDebugKeyAnomaly)) {
        $exploitPrimitive = "AeDebug"
        if ($writableLow) {
            $severity = "Critical"
            $type = "AeDebug Postmortem Debugger Hijack (ACL anomaly)"
            $reason = "AeDebug Debugger key/value writable to a NON-ADMIN user. Non-default ACL; any crashing process triggers your binary as the postmortem handler."
        } else {
            $severity = "High"
            $type = "AeDebug Postmortem Debugger Hijack (admin -> SYSTEM)"
            $reason = "AeDebug Debugger value. As admin you can install a postmortem debugger that fires on any crash, including SYSTEM service crashes; reliable admin -> SYSTEM technique."
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.9: COM Hijack via HKCU\Software\Classes\CLSID (FP-12 Fix)
    # Gate on an actual impersonation event ($anyImpersonating) OR a verified
    # UAC auto-elevating Windows host querying a missing (NAME NOT FOUND) CLSID.
    # ─────────────────────────────────────────────────────────────────────────
    $isKnownAutoElevateComCaller = ($procs -match '(?i)\b(fodhelper|computerdefaults|sdclt|eventvwr|mmc|wsreset|slui|dismhost|cleanmgr|CompMgmtLauncher|SystemProperties\w*)\.exe\b')
    if (-not $isDirectLead -and ($writableLow -or $writableMed) -and ($anyImpersonating -or ($isNameNotFound -and $isKnownAutoElevateComCaller)) -and $path -match "(?i)^(HKCU|HKEY_CURRENT_USER|HKU\\[^\\]+)\\Software\\Classes\\(CLSID|Wow6432Node\\CLSID)\\\{[0-9a-fA-F-]+\}") {
        $severity = if ($anyImpersonating) { "Critical" } else { "High" }
        $type = "Per-User COM Hijack"
        $exploitPrimitive = "COM_Hijack_HKCU"
        $reason = "Per-user CLSID registration resolved BEFORE HKLM by COM activation when the resolver runs in the user's hive. Trace shows $(if ($anyImpersonating) { "an impersonating privileged actor ($impersonating)" } else { "an auto-elevating UAC binary ($procs)" }) resolving this key — planting 'InprocServer32' / 'LocalServer32' hijacks activation."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.9b: Machine-Wide / HKCR COM Server Hijack (COM_HKLM_Hijack — FP-7 Fix)
    # Require the specific {GUID} key/subkey in HKLM\SOFTWARE\Classes to be
    # genuinely non-admin writable (not a top-level merged HKCR container ancestor)
    # OR the referenced server binary path ($regDataTarget) to be non-admin writable.
    # ─────────────────────────────────────────────────────────────────────────
    $isHklmComPath = ($aclSource -ne "dcom-launch-sd") -and ($path -match "(?i)^(HKLM\\SOFTWARE\\(Wow6432Node\\)?Classes|HKCR)\\(Wow6432Node\\)?(CLSID|Interface|TypeLib|AppID)\\\{[0-9a-fA-F-]+\}")
    $isTopLevelComContainerAncestor = ($writableAncestorPath -match "(?i)^(HKLM\\SOFTWARE\\(Wow6432Node\\)?Classes|HKCR)(\\(Wow6432Node\\)?(CLSID|Interface|TypeLib|AppID))?$")
    $isComKeyDirectlyControllable = (($writableLow -or $writableMed -or $canDeleteOrReplace) -and ($aclSource -notin @("registry-ancestor", "registry-hive-root"))) -or ($hasWritableAncestor -and (-not $isTopLevelComContainerAncestor))
    if (-not $isDirectLead -and $isHklmComPath -and ($isSystemConsumer -or $anyImpersonating) -and ($isComKeyDirectlyControllable -or $regDataTargetWritableLow)) {
        $severity = "Critical"
        $type = "Machine-Wide COM Registration / Server Hijack"
        $exploitPrimitive = "COM_HKLM_Hijack"
        if ($isComKeyDirectlyControllable) {
            $reason = "Privileged process ($effectiveIntegrity) queries a machine-wide COM registration key whose specific key DACL or intermediate GUID key is modifiable by a non-admin principal (AclSource=$aclSource). Modifying InprocServer32 / LocalServer32 / TreatAs hijacks COM activation across all sessions without requiring HKCU impersonation. Effective principal: $effectivePrincipal."
        } else {
            $reason = "Privileged process ($effectiveIntegrity) queries a read-only HKLM/HKCR COM registration whose server path ('$regDataTarget') is controllable by '$regDataTargetWritableFrom' (TargetAclSource=$regDataTargetAclSource). Replacing or planting the referenced COM server binary hijacks privileged COM activation. Effective principal: $effectivePrincipal."
            $writableFrom = $regDataTargetWritableFrom
            $writableLow  = $regDataTargetWritableLow
            $writableMed  = $regDataTargetWritableMed
            $writableAppContainer = $regDataTargetWritableAC
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.10: HKCU\Environment hijack (SilentCleanup-class UAC bypass family)
    # FP-12: Require an actual impersonation event OR a High-IL process reading
    # critical execution environment variables (windir, SystemRoot, Path, ComSpec).
    # ─────────────────────────────────────────────────────────────────────────
    $isCriticalEnvVar = ($path -match '(?i)\\Environment\\(windir|SystemRoot|Path|ComSpec|TEMP|TMP)$')
    if (-not $isDirectLead -and ($anyImpersonating -or ($effectiveIntegrity -eq "High" -and $isCriticalEnvVar)) -and ($writableLow -or $writableMed) -and $path -match "(?i)^(HKCU|HKEY_CURRENT_USER|HKU\\[^\\]+)\\Environment(\\|$)") {
        $severity = "High"
        $type = "Environment Variable Hijack (UAC-bypass adjacent)"
        $exploitPrimitive = "Env_Hijack_HKCU"
        $valHint = ""
        if ($path -match "(?i)\\(windir|systemroot|path|psmodulepath|temp|tmp)$") {
            $valHint = " VALUE NAME = `$($matches[1])` — high-impact (SilentCleanup 'windir' hijack, PSModulePath module-load hijack, Path/PATH PE-load shadowing)."
            $severity = "Critical"
        }
        $reason = "HKCU\\Environment is consumed by 'ExpandEnvironmentStringsForUser' and the user's logon path resolution.${valHint} A privileged auto-elevation task (e.g. SilentCleanup, fodhelper, computerdefaults) that fails to enforce per-user environment isolation will resolve a hijacked variable while running High/SYSTEM."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 1.11: Backup Semantics Open (FILE_FLAG_BACKUP_SEMANTICS — FP-13 Fix)
    # Require a SYSTEM consumer performing a write/delete/DACL operation on a
    # non-profile redirectable path (not read-only directory enumeration).
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $hasOpenForBackup -and ($anyPrivWrite -or $hasSetSecurityOp -or $hasDeleteOp) -and (-not $isUserProfilePath) -and ($writableLow -or $writableMed) -and $isFsPath) {
        $severity = "Critical"
        $type = "Backup Semantics Open (DACL Override Indicator)"
        $exploitPrimitive = "BackupSemantics_DACL_Bypass"
        $reason = "Privileged process ($effectiveIntegrity) opened a user-accessible path with FILE_FLAG_BACKUP_SEMANTICS ('Open For Backup') for modification/write. When combined with active SeBackupPrivilege / SeRestorePrivilege, path redirection can bypass standard DACL enforcement on target files. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.0a: Signature Verification TOCTOU (Verify-then-Load without Lock)
    # FP-9/FP-10: Require an actual SYSTEM execution/load event ($anySystemExecOrLoad).
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $hasVerifyThenLoad -and $anySystemExecOrLoad -and (-not $isUserProfilePath) -and ($writableLow -or $writableMed -or $canDeleteOrReplace) -and $isFsPath -and $path -match "\.(exe|dll|sys|msi|msp|ocx|cpl|cab|cat|ps1|vbs|js)$") {
        $severity = "Critical"
        $type = "Signature Verification TOCTOU (Verify-then-Load without Exclusive Lock)"
        $exploitPrimitive = "Signature_TOCTOU_Bypass"
        $reason = "Trace shows a privileged read/verification event followed by an execution or image load on a user-controllable binary (AclSource=$aclSource) where an open permitted concurrent modification or handle closure between check and load. Because the file or parent directory is not locked exclusively across verification and execution, the target can be swapped (via direct write, parent delete+recreate, or ancestor junction) after signature validation succeeds. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.0b: Read-Only Object Replaceable via Parent Delete-Child / Recreate (FP-13 Fix)
    # Only fire when AclSource is genuinely a parent-delete-recreate mechanism
    # (never when the object is already directly writable via exact-file / own-profile),
    # and require a SYSTEM consumer.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $canDeleteOrReplace -and ($aclSource -in @("parent-delete-recreate", "dir-delete-recreate", "registry-parent-delete-recreate")) -and $isSystemConsumer -and (-not $isUserOwnProfileOrHive)) {
        $severity = "Critical"
        $type = "Read-Only Target Replaceable via Parent Delete-and-Recreate"
        $exploitPrimitive = "File_DeleteChild_Recreate"
        if ($isFsPath) {
            $reason = "Target DACL is not directly writable, but the object grants DELETE (0x10000) or its parent directory grants FILE_DELETE_CHILD (0x40) / WRITE_DAC alongside creation rights (AclSource=$aclSource). Under Windows NTFS semantics, POSIX-style unlinking/renaming and recreation replaces the read-only file or directory consumed by a privileged process ($effectiveIntegrity). Effective principal: $effectivePrincipal."
        } else {
            $reason = "Target registry key DACL denies direct value modification, but the key grants DELETE (0x10000) and its parent key grants KEY_CREATE_SUB_KEY (0x4) to a non-admin principal (AclSource=$aclSource). Deleting and recreating the subkey grants Creator Owner FullControl (and REG_LINK creation rights) over a key consumed by a privileged process ($effectiveIntegrity). Effective principal: $effectivePrincipal."
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.0c: Check-Then-Use Reparse Point TOCTOU Race (FP-13 Fix)
    # Require a SYSTEM consumer, a junction-convertible directory component,
    # and exclude the user's own profile.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and (-not $isUserProfilePath) -and $canConvertDirToJunction -and ($hasReparseCheckThenUse -or ($anyOpenRP -and (-not $allOpenRP) -and ($anySystemWrite -or $hasDeleteOp -or $hasSetSecurityOp))) -and ($writableLow -or $writableMed -or $canDeleteOrReplace -or $hasWritableAncestor) -and $isFsPath) {
        $severity = "Critical"
        $type = "Check-Then-Use Reparse Point TOCTOU Race"
        $exploitPrimitive = "CheckThenUse_Reparse_TOCTOU"
        $reason = "Privileged process ($effectiveIntegrity) first probes the path with FILE_OPEN_REPARSE_POINT (e.g., GetFileAttributesW / QueryOpen to check for symlinks/junctions) and subsequently opens the same path WITHOUT FILE_OPEN_REPARSE_POINT (AclSource=$aclSource). Placing an opportunistic lock (oplock) and swapping the directory to an NTFS junction between the check and the unprotected open deterministically bypasses the reparse check. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2: Binary Planting / DLL Hijacking (FP-9, FP-10, FP-11 Fixes)
    #
    # 1. FP-10 Fix: Only credit privileged consumption when an actual code-execution
    #    or image-load operation occurred ($anyPrivExecOrLoad: Load Image, Process Create/Start,
    #    or a phantom NAME NOT FOUND / PATH NOT FOUND lookup), never from an AV scan or metadata query.
    # 2. FP-9 & FP-11 Fix: Exclude the acting user's own profile (%USERPROFILE%) unless a
    #    non-impersonating SYSTEM process ($anySystemExecOrLoad) actually executes or probes the binary.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isFsPath -and $path -match "\.(exe|dll|sys|cpl|ocx|efi|scr|msi|msp|msc|com|hta|jar|xll|wll|xla|drv|tlb|node)$") {
        $isHighPrivDir = ($path -match "(?i)(System32|SysWOW64|Program Files|ProgramData\\[^\\]+\\|\\Windows\\)")
        $shouldFireRule2 = if ($isUserProfilePath) {
            ($anySystemExecOrLoad -and $writableLow)
        } else {
            ($isHighPrivDir -and $writableLow -and $anySystemExecOrLoad) `
                -or ($anySystemExecOrLoad -and ($writableLow -or $writableMed)) `
                -or ($anyPrivExecOrLoad -and $writableLow -and (-not $isUserProfilePath))
        }

        if ($shouldFireRule2) {
            if ($anySystemExecOrLoad -and ($isHighPrivDir -or $writableLow)) {
                $severity = "Critical"
                $type = "Binary Planting (High-Priv / SYSTEM Execution)"
                $exploitPrimitive = "Binary_Plant_HighPriv"
                $reason = "Writable executable or phantom DLL loaded/probed by a SYSTEM process ($procs). Planting or replacing this binary yields code execution as $effectivePrincipal."
            } else {
                $severity = "High"
                $type = "Binary Planting (User Space / Cross-Session)"
                $exploitPrimitive = "Binary_Plant_UserSpace"
                $reason = "Writable executable outside the user profile loaded/probed by $procs ($effectiveIntegrity). Prone to DLL search-order hijacking or cross-user persistence."
            }
            $isDirectLead = $true
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.1: SxS / DotLocal Manifest Hijacking
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isFsPath -and ((-not $isUserProfilePath) -or $isSystemConsumer) -and ($writableLow -or $writableMed -or ($writableHigh -and $isPrivilegedAny)) -and $path -match "\.(manifest|local)$") {
        $severity = "Critical"
        $type = "SxS / DotLocal Manifest Poisoning"
        $exploitPrimitive = "SxS_DotLocal"
        $reason = "Dropping a '.local' directory or '.manifest' file hijacks DLL load order for legitimate applications. No privileges needed."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.2: Package / Dependency Hijacking
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isFsPath -and ((-not $isUserProfilePath) -or $isSystemConsumer) -and ($writableLow -or $writableMed -or ($writableHigh -and $isPrivilegedAny)) -and $path -match "(node_modules|site-packages|vendor\\|gems\\|\\.cargo\\registry)") {
        $severity = "Critical"
        $type = "Dependency / Package Subversion"
        $exploitPrimitive = "Dependency_Hijack"
        $reason = "Writable dependency folder. Any library requested by the application can be transparently replaced. No privileges needed."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.3: Web Shell / Webroot Planting
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isFsPath -and ($writableLow -or $writableMed) -and $path -match "(inetpub\\wwwroot|xampp\\htdocs|tomcat\\webapps|nginx\\html)" -and $path -match "\.(aspx|php|jsp|asmx|html|ashx|asp)$") {
        $severity = "Critical"
        $type = "Web Shell Proxy / Server Planting"
        $exploitPrimitive = "WebShell_Plant"
        $reason = "Writing scripts into a webroot creates a web shell. No privileges needed if the directory is writable."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.4: LNK Shortcut Poisoning + URL/Theme/PIF coercion
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isFsPath -and ((-not $isUserProfilePath) -or $isSystemConsumer) -and ($writableLow -or $writableMed) -and $path -match "\.lnk$") {
        $severity = "High"
        $type = "LNK Shortcut Hijacking"
        $exploitPrimitive = "LNK_Hijack"
        $reason = "Writable .lnk shortcut. Modify target to redirect execution; or set Icon to UNC for NTLM coercion (CVE-2025-50154 family). No privileges needed."
        $isDirectLead = $true
    }
    if (-not $isDirectLead -and $isFsPath -and ((-not $isUserProfilePath) -or $isSystemConsumer) -and ($writableLow -or $writableMed) -and $path -match "\.url$") {
        $severity = "High"
        $type = ".URL Internet Shortcut NTLM Coercion"
        $exploitPrimitive = "URL_NTLM_Coerce"
        $reason = "Writable '.url' Internet shortcut. CVE-2024-43451 family — 'IconFile=\\\\attacker\\share\\icon.ico' triggers NTLMv2 from any user who interacts with the shortcut (single click, right-click, drag-move). Capture with Responder; relay or crack."
        $isDirectLead = $true
    }
    if (-not $isDirectLead -and $isFsPath -and ((-not $isUserProfilePath) -or $isSystemConsumer) -and ($writableLow -or $writableMed) -and $path -match "\.(theme|themepack|deskthemepack)$") {
        $severity = "High"
        $type = "Theme NTLM Coercion (CVE-2024-21320 family)"
        $exploitPrimitive = "Theme_NTLM_Coerce"
        $reason = "Writable theme file. UNC-pointed 'Wallpaper=' or 'BrandImage=' coerces NTLM auth on theme load. Patched by MSRC; verify mitigation status."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 2.5: desktop.ini IconResource SMB coercion (Section 8 of addendum)
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isFsPath -and ((-not $isUserProfilePath) -or $isSystemConsumer) -and ($writableLow -or $writableMed) -and $path -match "(?i)\\desktop\.ini$") {
        $severity = "Medium"
        $type = "desktop.ini IconResource Coercion"
        $exploitPrimitive = "DesktopIni_Coerce"
        $reason = "Writable desktop.ini. `[.ShellClassInfo] IconResource=\\\\attacker\\share\\icon.ico` coerces an SMB handshake from any interactive user who renders the parent folder in Explorer. Severity is environment-dependent: HIGH on domain / hybrid-AAD hosts (NTLMv2 captured/relayed), LOW on AAD-only single-account hosts."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 4: Scheduled Task XML & TaskCache SD (placed BEFORE Rule 3/5 so
    # \System32\Tasks\... is not shadowed by generic Tasks\ or SMB_Coercion)
    # ─────────────────────────────────────────────────────────────────────────
    $isTaskXmlPath = ($path -match "(?i)\\(System32|SysWOW64)\\Tasks\\.+$")
    $isTaskCacheAnomaly = ($path -match "(?i)\\schedule\\taskcache\\tree\\") -and ($aclSource -eq "taskcache-sd" -or $operation -eq "TaskCache_SD_Audit" -or $writableLow -or $writableMed)
    if (-not $isDirectLead -and ($isTaskXmlPath -or $isTaskCacheAnomaly)) {
        if ($aclSource -eq "taskcache-sd" -or $operation -eq "TaskCache_SD_Audit") {
            $exploitPrimitive = "ScheduledTask_OnDemand_Run"
            $severity = "High"
            $type = "Privileged Scheduled Task On-Demand Run / Modification Surface"
            $reason = "Privileged scheduled task '$path' grants on-demand execution (TASK_EXECUTE) or DACL/task modification rights in TaskCache\Tree\SD to '$writableFrom'."
        } else {
            $exploitPrimitive = "ScheduledTask_Plant"
            if ($writableLow) {
                $severity = "Critical"
                $type = "Scheduled Task Definition Hijack (ACL anomaly)"
                $reason = "Scheduled-task definition writable by a NON-ADMIN user. Default ACL is Admins/SYSTEM only. Non-default ACL; rewriting the XML's '<Command>' lets you piggy-back on the trigger and run as whichever principal the task is configured to run as."
            } else {
                $severity = "High"
                $type = "Scheduled Task Definition Hijack (admin -> SYSTEM)"
                $reason = "Scheduled-task definition. As admin you can rewrite the XML's '<Command>' to run as the task's principal (often SYSTEM). Standard admin -> SYSTEM persistence + execution surface; not an anomaly."
            }
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 3: AutoRun / Script Persistence (FP-11: exclude user's own profile
    # scripts unless located in an actual Startup/Run persistence location or
    # executed by a SYSTEM consumer)
    # ─────────────────────────────────────────────────────────────────────────
    $isPersistenceLocation = ($path -match "(?i)(\\Start Menu\\Programs\\Startup(\\|$)|\\CurrentVersion\\Run(Once|OnceEx|Services|ServicesOnce)?(\\|$)|\\Windows\\Tasks\\|wbem\\mof|scripts\\(Startup|Logon|Shutdown|Logoff))")
    $isScriptExt = ($path -match "(?i)\.(bat|ps1|psm1|psd1|vbs|vbe|cmd|wsf|js|jse|wsh)$")
    if (-not $isDirectLead -and ($writableLow -or $writableMed) -and (
        ($isPersistenceLocation -and ((-not $isUserOwnProfileOrHive) -or $isSystemConsumer)) -or
        ($isScriptExt -and (-not $isUserProfilePath) -and ($isSystemConsumer -or $anyImpersonating))
    )) {
        $severity = "High"
        $type = "AutoRun / Script Persistence"
        $exploitPrimitive = "AutoRun_Persistence"
        $reason = "Writable script file or persistence location. Likely executed on boot/logon or by a privileged/impersonating task. No privileges needed to modify."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 8: Config Poisoning — Structured Detection (placed BEFORE generic
    # Rule 5/6/7 path-redirection rules so privileged reads of .config/.xml/.json
    # by framework hosts classify as Config_Poison rather than SMB_Coercion).
    # FP-11: Exclude the acting user's own profile files (ContentDeliveryManager
    # Tips XML, user settings JSON) from LowPriv config poisoning.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isFsPath -and (-not $isUserOwnProfileOrHive) -and ($writableLow -or $writableMed -or ($writableHigh -and $isPrivilegedAny)) -and $path -match "\.(config|xml|json|yml|yaml)$") {
        $isFrameworkHost = $false
        foreach ($fh in $frameworkHosts) {
            if ($procs -match "(?i)\b$([regex]::Escape($fh))\b") { $isFrameworkHost = $true; break }
        }

        $isExploitableConfig = $false
        foreach ($pattern in $exploitableConfigPatterns) {
            if ($path -match $pattern) { $isExploitableConfig = $true; break }
        }

        if ($isExploitableConfig -or ($isFrameworkHost -and $isSystemConsumer)) {
            $severity = "High"
            $type = "Config Poisoning / Assembly Redirect"
            $exploitPrimitive = "Config_Poison"
            $reason = "Writable configuration file consumed by a framework host process."

            if ($path -match "(?i)(machine\.config|web\.config|app\.config|applicationHost\.config)") {
                $severity = "Critical"
                $reason += " .NET config file → inject '<assemblyBinding>' redirect to load attacker DLL, or add '<machineKey>' for ViewState deserialization. No privileges needed."
            } elseif ($path -match "(?i)\.xml$" -and $isFrameworkHost) {
                $reason += " XML consumed by $procs → test for XXE (XML External Entity) to read local files or trigger SMB auth to \\\\attacker."
            } elseif ($path -match "(?i)\.json$" -and $isFrameworkHost) {
                $reason += " JSON consumed by $procs → if rehydrated into a UI/WebView (Adaptive Cards, React state), test for XSS via untrusted-fields-into-innerHTML; if used to seed 'JsonConvert.DeserializeObject<object>', test for type-confusion / 'TypeNameHandling=All' deserialization sinks."
            }
            $isDirectLead = $true
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 9: Certificate / Crypto Store Planting (placed BEFORE generic
    # Rule 5/6/7 path-redirection rules so privileged cert reads/writes classify
    # as Cert_Plant rather than SMB_Coercion).
    # FP-11: Exclude the acting user's own DPAPI/crypto keys in their profile/HKCU,
    # and require LowPriv/MedIL writability (standard HKLM Root CA keys are always
    # Admin-writable by design).
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and (-not $isUserOwnProfileOrHive) -and ($writableLow -or $writableMed) -and ($path -match "\.(cer|crt|pfx|p12|pem|key|p7b)$" -or
        $path -match "(?i)(Crypto\\Keys|Certificate|PKI|AuthRoot|ROOT\\Certificates|SystemCertificates\\Root|\\ssl\\certs\\)")) {
        $severity = "High"
        $type = "Certificate / Crypto Store Planting"
        $exploitPrimitive = "Cert_Plant"
        $reason = "Writable certificate or crypto store path. Plant trusted root CA to enable MitM, or inject code-signing cert to bypass signature checks. No privileges needed to write."
        if ($isSystemConsumer) {
            $severity = "Critical"
            $reason += " CONSUMED BY PRIVILEGED PROCESS ($effectiveIntegrity) → system-wide trust manipulation."
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 7: Pipe Planting via Path Redirection (placed BEFORE Rule 5 so
    # missing local paths with explicit SQOS levels are not shadowed by Rule 5)
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $isNameNotFound -and $writableLow -and
        ($path -notmatch "^\\\\\.\\pipe\\") -and ($path -match "^[a-zA-Z]:\\") -and ($sqos -ne "NotSpecified")) {
        $severity = "High"
        $type = "Pipe Planting via Path Redirection"
        $exploitPrimitive = "Pipe_Plant_Redirect"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) attempts to open a NON-EXISTENT file path with explicit SQOS. Plant symlink to named pipe → capture connecting client for NTLM relay or token impersonation. Effective principal: $effectivePrincipal."
        if ($sqos -in @("Impersonation","Delegation")) {
            $severity = "Critical"
            $reason += " SQOS=$sqos → allows impersonation-level access. SMB relay AND token capture both viable."
        } elseif ($sqos -eq "Identification") {
            $reason += " SQOS=Identification → impersonation blocked, but SMB relay still works."
        } elseif ($sqos -eq "Anonymous") {
            $severity = "Medium"
            $reason += " SQOS=Anonymous → DoS / timing side-channel only."
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 5.1: Privileged Security Descriptor Modification (SetSecurityFile / RegSetInfoKey)
    # FP-13: Require SYSTEM consumer, exclude user's own profile/hive, for FS
    # paths require a directory component convertible to an NTFS junction, and
    # for registry paths require KEY_CREATE_LINK ($canCreateRegLink) so the DACL
    # write can actually be redirected.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $hasSetSecurityOp -and (-not $isUserOwnProfileOrHive) -and ($writableLow -or $hasWritableAncestor) -and (($isFsPath -and $canConvertDirToJunction) -or ((-not $isFsPath) -and $canCreateRegLink))) {
        $severity = "Critical"
        $type = "Privileged Security Descriptor Modification on Redirectable Path"
        $exploitPrimitive = "Arbitrary_DACL_Overwrite"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) performs a security descriptor modification (SetSecurityFile / RegSetInfoKey / WriteDAC) on a user-writable or ancestor-redirectable path. Redirecting the target path before the DACL write applies a permissive DACL to a protected system resource. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 5.2: Privileged File/Directory Deletion (SetDispositionInformationFile / DeleteOnClose)
    # FP-13: Require SYSTEM consumer, convertible directory for junction redirect,
    # and exclude non-Temp user-profile paths.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $hasDeleteOp -and $canConvertDirToJunction -and ($writableLow -or $hasWritableAncestor) -and $isFsPath -and ((-not $isUserProfilePath) -or ($isUserTempPath -and $anySystemWrite))) {
        $severity = "Critical"
        $type = "Privileged File/Directory Deletion on Redirectable Path"
        $exploitPrimitive = "Arbitrary_Delete_ConfigMsi_LPE"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) performs a file/directory deletion (SetDispositionInformationFile / DeleteOnClose / DELETE access) on a user-writable or ancestor-redirectable path. Redirecting the parent directory via junction/oplock converts this into an arbitrary deletion primitive (e.g., C:\\Config.Msi rollback replacement). Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 5.3: Privileged File Move / Rename (SetRenameInformationFile)
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $hasRenameOp -and $canConvertDirToJunction -and ($writableLow -or $hasWritableAncestor) -and $isFsPath -and ((-not $isUserProfilePath) -or ($isUserTempPath -and $anySystemWrite))) {
        $severity = "Critical"
        $type = "Privileged File Move / Rename on Redirectable Path"
        $exploitPrimitive = "Arbitrary_Move_FileRename"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) performs a file move/rename operation (SetRenameInformationFile) involving a user-writable or ancestor-redirectable path. Redirecting the destination or source mid-operation enables arbitrary file placement into protected directories. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 5.4: Ancestor Directory Junction Redirect (OpenReparsePoint Bypass)
    # FP-13: Require SYSTEM consumer, exclude user's own profile, and require
    # the ancestor directory to actually be convertible to an NTFS junction.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and (-not $isUserProfilePath) -and $canConvertDirToJunction -and $allOpenRP -and $hasWritableAncestor -and $writableLow -and $isFsPath) {
        $severity = "Critical"
        $type = "Ancestor Directory Junction Redirect (OpenReparsePoint Bypass)"
        $exploitPrimitive = "Parent_Directory_Reparse_Bypass"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) opens the leaf path with FILE_OPEN_REPARSE_POINT, which only suppresses reparse traversal on the final path component. Because intermediate ancestor directory '$writableAncestorPath' is writable by a non-admin principal, replacing the ancestor with an NTFS junction redirects path resolution before the leaf check is reached. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 5: SMB / NTLM Coercion via Path Redirection (LPE prompt §3.5)
    # FP-13: Require SYSTEM consumer, convertible parent/ancestor directory for
    # NTFS junction planting (standard users lack SeCreateSymbolicLinkPrivilege
    # for standalone file symlinks), and exclude the acting user's own profile.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $opDirection -eq "Read" `
        -and (-not $isUserProfilePath) -and $canConvertDirToJunction -and $writableLow -and $isFsPath) {
        $severity = "Critical"
        $type = "SMB / NTLM Coercion Candidate"
        $exploitPrimitive = "SMB_Coercion"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) reads from a user-writable path. Plant NTFS junction → drive-letter → \\\\attacker\\share via the medium-IL chain (LPE prompt §3.5: DefineDosDevice + mklink /j) to capture/relay Net-NTLMv2. Effective principal: $effectivePrincipal."
        if ($isNameNotFound) {
            $reason += " PATH DOES NOT EXIST → trivial to plant junction or pipe-symlink redirect (Pipe_Plant_Redirect) without race."
        }
        if ($anyOpenRP) {
            $reason += " (Caveat: at least one observed open had Open Reparse Point set — look for OTHER opens missing the flag.)"
            $severity = "High"
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 6: Arbitrary Write via Oplock + Junction (LPE prompt §3.5 + §3.7)
    # FP-13: Require SYSTEM consumer, convertible directory for NTFS junction
    # swap, and exclude the acting user's own profile.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and ($opDirection -eq "Write" -or $anySystemWrite) `
        -and (-not $isUserProfilePath) -and $canConvertDirToJunction -and $writableLow -and $isFsPath) {
        $severity = "Critical"
        $type = "Arbitrary Write via Oplock+Junction"
        $exploitPrimitive = "Oplock_ArbitraryWrite"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) WRITES to a user-writable path. Set exclusive oplock on directory → swap NTFS junction mid-write → write lands in arbitrary privileged location (System32, drivers folder, Tasks XML). NO SPECIAL PRIVILEGES REQUIRED. Effective principal: $effectivePrincipal."
        if ($path -match "\.(tmp|log|cache|dat|bak|old|etl|wer)$") {
            $reason += " Temp/cache/log file pattern → high likelihood of repeated writes (reliable trigger)."
        }
        if ($anySystemRead -and $anySystemWrite) {
            $reason += " BOTH privileged READ and WRITE observed → strong race-window opportunity (TOCTOU between check and consume)."
        }
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 10.1: Registry Query Buffer Sizing Double-Read (BUFFER OVERFLOW)
    # FP-13: Require SYSTEM consumer; if key is in HKCU, require an actual
    # impersonation event ($anyImpersonating).
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $hasBufferOverflow -and ((-not $isHkcuPath) -or $anyImpersonating) -and ($writableLow -or $writableMed) -and $path -match "^HK") {
        $severity = "High"
        $type = "Registry Query Buffer Sizing Double-Read (TOCTOU Indicator)"
        $exploitPrimitive = "Registry_BufferOverflow_TOCTOU"
        $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) received BUFFER OVERFLOW / MORE DATA while querying a user-writable registry value, indicating a two-step size-query then data-read pattern. Modifying the value size or type between the two reads can trigger heap buffer miscalculation or type confusion. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 10: Registry Path Coercion via REG_LINK
    # FP-13: Require SYSTEM consumer, an actual impersonation event when in HKCU,
    # and a privileged write/security/delete sink that REG_LINK redirection can
    # weaponize into an elevation primitive.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and $anyImpersonating -and ($opDirection -eq "Write" -or $anySystemWrite -or $hasSetSecurityOp -or $hasDeleteOp) -and ($writableLow -or $writableMed) -and ($path -match "^HKCU" -or $path -match "^HKEY_CURRENT_USER" -or $path -match "^HKU\\" -or $path -match "^HKEY_USERS\\")) {
        if (-not $allOpenLink) {
            $severity = "Critical"
            $type = "Registry Path Coercion Candidate"
            $exploitPrimitive = "Registry_Coercion"
            $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) modifies/deletes a user-writable registry key while impersonating without REG_OPTION_OPEN_LINK. Plant a REG_LINK redirecting elsewhere in the registry. NO SPECIAL PRIVILEGES REQUIRED. Effective principal: $effectivePrincipal."
            if ($anyImpersonating) {
                $reason += " Impersonation context observed → consumer is accessing USER's hive while impersonating — classic CVE-2014-6322 archetype."
            }
            if ($anyOpenLink) {
                $reason += " (Caveat: at least one observed open used REG_OPTION_OPEN_LINK — target an open that omits the flag.)"
                $severity = "High"
            }
            if (-not [string]::IsNullOrWhiteSpace($regDataPath)) {
                $reason += " Value data references path '$regDataPath'."
            }
            $isDirectLead = $true
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 10.2: Registry Value Data References Filesystem / UNC Path
    # FP-7/FP-13: Require SYSTEM consumer; do not treat user's own HKCU keys
    # without impersonation, user-profile file targets, or read-only registry
    # values pointing merely to base directories (e.g. C:\ProgramData) as LPE leads.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and ((-not $isHkcuPath) -or $anyImpersonating) -and (-not [string]::IsNullOrWhiteSpace($regDataPath)) -and $path -match "^HK") {
        $targetDest = if (-not [string]::IsNullOrWhiteSpace($regDataTarget)) { $regDataTarget } else { $regDataPath }
        $isTargetInUserProfile = ($targetDest -match '^(?i)[a-z]:\\Users\\(?!(Public|Default|Default User|All Users)\\)[^\\]+\\')
        $isTargetFileOrUnc     = ($targetDest -match '(?i)\.(dll|exe|sys|drv|ocx|cpl|ps1|psm1|psd1|bat|cmd|vbs|js|wsf|hta|msc|config|xml|json|ini|yml|yaml|jar|py)$') -or ($targetDest -match '^\\\\')
        $keyControllable       = (-not $isHkcuPath) -and ($aclSource -notin @("registry-ancestor", "registry-hive-root")) -and ($writableLow -or $writableMed -or $writableAppContainer)
        $targetControllable    = (-not $isTargetInUserProfile) -and $isTargetFileOrUnc -and ($regDataTargetWritableLow -or $regDataTargetWritableMed -or $regDataTargetWritableAC)
        if ($targetControllable -or $keyControllable) {
            $severity = if ($regDataPath -match "(?i)\.(dll|exe|sys|drv|ocx|cpl|ps1|psm1|bat|cmd|vbs|js|wsf|hta|msc)$") { "Critical" } else { "High" }
            $type = if ($targetControllable -and -not $keyControllable) {
                "Read-Only Registry Value Referencing Controllable File/Directory Target"
            } else {
                "Writable Registry Value Referencing File/UNC Path"
            }
            $exploitPrimitive = "Registry_Data_Path_Reference"
            if ($targetControllable -and -not $keyControllable) {
                $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) reads registry key '$path' whose Data references controllable filesystem path '$targetDest' (writable from '$regDataTargetWritableFrom' via ACL mechanism '$regDataTargetAclSource'; DeleteOrReplace=$regDataTargetCanDeleteOrReplace, ReplaceableAncestor=$regDataTargetHasWritableAncestor '$regDataTargetWritableAncestorPath'). Even though the registry key itself is read-only, an attacker can control or replace the referenced target on disk. Effective principal: $effectivePrincipal."
                if ($writableFrom -in @('None', 'HighILAdmin') -and $regDataTargetWritableFrom -notin @('None', '')) {
                    $writableFrom = $regDataTargetWritableFrom
                    $writableLow  = $regDataTargetWritableLow
                    $writableMed  = $regDataTargetWritableMed
                    $writableAppContainer = $regDataTargetWritableAC
                }
            } else {
                $reason = "PRIVILEGED PROCESS ($effectiveIntegrity) reads or writes a controllable registry value (ACL mechanism: '$aclSource') whose data points to '$targetDest'. Modifying the registry value or its referenced target redirects the privileged consumer. Effective principal: $effectivePrincipal."
                if ($targetControllable) {
                    $reason += " Target path '$targetDest' is also controllable on disk ($regDataTargetWritableFrom via '$regDataTargetAclSource')."
                }
            }
            $isDirectLead = $true
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 11: DACL Modification Rights (WRITE_DAC / WRITE_OWNER / Owner Rights)
    # FP-13: Only fire when the resource is outside the user's own profile/hive,
    # consumed by SYSTEM, and controllable specifically via DACL/ownership rights
    # rather than falling through from normal user-writable files.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $isSystemConsumer -and (-not $isUserOwnProfileOrHive) -and $canWriteDacOrOwner -and ($aclSource -in @("write-dac-owner", "owner-implicit-writedac")) -and ($writableLow -or $writableMed -or $writableAppContainer)) {
        $severity = "High"
        $type = "DACL / Ownership Modification Rights on Privileged Resource"
        $exploitPrimitive = "ACL_WriteDac_WriteOwner"
        $reason = "Principal holds WRITE_DAC, WRITE_OWNER, or implicit Owner WRITE_DAC rights on a resource accessed by a privileged process ($effectiveIntegrity). Granting FullControl in the DACL enables direct modification of the resource. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    } elseif ($isDirectLead -and $canWriteDacOrOwner) {
        $reason += " [DACL Note: Principal holds WRITE_DAC / WRITE_OWNER or implicit Owner WRITE_DAC rights]"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # RULE 12: AppContainer / Low-IL Sandbox Escape Surface (Rev 3.4)
    # FP-13: Keep strictly in the AppContainer -> Medium/High/System sandbox-escape
    # perspective ($writableAppContainer -and -not $writableLow) so general
    # LowPriv-writable files do not fall through into Sandbox_Escape.
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead -and $writableAppContainer -and (-not $writableLow) -and ($isSystemConsumer -or $isPrivileged -or $effectiveIntegrity -in @("Medium", "High", "System"))) {
        $severity = if ($isSystemConsumer -or $isPrivileged) { "Critical" } else { "High" }
        $type = "AppContainer / Low-IL Sandbox Escape Surface"
        $exploitPrimitive = "AppContainer_Sandbox_Escape"
        $writableFrom = "AppContainer"
        $reason = "Resource is controllable from an AppContainer / Low-IL sandbox context (ACL mechanism: '$aclSource') and consumed by a higher-integrity process ($effectiveIntegrity). Enables cross-boundary modification or IPC/reparse redirection from a sandboxed process. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    } elseif ($isDirectLead -and $writableAppContainer) {
        $reason += " [Sandbox Escape Surface: Resource is controllable from AppContainer / Low-IL sandbox context (S-1-15-2-* / Low IL)]"
    }

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 2 (Rev 3.5) SUBSYSTEM & ETW CORRELATION RULES (Rules 13 – 20)
    # ─────────────────────────────────────────────────────────────────────────

    # RULE 13: RPC Unauthenticated Path Sink (RPC_Unauthenticated_PathSink)
    #
    # The RPC context is a THREAD-level correlation: the parser records the last
    # RPC event seen on a (PID,TID) and tags subsequent file/registry events on
    # that thread. It does not prove the path came from the RPC input, so this
    # rule must not hard-code Critical. Severity tracks the observed operation:
    #   * privileged create/write that SUCCEEDED -> Critical (privileged write sink)
    #   * existing path read                     -> High (read / TOCTOU / plant surface)
    #   * path did not exist (NAME NOT FOUND)    -> High (attacker-created/redirected target)
    # The UAC-only ceiling in the output stage then drops medium-IL-admin
    # surfaces to Medium.
    #
    # A more specific rule that already fired keeps its primitive; the RPC
    # context is appended as an annotation instead of overwriting it. (Previously
    # this branch also overrode the lead whenever impersonation was not observed,
    # which — on native ETW traces, where impersonation is never captured — was
    # always. That masked precise primitives with a generic one.)
    if ((-not [string]::IsNullOrWhiteSpace($rpcContext)) -and $isSystemConsumer -and ($writableLow -or $writableMed -or $canDeleteOrReplace)) {
        if (-not $isDirectLead) {
            $rpcOpIsWrite  = ($opDirection -eq "Write" -or $anySystemWrite)
            $rpcSucceeded  = ($result -notmatch "(?i)NOT FOUND")
            $rpcHasOpNum   = ($rpcContext -notmatch 'OpNum=\?')
            $rpcImpKnown   = (-not [string]::IsNullOrWhiteSpace($impersonating)) -and ($impersonating -ne "Unknown")
            $rpcImpAbsent  = [string]::IsNullOrWhiteSpace($impersonating)

            $severity = if ($rpcOpIsWrite -and $rpcSucceeded) { "Critical" } else { "High" }
            $type = "RPC Server Handler Accessing Controllable Path ($rpcContext)"
            $exploitPrimitive = "RPC_Unauthenticated_PathSink"

            $impStatus = if ($rpcImpKnown) {
                "while impersonating the caller ($impersonating)"
            } elseif ($rpcImpAbsent) {
                "without impersonating the caller"
            } else {
                "with caller impersonation not captured by this trace source (native ETW records Impersonating as Unknown, so this is not evidence of a pure-SYSTEM call)"
            }
            $opStatus = if ($rpcOpIsWrite) { "Privileged write/create" } else { "Privileged read" }
            $resStatus = if ($rpcSucceeded) { "SUCCESS" } else { "Result: $result" }

            $reason = "$opStatus ($resStatus) on a path writable from '$writableFrom' during an RPC-handling thread [$rpcContext] $impStatus. The correlation is thread-level, not a proven path flow: the path may be reached by the RPC handler, or merely by code that shares the thread. Treat the controllable path itself as the surface (plant / redirect / replace it and observe whether the privileged consumer acts on it). Effective principal: $effectivePrincipal."
            if (-not $rpcHasOpNum) {
                $reason += " OpNum was not captured — the specific method is unconfirmed, so trigger reachability still needs to be established."
            $reason += " Caller authentication: if this handler trusts the caller by image signature alone (no integrity/session/path check), a lower-integrity signed host, injection into a signed process, or a sideloaded DLL bypasses it - test that before treating the signature as a gate."
            }
            if (-not $rpcSucceeded) {
                $reason += " The path did not exist at the time (NAME NOT FOUND): the surface is the ability to create or redirect it, not a value the consumer already consumed."
            }
            $isDirectLead = $true
        } else {
            $reason += " [RPC Correlation: thread handled $rpcContext]"
        }
    }

    # RULE 14: WMI LocalSystemHost Provider Path Sink (WMI_LocalSystemHost_Sink)
    $isWmiHost = ($procs -match '(?i)\bwmiprvse\.exe\b') -or (-not [string]::IsNullOrWhiteSpace($wmiContext)) -or ($path -match '^WMI:\\')
    if ($isWmiHost -and $isSystemConsumer -and (-not $isUserOwnProfileOrHive) -and ($writableLow -or $writableMed) -and (-not $anyImpersonating)) {
        if (-not $isDirectLead -or $path -match '^WMI:\\' -or (-not [string]::IsNullOrWhiteSpace($wmiContext))) {
            $severity = "Critical"
            $type = "WMI Provider Accessing Controllable Resource as Pure SYSTEM"
            $exploitPrimitive = "WMI_LocalSystemHost_Sink"
            $wmiInfo = if (-not [string]::IsNullOrWhiteSpace($wmiContext)) { " [$wmiContext]" } else { "" }
            $reason = "WMI provider host ($procs)$wmiInfo accesses controllable resource '$path' as $effectiveIntegrity WITHOUT impersonating the caller (LocalSystemHost pattern). Any user with WBEM_METHOD_EXECUTE in the namespace can trigger this SYSTEM operation. Effective principal: $effectivePrincipal."
            $isDirectLead = $true
        } else {
            $reason += " [WMI LocalSystemHost Surface: Non-impersonating wmiprvse.exe $wmiContext]"
        }
    }

    # RULE 15: DCOM Privileged Activation Surface (DCOM_Privileged_Activation)
    if (-not $isDirectLead -and ($path -match '(?i)^HKLM\\SOFTWARE\\(Wow6432Node\\)?Classes\\AppID\\\{[0-9a-fA-F-]+\}' -or (-not [string]::IsNullOrWhiteSpace($comContext))) -and ($isPrivileged -or $isPrivilegedAny) -and ($writableLow -or $writableMed -or $aclSource -eq "dcom-launch-sd")) {
        $severity = "High"
        $type = "Privileged DCOM AppID Activation / Access Surface"
        $exploitPrimitive = "DCOM_Privileged_Activation"
        $reason = "Privileged DCOM activation surface ('$path' $comContext) grants local launch/activation or modification rights to '$writableFrom' ($aclSource). Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    } elseif ($isDirectLead -and (-not [string]::IsNullOrWhiteSpace($comContext))) {
        $reason += " [COM Correlation: $comContext]"
    }

    # RULE 16: Object Manager Shared Section Tamper (SharedSection_MemoryTamper)
    if (-not $isDirectLead -and $path -match '(?i)^(\\BaseNamedObjects\\|\\Sessions\\\d+\\BaseNamedObjects\\)' -and ($isPrivileged -or $isPrivilegedAny) -and ($writableLow -or $writableMed -or $writableAppContainer)) {
        $severity = "High"
        $type = "Privileged Shared Memory Section Writable by Lower-IL Principal"
        $exploitPrimitive = "SharedSection_MemoryTamper"
        $reason = "Privileged process ($effectiveIntegrity) opens or maps named shared memory section '$path' ($aclSource) that is writable/creatable by '$writableFrom'. Shared-memory pointer/structure modification can corrupt the privileged consumer. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # RULE 17: Kernel Device IOCTL Surface (Kernel_Device_IOCTL_Surface)
    if (-not $isDirectLead -and $path -match '(?i)^\\Device\\[^\\]+' -and ($writableLow -or $writableMed -or $writableAppContainer -or $aclSource -in @("device-registry-sd", "driver-registry-sd"))) {
        $severity = "High"
        $type = "Kernel Driver Device Object Accessible to Non-Admin"
        $exploitPrimitive = "Kernel_Device_IOCTL_Surface"
        $reason = "Kernel driver device object '$path' is accessible or modifiable by '$writableFrom' ($aclSource). Any valid device handle permits sending FILE_ANY_ACCESS IOCTLs or direct device writes. Effective principal: $effectivePrincipal."
        $isDirectLead = $true
    }

    # RULE 18: Scheduled Task On-Demand Trigger / TaskCache SD (ScheduledTask_OnDemand_Run)
    if (-not $isDirectLead -and ($aclSource -eq "taskcache-sd" -or ($path -match '(?i)\\(System32|SysWOW64)\\Tasks\\(.+)$' -and $sysScheduledTasks.Count -gt 0))) {
        $matchedTask = $null
        if ($path -match '(?i)\\(System32|SysWOW64)\\Tasks(\\.+)$') {
            $tKey = $matches[2].ToLowerInvariant()
            if ($sysScheduledTasks.ContainsKey($tKey)) { $matchedTask = $sysScheduledTasks[$tKey] }
        }
        if ($aclSource -eq "taskcache-sd" -or ($null -ne $matchedTask -and $matchedTask.RunsAsPrivileged -and ($matchedTask.WritableLow -or $matchedTask.ExecutableLow))) {
            $severity = "High"
            $type = "Privileged Scheduled Task On-Demand Run / Modification Surface"
            $exploitPrimitive = "ScheduledTask_OnDemand_Run"
            $reason = "Privileged scheduled task '$path' grants on-demand execution (TASK_EXECUTE) or DACL/task modification rights in TaskCache\Tree\SD to '$writableFrom'."
            $isDirectLead = $true
        }
    }

    # RULE 19: Leaked Privileged Handle / Permissive Process DACL (Leaked_Privileged_Handle)
    if (-not $isDirectLead -and ($path -match '^(Process|Handle)://' -or $aclSource -in @("process-dacl", "system-handle-table"))) {
        $severity = "Critical"
        $type = "Leaked Privileged Handle or Permissive Process DACL"
        $exploitPrimitive = "Leaked_Privileged_Handle"
        $reason = (Get-FieldValue $entry "DetailedReason" "Privileged process handle or Process DACL is accessible to a lower-integrity process ($aclSource).")
        $isDirectLead = $true
    }

    # RULE 20: UIPI High-IL Interactive Window Message Sink (UIPI_HighIL_MessageSink)
    if (-not $isDirectLead -and ($path -match '^HWND://' -or $aclSource -eq "uipi-session-window")) {
        $severity = "Medium"
        $type = "High/SYSTEM Window in Interactive Session (UIPI Message Sink Candidate)"
        $exploitPrimitive = "UIPI_HighIL_MessageSink"
        $reason = (Get-FieldValue $entry "DetailedReason" "Privileged process owns a window in the interactive user desktop ($path). Check for ChangeWindowMessageFilterEx(MSGFLT_ALLOW) or uiAccess=true.")
        $isDirectLead = $true
    }

    # RULE 21: Service On-Demand Trigger Chain Enrichment & Standalone Service SD Lead (Service_OnDemand_Trigger_Chain)
    if (-not $isDirectLead -and $aclSource -eq "service-scm-sd") {
        $severity = "Critical"
        $type = "Privileged Service Security Descriptor Allows Reconfiguration / Takeover"
        $exploitPrimitive = "Service_OnDemand_Trigger_Chain"
        $reason = (Get-FieldValue $entry "DetailedReason" "Privileged service Security Descriptor grants SERVICE_CHANGE_CONFIG, WRITE_DAC, or WRITE_OWNER to '$writableFrom'.")
        $isDirectLead = $true
    }

    # Multi-mechanism writability, Service On-Demand Trigger Chain & Service-SID annotations on direct leads
    if ($isDirectLead) {
        if ($canDeleteOrReplace -and $aclSource -match "delete-recreate") {
            $reason += " [Access Mechanism: Controllable via parent Delete/Recreate ($aclSource)]"
        }
        if ($hasWritableAncestor -and -not [string]::IsNullOrWhiteSpace($writableAncestorPath)) {
            $reason += " [Ancestor Mechanism: Controllable via ancestor '$writableAncestorPath' ($aclSource)]"
        }
        if (-not [string]::IsNullOrWhiteSpace($writableServiceSids)) {
            $reason += " [Service-SID Grant: Writable by per-service SID(s) '$writableServiceSids' — multi-hop escalation target if a matching service is compromised]"
        }
        # Enrich with Service On-Demand Start/Stop/Trigger metadata when available
        $entrySvcTrigger = [bool](Get-FieldValue $entry "ServiceOnDemandTrigger" $false)
        $entrySvcName    = Get-FieldValue $entry "ServiceName" ""
        if ($entrySvcTrigger) {
            $severity = "Critical"
            if ($exploitPrimitive -in @("Binary_Plant_HighPriv", "Config_Poison", "File_DeleteChild_Recreate", "Service_BinaryPath")) {
                $exploitPrimitive = "Service_OnDemand_Trigger_Chain"
            }
            $reason += " [On-Demand Service Trigger: Service '$entrySvcName' grants SERVICE_START/STOP or has a low-priv ETW/WNF/RPC trigger — instant on-demand LPE without reboot!]"
        } elseif ($sysServicesByBinary.Count -gt 0 -or $sysServicesByName.Count -gt 0) {
            foreach ($pItem in $procList) {
                $pLower = $pItem.ToLowerInvariant()
                if ($sysServicesByBinary.ContainsKey($pLower)) {
                    foreach ($svcMeta in $sysServicesByBinary[$pLower]) {
                        if ($svcMeta.CanStartStopLow -or $svcMeta.HasLowPrivTrigger -or $svcMeta.CanChangeConfigLow) {
                            $severity = "Critical"
                            $reason += " [On-Demand Service Trigger: Service '$($svcMeta.ServiceName)' can be started/triggered on demand by a standard user (StartStop=$($svcMeta.CanStartStopLow), Triggers='$($svcMeta.Triggers)')]"
                            break
                        }
                    }
                }
            }
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # LOLBin cross-reference (extension-aware)
    # ─────────────────────────────────────────────────────────────────────────
    $extension = if ($path -match '\.[A-Za-z0-9]{1,6}$') { $matches[0].ToLowerInvariant() } else { "" }
    if ($writableLow -or $writableMed -or ($writableHigh -and $isPrivilegedAny)) {
        foreach ($bin in $lolBinExtensions.Keys) {
            if ($procs -match "(?i)\b$([regex]::Escape($bin))\b") {
                $supportedExts = $lolBinExtensions[$bin]
                $extensionMatches = ($supportedExts.Count -eq 0) -or ($supportedExts -contains $extension)
                if (-not $extensionMatches) { continue }

                if ($severity -eq "Low") { $severity = "Medium" }
                elseif ($severity -eq "Medium") { $severity = "High" }

                if ($isDirectLead) {
                    $reason += " -> INTERACTED WITH LOLBIN: $bin (severity escalated, extension '$extension' is consumable by $bin)"
                } elseif ((-not $isUserOwnProfileOrHive) -or $isSystemConsumer) {
                    $type = "LOLBin Proxy Target"
                    $exploitPrimitive = "LOLBin_Proxy"
                    $reason = "File ($extension) queried by $bin — a known proxy-execution LOLBin for this extension. Re-confirm parsing path before claiming RCE; some LOLBins parse only specific embedded constructs (e.g. msbuild needs an embedded '<Target>' element with a '<Tasks.Code>' task)."
                    $isDirectLead = $true
                }
                break
            }
        }
    }

    # ─────────────────────────────────────────────────────────────────────────
    # COGNITIVE QUEUE — items that need agent semantic analysis
    # ─────────────────────────────────────────────────────────────────────────
    if (-not $isDirectLead) {
        if ($isFsPath -and ($writableLow -or $writableMed) -and (-not $isPrivilegedAny) -and $path -match "(?i)\.(dll|exe|sys|drv|ocx|cpl|ax|ps1|psm1|psd1|bat|cmd|vbs|js|wsf|hta|jar|war|node|pyd|so)$") {
            # Branch 4 (rev 3.2/3.3): persistence-class binary/script in a
            # writable location with no privileged actor observed in THIS
            # trace. Evaluated before the user-only noise drop so latent
            # persistence/supply-chain binaries are preserved.
            $hint = "Persistence / supply-chain binary candidate. Writable executable or script in a $writableFrom-writable location; no privileged consumer was observed in this trace, but the file may still be loaded later by a privileged process (service startup, scheduled task, AV scan with engine load, dependency resolution) or trigger on user action."
            $hint += " Check: (1) is this binary referenced by a service ImagePath / scheduled-task action / Run key / Startup folder; (2) does a higher-IL process load this directory on demand (DLL search-order, Authenticode-signed loader); (3) for scripts, is this auto-loaded on shell start / user logon / explorer interaction."
            if ($anyWrite -and $anyRead) {
                $hint += " NOTE: BOTH read and write observed → race-window candidate if a privileged consumer joins later."
            } elseif ($opDirection -eq "Write") {
                $hint += " NOTE: Process WRITES this binary → if a privileged consumer loads it before next overwrite, you have a code-exec primitive."
            }
            $cognitiveQueue.Add([PSCustomObject]@{
                Path = $path
                Processes = $procs
                Operations = $operations
                Hint = $hint
                TraceFile = (Get-FieldValue $entry "TraceFile")
                Timestamp = (Get-FieldValue $entry "Timestamp")
                Operation = $operation
                Result = $result
                Detail = $detail
                Integrity = $effectiveIntegrity
                Impersonating = $impersonating
                OperationDirection = $opDirection
                SqosLevel = $sqos
                EffectivePrincipal = $effectivePrincipal
                WritableFrom = $writableFrom
                AnyPrivRead  = $anyPrivRead
                AnyPrivWrite = $anyPrivWrite
                OpenReparsePoint = $openRP
                OpenLink = $openLink
                FilterReason = "PersistenceBinary_NoPrivilegedConsumer"
            })
            continue
        }

        # LPE §9: "user-already-has-it" — when no direct primitive rule matched
        # and the path is not a persistence binary, drop entries where the only
        # consumer is the current user's own session with no privileged or
        # impersonating actor.
        if ($isUserOnly -and (-not $isPrivilegedAny) -and (-not $anyImpersonating)) {
            $dropUserOnly++
            continue
        }

        if (($writableLow -or $writableMed -or (-not [string]::IsNullOrWhiteSpace($regDataPath))) -and ($path -match "\.(config|xml|ini|json|yml|yaml|txt|log|db|dat|reg|inf|pol|asar|md|csv)$" -or $path -match "^HK")) {
            $hint = "Requires semantic analysis. "
            if ($isPrivilegedAny) {
                $hint += "HIGH-VALUE: a privileged actor was observed on this path. Effective principal: $effectivePrincipal. "
                $hint += "Check for: (1) Assembly binding redirects in .NET configs, (2) XXE/XInclude in XML files, (3) Deserialization sinks ('TypeNameHandling=All', BinaryFormatter, YAML.Load), (4) SMB coercion via config values pointing to UNC paths, (5) Credential / token material in plaintext, (6) For registry paths: REG_LINK TOCTOU or missing REG_OPTION_OPEN_LINK, (7) For JSON consumed by a WebView2/Electron renderer: DOM-XSS via untrusted-string-into-innerHTML."
            } else {
                $hint += "Standard-priv context. Check for: deserialization sinks, config-driven code loading, credential harvesting, sensitive token leakage."
            }
            if ($anyWrite -and $anyRead) {
                $hint += " NOTE: BOTH read and write observed → race-window candidate."
            } elseif ($opDirection -eq "Write") {
                $hint += " NOTE: Process WRITES this file → if you can race/redirect, this is an arbitrary-write primitive."
            }

            $cognitiveQueue.Add([PSCustomObject]@{
                Path = $path
                Processes = $procs
                Operations = $operations
                Hint = $hint
                TraceFile = (Get-FieldValue $entry "TraceFile")
                Timestamp = (Get-FieldValue $entry "Timestamp")
                Operation = $operation
                Result = $result
                Detail = $detail
                Integrity = $effectiveIntegrity
                Impersonating = $impersonating
                OperationDirection = $opDirection
                SqosLevel = $sqos
                EffectivePrincipal = $effectivePrincipal
                AnyPrivRead  = $anyPrivRead
                AnyPrivWrite = $anyPrivWrite
                OpenReparsePoint = $openRP
                OpenLink = $openLink
            })
        } elseif ($path -match "(System32|Program Files|Windows\\)" -and $isPrivilegedAny) {
            $cognitiveQueue.Add([PSCustomObject]@{
                Path = $path
                Processes = $procs
                Operations = $operations
                Hint = "Highly privileged base directory. Check if the accessed path maps to an environmental override, proxy execution, or symlink redirect opportunity. Direction: $opDirection. Effective principal: $effectivePrincipal."
                TraceFile = (Get-FieldValue $entry "TraceFile")
                Timestamp = (Get-FieldValue $entry "Timestamp")
                Operation = $operation
                Result = $result
                Detail = $detail
                Integrity = $effectiveIntegrity
                Impersonating = $impersonating
                OperationDirection = $opDirection
                SqosLevel = $sqos
                EffectivePrincipal = $effectivePrincipal
                AnyPrivRead  = $anyPrivRead
                AnyPrivWrite = $anyPrivWrite
                OpenReparsePoint = $openRP
                OpenLink = $openLink
            })
        } elseif ($isPrivilegedAny -and $isFsPath) {
            $writabilityNote = if ($writableLow) {
                "low-priv-writable"
            } elseif ($writableMed) {
                "admin-writable (medium-IL — UAC_Bypass surface if consumer is auto-elevated)"
            } elseif ($writableHigh) {
                "admin-writable (high-IL only — Admin_To_System surface)"
            } else {
                "not writable from any tracked perspective"
            }
            $hint = "Privileged-actor-on-path candidate (no primitive rule matched). Path is $writabilityNote. Effective principal: $effectivePrincipal. Direction: $opDirection. Worth checking: (1) DLL search-order / KnownDLLs override, (2) ImagePath / ServiceDll in a paired registry key, (3) auto-elevated COM server load, (4) signed-binary side-loading, (5) supply-chain plant if path is a vendor install dir, (6) for UNC: SMB credential exposure / MitM, (7) if the consumer authenticates callers by signature only, test a lower-integrity signed host / injection into a signed process / sideloaded DLL."
            if ($anyWrite -and $anyRead) {
                $hint += " NOTE: BOTH read and write observed → race-window candidate."
            } elseif ($opDirection -eq "Write") {
                $hint += " NOTE: Process WRITES this file → if you can race/redirect, this is an arbitrary-write primitive at the $writableFrom level."
            }
            $cognitiveQueue.Add([PSCustomObject]@{
                Path = $path
                Processes = $procs
                Operations = $operations
                Hint = $hint
                TraceFile = (Get-FieldValue $entry "TraceFile")
                Timestamp = (Get-FieldValue $entry "Timestamp")
                Operation = $operation
                Result = $result
                Detail = $detail
                Integrity = $effectiveIntegrity
                Impersonating = $impersonating
                OperationDirection = $opDirection
                SqosLevel = $sqos
                EffectivePrincipal = $effectivePrincipal
                WritableFrom = $writableFrom
                AnyPrivRead  = $anyPrivRead
                AnyPrivWrite = $anyPrivWrite
                OpenReparsePoint = $openRP
                OpenLink = $openLink
                FilterReason = "PrivilegedActor_NoRuleMatched"
            })
        }
    } else {
        # Severity boost when same path has BOTH privileged Read and Write
        # (race-window candidate per LPE §3.7 oplock chain).
        if ($anyPrivRead -and $anyPrivWrite -and $severity -ne "Critical") {
            $severity = "Critical"
            $reason += " [Race window — privileged READ and WRITE on same path]"
        }

        # Compute the ordered escalation-tag set from every writability
        # perspective plus the consumer integrity. [0] is the primary tag and
        # drives the single-category fields, severity routing and the default
        # research prompt. The remaining tags are alternative boundaries the
        # same lead crosses (e.g. LPE + UAC_Bypass + Admin_To_System).
        $escalationTags = @(Get-EscalationTags `
            -writableLow $writableLow `
            -writableMed $writableMed `
            -writableHigh $writableHigh `
            -writableAppContainer $writableAppContainer `
            -writableFrom $writableFrom `
            -consumerIntegrity $effectiveIntegrity `
            -primitive $exploitPrimitive `
            -anyImpersonating $anyImpersonating `
            -path $path `
            -aclSource $aclSource)
        $escalationCategory = if ($escalationTags.Count -gt 0) { $escalationTags[0] } else { 'Unknown' }
        $promptId = Get-ResearchPromptIdForCategory -category $escalationCategory -primitive $exploitPrimitive
        $promptIds = @($escalationTags | ForEach-Object {
            Get-ResearchPromptIdForCategory -category $_ -primitive $exploitPrimitive
        } | Select-Object -Unique)

        # Same_Level: writability and consumer at the same effective IL —
        # not an escalation primitive, drop to cognitive queue with hint.
        if ($escalationCategory -eq 'Same_Level') {
            $cognitiveQueue.Add([PSCustomObject]@{
                Path = $path
                Processes = $procs
                Operations = $operations
                Hint = "[Same-level — no escalation] Path is writable by '$writableFrom' and the observed consumer is at the same effective IL. Useful only as a sanity-check or for chained primitives; not a standalone escalation lead."
                TraceFile = (Get-FieldValue $entry "TraceFile")
                Timestamp = (Get-FieldValue $entry "Timestamp")
                Operation = $operation
                Result = $result
                Detail = $detail
                Integrity = $effectiveIntegrity
                Impersonating = $impersonating
                OperationDirection = $opDirection
                SqosLevel = $sqos
                EffectivePrincipal = $effectivePrincipal
                WritableFrom = $writableFrom
                IntegrityLabel = $intLabel
                EscalationCategory = $escalationCategory
                FilterReason = "Same_Level"
            })
            continue
        }

        $hardcodedLeads.Add([PSCustomObject]@{
            Severity = $severity
            Type = $type
            ExploitPrimitive = $exploitPrimitive
            EscalationCategory = $escalationCategory
            EscalationCategories = $escalationTags
            ResearchPromptId = $promptId
            ResearchPromptIds = $promptIds
            Path = $path
            Processes = $procs
            Operations = $operations
            DetailedReason = $reason
            EffectivePrincipal = $effectivePrincipal
            TraceFile = (Get-FieldValue $entry "TraceFile")
            Timestamp = (Get-FieldValue $entry "Timestamp")
            Operation = $operation
            OperationDirection = $opDirection
            Result = $result
            Detail = $detail
            Integrity = $effectiveIntegrity
            HighestIntegrity = $highestIntegrity
            Impersonating = $impersonating
            SqosLevel = $sqos
            OpenReparsePoint = $openRP
            OpenLink = $openLink
            AnyOpenReparsePoint = $anyOpenRP
            AllOpenReparsePoint = $allOpenRP
            AnyOpenLink = $anyOpenLink
            AllOpenLink = $allOpenLink
            AnyPrivRead  = $anyPrivRead
            AnyPrivWrite = $anyPrivWrite
            AnyImpersonating = $anyImpersonating
            # Perspective-aware (rev 3)
            WritableByLowPriv       = $writableLow
            WritableByAppContainer  = $writableAppContainer
            WritableByMediumILAdmin = $writableMed
            WritableByHighILAdmin   = $writableHigh
            WritableFrom            = $writableFrom
            IntegrityLabel          = $intLabel
            # Telemetry & DACL depth (rev 3.4)
            ProcessCommandLines            = $procCmdLines
            AclSource                      = $aclSource
            CanWriteDacOrOwner             = $canWriteDacOrOwner
            CanDeleteOrReplace             = $canDeleteOrReplace
            HasWritableAncestor            = $hasWritableAncestor
            WritableAncestorPath           = $writableAncestorPath
            HasReparseCheckThenUse         = $hasReparseCheckThenUse
            RegistryDataPath               = $regDataPath
            RegistryDataTarget             = $regDataTarget
            RegistryDataTargetWritableFrom = $regDataTargetWritableFrom
            RegistryDataTargetAclSource    = $regDataTargetAclSource
            WritableServiceSids            = $writableServiceSids
            RpcContext                     = $rpcContext
            ComContext                     = $comContext
            WmiContext                     = $wmiContext
        })
    }
}

# Merge standalone Phase 2 Subsystem DirectLeads from system_permissions_audit.json if present
if ($null -ne $sysAudit -and $null -ne $sysAudit.DirectLeads) {
    $existingPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($hl in $hardcodedLeads) { [void]$existingPaths.Add([string]$hl.Path) }
    foreach ($dl in @($sysAudit.DirectLeads)) {
        if ($null -ne $dl -and -not $existingPaths.Contains([string]$dl.Path)) {
            [void]$existingPaths.Add([string]$dl.Path)
            $hardcodedLeads.Add($dl)
        }
    }
}

# Classify a trace-derived read surface (parser read_surfaces.json) into a disclosure lead.
# Returns $null when the path is not a recognised secret-bearing object.
function Get-ReadSurfaceLeadFromPath {
    param($Surface)
    $path = [string]$Surface.Path
    if ([string]::IsNullOrWhiteSpace($path)) { return $null }
    $leaf = ''
    try { $leaf = [System.IO.Path]::GetFileName($path) } catch {}
    $secretClass = ''; $severity = 'High'; $primitive = 'CredentialFile_Readable'; $reason = ''
    if ($leaf -match '^(?i)(SAM|SYSTEM|SECURITY)$') {
        $secretClass = 'RegistryHiveCopy'; $severity = 'Critical'
        $reason = 'Registry hive copy readable by a non-admin; offline NTLM hash extraction.'
    } elseif ($leaf -match '^(?i)(unattend|autounattend)\.xml$|^sysprep\.inf$') {
        $secretClass = 'Unattend_Credentials'; $severity = 'Critical'
        $reason = 'Unattend/Sysprep answer file readable by a non-admin; carries auto-logon / local-account credentials.'
    } elseif ($leaf -match '^(?i)Groups\.xml$') {
        $secretClass = 'GPO_cpassword'; $severity = 'Critical'
        $reason = 'GPO Preferences XML with cpassword readable by a non-admin (MS14-025; public AES key).'
    } elseif ($leaf -match '^(?i)(web\.config|appsettings(\.[\w-]+)?\.json|applicationHost\.config)$') {
        $secretClass = 'ApplicationConfig_Secret'; $severity = 'High'
        $reason = 'Application config readable by a non-admin; audit for password/connection-string/API-key markers.'
    } elseif ($path -match '^(?i).*\.rdp$') {
        $secretClass = 'RDP_SavedCredential'; $severity = 'High'
        $reason = 'RDP file readable by a non-admin; saved credential blob (password 51:b:).'
    } elseif ($path -match '^(?i).*\.kdbx$') {
        $secretClass = 'KeePassDatabase'; $severity = 'Medium'
        $reason = 'KeePass database readable by a non-admin; offline master-password crack yields all stored credentials.'
    } elseif ($leaf -match '^(?i)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$' -or $path -match '^(?i).*\.pem$') {
        $secretClass = 'SSHPrivateKey'; $severity = 'High'
        $reason = 'Private key material readable by a non-admin.'
    } elseif ($path -match '^(?i)HKLM\\.*\\SNMP\\.*(ValidCommunities|Parameters)') {
        $secretClass = 'SNMP_Community'; $severity = 'High'; $primitive = 'RegistrySecret_Readable'
        $reason = 'SNMP configuration readable by a non-admin; community strings are credentials.'
    } elseif ($path -match '^(?i)HKLM\\.*(VNC|WinVNC|TightVNC|ORL)') {
        $secretClass = 'VNC_Password'; $severity = 'High'; $primitive = 'RegistrySecret_Readable'
        $reason = 'VNC password value readable by a non-admin (weakly encoded, trivially decoded).'
    } else {
        return $null
    }
    return [PSCustomObject]@{
        Severity           = $severity
        Type               = "Read-Surface Disclosure ($secretClass)"
        ExploitPrimitive   = $primitive
        EscalationCategory = 'Credential_Capture'
        ResearchPromptId   = 'device_read'
        Path               = $path
        Processes          = [string]$Surface.RelatedProcesses
        Operations         = [string]$Surface.Operations
        OperationDirection = 'Read'
        DetailedReason     = "$reason Observed in the trace: $($Surface.Operations) by $($Surface.RelatedProcesses). ReadableFrom=$($Surface.ReadableFrom)."
        EffectivePrincipal = 'Token: Medium (standard user)'
        TraceFile          = [string]$Surface.TraceFile
        Timestamp          = [string]$Surface.Timestamp
        Operation          = [string]$Surface.Operation
        Result             = [string]$Surface.Result
        Detail             = [string]$Surface.Detail
        Integrity          = 'Medium'
        HighestIntegrity   = [string]$Surface.HighestIntegrity
        Impersonating      = ''
        ReadableFrom       = [string]$Surface.ReadableFrom
        ReadableByLowPriv  = [bool]$Surface.ReadableByLowPriv
        ReadableByMediumILAdmin = [bool]$Surface.ReadableByMediumILAdmin
        ReadableByHighILAdmin   = [bool]$Surface.ReadableByHighILAdmin
        ReadableByAppContainer  = [bool]$Surface.ReadableByAppContainer
        AclSource          = [string]$Surface.AclSource
        SecretClass        = $secretClass
        IsReadOnlySurface  = [bool]$Surface.IsReadOnlySurface
    }
}
# Build a key -> catalog-entry index (DeviceKey / InterfacePath / InstanceId).
function Get-DeviceCatalogIndex {
    param([string[]]$Paths)
    $index = @{}
    foreach ($cp in @($Paths)) {
        if ([string]::IsNullOrWhiteSpace($cp) -or -not (Test-Path $cp)) { continue }
        try {
            $parsed = Get-Content $cp -Raw | ConvertFrom-Json
            $entries = if ($parsed.PSObject.Properties.Name -contains 'ReadSurfaces') { @($parsed.ReadSurfaces) } elseif ($parsed -is [array]) { $parsed } else { @() }
            foreach ($e in $entries) {
                if ($null -eq $e) { continue }
                foreach ($k in @($e.DeviceKey, $e.InterfacePath, $e.InstanceId)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$k) -and -not $index.ContainsKey(([string]$k).ToUpperInvariant())) {
                        $index[([string]$k).ToUpperInvariant()] = $e
                    }
                }
            }
        } catch { Write-Warning "Failed to parse device catalog '$cp': $($_.Exception.Message)" }
    }
    return $index
}

# Classify one traced device-access observation. The TRACE is the lead source; the catalog only
# tells us whether the device is an input mirror (capability), it is never the finding itself.
function Get-DeviceAccessLead {
    param($Access, [hashtable]$CatalogIndex)
    $path = [string]$Access.Path
    if ([string]$Access.AnyRead -ne 'True') { return $null }
    $key = [string]$Access.DeviceKey
    $cat = $null
    if (-not [string]::IsNullOrWhiteSpace($key)) {
        $k = $key.ToUpperInvariant()
        if ($CatalogIndex.ContainsKey($k)) { $cat = $CatalogIndex[$k] }
    }
    $readSucceeded = ([string]$Access.Result -match '(?i)SUCCESS')
    $procs = [string]$Access.RelatedProcesses
    $nonPriv = [bool]$Access.NonPrivilegedRead

    if ($null -ne $cat) {
        $mirror = ($cat.MirrorSignature -eq $true)
        $systemTlc = ($cat.TlcClass -eq 'System')
        if ($systemTlc -and $readSucceeded) {
            return [PSCustomObject]@{
                Severity = 'Critical'; Type = 'System HID Collection Read Observed in Trace (exclusivity invariant broken)'
                ExploitPrimitive = 'Hid_InputCapture_SystemTLC'; EscalationCategory = 'Credential_Capture'; ResearchPromptId = 'device_read'
                Path = $path; Processes = $procs; Operations = [string]$Access.Operations
                DetailedReason = "Trace shows a process successfully reading OS-exclusive system HID collection (UsagePage=$($cat.UsagePage) Usage=$($cat.Usage)). This is the invariant-break case: raw keyboard/mouse reports are readable, including input destined for the secure desktop. Process(es): $procs."
                Integrity = [string]$Access.Integrity; HighestIntegrity = [string]$Access.HighestIntegrity
                ReadableFrom = 'LowPriv'; AclSource = 'trace-device-access'; TraceFile = [string]$Access.TraceFile; Timestamp = [string]$Access.Timestamp
                Operation = [string]$Access.Operation; Result = [string]$Access.Result; Detail = [string]$Access.Detail
                DeviceKey = $key; DeviceProduct = [string]$cat.Product
            }
        }
        if ($mirror) {
            $sev = if ($nonPriv) { 'High' } else { 'Low' }
            $why = if ($nonPriv) {
                "Trace shows a non-privileged process reading a HID collection that matches the key-state mirror heuristic (UsagePage=$($cat.UsagePage) Usage=$($cat.Usage), $(if ([string]::IsNullOrWhiteSpace([string]$cat.Product)) { 'vendor collection' } else { $cat.Product })). The trace proves read access, not the report contents: confirm (1) DATA CLASS - capture one report while typing a known string in a snapshotted VM; (2) SCOPE - whether the same collection receives reports from another session (reference behaviour: cross-session normal-desktop input is delivered, secure-desktop/UAC input is not - confirm per device); (3) BOUNDARY - whether the reader is lower-integrity than the input's intended consumer. Reader(s): $procs."
            } else {
                "Trace shows only privileged/SYSTEM readers of a key-state mirror collection. Expected for the vendor stack; listed for completeness. Reader(s): $procs."
            }
            return [PSCustomObject]@{
                Severity = $sev; Type = 'Key-State Mirror HID Collection Read in Trace'; ExploitPrimitive = 'Hid_InputCapture_SharedTLC'
                EscalationCategory = 'Credential_Capture'; ResearchPromptId = 'device_read'
                Path = $path; Processes = $procs; Operations = [string]$Access.Operations; DetailedReason = $why
                Integrity = [string]$Access.Integrity; HighestIntegrity = [string]$Access.HighestIntegrity
                ReadableFrom = [string]$cat.ReadableFrom; AclSource = 'trace-device-access'
                TraceFile = [string]$Access.TraceFile; Timestamp = [string]$Access.Timestamp
                Operation = [string]$Access.Operation; Result = [string]$Access.Result; Detail = [string]$Access.Detail
                DeviceKey = $key; DeviceProduct = [string]$cat.Product; MirrorSignature = $true
            }
        }
        return [PSCustomObject]@{
            Severity = 'Low'; Type = 'Non-Mirror Device Read in Trace'; ExploitPrimitive = 'Device_Read_Observed'
            EscalationCategory = 'Information_Disclosure'; ResearchPromptId = 'device_read'
            Path = $path; Processes = $procs; Operations = [string]$Access.Operations
            DetailedReason = "Trace shows a process reading a device object/collection that the catalog classifies as non-mirror (UsagePage=$($cat.UsagePage) TlcClass=$($cat.TlcClass)). Audit for device-state disclosure. Reader(s): $procs."
            Integrity = [string]$Access.Integrity; HighestIntegrity = [string]$Access.HighestIntegrity
            ReadableFrom = [string]$cat.ReadableFrom; AclSource = 'trace-device-access'
            TraceFile = [string]$Access.TraceFile; Timestamp = [string]$Access.Timestamp
            Operation = [string]$Access.Operation; Result = [string]$Access.Result; Detail = [string]$Access.Detail; DeviceKey = $key
        }
    }

    # No catalog entry: still surface the suspicious access, with lower specificity.
    return [PSCustomObject]@{
        Severity = 'Medium'; Type = 'Device Read Observed in Trace (unclassified device)'; ExploitPrimitive = 'Device_Read_Observed'
        EscalationCategory = 'Information_Disclosure'; ResearchPromptId = 'device_read'
        Path = $path; Processes = $procs; Operations = [string]$Access.Operations
        DetailedReason = "Trace shows a process reading device object '$path' that is not in the device catalog. If this is a HID collection, run Probe-HidSurface to classify it (system-exclusive vs shared/mirror). Reader(s): $procs."
        Integrity = [string]$Access.Integrity; HighestIntegrity = [string]$Access.HighestIntegrity
        ReadableFrom = 'Unknown'; AclSource = 'trace-device-access'
        TraceFile = [string]$Access.TraceFile; Timestamp = [string]$Access.Timestamp
        Operation = [string]$Access.Operation; Result = [string]$Access.Result; Detail = [string]$Access.Detail; DeviceKey = $key
    }
}
# Merge static read-surface DirectLeads (credential files, registry secrets, HID collections)
# if present. This is the read-side counterpart of the write-oriented feed: disclosure
# primitives that the trace never sees (a readable secret is not "consumed by a privileged
# process", and a device read surface exists whether or not the trace captured an open).
if ($null -eq $ReadSurfacePath -or $ReadSurfacePath.Count -eq 0) {
    $ReadSurfacePath = @()
    foreach ($autoName in @('read_surfaces_audit.json', 'device_read_surfaces.json', 'read_surfaces.json')) {
        $autoPath = Join-Path $feedDir $autoName
        if (Test-Path $autoPath) { $ReadSurfacePath += $autoPath }
    }
}
foreach ($rsp in @($ReadSurfacePath)) {
    if ([string]::IsNullOrWhiteSpace($rsp) -or -not (Test-Path $rsp)) { continue }
    if (-not $Silent) { Write-Host "[*] Loading Read-Surface Audit: $rsp" -ForegroundColor Cyan }
    try {
        $readAudit = Get-Content $rsp -Raw | ConvertFrom-Json
        $existingReadPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($hl in $hardcodedLeads) { [void]$existingReadPaths.Add([string]$hl.Path) }
        $addedRead = 0
        # Two shapes are accepted: { DirectLeads: [...] } (enrichers) and a bare surface array
        # (parser read_surfaces.json), which is classified here.
        $incomingReadLeads = @()
        if ($null -ne $readAudit -and $readAudit.PSObject.Properties.Name -contains 'DirectLeads') {
            $incomingReadLeads = @($readAudit.DirectLeads)
        } else {
            foreach ($surf in @($readAudit)) { $incomingReadLeads += Get-ReadSurfaceLeadFromPath -Surface $surf }
        }
        foreach ($dl in @($incomingReadLeads)) {
            if ($null -ne $dl -and -not $existingReadPaths.Contains([string]$dl.Path)) {
                [void]$existingReadPaths.Add([string]$dl.Path)
                $hardcodedLeads.Add($dl)
                $addedRead++
            }
        }
        if (-not $Silent) { Write-Host "    -> Merged $addedRead lead(s) from $(Split-Path $rsp -Leaf)" -ForegroundColor Gray }
    } catch {
        Write-Warning "Failed to parse ReadSurfacePath '$rsp': $($_.Exception.Message)"
    }
}

# Correlate device access observations (TRACE evidence) with the device catalog (static context).
# This is the trace-driven path: the lead exists because a process was seen touching the device,
# not because a host scan found something.
$deviceAccessPath = Join-Path $feedDir 'device_access.json'
if (Test-Path $deviceAccessPath) {
    try {
        $deviceAudit = Get-Content $deviceAccessPath -Raw | ConvertFrom-Json
        $deviceEvents = if ($deviceAudit -is [array]) { $deviceAudit } else { @($deviceAudit) }
        $catalogPaths = @($DeviceCatalogPath)
        if ($catalogPaths.Count -eq 0) {
            foreach ($catName in @('hid_device_catalog.json', 'device_read_surfaces.json')) {
                $catPath = Join-Path $feedDir $catName
                if (Test-Path $catPath) { $catalogPaths += $catPath }
            }
        }
        $catalogIndex = Get-DeviceCatalogIndex -Paths $catalogPaths
        $existingDevicePaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($hl in $hardcodedLeads) { [void]$existingDevicePaths.Add([string]$hl.Path) }
        $addedDevice = 0
        foreach ($devEvt in @($deviceEvents)) {
            $devLead = Get-DeviceAccessLead -Access $devEvt -CatalogIndex $catalogIndex
            if ($null -ne $devLead -and -not $existingDevicePaths.Contains([string]$devLead.Path)) {
                [void]$existingDevicePaths.Add([string]$devLead.Path)
                $hardcodedLeads.Add($devLead)
                $addedDevice++
            }
        }
        if (-not $Silent) { Write-Host "    -> Device access: $($deviceEvents.Count) observation(s) -> $addedDevice lead(s) (catalog entries: $($catalogIndex.Count))" -ForegroundColor Gray }
    } catch {
        Write-Warning "Failed to parse device_access.json: $($_.Exception.Message)"
    }
}

# Device-handle audit: point-in-time evidence of who has a device object open. Joins the
# catalog to decide whether the open device is a key-state mirror. This complements the trace
# feeds: it can see handles that no live trace source names (ROADMAP 5.1).
$dhaPath = $DeviceHandleAuditPath
if ([string]::IsNullOrWhiteSpace($dhaPath)) {
    $autoDha = Join-Path $feedDir 'device_handles.json'
    if (Test-Path $autoDha) { $dhaPath = $autoDha }
}
if (-not [string]::IsNullOrWhiteSpace($dhaPath) -and (Test-Path $dhaPath)) {
    try {
        $dha = Get-Content $dhaPath -Raw | ConvertFrom-Json
        $dhaHandles = @($dha.DeviceHandles)
        $dhaCatalog = @($DeviceCatalogPath)
        if ($dhaCatalog.Count -eq 0) {
            foreach ($cn in @('hid_device_catalog.json', 'device_read_surfaces.json')) {
                $cp = Join-Path $feedDir $cn
                if (Test-Path $cp) { $dhaCatalog += $cp }
            }
        }
        $dhaIndex = Get-DeviceCatalogIndex -Paths $dhaCatalog
        $dhaSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($hl in $hardcodedLeads) { [void]$dhaSeen.Add([string]$hl.Path) }
        $dhaAdded = 0
        foreach ($h in $dhaHandles) {
            if ($null -eq $h -or $h.ReadAccess -ne $true) { continue }
            $devKey = [string]$h.DeviceKey
            $cat = $null
            if (-not [string]::IsNullOrWhiteSpace($devKey) -and $dhaIndex.ContainsKey($devKey.ToUpperInvariant())) { $cat = $dhaIndex[$devKey.ToUpperInvariant()] }
            $mirror = ($null -ne $cat -and $cat.MirrorSignature -eq $true)
            $usagePage = if ($cat) { [string]$cat.UsagePage } else { '' }
            $usage = if ($cat) { [string]$cat.Usage } else { '' }
            $upInt = 0
            if ($usagePage -match '0x([0-9a-fA-F]+)') { $upInt = [Convert]::ToInt32($matches[1], 16) } elseif ($usagePage -match '^\d+$') { $upInt = [int]$usagePage }
            $usageInt = 0
            if ($usage -match '0x([0-9a-fA-F]+)') { $usageInt = [Convert]::ToInt32($matches[1], 16) } elseif ($usage -match '^\d+$') { $usageInt = [int]$usage }
            $usagePageText = if ($usagePage -match '0x[0-9a-fA-F]+') { $usagePage } elseif ($upInt -gt 0) { ('0x{0:X4}' -f $upInt) } else { $usagePage }
            $usageText = if ($usage -match '0x[0-9a-fA-F]+') { $usage } elseif ($usageInt -gt 0) { ('0x{0:X4}' -f $usageInt) } else { $usage }
            $inputClass = if ($upInt -eq 1 -and $usageInt -eq 6) { 'Keyboard' }
                          elseif ($upInt -eq 1 -and $usageInt -eq 2) { 'Mouse' }
                          elseif ($upInt -eq 0x0C -and $usageInt -eq 1) { 'Consumer-control' }
                          elseif ($upInt -ge 0xFF00) { if ($mirror) { 'Vendor-defined (key-state mirror heuristic)' } else { 'Vendor-defined' } }
                          elseif ($upInt -eq 0) { 'Unknown' }
                          else { "UsagePage 0x$($upInt.ToString('X2'))" }
            $holderSess = if ($null -ne $h.SessionId) { [int]$h.SessionId } else { -1 }
            $consoleSess = if ($null -ne $dha.ConsoleSessionId) { [int]$dha.ConsoleSessionId } else { -1 }
            $holderUser = if ($h.SessionUser) { [string]$h.SessionUser } else { '' }
            $consoleUser = ''
            if ($dha.Sessions) {
                $cs = @($dha.Sessions) | Where-Object { [int]$_.Id -eq $consoleSess } | Select-Object -First 1
                if ($cs) { $consoleUser = [string]$cs.User }
            }
            $crossUser = ($holderUser -ne '' -and $consoleUser -ne '' -and $holderUser -ne $consoleUser)
            $crossSession = ($holderSess -ge 0 -and $consoleSess -ge 0 -and $holderSess -ne $consoleSess)
            $sessionScope = if ($holderSess -lt 0 -or $consoleSess -lt 0) { 'Session scope unknown' }
                            elseif ($crossSession) { "Cross-session: holder in session $holderSess$(if ($holderUser) { " ($holderUser)" }), console session $consoleSess$(if ($consoleUser) { " ($consoleUser)" })" + $(if ($crossUser) { ' - DIFFERENT USER' } else { '' }) }
                            else { "Same session as console (session $holderSess$(if ($holderUser) { ", $holderUser" }))" }
            $ownerPriv = ([string]$h.Integrity -in @('High', 'System', 'Protected Process'))
            $readableFrom = if ($cat) {
                if ($cat.CanRead -eq $true) { 'Device DACL allows read (open probe succeeded)' }
                elseif ($cat.ReadOpenError) { "Read open failed at probe (error $($cat.ReadOpenError))" }
                else { 'Unknown' }
            } else { 'Unknown' }
            # Exposure first: a cross-session reader of an input mirror is the strong case; a
            # same-session non-privileged holder is the common vendor case; privileged holders of
            # a mirror are low signal on their own.
            $sev = if ($mirror -and $crossSession) { 'High' }
                   elseif ($mirror -and -not $ownerPriv) { 'Medium' }
                   else { 'Low' }
            $prim = if ($mirror) { 'Hid_Device_Handle_Read' } else { 'Device_Handle_Read' }
            $why = if ($mirror) {
                "Process '$($h.ProcessName)' (PID $($h.ProcessId), $($h.Integrity), session $holderSess) holds a READ handle to HID collection $devKey at audit time (usage page $usagePageText, usage $usageText, class: $inputClass; $readableFrom; $sessionScope). " +
                "This is a disclosure surface, not a malware verdict. Confirm what the device actually carries and which boundary that crosses: (1) DATA CLASS - map usage page/usage and, in a snapshotted VM, capture one report while typing a known string to prove the collection carries human input or state; (2) SCOPE - determine whether report delivery is confined to the holder session/desktop or whether a process in another session receives the same reports; compare holder session $holderSess with console session $consoleSess (measured reference behaviour: vendor collections mirror normal-desktop input across sessions and integrity levels, but not secure-desktop/UAC input - confirm per device); (3) BOUNDARY - compare the holder integrity with the integrity of the input's intended consumer; if a lower-integrity or different-session principal can read input produced for a higher-integrity or console session, treat it as an information-disclosure primitive and quantify which secrets cross that boundary. Whether the current holder is the device vendor is a mitigation question, not the severity verdict."
            } else {
                "Process '$($h.ProcessName)' (PID $($h.ProcessId), $($h.Integrity), session $holderSess) holds a read handle to device $($h.ObjectName) (usage page $usagePageText, usage $usageText, class: $inputClass; $sessionScope). Not a catalogued key-state mirror - map the usage page/usage to the data class, then test whether reports reach a different session or a higher-integrity consumer before rating."
            }
        if ($mirror -and $cat -and $cat.CanRead -eq $true) {
            $why += " The device DACL permits a Low/Medium-IL open (open probe succeeded), so the holder's integrity does not gate reads: a sandboxed Low-IL process or any same-session Medium process can open the same collection and read its reports."
        }
            $disp = if ([string]::IsNullOrWhiteSpace($devKey)) { [string]$h.ObjectName } else { "DeviceKey://$devKey" }
            # One lead per (device, holder): several processes can hold the same collection.
            $dhaKey = "$disp|$($h.ProcessId)"
            if ($dhaSeen.Contains($dhaKey)) { continue }
            [void]$dhaSeen.Add($dhaKey)
            $hardcodedLeads.Add([PSCustomObject]@{
                Severity = $sev; Type = if ($mirror) { 'Read Handle to HID Collection (Disclosure Surface)' } else { 'Read Handle to Device Object' }
                ExploitPrimitive = $prim
                EscalationCategory = if ($mirror) { 'Credential_Capture' } else { 'Information_Disclosure' }
                ResearchPromptId = 'device_read'
                Path = $disp
                Processes = "$($h.ProcessName) (PID $($h.ProcessId))"
                Operations = 'Handle audit (NtQuerySystemInformation + DuplicateHandle)'
                OperationDirection = 'Read'
                DetailedReason = $why
                EffectivePrincipal = "Token: $($h.Integrity)"
                TraceFile = 'device_handles.json'
                Timestamp = [string]$dha.GeneratedAt
                Operation = 'DeviceHandleAudit'; Result = 'SUCCESS'; Detail = "GrantedAccess=$($h.GrantedAccess) Object=$($h.ObjectName)"
                Integrity = [string]$h.Integrity; HighestIntegrity = [string]$h.Integrity
                Impersonating = ''
                ReadableFrom = $readableFrom
                ReadableByLowPriv = if ($readableFrom -match 'allows read') { $true } else { $null }; ReadableByMediumILAdmin = $null; ReadableByHighILAdmin = $null; ReadableByAppContainer = $null
                AclSource = 'handle-audit'
                DeviceKey = $devKey
                DeviceUsagePage = $usagePageText
                DeviceUsage = $usageText
                InputClass = $inputClass
                MirrorSignature = $mirror
                SessionScope = $sessionScope
                HolderSessionId = $holderSess
                ConsoleSessionId = $consoleSess
                HolderSessionUser = $holderUser
                ConsoleSessionUser = $consoleUser
                CrossUser = $crossUser
                Provenance = if ($dha.Elevated) { 'handle-audit-elevated' } else { 'handle-audit-standard-user' }
            })
            $dhaAdded++
        }
        if (-not $Silent) { Write-Host "    -> Device handle audit: $($dhaHandles.Count) handle(s) -> $dhaAdded lead(s) (elevated: $($dha.Elevated))" -ForegroundColor Gray }
    } catch {
        Write-Warning "Failed to parse DeviceHandleAuditPath: $($_.Exception.Message)"
    }
}
# ═══════════════════════════════════════════════════════════════════════════════
# OUTPUT
# ═══════════════════════════════════════════════════════════════════════════════

$severityOrder = @{ "Critical" = 1; "High" = 2; "Medium" = 3; "Low" = 4; "Unknown" = 5 }
$rawSortedLeads = @($hardcodedLeads | Sort-Object { $severityOrder[$_.Severity] })

# Sibling-burst deduplication (rev 3.4.1): collapse repetitive sibling probes
# (e.g., 25 locale satellite DLL probes or 15 profile XMLs in the same directory
# by the same process with the same primitive) while preserving the top 2
# representatives and annotating the collapsed count.
$burstBuckets = @{}
$dedupedLeads = New-Object System.Collections.Generic.List[PSCustomObject]
$collapsedBurstTotal = 0

foreach ($lead in $rawSortedLeads) {
    if ($lead.WritableFrom -eq "HighILAdmin") {
        $parentDir = "HighILAdmin-surface"
        $bKey = "$($lead.ExploitPrimitive)|HighILAdmin"
    } else {
        $normPath = $lead.Path -replace '(?i)\\[a-z]{2}-[a-z]{2}(-[a-z]{2,4})?\\', '\_locale_\'
        if ($normPath -match '^(?i)([a-z]:\\Users\\[^\\]+\\AppData\\Local\\Temp\\[^\\]+)\\') {
            $parentDir = $matches[1]
        } elseif ($normPath -match '^(?i)([a-z]:\\ProgramData\\Microsoft\\Windows\\WER\\Report(Archive|Queue))\\') {
            $parentDir = $matches[1]
        } elseif ($normPath -match '^(?i)((?:HKCU|HKEY_CURRENT_USER|HKU\\[^\\]+)\\Software\\Classes\\(?:CLSID|Wow6432Node\\CLSID|Interface))\\\{[0-9a-fA-F-]+\}') {
            $parentDir = $matches[1]
        } else {
            $ls = $normPath.LastIndexOf('\')
            $parentDir = if ($ls -gt 0) { $normPath.Substring(0, $ls) } else { $normPath }
        }
        $bKey = "$($lead.ExploitPrimitive)|$($lead.Processes)|$($lead.OperationDirection)|$parentDir"
    }
    if (-not $burstBuckets.ContainsKey($bKey)) {
        $burstBuckets[$bKey] = @{
            Count   = 1
            Primary = $lead
            Parent  = $parentDir
        }
        $dedupedLeads.Add($lead)
    } else {
        $bucket = $burstBuckets[$bKey]
        $bucket.Count++
        if ($bucket.Count -le 2) {
            $dedupedLeads.Add($lead)
        } else {
            $collapsedBurstTotal++
        }
    }
}

foreach ($bkv in $burstBuckets.GetEnumerator()) {
    $b = $bkv.Value
    if ($b.Count -gt 2) {
        $extra = $b.Count - 2
        $b.Primary.DetailedReason += " [+$extra sibling path(s) in '$($b.Parent)' collapsed]"
    }
}

# ═══════════════════════════════════════════════════════════════════════════════
# MULTI-TAG NORMALISATION + UAC SEVERITY CEILING
# ═══════════════════════════════════════════════════════════════════════════════

# Leads produced by the enrichers (system_permissions_audit DirectLeads,
# read-surface / device audits) carry a single EscalationCategory. Promote it to
# the ordered array shape so every downstream consumer sees one schema.
foreach ($lead in $dedupedLeads) {
    $cats = @($lead.EscalationCategories | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($cats.Count -eq 0) {
        $single = [string]$lead.EscalationCategory
        if (-not [string]::IsNullOrWhiteSpace($single)) { $cats = @($single) }
    }
    if ($cats.Count -eq 0) { continue }

    Add-Member -InputObject $lead -NotePropertyName 'EscalationCategories' -NotePropertyValue @($cats) -Force
    Add-Member -InputObject $lead -NotePropertyName 'EscalationCategory'   -NotePropertyValue ([string]$cats[0]) -Force

    $prim = [string]$lead.ExploitPrimitive
    $ids  = @($cats | ForEach-Object { Get-ResearchPromptIdForCategory -category ([string]$_) -primitive $prim } | Select-Object -Unique)
    Add-Member -InputObject $lead -NotePropertyName 'ResearchPromptIds' -NotePropertyValue @($ids) -Force
    if ([string]::IsNullOrWhiteSpace([string]$lead.ResearchPromptId) -and $ids.Count -gt 0) {
        Add-Member -InputObject $lead -NotePropertyName 'ResearchPromptId' -NotePropertyValue ([string]$ids[0]) -Force
    }
}

# Severity ceiling for admin-start (UAC) surfaces. A lead whose boundary set is
# UAC_Bypass (possibly alongside Admin_To_System — the same DACL seen from high
# IL) starts from a medium-IL local admin. The attacker already holds an admin
# account, so this is not "NO SPECIAL PRIVILEGES REQUIRED" and is capped at
# Medium. A lead that also crosses a lower-privilege boundary (LPE / Sandbox /
# RCE) is not capped. The cap is applied to every lead source, after rules have
# set their own severity, so no individual rule can bypass it.
$uacCapApplied = 0
foreach ($lead in $dedupedLeads) {
    $cats = @($lead.EscalationCategories)
    if (-not ($cats -contains 'UAC_Bypass')) { continue }
    if (($cats -contains 'LPE') -or ($cats -contains 'Sandbox_Escape') -or ($cats -contains 'RCE_Lateral')) { continue }

    $cur = [string]$lead.Severity
    if ($severityOrder[$cur] -le $severityOrder['High']) {
        $lead.Severity = 'Medium'
        $lead.DetailedReason = [string]$lead.DetailedReason + " [Severity capped: $cur -> Medium — UAC-only escalation boundary (starts from a medium-IL local admin); no lower-privilege LPE/Sandbox boundary crossed]"
        Add-Member -InputObject $lead -NotePropertyName 'SeverityCappedFrom' -NotePropertyValue $cur -Force
        Add-Member -InputObject $lead -NotePropertyName 'SeverityCapReason' -NotePropertyValue 'UAC_Bypass_only' -Force
        $uacCapApplied++
    }
}

$sortedLeads = @($dedupedLeads)
$cognitiveArr = @($cognitiveQueue)

if ($sortedLeads.Count -eq 0) {
    "[]" | Out-File $hardcodedJsonPath -Encoding UTF8
} else {
    ConvertTo-Json -InputObject $sortedLeads -Depth 4 | Out-File $hardcodedJsonPath -Encoding UTF8
}

if ($cognitiveArr.Count -eq 0) {
    "[]" | Out-File $cognitiveJsonPath -Encoding UTF8
} else {
    ConvertTo-Json -InputObject $cognitiveArr -Depth 4 | Out-File $cognitiveJsonPath -Encoding UTF8
}

$primitiveStats = $sortedLeads | Group-Object ExploitPrimitive | Sort-Object Count -Descending
$categoryStats  = $sortedLeads | Group-Object EscalationCategory | Sort-Object Count -Descending
$writableFromStats = $sortedLeads | Group-Object WritableFrom | Sort-Object Count -Descending

Write-Host ""
Write-Host "[+] Heuristic Analysis Complete." -ForegroundColor Green
Write-Host "    -> High Confidence Leads: $($sortedLeads.Count) (collapsed $collapsedBurstTotal sibling-burst duplicates)" -ForegroundColor Green
Write-Host "    -> Pushed to Cognitive Queue: $($cognitiveQueue.Count)" -ForegroundColor Yellow
Write-Host ""
Write-Host "    False-Positive Filters Applied:" -ForegroundColor Cyan
Write-Host "       Paging-I/O / kernel attribution dropped: $dropPagingIO" -ForegroundColor Gray
Write-Host "       Open Reparse Point always-set demoted:    $dropOpenReparse" -ForegroundColor Gray
Write-Host "       REG_OPTION_OPEN_LINK always-set demoted:  $dropOpenLink"   -ForegroundColor Gray
Write-Host "       User-only-consumer (LPE prompt section 9) dropped: $dropUserOnly" -ForegroundColor Gray
Write-Host "       Benign-readers-only demoted:              $dropBenignReaderOnly" -ForegroundColor Gray
Write-Host ""
Write-Host "    Escalation Category Breakdown:" -ForegroundColor Cyan
foreach ($stat in $categoryStats) {
    Write-Host "       $($stat.Name): $($stat.Count)" -ForegroundColor White
}
$multiTagCount = @($sortedLeads | Where-Object { @($_.EscalationCategories).Count -gt 1 }).Count
Write-Host "       (multi-tag leads: $multiTagCount; UAC-only severities capped at Medium: $uacCapApplied)" -ForegroundColor Gray
Write-Host ""
Write-Host "    Writable-From Perspective Breakdown:" -ForegroundColor Cyan
foreach ($stat in $writableFromStats) {
    Write-Host "       $($stat.Name): $($stat.Count)" -ForegroundColor White
}
Write-Host ""
Write-Host "    Exploit Primitive Breakdown:" -ForegroundColor Cyan
foreach ($stat in $primitiveStats) {
    Write-Host "       $($stat.Name): $($stat.Count)" -ForegroundColor White
}
Write-Host ""
Write-Host "[!] INSTRUCTION: Agent should now ingest '$cognitiveJsonPath' and formulate the final Execution_Leads_Report.md." -ForegroundColor Magenta
