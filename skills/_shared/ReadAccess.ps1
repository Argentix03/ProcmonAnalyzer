#requires -Version 5.1
<#
    Shared read-access evaluation (perspective-aware) for the read-surface skills.

    Extracted so the trace parser, the static enricher and the HID prober all classify READ
    rights identically. SID-based only (never account names, which are locale-dependent).

    Exposes:
      Get-ReadPerspectives          - SDDL -> ReadableBy* across LowPriv / AppContainer / admin
      Get-FileReadPerspectives      - path  -> same, via the file DACL
      Get-RegistryReadPerspectives  - key   -> same, via the key DACL

    Read masks: callers pass the right mask (0x1 for FILE_READ_DATA or KEY_QUERY_VALUE;
    SECTION_MAP_READ (0x4) for sections; PROCESS_VM_READ (0x10) for processes).
#>
# -------------------------------------------------------------------------------
#  Read-right evaluation (perspective-aware, mirrors the parser's SID model)
# -------------------------------------------------------------------------------

# Well-known SIDs. Only SIDs are used - account NAMES are locale-dependent.
$script:LowPrivSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-2-1')
$script:AppContainerSids = @('S-1-15-2-1', 'S-1-15-2-2', 'S-1-15-2-3')
$script:AdminSids = @('S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')

$script:CurrentUserSid = $null
$script:IsAdminLatent = $false
try {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $script:CurrentUserSid = $id.User.Value
    $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
    $adminSidObj = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $script:IsAdminLatent = $principal.IsInRole($adminSidObj)
} catch {}

# A non-admin user's own SID is a low-priv principal; an admin's is not (filtered token
# still carries it deny-only, so it must not be credited here).
if (-not $script:IsAdminLatent -and $script:CurrentUserSid) {
    $script:LowPrivSids += $script:CurrentUserSid
}

function Test-MaskGrantsRead {
    param([int]$AceMask, [int]$RequiredMask)
    if (($AceMask -band 0x10000000) -ne 0) { return $true }              # GENERIC_ALL
    if (($AceMask -band $RequiredMask) -eq $RequiredMask) { return $true }
    if (($AceMask -band 0x80000000) -ne 0) { return $true }              # GENERIC_READ
    return $false
}

<#
    Evaluate an SDDL for READ access across the project's perspectives.
    RequiredMask: 0x1 (FILE_READ_DATA) for files; 0x1 (KEY_QUERY_VALUE) for registry keys.
    Returns booleans plus ReadableFrom (lowest perspective).
#>
function Get-ReadPerspectives {
    param(
        [Parameter(Mandatory = $true)][string]$Sddl,
        [Parameter(Mandatory = $false)][int]$RequiredMask = 0x1
    )
    $res = [ordered]@{
        ReadableByLowPriv       = $false
        ReadableByMediumILAdmin = $false
        ReadableByHighILAdmin   = $false
        ReadableByAppContainer  = $false
        ReadableFrom            = 'None'
        AclSource               = 'dacl-read'
    }
    if ([string]::IsNullOrWhiteSpace($Sddl)) { $res.AclSource = 'dacl-read-null'; return [PSCustomObject]$res }

    $allowLow = $false; $denyLow = $false
    $allowMed = $false; $denyMed = $false
    $allowHigh = $false; $denyHigh = $false
    $allowAc = $false;  $denyAc = $false
    $sawAce = $false

    try {
        $rsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($Sddl)
        $dacl = $rsd.DiscretionaryAcl
        if ($null -eq $dacl) {
            # NULL DACL = everyone full control (classic misconfiguration).
            $res.ReadableByLowPriv = $true; $res.ReadableByMediumILAdmin = $true
            $res.ReadableByHighILAdmin = $true; $res.ReadableByAppContainer = $true
            $res.ReadableFrom = 'LowPriv'; $res.AclSource = 'dacl-null'
            return [PSCustomObject]$res
        }
        foreach ($ace in $dacl) {
            if (-not ($ace -is [System.Security.AccessControl.KnownAce])) { continue }
            $sidVal = $ace.SecurityIdentifier.Value
            $maskVal = [int]$ace.AccessMask
            $isDeny = ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessDenied)
            $isAllow = ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessAllowed)
            if (-not ($isDeny -or $isAllow)) { continue }
            if (-not (Test-MaskGrantsRead -AceMask $maskVal -RequiredMask $RequiredMask)) { continue }
            $sawAce = $true

            if ($script:LowPrivSids -contains $sidVal) { if ($isDeny) { $denyLow = $true } else { $allowLow = $true } }
            if ($script:AppContainerSids -contains $sidVal -or $sidVal.StartsWith('S-1-15-3-')) { if ($isDeny) { $denyAc = $true } else { $allowAc = $true } }
            if ($script:AdminSids -contains $sidVal) { if ($isDeny) { $denyMed = $true; $denyHigh = $true } else { $allowMed = $true; $allowHigh = $true } }
            if ($sidVal -eq 'S-1-5-18' -or $sidVal -eq 'S-1-5-19' -or $sidVal -eq 'S-1-5-20') { if ($isDeny) { $denyHigh = $true } }
        }
    } catch {
        $res.AclSource = 'dacl-read-parse-error'
        return [PSCustomObject]$res
    }

    # Admins can always read anything they own/control in practice; treat high-IL admin as readable
    # only when an ACE actually grants it, to avoid inflating "readable by admin" (not a finding anyway).
    $res.ReadableByLowPriv       = ($allowLow -and -not $denyLow)
    $res.ReadableByMediumILAdmin = ($allowMed -and -not $denyMed)
    $res.ReadableByHighILAdmin   = ($allowHigh -and -not $denyHigh) -or ($sawAce -and $false)
    $res.ReadableByAppContainer  = ($allowAc -and -not $denyAc)

    if ($res.ReadableByLowPriv) { $res.ReadableFrom = 'LowPriv' }
    elseif ($res.ReadableByAppContainer) { $res.ReadableFrom = 'AppContainer' }
    elseif ($res.ReadableByMediumILAdmin) { $res.ReadableFrom = 'MediumILAdmin' }
    elseif ($res.ReadableByHighILAdmin) { $res.ReadableFrom = 'HighILAdmin' }
    return [PSCustomObject]$res
}

function Get-FileReadPerspectives {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    } catch { return $null }
    $p = Get-ReadPerspectives -Sddl $acl.Sddl -RequiredMask 0x1
    if ($null -eq $p) { return $null }
    $p | Add-Member -NotePropertyName OwnerSid -NotePropertyValue $acl.Owner -Force
    return $p
}

function Get-RegistryReadPerspectives {
    param([Parameter(Mandatory = $true)][string]$KeyPath)
    $hiveMap = @{ 'HKLM' = 'LocalMachine'; 'HKCU' = 'CurrentUser'; 'HKCR' = 'ClassesRoot'; 'HKU' = 'Users'; 'HKCC' = 'CurrentConfig' }
    $parts = $KeyPath -split '\\', 2
    if ($parts.Count -lt 2) { return $null }
    $hiveName = $hiveMap[$parts[0].ToUpperInvariant()]
    if (-not $hiveName) { return $null }
    try {
        $base = [Microsoft.Win32.Registry]::$hiveName
        $key = $base.OpenSubKey($parts[1], [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree, [System.Security.AccessControl.RegistryRights]::ReadPermissions)
        if ($null -eq $key) { return $null }
        try { $sec = $key.GetAccessControl() } finally { $key.Close() }
    } catch { return $null }
    return (Get-ReadPerspectives -Sddl $sec.Sddl -RequiredMask 0x1)
}
