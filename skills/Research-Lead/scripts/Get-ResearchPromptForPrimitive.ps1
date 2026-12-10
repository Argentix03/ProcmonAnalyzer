#requires -Version 5.1
<#
.SYNOPSIS
    Returns the research-prompt filename that best matches an ExploitPrimitive
    from Analyze-ExecutionLeads. Mirrors the catalog in ui/server.js.

.DESCRIPTION
    Single source of truth for the primitive -> prompt mapping used by the
    Research-Lead skill. Falls back to LPE_Research_Prompt.md when a primitive
    has no explicit owner. The catalog itself is exposed as $ResearchPromptCatalog
    so callers can also enumerate available prompts.

.PARAMETER Primitive
    The ExploitPrimitive string from a high_confidence_leads.json entry
    (e.g. "Env_Hijack_HKCU", "Oplock_ArbitraryWrite", "AeDebug").

.PARAMETER ProjectRoot
    Optional. If supplied, the function returns the absolute path; otherwise it
    returns just the file name relative to the project root.

.PARAMETER List
    Switch. Returns the full prompt catalog instead of resolving a primitive.

.EXAMPLE
    Get-ResearchPromptForPrimitive -Primitive "Env_Hijack_HKCU"
    # -> "UAC_Bypass_Research_Prompt.md"

.EXAMPLE
    Get-ResearchPromptForPrimitive -List | Format-Table

.NOTES
    Keep this catalog in sync with:
      - ui/server.js (RESEARCH_PROMPTS array)
      - skills/Research-Lead/SKILL.md (section 5 table)
      - skills/Analyze-ExecutionLeads/SKILL.md (Exploitation Primitive Taxonomy)
#>

$ResearchPromptCatalog = @(
    [PSCustomObject]@{
        Id = 'lpe'
        Title = 'LPE (Local Privilege Escalation)'
        File = 'LPE_Research_Prompt.md'
        Categories = @('LPE')
        Primitives = @(
            'SMB_Coercion','Oplock_ArbitraryWrite','Pipe_Plant_Redirect','Pipe_Hijack',
            'Pipe_Instance_Squat','Pipe_Client_IPC_Sink',
            'Registry_Coercion','Registry_BufferOverflow_TOCTOU','Registry_Data_Path_Reference',
            'Binary_Plant_HighPriv','Binary_Plant_UserSpace','File_DeleteChild_Recreate',
            'SxS_DotLocal','Dependency_Hijack','Config_Poison','AppExecAlias_Plant',
            'PowerShell_Profile','Electron_AsarTamper','ACL_WriteDac_WriteOwner',
            'Arbitrary_DACL_Overwrite','Arbitrary_Delete_ConfigMsi_LPE','Arbitrary_Move_FileRename',
            'Parent_Directory_Reparse_Bypass','BackupSemantics_DACL_Bypass','Signature_TOCTOU_Bypass',
            'CheckThenUse_Reparse_TOCTOU','COM_HKLM_Hijack','RPC_Unauthenticated_PathSink',
            'DCOM_Privileged_Activation','WMI_LocalSystemHost_Sink','Service_OnDemand_Trigger_Chain',
            'ScheduledTask_OnDemand_Run','Leaked_Privileged_Handle','SharedSection_MemoryTamper'
        )
    },
    [PSCustomObject]@{
        Id = 'sandbox_escape'
        Title = 'Sandbox Escape (AppContainer / LPAC / Low-IL)'
        File = 'SandboxEscape_Research_Prompt.md'
        Categories = @('Sandbox_Escape')
        Primitives = @('AppContainer_Sandbox_Escape')
    },
    [PSCustomObject]@{
        Id = 'uac'
        Title = 'UAC Bypass'
        File = 'UAC_Bypass_Research_Prompt.md'
        Categories = @('UAC_Bypass')
        Primitives = @('COM_Hijack_HKCU','Env_Hijack_HKCU','UIPI_HighIL_MessageSink')
    },
    [PSCustomObject]@{
        Id = 'rce_lateral'
        Title = 'RCE / Lateral Movement'
        File = 'RCE_LateralMovement_Research_Prompt.md'
        Categories = @('RCE_Lateral')
        Primitives = @('URL_NTLM_Coerce','Theme_NTLM_Coerce','DesktopIni_Coerce','WebShell_Plant','LNK_Hijack','Cert_Plant')
    },
    [PSCustomObject]@{
        Id = 'proxy'
        Title = 'Proxy Execution / LOLBins'
        File = 'ProxyExecution_LOLBin_Research_Prompt.md'
        Categories = @('Proxy_Execution')
        Primitives = @('LOLBin_Proxy','AutoRun_Persistence')
    },
    [PSCustomObject]@{
        Id = 'admin_kernel'
        Title = 'Admin -> SYSTEM / Kernel'
        File = 'AdminToSystemKernel_Research_Prompt.md'
        Categories = @('Admin_To_System')
        Primitives = @('Service_BinaryPath','IFEO_Debugger','AeDebug','ScheduledTask_Plant','Kernel_Device_IOCTL_Surface')
    },
    [PSCustomObject]@{
        Id = 'device_read'
        Title = 'Read-Side Disclosure (Input Capture / Credentials / Device Reads)'
        File = 'DeviceRead_Research_Prompt.md'
        Categories = @('Credential_Capture','Information_Disclosure','Persistence')
        Primitives = @(
            'CredentialFile_Readable','RegistrySecret_Readable',
            'Hid_InputCapture_SharedTLC','Hid_InputCapture_SystemTLC',
            'Hid_DeviceStateLeak','Hid_CommandChannel_Write',
            'ConDrv_InputInjection','ConDrv_ConsoleRead',
            'ProcessMemory_Read_CrossIL','Section_Read_CrossIL',
            'DeviceDirectOpen_Bypass','Pipe_Client_Read'
        )
    }
)

function Get-ResearchPromptForPrimitive {
    [CmdletBinding(DefaultParameterSetName = 'ByPrimitive')]
    param(
        [Parameter(ParameterSetName = 'ByPrimitive', Mandatory = $true, Position = 0)]
        [string]$Primitive,

        [Parameter(ParameterSetName = 'ByPrimitive')]
        [string]$ProjectRoot,

        [Parameter(ParameterSetName = 'List', Mandatory = $true)]
        [switch]$List
    )

    if ($PSCmdlet.ParameterSetName -eq 'List') {
        return $ResearchPromptCatalog
    }

    $target = $Primitive.Trim()
    $match  = $ResearchPromptCatalog | Where-Object { $_.Primitives -contains $target } | Select-Object -First 1

    if (-not $match) {
        # Universal default: LPE prompt
        $match = $ResearchPromptCatalog | Where-Object { $_.Id -eq 'lpe' }
    }

    if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
        return $match.File
    }
    return Join-Path $ProjectRoot $match.File
}

function Get-ResearchPromptForCategory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Category,

        [string]$ProjectRoot
    )

    $target = $Category.Trim()
    $match  = $ResearchPromptCatalog | Where-Object { @($_.Categories) -contains $target } | Select-Object -First 1

    if (-not $match) {
        # Universal default: LPE prompt
        $match = $ResearchPromptCatalog | Where-Object { $_.Id -eq 'lpe' }
    }

    if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
        return $match.File
    }
    return Join-Path $ProjectRoot $match.File
}

# Resolve the prompt for a full lead record. The PRIMARY escalation tag wins:
# the automatic research pipeline deliberately ignores the lower-severity tags
# (an LPE lead that is also a UAC bypass is researched as LPE), while the UI
# still offers every tag as a manual choice. Falls back to the primitive map
# for older JSON that only carries ExploitPrimitive.
function Get-ResearchPromptForLead {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        $Lead,

        [string]$ProjectRoot
    )

    $primary = $null
    if ($null -ne $Lead.PSObject.Properties['EscalationCategories']) {
        $primary = @($Lead.EscalationCategories | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }) | Select-Object -First 1
    }
    if ([string]::IsNullOrWhiteSpace([string]$primary) -and $null -ne $Lead.PSObject.Properties['EscalationCategory']) {
        $primary = [string]$Lead.EscalationCategory
    }

    if (-not [string]::IsNullOrWhiteSpace([string]$primary)) {
        return (Get-ResearchPromptForCategory -Category ([string]$primary) -ProjectRoot $ProjectRoot)
    }
    return (Get-ResearchPromptForPrimitive -Primitive ([string]$Lead.ExploitPrimitive) -ProjectRoot $ProjectRoot)
}

# When dot-sourced (.) this exposes the function and catalog. When run directly,
# expect a primitive on the command line and emit the resolved file name.
if ($MyInvocation.InvocationName -ne '.' -and $args.Count -gt 0) {
    Get-ResearchPromptForPrimitive -Primitive $args[0]
}
