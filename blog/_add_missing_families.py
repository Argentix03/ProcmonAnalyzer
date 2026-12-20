import io, re

base = r'D:\Projects\ProcmonAnalyzer\blog'
p = base + r'\traceanalyzresearch.md'
t = io.open(p, 'r', encoding='utf-8', newline='').read()

def must_replace(s, old, new, name):
    if old not in s:
        raise SystemExit('MISSING [' + name + ']: ' + old[:70])
    return s.replace(old, new, 1)

# ---- counts ----
t = t.replace('**60+ exploitation primitives**', '**80+ exploitation primitives**')
t = t.replace('### 4. Analyze - 60+ primitives, one severity model', '### 4. Analyze - 80+ primitives, one severity model')
t = t.replace('| 60+        |', '| 80+        |')

# ---- intro details block insertions ----
ds = t.find('<details>')
de = t.find('</details>')
if ds < 0 or de < 0:
    raise SystemExit('details block missing')
block = t[ds:de]

def insert_after(block, anchor, addition):
    i = block.find(anchor)
    if i < 0:
        raise SystemExit('anchor missing: ' + anchor[:60])
    j = block.find('\n', i)
    return block[:j+1] + addition + block[j+1:]

block = insert_after(block,
    '- `COM_Hijack_HKCU` - a high-IL process resolves COM through HKCU (or a merged HKCR view backed by HKCU), letting a lower-IL user shadow the registration.',
    '  - `Env_Hijack_HKCU` - a user-writable HKCU environment value (`windir`/`SystemRoot`/`Path`/`PSModulePath`) is consumed by an auto-elevating high-IL process (SilentCleanup-style) -> UAC bypass.\n')

block = insert_after(block,
    '- `Pipe_Client_IPC_Sink` - a high-IL server accepts a path, command, or ID over a pipe and acts on it without validating the peer\'s token or integrity.',
    '  - `Pipe_Client_Read` - a high-IL process reads from a named pipe whose server a lower-IL principal controls, so attacker-chosen bytes are consumed at high IL.\n')

block = insert_after(block,
    '- `Device_Handle_Read` - a lower-IL process can open a device handle (weak DACL) that exposes privileged state or input.',
    '  - `Hid_Device_Handle_Read` - a process holds a read handle to a catalogued key-state mirror at audit time (`device_handles.json`); High when the holder is non-privileged.\n'
    '  - `Device_Read_Observed` - a lower-IL process opened a device and read from it in the trace (`device_access.json`), without a privileged consumer.\n')

block = insert_after(block,
    '- `Section_Read_CrossIL` - a shared section (file mapping or section object) is mappable read across integrity levels.',
    '  - `SharedSection_MemoryTamper` - a named section under `\\BaseNamedObjects\\` (or `\\Sessions\\<n>\\BaseNamedObjects\\`) is writable by a lower-IL principal and consumed by a higher-IL process.\n')

block = insert_after(block,
    '- `ScheduledTask_OnDemand_Run` - a task runnable on demand by a lower-IL user executes a path the user controls.',
    '  - `Service_OnDemand_Trigger_Chain` - a privileged service can be started on demand by a lower-IL principal (service trigger / SCM rights), so its start path or trigger chain is reachable.\n')

block = block.replace('`WMILocalSystemHost_Sink`', '`WMI_LocalSystemHost_Sink`')

extra_groups = '''- **USB device layer**
  - `Usb_Vendor_Channel_Traffic` - vendor-type control requests, or bulk/interrupt traffic on a vendor-only interface (usage page >= 0xFF00 / class 0xFF, no generic-desktop collection).
  - `Usb_Descriptor_Mismatch` - a HID/input usage claim (or HID class 0x03) paired with a bulk endpoint, or a HID collection on a non-HID binding.
  - `Usb_Device_Input_Uncorrelated` - captured interrupt-IN payload on a vendor-only key-state mirror (`MirrorSignature=true`, no generic-desktop collection); payload-gated.
  - `Usb_Payload_Information_Disclosure` - clear-text credential/token/payment/PII markers in captured payload; categories and counts only, raw values stay in `usb_events.json`.
  - `Usb_Redirected_Device` - a TerminalServices USB redirection event (client/server device redirection path).
  - `Usb_Stack_Driver_Outdated` - the traced device uses a non-Microsoft driver or one older than the host OS (inventory context, not an exploit).
- **Sandbox and trust**
  - `AppContainer_Sandbox_Escape` - a resource controllable from an AppContainer / Low-IL sandbox is consumed by a Medium/High/System process.
  - `Cert_Plant` - a certificate (`.cer`/`.pfx` or AuthRoot store) can be planted where a privileged component trusts it.
'''
block = block.rstrip('\n') + '\n' + extra_groups
t = t[:ds] + block + t[de:]

# ---- analysis table row updates ----
t = t.replace(
 '| COM & registry | `COM_HKLM_Hijack`, `COM_Hijack_HKCU`, `Registry_Data_Path_Reference`, `Config_Poison`, `Service_BinaryPath`, `IFEO_Debugger` |',
 '| COM & registry | `COM_HKLM_Hijack`, `COM_Hijack_HKCU`, `Env_Hijack_HKCU`, `Registry_Data_Path_Reference`, `Config_Poison`, `Service_BinaryPath`, `IFEO_Debugger` |')
t = t.replace(
 '| IPC | `Pipe_Hijack`, `Pipe_Client_IPC_Sink`, `Pipe_Instance_Squat`, `RPC_Unauthenticated_PathSink`, `WMILocalSystemHost_Sink`, `DCOM_Privileged_Activation` |',
 '| IPC | `Pipe_Hijack`, `Pipe_Client_IPC_Sink`, `Pipe_Client_Read`, `Pipe_Instance_Squat`, `RPC_Unauthenticated_PathSink`, `WMI_LocalSystemHost_Sink`, `DCOM_Privileged_Activation` |')
t = t.replace(
 '| Device / HID | `Device_Handle_Read`, `Hid_DeviceStateLeak`, `Hid_InputCapture_SystemTLC`, `Hid_CommandChannel_Write`, `Kernel_Device_IOCTL_Surface` |',
 '| Device / HID | `Device_Handle_Read`, `Hid_Device_Handle_Read`, `Device_Read_Observed`, `Hid_DeviceStateLeak`, `Hid_InputCapture_SystemTLC`, `Hid_CommandChannel_Write`, `Kernel_Device_IOCTL_Surface` |')
t = t.replace(
 '| Secrets | `CredentialFile_Readable`, `RegistrySecret_Readable`, `ApplicationConfig_Secret`, `ProcessMemory_Read_CrossIL`, `Section_Read_CrossIL` |',
 '| Secrets | `CredentialFile_Readable`, `RegistrySecret_Readable`, `ApplicationConfig_Secret`, `ProcessMemory_Read_CrossIL`, `Section_Read_CrossIL`, `SharedSection_MemoryTamper` |')
t = t.replace(
 '| Execution / persistence | `ScheduledTask_Plant`, `ScheduledTask_OnDemand_Run`, `LOLBin_Proxy`, `WebShell_Plant`, `AutoRun_Persistence` |',
 '| Execution / persistence | `ScheduledTask_Plant`, `ScheduledTask_OnDemand_Run`, `Service_OnDemand_Trigger_Chain`, `LOLBin_Proxy`, `WebShell_Plant`, `AutoRun_Persistence` |')
t = must_replace(t,
 '| ACL abuse | `Arbitrary_DACL_Overwrite`, `ACL_WriteDac_WriteOwner`, `BackupSemantics_DACL_Bypass`, `Leaked_Privileged_Handle` |',
 '| ACL abuse | `Arbitrary_DACL_Overwrite`, `ACL_WriteDac_WriteOwner`, `BackupSemantics_DACL_Bypass`, `Leaked_Privileged_Handle` |\n'
 '| USB / device layer | `Usb_Vendor_Channel_Traffic`, `Usb_Descriptor_Mismatch`, `Usb_Device_Input_Uncorrelated`, `Usb_Payload_Information_Disclosure`, `Usb_Redirected_Device`, `Usb_Stack_Driver_Outdated` |\n'
 '| Sandbox / trust | `AppContainer_Sandbox_Escape`, `Cert_Plant` |',
 'analysis table')

# ---- prompts ----
t = must_replace(t,
 'There are six prompts (LPE, UAC bypass, RCE/lateral, proxy execution/LOLBin, admin->SYSTEM/kernel, read-side disclosure). They share a structure:',
 'There are eight prompts: LPE, UAC bypass, RCE/lateral, proxy execution/LOLBin, admin->SYSTEM/kernel, read-side disclosure, Sandbox Escape (AppContainer / LPAC / Low-IL), and the USB device layer. They share a structure:',
 'six prompts sentence')

t = must_replace(t,
 '**Prompt library.** Seven prompts, one per boundary: LPE, Sandbox Escape (AppContainer / LPAC / Low-IL), UAC Bypass, RCE / Lateral Movement, Proxy Execution / LOLBins, Admin -> SYSTEM / Kernel, and Read-Side Disclosure. Each card lists the primitives it covers, so the same taxonomy drives both the analyzer and the research queue.',
 '**Prompt library.** Eight prompts, one per boundary: LPE, Sandbox Escape (AppContainer / LPAC / Low-IL), UAC Bypass, RCE / Lateral Movement, Proxy Execution / LOLBins, Admin -> SYSTEM / Kernel, Read-Side Disclosure, and the USB Device Layer. Each card lists the primitives it covers, so the same taxonomy drives both the analyzer and the research queue. (This capture predates the USB card.)',
 'prompt library caption')

# ---- prompt bullets in parse section ----
t = must_replace(t,
 '- **Read-side disclosure** - no escalation; privileged state or secrets readable across the boundary (process memory, handles, HID input, credential stores).',
 '- **Read-side disclosure** - no escalation; privileged state or secrets readable across the boundary (process memory, handles, HID input, credential stores).\n'
 '- **Sandbox escape** - AppContainer / LPAC / Low-IL -> Medium / High / System; objects and IPC reachable from inside a restricted token.\n'
 '- **USB device layer** - device-level USB evidence (vendor channels, descriptor mismatches, redirected devices) without client-PID attribution.',
 'prompt bullets')

# ---- capture section bullets ----
t = must_replace(t,
 '- **Native ETW**: a bundled `NativeTrace.ps1` records file, registry, process, security, RPC, COM, and WMI events and emits a CSV in the same shape, with no Procmon dependency. It also has a HID-only mode for device research (`-HidOnly`) and a WPP decode path for HID class/miniport traces.',
 '- **Native ETW**: a bundled `NativeTrace.ps1` records file, registry, process, security, RPC, COM, and WMI events and emits a CSV in the same shape, with no Procmon dependency. It also has a HID-only mode for device research (`-HidOnly`) and a WPP decode path for HID class/miniport traces.\n'
 '- **USB device layer**: `-IncludeUsb` records URB headers and vendor requests (no payload); `-IncludeUsb -IncludeUsbPayload` adds payload (capped at 4 KB per event), and `-ExcludeClasses` withholds classes. `-Stop` decodes to `<etl>.usb.decoded.txt` and `usb_events.json` via `Parse-UsbTrace`.\n'
 '- **Bluetooth / WLAN**: `-IncludeWireless` adds the eight wireless providers, or `-WirelessOnly` for a small ETL; `-Stop` decodes to `<etl>.wireless.decoded.txt` and `wireless_events.json` via `Parse-WirelessTrace`.',
 'capture bullets')

# ---- enrichment ----
t = must_replace(t,
 '- **credential surfaces** - readable credential stores, DPAPI material, saved credentials;',
 '- **credential surfaces** - readable credential stores, DPAPI material, saved credentials;\n'
 '- **device inventories** - USB devices (`Get-UsbInventory.ps1`), Bluetooth/WLAN adapters and paired devices (`Get-WirelessInventory.ps1`), and a generic class inventory (`Get-DeviceInventory.ps1 -Class <id>|all`: printers/spooler, TPM/smartcard, storage/removable, camera/audio, network adapters, Thunderbolt/PCIe/DMA, display/GPU, HID-extended, firmware/UEFI, virtual devices) into `device_inventory.json`;',
 'enrichment')

# ---- skills list ----
t = must_replace(t,
 '  Parse-NativeTrace/         ETL -> CSV',
 '  Parse-NativeTrace/         ETL -> CSV\n  Decode-HidWpp/             HID WPP ETL -> TMF decode\n  Parse-UsbTrace/            USB ETL -> usb_events.json\n  Parse-WirelessTrace/       wireless ETL -> wireless_events.json',
 'skills list')

# ---- capture expander: names table row ----
t = must_replace(t,
 '| parser feed | `writable_paths.json` next to the CSV |',
 '| parser feed | `writable_paths.json` next to the CSV |\n| USB / wireless decode | `usb_events.json` / `wireless_events.json` next to the ETL, plus `<etl>.usb.decoded.txt` / `<etl>.wireless.decoded.txt` |',
 'names table')

# ---- capture expander: USB/wireless commands ----
t = must_replace(t,
 '.\ParseEtwTrace.ps1 -EtlPath "C:\\cap\\RawTrace.etl" -OutputPath "C:\\cap\\NativeWritablePaths.csv"\n```',
 '.\ParseEtwTrace.ps1 -EtlPath "C:\\cap\\RawTrace.etl" -OutputPath "C:\\cap\\NativeWritablePaths.csv"\n\n# USB / wireless layers\n.\\CaptureNativeTrace.ps1 -Start -OutputPath "C:\\cap\\usb.etl" -IncludeUsb -IncludeUsbPayload\n.\\CaptureNativeTrace.ps1 -Start -OutputPath "C:\\cap\\wlan.etl" -IncludeWireless\n```',
 'commands usb')

# ---- capture expander: providers paragraph ----
t = must_replace(t,
 'The two HID providers (`hidclass.sys`, `hidusb.sys`) are WPP, not manifest providers; the next block covers them.',
 '**USB and wireless providers (opt-in).** `-IncludeUsb` adds the USB stack providers (USB-USBXHCI, -UCX, -USBHUB3, -MAUSBHOST, -USBPORT, -USBHUB, -CCID, -USBVideo, TerminalServices-ClientUSBDevices, TerminalServices-ServerUSBDevices, USB Storage Driver Tracing Provider); header/transfer keywords by default, `FullDataBusTrace` when `-IncludeUsbPayload` is set. `-IncludeWireless` / `-WirelessOnly` add eight Bluetooth/WLAN providers (BTHPORT, BTHUSB, Bluetooth-Policy, BthLEPrepairing, WLAN-AutoConfig, WLAN-Driver, NWiFi, WlanConn). Both layers are device-level evidence (no client PID); on stop they decode into `usb_events.json` / `wireless_events.json` via `Parse-UsbTrace` / `Parse-WirelessTrace`. Payload is capped at 4 KB per event and `-ExcludeClasses` withholds device classes.\n\nThe two HID providers (`hidclass.sys`, `hidusb.sys`) are WPP, not manifest providers; the next block covers them.',
 'providers paragraph')

io.open(p, 'w', encoding='utf-8', newline='').write(t)
print('blog updated, size', len(t))

# ---- regenerate preview, publish copy, expander source files, viewer ----
prev = t.replace('](/images/', '](images/')
io.open(base + r'\_preview.md', 'w', encoding='utf-8', newline='').write(prev)

fm = '''---
title: "Fishing for Leads: Vibe-Coding an Agentic Windows Research Pipeline"
description: "An experiment in vibe-coding an agentic research platform that turns Procmon and ETW traces into ranked, exploitability-aware Windows vulnerability leads."
date: 2026-12-13T10:00:00Z
updated: 2026-12-20
authors: ["hoshea-yarden"]
tags: ["Tool", "Windows", "Security Research", "Procmon", "ETW", "AI"]
---

'''
idx = t.find('## TL;DR')
pub = fm + t[idx:]
io.open(base + r'\full-report-astro.md', 'w', encoding='utf-8', newline='').write(pub)
print('publish copy written', len(pub))

# extract the two expander blocks from the blog and refresh the source snippets
cap_start = t.find('<details>', t.find('The capture layer is intentionally boring'))
cap_end = t.find('### 2. Parse', cap_start)
cap_block = t[cap_start:cap_end].rstrip()
ana_start = t.find('<details>', t.find('There is also a kernel-audit driver in the tree'))
ana_end = t.find('### 5. Triage', ana_start)
ana_block = t[ana_start:ana_end].rstrip()

def snippet(block, title):
    return ('<!--\n  EXPANDABLE TECHNICAL DETAILS - ' + title + '\n  Extracted from blog/traceanalyzresearch.md.\n-->\n\n' + block + '\n')

io.open(base + r'\expanders\capture-technical.md', 'w', encoding='utf-8', newline='').write(snippet(cap_block, 'CAPTURE'))
io.open(base + r'\expanders\analysis-technical.md', 'w', encoding='utf-8', newline='').write(snippet(ana_block, 'ANALYSIS'))
print('expander snippets refreshed')

