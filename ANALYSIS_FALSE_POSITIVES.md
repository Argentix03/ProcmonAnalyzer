# Analysis-phase false positives in `EnrichSystemPermissions.ps1`

Patterns found during empirical verification of the `7b39ef3` lead report that produce **high-confidence findings which are false**, and that were **accountable in the analysis phase** — i.e. fixable from data the auditor already reads (registry values, task XML, SD right-masks), *without* needing to reverse-engineer a target binary for a custom in-code check.

Explicitly **out of scope** here (legitimately "can't tell without reversing", not listed below): e.g. whether a planted DLL is Authenticode/cert-pinned before load, whether a reachable driver IOCTL/COM method has an internal `SeAccessCheck`, etc. Those require per-binary RE and are fair to surface as leads.

Scope: `skills/Enrich-SystemPermissions/scripts/EnrichSystemPermissions.ps1`. **No code changes made** — documentation only.

Empirical basis: `verified-leads/7b39ef3/` (leads #1–#134 verified or dropped with evidence; of 134, 1 verified true-positive, the rest dropped — the majority via the patterns below).

---

## FP-1 — Kernel: the **SCM service** SD is evaluated as a **device/file** SD  *(highest impact)*
**Where:** lines ~731–767 (`driver-registry-sd` fallback), mask at line 738.

The fallback reads `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Security` — the **SCM service** security descriptor — and evaluates it with a **file/device** access mask:
```
$drvEval = Evaluate-RawSecurityDescriptor -RawBytes $drvSdBytes -TargetMask 0x500C0003
```
then emits `Kernel_Device_IOCTL_Surface` at `Path = "\Device\$svcName"` with *"Any valid handle to this device allows sending FILE_ANY_ACCESS IOCTLs."* (line 756).

**Why it's false:** `0x500C0003` = `FILE_READ_DATA(0x1) | FILE_WRITE_DATA(0x2) | WRITE_DAC(0x40000) | WRITE_OWNER(0x80000) | GENERIC_ALL(0x10000000) | GENERIC_WRITE(0x40000000)`. Against a **service** SD those low bits mean service-control rights, which **collide** with file rights:
`SERVICE_QUERY_CONFIG = 0x1` (== `FILE_READ_DATA`), `SERVICE_CHANGE_CONFIG = 0x2` (== `FILE_WRITE_DATA`). Virtually every Windows service grants `BUILTIN\Users` `SERVICE_QUERY_CONFIG` (0x1), so the 0x1 bit matches and the driver is flagged as low-priv "device read access." The service SD says **nothing** about who may open `\Device\<x>` and send IOCTLs — that is the *device object* SD, set by the driver at runtime (`IoCreateDeviceSecure` / INF device SDDL), a different object entirely.

**Verified:** all 21 `Kernel_Device_IOCTL_Surface` leads (#16–#36) refuted — real device objects were either access-denied to non-admin, nonexistent (driver stopped / minifilter has no device object), or name-mismatched. See `verified-leads/7b39ef3/kernel-ioctl-16-36.md`.

**Analysis-phase fix:** do not derive device-IOCTL reachability from the service SD. Emit `Kernel_Device_IOCTL_Surface` only from the live-device path (lines ~683–730, which reads the actual `_DEVICE_OBJECT` SD via the kernel bridge). If the bridge is unavailable, do not fall back to the service SD for a device claim (or emit a clearly-separate, low-confidence "service-object permissions" finding evaluated against **service** right-masks, not `0x500C0003`). Also gate on driver **load state** (a stopped driver has no device object) and don't assume the device object name equals the service name.

---

## FP-2 — `Integrity`/`EffectivePrincipal` hard-coded to `"System"` regardless of the real principal  *(common root)*
**Where:** kernel 716–718; scheduled-task 1031–1033 and 1125–1127; DCOM 1238–1239 — all set `Integrity = "System"` / `EffectivePrincipal = "System"` / `HighestIntegrity = "System"` as literals.

**Why it's false:** the effective principal is asserted, not derived. This is what stamps "Integrity: System" onto leads that actually run as the invoking user (see FP-3, FP-5), inflating severity and the `LPE` categorization.

**Analysis-phase fix:** derive the effective principal from the real source (task `<Principal>`, DCOM `RunAs` / backing service `ObjectName`, device object owner) and only label `System` when it truly resolves to `S-1-5-18`/`19`/`20` (or another privileged account). This single change neutralizes FP-3 and FP-5 downstream.

---

## FP-3 — ScheduledTask: `RunLevel=HighestAvailable` treated as privileged even for a **user-group** principal
**Where:** `$runsAsPriv` at line 1068 (COM fallback) and the equivalent registry-path check:
```
$runsAsPriv = ($xmlText -match '...<UserId>(S-1-5-18|S-1-5-19|S-1-5-20|SYSTEM|LOCAL SERVICE|NETWORK SERVICE)</UserId>' -or $xmlText -match '<RunLevel>HighestAvailable</RunLevel>')
```

**Why it's false:** a task whose principal is a `<GroupId>` (e.g. `S-1-5-32-545` Users, `S-1-5-4` Interactive) with `RunLevel=HighestAvailable` runs **as the invoking user**, not SYSTEM. For a non-admin trigger, HighestAvailable = that user's own (medium) token → **no** privilege gain. The `-or HighestAvailable` clause flags these as privileged.

**Verified:** leads **#7** (`GatherNetworkInfo`, `<GroupId>S-1-5-32-545</GroupId>`) and **#9** (`CDSSync`, `<GroupId>S-1-5-4</GroupId>`) were labeled Integrity=System but run as the caller. See `verified-leads/7b39ef3/dropped-scheduled-tasks.md`.

**Analysis-phase fix:** treat a task as privileged only when the `<Principal>` is a `<UserId>` resolving to `S-1-5-18/19/20` (or other privileged account). A `<GroupId>` principal — or a `<UserId>` that is an ordinary user — is **not** privileged, regardless of `RunLevel`. (`HighestAvailable` alone is not a privilege signal.)

---

## FP-4 — ScheduledTask: permissive task SD treated as "grants modification rights" in service-protected folders
**Where:** lines 1019–1040 (registry path) and 1114–1135 (COM fallback); `DetailedReason` says *"grants task modification rights"* when the task SD grants low-priv write (mask `0x500C0006`).

**Why it's false:** the Task Scheduler service refuses **non-admin modification of tasks under `\Microsoft\Windows\**`** regardless of a permissive TaskCache/embedded SD. The SD read is authoritative for *read/run*, but not for *modify* in these protected trees.

**Verified:** leads **#1–#6** have task SDs granting `Users`/`Authenticated Users` write/full, yet the authoritative COM modify (`ITaskFolder.RegisterTaskDefinition(TASK_UPDATE)`) returned `E_ACCESSDENIED` for all six as a non-admin. See `dropped-scheduled-tasks.md`.

**Analysis-phase fix (medium confidence):** for tasks whose path is under the service-protected `\Microsoft\Windows\` tree, suppress or downgrade the "modification" claim (the "on-demand execute" angle may still stand). This is a documented service behavior, accountable with a path check — it needs no RE.

---

## FP-5 — DCOM: `RunAs = "Interactive User"` treated as a privileged COM target
**Where:** line 1179:
```
$isPrivComTarget = ($runAs -match "(?i)Interactive User")
```

**Why it's false:** `RunAs="Interactive User"` means the server runs **as the activating interactive user**. A medium-IL non-admin activating it gets a server at its **own** privilege → no LPE. (Interactive-User *is* relevant to the distinct AppContainer→medium "sandbox escape" angle — which the comment at 1222–1223 intends — but not to LPE from a non-admin, and the EffectivePrincipal should be the activating user, not `System` per FP-2.)

**Verified:** 44 of the 94 low-priv-activatable DCOM AppIDs (#37–#134) have `RunAs='Interactive User'` and run as the caller — no privesc. See `verified-leads/7b39ef3/dcom-activation-37-134.md`.

**Analysis-phase fix:** do not treat `Interactive User` as a privileged target for the `LPE` category. Count an AppID as a SYSTEM target only when it is backed by a SYSTEM `LocalService`/`RunAs=LocalSystem`. For `Interactive User`, restrict to the AppContainer-escape category and set the effective principal to the activating user.

---

## FP-6 — DCOM: low-priv local activation flagged as LPE without an abusable-method / `SeImpersonate` gate  *(exploit-model gap)*
**Where:** DCOM emission at 1226–1239; machine-ceiling logic at 1157–1164.

**Why it's weak:** (a) the machine-wide default already grants **Everyone** local activation (`MachineLaunchRestriction` on this host = `Everyone 0xB`), so "a low-priv user can locally activate" is the platform norm, not a finding; and (b) converting activation of a SYSTEM COM server into SYSTEM code execution generically requires **`SeImpersonatePrivilege`** in the attacker context (the Potato family). A plain standard user (the `LowPriv` perspective) does **not** have it, so activation alone is a *surface*, not an LPE, unless a specific abusable method exists.

**Verified:** `SeImpersonatePrivilege` absent on the standard-user token; none of the 54 SYSTEM-hosted AppIDs is LPE by activation alone. See `dcom-activation-37-134.md`.

**Analysis-phase fix:** for the `LowPriv` perspective, gate `DCOM_Privileged_Activation`→`LPE` on the attacker context actually holding `SeImpersonate`/`SeAssignPrimaryToken`; otherwise classify as "activation surface (needs abusable method)" rather than a high-confidence LPE. Treat the machine default as a baseline so per-AppID grants that merely match it are not independently flagged.

---

## Summary
| ID | Class | Root | Confidence | Fix is analysis-phase? |
|----|-------|------|-----------|------------------------|
| FP-1 | Kernel_Device_IOCTL_Surface | service SD evaluated with a file/device mask (`0x500C0003`); bit collisions | High | Yes — use device-object SD / load-state; don't key off service SD |
| FP-2 | all three | `Integrity`/`EffectivePrincipal` hard-coded `System` | High | Yes — derive from real principal |
| FP-3 | ScheduledTask | `HighestAvailable` + `GroupId` principal mislabeled SYSTEM | High | Yes — require privileged `<UserId>` |
| FP-4 | ScheduledTask | permissive SD = "modifiable" in `\Microsoft\Windows\` protected tree | Medium | Yes — path-based downgrade |
| FP-5 | DCOM | `RunAs="Interactive User"` treated as privileged | High | Yes — only SYSTEM-backed is privileged for LPE |
| FP-6 | DCOM | activation flagged LPE without `SeImpersonate`/abusable-method gate | Medium | Yes — perspective/exploit-model gate |

Net effect on the `7b39ef3` run: these patterns account for the bulk of the 133 dropped Phase-2 leads (21 kernel, ~48+ DCOM, ~14 scheduled-task), i.e. the large majority of the "134 Total Direct Subsystem Leads" were false positives attributable to FP-1/2/3/5.
