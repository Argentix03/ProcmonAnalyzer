<!--
  EXPANDABLE TECHNICAL DETAILS - ANALYSIS
  Insert this block at the end of "### 4. Analyze - 60+ primitives, one severity model",
  after the ProcmonSecDrv sentence.
  Four collapsed blocks: scoring, perspectives, the lead object, suppression/benchmarks.
-->

<details>
<summary><strong>Technical details: how one event wins the path (best-event scoring)</strong></summary>

The parser streams the CSV through a native C# aggregator that keeps one record per canonical path and replaces it whenever a higher-scoring event arrives. The score is a weighted sum, not a rule:

| Signal | Weight |
|---|---|
| Consumer integrity SYSTEM / Protected (rank >= 5) | +220 |
| Consumer integrity High (rank 4) | +180 |
| Operation direction is Write (including a write-access `DeviceIoControl`) | +100 |
| Result `NAME NOT FOUND` | +25 |
| Result `PATH NOT FOUND` | +20 |
| Result mentions `REPARSE` | +10 |
| Operation `Load Image` | +60 |
| `IsPagingIO` (Cache Manager dirty-page flush) | -80 |
| Kernel/cache-manager attribution | -30 |
| `OpenReparsePoint` / `OpenLink` already set | -5 each |

So one SYSTEM `WriteFile` that returned `NAME NOT FOUND` outranks a hundred earlier medium-IL reads of the same path. The winning event is what the lead displays - `Operation`, `Result`, `Integrity`, `Impersonating`, `Detail`, `Time`, `Source` - and the rest survive only as counters.

</details>

<details>
<summary><strong>Technical details: the three perspectives</strong></summary>

Writability is evaluated against three hypothetical tokens, all sharing the same ACL walk:

- **LowPriv** - a standard-user token with no admin SID.
- **MediumILAdmin** - the filtered admin token (admin SID is deny-only, medium integrity).
- **HighILAdmin** - an elevated admin token at high integrity.

Details that matter for correctness:

- Only **pure write bits** count: `WriteData | AppendData` for files, `FILE_ADD_FILE` vs `FILE_ADD_SUBDIRECTORY` for directories, `KEY_SET_VALUE` vs `KEY_CREATE_SUB_KEY` for registry keys. The earlier rev ANDed against `Modify`/`FullControl` union masks (which contain read bits) and produced dozens of false plants across the Windows tree.
- **Conditional ACEs (`XA`)** are pre-scanned with the full auxiliary-bit mask, so a conditional allow is not missed.
- **Integrity labels**: paths under `\Windows\System32`, `\Program Files`, `\WinSxS` are tagged high-label, because MIC no-write-up blocks a medium-IL admin regardless of the ACL.
- **Own SID**: the running user's own grants count for whichever perspective applies, and the parser propagates whether its own token is admin-latent (admin SID present, filtered) or admin-elevated.
- **Monotonicity**: `LowPriv` is a subset of `MediumILAdmin`, which is a subset of `HighILAdmin`. A path writable from LowPriv is therefore also writable from the other two; the reverse is not true.
- **`HKCR` is a merged view** - it is resolved to the real hive before any verdict, and protected COM containers are excluded.

</details>

<details>
<summary><strong>Technical details: the lead object and its tag set</strong></summary>

Every high-confidence lead carries, at minimum:

- `ExploitPrimitive`, `OperationDirection`, `SqosLevel`
- `EffectivePrincipal` (whose NTLMv2 would hit the wire: user / `MACHINE$` / service account)
- `Integrity`, `HighestIntegrity`, `Impersonating`
- `OpenReparsePoint` / `AllOpenReparsePoint`, `OpenLink` / `AllOpenLink`
- `AnyPrivRead`, `AnyPrivWrite`
- `Severity`, `Type`, `DetailedReason`
- `EscalationCategories` (ordered) and `EscalationCategory` (primary, kept for compatibility)

The tag set is computed from **every** writability perspective plus the consumer's integrity, with primitive-specific overrides for single-boundary families (coercion, LOLBin, read-side). A tag is added only when its own perspective flag is set - never inferred from another. Priority order (primary first):

`RCE_Lateral` > `Sandbox_Escape` > `LPE` > `UAC_Bypass` > `Admin_To_System` > `Proxy_Execution` > `Credential_Capture` > `Information_Disclosure` > `Persistence` > `Same_Level` > `Unknown`

So a genuine low-priv LPE on a SYSTEM consumer usually carries `["LPE", "UAC_Bypass", "Admin_To_System"]`; an admin-only path carries `["UAC_Bypass", "Admin_To_System"]` or just `["Admin_To_System"]`; a per-user COM/env/UIPI surface carries only `["UAC_Bypass"]`. Non-DACL pseudo-paths (`HWND://`, `Handle://`, `Process://`, `DeviceKey://`) keep one explicit tag.

`RPC_Context` is recorded as a **thread-level correlation**, not proof that a path flowed through the call, and severity follows the observed operation.

</details>

<details>
<summary><strong>Technical details: severity, suppression and the numbers</strong></summary>

**Severity follows the boundary.** A lead whose highest boundary is `UAC_Bypass` is capped at Medium, because the attacker already needed local admin. `RCE_Lateral` and confirmed `LPE` reach Critical/High; read-side findings rank below escalation.

**Suppression** is a first-class list, each entry with an investigation behind it. Among the rules: paging-I/O and kernel/cache-manager attribution are not execution; scan-not-load; same-user/own-profile and own-hive writes are not escalation; a non-impersonating consumer touching `HKCU` proves nothing; parent-directory write does not imply child-target write; `OpenReparsePoint`/`OpenLink` correctly set by the service is not a weakness; LOLBin matches are gated by the extensions a LOLBin actually executes; protected `\Microsoft\Windows\` task trees and DCOM `Interactive User` AppIDs do not fire; a service's SCM security descriptor is not confused with a device security descriptor. Phase 4.1 fixed thirteen of these (FP-1..FP-13).

**Where things go:** confirmed-by-heuristic leads -> `high_confidence_leads.json`; ambiguous cases -> `cognitive_review_queue.json` (the UI's Cognitive Review Queue); static follow-up -> `ida_mcp_verification_queue.json` + `Static_Verification_Report.md`.

**Benchmarks.** A 1 GB Procmon bootlog with 6,054,550 events: parser reduced 73,404 candidate canonical paths to 20,723; the analyzer reduced 9,517 raw leads (4,553 after dedup) to **91** (`73 LPE`, `13 Admin_To_System`, `3 RCE_Lateral`, `2 Proxy_Execution`). Subsystem enrichment after FP-1..FP-6 went from 134 direct leads to 3. Analyzer test suite: 31/31 primitives passing. The run described in the post - one device reboot plus five minutes of the bundled ETW scripts - produced **88** high-confidence leads.

</details>
