#requires -Version 5.1
param (
    [Parameter(Mandatory=$false)]
    [string]$CsvPath = ".\NativeWritablePaths.csv",
    [Parameter(Mandatory=$false)]
    [string]$OutputPath,
    [Parameter(Mandatory=$false)]
    [string[]]$ExcludeProcessTraces = @("Procmon.exe", "Procmon64.exe", "tracerpt.exe", "logman.exe", "NativeTrace.ps1"),
    [switch]$Silent
)

# Shared read-ACL evaluation (same implementation Enrich-ReadSurfaces uses). Optional: when the
# module is absent the parser still produces the write feed, it just skips read-only surfaces.
$sharedReadAccess = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) '_shared\ReadAccess.ps1'
$hasReadAccessModule = Test-Path $sharedReadAccess
if ($hasReadAccessModule) { . $sharedReadAccess }

# ═══════════════════════════════════════════════════════════════════════════════
#  Parse-ProcmonWriteables (rev 3 — perspective-aware)
#
#  Purpose: stream a Procmon CSV (or NativeTrace ETW-derived CSV), classify
#  every path against three writability perspectives, and emit a structured
#  feed for Analyze-ExecutionLeads.
#
#  Design notes / hardenings vs rev 2:
#   - PERSPECTIVE-AWARE WRITABILITY: each path is now classified against three
#     hypothetical tokens, not just "the current user":
#       * WritableByLowPriv       — a standard-user (no admin SID) token
#       * WritableByMediumILAdmin — an admin token at medium integrity (UAC
#                                   filtered token; Admin SID is "deny only")
#       * WritableByHighILAdmin   — an elevated admin token (high integrity)
#     This lets downstream rules distinguish low-priv → SYSTEM (real LPE)
#     from medium-IL admin → high-IL admin (UAC bypass) from high-IL admin →
#     SYSTEM/TI (admin-to-system) primitives.
#   - FIXED ACL RIGHT-MASK BUG: rev 2 used `-band [FileSystemRights]::Modify`
#     and `-band ::FullControl` to test for write access. Those are UNION
#     masks containing read bits; any ReadAndExecute ACE matched non-zero,
#     producing dozens of false positives across the Windows tree (e.g.
#     dbgcore.dll-style binary plant). Now we AND only against pure write
#     bits (WriteData | AppendData), which is what 'plant a file/junction'
#     actually requires.
#   - DROPPED SHARING-VIOLATION HACK: rev 2 mapped ERROR_SHARING_VIOLATION
#     (0x80070020) to "writable", which falsely flagged pagefile.sys, mapped
#     DLLs, etc. ACL walking is the source of truth now.
#   - CURRENT USER CONTEXT: the script computes and propagates whether the
#     running token is admin-latent (Admin SID present, even if filtered)
#     vs admin-elevated, and the running process integrity level. The user's
#     own-SID grants count for whichever perspective applies.
#   - INTEGRITY-LABEL HEURISTIC: paths under \Windows\System32, \Program Files,
#     \WinSxS, etc. are tagged IntegrityLabel=High. MIC's NW (no-write-up)
#     means even a medium-IL admin can't write there regardless of ACL.
#
#  Carried over from rev 2:
#   - Best-event selection per path (privileged write w/ NAME-NOT-FOUND beats
#     benign medium-IL read).
#   - Telemetry-quality flags: IsPagingIO, OpenReparsePoint, OpenLink,
#     IsKernelOrCacheManager.
#   - Path canonicalization (case, trailing slash, `\??\`, `\Device\HarddiskVolumeN\`).
#   - Self-trace filtering.
#   - Operations[] aggregation.
# ═══════════════════════════════════════════════════════════════════════════════

Write-Host "Streaming CSV via high-throughput native C# aggregator (best-event scoring per canonical path)..." -ForegroundColor Cyan

# Dictionary keyed by CANONICAL path; preserves original Path for display.
$pathProcessMap = New-Object 'System.Collections.Generic.Dictionary[string, System.Collections.Hashtable]' ([System.StringComparer]::OrdinalIgnoreCase)
$script:skippedErrors = New-Object System.Collections.Generic.List[PSCustomObject]
$script:skippedSelfTrace = 0
$script:skippedPagingIO  = 0
$totalLines = 0

$traceFileName = Split-Path $CsvPath -Leaf
$processLineageMap = @{}

# ── HELPERS ──────────────────────────────────────────────────────────────────

# Cache manager / kernel-deferred-work attribution. Procmon will sometimes show
# a path as accessed by an arbitrary process whose thread the Memory Manager
# borrowed for a Cache flush; the LPE prompt §2 flags this as Paging-I/O noise.
$kernelAttribProcs = @("System", "System.exe", "MemCompression", "Registry", "Memory Compression")

# Operations classes
$writeOps = @(
    "WriteFile",
    "SetDispositionInformationFile",
    "SetRenameInformationFile",
    "SetBasicInformationFile",
    "SetEndOfFileInformationFile",
    "SetAllocationInformationFile",
    "SetSecurityFile",
    "RegSetValue",
    "RegCreateKey",
    "RegDeleteKey",
    "RegDeleteValue",
    "WriteConfig"
)
$readOps = @(
    "CreateFile",
    "ReadFile",
    "QueryDirectory",
    "QueryBasicInformationFile",
    "QueryStandardInformationFile",
    "QueryNameInformationFile",
    "Load Image",
    "QueryOpen",
    "RegQueryValue",
    "CreateFileMapping",
    "RegOpenKey",
    "RegEnumKey",
    "RegEnumValue",
    "FileSystemControl"
)

function Get-OperationDirection {
    param([string]$Operation)
    $op = if ($Operation) { $Operation.Trim() } else { "" }
    if ($writeOps -contains $op) { return "Write" }
    if ($readOps  -contains $op) { return "Read" }
    if ($op -match "(?i)(write|set|create|delete|rename)") { return "Write" }
    return "Read"
}

function Test-PrivilegedIntegrity {
    param([string]$Integrity)
    $i = if ($Integrity) { $Integrity.Trim().ToLower() } else { "" }
    return ($i -eq "system" -or $i -eq "high" -or $i -eq "protected process")
}

function Get-IntegrityRank {
    param([string]$Integrity)
    $i = if ($Integrity) { $Integrity.Trim().ToLower() } else { "" }
    switch ($i) {
        "protected process" { return 6 }
        "system"            { return 5 }
        "high"              { return 4 }
        "medium plus"       { return 3 }
        "medium"            { return 2 }
        "low"               { return 1 }
        "appcontainer"      { return 1 }
        "untrusted"         { return 0 }
        default             { return -1 }
    }
}

# Build volume device -> drive letter map, unprivileged Mandatory Label reader, and C# fast CSV stream engine.
$script:_driveMap = @{}
try {
    if (-not ("Win32DeviceMap.ProcmonFastParser" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace Win32DeviceMap {
    public class DosDeviceHelper {
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
        public static string GetDevicePath(string driveLetter) {
            StringBuilder sb = new StringBuilder(1000);
            uint result = QueryDosDevice(driveLetter, sb, 1000);
            if (result > 0) return sb.ToString();
            return "";
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern uint GetNamedSecurityInfoW(
            string pObjectName,
            int ObjectType,
            uint SecurityInfo,
            out IntPtr ppsidOwner,
            out IntPtr ppsidGroup,
            out IntPtr ppDacl,
            out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
            IntPtr SecurityDescriptor,
            uint RequestedStringSDRevision,
            uint SecurityInformation,
            out IntPtr StringSecurityDescriptor,
            out uint StringSecurityDescriptorLen);

        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr hMem);

        // SE_FILE_OBJECT = 1, SE_REGISTRY_KEY = 4; LABEL_SECURITY_INFORMATION = 0x00000010
        public static string GetMandatoryLabelSddl(string objectName, int objectType) {
            IntPtr owner, group, dacl, sacl, sd;
            uint err = GetNamedSecurityInfoW(objectName, objectType, 0x00000010u, out owner, out group, out dacl, out sacl, out sd);
            if (err != 0 || sd == IntPtr.Zero) return "";
            try {
                IntPtr strSd;
                uint strLen;
                if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1u, 0x00000010u, out strSd, out strLen) && strSd != IntPtr.Zero) {
                    try {
                        return Marshal.PtrToStringUni(strSd) ?? "";
                    } finally {
                        LocalFree(strSd);
                    }
                }
            } finally {
                LocalFree(sd);
            }
            return "";
        }
    }

    public class ParseSummary {
        public int TotalLines;
        public int SkippedSelfTrace;
        public int SkippedPagingIO;
        public bool MissingIntegrityColumn;
        public Dictionary<string, Hashtable> PathMap = new Dictionary<string, Hashtable>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> ProcessLineage = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    public class ProcmonFastParser {
        static readonly HashSet<string> KernelProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "System", "System.exe", "MemCompression", "Registry", "Memory Compression"
        };
        static readonly HashSet<string> KnownSystemDaemons = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "System", "Registry", "MemCompression", "Memory Compression",
            "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
            "lsass.exe", "lsaiso.exe", "winlogon.exe", "spoolsv.exe",
            "SearchIndexer.exe", "MsMpEng.exe", "MpDefenderCoreService.exe",
            "NisSrv.exe", "SecurityHealthService.exe", "SgrmBroker.exe",
            "TrustedInstaller.exe", "TiWorker.exe", "WmiPrvSE.exe",
            "WUDFHost.exe", "dwm.exe", "LogonUI.exe", "audiodg.exe", "dasHost.exe"
        };
        static readonly HashSet<string> UserSessionDropProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "userinit.exe", "explorer.exe", "sihost.exe", "fontdrvhost.exe",
            "StartMenuExperienceHost.exe", "SearchHost.exe", "SearchApp.exe",
            "ShellExperienceHost.exe", "RuntimeBroker.exe", "ApplicationFrameHost.exe",
            "backgroundTaskHost.exe", "TextInputHost.exe", "smartscreen.exe", "mobsync.exe"
        };
        static readonly HashSet<string> BenignReaderProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "MsMpEng.exe", "MpDefenderCoreService.exe", "MsSense.exe", "SenseCnCProxy.exe",
            "SearchProtocolHost.exe", "SearchIndexer.exe", "SearchFilterHost.exe",
            "MpUxAgent.exe", "HealthService.exe", "SgrmBroker.exe", "WdFilter",
            "AppHostRegistrationVerifier.exe", "CompatTelRunner.exe", "csrss.exe"
        };
        static readonly Regex RxParentPid = new Regex(@"Parent\s*PID:\s*(\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase);
        static readonly HashSet<string> WriteOps = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "WriteFile", "SetDispositionInformationFile", "SetRenameInformationFile",
            "SetBasicInformationFile", "SetEndOfFileInformationFile", "SetAllocationInformationFile",
            "SetSecurityFile", "RegSetValue", "RegCreateKey", "RegDeleteKey", "RegDeleteValue", "WriteConfig"
        };
        static readonly HashSet<string> ReadOps = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "CreateFile", "ReadFile", "QueryDirectory", "QueryBasicInformationFile",
            "QueryStandardInformationFile", "QueryNameInformationFile", "Load Image",
            "QueryOpen", "RegQueryValue", "CreateFileMapping", "RegOpenKey", "RegEnumKey",
            "RegEnumValue", "FileSystemControl"
        };
        static readonly string[] TraceArtifacts = new string[] {
            "\\rawtrace.etl", "\\nativewritablepaths.csv", "\\activeprocessessnapshot.json",
            "\\writable_paths.json", "\\high_confidence_leads.json", "\\cognitive_review_queue.json",
            "\\cognitive_review_queue.j", "\\parsing_errors.json", "\\etw_providers.txt",
            "\\execution_leads_report.md", "\\testtrace.etl"
        };

        static readonly Regex RxIntegrityDetail = new Regex(@"(?i)Integrity:\s*(System|High|Medium Plus|Medium|Low|Untrusted|Protected Process)", RegexOptions.Compiled);
        static readonly Regex RxSqos = new Regex(@"(?i)Impersonation(?:\s*Level)?:\s*(Impersonation|Delegation|Identification|Anonymous)", RegexOptions.Compiled);
        static readonly Regex RxDesiredAccess = new Regex(@"(?i)Desired\s*Access:\s*(.+?)(?:,\s*(?:Disposition|Options|ShareMode|Attributes|AllocationSize|OpenResult|Impersonating|Security\s*QOS):|$)", RegexOptions.Compiled);
        static readonly Regex RxDisposition = new Regex(@"(?i)Disposition:\s*([^,\r\n]+)", RegexOptions.Compiled);
        static readonly Regex RxShareMode = new Regex(@"(?i)ShareMode:\s*(.+?)(?:,\s*(?:Attributes|Options|AllocationSize|OpenResult|Impersonating):|$)", RegexOptions.Compiled);
        static readonly Regex RxDataRaw = new Regex(@"(?i)\bData:\s*([^\r\n;]+)", RegexOptions.Compiled);
        static readonly Regex RxDataExeSplit = new Regex(@"^(?i)([a-zA-Z]:\\.+?\.(?:exe|dll|sys|bat|cmd|ps1|psm1|vbs|js|wsf|hta|msi|msp|ocx|cpl|scr|msc|com|jar|config|xml|json|ini|inf|cer|crt|pfx|lnk|url)|\\\\.+?\.(?:exe|dll|sys|bat|cmd|ps1|psm1|vbs|js|wsf|hta|msi|msp|ocx|cpl|scr|msc|com|jar|config|xml|json|ini|inf|cer|crt|pfx|lnk|url))(?:\s+.*)?$", RegexOptions.Compiled);
        static readonly Regex RxCmdLine = new Regex(@"(?i)Command\s*line:\s*(.+?)(?:,\s*Current\s*directory:|,\s*Environment:|\r|\n|$)", RegexOptions.Compiled);
        static readonly Regex RxImpersonating = new Regex(@"(?i)Impersonating:\s*([^,\r\n]+)", RegexOptions.Compiled);
        static readonly Regex RxHarddiskVol = new Regex(@"^(?i)(\\Device\\HarddiskVolume\d+)(\\|$)(.*)$", RegexOptions.Compiled);
        static readonly Regex RxAdminSurface = new Regex(@"(?i)(^HKLM\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\[^\\]+(\\(ImagePath|ServiceDll|FailureCommand|Parameters))?$|^HKLM\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\(Image File Execution Options|AeDebug)|\\(System32|SysWOW64)\\Tasks\\|\\schedule\\taskcache\\tree\\|Crypto\\Keys|Certificate|PKI|AuthRoot|SystemCertificates\\Root|\\ssl\\certs\\|\.(cer|crt|pfx|p12|pem|key|p7b|manifest|local|asar)$)", RegexOptions.Compiled);
        static readonly Regex RxUserOnlyKeep = new Regex(@"(?i)(\.(exe|dll|sys|cpl|ocx|efi|scr|msi|msp|msc|com|hta|jar|xll|wll|xla|drv|tlb|node|manifest|local|lnk|url|theme|themepack|deskthemepack|bat|ps1|psm1|psd1|vbs|vbe|cmd|wsf|js|jse|wsh|ax|war|pyd|so|cer|crt|pfx|p12|pem|key|p7b)$|\\desktop\.ini$|Startup|\\CurrentVersion\\Run|\\Tasks\\|schedule\\taskcache|wbem\\mof|scripts\\|node_modules|site-packages|vendor\\|gems\\|\.cargo\\registry|inetpub\\wwwroot|xampp\\htdocs|tomcat\\webapps|nginx\\html|machine\.config|web\.config|app\.config|applicationHost\.config|Crypto\\Keys|Certificate|PKI|AuthRoot|SystemCertificates|\\ssl\\certs\\|\\Software\\Classes\\(CLSID|Wow6432Node\\CLSID|Interface)\\\{|\\Environment(\\|$))", RegexOptions.Compiled);
        static readonly HashSet<string> LolBinProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "mshta.exe", "rundll32.exe",
            "regsvr32.exe", "odbcconf.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "cmstp.exe",
            "certutil.exe", "bitsadmin.exe", "forfiles.exe", "pcalua.exe", "syncappvpublishingserver.exe",
            "presentationhost.exe", "dfsvc.exe", "xwizard.exe", "hh.exe", "infdefaultinstall.exe", "ieexec.exe"
        };

        static List<string> ReadCsvRow(StreamReader sr, ref int physicalLines) {
            string line = sr.ReadLine();
            if (line == null) return null;
            physicalLines++;
            var fields = new List<string>(10);
            var sb = new StringBuilder();
            bool inQuotes = false;
            int i = 0;
            while (true) {
                while (i < line.Length) {
                    char c = line[i];
                    if (inQuotes) {
                        if (c == '"') {
                            if (i + 1 < line.Length && line[i + 1] == '"') {
                                sb.Append('"');
                                i += 2;
                                continue;
                            } else {
                                inQuotes = false;
                            }
                        } else {
                            sb.Append(c);
                        }
                    } else {
                        if (c == '"') {
                            inQuotes = true;
                        } else if (c == ',') {
                            fields.Add(sb.ToString());
                            sb.Length = 0;
                        } else {
                            sb.Append(c);
                        }
                    }
                    i++;
                }
                if (!inQuotes || sr.EndOfStream) break;
                string nextLine = sr.ReadLine();
                if (nextLine == null) break;
                physicalLines++;
                sb.Append('\n');
                line = nextLine;
                i = 0;
            }
            fields.Add(sb.ToString());
            return fields;
        }

        static string NormalizePath(string raw, IDictionary driveMap) {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string p = raw.Trim();
            if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p.Substring(4);
            else if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) p = @"\\" + p.Substring(8);
            else if (p.StartsWith(@"\\?\", StringComparison.Ordinal) && p.Length > 6 && p[5] == ':') p = p.Substring(4);
            else if (p.StartsWith(@"\Device\NamedPipe\", StringComparison.OrdinalIgnoreCase)) p = @"\\.\pipe\" + p.Substring(18);
            else if (p.StartsWith(@"\\?\pipe\", StringComparison.OrdinalIgnoreCase)) p = @"\\.\pipe\" + p.Substring(9);
            else if (p.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase)) {
                var m = RxHarddiskVol.Match(p);
                if (m.Success) {
                    string vol = m.Groups[1].Value.ToLowerInvariant();
                    string sep = m.Groups[2].Value;
                    string rest = m.Groups[3].Value;
                    if (driveMap != null && driveMap.Contains(vol)) {
                        string letter = (string)driveMap[vol];
                        p = !string.IsNullOrEmpty(sep) ? (letter + "\\" + rest) : (letter + "\\");
                    } else if (driveMap == null || driveMap.Count == 0) {
                        p = !string.IsNullOrEmpty(sep) ? ("C:\\" + rest) : "C:\\";
                    }
                }
            } else if (p.StartsWith(@"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase)) {
                p = "HKLM" + p.Substring(17);
            } else if (p.StartsWith(@"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase)) {
                p = "HKU" + p.Substring(14);
            }
            if (p.EndsWith(@"\*", StringComparison.Ordinal) && p.Length > 4) {
                p = p.Substring(0, p.Length - 2);
            }
            return p;
        }

        static string CanonicalizePath(string normPath) {
            if (string.IsNullOrWhiteSpace(normPath)) return "";
            string p = normPath.TrimEnd();
            while (p.Length > 3 && (p.EndsWith("\\") || p.EndsWith("/"))) p = p.Substring(0, p.Length - 1);
            if (p.StartsWith("\\\\")) {
                p = "\\\\" + Regex.Replace(p.Substring(2), @"\\\\+", "\\");
            } else {
                p = Regex.Replace(p, @"\\\\+", "\\");
            }
            return p.ToLowerInvariant();
        }

        static string ExtractCleanPathFromRegistryData(string detStr, IDictionary driveMap) {
            if (string.IsNullOrEmpty(detStr) || detStr.IndexOf("Data:", StringComparison.OrdinalIgnoreCase) < 0) return "";
            var m = RxDataRaw.Match(detStr);
            if (!m.Success) return "";
            string val = m.Groups[1].Value.Trim();
            if (string.IsNullOrEmpty(val)) return "";

            if (val.StartsWith("\"", StringComparison.Ordinal)) {
                int endQ = val.IndexOf('"', 1);
                if (endQ > 1) val = val.Substring(1, endQ - 1).Trim();
                else val = val.Trim('"').Trim();
            } else {
                int commaField = val.IndexOf(", ", StringComparison.Ordinal);
                if (commaField > 0 && val.Substring(commaField).IndexOf(':') > 0) {
                    val = val.Substring(0, commaField).Trim();
                }
            }

            if (val.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) {
                string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
                val = sysRoot.TrimEnd('\\') + @"\" + val.Substring(12);
            } else if (val.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || val.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase)) {
                string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
                val = sysRoot.TrimEnd('\\') + @"\" + val;
            }
            if (val.IndexOf('%') >= 0) {
                try { val = Environment.ExpandEnvironmentVariables(val); } catch {}
            }
            val = NormalizePath(val, driveMap);
            var mExe = RxDataExeSplit.Match(val);
            if (mExe.Success) {
                val = mExe.Groups[1].Value.Trim();
            } else {
                int swIdx = val.IndexOf(" /", StringComparison.Ordinal);
                if (swIdx < 0) swIdx = val.IndexOf(" -", StringComparison.Ordinal);
                if (swIdx > 3) val = val.Substring(0, swIdx).Trim();
            }
            val = val.Trim('"', '\'', ' ', '\t', '\0');
            if (val.Length < 4) return "";
            bool isDrive = (char.IsLetter(val[0]) && val[1] == ':' && val[2] == '\\');
            bool isUnc   = (val.StartsWith(@"\\", StringComparison.Ordinal) && !val.StartsWith(@"\\.\") && !val.StartsWith(@"\\?\"));
            if (!isDrive && !isUnc) return "";
            if (val.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return "";
            if (val.IndexOf(':') > 2 || val.IndexOf('*') >= 0 || val.IndexOf('?') >= 0) return "";
            return val;
        }

        static int GetIntegrityRank(string integ) {
            if (string.IsNullOrEmpty(integ)) return -1;
            switch (integ.Trim().ToLowerInvariant()) {
                case "protected process": return 6;
                case "system": return 5;
                case "high": return 4;
                case "medium plus": return 3;
                case "medium": return 2;
                case "low": return 1;
                case "appcontainer": return 1;
                case "untrusted": return 0;
                default: return -1;
            }
        }

        static string GetOpDir(string op) {
            if (string.IsNullOrEmpty(op)) return "Read";
            string t = op.Trim();
            if (WriteOps.Contains(t)) return "Write";
            if (ReadOps.Contains(t)) return "Read";
            if (t.IndexOf("write", StringComparison.OrdinalIgnoreCase) >= 0 ||
                t.IndexOf("set", StringComparison.OrdinalIgnoreCase) >= 0 ||
                t.IndexOf("create", StringComparison.OrdinalIgnoreCase) >= 0 ||
                t.IndexOf("delete", StringComparison.OrdinalIgnoreCase) >= 0 ||
                t.IndexOf("rename", StringComparison.OrdinalIgnoreCase) >= 0) return "Write";
            return "Read";
        }

        // Locale-safe privileged-account detection. A trace may come from a host whose OS
        // language differs from the parsing host, and Procmon resolves account names in the
        // source OS locale (e.g. "NT-AUTORIT\u00c4T\\SYSTEM"). Match the SID form, the well-known
        // English names, and the current OS's localised names (translated from the well-known SIDs).
        static readonly HashSet<string> PrivilegedAccountNames = BuildPrivilegedAccountNames();

        static HashSet<string> BuildPrivilegedAccountNames() {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
                "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "NT AUTHORITY"
            };
            foreach (var sidText in new[] { "S-1-5-18", "S-1-5-19", "S-1-5-20" }) {
                try {
                    var sid = new System.Security.Principal.SecurityIdentifier(sidText);
                    string acct = sid.Translate(typeof(System.Security.Principal.NTAccount)).Value;
                    if (!string.IsNullOrEmpty(acct)) {
                        set.Add(acct);
                        int cut = acct.LastIndexOf('\\');
                        if (cut >= 0) set.Add(acct.Substring(cut + 1));
                    }
                } catch { }
            }
            return set;
        }

        // True for SYSTEM / LOCAL SERVICE / NETWORK SERVICE, their localised spellings,
        // and their raw SID strings. Used to decide whether an "Impersonating:" principal
        // is worth surfacing (a privileged impersonation is not an attacker-useful principal).
        static bool IsPrivilegedAccountName(string name) {
            if (string.IsNullOrWhiteSpace(name)) return false;
            string n = name.Trim();
            if (n.StartsWith("S-1-5-18", StringComparison.OrdinalIgnoreCase) ||
                n.StartsWith("S-1-5-19", StringComparison.OrdinalIgnoreCase) ||
                n.StartsWith("S-1-5-20", StringComparison.OrdinalIgnoreCase)) return true;
            if (PrivilegedAccountNames.Contains(n)) return true;
            int cut = n.LastIndexOf('\\');
            return cut >= 0 && PrivilegedAccountNames.Contains(n.Substring(cut + 1));
        }

        public static ParseSummary StreamAndAggregateCsv(string csvPath, string[] excludeProcs, IDictionary driveMap, string userSid, bool isAdminLatent) {
            var summary = new ParseSummary();
            var excludeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (excludeProcs != null) {
                foreach (var ep in excludeProcs) if (!string.IsNullOrEmpty(ep)) excludeSet.Add(ep.Trim());
            }

            var pidIntMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            pidIntMap["4"] = "System";

            using (var sr = new StreamReader(csvPath)) {
                int physLines = 0;
                var headers = ReadCsvRow(sr, ref physLines);
                if (headers == null) return summary;

                var hMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < headers.Count; i++) hMap[headers[i].Trim()] = i;

                int idxTime = hMap.ContainsKey("time of day") ? hMap["time of day"] : 0;
                int idxProc = hMap.ContainsKey("process name") ? hMap["process name"] : 1;
                int idxPid  = hMap.ContainsKey("pid") ? hMap["pid"] : -1;
                int idxOp   = hMap.ContainsKey("operation") ? hMap["operation"] : 3;
                int idxPath = hMap.ContainsKey("path") ? hMap["path"] : 4;
                int idxRes  = hMap.ContainsKey("result") ? hMap["result"] : 5;
                int idxDet  = hMap.ContainsKey("detail") ? hMap["detail"] : 6;
                int idxInt  = hMap.ContainsKey("integrity") ? hMap["integrity"] : -1;
                int idxImp  = hMap.ContainsKey("impersonating") ? hMap["impersonating"] : -1;
                int idxCmd  = hMap.ContainsKey("command line") ? hMap["command line"] : -1;

                if (idxInt < 0) {
                    summary.MissingIntegrityColumn = true;
                }

                List<string> fields;
                int rowCount = 0;
                while ((fields = ReadCsvRow(sr, ref physLines)) != null) {
                    rowCount++;
                    if (fields.Count < 5) continue;

                    string procName = (idxProc >= 0 && idxProc < fields.Count) ? fields[idxProc].Trim() : "";
                    string pidStr   = (idxPid >= 0 && idxPid < fields.Count) ? fields[idxPid].Trim() : "";
                    string opStr    = (idxOp >= 0 && idxOp < fields.Count) ? fields[idxOp].Trim() : "";
                    string detStr   = (idxDet >= 0 && idxDet < fields.Count) ? fields[idxDet] : "";
                    string cmdStr   = (idxCmd >= 0 && idxCmd < fields.Count) ? fields[idxCmd].Trim() : "";

                    if (!string.IsNullOrEmpty(procName)) {
                        if (!string.IsNullOrEmpty(cmdStr)) {
                            summary.ProcessLineage[procName] = cmdStr;
                        } else if (opStr.StartsWith("Process ", StringComparison.OrdinalIgnoreCase) && detStr.IndexOf("Command line:", StringComparison.OrdinalIgnoreCase) >= 0) {
                            var mCmd = RxCmdLine.Match(detStr);
                            if (mCmd.Success) summary.ProcessLineage[procName] = mCmd.Groups[1].Value.Trim();
                        }
                        if (opStr.Equals("Process Start", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(pidStr)) {
                            if (detStr.IndexOf(@"config\systemprofile", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                detStr.IndexOf(@"ServiceProfiles\LocalService", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                detStr.IndexOf(@"ServiceProfiles\NetworkService", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                detStr.IndexOf("USERNAME=SYSTEM", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                KnownSystemDaemons.Contains(procName)) {
                                pidIntMap[pidStr] = "System";
                            } else {
                                var mPpid = RxParentPid.Match(detStr);
                                string ppid = mPpid.Success ? mPpid.Groups[1].Value : "";
                                string parentInt;
                                if (!string.IsNullOrEmpty(ppid) && pidIntMap.TryGetValue(ppid, out parentInt) && (parentInt == "System" || parentInt == "High")) {
                                    if (UserSessionDropProcs.Contains(procName) ||
                                        detStr.IndexOf("UnistackSvcGroup", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                        detStr.IndexOf("-Embedding", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                        detStr.IndexOf(@"Users\", StringComparison.OrdinalIgnoreCase) >= 0) {
                                        // FP-9 Fix: A child process whose environment block has USERPROFILE=C:\Users\<user>
                                        // was spawned into the interactive user's session via CreateProcessAsUserW.
                                        // In a 7-column CSV without an explicit Integrity column, do not stamp it High.
                                        pidIntMap[pidStr] = "Medium";
                                    } else if (parentInt == "System") {
                                        pidIntMap[pidStr] = "System";
                                    } else {
                                        pidIntMap[pidStr] = "High";
                                    }
                                } else {
                                    pidIntMap[pidStr] = "Medium";
                                }
                            }
                        }
                    }

                    string pathOrig = (idxPath >= 0 && idxPath < fields.Count) ? fields[idxPath] : "";
                    if (string.IsNullOrWhiteSpace(pathOrig)) continue;

                    string pathRaw = NormalizePath(pathOrig, driveMap);
                    if (string.IsNullOrWhiteSpace(pathRaw)) continue;

                    bool isPipe = pathRaw.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase);
                    bool isUnc  = !isPipe && pathRaw.StartsWith(@"\\", StringComparison.Ordinal) && !pathRaw.StartsWith(@"\\.\") && !pathRaw.StartsWith(@"\\?\");
                    bool isDriveFs = (pathRaw.Length >= 3 && char.IsLetter(pathRaw[0]) && pathRaw[1] == ':' && pathRaw[2] == '\\');
                    bool isDeviceObj = pathRaw.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) &&
                                       !pathRaw.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase) &&
                                       !pathRaw.StartsWith(@"\Device\NamedPipe", StringComparison.OrdinalIgnoreCase) &&
                                       !pathRaw.StartsWith(@"\Device\Mup", StringComparison.OrdinalIgnoreCase);
                    // HID interfaces can arrive as \Device\HID#..., \\?\HID#... or (after \??\ stripping) HID#...
                    if (!isDeviceObj &&
                        (pathRaw.StartsWith(@"HID#", StringComparison.OrdinalIgnoreCase) ||
                         pathRaw.StartsWith(@"\\?\HID#", StringComparison.OrdinalIgnoreCase))) {
                        isDeviceObj = true;
                    }
                    bool isOmNamespace = pathRaw.StartsWith(@"\BaseNamedObjects\", StringComparison.OrdinalIgnoreCase) ||
                                         pathRaw.StartsWith(@"\Sessions\", StringComparison.OrdinalIgnoreCase) ||
                                         pathRaw.StartsWith(@"\RPC Control\", StringComparison.OrdinalIgnoreCase);
                    bool isFsPath = isDriveFs || isPipe || isUnc || isDeviceObj || isOmNamespace;
                    bool isRegPath = !isFsPath && (
                        pathRaw.StartsWith("HKCU", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKU", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKEY_USERS", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKLM", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKCR", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKEY_CLASSES_ROOT", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKCC", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKEY_CURRENT_CONFIG", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKPD", StringComparison.OrdinalIgnoreCase) ||
                        pathRaw.StartsWith("HKEY_PERFORMANCE_DATA", StringComparison.OrdinalIgnoreCase)
                    );
                    if (!isFsPath && !isRegPath) continue;

                    // Self-trace contamination check
                    if (excludeSet.Contains(procName)) {
                        summary.SkippedSelfTrace++;
                        continue;
                    }
                    string pl = pathRaw.ToLowerInvariant();
                    bool isSelfArtifact = false;
                    for (int a = 0; a < TraceArtifacts.Length; a++) {
                        if (pl.EndsWith(TraceArtifacts[a], StringComparison.Ordinal)) { isSelfArtifact = true; break; }
                    }
                    if (isSelfArtifact || pl.EndsWith("\\procmon.exe") || pl.EndsWith("\\procmon64.exe") ||
                        pl.EndsWith("\\tracerpt.exe") || pl.EndsWith("\\logman.exe") || pl.EndsWith("\\nativetrace.ps1")) {
                        summary.SkippedSelfTrace++;
                        continue;
                    }

                    string timeStr  = (idxTime >= 0 && idxTime < fields.Count) ? fields[idxTime] : "";
                    string resStr   = (idxRes >= 0 && idxRes < fields.Count) ? fields[idxRes] : "";
                    string integStr = (idxInt >= 0 && idxInt < fields.Count) ? fields[idxInt].Trim() : "Unknown";
                    string impStr   = (idxImp >= 0 && idxImp < fields.Count) ? fields[idxImp].Trim() : "";
                    // Procmon writes the impersonated principal in the SOURCE OS locale. Treat
                    // SYSTEM / LOCAL SERVICE / NETWORK SERVICE (any locale, or raw SID) as
                    // non-impersonating so the effective principal stays "Pure SYSTEM".
                    if (IsPrivilegedAccountName(impStr)) impStr = "";

                    if (string.IsNullOrEmpty(integStr) || integStr.Equals("Unknown", StringComparison.OrdinalIgnoreCase)) {
                        if (detStr.IndexOf("Integrity:", StringComparison.OrdinalIgnoreCase) >= 0) {
                            var mInt = RxIntegrityDetail.Match(detStr);
                            if (mInt.Success) integStr = mInt.Groups[1].Value;
                        }
                        if (string.IsNullOrEmpty(integStr) || integStr.Equals("Unknown", StringComparison.OrdinalIgnoreCase)) {
                            string pInt;
                            if (!string.IsNullOrEmpty(pidStr) && pidIntMap.TryGetValue(pidStr, out pInt)) integStr = pInt;
                            else if (KnownSystemDaemons.Contains(procName)) integStr = "System";
                        }
                    }

                    if (string.IsNullOrEmpty(impStr) && detStr.IndexOf("Impersonating:", StringComparison.OrdinalIgnoreCase) >= 0) {
                        var mImp = RxImpersonating.Match(detStr);
                        if (mImp.Success) {
                            string candImp = mImp.Groups[1].Value.Trim();
                            if (!IsPrivilegedAccountName(candImp)) {
                                impStr = candImp;
                            }
                        }
                    }

                    bool isPagingIO  = detStr.IndexOf("Paging I/O", StringComparison.OrdinalIgnoreCase) >= 0 || detStr.IndexOf("Paging IO", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool openRP      = detStr.IndexOf("Open Reparse Point", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool openLink    = detStr.IndexOf("Open Link", StringComparison.OrdinalIgnoreCase) >= 0 || detStr.IndexOf("REG_OPTION_OPEN_LINK", StringComparison.OrdinalIgnoreCase) >= 0 || detStr.IndexOf("OBJ_OPENLINK", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool delOnClose  = detStr.IndexOf("Delete On Close", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool openBackup  = detStr.IndexOf("Open For Backup", StringComparison.OrdinalIgnoreCase) >= 0;
                    string sqos      = "NotSpecified";
                    if (detStr.IndexOf("Impersonation", StringComparison.OrdinalIgnoreCase) >= 0 || detStr.IndexOf("Identification", StringComparison.OrdinalIgnoreCase) >= 0 || detStr.IndexOf("Delegation", StringComparison.OrdinalIgnoreCase) >= 0 || detStr.IndexOf("Anonymous", StringComparison.OrdinalIgnoreCase) >= 0) {
                        var mSqos = RxSqos.Match(detStr);
                        if (mSqos.Success) sqos = mSqos.Groups[1].Value;
                    }
                    string desAcc = "";
                    if (detStr.IndexOf("Desired Access:", StringComparison.OrdinalIgnoreCase) >= 0) {
                        var mDa = RxDesiredAccess.Match(detStr);
                        if (mDa.Success) desAcc = mDa.Groups[1].Value.Trim();
                    }
                    string disp = "";
                    if (detStr.IndexOf("Disposition:", StringComparison.OrdinalIgnoreCase) >= 0) {
                        var mDp = RxDisposition.Match(detStr);
                        if (mDp.Success) disp = mDp.Groups[1].Value.Trim();
                    }
                    string shareMode = "";
                    if (detStr.IndexOf("ShareMode:", StringComparison.OrdinalIgnoreCase) >= 0) {
                        var mSm = RxShareMode.Match(detStr);
                        if (mSm.Success) shareMode = mSm.Groups[1].Value.Trim();
                    }
                    // DeviceIoControl: decode the IOCTL so FILE_ANY_ACCESS channels are visible.
                    // The control code encodes DeviceType/Function/Method/Access; Access 0 means
                    // the I/O manager performs NO access check beyond handle validity.
                    string ioctlCode = "", ioctlAccess = "", ioctlFunction = "";
                    if (opStr.Equals("DeviceIoControl", StringComparison.OrdinalIgnoreCase)) {
                        var mIoctl = System.Text.RegularExpressions.Regex.Match(detStr, @"(?i)Control:\s*(0x[0-9a-fA-F]+)");
                        if (mIoctl.Success) {
                            ioctlCode = mIoctl.Groups[1].Value;
                            try {
                                uint codeVal = Convert.ToUInt32(ioctlCode.Substring(2), 16);
                                ioctlAccess = ((int)((codeVal >> 14) & 0x3)).ToString();
                                ioctlFunction = ((int)((codeVal >> 2) & 0xFFF)).ToString();
                            } catch { }
                        }
                    }
                    string regDataPath = "";
                    if (isRegPath && detStr.IndexOf("Data:", StringComparison.OrdinalIgnoreCase) >= 0) {
                        regDataPath = ExtractCleanPathFromRegistryData(detStr, driveMap);
                    }

                    if (isPagingIO) summary.SkippedPagingIO++;
                    bool isKernelAttrib = KernelProcs.Contains(procName);

                    string opDir = GetOpDir(opStr);
                    // A write-access IOCTL is a device WRITE even though the op name has no "write".
                    if (opStr.Equals("DeviceIoControl", StringComparison.OrdinalIgnoreCase) && (ioctlAccess == "2" || ioctlAccess == "3")) opDir = "Write";
                    int intRank = GetIntegrityRank(integStr);
                    bool isPriv = (intRank >= 4); // High (4), System (5), Protected Process (6)

                    int score = 0;
                    if (intRank >= 5) score += 220;
                    else if (intRank == 4) score += 180;
                    if (opDir == "Write") score += 100;
                    if (resStr.IndexOf("NAME NOT FOUND", StringComparison.OrdinalIgnoreCase) >= 0) score += 25;
                    if (resStr.IndexOf("PATH NOT FOUND", StringComparison.OrdinalIgnoreCase) >= 0) score += 20;
                    if (resStr.IndexOf("REPARSE", StringComparison.OrdinalIgnoreCase) >= 0) score += 10;
                    if (isPagingIO) score -= 80;
                    if (isKernelAttrib) score -= 30;
                    if (openRP) score -= 5;
                    if (openLink) score -= 5;
                    if (opStr.Equals("Load Image", StringComparison.OrdinalIgnoreCase)) score += 60;

                    string canonical = CanonicalizePath(pathRaw);
                    Hashtable rec;
                    if (!summary.PathMap.TryGetValue(canonical, out rec)) {
                        var evt = new Hashtable(StringComparer.OrdinalIgnoreCase);
                        evt["Time"] = timeStr;
                        evt["Operation"] = opStr;
                        evt["Result"] = resStr;
                        evt["Detail"] = detStr;
                        evt["Integrity"] = integStr;
                        evt["Impersonating"] = impStr;
                        evt["ProcessName"] = procName;
                        evt["IsPagingIO"] = isPagingIO;
                        evt["OpenReparsePoint"] = openRP;
                        evt["OpenLink"] = openLink;
                        evt["DeleteOnClose"] = delOnClose;
                        evt["OpenForBackup"] = openBackup;
                        evt["SqosLevel"] = sqos;
                        evt["DesiredAccess"] = desAcc;
                        evt["Disposition"] = disp;
                        evt["ShareMode"] = shareMode;
                        evt["RegistryDataPath"] = regDataPath;
                        evt["IsKernelOrCacheManager"] = isKernelAttrib;
                        evt["IoctlCode"] = ioctlCode;
                        evt["IoctlAccess"] = ioctlAccess;
                        evt["IoctlFunction"] = ioctlFunction;

                        rec = new Hashtable(StringComparer.OrdinalIgnoreCase);
                        rec["Path"] = pathRaw;
                        rec["Processes"] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        rec["Operations"] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        rec["BestEvent"] = evt;
                        rec["BestScore"] = score;
                        rec["HighestIntegrity"] = integStr;
                        rec["HighestIntegrityRank"] = intRank;
                        rec["EventCount"] = 0;
                        rec["AnyWrite"] = false;
                        rec["AnyRead"] = false;
                        rec["AnyPrivWrite"] = false;
                        rec["AnyPrivRead"] = false;
                        rec["AnyNonPrivRead"] = false;
                        rec["AnySystemWrite"] = false;
                        rec["AnySystemRead"] = false;
                        rec["AnyPrivExecuteOrLoad"] = false;
                        rec["AnySystemExecuteOrLoad"] = false;
                        rec["AnyImpersonating"] = false;
                        rec["AnyOpenReparsePoint"] = false;
                        rec["AllOpenReparsePoint"] = true;
                        rec["OpenEventCount"] = 0;
                        rec["AnyOpenLink"] = false;
                        rec["AllOpenLink"] = true;
                        rec["RegOpenEventCount"] = 0;
                        rec["AnyPagingIO"] = false;
                        rec["HasDeleteOp"] = false;
                        rec["HasSetSecurityOp"] = false;
                        rec["HasRenameOp"] = false;
                        rec["HasOpenForBackup"] = false;
                        rec["HasBufferOverflow"] = false;
                        rec["HasSharedWriteOrDelete"] = false;
                        rec["HasReadOrCheckOp"] = false;
                        rec["HasLoadOrExecOp"] = false;
                        rec["SeenPrivReparseCheck"] = false;
                        rec["HasReparseCheckThenUse"] = false;
                        rec["SeenPrivReadOrVerify"] = false;
                        rec["HasVerifyThenLoad"] = false;
                        rec["HasNameNotFound"] = false;
                        rec["RegistryDataPaths"] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        rec["NamePrincipals"] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        summary.PathMap[canonical] = rec;
                    }

                    bool isLoadOrExec = opStr.Equals("Load Image", StringComparison.OrdinalIgnoreCase) ||
                                        opStr.Equals("Process Create", StringComparison.OrdinalIgnoreCase) ||
                                        opStr.Equals("Process Start", StringComparison.OrdinalIgnoreCase);
                    bool isBenignRead = BenignReaderProcs.Contains(procName) && opDir == "Read" && !isLoadOrExec;
                    bool hadNonBenign = rec.ContainsKey("HasNonBenignConsumer") && (bool)rec["HasNonBenignConsumer"];
                    if (!isBenignRead && !hadNonBenign) {
                        rec["HasNonBenignConsumer"] = true;
                        hadNonBenign = true;
                        rec["HighestIntegrityRank"] = intRank;
                        rec["HighestIntegrity"] = integStr;
                        rec["BestScore"] = int.MinValue;
                    }

                    ((HashSet<string>)rec["Processes"]).Add(procName);
                    ((HashSet<string>)rec["Operations"]).Add(opStr);
                    rec["EventCount"] = ((int)rec["EventCount"]) + 1;

                    if ((!isBenignRead || !hadNonBenign) && intRank > (int)rec["HighestIntegrityRank"]) {
                        rec["HighestIntegrityRank"] = intRank;
                        rec["HighestIntegrity"] = integStr;
                    }
                    bool isSysNonImp = (intRank >= 5) && (string.IsNullOrEmpty(impStr) || impStr.Equals("Unknown", StringComparison.OrdinalIgnoreCase));
                    if (opDir == "Write") rec["AnyWrite"] = true; else rec["AnyRead"] = true;
                    if (isPriv && opDir == "Write") rec["AnyPrivWrite"] = true;
                    if (isPriv && opDir == "Read" && !isBenignRead)  rec["AnyPrivRead"] = true;
                    if (!isPriv && opDir == "Read" && !isBenignRead) rec["AnyNonPrivRead"] = true;
                    if (isSysNonImp && opDir == "Write") rec["AnySystemWrite"] = true;
                    if (isSysNonImp && opDir == "Read" && !isBenignRead)  rec["AnySystemRead"] = true;

                    // FP-10 Fix: Track whether a privileged / SYSTEM process actually executed or loaded the binary
                    // (Load Image, Process Create/Start, or a phantom NAME NOT FOUND / PATH NOT FOUND lookup on an executable extension).
                    bool isPhantomExecProbe = !isBenignRead &&
                                              (resStr.IndexOf("NAME NOT FOUND", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                               resStr.IndexOf("PATH NOT FOUND", StringComparison.OrdinalIgnoreCase) >= 0) &&
                                              (opStr.Equals("CreateFile", StringComparison.OrdinalIgnoreCase) || opStr.Equals("QueryOpen", StringComparison.OrdinalIgnoreCase));
                    if (isPriv && (isLoadOrExec || isPhantomExecProbe)) {
                        rec["AnyPrivExecuteOrLoad"] = true;
                    }
                    if (isSysNonImp && (isLoadOrExec || isPhantomExecProbe)) {
                        rec["AnySystemExecuteOrLoad"] = true;
                    }
                    if (!string.IsNullOrEmpty(impStr) && !impStr.Equals("Unknown", StringComparison.OrdinalIgnoreCase)) {
                        rec["AnyImpersonating"] = true;
                        ((HashSet<string>)rec["NamePrincipals"]).Add(impStr);
                    }
                    if (openRP) rec["AnyOpenReparsePoint"] = true;
                    if (isFsPath && (opStr.Equals("CreateFile", StringComparison.OrdinalIgnoreCase) || opStr.Equals("OpenFile", StringComparison.OrdinalIgnoreCase) || openRP)) {
                        rec["OpenEventCount"] = ((int)rec["OpenEventCount"]) + 1;
                        if (!openRP) rec["AllOpenReparsePoint"] = false;
                    }
                    if (openLink) rec["AnyOpenLink"] = true;
                    if (isRegPath && (opStr.Equals("RegOpenKey", StringComparison.OrdinalIgnoreCase) || opStr.Equals("RegCreateKey", StringComparison.OrdinalIgnoreCase) || openLink)) {
                        rec["RegOpenEventCount"] = ((int)rec["RegOpenEventCount"]) + 1;
                        if (!openLink) rec["AllOpenLink"] = false;
                    }
                    if (isPagingIO) rec["AnyPagingIO"] = true;

                    if ((isPriv && !isBenignRead) || !string.IsNullOrEmpty(impStr)) {
                        if (opStr.Equals("SetDispositionInformationFile", StringComparison.OrdinalIgnoreCase) ||
                            opStr.Equals("SetDispositionInformationEx", StringComparison.OrdinalIgnoreCase) ||
                            opStr.Equals("RegDeleteKey", StringComparison.OrdinalIgnoreCase) ||
                            opStr.Equals("RegDeleteValue", StringComparison.OrdinalIgnoreCase) ||
                            delOnClose) {
                            rec["HasDeleteOp"] = true;
                        }
                        if (opStr.Equals("SetSecurityFile", StringComparison.OrdinalIgnoreCase) ||
                            opStr.Equals("RegSetKeySecurity", StringComparison.OrdinalIgnoreCase)) {
                            rec["HasSetSecurityOp"] = true;
                        }
                        if (opStr.Equals("SetRenameInformationFile", StringComparison.OrdinalIgnoreCase)) {
                            rec["HasRenameOp"] = true;
                        }
                        if (openBackup) rec["HasOpenForBackup"] = true;
                        if (resStr.IndexOf("BUFFER OVERFLOW", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            resStr.IndexOf("MORE DATA", StringComparison.OrdinalIgnoreCase) >= 0) {
                            rec["HasBufferOverflow"] = true;
                        }

                        // Temporal sequence tracking for CheckThenUse_Reparse_TOCTOU & Signature_TOCTOU_Bypass
                        if (isFsPath && isSysNonImp) {
                            if ((bool)rec["SeenPrivReparseCheck"] && !openRP && (
                                opStr.Equals("CreateFile", StringComparison.OrdinalIgnoreCase) ||
                                opStr.Equals("OpenFile", StringComparison.OrdinalIgnoreCase) ||
                                opStr.Equals("Load Image", StringComparison.OrdinalIgnoreCase))) {
                                rec["HasReparseCheckThenUse"] = true;
                            }
                            if (openRP && (
                                opStr.Equals("CreateFile", StringComparison.OrdinalIgnoreCase) ||
                                opStr.Equals("QueryOpen", StringComparison.OrdinalIgnoreCase) ||
                                opStr.Equals("QueryBasicInformationFile", StringComparison.OrdinalIgnoreCase) ||
                                opStr.Equals("QueryAttributeTagFile", StringComparison.OrdinalIgnoreCase))) {
                                rec["SeenPrivReparseCheck"] = true;
                            }
                            if ((bool)rec["SeenPrivReadOrVerify"] && (
                                opStr.Equals("Load Image", StringComparison.OrdinalIgnoreCase) ||
                                opStr.StartsWith("Process ", StringComparison.OrdinalIgnoreCase))) {
                                rec["HasVerifyThenLoad"] = true;
                            }
                            if (opStr.Equals("ReadFile", StringComparison.OrdinalIgnoreCase) ||
                                opStr.Equals("QueryBasicInformationFile", StringComparison.OrdinalIgnoreCase) ||
                                opStr.Equals("QueryOpen", StringComparison.OrdinalIgnoreCase) ||
                                (opStr.Equals("CreateFile", StringComparison.OrdinalIgnoreCase) && (
                                    desAcc.IndexOf("Read", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    shareMode.IndexOf("Write", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    shareMode.IndexOf("Delete", StringComparison.OrdinalIgnoreCase) >= 0))) {
                                rec["SeenPrivReadOrVerify"] = true;
                            }
                        }
                    }
                    if (shareMode.IndexOf("Write", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        shareMode.IndexOf("Delete", StringComparison.OrdinalIgnoreCase) >= 0) {
                        rec["HasSharedWriteOrDelete"] = true;
                    }
                    if (opStr.Equals("ReadFile", StringComparison.OrdinalIgnoreCase) ||
                        opStr.Equals("QueryBasicInformationFile", StringComparison.OrdinalIgnoreCase) ||
                        opStr.Equals("QueryOpen", StringComparison.OrdinalIgnoreCase)) {
                        rec["HasReadOrCheckOp"] = true;
                    }
                    if (opStr.Equals("Load Image", StringComparison.OrdinalIgnoreCase) ||
                        opStr.StartsWith("Process ", StringComparison.OrdinalIgnoreCase)) {
                        rec["HasLoadOrExecOp"] = true;
                    }
                    if (resStr.IndexOf("NAME NOT FOUND", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        resStr.IndexOf("PATH NOT FOUND", StringComparison.OrdinalIgnoreCase) >= 0) {
                        rec["HasNameNotFound"] = true;
                    }
                    if (!string.IsNullOrEmpty(regDataPath)) {
                        ((HashSet<string>)rec["RegistryDataPaths"]).Add(regDataPath);
                    }

                    if ((!isBenignRead || !hadNonBenign) && score > (int)rec["BestScore"]) {
                        var evt = new Hashtable(StringComparer.OrdinalIgnoreCase);
                        evt["Time"] = timeStr;
                        evt["Operation"] = opStr;
                        evt["Result"] = resStr;
                        evt["Detail"] = detStr;
                        evt["Integrity"] = integStr;
                        evt["Impersonating"] = impStr;
                        evt["ProcessName"] = procName;
                        evt["IsPagingIO"] = isPagingIO;
                        evt["OpenReparsePoint"] = openRP;
                        evt["OpenLink"] = openLink;
                        evt["DeleteOnClose"] = delOnClose;
                        evt["OpenForBackup"] = openBackup;
                        evt["SqosLevel"] = sqos;
                        evt["DesiredAccess"] = desAcc;
                        evt["Disposition"] = disp;
                        evt["ShareMode"] = shareMode;
                        evt["RegistryDataPath"] = regDataPath;
                        evt["IsKernelOrCacheManager"] = isKernelAttrib;
                        evt["IoctlCode"] = ioctlCode;
                        evt["IoctlAccess"] = ioctlAccess;
                        evt["IoctlFunction"] = ioctlFunction;
                        rec["BestEvent"] = evt;
                        rec["BestScore"] = score;
                        rec["Path"] = pathRaw;
                    }
                }
                summary.TotalLines = rowCount;
            }

            if (summary.PathMap.Count > 1500) {
                PreFilterLargeTrace(summary.PathMap, userSid);
            }
            return summary;
        }

        static bool IsLowOrUserSid(string sid, string userSid) {
            if (sid == "S-1-1-0" || sid == "S-1-5-7" || sid == "S-1-5-11" || sid == "S-1-5-32-545" ||
                sid == "S-1-5-4" || sid == "S-1-2-0"  || sid == "S-1-5-32-546" ||
                sid == "S-1-15-2-1" || sid == "S-1-15-2-2") return true;
            if (!string.IsNullOrEmpty(userSid) && string.Equals(sid, userSid, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        static bool IsTopLevelProtectedRootFast(string dirPath) {
            if (string.IsNullOrWhiteSpace(dirPath)) return true;
            string d = dirPath.TrimEnd('\\');
            if (d.Length == 2 && d[1] == ':') return true;
            if (Regex.IsMatch(d, @"^(?i)[a-zA-Z]:\\(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|System Volume Information|\$Recycle\.Bin)$")) return true;
            if (Regex.IsMatch(d, @"^(?i)[a-zA-Z]:\\Users\\[^\\]+$")) return true;
            return false;
        }

        static int GetFsLowMask(FileSystemSecurity acl, string userSid) {
            int allow = 0, deny = 0;
            try {
                foreach (FileSystemAccessRule r in acl.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
                    if ((r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                    string sid = r.IdentityReference.Value;
                    if (!IsLowOrUserSid(sid, userSid)) continue;
                    int bits = (int)r.FileSystemRights;
                    if (r.AccessControlType == AccessControlType.Deny) deny |= bits;
                    else allow |= bits;
                }
                var owner = acl.GetOwner(typeof(SecurityIdentifier));
                if (owner != null && IsLowOrUserSid(owner.Value, userSid)) {
                    allow |= (int)FileSystemRights.ChangePermissions;
                }
            } catch {}
            return allow & ~deny;
        }

        static int GetDirMaskCachedFast(string dirPath, string userSid, Dictionary<string, int> dirMaskCache) {
            if (string.IsNullOrEmpty(dirPath)) return 0;
            int dMask;
            if (!dirMaskCache.TryGetValue(dirPath, out dMask)) {
                dMask = 0;
                try {
                    if (Directory.Exists(dirPath)) {
                        var dAcl = Directory.GetAccessControl(dirPath, AccessControlSections.Access | AccessControlSections.Owner);
                        dMask = GetFsLowMask(dAcl, userSid);
                    }
                } catch {}
                dirMaskCache[dirPath] = dMask;
            }
            return dMask;
        }

        static bool IsFsPathControllableFast(string p, string userSid, int writeOrDacMask, int addFileOrDacMask, int addDirOrDacMask, int delChildMask, Dictionary<string, int> dirMaskCache) {
            if (string.IsNullOrEmpty(p)) return false;
            if (p.StartsWith(@"\\", StringComparison.Ordinal) && !p.StartsWith(@"\\.\") && !p.StartsWith(@"\\?\")) return true;
            int dacMask = (int)(FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);
            try {
                string imm = Path.GetDirectoryName(p);
                bool immExists = !string.IsNullOrEmpty(imm) && Directory.Exists(imm);
                if (File.Exists(p)) {
                    var acl = File.GetAccessControl(p, AccessControlSections.Access | AccessControlSections.Owner);
                    int fMask = GetFsLowMask(acl, userSid);
                    if ((fMask & writeOrDacMask) != 0) return true;
                    if (immExists && !IsTopLevelProtectedRootFast(imm)) {
                        int dMask = GetDirMaskCachedFast(imm, userSid, dirMaskCache);
                        if (((fMask & (int)FileSystemRights.Delete) != 0 || (dMask & (delChildMask | dacMask)) != 0) && (dMask & addFileOrDacMask) != 0) {
                            return true;
                        }
                    }
                } else if (Directory.Exists(p)) {
                    int dMask = GetDirMaskCachedFast(p, userSid, dirMaskCache);
                    if ((dMask & writeOrDacMask) != 0) return true;
                    if (immExists && !IsTopLevelProtectedRootFast(p)) {
                        int pMask = GetDirMaskCachedFast(imm, userSid, dirMaskCache);
                        if (((dMask & (int)FileSystemRights.Delete) != 0 || (pMask & (delChildMask | dacMask)) != 0) && (pMask & addDirOrDacMask) != 0) {
                            return true;
                        }
                    }
                } else {
                    // FP-8 Fix: Require the target's immediate parent to currently exist and grant FILE_ADD_FILE (0x2),
                    // OR for a non-transient deterministic path outside the user's own profile, require the closest
                    // existing non-root ancestor to grant both FILE_ADD_SUBDIRECTORY (0x4) and FILE_ADD_FILE (0x2).
                    if (immExists) {
                        int dMask = GetDirMaskCachedFast(imm, userSid, dirMaskCache);
                        if ((dMask & addFileOrDacMask) != 0) return true;
                    } else if (!Regex.IsMatch(p, @"(?i)(\\Temp\\|\\TMP\\|\\INetCache\\|\\Cache\\|\\SquirrelTemp\\|\\app-\d+\.|\\\{?[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}?\\)") &&
                               !Regex.IsMatch(p, @"^(?i)[a-z]:\\Users\\(?!(Public|Default|Default User|All Users)\\)[^\\]+\\")) {
                        string firstExisting = imm;
                        while (!string.IsNullOrEmpty(firstExisting) && !Directory.Exists(firstExisting)) {
                            firstExisting = Path.GetDirectoryName(firstExisting);
                        }
                        if (!string.IsNullOrEmpty(firstExisting) && !IsTopLevelProtectedRootFast(firstExisting)) {
                            int feMask = GetDirMaskCachedFast(firstExisting, userSid, dirMaskCache);
                            if ((feMask & (int)FileSystemRights.AppendData) != 0 && (feMask & addFileOrDacMask) != 0) return true;
                        }
                    }
                }

                // Walk existing intermediate ancestor directories for genuine replaceability
                string anc = imm;
                int ancDepth = 0;
                while (!string.IsNullOrEmpty(anc) && ancDepth < 8) {
                    if (IsTopLevelProtectedRootFast(anc)) break;
                    if (Directory.Exists(anc)) {
                        int aMask = GetDirMaskCachedFast(anc, userSid, dirMaskCache);
                        if ((aMask & dacMask) != 0) return true;
                        string ancParent = Path.GetDirectoryName(anc);
                        if (!string.IsNullOrEmpty(ancParent) && Directory.Exists(ancParent)) {
                            int apMask = GetDirMaskCachedFast(ancParent, userSid, dirMaskCache);
                            if (((aMask & (int)FileSystemRights.Delete) != 0 || (apMask & (delChildMask | dacMask)) != 0) && (apMask & addDirOrDacMask) != 0) {
                                return true;
                            }
                        }
                    }
                    anc = Path.GetDirectoryName(anc);
                    ancDepth++;
                }
            } catch {}
            return false;
        }

        static bool HasRegLowWrite(RegistrySecurity acl, string userSid) {
            // FP-8 Fix: Require SetValue (0x2), CreateLink, or WriteDac/WriteOwner — do not credit bare CreateSubKey (0x4) as value write
            int mask = (int)(RegistryRights.SetValue | RegistryRights.CreateLink | RegistryRights.ChangePermissions | RegistryRights.TakeOwnership);
            bool allow = false, deny = false;
            try {
                foreach (RegistryAccessRule r in acl.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
                    if ((r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                    string sid = r.IdentityReference.Value;
                    if (!IsLowOrUserSid(sid, userSid)) continue;
                    if (((int)r.RegistryRights & mask) != 0) {
                        if (r.AccessControlType == AccessControlType.Deny) deny = true;
                        else allow = true;
                    }
                }
                var owner = acl.GetOwner(typeof(SecurityIdentifier));
                if (owner != null && IsLowOrUserSid(owner.Value, userSid)) allow = true;
            } catch {}
            return allow && !deny;
        }

        static void PreFilterLargeTrace(Dictionary<string, Hashtable> pathMap, string userSid) {
            // FP-8 Fix: Remove AppendData (0x4 = FILE_ADD_SUBDIRECTORY) from writeOrDacMask
            int writeOrDacMask = (int)(FileSystemRights.WriteData | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);
            int addFileOrDacMask = (int)(FileSystemRights.WriteData | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);
            int addDirOrDacMask = (int)(FileSystemRights.AppendData | FileSystemRights.WriteData | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);
            int delChildMask = (int)FileSystemRights.DeleteSubdirectoriesAndFiles;

            var dirMaskCache = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var regLowCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            var keysToRemove = new List<string>();
            var tempBurstBuckets = new Dictionary<string, List<KeyValuePair<string, int>>>(StringComparer.OrdinalIgnoreCase);

            foreach (var kv in pathMap) {
                string canonical = kv.Key;
                Hashtable rec = kv.Value;
                string p = (string)rec["Path"];

                if (p.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)) continue;
                var regData = (HashSet<string>)rec["RegistryDataPaths"];
                if (regData != null && regData.Count > 0) {
                    bool anyControllableDataTarget = false;
                    foreach (var rdp in regData) {
                        if (IsFsPathControllableFast(rdp, userSid, writeOrDacMask, addFileOrDacMask, addDirOrDacMask, delChildMask, dirMaskCache)) {
                            anyControllableDataTarget = true;
                            break;
                        }
                    }
                    if (anyControllableDataTarget) continue;
                }
                if (RxAdminSurface.IsMatch(p)) continue;

                bool anyPriv = (bool)rec["AnyPrivRead"] || (bool)rec["AnyPrivWrite"] || (bool)rec["AnyImpersonating"];
                if (!anyPriv) {
                    bool hasLolBin = false;
                    var procSet = (HashSet<string>)rec["Processes"];
                    if (procSet != null) {
                        foreach (var pr in procSet) {
                            if (LolBinProcs.Contains(pr)) { hasLolBin = true; break; }
                        }
                    }
                    if (!hasLolBin && !RxUserOnlyKeep.IsMatch(p)) {
                        keysToRemove.Add(canonical);
                        continue;
                    }
                }

                // Registry check (leaf + ancestor walk)
                if (p.StartsWith("HK", StringComparison.OrdinalIgnoreCase)) {
                    if (p.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase) ||
                        p.StartsWith("HKEY_CURRENT_USER\\", StringComparison.OrdinalIgnoreCase) ||
                        (p.StartsWith("HKU\\", StringComparison.OrdinalIgnoreCase) && !p.StartsWith("HKU\\.DEFAULT", StringComparison.OrdinalIgnoreCase) && !p.StartsWith("HKU\\S-1-5-18", StringComparison.OrdinalIgnoreCase) && !p.StartsWith("HKU\\S-1-5-19", StringComparison.OrdinalIgnoreCase) && !p.StartsWith("HKU\\S-1-5-20", StringComparison.OrdinalIgnoreCase))) {
                        continue;
                    }
                    int fs = p.IndexOf('\\');
                    if (fs < 0) { keysToRemove.Add(canonical); continue; }
                    string rootStr = p.Substring(0, fs).ToUpperInvariant();
                    string sub = p.Substring(fs + 1).TrimEnd('\\');
                    var bestEvt = (Hashtable)rec["BestEvent"];
                    string bestOp = (string)bestEvt["Operation"];
                    if (bestOp == "RegQueryValue" || bestOp == "RegSetValue" || bestOp == "RegDeleteValue" || bestOp == "RegEnumValue") {
                        int ls = sub.LastIndexOf('\\');
                        if (ls > 0) sub = sub.Substring(0, ls);
                    }
                    // FP-7 Fix: Resolve HKCR to HKLM\SOFTWARE\Classes rather than the merged Registry.ClassesRoot view
                    if (rootStr == "HKCR" || rootStr == "HKEY_CLASSES_ROOT") {
                        rootStr = "HKLM";
                        sub = string.IsNullOrEmpty(sub) ? @"SOFTWARE\Classes" : @"SOFTWARE\Classes\" + sub;
                    }
                    string cacheKey = rootStr + "\\" + sub;
                    bool isRegLow = false;
                    if (!regLowCache.TryGetValue(cacheKey, out isRegLow)) {
                        RegistryKey root = null;
                        if (rootStr == "HKLM" || rootStr == "HKEY_LOCAL_MACHINE") root = Registry.LocalMachine;
                        else if (rootStr == "HKU" || rootStr == "HKEY_USERS") root = Registry.Users;
                        else if (rootStr == "HKCC" || rootStr == "HKEY_CURRENT_CONFIG") root = Registry.CurrentConfig;
                        if (root != null) {
                            string probe = sub;
                            int depth = 0;
                            bool foundExisting = false;
                            while (!string.IsNullOrEmpty(probe) && depth < 12) {
                                if (probe.Equals("SOFTWARE", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Microsoft", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\CLSID", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\Interface", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\TypeLib", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\AppID", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\Wow6432Node", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\Wow6432Node\CLSID", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\Wow6432Node\Interface", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\Wow6432Node\TypeLib", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SOFTWARE\Classes\Wow6432Node\AppID", StringComparison.OrdinalIgnoreCase) ||
                                    probe.Equals(@"SYSTEM\CurrentControlSet", StringComparison.OrdinalIgnoreCase)) {
                                    if (foundExisting) break;
                                }
                                string pk = rootStr + "\\" + probe;
                                bool pkLow;
                                if (regLowCache.TryGetValue(pk, out pkLow)) {
                                    if (pkLow) { isRegLow = true; break; }
                                    if (!foundExisting) foundExisting = true;
                                } else {
                                    try {
                                        using (var rk = root.OpenSubKey(probe, RegistryKeyPermissionCheck.Default, RegistryRights.ReadPermissions)) {
                                            if (rk != null) {
                                                foundExisting = true;
                                                var sec = rk.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
                                                pkLow = HasRegLowWrite(sec, userSid);
                                                regLowCache[pk] = pkLow;
                                                if (pkLow) { isRegLow = true; break; }
                                            }
                                        }
                                    } catch {
                                        regLowCache[pk] = false;
                                    }
                                }
                                int ls = probe.LastIndexOf('\\');
                                probe = (ls > 0) ? probe.Substring(0, ls) : "";
                                depth++;
                            }
                        }
                        regLowCache[cacheKey] = isRegLow;
                    }
                    if (!isRegLow) keysToRemove.Add(canonical);
                    continue;
                }

                // Filesystem check (leaf, parent delete-recreate, missing target creation, and ancestor walk)
                bool keepFs = IsFsPathControllableFast(p, userSid, writeOrDacMask, addFileOrDacMask, addDirOrDacMask, delChildMask, dirMaskCache);

                if (!keepFs) {
                    keysToRemove.Add(canonical);
                } else {
                    // Check if inside Temp or WER burst bucket and not an executable/script/config
                    bool isTempOrWer = (p.IndexOf(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) >= 0) ||
                                       (p.IndexOf(@"\Windows\WER\", StringComparison.OrdinalIgnoreCase) >= 0);
                    if (isTempOrWer && !Regex.IsMatch(p, @"(?i)\.(exe|dll|sys|msi|msp|ocx|cpl|scr|bat|cmd|ps1|psm1|vbs|js|hta|wsf|config|xml|json|ini|inf|cer|crt|pfx|lnk|url)$")) {
                        var bestEvt = (Hashtable)rec["BestEvent"];
                        string bProc = (string)bestEvt["ProcessName"];
                        string bKey = bProc + "|" + (p.IndexOf(@"\Windows\WER\", StringComparison.OrdinalIgnoreCase) >= 0 ? "WER" : "TEMP");
                        List<KeyValuePair<string, int>> list;
                        if (!tempBurstBuckets.TryGetValue(bKey, out list)) {
                            list = new List<KeyValuePair<string, int>>();
                            tempBurstBuckets[bKey] = list;
                        }
                        list.Add(new KeyValuePair<string, int>(canonical, (int)rec["BestScore"]));
                    }
                }
            }

            foreach (var k in keysToRemove) pathMap.Remove(k);

            foreach (var bkv in tempBurstBuckets) {
                var list = bkv.Value;
                if (list.Count > 10) {
                    list.Sort((a, b) => b.Value.CompareTo(a.Value));
                    for (int i = 10; i < list.Count; i++) {
                        pathMap.Remove(list[i].Key);
                    }
                }
            }
        }
    }
}
"@ -Language CSharp -ErrorAction Stop
    }
    foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
        if ($drive.DriveType -eq 'Fixed' -or $drive.DriveType -eq 'Removable') {
            $letter = $drive.Name.TrimEnd('\')
            $devPath = [Win32DeviceMap.DosDeviceHelper]::GetDevicePath($letter)
            if ($devPath) { $script:_driveMap[$devPath.ToLowerInvariant()] = $letter }
        }
    }
} catch {
    Write-Host "[!] Warning compiling Win32DeviceMap C# accelerator: $($_.Exception.Message)" -ForegroundColor Yellow
}

function ConvertTo-NormalizedDisplayPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    $p = $Path.Trim()
    # \??\X: -> X:
    $p = $p -replace '^\\\?\?\\', ''
    # \Device\NamedPipe\foo -> \\.\pipe\foo
    $p = $p -replace '(?i)^\\Device\\NamedPipe\\', '\\.\pipe\'
    # \Device\HarddiskVolume<N>\... -> <Drive>:\...
    if ($p -match '^(?i)(\\Device\\HarddiskVolume\d+)(\\|$)(.*)$') {
        $vol = $matches[1].ToLowerInvariant()
        $sep = $matches[2]
        $rest = $matches[3]
        if ($script:_driveMap.ContainsKey($vol)) {
            $letter = $script:_driveMap[$vol]
            $p = if ($sep) { "$letter\$rest" } else { "$letter\" }
        } elseif ($script:_driveMap.Count -eq 0) {
            $p = if ($sep) { "C:\$rest" } else { "C:\" }
        }
    }
    # Kernel registry paths -> standard hive names
    $p = $p -replace '(?i)^\\REGISTRY\\MACHINE(\\|$)', 'HKLM$1'
    $p = $p -replace '(?i)^\\REGISTRY\\USER(\\|$)', 'HKU$1'
    return $p
}

# Path canonicalization for deduplication purposes only — original path preserved.
function ConvertTo-CanonicalPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    $p = ConvertTo-NormalizedDisplayPath -Path $Path
    # Collapse trailing whitespace/separator
    $p = $p.TrimEnd()
    while ($p.Length -gt 3 -and ($p.EndsWith("\") -or $p.EndsWith("/"))) { $p = $p.Substring(0, $p.Length - 1) }
    # Collapse double-separators (except leading UNC \\)
    if ($p.StartsWith("\\")) {
        $p = "\\" + (($p.Substring(2)) -replace '\\\\+', '\')
    } else {
        $p = $p -replace '\\\\+', '\'
    }
    return $p.ToLowerInvariant()
}

# Self-trace contamination filter. We must NOT flag the trace pipeline's own
# writes/reads as findings.
function Test-SelfTraceContamination {
    param([string]$Path, [string]$ProcessName)
    $pl = if ($Path) { $Path.ToLowerInvariant() } else { "" }
    $procL = if ($ProcessName) { $ProcessName.ToLowerInvariant() } else { "" }

    # Process is part of the trace pipeline itself
    foreach ($proc in $script:_excludeProcSet) {
        if ($procL -eq $proc) { return $true }
    }

    # Path is the trace artifacts
    $traceArtifacts = @(
        '\rawtrace.etl',
        '\nativewritablepaths.csv',
        '\activeprocessessnapshot.json',
        '\writable_paths.json',
        '\high_confidence_leads.json',
        '\cognitive_review_queue.json',
        '\cognitive_review_queue.j',  # truncated chunked write
        '\parsing_errors.json',
        '\etw_providers.txt',
        '\execution_leads_report.md',
        '\testtrace.etl'
    )
    foreach ($t in $traceArtifacts) {
        if ($pl.EndsWith($t)) { return $true }
    }

    # Procmon launcher binaries
    if ($pl -match '\\(procmon|procmon64|tracerpt|logman)\.exe$') { return $true }

    # NativeTrace.ps1 (the user's own capture script)
    if ($pl -match '\\nativetrace\.ps1$') { return $true }

    return $false
}

$script:_excludeProcSet = @($ExcludeProcessTraces | ForEach-Object { $_.ToLowerInvariant() })

# Best-event scoring. Higher score = stronger evidence.
# Prioritization rationale (LPE prompt §2 + §6):
#   * SYSTEM/High > Medium IL (privileged consumer must never be buried by a
#     Medium-IL write on the same path)
#   * Privileged WRITE > Privileged READ (write-what-where is the strongest primitive)
#   * NAME NOT FOUND > SUCCESS (planting without race condition)
#   * Open Reparse Point present is a NEGATIVE signal but not a kill (LPE §2)
function Get-EventScore {
    param([hashtable]$Evt)
    $s = 0
    $opDir = Get-OperationDirection -Operation $Evt.Operation
    $intLower = if ($Evt.Integrity) { $Evt.Integrity.Trim().ToLowerInvariant() } else { "" }
    if ($intLower -eq "system" -or $intLower -eq "protected process") {
        $s += 220
    } elseif ($intLower -eq "high") {
        $s += 180
    }
    if ($opDir -eq "Write") { $s += 100 }
    if ($Evt.Result -match "(?i)NAME NOT FOUND")      { $s += 25 }
    if ($Evt.Result -match "(?i)PATH NOT FOUND")      { $s += 20 }
    if ($Evt.Result -match "(?i)REPARSE")             { $s += 10 }
    if ($Evt.IsPagingIO)        { $s -= 80 }   # demote, but don't drop
    if ($Evt.IsKernelOrCacheManager) { $s -= 30 }
    if ($Evt.OpenReparsePoint)  { $s -= 5 }    # informative not disqualifying
    if ($Evt.OpenLink)          { $s -= 5 }
    if ($Evt.Operation -match "(?i)Load Image") { $s += 60 } # Load Image strong signal
    return $s
}

# Detail-string flag parsing
function Get-DetailFlags {
    param([string]$Detail)
    $flags = @{
        IsPagingIO        = $false
        OpenReparsePoint  = $false
        OpenLink          = $false
        DeleteOnClose     = $false
        OpenForBackup     = $false
        SqosLevel         = "NotSpecified"
        DesiredAccess     = ""
        Disposition       = ""
        ShareMode         = ""
        RegistryDataPath  = ""
        CommandLine       = ""
    }
    if ([string]::IsNullOrWhiteSpace($Detail)) { return $flags }

    if ($Detail -match '(?i)Paging\s*I/?O') { $flags.IsPagingIO = $true }
    # Procmon Options field: "Open Reparse Point", "Delete On Close", "Open For Backup"
    if ($Detail -match '(?i)Open\s*Reparse\s*Point') { $flags.OpenReparsePoint = $true }
    if ($Detail -match '(?i)Delete\s*On\s*Close')    { $flags.DeleteOnClose    = $true }
    if ($Detail -match '(?i)Open\s*For\s*Backup')    { $flags.OpenForBackup    = $true }
    # Registry symlink open: "Open Link" or "REG_OPTION_OPEN_LINK"
    if ($Detail -match '(?i)Open\s*Link|REG_OPTION_OPEN_LINK|OBJ_OPENLINK') { $flags.OpenLink = $true }
    # SQOS impersonation level
    if ($Detail -match '(?i)Impersonation(?:\s*Level)?:\s*(Impersonation|Delegation|Identification|Anonymous)') {
        $flags.SqosLevel = $matches[1]
    }
    # Desired Access (captures full comma-separated list up to the next named field)
    if ($Detail -match '(?i)Desired\s*Access:\s*(.+?)(?:,\s*(?:Disposition|Options|ShareMode|Attributes|AllocationSize|OpenResult|Impersonating|Security\s*QOS):|$)') {
        $flags.DesiredAccess = $matches[1].Trim()
    }
    if ($Detail -match '(?i)Disposition:\s*([^,\r\n]+)') {
        $flags.Disposition = $matches[1].Trim()
    }
    if ($Detail -match '(?i)ShareMode:\s*(.+?)(?:,\s*(?:Attributes|Options|AllocationSize|OpenResult|Impersonating):|$)') {
        $flags.ShareMode = $matches[1].Trim()
    }
    # Registry value Data containing a filesystem or UNC path
    if ($Detail -match '(?i)\bData:\s*"?([a-zA-Z]:\\[^"\r\n,;]+|\\\\[^"\r\n,;]+)') {
        $flags.RegistryDataPath = $matches[1].Trim()
    }
    if ($Detail -match '(?i)Command\s*line:\s*(.+)$') {
        $flags.CommandLine = $matches[1].Trim()
    }
    return $flags
}

# ── STREAM PARSE ─────────────────────────────────────────────────────────────

$activeIdentity  = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$activePrincipal = New-Object System.Security.Principal.WindowsPrincipal($activeIdentity)
$currentUserName = $activeIdentity.Name
$adminSidObj     = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")

$isAdminLatent = $false
foreach ($g in $activeIdentity.Groups) {
    if ($g.Equals($adminSidObj)) { $isAdminLatent = $true; break }
}
$isAdminElevated = $activePrincipal.IsInRole($adminSidObj)

$processIntegrity = "Medium"
try {
    $wamiOut = & whoami /groups 2>$null
    foreach ($line in $wamiOut) {
        if ($line -match 'Mandatory Label\\(\w+) Mandatory Level') {
            $processIntegrity = $matches[1]
            break
        }
    }
} catch { }

$userContext = @{
    UserSid               = $activeIdentity.User.Value
    UserName              = $currentUserName
    IsAdminLatent         = $isAdminLatent
    IsAdminElevated       = $isAdminElevated
    ProcessIntegrityLevel = $processIntegrity
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$parseSummary = [Win32DeviceMap.ProcmonFastParser]::StreamAndAggregateCsv(
    $CsvPath,
    [string[]]$ExcludeProcessTraces,
    $script:_driveMap,
    $userContext.UserSid,
    $userContext.IsAdminLatent
)
$sw.Stop()

$pathProcessMap          = $parseSummary.PathMap
$processLineageMap       = $parseSummary.ProcessLineage
$lineCount               = $parseSummary.TotalLines
$script:skippedSelfTrace = $parseSummary.SkippedSelfTrace
$script:skippedPagingIO  = $parseSummary.SkippedPagingIO

$canonicalPaths = [string[]]$pathProcessMap.Keys
$totalCount = $canonicalPaths.Count
if ($parseSummary.MissingIntegrityColumn) {
    Write-Host "[!] WARNING: The supplied CSV is missing the 'Integrity' column (exported with default 7 columns)." -ForegroundColor Yellow
    Write-Host "    For 100% exact process integrity telemetry, enable 'Options -> Select Columns -> Process Integrity' in Procmon before saving to CSV, or use the bundled NativeTrace.ps1 / Capture-NativeTrace skill." -ForegroundColor Yellow
    Write-Host "    Falling back to OS-native in-trace Process Start environment and parent-PID tree inference." -ForegroundColor DarkYellow
}
Write-Host "Parsed $lineCount lines in $($sw.Elapsed.TotalSeconds.ToString('0.00'))s. $totalCount candidate canonical paths retained for deep ACL inspection." -ForegroundColor Cyan
Write-Host "  - Skipped self-trace contamination rows: $script:skippedSelfTrace" -ForegroundColor DarkGray
Write-Host "  - Paging-I/O attributions detected (kept, marked): $script:skippedPagingIO" -ForegroundColor DarkGray
Write-Host "Starting safe permission tests (no destructive writes)..." -ForegroundColor Cyan

# ── PERSPECTIVE-AWARE WRITABILITY ────────────────────────────────────────────
#
# Get-PathWritability classifies one path against three writability
# perspectives. It is the heart of the rev-3 false-positive fixes.
#
# Why three perspectives:
#   * LowPriv        — a hypothetical standard-user (no Admin SID at all)
#                      token. Models the canonical LPE attacker.
#   * MediumILAdmin  — an admin's UAC-filtered medium-IL token. Admin SID is
#                      "deny-only", so admin grants don't count as writable;
#                      Mandatory Integrity Control's NW (no-write-up) flag
#                      blocks writes to High-IL labeled paths.
#   * HighILAdmin    — an elevated admin token. Admin grants count and MIC's
#                      NW restriction does not apply.
#
# Why not just trust Principal.IsInRole(adminSid) at runtime: that returns
# TRUE for split-token admins at medium IL because the Admin SID is present
# in the token, just with Use=DenyOnly. Using IsInRole conflated MediumIL
# admin with HighIL admin and produced dozens of false positives across the
# Windows tree in rev 2.
#
# Why we AND only against (WriteData | AppendData) instead of also Modify
# / FullControl: those two FileSystemRights values are UNION masks that
# include read bits. `-band Modify` matches any ACE with the ReadAndExecute
# bits set, which is most BUILTIN\Users grants in System32/Program Files.
# This single bug accounted for the bulk of the 7 Binary_Plant_HighPriv +
# 33 Windows-tree SMB_Coercion FPs in rev 2. WriteData|AppendData are pure
# bits; FullControl ACEs already match through them because FullControl
# sets every bit including those two.

# Pure plant bits (FP-8 Fix):
# - Filesystem file write / directory FILE_ADD_FILE = 0x2 (WriteData)
# - Registry value write KEY_SET_VALUE = 0x2 (SetValue)
# Do NOT include 0x4 (AppendData = FILE_ADD_SUBDIRECTORY on directories / KEY_CREATE_SUB_KEY on registry keys)
# in _plantBits, because 0x4 only permits creating a subdirectory/subkey, NOT writing a file or registry value.
$script:_plantBits = [int]([System.Security.AccessControl.FileSystemRights]::WriteData)
$script:_dacOwnerBits         = 0x00040000 -bor 0x00080000 # WRITE_DAC | WRITE_OWNER
$script:_deleteBit            = 0x00010000                 # DELETE
$script:_deleteChildBit       = 0x00000040                 # FILE_DELETE_CHILD
$script:_regCreateLinkBit     = 0x00000020                 # KEY_CREATE_LINK
$script:_pipeCreateInstBit    = 0x00000004                 # FILE_CREATE_PIPE_INSTANCE
$script:_pipeClientWriteBit   = 0x00000002                 # FILE_WRITE_DATA
$script:_appContainerSids     = @(
    'S-1-15-2-1',       # ALL APPLICATION PACKAGES
    'S-1-15-2-2'        # ALL RESTRICTED APPLICATION PACKAGES
)
$script:_dirEvalCache = New-Object 'System.Collections.Generic.Dictionary[string, System.Collections.Hashtable]' ([System.StringComparer]::OrdinalIgnoreCase)

# SID classification. Names match the canonical well-known SIDs.
$script:_lowPrivSids = @(
    'S-1-1-0',          # Everyone
    'S-1-5-7',          # ANONYMOUS LOGON
    'S-1-5-11',         # Authenticated Users
    'S-1-5-32-545',     # BUILTIN\Users
    'S-1-5-4',          # INTERACTIVE
    'S-1-5-2',          # NETWORK
    'S-1-5-32-546'      # BUILTIN\Guests
)
$script:_adminSids = @(
    'S-1-5-32-544',     # BUILTIN\Administrators
    'S-1-5-32-548',     # BUILTIN\Account Operators
    'S-1-5-32-549',     # BUILTIN\Server Operators
    'S-1-5-32-551'      # BUILTIN\Backup Operators
)
# SYSTEM/TI/Service grants reach paths that neither low-priv nor admin tokens
# hold directly without service/SYSTEM impersonation.
$script:_systemSids = @(
    'S-1-5-18',         # SYSTEM
    'S-1-5-19',         # LOCAL SERVICE
    'S-1-5-20',         # NETWORK SERVICE
    'S-1-5-32-552',     # BUILTIN\Replicators
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'  # NT SERVICE\TrustedInstaller
)
# CREATOR OWNER (S-1-3-0) is special — the ACE applies to the principal who
# eventually creates an object under this container. We do NOT count it as
# "writable now"; whether you can plant depends on the OTHER ACEs that let
# you create the entry first.

# Heuristic: paths under these directories are protected by High mandatory
# integrity label by default. SACL parsing requires SeSecurityPrivilege
# which is rarely held; this path-based check is a reliable proxy.
$script:_highILPathPatterns = @(
    '\Windows\System32\',
    '\Windows\SysWOW64\',
    '\Windows\Boot\',
    '\Windows\Fonts\',
    '\Windows\WinSxS\',
    '\Windows\servicing\',
    '\Program Files\',
    '\Program Files (x86)\'
)

# ── REGISTRY HELPERS (rev 3.2) ───────────────────────────────────────────────
#
# rev 3.1 left registry paths on a coarse heuristic (HKLM=admin-only,
# HKCU=everyone-writable) with no DACL parse. That silently under-reported
# real low-priv-writable HKLM subkeys (vendor-installed keys with permissive
# ACLs, misconfigured Performance subkeys) and missed conditional ACEs on
# HKLM entirely. rev 3.2 promotes registry to a first-class DACL parse.

# Translate a registry path string ("HKLM\Software\Foo", "HKEY_CURRENT_USER\..\Bar")
# into a (Hive, Subkey, RootName) triple. Long-form roots are normalised to
# short-form for matching, but the subkey portion preserves original case so
# OpenSubKey's case-insensitive lookup still works.
function Get-RegistryHiveAndSubkey {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim()
    $p = $p -replace '^HKEY_LOCAL_MACHINE\\?',   'HKLM\'
    $p = $p -replace '^HKEY_CURRENT_USER\\?',    'HKCU\'
    $p = $p -replace '^HKEY_CLASSES_ROOT\\?',    'HKCR\'
    $p = $p -replace '^HKEY_USERS\\?',           'HKU\'
    $p = $p -replace '^HKEY_CURRENT_CONFIG\\?',  'HKCC\'
    $p = $p -replace '^HKEY_PERFORMANCE_DATA\\?','HKPD\'

    $hive = $null; $sub = ""; $rootName = ""
    if     ($p -match '^HKLM\\?(.*)$') { $hive = [Microsoft.Win32.Registry]::LocalMachine;    $sub = $matches[1]; $rootName = "HKLM" }
    elseif ($p -match '^HKCU\\?(.*)$') { $hive = [Microsoft.Win32.Registry]::CurrentUser;     $sub = $matches[1]; $rootName = "HKCU" }
    elseif ($p -match '^HKCR\\?(.*)$') {
        # FP-7 Fix: Resolve HKCR to HKLM\SOFTWARE\Classes rather than the merged Registry.ClassesRoot view
        # (which surfaces the user's own HKCU\Software\Classes write permissions as a machine-wide hijack).
        $hive = [Microsoft.Win32.Registry]::LocalMachine
        $rawSub = $matches[1]
        $sub = if ([string]::IsNullOrEmpty($rawSub)) { "SOFTWARE\Classes" } else { "SOFTWARE\Classes\$rawSub" }
        $rootName = "HKLM"
    }
    elseif ($p -match '^HKU\\?(.*)$')  { $hive = [Microsoft.Win32.Registry]::Users;           $sub = $matches[1]; $rootName = "HKU" }
    elseif ($p -match '^HKCC\\?(.*)$') { $hive = [Microsoft.Win32.Registry]::CurrentConfig;   $sub = $matches[1]; $rootName = "HKCC" }
    elseif ($p -match '^HKPD\\?(.*)$') { $hive = [Microsoft.Win32.Registry]::PerformanceData; $sub = $matches[1]; $rootName = "HKPD" }
    else { return $null }

    return @{ Hive = $hive; Subkey = $sub; RootName = $rootName }
}

# Open the registry key at $Path (ancestor-walk style: the trace often gives
# us value paths like "...\BIOS\SystemSKU" which aren't keys, so step up to
# the parent key whose DACL governs SetValue rights). Returns a hashtable with
# the RegistrySecurity, the AclSource tag ("registry-exact" / "-ancestor" /
# "-hive-root" / "-denied" / "-bad-path"), and the resolved root name so the
# caller can decide IntegrityLabel + fallback behavior.
function Get-RegistryDaclForPath {
    param(
        [string]$Path,
        [string]$Operation = ""
    )
    $parts = Get-RegistryHiveAndSubkey -Path $Path
    if ($null -eq $parts) {
        return @{ Sec = $null; Source = "registry-bad-path"; RootName = ""; Hive = $null; ResolvedSubkey = "" }
    }

    $sub = $parts.Subkey
    while ($sub.EndsWith('\')) { $sub = $sub.Substring(0, $sub.Length - 1) }
    if ($Operation -in @("RegQueryValue", "RegSetValue", "RegDeleteValue", "RegEnumValue")) {
        $valSlash = $sub.LastIndexOf('\')
        if ($valSlash -gt 0) { $sub = $sub.Substring(0, $valSlash) }
    }
    $exact = $true
    $depth = 0

    while ($depth -lt 32) {
        if ([string]::IsNullOrEmpty($sub)) {
            # Hive root — read its DACL directly. GetAccessControl on the hive
            # key itself works without needing OpenSubKey first.
            try {
                $sec = $parts.Hive.GetAccessControl()
                $src = if ($exact) { "registry-hive-root" } else { "registry-ancestor" }
                return @{ Sec = $sec; Source = $src; RootName = $parts.RootName; Hive = $parts.Hive; ResolvedSubkey = "" }
            } catch {
                return @{ Sec = $null; Source = "registry-denied"; RootName = $parts.RootName; Hive = $parts.Hive; ResolvedSubkey = "" }
            }
        }
        try {
            $key = $parts.Hive.OpenSubKey(
                $sub,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree,
                [System.Security.AccessControl.RegistryRights]::ReadPermissions)
            if ($key) {
                try {
                    $sec = $key.GetAccessControl()
                    $src = if ($exact) { "registry-exact" } else { "registry-ancestor" }
                    return @{ Sec = $sec; Source = $src; RootName = $parts.RootName; Hive = $parts.Hive; ResolvedSubkey = $sub }
                } finally {
                    $key.Close()
                }
            }
        } catch {
            # OpenSubKey failed (key missing / no ReadPermissions). Walk up.
        }
        $lastSlash = $sub.LastIndexOf('\')
        if ($lastSlash -lt 0) { $sub = "" } else { $sub = $sub.Substring(0, $lastSlash) }
        $exact = $false
        $depth++
    }
    return @{ Sec = $null; Source = "registry-denied"; RootName = $parts.RootName; Hive = $parts.Hive; ResolvedSubkey = "" }
}

# ── SHARED DACL EVALUATION (rev 3.2 / rev 3.4) ──────────────────────────────
function Invoke-DaclEvaluation {
    param(
        [Parameter(Mandatory=$true)] $Acl,
        [Parameter(Mandatory=$true)] [hashtable]$Result,
        [Parameter(Mandatory=$true)] [hashtable]$UserContext,
        [Parameter(Mandatory=$true)] [bool]$IsContainer,
        [Parameter(Mandatory=$true)] [bool]$IsRegistry
    )

    $rules = $Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    $effectiveWriteMask = $script:_plantBits -bor $script:_dacOwnerBits

    # Conditional / callback ACE detection via raw SDDL.
    $sddl = $null
    try { $sddl = $Acl.Sddl } catch { $sddl = $null }
    $unconditionalAllowSids = New-Object System.Collections.Generic.HashSet[string]
    $conditionalAllowSids   = New-Object System.Collections.Generic.HashSet[string]
    $unconditionalDenySids  = New-Object System.Collections.Generic.HashSet[string]
    $conditionalDenySids    = New-Object System.Collections.Generic.HashSet[string]
    if (-not [string]::IsNullOrWhiteSpace($sddl)) {
        # Check SACL for an explicit Mandatory Label (LW/ME/HI/SI) if present in SDDL
        if ($sddl -match 'S:\([^)]*ML[^)]*;;;(LW|ME|HI|SI|S-1-16-\d+)\)') {
            $mlToken = $matches[1]
            switch ($mlToken) {
                { $_ -eq 'SI' -or $_ -eq 'S-1-16-16384' } { $Result.IntegrityLabel = "System" }
                { $_ -eq 'HI' -or $_ -eq 'S-1-16-12288' } { $Result.IntegrityLabel = "High" }
                { $_ -eq 'LW' -or $_ -eq 'S-1-16-4096'  } { $Result.IntegrityLabel = "Low" }
                { $_ -eq 'ME' -or $_ -eq 'S-1-16-8192'  } { $Result.IntegrityLabel = "Medium" }
            }
        }
        try {
            $csd = New-Object System.Security.AccessControl.CommonSecurityDescriptor(
                $IsContainer, $false, $sddl)
            $anyRelevantMask = $effectiveWriteMask -bor $script:_deleteBit -bor $script:_deleteChildBit -bor 0x4 -bor $script:_regCreateLinkBit
            foreach ($ace in $csd.DiscretionaryAcl) {
                if (-not ($ace -is [System.Security.AccessControl.CommonAce])) { continue }
                if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
                $aceMask = [int]$ace.AccessMask
                if (($aceMask -band $anyRelevantMask) -eq 0) { continue }
                $aceSid  = $ace.SecurityIdentifier.Value
                $aceType = $ace.AceType
                $isAllow = ($aceType -eq [System.Security.AccessControl.AceType]::AccessAllowed) `
                        -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessAllowedCallback) `
                        -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessAllowedObject) `
                        -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessAllowedCallbackObject)
                $isDenyAce = ($aceType -eq [System.Security.AccessControl.AceType]::AccessDenied) `
                          -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessDeniedCallback) `
                          -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessDeniedObject) `
                          -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessDeniedCallbackObject)
                $isCallback = ($aceType -eq [System.Security.AccessControl.AceType]::AccessAllowedCallback) `
                           -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessAllowedCallbackObject) `
                           -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessDeniedCallback) `
                           -or ($aceType -eq [System.Security.AccessControl.AceType]::AccessDeniedCallbackObject)
                if ($isAllow) {
                    if ($isCallback) { [void]$conditionalAllowSids.Add($aceSid) }
                    else             { [void]$unconditionalAllowSids.Add($aceSid) }
                } elseif ($isDenyAce) {
                    if ($isCallback) { [void]$conditionalDenySids.Add($aceSid) }
                    else             { [void]$unconditionalDenySids.Add($aceSid) }
                }
            }
            if ($conditionalAllowSids.Count -gt 0 -or $conditionalDenySids.Count -gt 0) {
                $Result.ConditionalACESddl = $sddl
            }
        } catch {
            # SDDL parser hiccup — fall through to standard rule iteration.
        }
    }

    $allowedLow = $false; $deniedLow = $false
    $allowedMed = $false; $deniedMed = $false
    $allowedHigh = $false; $deniedHigh = $false
    $allowedAppContainer = $false; $deniedAppContainer = $false
    $allowCreateFilesLow = $false; $denyCreateFilesLow = $false
    $allowCreateDirsLow  = $false; $denyCreateDirsLow  = $false
    $allowCreateFilesMed = $false; $denyCreateFilesMed = $false
    $allowCreateDirsMed  = $false; $denyCreateDirsMed  = $false
    $allowCreateSubKeyLow = $false; $denyCreateSubKeyLow = $false
    $allowCreateSubKeyMed = $false; $denyCreateSubKeyMed = $false
    $hasOwnerRightsAce = $false
    $flaggedConditionalSids = New-Object System.Collections.Generic.HashSet[string]
    $serviceSids = New-Object System.Collections.Generic.HashSet[string]

    foreach ($rule in $rules) {
        if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $sid = $rule.IdentityReference.Value
        if ($sid -eq 'S-1-3-0') { continue } # CREATOR OWNER
        if ($sid -eq 'S-1-3-4') { $hasOwnerRightsAce = $true }
        if ($script:_systemSids -contains $sid) { continue }

        $rights = if ($IsRegistry) {
            [int]$rule.RegistryRights
        } else {
            [int]$rule.FileSystemRights
        }
        $isDeny = ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny)

        # Conditional-ACE handling — symmetric across Allow and Deny (must run BEFORE crediting auxiliary bits)
        if (-not $isDeny -and $conditionalAllowSids.Contains($sid)) {
            $Result.HasConditionalACE = $true
            [void]$flaggedConditionalSids.Add($sid)
            if (-not $unconditionalAllowSids.Contains($sid)) {
                continue
            }
        }
        if ($isDeny -and $conditionalDenySids.Contains($sid)) {
            $Result.HasConditionalACE = $true
            [void]$flaggedConditionalSids.Add($sid)
            if (-not $unconditionalDenySids.Contains($sid)) {
                continue
            }
        }

        # Track per-service SIDs (S-1-5-80-*) that hold modification rights
        if (-not $isDeny -and $sid -match '^S-1-5-80-' -and (($rights -band $effectiveWriteMask) -ne 0)) {
            [void]$serviceSids.Add($sid)
            continue
        }

        # Track AppContainer SIDs (S-1-15-2-1, S-1-15-2-2 — exclude S-1-15-3-* internal service capability SIDs)
        if (($script:_appContainerSids -contains $sid) -and (($rights -band $effectiveWriteMask) -ne 0)) {
            if ($isDeny) { $deniedAppContainer = $true }
            else {
                $allowedAppContainer = $true
                $Result.HasExplicitAppContainerAce = $true
            }
        }

        $isLowOrUser = ($script:_lowPrivSids -contains $sid) -or ($sid -eq $UserContext.UserSid -and -not $UserContext.IsAdminLatent)
        $isMedUser   = ($sid -eq $UserContext.UserSid -and $UserContext.IsAdminLatent)

        # Check auxiliary permission bits (DELETE, FILE_DELETE_CHILD, KEY_CREATE_LINK, WRITE_DAC/WRITE_OWNER)
        if (-not $isDeny -and ($isLowOrUser -or $isMedUser)) {
            if (($rights -band $script:_dacOwnerBits) -ne 0) {
                $Result.CanWriteDacOrOwner = $true
                if ($isLowOrUser) { $Result.CanWriteDacOrOwnerLow = $true }
            }
            if (($rights -band $script:_deleteBit) -ne 0) {
                $Result.CanDeleteSelf = $true
                if ($isLowOrUser) { $Result.CanDeleteSelfLow = $true }
            }
            if (-not $IsRegistry -and $IsContainer -and (($rights -band $script:_deleteChildBit) -ne 0)) {
                $Result.CanDeleteChild = $true
                if ($isLowOrUser) { $Result.CanDeleteChildLow = $true }
            }
            if ($IsRegistry -and (($rights -band $script:_regCreateLinkBit) -ne 0) -and (($rights -band 0x2) -ne 0)) {
                $Result.CanCreateRegLink = $true
            }
        }

        if (-not $IsRegistry -and $IsContainer) {
            if ($isLowOrUser) {
                if ((($rights -band 0x2) -ne 0) -or (($rights -band $script:_dacOwnerBits) -ne 0)) {
                    if ($isDeny) { $denyCreateFilesLow = $true; $denyCreateFilesMed = $true } else { $allowCreateFilesLow = $true; $allowCreateFilesMed = $true }
                }
                if ((($rights -band 0x4) -ne 0) -or (($rights -band $script:_dacOwnerBits) -ne 0)) {
                    if ($isDeny) { $denyCreateDirsLow = $true; $denyCreateDirsMed = $true } else { $allowCreateDirsLow = $true; $allowCreateDirsMed = $true }
                }
            } elseif ($isMedUser) {
                if ((($rights -band 0x2) -ne 0) -or (($rights -band $script:_dacOwnerBits) -ne 0)) {
                    if ($isDeny) { $denyCreateFilesMed = $true } else { $allowCreateFilesMed = $true }
                }
                if ((($rights -band 0x4) -ne 0) -or (($rights -band $script:_dacOwnerBits) -ne 0)) {
                    if ($isDeny) { $denyCreateDirsMed = $true } else { $allowCreateDirsMed = $true }
                }
            }
        } elseif ($IsRegistry) {
            if ($isLowOrUser) {
                if ((($rights -band 0x4) -ne 0) -or (($rights -band $script:_dacOwnerBits) -ne 0)) {
                    if ($isDeny) { $denyCreateSubKeyLow = $true; $denyCreateSubKeyMed = $true } else { $allowCreateSubKeyLow = $true; $allowCreateSubKeyMed = $true }
                }
            } elseif ($isMedUser) {
                if ((($rights -band 0x4) -ne 0) -or (($rights -band $script:_dacOwnerBits) -ne 0)) {
                    if ($isDeny) { $denyCreateSubKeyMed = $true } else { $allowCreateSubKeyMed = $true }
                }
            }
        }

        if (($rights -band $effectiveWriteMask) -eq 0) { continue }

        if ($script:_lowPrivSids -contains $sid) {
            if ($isDeny) {
                $deniedLow = $true; $deniedMed = $true; $deniedHigh = $true
            } else {
                $allowedLow = $true; $allowedMed = $true; $allowedHigh = $true
            }
            continue
        }

        if ($script:_adminSids -contains $sid) {
            if ($isDeny) {
                $deniedMed = $true; $deniedHigh = $true
            } else {
                $allowedHigh = $true
            }
            continue
        }

        if ($sid -eq $UserContext.UserSid) {
            if ($UserContext.IsAdminLatent) {
                if ($isDeny) { $deniedMed = $true; $deniedHigh = $true }
                else         { $allowedMed = $true; $allowedHigh = $true }
            } else {
                if ($isDeny) {
                    $deniedLow = $true; $deniedMed = $true; $deniedHigh = $true
                } else {
                    $allowedLow = $true; $allowedMed = $true; $allowedHigh = $true
                }
            }
            continue
        }
    }

    # Check object Owner SID: in Windows, the Owner implicitly holds WRITE_DAC
    # unless constrained by an explicit S-1-3-4 (OWNER_RIGHTS) ACE.
    if (-not $hasOwnerRightsAce) {
        try {
            $ownerRef = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier])
            if ($null -ne $ownerRef -and -not [string]::IsNullOrWhiteSpace($ownerRef.Value)) {
                $ownerSid = $ownerRef.Value
                $Result.OwnerSid = $ownerSid
                if (($script:_lowPrivSids -contains $ownerSid) -or ($ownerSid -eq $UserContext.UserSid -and -not $UserContext.IsAdminLatent)) {
                    $Result.CanWriteDacOrOwner    = $true
                    $Result.CanWriteDacOrOwnerLow = $true
                    $allowedLow = $true; $allowedMed = $true; $allowedHigh = $true
                    $allowCreateFilesLow = $true; $allowCreateDirsLow = $true
                    $allowCreateFilesMed = $true; $allowCreateDirsMed = $true
                    $allowCreateSubKeyLow = $true; $allowCreateSubKeyMed = $true
                } elseif ($ownerSid -eq $UserContext.UserSid -and $UserContext.IsAdminLatent) {
                    $Result.CanWriteDacOrOwner = $true
                    $allowedMed = $true; $allowedHigh = $true
                    $allowCreateFilesMed = $true; $allowCreateDirsMed = $true
                    $allowCreateSubKeyMed = $true
                }
            }
        } catch {}
    }

    $Result.WritableByLowPriv       = $allowedLow  -and -not $deniedLow
    $Result.WritableByMediumILAdmin = $allowedMed  -and -not $deniedMed
    $Result.WritableByHighILAdmin   = $allowedHigh -and -not $deniedHigh
    $Result.CanCreateFilesLow       = $allowCreateFilesLow -and -not $denyCreateFilesLow
    $Result.CanCreateDirsLow        = $allowCreateDirsLow  -and -not $denyCreateDirsLow
    $Result.CanCreateFilesMed       = $allowCreateFilesMed -and -not $denyCreateFilesMed
    $Result.CanCreateDirsMed        = $allowCreateDirsMed  -and -not $denyCreateDirsMed
    $Result.CanCreateSubKeyLow      = $allowCreateSubKeyLow -and -not $denyCreateSubKeyLow
    $Result.CanCreateSubKeyMed      = $allowCreateSubKeyMed -and -not $denyCreateSubKeyMed
    $Result.WritableByAppContainer  = ($allowedAppContainer -or $Result.WritableByLowPriv) -and (-not $deniedAppContainer) -and ($Result.IntegrityLabel -eq "Low")
    if ($serviceSids.Count -gt 0) {
        $Result.WritableServiceSids = @($serviceSids)
    }

    if ($flaggedConditionalSids.Count -gt 0) {
        $Result.ConditionalACEPrincipals = @($flaggedConditionalSids)
    }
}

function Test-TopLevelProtectedRoot {
    param([string]$DirPath)
    if ([string]::IsNullOrWhiteSpace($DirPath)) { return $true }
    $d = $DirPath.TrimEnd('\')
    if ($d -match '^[a-zA-Z]:$') { return $true }
    if ($d -match '^(?i)[a-zA-Z]:\\(Windows|Program Files|Program Files \(x86\)|ProgramData|Users|System Volume Information|\$Recycle\.Bin)$') { return $true }
    if ($d -match '^(?i)[a-zA-Z]:\\Users\\[^\\]+$') { return $true }
    return $false
}

function Test-TopLevelProtectedRegistryKey {
    param([string]$Subkey)
    if ([string]::IsNullOrWhiteSpace($Subkey)) { return $true }
    $s = $Subkey.Trim('\')
    if ($s -match '^(?i)(SOFTWARE|SYSTEM|SAM|SECURITY|HARDWARE)$') { return $true }
    if ($s -match '^(?i)(SOFTWARE\\Microsoft|SOFTWARE\\Classes|SOFTWARE\\Policies|SOFTWARE\\Wow6432Node|SOFTWARE\\Wow6432Node\\Microsoft|SOFTWARE\\Wow6432Node\\Classes|SYSTEM\\CurrentControlSet|SYSTEM\\ControlSet\d+|SYSTEM\\CurrentControlSet\\Services|SYSTEM\\ControlSet\d+\\Services)$') { return $true }
    if ($s -match '^(?i)(SOFTWARE\\(Wow6432Node\\)?Classes\\)?(Wow6432Node\\)?(CLSID|Interface|TypeLib|AppID|Licenses|Component Categories|DirectShow|Media Type|MediaFoundation)$') { return $true }
    return $false
}

function Get-DirectoryWritabilityCached {
    param(
        [Parameter(Mandatory=$true)] [string]$DirPath,
        [Parameter(Mandatory=$true)] [hashtable]$UserContext
    )
    $key = $DirPath.TrimEnd('\')
    if ($script:_dirEvalCache.ContainsKey($key)) {
        return $script:_dirEvalCache[$key]
    }
    $dRes = @{
        WritableByLowPriv         = $false
        WritableByMediumILAdmin   = $false
        WritableByHighILAdmin     = $false
        WritableByAppContainer    = $false
        HasExplicitAppContainerAce = $false
        CanWriteDacOrOwner        = $false
        CanWriteDacOrOwnerLow     = $false
        CanDeleteSelf             = $false
        CanDeleteSelfLow          = $false
        CanDeleteChild            = $false
        CanDeleteChildLow         = $false
        CanCreateFilesLow         = $false
        CanCreateDirsLow          = $false
        CanCreateFilesMed         = $false
        CanCreateDirsMed          = $false
        CanCreateSubKeyLow        = $false
        CanCreateSubKeyMed        = $false
        CanCreateRegLink          = $false
        IntegrityLabel            = "Default"
        OwnerSid                  = ""
        WritableServiceSids       = @()
        HasConditionalACE         = $false
        ConditionalACEPrincipals  = @()
        ConditionalACESddl        = ""
    }
    try {
        foreach ($pat in $script:_highILPathPatterns) {
            if (($DirPath + '\') -like ('*' + $pat + '*')) {
                $dRes.IntegrityLabel = "High"
                break
            }
        }
        if ($dRes.IntegrityLabel -eq "Default" -and $DirPath -match '(?i)\\Windows\\?$') {
            $dRes.IntegrityLabel = "High"
        }
        $dAcl = Get-Acl -LiteralPath $DirPath -ErrorAction Stop
        if ($null -ne $dAcl) {
            Invoke-DaclEvaluation -Acl $dAcl -Result $dRes -UserContext $UserContext -IsContainer $true -IsRegistry $false
            if ($dRes.IntegrityLabel -eq "Default") {
                $lblSddl = [Win32DeviceMap.DosDeviceHelper]::GetMandatoryLabelSddl($DirPath, 1)
                if ($lblSddl -match 'S:\([^)]*ML[^)]*;;;(LW|ME|HI|SI|S-1-16-\d+)\)') {
                    $mlTok = $matches[1]
                    if ($mlTok -eq 'SI' -or $mlTok -eq 'S-1-16-16384') { $dRes.IntegrityLabel = "System" }
                    elseif ($mlTok -eq 'HI' -or $mlTok -eq 'S-1-16-12288') { $dRes.IntegrityLabel = "High" }
                    elseif ($mlTok -eq 'LW' -or $mlTok -eq 'S-1-16-4096') {
                        $dRes.IntegrityLabel = "Low"
                        if ($dRes.WritableByLowPriv -or $dRes.HasExplicitAppContainerAce) {
                            $dRes.WritableByAppContainer = $true
                        }
                    }
                }
            }
            if ($dRes.IntegrityLabel -eq "High" -or $dRes.IntegrityLabel -eq "System") {
                $dRes.WritableByLowPriv       = $false
                $dRes.WritableByMediumILAdmin = $false
                $dRes.WritableByAppContainer  = $false
                $dRes.CanDeleteSelf           = $false
                $dRes.CanDeleteSelfLow        = $false
                $dRes.CanDeleteChild          = $false
                $dRes.CanDeleteChildLow       = $false
                $dRes.CanCreateFilesLow       = $false
                $dRes.CanCreateDirsLow        = $false
                $dRes.CanCreateFilesMed       = $false
                $dRes.CanCreateDirsMed        = $false
                $dRes.CanWriteDacOrOwner      = $false
                $dRes.CanWriteDacOrOwnerLow   = $false
            }
        }
    } catch {}
    $script:_dirEvalCache[$key] = $dRes
    return $dRes
}

function Get-PathWritability {
    param(
        [Parameter(Mandatory=$true)] [string]$TargetPath,
        [Parameter(Mandatory=$true)] [hashtable]$UserContext,
        [bool]$HasNameNotFound = $false,
        [string]$Operation = ""
    )

    $r = @{
        WritableByLowPriv         = $false
        WritableByMediumILAdmin   = $false
        WritableByHighILAdmin     = $false
        WritableByAppContainer    = $false
        HasExplicitAppContainerAce = $false
        CanWriteDacOrOwner        = $false
        CanWriteDacOrOwnerLow     = $false
        CanDeleteSelf             = $false
        CanDeleteSelfLow          = $false
        CanDeleteChild            = $false
        CanDeleteChildLow         = $false
        CanCreateFilesLow         = $false
        CanCreateDirsLow          = $false
        CanCreateFilesMed         = $false
        CanCreateDirsMed          = $false
        CanCreateSubKeyLow        = $false
        CanCreateSubKeyMed        = $false
        CanDeleteOrReplace        = $false
        HasWritableAncestor       = $false
        WritableAncestorPath      = ""
        CanCreateRegLink          = $false
        CanCreatePipeInstance     = $false
        CanWritePipeClient        = $false
        OwnerSid                  = ""
        WritableServiceSids       = @()
        IntegrityLabel            = "Default"
        AclSource                 = "none"
        HasConditionalACE         = $false
        ConditionalACEPrincipals  = @()
        ConditionalACESddl        = ""
    }

    try {
        # Named pipe namespace (\\.\pipe\...): read-only check.
        if ($TargetPath -match '^\\\\\.\\pipe\\') {
            $r.WritableByHighILAdmin = $true
            $pipeAcl = $null
            try { $pipeAcl = Get-Acl -LiteralPath $TargetPath -ErrorAction Stop } catch { $pipeAcl = $null }
            if ($null -ne $pipeAcl) {
                $pipeRules = $pipeAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
                $allowInstLow = $false; $denyInstLow = $false
                $allowWriteLow = $false; $denyWriteLow = $false
                $allowPipeAC = $false; $denyPipeAC = $false
                foreach ($pr in $pipeRules) {
                    $pSid = $pr.IdentityReference.Value
                    $pRights = [int]$pr.FileSystemRights
                    $pDeny = ($pr.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny)
                    if (($script:_lowPrivSids -contains $pSid) -or ($pSid -eq $UserContext.UserSid -and -not $UserContext.IsAdminLatent)) {
                        if (($pRights -band $script:_pipeCreateInstBit) -ne 0) {
                            if ($pDeny) { $denyInstLow = $true } else { $allowInstLow = $true }
                        }
                        if (($pRights -band $script:_pipeClientWriteBit) -ne 0) {
                            if ($pDeny) { $denyWriteLow = $true } else { $allowWriteLow = $true }
                        }
                    }
                    if (($script:_appContainerSids -contains $pSid) -or ($pSid -match '^S-1-15-3-')) {
                        if (($pRights -band ($script:_pipeCreateInstBit -bor $script:_pipeClientWriteBit)) -ne 0) {
                            if ($pDeny) { $denyPipeAC = $true } else { $allowPipeAC = $true }
                        }
                    }
                }
                $r.CanCreatePipeInstance  = ($allowInstLow -and -not $denyInstLow) -or $HasNameNotFound
                $r.CanWritePipeClient     = ($allowWriteLow -and -not $denyWriteLow)
                $r.WritableByLowPriv      = ($r.CanCreatePipeInstance -or $r.CanWritePipeClient)
                $r.WritableByMediumILAdmin = $r.WritableByLowPriv
                $r.WritableByAppContainer = ($allowPipeAC -and -not $denyPipeAC)
                $r.AclSource              = if ($HasNameNotFound) { "named-pipe-unbound-in-trace" } else { "named-pipe-live-dacl" }
            } else {
                $r.CanCreatePipeInstance   = $true
                $r.CanWritePipeClient      = $true
                $r.WritableByLowPriv       = $true
                $r.WritableByMediumILAdmin = $true
                $r.AclSource               = "named-pipe-namespace"
            }
            return $r
        }

        # Object Manager Shared Sections & Directories (\BaseNamedObjects\*, \Sessions\*\BaseNamedObjects\*, \RPC Control\*)
        if ($TargetPath -match '(?i)^(\\BaseNamedObjects\\|\\Sessions\\\d+\\BaseNamedObjects\\|\\RPC Control\\)') {
            $r.WritableByHighILAdmin   = $true
            $r.WritableByLowPriv       = $true
            $r.WritableByMediumILAdmin = $true
            $r.AclSource               = if ($HasNameNotFound) { "om-namespace-unbound" } else { "om-shared-section" }
            return $r
        }

        # Kernel Device Objects (\Device\<DriverName>): passive registry Security check + GLOBALROOT ACL check
        if ($TargetPath -match '(?i)^\\Device\\([^\\]+)') {
            $devName = $matches[1]
            $r.WritableByHighILAdmin = $true
            $r.AclSource = "device-object"
            try {
                $drvSecKey = Get-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$devName\Security" -ErrorAction SilentlyContinue
                if ($null -ne $drvSecKey) {
                    $sdBytes = $drvSecKey.GetValue("Security")
                    if ($sdBytes -is [byte[]] -and $sdBytes.Length -ge 20) {
                        $csd = New-Object System.Security.AccessControl.CommonSecurityDescriptor($false, $false, $sdBytes, 0)
                        foreach ($ace in $csd.DiscretionaryAcl) {
                            if ($ace -is [System.Security.AccessControl.KnownAce] -and $ace.AceType -eq [System.Security.AccessControl.AceType]::AccessAllowed) {
                                $sidVal = $ace.SecurityIdentifier.Value
                                $maskVal = [int]$ace.AccessMask
                                if (($maskVal -band 0x500C0006) -ne 0) {
                                    if ($script:_lowPrivSids -contains $sidVal) {
                                        $r.WritableByLowPriv = $true
                                        $r.WritableByMediumILAdmin = $true
                                        $r.AclSource = "device-registry-sd"
                                    }
                                    if (($script:_appContainerSids -contains $sidVal) -or $sidVal.StartsWith("S-1-15-3-")) {
                                        $r.WritableByAppContainer = $true
                                        $r.AclSource = "device-registry-sd"
                                    }
                                }
                            }
                        }
                    }
                }
            } catch {}
            return $r
        }

        # Registry — proper DACL parse + parent delete-recreate + ancestor walk (rev 3.2/3.4).
        if ($TargetPath -match '^(HKLM|HKCU|HKCR|HKU|HKCC|HKPD|HKEY_)') {
            $regResult = Get-RegistryDaclForPath -Path $TargetPath -Operation $Operation
            $r.AclSource = $regResult.Source
            if ($null -ne $regResult.Sec) {
                Invoke-DaclEvaluation -Acl $regResult.Sec -Result $r `
                    -UserContext $UserContext -IsContainer $true -IsRegistry $true
                if ($r.HasExplicitAppContainerAce -and $r.IntegrityLabel -ne "High" -and $r.IntegrityLabel -ne "System") {
                    $r.WritableByAppContainer = $true
                }
                if ($r.IntegrityLabel -eq "High" -or $r.IntegrityLabel -eq "System") {
                    $r.WritableByLowPriv       = $false
                    $r.WritableByMediumILAdmin = $false
                    $r.WritableByAppContainer  = $false
                    $r.CanCreateRegLink        = $false
                }

                # If a registry key is not directly writable (or to populate HasWritableAncestor / CanDeleteOrReplace):
                # 1. Check if the key itself can be deleted (CanDeleteSelf) and recreated via its parent key (CanCreateSubKey).
                # 2. Walk ancestor keys up to protected hive/system roots to detect writable/replaceable ancestor keys.
                $resolvedSub = $regResult.ResolvedSubkey
                if ($regResult.Source -eq "registry-ancestor" -and ($r.WritableByLowPriv -or $r.WritableByMediumILAdmin) -and -not (Test-TopLevelProtectedRegistryKey -Subkey $resolvedSub)) {
                    $r.HasWritableAncestor  = $true
                    $r.WritableAncestorPath = "$($regResult.RootName)\$resolvedSub"
                } elseif ($null -ne $regResult.Hive -and -not [string]::IsNullOrEmpty($resolvedSub) -and $regResult.RootName -ne "HKCU") {
                    $ancSub = $resolvedSub
                    $ancDepth = 0
                    $checkedImmediateParent = $false
                    while (-not [string]::IsNullOrEmpty($ancSub) -and $ancDepth -lt 12) {
                        $ls = $ancSub.LastIndexOf('\')
                        $parentSub = if ($ls -gt 0) { $ancSub.Substring(0, $ls) } else { "" }
                        if ([string]::IsNullOrEmpty($parentSub) -or (Test-TopLevelProtectedRegistryKey -Subkey $parentSub)) { break }
                        try {
                            $pKey = $regResult.Hive.OpenSubKey(
                                $parentSub,
                                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree,
                                [System.Security.AccessControl.RegistryRights]::ReadPermissions)
                            if ($pKey) {
                                try {
                                    $pSec = $pKey.GetAccessControl()
                                    $pEval = @{
                                        WritableByLowPriv         = $false
                                        WritableByMediumILAdmin   = $false
                                        WritableByHighILAdmin     = $false
                                        WritableByAppContainer    = $false
                                        HasExplicitAppContainerAce = $false
                                        CanWriteDacOrOwner        = $false
                                        CanWriteDacOrOwnerLow     = $false
                                        CanDeleteSelf             = $false
                                        CanDeleteSelfLow          = $false
                                        CanDeleteChild            = $false
                                        CanDeleteChildLow         = $false
                                        CanCreateFilesLow         = $false
                                        CanCreateDirsLow          = $false
                                        CanCreateFilesMed         = $false
                                        CanCreateDirsMed          = $false
                                        CanCreateSubKeyLow        = $false
                                        CanCreateSubKeyMed        = $false
                                        CanCreateRegLink          = $false
                                        IntegrityLabel            = "Default"
                                        OwnerSid                  = ""
                                        WritableServiceSids       = @()
                                        HasConditionalACE         = $false
                                        ConditionalACEPrincipals  = @()
                                        ConditionalACESddl        = ""
                                    }
                                    Invoke-DaclEvaluation -Acl $pSec -Result $pEval -UserContext $UserContext -IsContainer $true -IsRegistry $true
                                    if (-not $checkedImmediateParent) {
                                        $checkedImmediateParent = $true
                                        if (($r.CanDeleteSelfLow -or $pEval.CanWriteDacOrOwnerLow) -and ($pEval.CanCreateSubKeyLow -or $pEval.CanWriteDacOrOwnerLow)) {
                                            $r.CanDeleteOrReplace = $true
                                            if (-not $r.WritableByLowPriv) {
                                                $r.WritableByLowPriv       = $true
                                                $r.WritableByMediumILAdmin = $true
                                                $r.WritableByHighILAdmin   = $true
                                                $r.AclSource               = "registry-parent-delete-recreate"
                                            }
                                        } elseif (($r.CanDeleteSelf -or $pEval.CanWriteDacOrOwner) -and ($pEval.CanCreateSubKeyMed -or $pEval.CanCreateSubKeyLow -or $pEval.CanWriteDacOrOwner)) {
                                            $r.CanDeleteOrReplace = $true
                                            if (-not $r.WritableByMediumILAdmin) {
                                                $r.WritableByMediumILAdmin = $true
                                                $r.WritableByHighILAdmin   = $true
                                                $r.AclSource               = "registry-parent-delete-recreate"
                                            }
                                        }
                                    }
                                    if ($pEval.WritableByLowPriv -or $pEval.CanWriteDacOrOwnerLow -or $pEval.CanCreateRegLink) {
                                        $r.HasWritableAncestor  = $true
                                        $r.WritableAncestorPath = "$($regResult.RootName)\$parentSub"
                                        if (-not $r.WritableByLowPriv) {
                                            $r.WritableByLowPriv       = $true
                                            $r.WritableByMediumILAdmin = $true
                                            $r.WritableByHighILAdmin   = $true
                                            $r.AclSource               = "registry-ancestor-replaceable"
                                        }
                                        break
                                    }
                                } finally {
                                    $pKey.Close()
                                }
                            }
                        } catch {}
                        $ancSub = $parentSub
                        $ancDepth++
                    }
                }
            } else {
                if ($regResult.RootName -eq 'HKCU' -or $regResult.RootName -eq 'HKU') {
                    $r.WritableByLowPriv       = $true
                    $r.WritableByMediumILAdmin = $true
                    $r.WritableByHighILAdmin   = $true
                    $r.CanCreateRegLink        = $true
                } else {
                    $r.IntegrityLabel        = "High"
                    $r.WritableByHighILAdmin = $true
                }
            }
            return $r
        }

        # Filesystem: pick the right ACL bearer (100% read-only; NEVER opens or writes to files).
        $aclTarget = $null
        $treatAsExistingFile = $false
        $treatAsExistingDir  = $false
        $immediateParent = [System.IO.Path]::GetDirectoryName($TargetPath)
        $immExists = (-not [string]::IsNullOrWhiteSpace($immediateParent)) -and [System.IO.Directory]::Exists($immediateParent)
        if ([System.IO.File]::Exists($TargetPath)) {
            $aclTarget = $TargetPath
            $treatAsExistingFile = $true
            $r.AclSource = "exact-file"
        } elseif ([System.IO.Directory]::Exists($TargetPath)) {
            $aclTarget = $TargetPath
            $treatAsExistingDir = $true
            $r.AclSource = "exact-directory"
        } else {
            $dir = $immediateParent
            while (-not [string]::IsNullOrWhiteSpace($dir) -and -not [System.IO.Directory]::Exists($dir)) {
                $dir = [System.IO.Path]::GetDirectoryName($dir)
            }
            if ([string]::IsNullOrWhiteSpace($dir)) { return $r }
            $aclTarget = $dir
            $r.AclSource = "ancestor"
        }

        # Tag integrity label by path heuristic first
        foreach ($pat in $script:_highILPathPatterns) {
            if ($aclTarget -like ('*' + $pat + '*')) {
                $r.IntegrityLabel = "High"
                break
            }
        }
        if ($r.IntegrityLabel -eq "Default" -and $aclTarget -match '(?i)\\Windows\\?$') {
            $r.IntegrityLabel = "High"
        }

        # Pull DACL read-only
        $acl = $null
        try {
            $acl = Get-Acl -LiteralPath $aclTarget -ErrorAction Stop
        } catch {
            $r.AclSource = $r.AclSource + "-denied"
        }

        if ($null -ne $acl) {
            $isContainerAcl = [System.IO.Directory]::Exists($aclTarget)
            Invoke-DaclEvaluation -Acl $acl -Result $r `
                -UserContext $UserContext -IsContainer $isContainerAcl -IsRegistry $false

            # Query LABEL_SECURITY_INFORMATION (0x10) when IntegrityLabel is still Default
            if ($r.IntegrityLabel -eq "Default") {
                try {
                    $lblSddl = [Win32DeviceMap.DosDeviceHelper]::GetMandatoryLabelSddl($aclTarget, 1)
                    if ($lblSddl -match 'S:\([^)]*ML[^)]*;;;(LW|ME|HI|SI|S-1-16-\d+)\)') {
                        $mlTok = $matches[1]
                        if ($mlTok -eq 'SI' -or $mlTok -eq 'S-1-16-16384') { $r.IntegrityLabel = "System" }
                        elseif ($mlTok -eq 'HI' -or $mlTok -eq 'S-1-16-12288') { $r.IntegrityLabel = "High" }
                        elseif ($mlTok -eq 'LW' -or $mlTok -eq 'S-1-16-4096') {
                            $r.IntegrityLabel = "Low"
                            if ($r.WritableByLowPriv -or $r.HasExplicitAppContainerAce) { $r.WritableByAppContainer = $true }
                        }
                    }
                } catch {}
            }

            if ($r.IntegrityLabel -eq "High" -or $r.IntegrityLabel -eq "System") {
                $r.WritableByLowPriv       = $false
                $r.WritableByMediumILAdmin = $false
                $r.WritableByAppContainer  = $false
                $r.CanDeleteSelf           = $false
                $r.CanDeleteSelfLow        = $false
                $r.CanDeleteChild          = $false
                $r.CanDeleteChildLow       = $false
                $r.CanCreateFilesLow       = $false
                $r.CanCreateDirsLow        = $false
                $r.CanCreateFilesMed       = $false
                $r.CanCreateDirsMed        = $false
                $r.CanWriteDacOrOwner      = $false
                $r.CanWriteDacOrOwnerLow   = $false
            }

            # FP-8 Fix: When the target does not exist (AclSource = ancestor):
            # - For a file plant, require its immediate parent directory to currently exist ($immExists)
            #   and grant FILE_ADD_FILE (0x2). Do not credit a distant ancestor across a missing intermediate
            #   directory as direct file writability.
            if ($r.AclSource -eq "ancestor") {
                if ($immExists) {
                    if (-not ($r.CanCreateFilesLow -or $r.CanWriteDacOrOwnerLow)) {
                        $r.WritableByLowPriv = $false
                    }
                    if (-not ($r.CanCreateFilesMed -or $r.CanCreateFilesLow -or $r.CanWriteDacOrOwner)) {
                        $r.WritableByMediumILAdmin = $false
                    }
                } else {
                    # Immediate parent does not exist: file cannot be planted directly unless the closest existing
                    # non-root ancestor on a non-transient path grants BOTH CanCreateDirsLow (0x4) and CanCreateFilesLow (0x2).
                    $r.WritableByLowPriv       = $false
                    $r.WritableByMediumILAdmin = $false
                    $isTransientDeadTree = ($TargetPath -match '(?i)(\\Temp\\|\\TMP\\|\\INetCache\\|\\Cache\\|\\SquirrelTemp\\|\\app-\d+\.|\\\{?[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}?\\)')
                    $isUserProfileTarget = ($TargetPath -match '^(?i)[a-z]:\\Users\\(?!(Public|Default|Default User|All Users)\\)[^\\]+\\')
                    $isProtectedRootAnc  = (Test-TopLevelProtectedRoot -DirPath $aclTarget)
                    if ((-not $isTransientDeadTree) -and (-not $isUserProfileTarget) -and (-not $isProtectedRootAnc) -and (($r.CanCreateDirsLow -and $r.CanCreateFilesLow) -or $r.CanWriteDacOrOwnerLow)) {
                        $baseClean = $aclTarget.TrimEnd('\')
                        $relTail = if ($TargetPath.Length -gt $baseClean.Length) { $TargetPath.Substring($baseClean.Length).TrimStart('\') } else { "" }
                        $firstSeg = ($relTail -split '\\')[0]
                        $firstMissingDir = if ($firstSeg) { "$baseClean\$firstSeg" } else { $aclTarget }
                        $r.HasWritableAncestor     = $true
                        $r.WritableAncestorPath    = $firstMissingDir
                        $r.WritableByLowPriv       = $true
                        $r.WritableByMediumILAdmin = $true
                        $r.AclSource               = "create-missing-subtree-in-ancestor"
                    }
                }
            }
        }

        # Ancestor-Chain & Parent Delete-Recreate Walk (rev 3.4 / rev 4.0 FP-8 & FP-13 fixes, 100% read-only):
        # 1. Only set CanDeleteOrReplace when the existing file/directory is NOT already directly writable
        #    (so normal user-writable files with AclSource = exact-file are not mislabeled File_DeleteChild_Recreate).
        # 2. Do NOT overwrite WritableByLowPriv on an existing non-writable file inside a restrictive directory
        #    from a distant ancestor (stopping over-credit across restrictive intermediates).
        # 3. Track CanConvertDirToJunction separately so reparse/oplock/coercion rules can verify that a
        #    directory component is genuinely convertible to an NTFS mount point by a standard user.
        $r.CanConvertDirToJunction = (-not $immExists) -and $r.HasWritableAncestor
        if ($immExists -and -not (Test-TopLevelProtectedRoot -DirPath $immediateParent)) {
            $parentEval = Get-DirectoryWritabilityCached -DirPath $immediateParent -UserContext $UserContext
            if ($treatAsExistingFile) {
                if ((-not $r.WritableByLowPriv) -and ($r.CanDeleteSelfLow -or $parentEval.CanDeleteChildLow -or $parentEval.CanWriteDacOrOwnerLow) -and ($parentEval.CanCreateFilesLow -or $parentEval.CanWriteDacOrOwnerLow)) {
                    $r.CanDeleteOrReplace      = $true
                    $r.WritableByLowPriv       = $true
                    $r.WritableByMediumILAdmin = $true
                    $r.WritableByHighILAdmin   = $true
                    $r.AclSource               = "parent-delete-recreate"
                    if ($parentEval.WritableByAppContainer -and ($r.IntegrityLabel -eq "Low")) {
                        $r.WritableByAppContainer = $true
                    }
                } elseif ((-not $r.WritableByMediumILAdmin) -and ($r.CanDeleteSelf -or $parentEval.CanDeleteChild -or $parentEval.CanWriteDacOrOwner) -and ($parentEval.CanCreateFilesMed -or $parentEval.CanCreateFilesLow -or $parentEval.CanWriteDacOrOwner)) {
                    $r.CanDeleteOrReplace      = $true
                    $r.WritableByMediumILAdmin = $true
                    $r.WritableByHighILAdmin   = $true
                    $r.AclSource               = "parent-delete-recreate"
                }
            } elseif ($treatAsExistingDir -and -not (Test-TopLevelProtectedRoot -DirPath $TargetPath)) {
                if (($r.CanDeleteSelfLow -or $parentEval.CanDeleteChildLow -or $parentEval.CanWriteDacOrOwnerLow) -and ($parentEval.CanCreateDirsLow -or $parentEval.CanWriteDacOrOwnerLow)) {
                    $r.CanConvertDirToJunction = $true
                    $r.HasWritableAncestor     = $true
                    $r.WritableAncestorPath    = $TargetPath
                    if (-not $r.WritableByLowPriv) {
                        $r.CanDeleteOrReplace      = $true
                        $r.WritableByLowPriv       = $true
                        $r.WritableByMediumILAdmin = $true
                        $r.WritableByHighILAdmin   = $true
                        $r.AclSource               = "dir-delete-recreate"
                    }
                } elseif (($r.CanDeleteSelf -or $parentEval.CanDeleteChild -or $parentEval.CanWriteDacOrOwner) -and ($parentEval.CanCreateDirsMed -or $parentEval.CanCreateDirsLow -or $parentEval.CanWriteDacOrOwner)) {
                    $r.HasWritableAncestor  = $true
                    $r.WritableAncestorPath = $TargetPath
                    if (-not $r.WritableByMediumILAdmin) {
                        $r.CanDeleteOrReplace      = $true
                        $r.WritableByMediumILAdmin = $true
                        $r.WritableByHighILAdmin   = $true
                        $r.AclSource               = "dir-delete-recreate"
                    }
                }
            }
        }

        $ancDir = $immediateParent
        $ancDepth = 0
        while (-not [string]::IsNullOrWhiteSpace($ancDir) -and $ancDepth -lt 16) {
            if (Test-TopLevelProtectedRoot -DirPath $ancDir) { break }
            if ([System.IO.Directory]::Exists($ancDir)) {
                $ancEval = Get-DirectoryWritabilityCached -DirPath $ancDir -UserContext $UserContext
                $ancParent = [System.IO.Path]::GetDirectoryName($ancDir)
                $ancParentEval = if (-not [string]::IsNullOrWhiteSpace($ancParent) -and [System.IO.Directory]::Exists($ancParent)) {
                    Get-DirectoryWritabilityCached -DirPath $ancParent -UserContext $UserContext
                } else { $null }

                # A standard user can replace/convert an existing directory into a junction only if they hold
                # DELETE/WRITE_DAC on the directory (or FILE_DELETE_CHILD on its parent) AND FILE_ADD_SUBDIRECTORY on its parent.
                $canReplaceDirAsJunction = ($null -ne $ancParentEval) -and `
                              ($ancEval.CanDeleteSelfLow -or $ancEval.CanWriteDacOrOwnerLow -or $ancParentEval.CanDeleteChildLow -or $ancParentEval.CanWriteDacOrOwnerLow) -and `
                              ($ancParentEval.CanCreateDirsLow -or $ancParentEval.CanWriteDacOrOwnerLow)

                if ($canReplaceDirAsJunction) {
                    $r.HasWritableAncestor     = $true
                    $r.WritableAncestorPath    = $ancDir
                    $r.CanConvertDirToJunction = $true
                    break
                }
            }
            $ancDir = [System.IO.Path]::GetDirectoryName($ancDir)
            $ancDepth++
        }

        return $r
    } catch {
        $script:skippedErrors.Add([PSCustomObject]@{ Type = "Permission Evaluation Error"; Path = $TargetPath; Error = $_.Exception.Message })
        return $r
    }
}

# Return the lowest-privilege perspective at which the path is writable.
# That value is what the analyzer maps to LPE / Sandbox_Escape / UAC_Bypass / Admin_To_System.
function Get-LowestWritablePerspective {
    param([hashtable]$Writability)
    if ($Writability.WritableByLowPriv)       { return "LowPriv" }
    if ($Writability.WritableByAppContainer)  { return "AppContainer" }
    if ($Writability.WritableByMediumILAdmin) { return "MediumILAdmin" }
    if ($Writability.WritableByHighILAdmin)   { return "HighILAdmin" }
    return "None"
}
# READ-side evaluation for paths that are not writable from any perspective. Returns $null
# when the object does not exist on this host or the shared module is unavailable.
function Get-ReadPerspectiveForTracePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    if (-not $script:hasReadAccessModule) { return $null }
    if ($Path -match '^(?i)(HKLM|HKCU|HKCR|HKU|HKCC|HKPD|HKEY_)') {
        return Get-RegistryReadPerspectives -KeyPath $Path
    }
    try {
        if ([System.IO.File]::Exists($Path) -or [System.IO.Directory]::Exists($Path)) {
            return Get-FileReadPerspectives -Path $Path
        }
    } catch {}
    return $null
}
# Only evaluate the READ side for paths that could plausibly be a disclosure primitive.
# Without this gate a 1 GB trace would emit thousands of ordinary System32 reads.
function Test-ReadSurfaceCandidate {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $leaf = ''
    try { $leaf = [System.IO.Path]::GetFileName($Path) } catch { $leaf = '' }
    if ($leaf -match '^(?i)(SAM|SYSTEM|SECURITY|NTDS\.dit|unattend\.xml|autounattend\.xml|sysprep\.inf|Groups\.xml|web\.config|appsettings(\.[\w-]+)?\.json|applicationHost\.config|htpasswd|id_rsa|id_dsa|id_ecdsa|id_ed25519|\.git-credentials)$') { return $true }
    if ($Path -match '^(?i).*\.(rdp|kdbx|pfx|p12|pem)$') { return $true }
    if ($Path -match '^(?i)(HKLM|HKCU|HKCR|HKU|HKCC|HKPD)\\(.*\\)?(Winlogon|SNMP|VNC|Lsa|WDigest|Password|Credentials)(\\|$)') { return $true }
    if ($Path -match '^(?i)(\\Device\\|\\BaseNamedObjects\\|\\RPC Control\\|\\Sessions\\\d+\\BaseNamedObjects\\)') { return $true }
    return $false
}

# ── EXECUTION ────────────────────────────────────────────────────────────────

$counter = 0
$results = New-Object System.Collections.Generic.List[PSCustomObject]
$readSurfaces = New-Object System.Collections.Generic.List[PSCustomObject]
$deviceAccess = New-Object System.Collections.Generic.List[PSCustomObject]
$swTest = [System.Diagnostics.Stopwatch]::StartNew()

Write-Host "Current user context:" -ForegroundColor Cyan
Write-Host "  User:                     $($userContext.UserName) ($($userContext.UserSid))" -ForegroundColor DarkGray
Write-Host "  Process integrity level:  $($userContext.ProcessIntegrityLevel)" -ForegroundColor DarkGray
Write-Host "  Admin SID present:        $($userContext.IsAdminLatent) (latent)" -ForegroundColor DarkGray
Write-Host "  Admin SID active:         $($userContext.IsAdminElevated) (elevated)" -ForegroundColor DarkGray
if ($isAdminLatent -and -not $isAdminElevated) {
    Write-Host "  -> Split-token admin at medium IL. UAC-bypass research surface is in scope." -ForegroundColor DarkYellow
}

foreach ($canonical in $canonicalPaths) {
    if ($counter % 100 -eq 0 -or $counter -eq $totalCount) {
        Write-Progress -Activity "Testing Permissions" -Status "Testing: $canonical" -PercentComplete (($counter / [Math]::Max(1, $totalCount)) * 100)
        Write-Output "[PROGRESS] $counter / $totalCount Evaluating File/ACL Permissions..."
    }
    $counter++

    $rec = $pathProcessMap[$canonical]
    $displayPath = $rec.Path
    $bestEvt = $rec.BestEvent

    # Device access observation (HID collection or any non-volume device object). The trace is
    # the evidence: who opened/read which device. Device objects are NOT evaluated as writable
    # paths (their SCM service SD is unrelated to the object SD - FP-1) and nothing is scanned.
    if ($displayPath -match '(?i)(^\\\\\?\\HID#|^HID#|^\\Device\\(?!HarddiskVolume|NamedPipe|Mup))') {
        $devKey = ''
        if ($displayPath -match '(?i)(VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(&MI_[0-9A-F]{2})?(&COL[0-9A-F]{2})?)') { $devKey = $matches[1].ToUpperInvariant() }
        elseif ($displayPath -match '(?i)VID&([0-9A-F]{6,8})_PID&([0-9A-F]{4})') { $devKey = 'BT:VID&' + $matches[1].ToUpperInvariant() + '_PID&' + $matches[2].ToUpperInvariant() }
        elseif ($displayPath -match '(?i)(?:DEV_|_)([0-9A-F]{12})(?:\\|$)') { $devKey = 'BT:DEV_' + $matches[1].ToUpperInvariant() }
        $deviceAccess.Add([PSCustomObject]@{
            Path              = $displayPath
            DeviceKey         = $devKey
            Operations        = ($rec.Operations -join ', ')
            RelatedProcesses  = ($rec.Processes -join ', ')
            ProcessCount      = $rec.Processes.Count
            EventCount        = $rec.EventCount
            AnyRead           = [bool]$rec.AnyRead
            AnyPrivRead       = [bool]$rec.AnyPrivRead
            AnySystemRead     = [bool]$rec.AnySystemRead
            NonPrivilegedRead = [bool]$rec.AnyNonPrivRead
            HighestIntegrity  = $rec.HighestIntegrity
            Operation         = $bestEvt.Operation
            Result            = $bestEvt.Result
            Detail            = $bestEvt.Detail
            Integrity         = $bestEvt.Integrity
            TraceFile         = $traceFileName
            Timestamp         = $bestEvt.Time
        })
        continue
    }

    $writability = Get-PathWritability -TargetPath $displayPath -UserContext $userContext -HasNameNotFound ([bool]$rec.HasNameNotFound) -Operation ([string]$bestEvt.Operation)
    $lowestPersp = Get-LowestWritablePerspective -Writability $writability

    # Evaluate full multi-mechanism writability of any filesystem/UNC target referenced in Registry Data:
    $regDataTarget                     = ""
    $regDataTargetExists               = $false
    $regDataTargetWritableLow          = $false
    $regDataTargetWritableMed          = $false
    $regDataTargetWritableHigh         = $false
    $regDataTargetWritableAC           = $false
    $regDataTargetWritableFrom         = "None"
    $regDataTargetAclSource            = "none"
    $regDataTargetCanDeleteOrReplace   = $false
    $regDataTargetHasWritableAncestor  = $false
    $regDataTargetWritableAncestorPath = ""
    $regDataTargetCanWriteDacOrOwner   = $false

    if ($rec.RegistryDataPaths.Count -gt 0) {
        $bestRdpRank = 99
        foreach ($rdp in $rec.RegistryDataPaths) {
            if ([string]::IsNullOrWhiteSpace($rdp)) { continue }
            $rdpExists = ([System.IO.File]::Exists($rdp) -or [System.IO.Directory]::Exists($rdp))
            $rdpW = Get-PathWritability -TargetPath $rdp -UserContext $userContext -HasNameNotFound (-not $rdpExists)
            $rdpPersp = Get-LowestWritablePerspective -Writability $rdpW
            $rdpRank = switch ($rdpPersp) {
                "LowPriv"       { 1 }
                "AppContainer"  { 2 }
                "MediumILAdmin" { 3 }
                "HighILAdmin"   { 4 }
                default         { 99 }
            }
            if ($rdpRank -lt $bestRdpRank -or [string]::IsNullOrEmpty($regDataTarget)) {
                $bestRdpRank                       = $rdpRank
                $regDataTarget                     = $rdp
                $regDataTargetExists               = $rdpExists
                $regDataTargetWritableLow          = [bool]$rdpW.WritableByLowPriv
                $regDataTargetWritableMed          = [bool]$rdpW.WritableByMediumILAdmin
                $regDataTargetWritableHigh         = [bool]$rdpW.WritableByHighILAdmin
                $regDataTargetWritableAC           = [bool]$rdpW.WritableByAppContainer
                $regDataTargetWritableFrom         = $rdpPersp
                $regDataTargetAclSource            = $rdpW.AclSource
                $regDataTargetCanDeleteOrReplace   = [bool]$rdpW.CanDeleteOrReplace
                $regDataTargetHasWritableAncestor  = [bool]$rdpW.HasWritableAncestor
                $regDataTargetWritableAncestorPath = $rdpW.WritableAncestorPath
                $regDataTargetCanWriteDacOrOwner   = [bool]$rdpW.CanWriteDacOrOwner
            }
        }
    }

    # READ-side evaluation. It is independent of writability: a secret can be admin-writable
    # (so it never reaches the write feed as a "low-priv plant") while still being readable by
    # a standard user, which is the disclosure primitive we care about. Gated to plausible
    # disclosure paths so a 1 GB trace does not emit thousands of ordinary reads.
    $notWritableAnywhere = ($lowestPersp -eq "None" -and $regDataTargetWritableFrom -eq "None" -and (@($writability.WritableServiceSids).Count -eq 0))
    $readOnlySurface = $false
    $readPersp = $null
    if ($hasReadAccessModule -and (Test-ReadSurfaceCandidate -Path $displayPath)) {
        $readPersp = Get-ReadPerspectiveForTracePath -Path $displayPath
        if ($null -ne $readPersp -and $readPersp.ReadableFrom -ne 'None') { $readOnlySurface = $true }
    }
    if ($notWritableAnywhere -and -not $readOnlySurface) { continue }

    # Whether the running token can ACTUALLY write (informational; depends on
    # current process IL + admin status).
    $currentCanWrite = $false
    if ($processIntegrity -eq "High" -or $processIntegrity -eq "System") {
        $currentCanWrite = $writability.WritableByHighILAdmin
    } elseif ($isAdminLatent) {
        $currentCanWrite = $writability.WritableByMediumILAdmin
    } else {
        $currentCanWrite = $writability.WritableByLowPriv
    }

    $relatedProcesses = ($rec.Processes -join ", ")
    $operationsList   = ($rec.Operations -join ", ")
    $cmdLineEntries = @()
    foreach ($pn in $rec.Processes) {
        if ($null -ne $processLineageMap -and $processLineageMap.ContainsKey($pn)) {
            $cmdLineEntries += "$pn`: $($processLineageMap[$pn])"
        }
    }
    $processCommandLines     = ($cmdLineEntries -join " | ")
    $regDataPathList         = ($rec.RegistryDataPaths -join "; ")
    $hasVerifyThenLoad       = ([bool]$rec.HasVerifyThenLoad -or ([bool]$rec.HasReadOrCheckOp -and [bool]$rec.HasLoadOrExecOp))
    $hasReparseCheckThenUse  = [bool]$rec.HasReparseCheckThenUse

    # User-only-consumed filter: every observed process is the current user's
    # own session and no privileged actor touches the path. The redirect
    # cannot reach anywhere the user couldn't reach already.
    $userOnlyConsumer = (-not $rec.AnyPrivWrite) -and (-not $rec.AnyPrivRead)
    $allOpenRP   = ($rec.OpenEventCount -gt 0) -and $rec.AllOpenReparsePoint
    $allOpenLink = ($rec.RegOpenEventCount -gt 0) -and $rec.AllOpenLink

    $record = [PSCustomObject]@{
        Path                    = $displayPath
        CanonicalPath           = $canonical
        FileExists              = ([System.IO.Directory]::Exists($displayPath) -or [System.IO.File]::Exists($displayPath))
        RelatedProcesses        = $relatedProcesses
        ProcessCommandLines     = $processCommandLines
        Operations              = $operationsList
        EventCount              = $rec.EventCount
        TraceFile               = $traceFileName
        Timestamp               = $bestEvt.Time
        Operation               = $bestEvt.Operation
        Result                  = $bestEvt.Result
        Detail                  = $bestEvt.Detail
        Integrity               = $bestEvt.Integrity
        HighestIntegrity        = $rec.HighestIntegrity
        Impersonating           = $bestEvt.Impersonating
        BestProcess             = $bestEvt.ProcessName
        DesiredAccess           = $bestEvt.DesiredAccess
        Disposition             = $bestEvt.Disposition
        ShareMode               = $bestEvt.ShareMode
        SqosLevel               = $bestEvt.SqosLevel
        IsPagingIO              = [bool]$bestEvt.IsPagingIO
        OpenReparsePoint        = [bool]$bestEvt.OpenReparsePoint
        OpenLink                = [bool]$bestEvt.OpenLink
        DeleteOnClose           = [bool]$bestEvt.DeleteOnClose
        OpenForBackup           = [bool]$bestEvt.OpenForBackup
        IsKernelAttribution     = [bool]$bestEvt.IsKernelOrCacheManager
        IoctlCode               = $bestEvt.IoctlCode
        IoctlAccess             = $bestEvt.IoctlAccess
        IoctlFunction           = $bestEvt.IoctlFunction
        IsFileAnyAccessIoctl    = ([string]$bestEvt.IoctlAccess -eq '0')
        AnyWrite                = $rec.AnyWrite
        AnyRead                 = $rec.AnyRead
        AnyPrivWrite            = $rec.AnyPrivWrite
        AnyPrivRead             = $rec.AnyPrivRead
        AnySystemWrite          = [bool]$rec.AnySystemWrite
        AnySystemRead           = [bool]$rec.AnySystemRead
        AnyPrivExecuteOrLoad    = [bool]$rec.AnyPrivExecuteOrLoad
        AnySystemExecuteOrLoad  = [bool]$rec.AnySystemExecuteOrLoad
        AnyImpersonating        = $rec.AnyImpersonating
        AnyOpenReparsePoint     = $rec.AnyOpenReparsePoint
        AllOpenReparsePoint     = [bool]$allOpenRP
        AnyOpenLink             = $rec.AnyOpenLink
        AllOpenLink             = [bool]$allOpenLink
        AnyPagingIO             = $rec.AnyPagingIO
        HasDeleteOp             = [bool]$rec.HasDeleteOp
        HasSetSecurityOp        = [bool]$rec.HasSetSecurityOp
        HasRenameOp             = [bool]$rec.HasRenameOp
        HasOpenForBackup        = [bool]$rec.HasOpenForBackup
        HasBufferOverflow       = [bool]$rec.HasBufferOverflow
        HasSharedWriteOrDelete  = [bool]$rec.HasSharedWriteOrDelete
        HasVerifyThenLoad       = [bool]$hasVerifyThenLoad
        HasReparseCheckThenUse  = [bool]$hasReparseCheckThenUse
        RegistryDataPath        = $regDataPathList
        RegistryDataTarget                     = $regDataTarget
        RegistryDataTargetExists               = [bool]$regDataTargetExists
        RegistryDataTargetWritableByLowPriv    = [bool]$regDataTargetWritableLow
        RegistryDataTargetWritableByMediumILAdmin = [bool]$regDataTargetWritableMed
        RegistryDataTargetWritableByHighILAdmin = [bool]$regDataTargetWritableHigh
        RegistryDataTargetWritableByAppContainer = [bool]$regDataTargetWritableAC
        RegistryDataTargetWritableFrom         = $regDataTargetWritableFrom
        RegistryDataTargetAclSource            = $regDataTargetAclSource
        RegistryDataTargetCanDeleteOrReplace   = [bool]$regDataTargetCanDeleteOrReplace
        RegistryDataTargetHasWritableAncestor  = [bool]$regDataTargetHasWritableAncestor
        RegistryDataTargetWritableAncestorPath = $regDataTargetWritableAncestorPath
        RegistryDataTargetCanWriteDacOrOwner   = [bool]$regDataTargetCanWriteDacOrOwner
        IsUserOnlyConsumer      = $userOnlyConsumer
        # Perspective-aware writability (rev 3 / rev 3.4)
        WritableByLowPriv       = $writability.WritableByLowPriv
        WritableByMediumILAdmin = $writability.WritableByMediumILAdmin
        WritableByHighILAdmin   = $writability.WritableByHighILAdmin
        WritableByAppContainer  = [bool]$writability.WritableByAppContainer
        WritableFrom            = $lowestPersp
        CanWriteDacOrOwner      = [bool]$writability.CanWriteDacOrOwner
        CanDeleteSelf           = [bool]$writability.CanDeleteSelf
        CanDeleteChild          = [bool]$writability.CanDeleteChild
        CanDeleteOrReplace      = [bool]$writability.CanDeleteOrReplace
        CanConvertDirToJunction = [bool]$writability.CanConvertDirToJunction
        HasWritableAncestor     = [bool]$writability.HasWritableAncestor
        WritableAncestorPath    = $writability.WritableAncestorPath
        CanCreateRegLink        = [bool]$writability.CanCreateRegLink
        CanCreatePipeInstance   = [bool]$writability.CanCreatePipeInstance
        CanWritePipeClient      = [bool]$writability.CanWritePipeClient
        OwnerSid                = $writability.OwnerSid
        WritableServiceSids     = @($writability.WritableServiceSids)
        IntegrityLabel          = $writability.IntegrityLabel
        AclSource               = $writability.AclSource
        HasConditionalACE        = [bool]$writability.HasConditionalACE
        ConditionalACEPrincipals = @($writability.ConditionalACEPrincipals)
        ConditionalACESddl       = $writability.ConditionalACESddl
        # Read-side perspective (populated only when the path is not writable anywhere)
        ReadableByLowPriv       = if ($readPersp) { [bool]$readPersp.ReadableByLowPriv } else { $false }
        ReadableByMediumILAdmin = if ($readPersp) { [bool]$readPersp.ReadableByMediumILAdmin } else { $false }
        ReadableByHighILAdmin   = if ($readPersp) { [bool]$readPersp.ReadableByHighILAdmin } else { $false }
        ReadableByAppContainer  = if ($readPersp) { [bool]$readPersp.ReadableByAppContainer } else { $false }
        ReadableFrom            = if ($readPersp) { $readPersp.ReadableFrom } else { 'None' }
        IsReadOnlySurface       = $notWritableAnywhere
        # Current-user context for the analyzer
        CurrentUserSid          = $userContext.UserSid
        CurrentUserIsAdminLatent   = $userContext.IsAdminLatent
        CurrentUserIsAdminElevated = $userContext.IsAdminElevated
        CurrentUserCanWrite     = $currentCanWrite
        CurrentProcessIntegrity = $userContext.ProcessIntegrityLevel
    }
    if ($notWritableAnywhere) { $readSurfaces.Add($record) } else { $results.Add($record) }
    if ($readOnlySurface -and -not $notWritableAnywhere) {
        # Admin-writable but low-priv-readable: keep the read surface in its own feed.
        $readSurfaces.Add($record)
    }
}
Write-Progress -Activity "Testing Permissions" -Completed
$swTest.Stop()

Write-Host "Process Complete in $($swTest.Elapsed.TotalSeconds.ToString('0.00'))s. $( $results.Count ) writable paths found." -ForegroundColor Green
$conditionalCount = @($results | Where-Object { $_.HasConditionalACE }).Count
if ($conditionalCount -gt 0) {
    Write-Host "  - $conditionalCount path(s) had conditional/callback ACEs (Microsoft-restricted by SKU/capability/AppID). See HasConditionalACE / ConditionalACEPrincipals / ConditionalACESddl." -ForegroundColor DarkYellow
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$pluginDir = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $scriptDir))
$outFolder = if (-not [string]::IsNullOrWhiteSpace($OutputPath)) { $OutputPath } else { $pluginDir }
if (-not (Test-Path $outFolder)) { New-Item -ItemType Directory -Force -Path $outFolder | Out-Null }

$jsonPath = Join-Path $outFolder "writable_paths.json"
if ($results.Count -eq 0) {
    "[]" | Out-File $jsonPath -Encoding UTF8
    Write-Host "No writable paths found. Exported empty array to $jsonPath" -ForegroundColor Yellow
} else {
    ConvertTo-Json -InputObject @($results) -Depth 4 | Out-File $jsonPath -Encoding UTF8
    Write-Host "Exported RAW results to $jsonPath" -ForegroundColor Green
}
# Device access observations (HID collections / device objects touched by processes in the trace).
$devJsonPath = Join-Path $outFolder "device_access.json"
if ($deviceAccess.Count -eq 0) {
    "[]" | Out-File $devJsonPath -Encoding UTF8
} else {
    ConvertTo-Json -InputObject @($deviceAccess) -Depth 4 | Out-File $devJsonPath -Encoding UTF8
    Write-Host "Exported $($deviceAccess.Count) device access observation(s) to $devJsonPath" -ForegroundColor Green
}

# Read-only surfaces (not writable anywhere, but readable by a non-admin principal).
$readJsonPath = Join-Path $outFolder "read_surfaces.json"
if ($readSurfaces.Count -eq 0) {
    "[]" | Out-File $readJsonPath -Encoding UTF8
} else {
    ConvertTo-Json -InputObject @($readSurfaces) -Depth 4 | Out-File $readJsonPath -Encoding UTF8
    Write-Host "Exported $($readSurfaces.Count) read-only surface(s) to $readJsonPath" -ForegroundColor Green
}

if ($script:skippedErrors.Count -gt 0) {
    $errJsonPath = Join-Path $outFolder "parsing_errors.json"
    $uniqueErrors = @($script:skippedErrors | Group-Object Error | Select-Object Name, Count, @{Name="SampleDetails"; Expression={$_.Group[0].Details}}, @{Name="SamplePath"; Expression={$_.Group[0].Path}}, @{Name="Type"; Expression={$_.Group[0].Type}})
    ConvertTo-Json -InputObject $uniqueErrors -Depth 3 | Out-File $errJsonPath -Encoding UTF8
    Write-Host "[!] Logged $($script:skippedErrors.Count) unhandled errors (grouped to $($uniqueErrors.Count) unique patterns) to $errJsonPath" -ForegroundColor Yellow
}

if ($results.Count -gt 0 -and -not $Silent) {
    $results | Out-GridView -Title "RAW Writable Paths and Associated Processes"
}

Write-Host "[!] INSTRUCTION: Writable paths extracted. Agent should invoke 'Analyze-ExecutionLeads' skill now." -ForegroundColor Magenta
