using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.Versioning;
using System.Threading;

namespace KetworkScanner.Platform
{
    // /proc/net/arp 를 읽어 MAC을 조회한다(Android 10+에서 /proc/net/arp 접근이 막히면 `ip -4 neigh show`로 폴백).
    // 대역 스캔 중 수천 번 연속 호출될 때 매번 파일을 다시 읽지 않도록 짧은(500ms) 테이블 스냅샷 캐시를 둔다.
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("android")]
    public sealed class LinuxProcArpResolver : IArpResolver
    {
        private const string ProcArpPath = "/proc/net/arp";
        private const int AtfCom = 0x2;
        private const long CacheTtlMs = 500;

        private sealed record CacheSnapshot(long TickCount64, Dictionary<string, string> Table);
        private CacheSnapshot? _cache;

        public string? Resolve(string ipv4)
        {
            try
            {
                if (!IPAddress.TryParse(ipv4, out _)) return null;
                Dictionary<string, string> table = GetOrLoadTable();
                return table.TryGetValue(ipv4, out string? mac) ? mac : null;
            }
            catch
            {
                return null;
            }
        }

        private Dictionary<string, string> GetOrLoadTable()
        {
            long now = Environment.TickCount64;
            CacheSnapshot? snap = Volatile.Read(ref _cache);
            if (snap != null && now - snap.TickCount64 < CacheTtlMs) return snap.Table;

            Dictionary<string, string> built = LoadTable();
            Volatile.Write(ref _cache, new CacheSnapshot(now, built));
            return built;
        }

        private static Dictionary<string, string> LoadTable()
        {
            try
            {
                if (File.Exists(ProcArpPath))
                {
                    Dictionary<string, string> proc = ParseTable(File.ReadAllText(ProcArpPath));
                    if (proc.Count > 0) return proc;
                }
            }
            catch
            {
                // Android 10+ SELinux 제한 등: 아래 ip neigh 폴백 시도
            }

            return ParseIpNeighTable(TryReadIpNeigh());
        }

        // 파일 텍스트 전체를 IP -> MAC 사전으로 변환한다.
        internal static Dictionary<string, string> ParseTable(string procArpText)
        {
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(procArpText)) return map;

            string[] lines = procArpText.Split('\n');
            for (int i = 1; i < lines.Length; i++)
            {
                string[] cols = lines[i].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 4) continue;
                if (!TryParseHexFlags(cols[2], out int flags) || (flags & AtfCom) == 0) continue;
                string? mac = MacFormat.FromText(cols[3]);
                if (!string.IsNullOrEmpty(mac)) map[cols[0]] = mac;
            }
            return map;
        }

        internal static Dictionary<string, string> ParseIpNeighTable(string ipNeighText)
        {
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(ipNeighText)) return map;

            foreach (string line in ipNeighText.Split('\n'))
            {
                string[] cols = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 4) continue;
                string ip = cols[0];
                string macText = "";
                bool failed = false;
                for (int i = 1; i < cols.Length; i++)
                {
                    if (cols[i] == "lladdr" && i + 1 < cols.Length) macText = cols[++i];
                    else if (cols[i] is "FAILED" or "INCOMPLETE") failed = true;
                }
                if (failed || macText.Length == 0) continue;
                string? mac = MacFormat.FromText(macText);
                if (!string.IsNullOrEmpty(mac)) map[ip] = mac;
            }
            return map;
        }

        private static string TryReadIpNeigh()
        {
            try
            {
                var psi = new ProcessStartInfo("ip", "-4 neigh show")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                using Process? p = Process.Start(psi);
                if (p == null) return "";
                string output = p.StandardOutput.ReadToEnd();
                if (!p.WaitForExit(1500)) { try { p.Kill(); } catch { } }
                return output;
            }
            catch
            {
                return "";
            }
        }

        // 파일 텍스트에서 ip 에 해당하는 완료된 항목의 MAC을 찾는다. 테스트용으로 분리.
        internal static string? FindMac(string procArpText, string ipv4)
            => ParseTable(procArpText).TryGetValue(ipv4, out string? mac) ? mac : null;

        private static bool TryParseHexFlags(string s, out int flags)
        {
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s.Substring(2);
            return int.TryParse(s, System.Globalization.NumberStyles.HexNumber, null, out flags);
        }
    }
}
