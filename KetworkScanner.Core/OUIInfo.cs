using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace KetworkScanner
{
    // MAC 주소 → 제조사. IEEE의 세 레지스트리를 모두 본다:
    //   MA-L(24비트, ouiinfo.ini = oui.txt), MA-M(28비트, ouiinfo-mam.ini = mam.txt), MA-S(36비트, ouiinfo-mas.ini = oui36.txt).
    // 작은 제조사는 MA-M/MA-S 블록만 가진 경우가 많아 MA-L만 보면 빈칸이 된다. 긴 블록부터(MA-S → MA-M → MA-L) 찾는다.
    // 두 번째 16진수의 비트1이 켜진 주소(x2/x6/xA/xE)는 로컬 관리(랜덤) MAC이라 제조사를 알 수 없고, 그 사실을 표시한다.
    // 불변 스냅샷 교체(Volatile)로 스캔 중 참조 데이터가 갱신돼도 락 없이 스레드 안전하며, 조회 시 힙 할당이 없다.
    public class OUIInfo
    {
        public static Action<string>? OnError { get; set; }

        public const string MalFileName = "ouiinfo.ini";
        public const string MamFileName = "ouiinfo-mam.ini";
        public const string MasFileName = "ouiinfo-mas.ini";

        private sealed class TableSnapshot
        {
            public static readonly TableSnapshot Empty = new(
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

            public readonly Dictionary<string, string> Mal;
            public readonly Dictionary<string, string> Mam;
            public readonly Dictionary<string, string> Mas;

            public TableSnapshot(Dictionary<string, string> mal, Dictionary<string, string> mam, Dictionary<string, string> mas)
            {
                Mal = mal;
                Mam = mam;
                Mas = mas;
            }

            public int Count => Mal.Count + Mam.Count + Mas.Count;
        }

        private TableSnapshot _snapshot = TableSnapshot.Empty;

        public int Count => Volatile.Read(ref _snapshot).Count;

        // 참조 데이터가 갱신되면 다시 호출해도 된다(새 테이블을 완성한 뒤 원자적으로 교체한다).
        public void LoadInfo()
        {
            var mal = new Dictionary<string, string>(36000, StringComparer.OrdinalIgnoreCase);
            var mam = new Dictionary<string, string>(6000, StringComparer.OrdinalIgnoreCase);
            var mas = new Dictionary<string, string>(6000, StringComparer.OrdinalIgnoreCase);
            LoadFile(MalFileName, mal, 0, required: true);
            LoadFile(MamFileName, mam, 1, required: false);
            LoadFile(MasFileName, mas, 3, required: false);
            Volatile.Write(ref _snapshot, new TableSnapshot(mal, mam, mas));
        }

        // IEEE 텍스트 형식: "AB-CD-EF   (hex)  Vendor" 다음 줄 "123000-123FFF  (base 16)  Vendor".
        // MA-L은 (hex) 줄만으로 충분하고, MA-M/MA-S는 (base 16) 범위의 앞 extraHex 자리(1/3)를 접두어에 덧붙여 키를 만든다.
        private static void LoadFile(string fileName, Dictionary<string, string> table, int extraHex, bool required)
        {
            string path = DataPaths.Resolve(fileName);
            if (!File.Exists(path))
            {
                if (required) OnError?.Invoke(string.Format(Localization.T("msg.store.loadfailed"), fileName, "not found"));
                return;
            }

            Span<char> prefixBuf = stackalloc char[12];
            int prefixLen = 0;
            string? vendor = null;
            try
            {
                foreach (string line in File.ReadLines(path, Encoding.UTF8))
                {
                    ReadOnlySpan<char> span = line.AsSpan();
                    int hex = span.IndexOf("(hex)".AsSpan(), StringComparison.Ordinal);
                    if (hex > 0)
                    {
                        prefixLen = NormalizeToSpan(span.Slice(0, hex), prefixBuf);
                        ReadOnlySpan<char> vendorSpan = span.Slice(hex + 5).Trim();
                        vendor = vendorSpan.Length > 0 ? vendorSpan.ToString() : null;
                        if (extraHex == 0 && prefixLen == 6 && vendor != null)
                            table[new string(prefixBuf.Slice(0, 6))] = vendor;
                        continue;
                    }

                    if (extraHex == 0 || prefixLen != 6 || vendor == null) continue;
                    int b16 = span.IndexOf("(base 16)".AsSpan(), StringComparison.Ordinal);
                    if (b16 <= 0) continue;
                    ReadOnlySpan<char> range = span.Slice(0, b16).Trim();
                    int dash = range.IndexOf('-');
                    ReadOnlySpan<char> start = dash > 0 ? range.Slice(0, dash) : range;
                    if (start.Length >= extraHex)
                    {
                        for (int i = 0; i < extraHex; i++) prefixBuf[6 + i] = char.ToUpperInvariant(start[i]);
                        table[new string(prefixBuf.Slice(0, 6 + extraHex))] = vendor;
                    }
                    prefixLen = 0;
                }
            }
            catch (Exception ex)
            {
                OnError?.Invoke(string.Format(Localization.T("msg.parse.skipped"), fileName, ex.Message));
            }
        }

        public string GetVender(string? mac)
        {
            if (string.IsNullOrEmpty(mac)) return "";
            Span<char> hex = stackalloc char[16];
            int len = NormalizeToSpan(mac.AsSpan(), hex);
            if (len < 6) return "";

            ReadOnlySpan<char> normalized = hex.Slice(0, len);
            TableSnapshot snap = Volatile.Read(ref _snapshot);

            if (len >= 9 && snap.Mas.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(normalized.Slice(0, 9), out string? s)) return s;
            if (len >= 7 && snap.Mam.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(normalized.Slice(0, 7), out string? m)) return m;
            if (snap.Mal.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(normalized.Slice(0, 6), out string? l)) return l;

            return IsLocallyAdministered(normalized) ? Localization.T("vendor.private") : "";
        }

        // 두 번째 16진수의 비트 1(0x02)이 켜져 있으면 로컬 관리 주소 — 폰/노트북의 랜덤 MAC, VM 등.
        public static bool IsLocallyAdministered(string macHex)
            => macHex != null && IsLocallyAdministered(macHex.AsSpan());

        public static bool IsLocallyAdministered(ReadOnlySpan<char> macHex)
        {
            if (macHex.Length < 2) return false;
            int nibble = HexValue(macHex[1]);
            return nibble >= 0 && (nibble & 0x2) != 0;
        }

        public bool IsValidMac(string? mac)
        {
            if (string.IsNullOrEmpty(mac)) return false;
            int count = 0;
            foreach (char c in mac)
            {
                if (HexValue(c) >= 0 && ++count >= 6) return true;
            }
            return false;
        }

        private static int NormalizeToSpan(ReadOnlySpan<char> mac, Span<char> dst)
        {
            int n = 0;
            foreach (char c in mac)
            {
                if (HexValue(c) < 0) continue;
                if (n < dst.Length) dst[n] = char.ToUpperInvariant(c);
                n++;
            }
            return Math.Min(n, dst.Length);
        }

        private static int HexValue(char c) => c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            >= 'A' and <= 'F' => c - 'A' + 10,
            _ => -1,
        };
    }
}
