using System.Collections.Generic;

namespace KetworkScanner
{
    // OS 계열 추정. 확실한 식별(SNMP/NetBIOS/mDNS 힌트)이 있으면 그것을, 없으면 제조사·호스트명·열린 포트·TTL을 순서대로 본다.
    // TTL만으로는 폰/프린터/IoT가 전부 "Linux"로 보이고 Windows 외엔 구분이 안 되므로 마지막 근거로만 쓴다. 참고용 태그다.
    public static class OsGuesser
    {
        public static string FromTtl(int ttl)
        {
            if (ttl <= 0) return "";
            if (ttl <= 64) return "Linux/Unix";
            if (ttl <= 128) return "Windows";
            return Localization.T("dev.network");
        }

        public static string Guess(int ttl, string? vendor, string? openPorts, string? hostName, string? identityHint)
        {
            if (!string.IsNullOrWhiteSpace(identityHint)) return identityHint;

            string v = vendor ?? "";
            string n = hostName ?? "";
            static bool Has(string s, string sub) => s.Contains(sub, System.StringComparison.OrdinalIgnoreCase);
            static bool Starts(string s, string pre) => s.StartsWith(pre, System.StringComparison.OrdinalIgnoreCase);
            bool HasPort(int p) => Network.ProbeExtensions.ContainsPort(openPorts, p);

            // 호스트명에 드러나는 기기(가장 구체적)
            if (n.Length > 0)
            {
                if (Has(n, "iphone")) return "iOS";
                if (Has(n, "ipad")) return "iPadOS";
                if (Has(n, "macbook") || Has(n, "imac") || Has(n, "mac-mini") || Has(n, "macmini") || Has(n, "mac-studio")) return "macOS";
                if (Has(n, "android") || Has(n, "galaxy")) return "Android";
                if (Starts(n, "desktop-") || Starts(n, "laptop-") || Starts(n, "win-")) return "Windows";
                if (Has(n, "raspberrypi") || Starts(n, "pi-") || Has(n, "ubuntu") || Has(n, "debian") || Has(n, "centos")) return "Linux";
            }

            // 포트 조합(서비스로 드러나는 OS)
            if (!string.IsNullOrEmpty(openPorts))
            {
                if (HasPort(62078)) return "iOS";                                   // lockdownd
                if (HasPort(5555) && !HasPort(445)) return "Android";               // adb
                if (HasPort(3389) || HasPort(135) || (HasPort(445) && !HasPort(22))) return "Windows";
                if (HasPort(548) || (HasPort(5000) && HasPort(7000))) return "macOS"; // AFP / AirPlay
                if (HasPort(9100) || HasPort(515) || HasPort(631)) return Localization.T("os.printer");
            }

            // 제조사
            if (v.Length > 0)
            {
                if (Has(v, "apple"))
                {
                    if (ttl > 0 && ttl <= 64 && HasPort(22)) return "macOS";
                    return "iOS/macOS";
                }
                if (Has(v, "samsung")) return ttl > 64 && ttl <= 128 ? "Windows" : "Android/Tizen";
                if (Has(v, "raspberry")) return "Linux";
                if (Has(v, "microsoft")) return "Windows";
                if (Has(v, "google")) return "Android/Google";
                if (Has(v, "amazon")) return "Fire OS/Linux";
                if (Has(v, "espressif") || Has(v, "texas instrument") || Has(v, "tuya") || Has(v, "shenzhen")) return Localization.T("os.embedded");
                if (Has(v, "hikvision") || Has(v, "dahua")) return Localization.T("os.embedded");
                if (Has(v, "cisco") || Has(v, "juniper") || Has(v, "mikrotik") || Has(v, "ubiquiti") || Has(v, "tp-link")
                    || Has(v, "netgear") || Has(v, "d-link") || Has(v, "zyxel") || Has(v, "aruba") || Has(v, "hfr")) return Localization.T("dev.network");
                if (Has(v, "hewlett") || Has(v, "canon") || Has(v, "epson") || Has(v, "brother") || Has(v, "lexmark")) return Localization.T("os.printer");
            }

            // 마지막으로 TTL
            if (ttl > 0 && ttl <= 64 && (HasPort(22) || HasPort(111) || HasPort(2049))) return "Linux/Unix";
            return FromTtl(ttl);
        }
    }
}
