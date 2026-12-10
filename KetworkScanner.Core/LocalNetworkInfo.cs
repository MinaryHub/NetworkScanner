using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace KetworkScanner
{
    // 설치된 기기가 속한 로컬 서브넷을 감지해 최초 실행 시 기본 대역이나 설정의 "현재 네트워크 감지" 버튼에 제공한다.
    public static class LocalNetworkInfo
    {
        public static ScanRangeInfo? GetLocalSubnetRange() => GetAllLocalSubnetRanges().FirstOrDefault();

        // 활성 비루프백/비터널 IPv4 인터페이스의 서브넷을 모두 돌려준다(기본 게이트웨이가 있는 Wi-Fi/이더넷 우선).
        // Android 등의 가상 셀룰러/VPN 인터페이스에서 GetIPProperties가 던져도 나머지 인터페이스는 정상 감지한다.
        public static IReadOnlyList<ScanRangeInfo> GetAllLocalSubnetRanges()
        {
            var found = new List<(int Priority, ScanRangeInfo Range)>();
            var seen = new HashSet<string>(StringComparer.Ordinal);

            NetworkInterface[] interfaces;
            try { interfaces = NetworkInterface.GetAllNetworkInterfaces(); }
            catch { return Array.Empty<ScanRangeInfo>(); }

            foreach (NetworkInterface nic in interfaces)
            {
                try
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

                    IPInterfaceProperties props = nic.GetIPProperties();
                    bool hasIpv4Gateway = false;
                    try
                    {
                        hasIpv4Gateway = props.GatewayAddresses.Any(g =>
                            g.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(g.Address));
                    }
                    catch { }

                    foreach (UnicastIPAddressInformation addr in props.UnicastAddresses)
                    {
                        if (addr.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (IPAddress.IsLoopback(addr.Address)) continue;

                        IPAddress? maskAddr = null;
                        try { maskAddr = addr.IPv4Mask; } catch { }
                        uint mask = maskAddr != null ? IPRangeUtil.ToUInt32(maskAddr) : 0;
                        if (mask == 0 && addr.PrefixLength is > 0 and < 32)
                            mask = 0xFFFFFFFFu << (32 - addr.PrefixLength);
                        if (mask == 0 || mask == 0xFFFFFFFF) continue; // 마스크 없음/호스트 전용 인터페이스는 제외

                        uint ip = IPRangeUtil.ToUInt32(addr.Address);
                        uint network = ip & mask;
                        uint broadcast = network | ~mask;
                        uint start = network + 1;
                        uint end = broadcast - 1;
                        if (end < start) continue; // /31, /32처럼 스캔할 호스트가 없는 대역은 제외

                        // 실수로 /8 셀룰러 사설망(10.0.0.0/8 등) 전체를 기본 대역으로 잡지 않도록 /16보다 큰 대역은 현재 /24로 좁힌다.
                        if (end - start + 1 > 65536)
                        {
                            uint net24 = ip & 0xFFFFFF00u;
                            start = net24 + 1;
                            end = (net24 | 0xFFu) - 1;
                        }

                        string sIp = IPRangeUtil.FromUInt32(start).ToString();
                        string eIp = IPRangeUtil.FromUInt32(end).ToString();
                        if (!seen.Add(sIp + "-" + eIp)) continue;

                        int priority = (hasIpv4Gateway ? 0 : 10)
                            + (nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 ? 0 : 5);
                        found.Add((priority, new ScanRangeInfo
                        {
                            Index = 0,
                            StartIP = sIp,
                            EndIP = eIp,
                            Description = string.Format(Localization.T("local.autodetected"), nic.Name),
                        }));
                    }
                }
                catch
                {
                    // 개별 인터페이스 조회 실패는 건너뛴다.
                }
            }

            return found.OrderBy(x => x.Priority).Select(x => x.Range).ToList();
        }
    }
}
