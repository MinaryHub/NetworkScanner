using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using KetworkScanner.Discovery;
using KetworkScanner.History;
using KetworkScanner.Network;
using KetworkScanner.Secrets;
using KetworkScanner.Tests.Fixtures;

namespace KetworkScanner.Tests
{
    public class PerformanceAndRegressionTests : IDisposable
    {
        private readonly string _dir;

        public PerformanceAndRegressionTests()
        {
            _dir = Path.Combine(Path.GetTempPath(), "nsc-perf-reg-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_dir);
            UserDataPaths.OverrideRoot = _dir;
            AppSettingsStore.SecretStore = new EncryptedFileSecretStore(Path.Combine(_dir, "secrets"));
        }

        public void Dispose()
        {
            UserDataPaths.BundledDataDirectory = null;
            UserDataPaths.OverrideRoot = TestEnvironment.Root;
            AppSettingsStore.SecretStore = SecretStoreFactory.CreateDefault(TestEnvironment.Root);
            try { Directory.Delete(_dir, recursive: true); } catch { }
        }

        [Fact]
        public void IPInfoList_MaintainsO1LookupIndexAcrossAllCollectionMutations()
        {
            var list = new IPInfoList();

            var h1 = new IPInfo { Ip = "192.168.1.10", SystemName = "host-10" };
            var h2 = new IPInfo { Ip = "192.168.1.20", SystemName = "host-20" };
            list.AddItem(h1);
            list.Add(h2);

            Assert.True(list.IsExist("192.168.1.10"));
            Assert.True(list.IsExist("192.168.1.20"));
            Assert.Same(h1, list.GetItem("192.168.1.10"));

            // 중복 IP는 무시되고 기존 인스턴스가 유지되어야 한다.
            list.AddItem(new IPInfo { Ip = "192.168.1.10", SystemName = "duplicate" });
            Assert.Equal(2, list.Count);
            Assert.Same(h1, list.GetItem("192.168.1.10"));

            // 인덱서 교체(SetItem) 시 이전 IP는 제거되고 새 IP가 인덱싱되어야 한다.
            var h3 = new IPInfo { Ip = "192.168.1.30", SystemName = "host-30" };
            list[0] = h3;
            Assert.False(list.IsExist("192.168.1.10"));
            Assert.Null(list.GetItem("192.168.1.10"));
            Assert.Same(h3, list.GetItem("192.168.1.30"));

            // RemoveAt 및 DelItem 동기화 확인
            list.DelItem("192.168.1.20");
            Assert.False(list.IsExist("192.168.1.20"));
            Assert.Single(list);

            list.RemoveAt(0);
            Assert.False(list.IsExist("192.168.1.30"));
            Assert.Empty(list);

            list.AddItem(h1);
            list.Clear();
            Assert.False(list.IsExist("192.168.1.10"));
        }

        [Theory]
        [InlineData("22/80/443/8080/", 22, true)]
        [InlineData("22/80/443/8080/", 80, true)]
        [InlineData("22/80/443/8080/", 443, true)]
        [InlineData("22/80/443/8080/", 8080, true)]
        [InlineData("22/80/443/8080", 8080, true)]
        [InlineData("80", 80, true)]
        [InlineData("22/80/443/8080/", 8, false)]
        [InlineData("22/80/443/8080/", 2, false)]
        [InlineData("22/80/443/8080/", 44, false)]
        [InlineData("22/80/443/8080/", 808, false)]
        [InlineData("", 80, false)]
        [InlineData(null, 80, false)]
        [InlineData("80/", 0, false)]
        public void ProbeExtensions_ContainsPort_MatchesExactPortBoundaries(string? ports, int target, bool expected)
        {
            Assert.Equal(expected, ProbeExtensions.ContainsPort(ports, target));
        }

        [Fact]
        public async Task OUIInfo_ConcurrentLoadAndLookup_IsThreadSafeAndAccurate()
        {
            string ouiDir = Path.Combine(_dir, "bundled");
            Directory.CreateDirectory(ouiDir);
            await File.WriteAllTextAsync(Path.Combine(ouiDir, "ouiinfo.ini"),
                "00-50-56   (hex)\t\tVMware, Inc.\n" +
                "DC-A6-32   (hex)\t\tRaspberry Pi Trading Ltd\n");
            await File.WriteAllTextAsync(Path.Combine(ouiDir, "ouiinfo-mam.ini"), "");
            await File.WriteAllTextAsync(Path.Combine(ouiDir, "ouiinfo-mas.ini"), "");
            UserDataPaths.BundledDataDirectory = ouiDir;

            var oui = new OUIInfo();
            oui.LoadInfo();
            Assert.Equal("VMware, Inc.", oui.GetVender("00:50:56:12:34:56"));
            Assert.Equal("Raspberry Pi Trading Ltd", oui.GetVender("dc-a6-32-aa-bb-cc"));

            // 병렬 재적재(LoadInfo)와 조회(GetVender)를 동시에 수행해도 경합 예외나 빈 손상 값이 없어야 한다.
            Task reloader = Task.Run(() =>
            {
                for (int i = 0; i < 30; i++) oui.LoadInfo();
            });
            Task[] readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
            {
                for (int i = 0; i < 500; i++)
                {
                    string v = oui.GetVender("00:50:56:AA:BB:CC");
                    Assert.Equal("VMware, Inc.", v);
                }
            })).ToArray();

            await Task.WhenAll(readers.Append(reloader));
        }

        [Fact]
        public void ScanHistoryStore_GetLastScanStates_PreservesRiskScore_And_GetLastFactsByIp_BatchesCleanly()
        {
            string dbPath = Path.Combine(_dir, "history.db");
            using var store = new ScanHistoryStore(dbPath);
            DateTimeOffset t1 = new(2026, 6, 1, 10, 0, 0, TimeSpan.Zero);

            var facts1 = new HostFacts("10.0.0.10");
            facts1.Add(FactFields.Name, "nas-01", "smb", Confidence.High);
            var facts2 = new HostFacts("10.0.0.20");
            facts2.Add(FactFields.Model, "LaserJet", "snmp", Confidence.Medium);

            store.RecordScan(new ScanRecord(t1, t1.AddSeconds(20), "office", false, new List<ScanHostRecord>
            {
                new("10.0.0.10", true, "00-50-56-00-00-01", "VMware", "nas-01", "22/445/", "", "2ms", 64,
                    HasProhibited: true, RiskScore: 85, FactsJson: facts1.ToJson()),
                new("10.0.0.20", true, "00-50-56-00-00-02", "HP", "printer", "9100/", "", "4ms", 64,
                    HasProhibited: false, RiskScore: 30, FactsJson: facts2.ToJson()),
            }));

            IReadOnlyDictionary<string, HostState>? states = store.GetLastScanStates();
            Assert.NotNull(states);
            Assert.Equal(85, states!["10.0.0.10"].RiskScore);
            Assert.Equal(30, states["10.0.0.20"].RiskScore);

            Dictionary<string, string> batchFacts = store.GetLastFactsByIp(new[] { "10.0.0.10", "10.0.0.20", "10.0.0.99" });
            Assert.Equal(2, batchFacts.Count);
            Assert.Equal("nas-01", HostFacts.FromJson("10.0.0.10", batchFacts["10.0.0.10"]).Best(FactFields.Name)?.Value);
            Assert.Equal("LaserJet", HostFacts.FromJson("10.0.0.20", batchFacts["10.0.0.20"]).Best(FactFields.Model)?.Value);
        }

        [Fact]
        public void AppSettingsStore_ExportJson_And_ImportJson_PreservesUpdateRepoAndLayout()
        {
            var initial = new AppSettingsData
            {
                SystemName = "hq-scanner",
                IpListColumnWidths = "ip=180",
                UsageNoticeAccepted = true,
                Update = new UpdateSettings
                {
                    AutoCheck = true,
                    AutoDownload = true,
                    Repository = "MinaryHub/NetworkScanner",
                },
            };
            AppSettingsStore.SaveSettings(initial);
            var ranges = new ScanRangeList();
            ranges.AddItem(new ScanRangeInfo { StartIP = "10.10.0.1", EndIP = "10.10.0.254", Description = "HQ" });
            AppSettingsStore.SaveScanRanges(ranges);

            string exported = AppSettingsStore.ExportJson();
            Assert.Contains("hq-scanner", exported);
            Assert.Contains("MinaryHub/NetworkScanner", exported);

            AppSettingsStore.SaveSettings(new AppSettingsData
            {
                SystemName = "local",
                IpListColumnWidths = "ip=220;name=190",
                UsageNoticeAccepted = true,
            });

            var importedDoc = AppSettingsStore.ImportJson(exported);
            Assert.Equal("hq-scanner", importedDoc.Settings.SystemName);
            Assert.Equal("MinaryHub/NetworkScanner", importedDoc.Settings.Update.Repository);
            Assert.Equal("ip=220;name=190", importedDoc.Settings.IpListColumnWidths);
            Assert.True(importedDoc.Settings.UsageNoticeAccepted);
            Assert.Single(importedDoc.ScanRanges);
        }

        [Fact]
        public void ScanEngine_LoadIPInfoFromText_LoadsCsvContentWithoutLocalFilePath()
        {
            var sourceList = new IPInfoList();
            sourceList.AddItem(new IPInfo
            {
                Ip = "192.168.50.5",
                Alive = true,
                Macaddr = "AA-BB-CC-11-22-33",
                Vendor = "Acme",
                SystemName = "gateway",
                Ports = "80/443/",
            });
            string csvText = ScanEngine.BuildCsv(sourceList);

            var destList = new IPInfoList();
            var destEngine = new ScanEngine(destList, new OUIInfo(), new FakeScanConfigProvider(), ScanServices.CreateOffline());
            destEngine.LoadIPInfoFromText(csvText);

            Assert.Single(destList);
            IPInfo? loaded = destList.GetItem("192.168.50.5");
            Assert.NotNull(loaded);
            Assert.Equal("gateway", loaded!.SystemName);
            Assert.Equal("80/443/", loaded.Ports);
        }

        [Fact]
        public async Task ScanEngine_AdaptiveTimeouts_DoesNotMutateOptionsPortTimeoutMsAcrossScans()
        {
            var cfg = new FakeScanConfigProvider { PortList = "80", UsePortChecking = true };
            cfg.ScanRanges.AddItem(new ScanRangeInfo { StartIP = "10.0.0.1", EndIP = "10.0.0.3" });

            var slowPinger = new HighRttPinger(rttMs: 450);
            var services = ScanServices.CreateOffline(pinger: slowPinger);
            var options = new ScanOptions
            {
                AdaptiveTimeouts = true,
                PortTimeoutMs = 300,
                DeepDiscovery = false,
            };

            var engine = new ScanEngine(new IPInfoList(), new OUIInfo(), cfg, services, options);
            var done1 = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            engine.ScanFinished += () => done1.TrySetResult(true);
            engine.StartRefreshAllRange("sys");
            await done1.Task.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.Equal(300, options.PortTimeoutMs);
        }

        private sealed class HighRttPinger : IPinger
        {
            private readonly long _rttMs;
            public HighRttPinger(long rttMs) => _rttMs = rttMs;
            public Task<PingResult?> PingAsync(System.Net.IPAddress ip, int timeoutMs, System.Threading.CancellationToken ct)
                => Task.FromResult<PingResult?>(new PingResult(true, _rttMs, 64, "Success"));
        }
    }
}
