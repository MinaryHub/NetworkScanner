using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using KetworkScanner.Updates;

namespace KetworkScanner.Tests
{
    public class UpdaterTests
    {
        [Theory]
        [InlineData("v2.1.0", "2.1.0")]
        [InlineData("2.1", "2.1.0")]
        [InlineData("v2.2.0-beta.1", "2.2.0")]
        [InlineData("V3.0.1+build7", "3.0.1")]
        public void TryParseVersion_HandlesTagForms(string tag, string expected)
        {
            Assert.True(GitHubReleases.TryParseVersion(tag, out Version? v));
            Assert.Equal(Version.Parse(expected), v);
        }

        [Fact]
        public void TryParseVersion_RejectsGarbage()
        {
            Assert.False(GitHubReleases.TryParseVersion("latest", out _));
            Assert.False(GitHubReleases.TryParseVersion("", out _));
        }

        private const string ReleasesJson = """
        [
          { "tag_name": "v2.3.0", "draft": true, "prerelease": false, "assets": [] },
          { "tag_name": "v2.2.0-beta.1", "draft": false, "prerelease": true, "published_at": "2026-10-10T00:00:00Z", "body": "Beta fixes",
            "assets": [ { "name": "netscan-2.2.0-osx-arm64.tar.gz", "browser_download_url": "https://x/beta.tar.gz", "size": 10 } ] },
          { "tag_name": "v2.1.0", "draft": false, "prerelease": false, "published_at": "2026-10-01T00:00:00Z",
            "html_url": "https://github.com/x/y/releases/tag/v2.1.0", "body": "## What's new\n- Android APK release",
            "assets": [ { "name": "netscan-2.1.0-osx-arm64.tar.gz", "browser_download_url": "https://x/a.tar.gz", "size": 10 },
                        { "name": "netscan-2.1.0-win-x64.zip", "browser_download_url": "https://x/b.zip", "size": 10 },
                        { "name": "SHA256SUMS.txt", "browser_download_url": "https://x/sums", "size": 1 } ] },
          { "tag_name": "v2.0.0", "draft": false, "prerelease": false, "assets": [] }
        ]
        """;

        [Fact]
        public void ParseLatest_SkipsDraftsAndPrereleasesUnlessAllowed_AndParsesReleaseNotes()
        {
            using JsonDocument doc = JsonDocument.Parse(ReleasesJson);
            ReleaseInfo? stable = GitHubReleases.ParseLatest(doc.RootElement, includePrerelease: false);
            Assert.NotNull(stable);
            Assert.Equal(new Version(2, 1, 0), stable!.Version);
            Assert.Equal(3, stable.Assets.Count);
            Assert.NotNull(stable.FindAsset(n => n == "SHA256SUMS.txt"));
            Assert.Equal("https://github.com/x/y/releases/tag/v2.1.0", stable.HtmlUrl);
            Assert.Contains("Android APK release", stable.ReleaseNotes);
            Assert.Equal("MinaryHub/NetworkScanner", GitHubReleases.DefaultRepo);
            Assert.Equal("acme/mirror", new GitHubReleases("acme/mirror", new HttpClient()).Repo);

            ReleaseInfo? beta = GitHubReleases.ParseLatest(doc.RootElement, includePrerelease: true);
            Assert.Equal(new Version(2, 2, 0), beta!.Version);
            Assert.True(beta.Prerelease);
            Assert.Equal("Beta fixes", beta.ReleaseNotes);
        }

        [Fact]
        public void ParseChecksum_FindsHashForFileName()
        {
            string sums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  netscan-2.1.0-win-x64.zip\n"
                        + "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789 *release/netscan-2.1.0-osx-arm64.tar.gz\n";
            Assert.Equal("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", HeadlessUpdater.ParseChecksum(sums, "netscan-2.1.0-osx-arm64.tar.gz"));
            Assert.Null(HeadlessUpdater.ParseChecksum(sums, "other.zip"));
        }

        [Fact]
        public void ApplyInPlace_ReplacesFilesAndKeepsExecutableBit()
        {
            string root = Path.Combine(Path.GetTempPath(), "nstest-update-" + Guid.NewGuid().ToString("N"));
            string stage = Path.Combine(root, "stage"), install = Path.Combine(root, "install");
            Directory.CreateDirectory(Path.Combine(stage, "sub"));
            Directory.CreateDirectory(install);
            try
            {
                File.WriteAllText(Path.Combine(install, "netscan"), "old");
                File.WriteAllText(Path.Combine(stage, "netscan"), "new");
                File.WriteAllText(Path.Combine(stage, "sub", "data.ini"), "x");
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(Path.Combine(install, "netscan"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

                int n = HeadlessUpdater.ApplyInPlace(stage, install);

                Assert.Equal(2, n);
                Assert.Equal("new", File.ReadAllText(Path.Combine(install, "netscan")));
                Assert.True(File.Exists(Path.Combine(install, "sub", "data.ini")));
                Assert.False(Directory.Exists(stage));
                if (!OperatingSystem.IsWindows())
                    Assert.True(File.GetUnixFileMode(Path.Combine(install, "netscan")).HasFlag(UnixFileMode.UserExecute));
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        [Fact]
        public void Rid_MatchesReleaseNaming()
        {
            string rid = HeadlessUpdater.Rid;
            Assert.Matches("^(win|osx|linux)-(x64|arm64|x86|arm)$", rid);
        }

        [Fact]
        public void ApkUpdater_SelectApkAsset_PrefersExactAbiThenUniversalAndRejectsWrongAbi()
        {
            var both = new ReleaseInfo(new Version(2, 2, 0), "v2.2.0", false, DateTimeOffset.UtcNow, new[]
            {
                new ReleaseAsset("KetworkScanner-2.2.0-android.apk", "https://x/universal.apk", 100),
                new ReleaseAsset("KetworkScanner-2.2.0-android-arm64.apk", "https://x/arm64.apk", 80),
            });

            Assert.Equal("KetworkScanner-2.2.0-android-arm64.apk", ApkUpdater.SelectApkAsset(both, Architecture.Arm64)?.Name);
            Assert.Equal("KetworkScanner-2.2.0-android.apk", ApkUpdater.SelectApkAsset(both, Architecture.X64)?.Name);

            var arm64Only = new ReleaseInfo(new Version(2, 2, 0), "v2.2.0", false, DateTimeOffset.UtcNow, new[]
            {
                new ReleaseAsset("KetworkScanner-2.2.0-android-arm64.apk", "https://x/arm64.apk", 80),
            });
            Assert.Null(ApkUpdater.SelectApkAsset(arm64Only, Architecture.X64));
        }

        [Fact]
        public async Task ApkUpdater_CheckDownloadVerifyCacheAndPrune_WorksEndToEnd()
        {
            byte[] apkBytes = BuildFakeApkBytes("classes.dex", "fake-dex-payload");
            string sha256 = Convert.ToHexString(SHA256.HashData(apkBytes)).ToLowerInvariant();
            int apkDownloads = 0;

            var routes = new Dictionary<string, Func<HttpResponseMessage>>(StringComparer.Ordinal)
            {
                ["https://api.github.com/repos/MinaryHub/NetworkScanner/releases?per_page=15"] = () => JsonResponse($$"""
                [
                  {
                    "tag_name": "v2.2.0",
                    "draft": false,
                    "prerelease": false,
                    "html_url": "https://github.com/MinaryHub/NetworkScanner/releases/tag/v2.2.0",
                    "body": "Android self-update support",
                    "assets": [
                      { "name": "KetworkScanner-2.2.0-android.apk", "browser_download_url": "https://x/app.apk", "size": {{apkBytes.Length}} },
                      { "name": "SHA256SUMS.txt", "browser_download_url": "https://x/SHA256SUMS.txt", "size": 90 }
                    ]
                  }
                ]
                """),
                ["https://x/SHA256SUMS.txt"] = () => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($"{sha256}  KetworkScanner-2.2.0-android.apk\n", Encoding.UTF8),
                },
                ["https://x/app.apk"] = () =>
                {
                    Interlocked.Increment(ref apkDownloads);
                    var msg = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(apkBytes) };
                    msg.Content.Headers.ContentLength = apkBytes.Length;
                    return msg;
                },
            };

            string stageDir = Path.Combine(Path.GetTempPath(), "nstest-apk-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(stageDir);
            string staleApk = Path.Combine(stageDir, "KetworkScanner-2.0.0-android.apk");
            await File.WriteAllBytesAsync(staleApk, apkBytes);

            try
            {
                using var http = new HttpClient(new FakeRouteHandler(routes));
                var releases = new GitHubReleases(null, http);
                var updater = new ApkUpdater(releases, http, stageDir);

                ApkUpdate? update = await updater.CheckAsync(new Version(2, 1, 0), includePrerelease: false, CancellationToken.None, Architecture.Arm64);
                Assert.NotNull(update);
                Assert.Equal(new Version(2, 2, 0), update!.Version);
                Assert.Equal(sha256, update.ExpectedSha256);
                Assert.Equal("Android self-update support", update.ReleaseNotes);

                var progressSeen = new List<int>();
                string staged = await updater.DownloadAndVerifyAsync(update, requireChecksum: true, progressSeen.Add, CancellationToken.None);
                Assert.True(File.Exists(staged));
                Assert.False(File.Exists(staleApk)); // 이전 버전 APK는 정리됨
                Assert.Contains(100, progressSeen);
                Assert.Equal(1, apkDownloads);

                // 이미 검증된 동일 해시 APK가 스테이징 폴더에 있으면 재다운로드하지 않고 재사용한다.
                string reused = await updater.DownloadAndVerifyAsync(update, requireChecksum: true, null, CancellationToken.None);
                Assert.Equal(staged, reused);
                Assert.Equal(1, apkDownloads);
            }
            finally
            {
                try { Directory.Delete(stageDir, recursive: true); } catch { }
            }
        }

        [Fact]
        public async Task ApkUpdater_RejectsNonZipPayloadAndChecksumMismatch()
        {
            byte[] validApk = BuildFakeApkBytes("AndroidManifest.xml", "manifest");
            var routes = new Dictionary<string, Func<HttpResponseMessage>>(StringComparer.Ordinal)
            {
                ["https://x/html-error.apk"] = () => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("<html>Error</html>", Encoding.UTF8),
                },
                ["https://x/tampered.apk"] = () => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(validApk),
                },
            };

            string stageDir = Path.Combine(Path.GetTempPath(), "nstest-apk-bad-" + Guid.NewGuid().ToString("N"));
            try
            {
                using var http = new HttpClient(new FakeRouteHandler(routes));
                var updater = new ApkUpdater(new GitHubReleases(null, http), http, stageDir);

                var nonZip = new ApkUpdate(new Version(2, 2, 0), "v2.2.0",
                    new ReleaseAsset("KetworkScanner-2.2.0-android.apk", "https://x/html-error.apk", 18),
                    ExpectedSha256: new string('a', 64));
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    updater.DownloadAndVerifyAsync(nonZip, requireChecksum: true, null, CancellationToken.None));

                var wrongHash = new ApkUpdate(new Version(2, 2, 0), "v2.2.0",
                    new ReleaseAsset("KetworkScanner-2.2.0-android.apk", "https://x/tampered.apk", validApk.Length),
                    ExpectedSha256: new string('0', 64));
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    updater.DownloadAndVerifyAsync(wrongHash, requireChecksum: true, null, CancellationToken.None));
            }
            finally
            {
                try { Directory.Delete(stageDir, recursive: true); } catch { }
            }
        }

        private static byte[] BuildFakeApkBytes(string entryName, string content)
        {
            using var ms = new MemoryStream();
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                ZipArchiveEntry entry = zip.CreateEntry(entryName);
                using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
                writer.Write(content);
            }
            return ms.ToArray();
        }

        private static HttpResponseMessage JsonResponse(string json) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

        private sealed class FakeRouteHandler : HttpMessageHandler
        {
            private readonly IReadOnlyDictionary<string, Func<HttpResponseMessage>> _routes;
            public FakeRouteHandler(IReadOnlyDictionary<string, Func<HttpResponseMessage>> routes) => _routes = routes;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                string url = request.RequestUri?.ToString() ?? "";
                if (_routes.TryGetValue(url, out var factory))
                    return Task.FromResult(factory());
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }
        }
    }
}
