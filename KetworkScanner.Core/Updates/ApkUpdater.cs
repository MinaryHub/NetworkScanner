using System;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace KetworkScanner.Updates
{
    public sealed record ApkUpdate(
        Version Version,
        string Tag,
        ReleaseAsset Apk,
        string? ExpectedSha256,
        string HtmlUrl = "",
        string ReleaseNotes = "");

    // Android APK 자체 업데이트 도우미(순수 Core 로직이라 모든 OS에서 단위 테스트 가능).
    // GitHub Releases에서 현재 아키텍처(arm64/x64) 또는 유니버설 .apk 에셋을 찾아 내려받고,
    // SHA256SUMS.txt 해시 및 ZIP/APK 매직 헤더를 검증한 뒤 스테이징 폴더에 원자적으로 배치한다.
    // 실제 Android 시스템 패키지 설치기(FileProvider + ACTION_VIEW) 호출은 플랫폼 어댑터가 맡는다.
    public sealed class ApkUpdater
    {
        private readonly GitHubReleases _releases;
        private readonly HttpClient _http;
        private readonly string _stagingDir;

        public ApkUpdater(GitHubReleases? releases = null, HttpClient? http = null, string? stagingDir = null)
        {
            _http = http ?? GitHubReleases.CreateClient();
            _releases = releases ?? new GitHubReleases(null, _http);
            _stagingDir = stagingDir ?? HeadlessUpdater.StagingRoot;
        }

        public string StagingDirectory => _stagingDir;

        public async Task<ApkUpdate?> CheckAsync(Version current, bool includePrerelease, CancellationToken ct,
            Architecture? architecture = null)
        {
            ReleaseInfo? latest = await _releases.GetLatestAsync(includePrerelease, ct).ConfigureAwait(false);
            if (latest == null || latest.Version <= current) return null;

            Architecture arch = architecture ?? RuntimeInformation.ProcessArchitecture;
            ReleaseAsset? apk = SelectApkAsset(latest, arch);
            if (apk == null) return null;

            string? sha = null;
            ReleaseAsset? sums = latest.FindAsset(n => string.Equals(n, HeadlessUpdater.ChecksumAssetName, StringComparison.OrdinalIgnoreCase));
            if (sums != null)
            {
                try
                {
                    string text = await _http.GetStringAsync(sums.DownloadUrl, ct).ConfigureAwait(false);
                    sha = HeadlessUpdater.ParseChecksum(text, apk.Name);
                }
                catch (Exception ex)
                {
                    AppLogger.LogWarn("Update", "APK checksum list unavailable: " + ex.Message);
                }
            }

            string html = string.IsNullOrEmpty(latest.HtmlUrl)
                ? $"https://github.com/{_releases.Repo}/releases/tag/{latest.Tag}"
                : latest.HtmlUrl;
            return new ApkUpdate(latest.Version, latest.Tag, apk, sha, html, latest.ReleaseNotes);
        }

        // 아키텍처 전용 APK(예: KetworkScanner-2.2.0-android-arm64.apk)를 우선 고르고, 없으면 유니버설(-android.apk 또는 임의 .apk)을 고른다.
        public static ReleaseAsset? SelectApkAsset(ReleaseInfo release, Architecture arch)
        {
            string archToken = arch switch
            {
                Architecture.Arm64 => "arm64",
                Architecture.X64 => "x64",
                Architecture.Arm => "arm",
                Architecture.X86 => "x86",
                _ => arch.ToString().ToLowerInvariant(),
            };

            // 1순위: 현재 ABI 명시 APK (arm이 arm64에 오매칭되지 않도록 구분자 확인)
            ReleaseAsset? exact = release.FindAsset(n =>
                n.EndsWith(".apk", StringComparison.OrdinalIgnoreCase) &&
                (n.Contains($"android-{archToken}.", StringComparison.OrdinalIgnoreCase) ||
                 n.Contains($"android-{archToken}-", StringComparison.OrdinalIgnoreCase) ||
                 (arch == Architecture.Arm64 && n.Contains("arm64-v8a", StringComparison.OrdinalIgnoreCase)) ||
                 (arch == Architecture.X64 && n.Contains("x86_64", StringComparison.OrdinalIgnoreCase))));
            if (exact != null) return exact;

            // 2순위: 다른 특정 ABI가 적히지 않은 유니버설 APK (KetworkScanner-2.2.0-android.apk 등)
            ReleaseAsset? universal = release.FindAsset(n =>
                n.EndsWith(".apk", StringComparison.OrdinalIgnoreCase) &&
                !ContainsOtherAbi(n));
            return universal;
        }

        private static bool ContainsOtherAbi(string name)
        {
            return name.Contains("-arm64", StringComparison.OrdinalIgnoreCase)
                || name.Contains("arm64-v8a", StringComparison.OrdinalIgnoreCase)
                || name.Contains("-x64", StringComparison.OrdinalIgnoreCase)
                || name.Contains("x86_64", StringComparison.OrdinalIgnoreCase)
                || name.Contains("-x86.", StringComparison.OrdinalIgnoreCase)
                || name.Contains("-armeabi", StringComparison.OrdinalIgnoreCase);
        }

        // 이미 내려받아 해시 검증까지 끝난 스테이징 APK가 있으면 다시 받지 않고 그대로 돌려준다.
        public async Task<string> DownloadAndVerifyAsync(ApkUpdate update, bool requireChecksum, Action<int>? progress, CancellationToken ct)
        {
            Directory.CreateDirectory(_stagingDir);
            string safeName = ScanEngine.SanitizeFileNameComponent(Path.GetFileName(update.Apk.Name));
            if (string.IsNullOrEmpty(safeName) || !safeName.EndsWith(".apk", StringComparison.OrdinalIgnoreCase))
                safeName = $"KetworkScanner-{update.Version.ToString(3)}-android.apk";

            string finalPath = Path.Combine(_stagingDir, safeName);
            if (File.Exists(finalPath) && update.ExpectedSha256 != null)
            {
                string existingHash = await HeadlessUpdater.Sha256Async(finalPath, ct).ConfigureAwait(false);
                if (string.Equals(existingHash, update.ExpectedSha256, StringComparison.OrdinalIgnoreCase) && HasZipSignature(finalPath))
                {
                    progress?.Invoke(100);
                    return finalPath;
                }
            }

            string tmpPath = finalPath + ".tmp";
            using (HttpResponseMessage resp = await _http.GetAsync(update.Apk.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
            {
                resp.EnsureSuccessStatusCode();
                long total = resp.Content.Headers.ContentLength ?? update.Apk.Size;
                await using Stream src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using FileStream dst = File.Create(tmpPath);
                var buffer = new byte[81920];
                long done = 0;
                int lastPct = -1;
                int read;
                while ((read = await src.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    await dst.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                    done += read;
                    if (total > 0)
                    {
                        int pct = (int)Math.Clamp(done * 100 / total, 0, 100);
                        if (pct != lastPct) { lastPct = pct; progress?.Invoke(pct); }
                    }
                }
            }

            if (!HasZipSignature(tmpPath))
            {
                TryDelete(tmpPath);
                throw new InvalidDataException("downloaded file is not a valid APK package");
            }

            string actual = await HeadlessUpdater.Sha256Async(tmpPath, ct).ConfigureAwait(false);
            if (update.ExpectedSha256 != null)
            {
                if (!string.Equals(actual, update.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    TryDelete(tmpPath);
                    throw new InvalidDataException($"checksum mismatch for {update.Apk.Name}: expected {update.ExpectedSha256}, got {actual}");
                }
            }
            else if (requireChecksum)
            {
                TryDelete(tmpPath);
                throw new InvalidDataException("release has no SHA256SUMS.txt; refusing to install an unverified APK");
            }

            PruneOldApks(keepFileName: safeName);
            File.Move(tmpPath, finalPath, overwrite: true);
            progress?.Invoke(100);
            return finalPath;
        }

        private void PruneOldApks(string keepFileName)
        {
            try
            {
                foreach (string file in Directory.EnumerateFiles(_stagingDir, "*.apk"))
                {
                    if (!string.Equals(Path.GetFileName(file), keepFileName, StringComparison.OrdinalIgnoreCase))
                        TryDelete(file);
                }
            }
            catch { }
        }

        private static bool HasZipSignature(string path)
        {
            try
            {
                Span<byte> header = stackalloc byte[4];
                using FileStream fs = File.OpenRead(path);
                return fs.Read(header) == 4 && header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04;
            }
            catch
            {
                return false;
            }
        }

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }
    }
}
