using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using KetworkScanner.Updates;
#if !ANDROID_APP && !STORE_BUILD
using Velopack;
using Velopack.Sources;
#endif

namespace KetworkScanner.Avalonia;

public enum UpdateState { Idle, Checking, Available, Downloading, Ready, Failed, UpToDate, NotInstalled }

public enum ApkInstallOutcome { Launched, PermissionRequired, Failed }

// 플랫폼별 앱 자체 업데이트 도우미:
// - 데스크톱 Velopack 설치본: GitHub Releases의 Velopack 피드(releases.{channel}.json)로 확인·다운로드·종료 시/즉시 적용.
// - Android APK(ApkInstaller가 연결된 경우): GitHub Releases에서 ABI 호환 .apk + SHA256SUMS.txt를 내려받아 검증하고 시스템 패키지 설치기를 실행.
// - 데스크톱 포터블 zip / dotnet run: GitHub Releases API로 새 버전을 확인하고 릴리스 페이지(ExternalReleaseUrl)로 안내.
public sealed class UpdateService
{
    // Android 호스트(MainActivity)가 APK 설치 인텐트 실행기를 등록한다.
    public static Func<string, ApkInstallOutcome>? ApkInstaller { get; set; }

    // release.yml의 --channel 과 반드시 일치해야 한다. 기본 채널(win/osx/linux)은 x64(macOS는 arm64) 빌드가 쓰고,
    // 그 외 아키텍처는 RID 이름을 채널로 쓴다. 다른 채널의 피드를 보면 잘못된 아키텍처 바이너리로 업데이트된다.
    internal static string ChannelForCurrentRuntime()
    {
        string os = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsMacOS() ? "osx" : "linux";
        var arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture;
        bool isDefault = os == "osx"
            ? arch == System.Runtime.InteropServices.Architecture.Arm64
            : arch == System.Runtime.InteropServices.Architecture.X64;
        return isDefault ? os : $"{os}-{arch.ToString().ToLowerInvariant()}";
    }

#if !ANDROID_APP && !STORE_BUILD
    private UpdateManager _manager;
    private UpdateInfo? _pending;
#endif
    private bool _prerelease;
    private string _repo = GitHubReleases.DefaultRepo;
    private string? _externalVersion;
    private ApkUpdate? _apkCandidate;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public UpdateState State { get; private set; } = UpdateState.Idle;

    public string? AvailableVersion
    {
        get
        {
#if !ANDROID_APP && !STORE_BUILD
            if (_pending != null) return _pending.TargetFullRelease.Version.ToString();
#endif
            return _externalVersion;
        }
    }

    // Velopack 설치본이면 true.
    public bool IsInstalled
    {
        get
        {
#if !ANDROID_APP && !STORE_BUILD
            try { return _manager.IsInstalled; } catch { return false; }
#else
            return false;
#endif
        }
    }

    // Android APK 자체 다운로드·설치 모드 여부.
    public bool IsApkManaged => ApkInstaller != null || OperatingSystem.IsAndroid();

    // 앱 안에서 직접 새 버전을 내려받아 설치할 수 있는 상태인지 여부(Velopack 설치본 또는 APK 에셋이 있는 Android 빌드).
    public bool CanDownloadUpdate => IsInstalled || (IsApkManaged && _apkCandidate != null);

    public string? ExternalReleaseUrl { get; private set; }
    public string? ReleaseNotes { get; private set; }
    public string? StagedApkPath { get; private set; }
    public DateTime LastCheck { get; private set; } = DateTime.MinValue;

    // 상태가 바뀔 때마다(확인/다운로드 진행/완료/실패) 호출. UI 스레드가 아닐 수 있다.
    public event Action<UpdateState, int>? StateChanged;

    public UpdateService()
    {
#if !ANDROID_APP && !STORE_BUILD
        _manager = Create(_prerelease, _repo);
#endif
    }

#if !ANDROID_APP && !STORE_BUILD
    private static UpdateManager Create(bool prerelease, string repo)
        => new(new GithubSource("https://github.com/" + repo, null, prerelease), new UpdateOptions { ExplicitChannel = ChannelForCurrentRuntime() });
#endif

    // beta 채널/저장소 설정이 바뀌면 소스를 다시 만든다(이미 내려받은 업데이트는 유지).
    public void Configure(bool includePrerelease, string? repository)
    {
        string repo = string.IsNullOrWhiteSpace(repository) ? GitHubReleases.DefaultRepo : repository.Trim();
        if (includePrerelease == _prerelease && repo == _repo) return;
        _prerelease = includePrerelease;
        _repo = repo;
#if !ANDROID_APP && !STORE_BUILD
        _manager = Create(includePrerelease, repo);
#endif
        if (State is UpdateState.Available or UpdateState.UpToDate)
        {
#if !ANDROID_APP && !STORE_BUILD
            _pending = null;
#endif
            _apkCandidate = null;
            _externalVersion = null;
            ExternalReleaseUrl = null;
            ReleaseNotes = null;
            Set(UpdateState.Idle);
        }
    }

    // 새 버전이 있으면 그 버전 문자열을, 없으면 null을 반환한다.
    public async Task<string?> CheckAsync(CancellationToken ct = default)
    {
        if (State is UpdateState.Downloading or UpdateState.Ready) return AvailableVersion;
        if (IsApkManaged) return await CheckApkAsync(ct).ConfigureAwait(false);
        if (!IsInstalled) return await CheckExternalAsync(ct).ConfigureAwait(false);

#if !ANDROID_APP && !STORE_BUILD
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Set(UpdateState.Checking);
            LastCheck = DateTime.Now;
            _pending = await _manager.CheckForUpdatesAsync().ConfigureAwait(false);
            if (_pending != null)
            {
                try
                {
                    ReleaseInfo? latest = await new GitHubReleases(_repo).GetLatestAsync(_prerelease, ct).ConfigureAwait(false);
                    ReleaseNotes = latest?.ReleaseNotes;
                    ExternalReleaseUrl = latest?.HtmlUrl;
                }
                catch
                {
                    // 릴리스 노트 부가 조회 실패는 무시한다.
                }
            }
            Set(_pending == null ? UpdateState.UpToDate : UpdateState.Available);
            return AvailableVersion;
        }
        catch
        {
            Set(UpdateState.Failed);
            throw;
        }
        finally { _gate.Release(); }
#else
        return await CheckExternalAsync(ct).ConfigureAwait(false);
#endif
    }

    private async Task<string?> CheckApkAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Set(UpdateState.Checking);
            LastCheck = DateTime.Now;
            string stagingDir = Path.Combine(UserDataPaths.Root, "updates");
            var updater = new ApkUpdater(new GitHubReleases(_repo), stagingDir: stagingDir);
            Version current = GitHubReleases.CurrentVersion();
            _apkCandidate = await updater.CheckAsync(current, _prerelease, ct).ConfigureAwait(false);
            if (_apkCandidate != null)
            {
                _externalVersion = _apkCandidate.Version.ToString();
                ReleaseNotes = _apkCandidate.ReleaseNotes;
                ExternalReleaseUrl = _apkCandidate.HtmlUrl;
                Set(UpdateState.Available);
                return _externalVersion;
            }

            // 릴리스는 있으나 APK 에셋이 아직 없는 경우에도 외부 릴리스 링크는 안내할 수 있게 확인한다.
            ReleaseInfo? latest = await new GitHubReleases(_repo).GetLatestAsync(_prerelease, ct).ConfigureAwait(false);
            if (latest != null && latest.Version > current)
            {
                _externalVersion = latest.Version.ToString();
                ReleaseNotes = latest.ReleaseNotes;
                ExternalReleaseUrl = string.IsNullOrEmpty(latest.HtmlUrl)
                    ? $"https://github.com/{_repo}/releases/tag/{latest.Tag}"
                    : latest.HtmlUrl;
                Set(UpdateState.Available);
                return _externalVersion;
            }

            _externalVersion = null;
            ExternalReleaseUrl = null;
            ReleaseNotes = null;
            Set(UpdateState.UpToDate);
            return null;
        }
        catch
        {
            Set(UpdateState.Failed);
            throw;
        }
        finally { _gate.Release(); }
    }

    // 설치본이 아닐 때: GitHub Releases API로 최신 태그를 읽어 현재 버전과 비교한다. 내려받지는 않는다.
    private async Task<string?> CheckExternalAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Set(UpdateState.Checking);
            LastCheck = DateTime.Now;
            ReleaseInfo? latest = await new GitHubReleases(_repo).GetLatestAsync(_prerelease, ct).ConfigureAwait(false);
            Version current = GitHubReleases.CurrentVersion();
            if (latest != null && latest.Version > current)
            {
                _externalVersion = latest.Version.ToString();
                ReleaseNotes = latest.ReleaseNotes;
                ExternalReleaseUrl = string.IsNullOrEmpty(latest.HtmlUrl) ? $"https://github.com/{_repo}/releases/tag/{latest.Tag}" : latest.HtmlUrl;
                Set(UpdateState.Available);
                return _externalVersion;
            }
            _externalVersion = null;
            ExternalReleaseUrl = null;
            ReleaseNotes = null;
            Set(UpdateState.UpToDate);
            return null;
        }
        catch
        {
            Set(UpdateState.Failed);
            throw;
        }
        finally { _gate.Release(); }
    }

    // 백그라운드 다운로드. 끝나면 Ready 상태가 된다.
    // - 데스크톱 Velopack: autoApply가 true이면 앱 종료 시 자동 설치를 예약한다.
    // - Android APK: SHA-256 검증까지 마친 뒤 StagedApkPath에 보관한다.
    public async Task DownloadAsync(bool autoApply, CancellationToken ct = default)
    {
        if (IsApkManaged && _apkCandidate != null)
        {
            if (State == UpdateState.Ready && !string.IsNullOrEmpty(StagedApkPath) && File.Exists(StagedApkPath))
                return;

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                Set(UpdateState.Downloading, 0);
                string stagingDir = Path.Combine(UserDataPaths.Root, "updates");
                var updater = new ApkUpdater(new GitHubReleases(_repo), stagingDir: stagingDir);
                StagedApkPath = await updater.DownloadAndVerifyAsync(
                    _apkCandidate,
                    requireChecksum: _apkCandidate.ExpectedSha256 != null,
                    p => Set(UpdateState.Downloading, p),
                    ct).ConfigureAwait(false);
                Set(UpdateState.Ready, 100);
            }
            catch
            {
                Set(UpdateState.Failed);
                throw;
            }
            finally { _gate.Release(); }
            return;
        }

#if !ANDROID_APP && !STORE_BUILD
        if (_pending == null) throw new InvalidOperationException(IsInstalled ? "확인된 업데이트가 없습니다." : "설치본이 아니므로 릴리스 페이지에서 내려받아야 합니다.");
        if (State == UpdateState.Ready) { if (autoApply) ScheduleApplyOnExit(); return; }

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Set(UpdateState.Downloading, 0);
            await _manager.DownloadUpdatesAsync(_pending, p => Set(UpdateState.Downloading, p), ct).ConfigureAwait(false);
            Set(UpdateState.Ready, 100);
            if (autoApply) ScheduleApplyOnExit();
        }
        catch
        {
            Set(UpdateState.Failed);
            throw;
        }
        finally { _gate.Release(); }
#else
        throw new InvalidOperationException("No downloadable update package is available.");
#endif
    }

    // 앱이 정상 종료되면 조용히 설치한다(재시작하지 않음). 다음 실행부터 새 버전(데스크톱 Velopack 전용).
    public void ScheduleApplyOnExit()
    {
#if !ANDROID_APP && !STORE_BUILD
        if (_pending == null || State != UpdateState.Ready) return;
        try { _manager.WaitExitThenApplyUpdates(_pending, silent: true, restart: false); }
        catch (Exception ex) { AppLogger.LogWarn("Update", "apply-on-exit scheduling failed: " + ex.Message); }
#endif
    }

    // Android에서 스테이징된 APK를 시스템 패키지 설치기로 넘긴다.
    public ApkInstallOutcome TryLaunchApkInstall()
    {
        if (string.IsNullOrEmpty(StagedApkPath) || !File.Exists(StagedApkPath) || ApkInstaller == null)
            return ApkInstallOutcome.Failed;
        try
        {
            return ApkInstaller(StagedApkPath);
        }
        catch (Exception ex)
        {
            AppLogger.LogError("Update", "apk install launch failed: " + ex.Message, ex);
            return ApkInstallOutcome.Failed;
        }
    }

    // 지금 설치하고 재시작한다(데스크톱 Velopack Ready 상태일 때).
    public void ApplyAndRestart()
    {
#if !ANDROID_APP && !STORE_BUILD
        if (_pending == null || State != UpdateState.Ready) throw new InvalidOperationException("다운로드된 업데이트가 없습니다.");
        _manager.ApplyUpdatesAndRestart(_pending);
#else
        throw new InvalidOperationException("Restart-apply is only supported on Velopack desktop installs.");
#endif
    }

    private void Set(UpdateState state, int progress = 0)
    {
        State = state;
        try { StateChanged?.Invoke(state, progress); } catch { }
    }
}
