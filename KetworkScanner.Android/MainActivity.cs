using System;
using System.IO;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net.Wifi;
using Android.OS;
using Android.Provider;
using AndroidX.Core.Content;
using Avalonia;
using Avalonia.Android;

namespace KetworkScanner.Avalonia;

[Activity(
    Label = "Ketwork Scanner",
    Theme = "@style/MyTheme.NoActionBar",
    Icon = "@mipmap/ic_launcher",
    MainLauncher = true,
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.UiMode)]
public sealed class MainActivity : AvaloniaMainActivity<App>
{
    private static readonly string[] BundledRefDataFiles =
    {
        "refdata.json",
        "ouiinfo.ini",
        "ouiinfo-mam.ini",
        "ouiinfo-mas.ini",
        "prohibitports.ini",
        "reservedports.ini",
        "vulnrules.json",
    };

    private WifiManager.MulticastLock? _multicastLock;

    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder)
        => base.CustomizeAppBuilder(builder).WithInterFont();

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        ExtractBundledReferenceData();
        UpdateService.ApkInstaller = TryInstallApk;
        base.OnCreate(savedInstanceState);
    }

    protected override void OnResume()
    {
        base.OnResume();
        AcquireMulticastLock();
    }

    protected override void OnPause()
    {
        (global::Avalonia.Application.Current as App)?.ActiveMainView?.SaveColumnLayout();
        ReleaseMulticastLock();
        base.OnPause();
    }

    protected override void OnDestroy()
    {
        (global::Avalonia.Application.Current as App)?.ActiveMainView?.Shutdown();
        ReleaseMulticastLock();
        base.OnDestroy();
    }

    // APK 안의 Assets/refdata/* 참조 데이터를 앱 전용 폴더(<FilesDir>/bundled-data)로 추출하고
    // UserDataPaths.BundledDataDirectory에 연결해 Core의 DataPaths 및 ReferenceDataUpdater가 그대로 동작하게 한다.
    private void ExtractBundledReferenceData()
    {
        try
        {
            string? filesRoot = FilesDir?.AbsolutePath;
            if (string.IsNullOrEmpty(filesRoot) || Assets == null) return;

            string targetDir = Path.Combine(filesRoot, "bundled-data");
            Directory.CreateDirectory(targetDir);

            string assetManifest = ReadAssetText("refdata/refdata.json");
            string localManifestPath = Path.Combine(targetDir, "refdata.json");
            bool upToDate = File.Exists(localManifestPath)
                            && !string.IsNullOrEmpty(assetManifest)
                            && string.Equals(File.ReadAllText(localManifestPath), assetManifest, StringComparison.Ordinal);

            foreach (string fileName in BundledRefDataFiles)
            {
                string destPath = Path.Combine(targetDir, fileName);
                if (upToDate && File.Exists(destPath)) continue;

                using Stream src = Assets.Open("refdata/" + fileName);
                string tmp = destPath + ".tmp";
                using (FileStream dst = File.Create(tmp))
                {
                    src.CopyTo(dst);
                }
                File.Move(tmp, destPath, overwrite: true);
            }

            UserDataPaths.BundledDataDirectory = targetDir;
        }
        catch (Exception ex)
        {
            AppLogger.LogWarn("Android", "bundled refdata extract failed: " + ex.Message);
        }
    }

    private string ReadAssetText(string assetPath)
    {
        try
        {
            if (Assets == null) return "";
            using Stream s = Assets.Open(assetPath);
            using var reader = new StreamReader(s);
            return reader.ReadToEnd();
        }
        catch
        {
            return "";
        }
    }

    // Android Wi-Fi는 기본적으로 멀티캐스트 패킷을 필터링하므로, mDNS/SSDP 발견을 위해 포그라운드 동안 MulticastLock을 잡는다.
    private void AcquireMulticastLock()
    {
        try
        {
            if (_multicastLock is { IsHeld: true }) return;
            if (GetSystemService(WifiService) is not WifiManager wifi) return;
            _multicastLock ??= wifi.CreateMulticastLock("ketworkscanner-multicast");
            if (_multicastLock != null)
            {
                _multicastLock.SetReferenceCounted(false);
                _multicastLock.Acquire();
            }
        }
        catch (Exception ex)
        {
            AppLogger.LogWarn("Android", "multicast lock failed: " + ex.Message);
        }
    }

    private void ReleaseMulticastLock()
    {
        try
        {
            if (_multicastLock is { IsHeld: true })
                _multicastLock.Release();
        }
        catch
        {
        }
    }

    // SHA-256 해시 검증을 마친 스테이징 APK를 Android 시스템 패키지 설치기로 전달한다.
    // '출처를 알 수 없는 앱 설치' 권한이 아직 없으면 해당 앱 권한 설정 화면을 먼저 연다.
    private ApkInstallOutcome TryInstallApk(string apkPath)
    {
        try
        {
            string? pkg = PackageName;
            if (string.IsNullOrEmpty(pkg)) return ApkInstallOutcome.Failed;

            if (OperatingSystem.IsAndroidVersionAtLeast(26) && !(PackageManager?.CanRequestPackageInstalls() ?? false))
            {
                var permIntent = new Intent(Settings.ActionManageUnknownAppSources, global::Android.Net.Uri.Parse("package:" + pkg));
                permIntent.AddFlags(ActivityFlags.NewTask);
                StartActivity(permIntent);
                return ApkInstallOutcome.PermissionRequired;
            }

            var javaFile = new Java.IO.File(apkPath);
            global::Android.Net.Uri? contentUri = FileProvider.GetUriForFile(this, pkg + ".fileprovider", javaFile);
            if (contentUri == null) return ApkInstallOutcome.Failed;

            var installIntent = new Intent(Intent.ActionView);
            installIntent.SetDataAndType(contentUri, "application/vnd.android.package-archive");
            installIntent.AddFlags(ActivityFlags.GrantReadUriPermission | ActivityFlags.NewTask);
            StartActivity(installIntent);
            return ApkInstallOutcome.Launched;
        }
        catch (Exception ex)
        {
            AppLogger.LogError("Android", "APK install intent failed: " + ex.Message, ex);
            return ApkInstallOutcome.Failed;
        }
    }
}
