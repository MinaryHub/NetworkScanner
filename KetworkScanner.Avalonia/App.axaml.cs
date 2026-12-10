using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;

namespace KetworkScanner.Avalonia;

public partial class App : Application
{
    public const string LogSource = "KetworkScanner";
    private static int _globalHandlersRegistered;

    public MainView? ActiveMainView { get; private set; }

    public override void Initialize()
    {
        RegisterGlobalHandlers();
        try
        {
            Localization.Current = AppSettingsStore.LoadSettings().Language;
        }
        catch (Exception ex)
        {
            AppLogger.LogWarn(LogSource, "startup language load failed: " + ex.Message);
        }
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        // Core의 각 모듈이 내는 오류 콜백을 파일 로거(AppLogger)에 연결한다.
        OUIInfo.OnError = message => AppLogger.LogError(LogSource, message);
        KetworkScanner.Network.IcmpPinger.OnError = message => AppLogger.LogError(LogSource, message);
        PortReferenceLoader.OnError = message => AppLogger.LogError(LogSource, message);
        AppSettingsStore.OnError = message => AppLogger.LogError(LogSource, message);
        WakeOnLan.OnError = message => AppLogger.LogError(LogSource, message);
        KetworkScanner.Secrets.SecretStoreDiagnostics.OnError = message => AppLogger.LogError(LogSource, message);

        // UI 스레드(디스패처)에서 처리되지 않은 예외: 이벤트 핸들러 하나의 오류로 앱 전체가 죽지 않도록
        // 로그에 남기고 계속 진행한다. (Dispatcher.UIThread는 플랫폼 초기화 뒤에만 안전하게 쓸 수 있어 여기서 건다.)
        Dispatcher.UIThread.UnhandledException += (_, e) =>
        {
            AppLogger.LogError(LogSource, "unhandled", e.Exception);
            WriteCrashFile(e.Exception);
            e.Handled = true;
        };

#if !ANDROID_APP
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var win = new MainWindow();
            ActiveMainView = win.ShellView;
            desktop.MainWindow = win;
        }
        else
#endif
        if (ApplicationLifetime is ISingleViewApplicationLifetime singleView)
        {
            var view = new MainView();
            ActiveMainView = view;
            singleView.MainView = view;
        }

        base.OnFrameworkInitializationCompleted();
    }

    internal static void RegisterGlobalHandlers()
    {
        if (Interlocked.Exchange(ref _globalHandlersRegistered, 1) != 0) return;

        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            Exception ex = e.ExceptionObject as Exception ?? new Exception(e.ExceptionObject?.ToString() ?? "unknown");
            AppLogger.LogError(LogSource, "unhandled", ex);
            if (e.IsTerminating) WriteCrashFile(ex);
        };
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            AppLogger.LogError(LogSource, "unhandled", e.Exception);
            e.SetObserved();
        };
    }

    // 로그 폴더에 crash.txt를 남긴다(OS 불문). 로그 폴더 자체를 못 만들면 조용히 포기한다.
    internal static void WriteCrashFile(Exception ex)
    {
        try
        {
            string dir = AppLogger.LogsDirectory;
            Directory.CreateDirectory(dir);
            string text = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {Localization.T("app.crash")} {dir}{Environment.NewLine}{ex}{Environment.NewLine}";
            File.AppendAllText(Path.Combine(dir, "crash.txt"), text);
        }
        catch
        {
            // 크래시 처리 중의 2차 오류는 무시한다.
        }
    }
}