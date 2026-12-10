using Avalonia;
using System;
#if !STORE_BUILD && !ANDROID_APP
using Velopack;
#endif

namespace KetworkScanner.Avalonia;

class Program
{
    // Initialization code. Don't use any Avalonia, third-party APIs or any
    // SynchronizationContext-reliant code before AppMain is called: things aren't initialized
    // yet and stuff might break.
    [STAThread]
    public static int Main(string[] args)
    {
        // Velopack이 패키지(설치/제거/업데이트 등 OS별 라이프사이클 이벤트)를 올바르게 처리하려면
        // 다른 초기화보다 먼저 호출되어야 한다. 자동 업데이트 기능을 아직 사용하지 않더라도,
        // vpk로 패키징된 실행 파일이 정상 동작하려면(특히 Windows 설치 시) 반드시 필요하다.
#if !STORE_BUILD && !ANDROID_APP
        VelopackApp.Build().Run();
#endif

        App.RegisterGlobalHandlers();

        try
        {
            // UI를 만들기 전에 설정에서 언어를 읽어 적용한다(마크업 확장이 로드 시점에 이 값을 참조).
            Localization.Current = AppSettingsStore.LoadSettings().Language;

            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        catch (Exception ex)
        {
            // UI 스레드까지 올라온 치명적 오류. 로그 + crash.txt를 남기고 비정상 종료 코드로 나간다.
            AppLogger.LogError(App.LogSource, "unhandled", ex);
            App.WriteCrashFile(ex);
            return 1;
        }
    }

    // Avalonia configuration, don't remove; also used by visual designer.
    public static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}
