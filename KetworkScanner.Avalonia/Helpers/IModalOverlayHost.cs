using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.VisualTree;

namespace KetworkScanner.Avalonia.Helpers;

// 단일 뷰 플랫폼(Android ISingleViewApplicationLifetime 등)에서 새 Window 대신
// 루트 화면 위에 모달 카드 오버레이를 띄우기 위한 호스트 인터페이스.
public interface IModalOverlayHost
{
    void PushOverlay(Control modalCard);
    void PopOverlay(Control modalCard);
}

public static class ModalOverlayHost
{
    public static IModalOverlayHost? Find(Control? context)
    {
        for (Visual? v = context; v != null; v = v.GetVisualParent())
        {
            if (v is IModalOverlayHost host) return host;
        }

        if (context != null && TopLevel.GetTopLevel(context) is ContentControl top && top.Content is IModalOverlayHost topHost)
            return topHost;

        if (Application.Current?.ApplicationLifetime is ISingleViewApplicationLifetime single
            && single.MainView is IModalOverlayHost singleHost)
            return singleHost;

        if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop
            && desktop.MainWindow?.Content is IModalOverlayHost winHost)
            return winHost;

        return null;
    }
}
