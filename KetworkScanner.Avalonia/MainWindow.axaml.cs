using Avalonia.Controls;

namespace KetworkScanner.Avalonia;

public partial class MainWindow : Window
{
    public MainView ShellView => Shell;

    public MainWindow()
    {
        InitializeComponent();
        Closing += (_, _) => Shell.Shutdown();
    }
}
