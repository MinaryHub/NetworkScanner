using Avalonia.Controls;

namespace KetworkScanner.Avalonia.Views;

public partial class HostDetailsWindow : Window
{
    public HostDetailsWindow()
    {
        InitializeComponent();
        DetailsView.CloseRequested += Close;
    }

    public void Load(IPInfo info) => DetailsView.Load(info);
}
