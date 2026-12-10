using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace KetworkScanner.Avalonia.Views
{
    public partial class RefPortListView : UserControl
    {
        public List<RefPortInfo> ReservedPortList { get; private set; } = new List<RefPortInfo>();
        public List<RefPortInfo> ProhibitPortList { get; private set; } = new List<RefPortInfo>();

        // "지금 갱신" 버튼. MainView가 ReferenceDataUpdater를 돌리고 LoadInfo()/ShowStatus()로 결과를 반영한다.
        public event Action? UpdateRequested;

        public RefPortListView()
        {
            InitializeComponent();
            LoadInfo();
        }

        private void RefPortListView_SizeChanged(object? sender, SizeChangedEventArgs e)
        {
            bool narrow = e.NewSize.Width > 0 && e.NewSize.Width < 680;
            if (narrow)
            {
                ListsGrid.ColumnDefinitions = new ColumnDefinitions("*");
                ListsGrid.RowDefinitions = new RowDefinitions("*,*");
                Grid.SetRow(PaneReserved, 0);
                Grid.SetColumn(PaneReserved, 0);
                Grid.SetRow(PaneBackdoor, 1);
                Grid.SetColumn(PaneBackdoor, 0);
            }
            else
            {
                ListsGrid.ColumnDefinitions = new ColumnDefinitions("*,*");
                ListsGrid.RowDefinitions = new RowDefinitions("*");
                Grid.SetRow(PaneReserved, 0);
                Grid.SetColumn(PaneReserved, 0);
                Grid.SetRow(PaneBackdoor, 0);
                Grid.SetColumn(PaneBackdoor, 1);
            }
        }

        public void ShowStatus(string text) => TbRefStatus.Text = text;
        public void SetBusy(bool busy) => BtnRefUpdate.IsEnabled = !busy;
        private void BtnRefUpdate_Click(object? sender, RoutedEventArgs e) => UpdateRequested?.Invoke();

        private void TbPortSearch_TextChanged(object? sender, TextChangedEventArgs e)
        {
            BtnClearPortSearch.IsVisible = !string.IsNullOrEmpty(TbPortSearch.Text);
            ApplyFilter();
        }

        private void BtnClearPortSearch_Click(object? sender, RoutedEventArgs e)
        {
            TbPortSearch.Text = "";
            TbPortSearch.Focus();
        }

        public void LoadInfo()
        {
            var (reserved, prohibited) = PortReferenceLoader.Load();
            ReservedPortList = reserved;
            ProhibitPortList = prohibited;
            ApplyFilter();
        }

        private void ApplyFilter()
        {
            string keyword = TbPortSearch?.Text?.Trim() ?? "";
            List<RefPortInfo> reservedShown = string.IsNullOrEmpty(keyword)
                ? ReservedPortList
                : ReservedPortList.Where(p => Matches(p, keyword)).ToList();
            List<RefPortInfo> prohibitShown = string.IsNullOrEmpty(keyword)
                ? ProhibitPortList
                : ProhibitPortList.Where(p => Matches(p, keyword)).ToList();

            LbOpenPortList.ItemsSource = reservedShown;
            LbProhibitPortList.ItemsSource = prohibitShown;

            TbReservedHeader.Text = string.IsNullOrEmpty(keyword)
                ? $"{Localization.T("portinfo.reserved")} ({ReservedPortList.Count})"
                : $"{Localization.T("portinfo.reserved")} ({reservedShown.Count}/{ReservedPortList.Count})";
            TbBackdoorHeader.Text = string.IsNullOrEmpty(keyword)
                ? $"{Localization.T("portinfo.backdoor")} ({ProhibitPortList.Count})"
                : $"{Localization.T("portinfo.backdoor")} ({prohibitShown.Count}/{ProhibitPortList.Count})";
        }

        private static bool Matches(RefPortInfo p, string keyword)
            => p.PortNo.ToString().Contains(keyword, StringComparison.OrdinalIgnoreCase)
               || (p.Portname?.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false)
               || (p.Protocol?.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false);
    }
}
