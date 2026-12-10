using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia.Controls;
using Avalonia.Interactivity;
using KetworkScanner.Avalonia.Helpers;
using KetworkScanner.History;

namespace KetworkScanner.Avalonia.Views
{
    /// <summary>
    /// SQLite 스캔 이력(ScanHistoryStore)을 보여주는 화면: 최근 스캔, 호스트 인벤토리(자산 승인/소유자·태그), 알림(확인/스누즈).
    /// 그리드에는 표시용 문자열 행만 바인딩한다(시각은 로컬 시간으로 변환).
    /// </summary>
    public partial class HistoryView : UserControl
    {
        private const int DefaultPruneDays = 90;
        private int _pruneDays = DefaultPruneDays;
        private ScanHistoryStore? _history;
        private List<InventoryRow> _allInventory = new();

        public event Action? AlertsChanged;

        public HistoryView()
        {
            InitializeComponent();
            SetRetentionDays(DefaultPruneDays);
        }

        public void Initialize(ScanHistoryStore? history)
        {
            _history = history;
            bool available = history != null;
            BtnRefresh.IsEnabled = available;
            BtnPrune.IsEnabled = available;
            if (!available) TbMsg.Text = Localization.T("history.unavailable");
        }

        public void SetRetentionDays(int retentionDays)
        {
            _pruneDays = retentionDays > 0 ? retentionDays : DefaultPruneDays;
            BtnPrune.Content = string.Format(Localization.T("history.prune"), _pruneDays);
        }

        public void Refresh()
        {
            if (_history == null)
            {
                TbMsg.Text = Localization.T("history.unavailable");
                return;
            }

            var selectedIps = SelectedHosts.Select(h => h.Ip).ToHashSet();
            var selectedAlertIds = SelectedAlerts.Select(a => a.Id).ToHashSet();
            try
            {
                DgScans.ItemsSource = _history.ListScans(100).Select(ScanRow.From).ToList();
                _allInventory = _history.GetInventory().Select(InventoryRow.From).ToList();
                List<AlertRow> alerts = _history.ListAlerts(ChkShowResolved.IsChecked == true).Select(AlertRow.From).ToList();
                ApplyInventoryFilter(selectedIps);
                DgAlerts.ItemsSource = alerts;
                foreach (AlertRow row in alerts) if (selectedAlertIds.Contains(row.Id)) DgAlerts.SelectedItems.Add(row);
                TbMsg.Text = "";
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "history read failed", ex);
                TbMsg.Text = string.Format(Localization.T("history.loadfailed"), ex.Message);
            }
            UpdateSelectionButtons();
        }

        private void TbInventorySearch_TextChanged(object? sender, TextChangedEventArgs e)
        {
            BtnClearInventorySearch.IsVisible = !string.IsNullOrEmpty(TbInventorySearch.Text);
            var selectedIps = SelectedHosts.Select(h => h.Ip).ToHashSet();
            ApplyInventoryFilter(selectedIps);
            UpdateSelectionButtons();
        }

        private void BtnClearInventorySearch_Click(object? sender, RoutedEventArgs e)
        {
            TbInventorySearch.Text = "";
            TbInventorySearch.Focus();
        }

        private void ApplyInventoryFilter(HashSet<string>? selectedIps = null)
        {
            string keyword = TbInventorySearch?.Text?.Trim() ?? "";
            List<InventoryRow> shown = string.IsNullOrEmpty(keyword)
                ? _allInventory
                : _allInventory.Where(r => MatchesInventory(r, keyword)).ToList();

            DgInventory.ItemsSource = shown;
            if (selectedIps is { Count: > 0 })
            {
                foreach (InventoryRow row in shown)
                    if (selectedIps.Contains(row.Ip)) DgInventory.SelectedItems.Add(row);
            }

            if (TbInventoryHeader != null)
            {
                TbInventoryHeader.Text = string.IsNullOrEmpty(keyword)
                    ? $"{Localization.T("history.inventory")} ({_allInventory.Count})"
                    : $"{Localization.T("history.inventory")} ({shown.Count}/{_allInventory.Count})";
            }
        }

        private static bool MatchesInventory(InventoryRow r, string keyword)
        {
            return Has(r.Ip) || Has(r.LastName) || Has(r.LastMac) || Has(r.ApprovedMac)
                || Has(r.LastVendor) || Has(r.LastModel) || Has(r.LastOs) || Has(r.LastPorts)
                || Has(r.Owner) || Has(r.Tags) || Has(r.Note);

            bool Has(string? s) => s?.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false;
        }

        private void BtnRefresh_Click(object? sender, RoutedEventArgs e) => Refresh();

        private void ChkShowResolved_Changed(object? sender, RoutedEventArgs e)
        {
            if (_history != null && DgAlerts != null) Refresh();
        }

        private async void BtnPrune_Click(object? sender, RoutedEventArgs e)
        {
            if (_history == null) return;

            bool confirmed = await SimpleDialogs.ShowConfirmAsync(this,
                string.Format(Localization.T("history.prune.confirm"), _pruneDays),
                string.Format(Localization.T("history.prune"), _pruneDays));
            if (!confirmed) return;

            try
            {
                int removed = _history.Prune(DateTimeOffset.Now.AddDays(-_pruneDays));
                Refresh();
                TbMsg.Text = string.Format(Localization.T("history.pruned"), removed);
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "history prune failed", ex);
                TbMsg.Text = string.Format(Localization.T("history.loadfailed"), ex.Message);
            }
        }

        // ---- 자산 승인 / 소유자·태그 ----

        private List<InventoryRow> SelectedHosts => DgInventory.SelectedItems?.OfType<InventoryRow>().ToList() ?? new List<InventoryRow>();
        private List<AlertRow> SelectedAlerts => DgAlerts.SelectedItems?.OfType<AlertRow>().ToList() ?? new List<AlertRow>();

        private void DgInventory_SelectionChanged(object? sender, SelectionChangedEventArgs e) => UpdateSelectionButtons();
        private void DgAlerts_SelectionChanged(object? sender, SelectionChangedEventArgs e) => UpdateSelectionButtons();

        private void UpdateSelectionButtons()
        {
            bool hosts = _history != null && SelectedHosts.Count > 0;
            BtnApprove.IsEnabled = hosts;
            BtnUnapprove.IsEnabled = hosts;
            BtnSetOwner.IsEnabled = _history != null && SelectedHosts.Count == 1;

            bool alerts = _history != null && SelectedAlerts.Count > 0;
            BtnAck.IsEnabled = alerts;
            BtnSnooze.IsEnabled = alerts;
            BtnReopen.IsEnabled = alerts;
        }

        private void BtnApprove_Click(object? sender, RoutedEventArgs e) => SetApproved(true);
        private void BtnUnapprove_Click(object? sender, RoutedEventArgs e) => SetApproved(false);

        private void SetApproved(bool approved)
        {
            if (_history == null) return;
            List<string> ips = SelectedHosts.Select(h => h.Ip).ToList();
            if (ips.Count == 0) return;
            try
            {
                int n = _history.SetApproved(ips, approved, DateTimeOffset.Now);
                Refresh();
                TbMsg.Text = string.Format(Localization.T(approved ? "msg.asset.approved" : "msg.asset.unapproved"), n);
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "set approved failed", ex);
                TbMsg.Text = string.Format(Localization.T("history.loadfailed"), ex.Message);
            }
        }

        private async void BtnSetOwner_Click(object? sender, RoutedEventArgs e)
        {
            if (_history == null) return;
            InventoryRow? host = SelectedHosts.FirstOrDefault();
            if (host == null) return;

            string[]? values = await SimpleDialogs.ShowInputAsync(this, $"{Localization.T("assets.setowner")} - {host.Ip}",
                new InputField(Localization.T("assets.owner"), host.Owner),
                new InputField(Localization.T("assets.tags"), host.Tags, "lab, printer, critical"),
                new InputField(Localization.T("assets.note"), host.Note));
            if (values == null) return;

            try
            {
                _history.SetHostMeta(host.Ip, values[0].Trim(), values[1].Trim(), values[2].Trim());
                Refresh();
                TbMsg.Text = string.Format(Localization.T("msg.asset.metasaved"), host.Ip);
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "set host meta failed", ex);
                TbMsg.Text = string.Format(Localization.T("history.loadfailed"), ex.Message);
            }
        }

        // ---- 알림 상태 ----

        private void BtnAck_Click(object? sender, RoutedEventArgs e) => SetAlertState(AlertState.Acknowledged, null);
        private void BtnSnooze_Click(object? sender, RoutedEventArgs e) => SetAlertState(AlertState.Snoozed, DateTimeOffset.Now.AddHours(24));
        private void BtnReopen_Click(object? sender, RoutedEventArgs e) => SetAlertState(AlertState.Open, null);

        private void SetAlertState(AlertState state, DateTimeOffset? snoozeUntil)
        {
            if (_history == null) return;
            List<AlertRow> selected = SelectedAlerts;
            if (selected.Count == 0) return;
            try
            {
                foreach (AlertRow a in selected) _history.SetAlertState(a.Id, state, snoozeUntil);
                Refresh();
                TbMsg.Text = Localization.T("alerts.updated");
                AlertsChanged?.Invoke();
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "set alert state failed", ex);
                TbMsg.Text = string.Format(Localization.T("history.loadfailed"), ex.Message);
            }
        }

        private static string Fmt(DateTimeOffset t) => t.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");

        private static string TypeName(ScanChangeType type)
        {
            string key = type switch
            {
                ScanChangeType.NewHost => "change.newhost",
                ScanChangeType.HostOffline => "change.offline",
                ScanChangeType.MacChanged => "change.macchanged",
                ScanChangeType.NewOpenPort => "change.newport",
                ScanChangeType.ProhibitedPort => "change.prohibited",
                ScanChangeType.UnapprovedHost => "change.unapproved",
                ScanChangeType.ApprovedMacMismatch => "change.approvedmac",
                ScanChangeType.HighRisk => "change.highrisk",
                _ => "",
            };
            return key.Length == 0 ? type.ToString() : Localization.T(key).TrimEnd(':').Trim();
        }

        private static string StateName(AlertState state) => state switch
        {
            AlertState.Acknowledged => Localization.T("alerts.state.acked"),
            AlertState.Snoozed => Localization.T("alerts.state.snoozed"),
            AlertState.Resolved => Localization.T("alerts.state.resolved"),
            _ => Localization.T("alerts.state.open"),
        };

        private sealed class ScanRow
        {
            public string Started { get; init; } = "";
            public string Finished { get; init; } = "";
            public string SystemName { get; init; } = "";
            public int Total { get; init; }
            public int Alive { get; init; }
            public int Prohibited { get; init; }
            public string Scheduled { get; init; } = "";

            public static ScanRow From(ScanSummary s) => new()
            {
                Started = Fmt(s.StartedAt),
                Finished = Fmt(s.FinishedAt),
                SystemName = s.SystemName,
                Total = s.Total,
                Alive = s.Alive,
                Prohibited = s.Prohibited,
                Scheduled = s.Scheduled ? "✓" : "",
            };
        }

        private sealed class InventoryRow
        {
            public string Ip { get; init; } = "";
            public string Approved { get; init; } = "";
            public string ApprovedMac { get; init; } = "";
            public string Owner { get; init; } = "";
            public string Tags { get; init; } = "";
            public string Note { get; init; } = "";
            public string Risk { get; init; } = "";
            public string FirstSeen { get; init; } = "";
            public string LastSeen { get; init; } = "";
            public string LastAlive { get; init; } = "";
            public string LastName { get; init; } = "";
            public string LastMac { get; init; } = "";
            public string LastVendor { get; init; } = "";
            public string LastModel { get; init; } = "";
            public string LastOs { get; init; } = "";
            public string LastPorts { get; init; } = "";
            public int SeenCount { get; init; }

            public static InventoryRow From(HostInventoryEntry h) => new()
            {
                Ip = h.Ip,
                Approved = h.Approved ? "✓" : "",
                ApprovedMac = h.ApprovedMac,
                Owner = h.Owner,
                Tags = h.Tags,
                Note = h.Note,
                Risk = h.RiskScore > 0 ? h.RiskScore.ToString() : "",
                FirstSeen = Fmt(h.FirstSeen),
                LastSeen = Fmt(h.LastSeen),
                LastAlive = h.LastAliveAt is DateTimeOffset alive ? Fmt(alive) : "",
                LastName = h.LastName,
                LastMac = h.LastMac,
                LastVendor = h.LastVendor,
                LastModel = h.LastModel,
                LastOs = h.LastOs,
                LastPorts = h.LastPorts,
                SeenCount = h.SeenCount,
            };
        }

        private sealed class AlertRow
        {
            public long Id { get; init; }
            public string State { get; init; } = "";
            public string Type { get; init; } = "";
            public string Ip { get; init; } = "";
            public string Detail { get; init; } = "";
            public string First { get; init; } = "";
            public string Last { get; init; } = "";
            public int Count { get; init; }

            public static AlertRow From(AlertRecord a) => new()
            {
                Id = a.Id,
                State = StateName(a.State) + (a.State == AlertState.Snoozed && a.SnoozeUntil is DateTimeOffset until ? $" → {Fmt(until)}" : ""),
                Type = TypeName(a.Type),
                Ip = a.Ip,
                Detail = a.Detail,
                First = Fmt(a.FirstSeen),
                Last = Fmt(a.LastSeen),
                Count = a.Count,
            };
        }
    }
}
