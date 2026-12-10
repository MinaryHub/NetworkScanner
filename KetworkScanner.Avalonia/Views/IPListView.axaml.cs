using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using KetworkScanner.Alerts;
using KetworkScanner.Avalonia.Helpers;
using KetworkScanner.Network;
using KetworkScanner.Reports;

namespace KetworkScanner.Avalonia.Views
{
    /// <summary>
    /// 실제 스캔/저장/불러오기 로직은 KetworkScanner.Core의 ScanEngine에 있다.
    /// 이 클래스는 Avalonia 컨트롤과 ScanEngine 이벤트를 연결하는 얇은 어댑터 역할만 한다.
    /// </summary>
    public partial class IPListView : UserControl
    {
        private readonly IPInfoList _items = new IPInfoList();
        private readonly OUIInfo _oui = new OUIInfo();
        private readonly DispatcherTimer _searchDebounceTimer;
        private ScanEngine? _engine;

        // 대규모(/16) 병렬 스캔 시 UI 큐가 수만 개의 대리자로 포화되지 않도록 진행률/요약 이벤트를 병합한다.
        private int _progressPostPending;
        private volatile int _latestProgress;
        private int _summaryPostPending;
        private volatile int _latestAlive;
        private volatile int _latestDead;
        private volatile int _latestTotal;

        private static readonly IBrush TealBorder = ThemeBrushes.Get("TealBrush", "#FF0F766E");
        private static readonly IBrush LineBorder = ThemeBrushes.Get("LineBrush", "#FFD9E0E7");

        public IScanConfigProvider? Config { get; set; }

        // 엔진 이벤트를 UI 스레드에서 다시 내보낸다. MainView가 알림 전송/outbox 갱신에 쓴다.
        public event Action<AlertOutcome>? AlertsProcessed;
        public event Action? ScanStarted;
        public event Action? ScanFinished;
        public event Action<string>? ProfileChanged;

        public ScanServices? Services => _engine?.Services;

        private bool _profileSyncing;

        public IPListView()
        {
            InitializeComponent();
            _searchDebounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
            _searchDebounceTimer.Tick += (_, _) =>
            {
                _searchDebounceTimer.Stop();
                RefreshGrid();
            };

            _oui.LoadInfo();
            BuildProfileCombo();
            RefreshGrid();
        }

        public void Initialize(IScanConfigProvider config, ScanServices? services = null, ScanOptions? options = null)
        {
            Config = config;
            _engine = new ScanEngine(_items, _oui, Config, services, options);
            if (options != null) SetProfile(ScanProfiles.Name(options.Profile));
            SetMenuItemEnabled("MenuItemApprove", services?.History != null);
            SetMenuItemEnabled("MenuItemUnapprove", services?.History != null);

            _engine.Message += msg => Dispatcher.UIThread.Post(() => TbStatusLine.Text = msg);
            _engine.ProgressMaxChanged += max => Dispatcher.UIThread.Post(() =>
            {
                PbProgress.Maximum = max;
                PbProgress.Value = 0;
                UpdateProgressPercentText(0, max);
            });
            _engine.ProgressChanged += val =>
            {
                _latestProgress = val;
                if (Interlocked.Exchange(ref _progressPostPending, 1) != 0) return;
                Dispatcher.UIThread.Post(() =>
                {
                    Interlocked.Exchange(ref _progressPostPending, 0);
                    int cur = _latestProgress;
                    PbProgress.Value = cur;
                    UpdateProgressPercentText(cur, (int)PbProgress.Maximum);
                }, DispatcherPriority.Background);
            };
            _engine.ResultsSummaryChanged += (alive, dead, total) =>
            {
                _latestAlive = alive;
                _latestDead = dead;
                _latestTotal = total;
                if (Interlocked.Exchange(ref _summaryPostPending, 1) != 0) return;
                Dispatcher.UIThread.Post(() =>
                {
                    Interlocked.Exchange(ref _summaryPostPending, 0);
                    TbTotal.Text = _latestTotal.ToString();
                    TbUp.Text = _latestAlive.ToString();
                    TbDown.Text = _latestDead.ToString();
                }, DispatcherPriority.Background);
            };
            _engine.ItemsRefreshNeeded += RequestGridRefresh;
            _engine.ScanStarted += () => Dispatcher.UIThread.Post(() =>
            {
                SetScanningState(true);
                ScanStarted?.Invoke();
            });
            _engine.ScanFinished += () => Dispatcher.UIThread.Post(() =>
            {
                SetScanningState(false);
                RefreshGrid();
                TbProgressPercent.Text = "";
                ScanFinished?.Invoke();
            });
            _engine.ScanChangesDetected += changes => Dispatcher.UIThread.Post(() => ReportChanges(changes));
            _engine.AlertsProcessed += outcome => Dispatcher.UIThread.Post(() => AlertsProcessed?.Invoke(outcome));

            _engine.InitFromConfig();
        }

        // ---- 스캔 프로필 ----

        private void BuildProfileCombo()
        {
            _profileSyncing = true;
            foreach (ScanProfileKind kind in ScanProfiles.All)
                CmbProfile.Items.Add(new ComboBoxItem { Content = ScanProfiles.DisplayName(kind), Tag = ScanProfiles.Name(kind) });
            CmbProfile.SelectedIndex = ScanProfiles.All.ToList().IndexOf(ScanProfileKind.Standard);
            _profileSyncing = false;
        }

        public void SetProfile(string name)
        {
            string tag = ScanProfiles.Name(ScanProfiles.Parse(name));
            _profileSyncing = true;
            try
            {
                for (int i = 0; i < CmbProfile.Items.Count; i++)
                {
                    if (CmbProfile.Items[i] is ComboBoxItem item && (item.Tag as string) == tag) { CmbProfile.SelectedIndex = i; break; }
                }
            }
            finally { _profileSyncing = false; }
        }

        private void CmbProfile_SelectionChanged(object? sender, SelectionChangedEventArgs e)
        {
            if (_profileSyncing || _engine == null) return;
            if ((CmbProfile.SelectedItem as ComboBoxItem)?.Tag is not string tag) return;

            try
            {
                AppSettingsData data = AppSettingsStore.LoadSettings();
                data.ScanProfile = tag;
                AppSettingsStore.SaveSettings(data);
                ApplyOptions(ScanOptions.FromSettings(data));
                ProfileChanged?.Invoke(tag);
                TbMsg.Text = string.Format(Localization.T("msg.profile.applied"), ScanProfiles.DisplayName(ScanProfiles.Parse(tag)));
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "profile change failed", ex);
                TbMsg.Text = ex.Message;
            }
        }

        private void SetMenuItemEnabled(string name, bool enabled)
        {
            if (DgIPList.ContextMenu is not ContextMenu menu) return;
            foreach (object? item in menu.Items)
                if (item is MenuItem mi && mi.Name == name) mi.IsEnabled = enabled;
        }

        // 직전 스캔 대비 변화를 로그에 남기고, 보안상 중요한 변화(MAC 변경/위험 포트)는 팝업으로 경고한다.
        private async void ReportChanges(IReadOnlyList<ScanChange> changes)
        {
            var security = new List<string>();
            foreach (ScanChange c in changes)
            {
                string line = ScanDiff.Describe(c);
                if (ScanDiff.IsSecurityRelevant(c.Type)) { AppLogger.LogError("KetworkScanner", line); security.Add(line); }
                else AppLogger.LogInfo("KetworkScanner", line);
            }

            TbMsg.Text = $"{changes.Count} {Localization.T("change.detected")}"
                + (security.Count > 0 ? $" ({security.Count} {Localization.T("change.securityalert")})" : "");

            if (security.Count > 0)
            {
                await SimpleDialogs.ShowMessageAsync(this, string.Join("\n", security), Localization.T("change.dialogtitle"));
            }
        }

        public string GetColumnWidths() => ColumnLayout.Serialize(DgIPList);
        public void ApplyColumnWidths(string saved) => ColumnLayout.Apply(DgIPList, saved);

        private int _refreshPending;
        private void RequestGridRefresh()
        {
            if (Interlocked.Exchange(ref _refreshPending, 1) != 0) return;
            Dispatcher.UIThread.Post(() =>
            {
                Interlocked.Exchange(ref _refreshPending, 0);
                RefreshGrid();
            }, DispatcherPriority.Background);
        }

        private void SetScanningState(bool scanning)
        {
            BtnScan.IsEnabled = !scanning;
            BtnStop.IsEnabled = scanning;
            TbScanLabel.Text = scanning ? Localization.T("btn.scanning") : Localization.T("btn.scan");
        }

        private void UpdateProgressPercentText(int value, int max)
        {
            TbProgressPercent.Text = max > 0 ? $"{value * 100 / max}% ({value}/{max})" : "";
        }

        private void RefreshGrid()
        {
            List<IPInfo> shown = FilterItems(out int risk);
            DgIPList.ItemsSource = null;
            DgIPList.ItemsSource = shown;
            TbResult.Text = shown.Count.ToString();

            TbRisk.Text = risk.ToString();
            TileRisk.Classes.Set("risk", risk > 0);
            UpdateTileFilterHighlights();
        }

        private void UpdateTileFilterHighlights()
        {
            bool aliveOnly = ChkAliveOnly.IsChecked == true;
            bool riskOnly = ChkRiskOnly.IsChecked == true;

            TileTotal.BorderBrush = (!aliveOnly && !riskOnly) ? TealBorder : LineBorder;
            TileTotal.BorderThickness = (!aliveOnly && !riskOnly) ? new Thickness(2) : new Thickness(1);

            TileUp.BorderBrush = aliveOnly ? TealBorder : LineBorder;
            TileUp.BorderThickness = aliveOnly ? new Thickness(2) : new Thickness(1);

            if (riskOnly)
            {
                TileRisk.BorderBrush = TealBorder;
                TileRisk.BorderThickness = new Thickness(2);
            }
            else
            {
                TileRisk.ClearValue(Border.BorderBrushProperty);
                TileRisk.BorderThickness = new Thickness(1);
            }
        }

        private List<IPInfo> FilterItems(out int totalRisk)
        {
            object sync = _engine?.ItemsSyncRoot ?? _items;
            string keyword = TbSearch.Text?.Trim() ?? "";
            bool aliveOnly = ChkAliveOnly.IsChecked == true;
            bool riskOnly = ChkRiskOnly.IsChecked == true;
            lock (sync)
            {
                var result = new List<IPInfo>(_items.Count);
                int riskCount = 0;
                foreach (IPInfo i in _items)
                {
                    bool isWarn = i.StatusKey == "warn";
                    if (isWarn) riskCount++;
                    if (aliveOnly && !i.Alive) continue;
                    if (riskOnly && !isWarn) continue;
                    if (!string.IsNullOrEmpty(keyword) && !Matches(i, keyword)) continue;
                    result.Add(i);
                }
                totalRisk = riskCount;
                return result;
            }
        }

        private void Filter_Changed(object? sender, RoutedEventArgs e) => RefreshGrid();

        private void TileTotal_PointerPressed(object? sender, PointerPressedEventArgs e)
        {
            ChkAliveOnly.IsChecked = false;
            ChkRiskOnly.IsChecked = false;
            RefreshGrid();
        }

        private void TileUp_PointerPressed(object? sender, PointerPressedEventArgs e)
        {
            bool next = ChkAliveOnly.IsChecked != true;
            ChkAliveOnly.IsChecked = next;
            if (next) ChkRiskOnly.IsChecked = false;
            RefreshGrid();
        }

        private void TileRisk_PointerPressed(object? sender, PointerPressedEventArgs e)
        {
            ChkRiskOnly.IsChecked = ChkRiskOnly.IsChecked != true;
            RefreshGrid();
        }

        private static bool Matches(IPInfo info, string keyword)
        {
            return Has(info.Ip) || Has(info.SystemName) || Has(info.Macaddr) || Has(info.Vendor)
                || Has(info.Ports) || Has(info.Description) || Has(info.Model) || Has(info.OsVersion)
                || Has(info.DeviceType) || Has(info.OsGuess) || Has(info.Service) || Has(info.SwitchPort);

            bool Has(string? text) => text?.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false;
        }

        private void TbSearch_TextChanged(object? sender, TextChangedEventArgs e)
        {
            BtnClearSearch.IsVisible = !string.IsNullOrEmpty(TbSearch.Text);
            int count;
            object sync = _engine?.ItemsSyncRoot ?? _items;
            lock (sync) count = _items.Count;

            if (count <= 200)
            {
                _searchDebounceTimer.Stop();
                RefreshGrid();
            }
            else
            {
                _searchDebounceTimer.Stop();
                _searchDebounceTimer.Start();
            }
        }

        private void BtnClearSearch_Click(object? sender, RoutedEventArgs e)
        {
            TbSearch.Text = "";
            TbSearch.Focus();
        }

        private async void IPListView_KeyDown(object? sender, KeyEventArgs e)
        {
            if (e.Key == Key.F5)
            {
                if (!IsScanning()) StartScan();
                e.Handled = true;
                return;
            }
            if (e.Key == Key.Escape)
            {
                if (IsScanning())
                {
                    _engine?.ScanningStop();
                    e.Handled = true;
                }
                else if (!string.IsNullOrEmpty(TbSearch.Text))
                {
                    TbSearch.Text = "";
                    e.Handled = true;
                }
                return;
            }
            if (e.Key == Key.F && e.KeyModifiers.HasFlag(KeyModifiers.Control))
            {
                TbSearch.Focus();
                TbSearch.SelectAll();
                e.Handled = true;
                return;
            }
            if (e.Key == Key.C && e.KeyModifiers.HasFlag(KeyModifiers.Control)
                && TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() is not TextBox
                && SelectedItem != null)
            {
                await CopyTextAsync(SelectedItem.Ip);
                e.Handled = true;
            }
        }

        public void ClearItems()
        {
            object sync = _engine?.ItemsSyncRoot ?? _items;
            lock (sync) _items.Clear();
            RefreshGrid();
        }

        public void LoadIPInfo(string filename)
        {
            _engine?.LoadIPInfo(filename);
            RefreshGrid();
        }

        public void ReloadReferenceData() => _oui.LoadInfo();

        public void ApplyOptions(ScanOptions options)
        {
            if (_engine != null) _engine.Options = options;
        }

        public void SchedulingScan() => _engine?.StartSchedulingScan(Config?.GetSystemName() ?? "");
        public void StartScan() => _engine?.StartRefreshAllRange(Config?.GetSystemName() ?? "");
        public bool IsScanning() => _engine?.IsScanning() ?? false;
        public void GetLatestFilePath(string prefixName) => _engine?.GetLatestFilePath(prefixName);

        private void BtnScan_Click(object? sender, RoutedEventArgs e) => _engine?.StartRefreshAllRange(Config?.GetSystemName() ?? "");
        private void BtnStop_Click(object? sender, RoutedEventArgs e) => _engine?.ScanningStop();

        private async void BtnNewFile_Click(object? sender, RoutedEventArgs e)
        {
            if (await SimpleDialogs.ShowConfirmAsync(this, Localization.T("msg.deleteall"), Localization.T("msg.delete")))
            {
                ClearItems();
            }
        }

        private async void BtnLoadFile_Click(object? sender, RoutedEventArgs e)
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider == null) return;

            string envDir = ScanEngine.GetEnvDirectory();
            Directory.CreateDirectory(envDir);

            var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = Localization.T("iplist.open.title"),
                AllowMultiple = false,
                SuggestedStartLocation = await topLevel.StorageProvider.TryGetFolderFromPathAsync(envDir),
                FileTypeFilter = new[] { new FilePickerFileType(Localization.T("file.csv")) { Patterns = new[] { "*.csv" } } },
            });

            var file = files.FirstOrDefault();
            if (file == null) return;

            string? localPath = file.TryGetLocalPath();
            if (!string.IsNullOrEmpty(localPath))
            {
                LoadIPInfo(localPath);
                return;
            }

            // Android SAF(content://) 등 로컬 경로가 없는 파일은 스트림으로 읽어 적재한다.
            try
            {
                await using var stream = await file.OpenReadAsync();
                using var reader = new StreamReader(stream);
                string text = await reader.ReadToEndAsync();
                _engine?.LoadIPInfoFromText(text);
                RefreshGrid();
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "csv stream load failed", ex);
                TbMsg.Text = ex.Message;
            }
        }

        private async void BtnSaveFile_Click(object? sender, RoutedEventArgs e)
        {
            if (_engine == null) return;
            await _engine.WriteIPInfo(false, Config?.GetSystemName() ?? "");
        }

        private async void BtnReport_Click(object? sender, RoutedEventArgs e)
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider == null || _engine == null) return;

            List<IPInfo> snapshot;
            lock (_engine.ItemsSyncRoot) snapshot = _items.ToList();
            if (snapshot.Count == 0) { TbMsg.Text = Localization.T("msg.noresult.report"); return; }

            var file = await topLevel.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = Localization.T("btn.report.all"),
                SuggestedFileName = $"KetworkScanner_{DateTime.Now:yyyyMMdd_HHmmss}.html",
                DefaultExtension = "html",
                FileTypeChoices = new[]
                {
                    new FilePickerFileType("HTML") { Patterns = new[] { "*.html" } },
                    new FilePickerFileType("PDF") { Patterns = new[] { "*.pdf" } },
                    new FilePickerFileType("JSON") { Patterns = new[] { "*.json" } },
                },
            });
            if (file == null) return;

            string ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string systemName = Config?.GetSystemName() ?? "";
            try
            {
                // PDF는 메모리 바이트 배열로 생성해 로컬 파일과 Android SAF(content://) 스트림 모두에서 동작하게 한다.
                if (file.Name.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase))
                {
                    byte[] pdfBytes = await Task.Run(() => PdfReport.Build(snapshot, systemName, ts));
                    await using var pdfStream = await file.OpenWriteAsync();
                    await pdfStream.WriteAsync(pdfBytes);
                    TbMsg.Text = Localization.T("msg.report.saved.pdf");
                    return;
                }

                bool json = file.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
                string content = json
                    ? ReportGenerator.BuildJson(snapshot, systemName, ts)
                    : ReportGenerator.BuildHtml(snapshot, systemName, ts);

                await using var stream = await file.OpenWriteAsync();
                await using var writer = new StreamWriter(stream);
                await writer.WriteAsync(content);
                TbMsg.Text = json ? Localization.T("msg.report.saved.json") : Localization.T("msg.report.saved.html");
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "report save failed", ex);
                TbMsg.Text = string.Format(Localization.T("msg.report.savefailed"), ex.Message);
            }
        }

        // ---- 상세 / 웹 열기 / 복사 / 자산 승인 ----

        private void DgIPList_DoubleTapped(object? sender, TappedEventArgs e) => ShowDetails();
        private void MenuItemDetails_Click(object? sender, RoutedEventArgs e) => ShowDetails();

        private void ShowDetails()
        {
            if (SelectedItem == null) return;
            _ = HostDetailsView.ShowAsync(this, SelectedItem);
        }

        private async void MenuItemOpenWeb_Click(object? sender, RoutedEventArgs e)
        {
            IPInfo? info = SelectedItem;
            if (info == null) return;
            var launcher = TopLevel.GetTopLevel(this)?.Launcher;
            if (launcher == null) return;

            string url = ProbeExtensions.ContainsPort(info.Ports, 443) ? $"https://{info.Ip}"
                : ProbeExtensions.ContainsPort(info.Ports, 8443) ? $"https://{info.Ip}:8443"
                : ProbeExtensions.ContainsPort(info.Ports, 8080) && !ProbeExtensions.ContainsPort(info.Ports, 80) ? $"http://{info.Ip}:8080"
                : $"http://{info.Ip}";

            await launcher.LaunchUriAsync(new Uri(url));
        }

        private async void MenuItemCopyIp_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem != null) await CopyTextAsync(SelectedItem.Ip);
        }

        private async void MenuItemCopyMac_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem != null && !string.IsNullOrWhiteSpace(SelectedItem.Macaddr))
                await CopyTextAsync(SelectedItem.Macaddr);
        }

        private async void MenuItemCopySummary_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem != null)
                await CopyTextAsync(HostDetailsView.FormatSummary(SelectedItem), label: SelectedItem.Ip);
        }

        private async Task CopyTextAsync(string text, string? label = null)
        {
            var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
            if (clipboard == null) return;
            await clipboard.SetTextAsync(text);
            TbMsg.Text = string.Format(Localization.T("msg.copied"), label ?? text);
        }

        private void MenuItemApprove_Click(object? sender, RoutedEventArgs e) => SetApproved(true);
        private void MenuItemUnapprove_Click(object? sender, RoutedEventArgs e) => SetApproved(false);

        private void SetApproved(bool approved)
        {
            IPInfo? info = SelectedItem;
            var history = Services?.History;
            if (info == null || history == null) return;
            try
            {
                history.SetApproved(new[] { info.Ip }, approved, DateTimeOffset.Now);
                info.Approved = approved;
                RefreshGrid();
                TbMsg.Text = string.Format(Localization.T(approved ? "msg.asset.approved" : "msg.asset.unapproved"), 1);
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", approved ? "approve failed" : "unapprove failed", ex);
                TbMsg.Text = ex.Message;
            }
        }

        private async void MenuItemWakeOnLan_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem == null) return;
            if (string.IsNullOrWhiteSpace(SelectedItem.Macaddr))
            {
                TbMsg.Text = Localization.T("msg.wol.nomac");
                return;
            }

            bool ok = WakeOnLan.Send(SelectedItem.Macaddr);
            TbMsg.Text = ok
                ? $"{Localization.T("msg.wol.sent")} {SelectedItem.Macaddr}"
                : Localization.T("msg.wol.failed");

            if (!ok)
                await SimpleDialogs.ShowMessageAsync(this, Localization.T("msg.wol.failed"));
        }

        private IPInfo? SelectedItem => DgIPList.SelectedItem as IPInfo;

        private void MenuItemPing_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem == null || _engine == null) return;
            _ = _engine.PingOnceAsync(SelectedItem.Ip);
        }

        private void MenuItemCheckPort_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem == null) return;
            _engine?.StartCheckUserPortList(SelectedItem.Ip);
        }

        private void MenuItemCheckReservedPort_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem == null) return;
            _engine?.StartCheckReservedPortList(SelectedItem.Ip);
        }

        private void MenuItemCheckProhibitPort_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem == null) return;
            _engine?.StartCheckProhibitPortList(SelectedItem.Ip);
        }

        private void MenuItemRemove_Click(object? sender, RoutedEventArgs e)
        {
            if (SelectedItem == null) return;
            string ip = SelectedItem.Ip;
            object sync = _engine?.ItemsSyncRoot ?? _items;
            lock (sync) _items.DelItem(ip);
            RefreshGrid();
        }
    }
}
