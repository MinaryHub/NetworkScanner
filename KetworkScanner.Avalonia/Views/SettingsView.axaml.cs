using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using KetworkScanner.Alerts;
using KetworkScanner.Avalonia.Helpers;
using KetworkScanner.History;
using KetworkScanner.Support;
using KetworkScanner.Upload;

namespace KetworkScanner.Avalonia.Views
{
    /// <summary>
    /// 실제 설정 파일 읽기/쓰기는 KetworkScanner.Core의 AppSettingsStore에 있다.
    /// 이 클래스는 Avalonia 컨트롤과 AppSettingsData를 서로 매핑하는 얇은 어댑터 역할만 한다.
    /// </summary>
    public partial class SettingsView : UserControl
    {
        public ScanRangeList ScanRanges { get; } = new ScanRangeList();
        private readonly CheckBox[] _hourCheckboxes = new CheckBox[24];
        private AppSettingsData _loaded = new AppSettingsData();
        private readonly string _startupDiscovery;

        public void MarkUsageNoticeAccepted() => _loaded.UsageNoticeAccepted = true;

        public event Action<AppSettingsData>? SettingsSaved;

        private ScanHistoryStore? _history;

        public SettingsView()
        {
            InitializeComponent();
            BuildHourCheckboxes();
            LoadFromStore();
            _startupDiscovery = DiscoveryFingerprint(_loaded);
        }

        public void SetHistory(ScanHistoryStore? history)
        {
            _history = history;
            BtnBackupNow.IsEnabled = history != null;
        }

        public void SetScanProfile(string name) => _loaded.ScanProfile = ScanProfiles.Name(ScanProfiles.Parse(name));

        // 화면은 00~23시 순서. 데이터 인덱스는 AppSettingsData.IsInScheduleHour와 같은 규칙(0시 → [23], h시 → [h-1])을 따른다.
        private static int HourIndex(int clockHour) => clockHour == 0 ? 23 : clockHour - 1;

        private void BuildHourCheckboxes()
        {
            for (int hour = 0; hour < 24; hour++)
            {
                var checkBox = new CheckBox { Content = Localization.IsKorean ? $"{hour:D2}시" : $"{hour:D2}h", Margin = new Thickness(8, 2) };
                _hourCheckboxes[HourIndex(hour)] = checkBox;
                HourCheckboxPanel.Children.Add(checkBox);
            }
        }

        private static string DiscoveryFingerprint(AppSettingsData d)
        {
            DiscoverySettings s = d.Discovery;
            return string.Join("|", s.Ssdp, s.MdnsBrowse, s.Smb, s.Ssh, s.Http, s.UdpProbes, s.NeighborTables,
                s.GatewaySnmp, s.SnmpAgents.Trim(), s.ActiveArp, s.PassiveListener, d.Identity.SnmpCommunity.Trim());
        }

        private void UpdateDiscoveryRestartHint() => TbDiscoveryRestart.IsVisible = DiscoveryFingerprint(_loaded) != _startupDiscovery;

        private void LoadFromStore()
        {
            ScanRanges.Clear();
            foreach (var range in AppSettingsStore.LoadScanRanges())
            {
                ScanRanges.AddItem(range);
            }
            RefreshGrid();

            ApplySettingsToControls(AppSettingsStore.LoadSettings());
        }

        private void ApplySettingsToControls(AppSettingsData data)
        {
            _loaded = data;
            ChkScheduling.IsChecked = data.UseScheduling;
            for (int i = 0; i < 24; i++) _hourCheckboxes[i].IsChecked = data.HourEnabled[i];

            UploadSettings up = data.Upload;
            ChkUseUpload.IsChecked = up.Enabled;
            SelectByTag(CmbUploadProtocol, up.Protocol.ToString(), fallbackIndex: 1);
            TbUploadHost.Text = up.Host;
            TbUploadPort.Text = up.Port > 0 ? up.Port.ToString() : "";
            TbUploadUser.Text = up.User;
            TbUploadPassword.Text = up.Password;
            TbUploadRemoteDir.Text = up.RemoteDirectory;
            TbUploadFingerprint.Text = up.ServerFingerprint;
            TbUploadToken.Text = up.BearerToken;
            ChkUploadAllowInsecure.IsChecked = up.AllowInsecure;

            NotificationSettings n = data.Notifications;
            ChkUseNotify.IsChecked = n.Enabled;
            ChkNotifySecurityOnly.IsChecked = n.OnSecurityOnly;
            TbWebhookUrl.Text = n.WebhookUrl;
            TbSyslogHost.Text = n.SyslogHost;
            TbSyslogPort.Text = n.SyslogPort.ToString();
            TbSmtpHost.Text = n.SmtpHost;
            TbSmtpPort.Text = n.SmtpPort.ToString();
            ChkSmtpStartTls.IsChecked = n.SmtpUseStartTls;
            TbSmtpUser.Text = n.SmtpUser;
            TbSmtpPassword.Text = n.SmtpPassword;
            TbMailFrom.Text = n.MailFrom;
            TbMailTo.Text = n.MailTo;

            TbScanParallelism.Text = data.ScanParallelism.ToString();
            TbMaxTargets.Text = data.MaxTargets.ToString();

            TbCurSystemName.Text = data.SystemName;
            TbPortsList.Text = data.PortList;
            ChkCheckPort.IsChecked = data.UsePortChecking;
            TbRiskAllow.Text = data.RiskAllowList;
            ChkLoadLatestFileWhenStartup.IsChecked = data.LoadLatestFileOnStartup;
            ChkContinuousMonitoring.IsChecked = data.ContinuousMonitoring;
            TbMonitorInterval.Text = data.MonitorIntervalMinutes.ToString();
            CmbLanguage.SelectedIndex = data.Language == Localization.Korean ? 1 : 0;

            ChkAlertUnapproved.IsChecked = data.AssetPolicy.AlertOnUnapproved;
            ChkAutoApprove.IsChecked = data.AssetPolicy.AutoApproveFirstScan;
            TbHighRisk.Text = data.AssetPolicy.HighRiskThreshold.ToString();

            TbRenotify.Text = data.Alerts.RenotifyAfterHours.ToString();
            TbMaintenance.Text = data.Alerts.MaintenanceWindows;

            ChkSnmp.IsChecked = data.Identity.Snmp;
            TbSnmpCommunity.Text = data.Identity.SnmpCommunity;
            ChkMdns.IsChecked = data.Identity.Mdns;
            ChkNetBios.IsChecked = data.Identity.NetBios;
            ChkVuln.IsChecked = data.AssessVulnerabilities;
            ChkDiscSsdp.IsChecked = data.Discovery.Ssdp;
            ChkDiscMdns.IsChecked = data.Discovery.MdnsBrowse;
            ChkDiscSmb.IsChecked = data.Discovery.Smb;
            ChkDiscSsh.IsChecked = data.Discovery.Ssh;
            ChkDiscHttp.IsChecked = data.Discovery.Http;
            ChkDiscUdp.IsChecked = data.Discovery.UdpProbes;
            ChkDiscNeighbor.IsChecked = data.Discovery.NeighborTables;
            ChkDiscMergeHistory.IsChecked = data.Discovery.MergeHistory;
            ChkDiscGatewaySnmp.IsChecked = data.Discovery.GatewaySnmp;
            TbDiscSnmpAgents.Text = data.Discovery.SnmpAgents;
            ChkDiscActiveArp.IsChecked = data.Discovery.ActiveArp;
            ChkDiscPassive.IsChecked = data.Discovery.PassiveListener;

            TbRetention.Text = data.HistoryRetentionDays.ToString();
            TbBackups.Text = data.HistoryBackupsToKeep.ToString();
            ChkUpdateAutoCheck.IsChecked = data.Update.AutoCheck;
            ChkUpdateAutoDownload.IsChecked = data.Update.AutoDownload;
            ChkUpdateAutoApply.IsChecked = data.Update.AutoApply;
            ChkUpdatePrerelease.IsChecked = data.Update.IncludePrerelease;
            TbUpdateInterval.Text = data.Update.CheckIntervalHours.ToString();
            TbUpdateRepo.Text = data.Update.Repository;
            ChkRefDataAuto.IsChecked = data.ReferenceData.AutoUpdate;
            TbRefDataInterval.Text = data.ReferenceData.CheckIntervalHours.ToString();
            UpdateUpdateToggles();
        }

        private AppSettingsData CollectSettingsFromControls()
        {
            var data = new AppSettingsData
            {
                UseScheduling = ChkScheduling.IsChecked == true,
                Upload = new UploadSettings
                {
                    Enabled = ChkUseUpload.IsChecked == true,
                    Protocol = UploadSettings.ParseProtocol(SelectedTag(CmbUploadProtocol)),
                    Host = (TbUploadHost.Text ?? "").Trim(),
                    Port = ParsePort(TbUploadPort.Text, 0),
                    User = TbUploadUser.Text ?? "",
                    Password = TbUploadPassword.Text ?? "",
                    RemoteDirectory = string.IsNullOrWhiteSpace(TbUploadRemoteDir.Text) ? "/FTP" : TbUploadRemoteDir.Text!.Trim(),
                    ServerFingerprint = (TbUploadFingerprint.Text ?? "").Trim(),
                    BearerToken = (TbUploadToken.Text ?? "").Trim(),
                    AllowInsecure = ChkUploadAllowInsecure.IsChecked == true,
                },
                Notifications = new NotificationSettings
                {
                    Enabled = ChkUseNotify.IsChecked == true,
                    OnSecurityOnly = ChkNotifySecurityOnly.IsChecked == true,
                    WebhookUrl = (TbWebhookUrl.Text ?? "").Trim(),
                    SyslogHost = (TbSyslogHost.Text ?? "").Trim(),
                    SyslogPort = ParsePort(TbSyslogPort.Text, 514),
                    SmtpHost = (TbSmtpHost.Text ?? "").Trim(),
                    SmtpPort = ParsePort(TbSmtpPort.Text, 587),
                    SmtpUseStartTls = ChkSmtpStartTls.IsChecked == true,
                    SmtpUser = TbSmtpUser.Text ?? "",
                    SmtpPassword = TbSmtpPassword.Text ?? "",
                    MailFrom = (TbMailFrom.Text ?? "").Trim(),
                    MailTo = (TbMailTo.Text ?? "").Trim(),
                },
                ScanParallelism = ParseInt(TbScanParallelism.Text),
                MaxTargets = ParseInt(TbMaxTargets.Text),
                SystemName = TbCurSystemName.Text ?? "",
                PortList = TbPortsList.Text ?? "",
                UsePortChecking = ChkCheckPort.IsChecked == true,
                RiskAllowList = TbRiskAllow.Text ?? "",
                UsageNoticeAccepted = _loaded.UsageNoticeAccepted,
                LoadLatestFileOnStartup = ChkLoadLatestFileWhenStartup.IsChecked == true,
                ContinuousMonitoring = ChkContinuousMonitoring.IsChecked == true,
                MonitorIntervalMinutes = ParseInt(TbMonitorInterval.Text),
                Language = CmbLanguage.SelectedIndex == 1 ? Localization.Korean : Localization.English,
                IpListColumnWidths = _loaded.IpListColumnWidths,
                IpRangeColumnWidths = _loaded.IpRangeColumnWidths,
                AssetPolicy = new AssetPolicySettings
                {
                    AlertOnUnapproved = ChkAlertUnapproved.IsChecked == true,
                    AutoApproveFirstScan = ChkAutoApprove.IsChecked == true,
                    HighRiskThreshold = ParseInt(TbHighRisk.Text),
                },
                Alerts = new AlertSettings
                {
                    RenotifyAfterHours = ParseInt(TbRenotify.Text),
                    MaintenanceWindows = (TbMaintenance.Text ?? "").Trim(),
                },
                Identity = new IdentitySettings
                {
                    Snmp = ChkSnmp.IsChecked == true,
                    SnmpCommunity = string.IsNullOrWhiteSpace(TbSnmpCommunity.Text) ? "public" : TbSnmpCommunity.Text!.Trim(),
                    Mdns = ChkMdns.IsChecked == true,
                    NetBios = ChkNetBios.IsChecked == true,
                },
                AssessVulnerabilities = ChkVuln.IsChecked == true,
                Discovery = new DiscoverySettings
                {
                    Ssdp = ChkDiscSsdp.IsChecked == true,
                    MdnsBrowse = ChkDiscMdns.IsChecked == true,
                    Smb = ChkDiscSmb.IsChecked == true,
                    Ssh = ChkDiscSsh.IsChecked == true,
                    Http = ChkDiscHttp.IsChecked == true,
                    UdpProbes = ChkDiscUdp.IsChecked == true,
                    NeighborTables = ChkDiscNeighbor.IsChecked == true,
                    MergeHistory = ChkDiscMergeHistory.IsChecked == true,
                    GatewaySnmp = ChkDiscGatewaySnmp.IsChecked == true,
                    SnmpAgents = TbDiscSnmpAgents.Text ?? "",
                    ActiveArp = ChkDiscActiveArp.IsChecked == true,
                    PassiveListener = ChkDiscPassive.IsChecked == true,
                    DiscoveryTimeoutMs = _loaded.Discovery.DiscoveryTimeoutMs,
                    ProbeTimeoutMs = _loaded.Discovery.ProbeTimeoutMs,
                },
                ScanProfile = ScanProfiles.Name(ScanProfiles.Parse(_loaded.ScanProfile)),
                HistoryRetentionDays = ParseInt(TbRetention.Text),
                Update = new UpdateSettings
                {
                    AutoCheck = ChkUpdateAutoCheck.IsChecked == true,
                    AutoDownload = ChkUpdateAutoDownload.IsChecked == true,
                    AutoApply = ChkUpdateAutoApply.IsChecked == true,
                    IncludePrerelease = ChkUpdatePrerelease.IsChecked == true,
                    CheckIntervalHours = ParseInt(TbUpdateInterval.Text),
                    Repository = (TbUpdateRepo.Text ?? "").Trim(),
                },
                ReferenceData = new ReferenceDataSettings
                {
                    AutoUpdate = ChkRefDataAuto.IsChecked == true,
                    CheckIntervalHours = ParseInt(TbRefDataInterval.Text),
                    SourceUrl = _loaded.ReferenceData.SourceUrl,
                },
                HistoryBackupsToKeep = ParseInt(TbBackups.Text),
            };

            for (int i = 0; i < 24; i++) data.HourEnabled[i] = _hourCheckboxes[i].IsChecked == true;

            return data;
        }

        private static int ParsePort(string? text, int whenBlank)
        {
            if (string.IsNullOrWhiteSpace(text)) return whenBlank;
            return int.TryParse(text.Trim(), out int p) ? p : -1;
        }

        private static int ParseInt(string? text)
            => int.TryParse((text ?? "").Trim(), out int v) ? v : -1;

        private List<string> ValidateNumbers(AppSettingsData data)
        {
            var errors = new List<string>();
            if (!int.TryParse((TbMaxTargets.Text ?? "").Trim(), out _))
                errors.Add(string.Format(Localization.T("settings.invalid.number"), Localization.T("settings.maxtargets")));
            else if (data.MaxTargets < 1)
                errors.Add(Localization.T("settings.invalid.maxtargets"));

            if (!int.TryParse((TbHighRisk.Text ?? "").Trim(), out _))
                errors.Add(string.Format(Localization.T("settings.invalid.number"), Localization.T("settings.highrisk")));
            else if (data.AssetPolicy.HighRiskThreshold < 0 || data.AssetPolicy.HighRiskThreshold > 100)
                errors.Add(Localization.T("settings.invalid.highrisk"));

            if (!int.TryParse((TbBackups.Text ?? "").Trim(), out _))
                errors.Add(string.Format(Localization.T("settings.invalid.number"), Localization.T("settings.backups")));
            else if (data.HistoryBackupsToKeep < 0)
                errors.Add(Localization.T("settings.invalid.backups"));
            return errors;
        }

        private static string? SelectedTag(ComboBox combo) => (combo.SelectedItem as ComboBoxItem)?.Tag as string;

        private static void SelectByTag(ComboBox combo, string tag, int fallbackIndex)
        {
            for (int i = 0; i < combo.Items.Count; i++)
            {
                if (combo.Items[i] is ComboBoxItem item && string.Equals(item.Tag as string, tag, StringComparison.OrdinalIgnoreCase))
                {
                    combo.SelectedIndex = i;
                    return;
                }
            }
            combo.SelectedIndex = fallbackIndex;
        }

        private void CmbUploadProtocol_SelectionChanged(object? sender, SelectionChangedEventArgs e)
        {
            if (TbUploadToken == null || ChkUploadAllowInsecure == null || TbUploadFingerprint == null) return;
            UploadProtocol protocol = UploadSettings.ParseProtocol(SelectedTag(CmbUploadProtocol));
            TbUploadToken.IsEnabled = protocol == UploadProtocol.Https;
            ChkUploadAllowInsecure.IsEnabled = protocol == UploadProtocol.Ftp;
            TbUploadFingerprint.IsEnabled = protocol != UploadProtocol.Https;
        }

        private void ChkUpdateAutoCheck_Changed(object? sender, RoutedEventArgs e) => UpdateUpdateToggles();

        private void UpdateUpdateToggles()
        {
            if (ChkUpdateAutoDownload == null || ChkUpdateAutoApply == null) return;
            bool autoCheck = ChkUpdateAutoCheck.IsChecked == true;
            ChkUpdateAutoDownload.IsEnabled = autoCheck;
            ChkUpdateAutoApply.IsEnabled = autoCheck;
        }

        public string GetColumnWidths() => ColumnLayout.Serialize(DgIPRange);
        public void ApplyColumnWidths(string saved) => ColumnLayout.Apply(DgIPRange, saved);

        public string GetSystemName() => TbCurSystemName.Text ?? "";

        public AppSettingsData GetCurrentSettings() => CollectSettingsFromControls();

        private void SaveScanRanges()
        {
            AppSettingsStore.SaveScanRanges(ScanRanges);
            TbMsg.Text = Localization.T("msg.range.saved");
        }

        private async Task<bool> SaveSettingsAsync()
        {
            AppSettingsData data = CollectSettingsFromControls();
            List<string> errors = ValidateNumbers(data);
            errors.AddRange(data.Validate());
            if (errors.Count > 0)
            {
                TbMsg.Text = Localization.T("settings.invalid.title");
                await SimpleDialogs.ShowMessageAsync(this, string.Join("\n", errors), Localization.T("settings.invalid.title"));
                return false;
            }

            AppSettingsStore.SaveSettings(data);
            _loaded = data;
            UpdateDiscoveryRestartHint();
            TbMsg.Text = Localization.T("msg.settings.saved");
            SettingsSaved?.Invoke(data);
            return true;
        }

        private static bool IsValidIP(string val)
        {
            return System.Net.IPAddress.TryParse(val, out var parsed)
                && parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        }

        private void RefreshGrid()
        {
            DgIPRange.ItemsSource = null;
            DgIPRange.ItemsSource = ScanRanges;
        }

        // ---- 편의 기능: 현재 네트워크 대역 감지 / 포트 프리셋 / 예약 시간 일괄 선택 ----

        private void BtnDetectSubnet_Click(object? sender, RoutedEventArgs e)
        {
            IReadOnlyList<ScanRangeInfo> detected = LocalNetworkInfo.GetAllLocalSubnetRanges();
            if (detected.Count == 0)
            {
                TbMsg.Text = Localization.T("msg.subnet.none");
                return;
            }

            var addedLabels = new List<string>();
            foreach (ScanRangeInfo range in detected)
            {
                if (ScanRanges.AddItem(range))
                    addedLabels.Add($"{range.StartIP}~{range.EndIP}");
            }

            if (addedLabels.Count > 0)
            {
                SaveScanRanges();
                RefreshGrid();
                TbMsg.Text = string.Format(Localization.T("msg.subnet.detected"), addedLabels.Count, string.Join(", ", addedLabels));
            }
            else
            {
                TbMsg.Text = string.Format(Localization.T("msg.subnet.exists"), $"{detected[0].StartIP}~{detected[0].EndIP}");
            }
        }

        private void ApplyPortPreset(string ports)
        {
            TbPortsList.Text = ports;
            ChkCheckPort.IsChecked = true;
        }

        private void BtnPresetCommon_Click(object? sender, RoutedEventArgs e) => ApplyPortPreset("22/80/443/445/3389/8080");
        private void BtnPresetWeb_Click(object? sender, RoutedEventArgs e) => ApplyPortPreset("80/443/8000/8080/8443");
        private void BtnPresetInfra_Click(object? sender, RoutedEventArgs e) => ApplyPortPreset("21/22/23/53/80/161/443/445/554/1883/3389/8080/9100");

        private void BtnHoursAll_Click(object? sender, RoutedEventArgs e)
        {
            ChkScheduling.IsChecked = true;
            for (int h = 0; h < 24; h++) _hourCheckboxes[HourIndex(h)].IsChecked = true;
        }

        private void BtnHoursWork_Click(object? sender, RoutedEventArgs e)
        {
            ChkScheduling.IsChecked = true;
            for (int h = 0; h < 24; h++) _hourCheckboxes[HourIndex(h)].IsChecked = h is >= 9 and <= 18;
        }

        private void BtnHoursClear_Click(object? sender, RoutedEventArgs e)
        {
            for (int h = 0; h < 24; h++) _hourCheckboxes[HourIndex(h)].IsChecked = false;
        }

        // ---- 스캔 대역 추가 / 제거 ----

        private async void BtnAddRange_Click(object? sender, RoutedEventArgs e)
        {
            string startText = TbStartIP.Text ?? "";
            string endText = TbEndIP.Text ?? "";

            if (startText.Contains('/'))
            {
                if (!IPRangeUtil.TryParseCidr(startText, out string cs, out string ce))
                {
                    await SimpleDialogs.ShowMessageAsync(this, Localization.T("msg.cidr.invalid"));
                    return;
                }
                startText = cs;
                endText = ce;
            }

            if (!IsValidIP(startText))
            {
                await SimpleDialogs.ShowMessageAsync(this, Localization.T("msg.startip.invalid"));
                return;
            }
            if (!IsValidIP(endText))
            {
                await SimpleDialogs.ShowMessageAsync(this, Localization.T("msg.endip.invalid"));
                return;
            }

            bool added = ScanRanges.AddItem(new ScanRangeInfo
            {
                Index = 0,
                StartIP = startText,
                EndIP = endText,
                Description = TbDescription.Text ?? "",
            });

            if (!added)
            {
                await SimpleDialogs.ShowMessageAsync(this, Localization.T("msg.range.duplicate"));
                return;
            }

            TbStartIP.Text = "";
            TbEndIP.Text = "";
            TbDescription.Text = "";

            SaveScanRanges();
            RefreshGrid();
        }

        private async void BtnRemoveRange_Click(object? sender, RoutedEventArgs e)
        {
            if (DgIPRange.SelectedItem is not ScanRangeInfo item) return;

            bool confirmed = await SimpleDialogs.ShowConfirmAsync(this, $"{item.StartIP} ~ {item.EndIP}", Localization.T("settings.removerange"));
            if (confirmed)
            {
                ScanRanges.DelItem(item.StartIP, item.EndIP);
                SaveScanRanges();
                RefreshGrid();
            }
        }

        private async void BtnSaveFile_Click(object? sender, RoutedEventArgs e)
        {
            if (await SaveSettingsAsync()) SaveScanRanges();
        }

        // ---- 이력 백업/복원 ----

        private async void BtnBackupNow_Click(object? sender, RoutedEventArgs e)
        {
            if (_history == null) return;
            try
            {
                Directory.CreateDirectory(HistoryMaintenance.BackupDirectory);
                string path = Path.Combine(HistoryMaintenance.BackupDirectory, $"history-{DateTime.Now:yyyyMMdd-HHmmss}.db");
                ScanHistoryStore history = _history;
                await Task.Run(() => history.BackupTo(path));
                TbMsg.Text = string.Format(Localization.T("msg.history.backup.saved"), path);
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "history backup failed", ex);
                TbMsg.Text = string.Format(Localization.T("msg.history.backup.failed"), ex.Message);
            }
        }

        private async void BtnRestore_Click(object? sender, RoutedEventArgs e)
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider == null) return;

            Directory.CreateDirectory(HistoryMaintenance.BackupDirectory);
            var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = Localization.T("history.restore"),
                AllowMultiple = false,
                SuggestedStartLocation = await topLevel.StorageProvider.TryGetFolderFromPathAsync(HistoryMaintenance.BackupDirectory),
                FileTypeFilter = new[] { new FilePickerFileType("SQLite") { Patterns = new[] { "*.db" } } },
            });
            var selected = files.FirstOrDefault();
            if (selected == null) return;

            string displayName = selected.TryGetLocalPath() ?? selected.Name;
            if (!await SimpleDialogs.ShowConfirmAsync(this, $"{Localization.T("history.restore.confirm")}\n\n{displayName}", Localization.T("history.restore")))
                return;

            try
            {
                string? path = selected.TryGetLocalPath();
                if (string.IsNullOrEmpty(path))
                {
                    // Android SAF 스트림인 경우 앱 내부 백업 폴더로 먼저 복사해 다음 시작 때 적용할 수 있게 한다.
                    path = Path.Combine(HistoryMaintenance.BackupDirectory, $"restore-{DateTime.Now:yyyyMMdd-HHmmss}.db");
                    await using var src = await selected.OpenReadAsync();
                    await using var dst = File.Create(path);
                    await src.CopyToAsync(dst);
                }

                HistoryRestore.Schedule(path);
                TbMsg.Text = Localization.T("msg.history.restore.pending");
                await SimpleDialogs.ShowMessageAsync(this, Localization.T("msg.history.restore.pending"), Localization.T("history.restore"));
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "history restore schedule failed", ex);
                TbMsg.Text = string.Format(Localization.T("msg.history.restore.failed"), ex.Message);
            }
        }

        // ---- 설정 내보내기 / 가져오기 / 진단 번들 (로컬 경로 및 Android SAF 스트림 겸용) ----

        private async void BtnExport_Click(object? sender, RoutedEventArgs e)
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider == null) return;

            var file = await topLevel.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = Localization.T("settings.export"),
                SuggestedFileName = $"netscan-settings-{DateTime.Now:yyyyMMdd}.json",
                DefaultExtension = "json",
                FileTypeChoices = new[] { new FilePickerFileType("JSON") { Patterns = new[] { "*.json" } } },
            });
            if (file == null) return;

            try
            {
                string json = AppSettingsStore.ExportJson();
                await using var stream = await file.OpenWriteAsync();
                await using var writer = new StreamWriter(stream, new UTF8Encoding(false));
                await writer.WriteAsync(json);
                TbMsg.Text = string.Format(Localization.T("msg.settings.exported"), file.TryGetLocalPath() ?? file.Name);
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "settings export failed", ex);
                TbMsg.Text = string.Format(Localization.T("msg.settings.exportfailed"), ex.Message);
            }
        }

        private async void BtnImport_Click(object? sender, RoutedEventArgs e)
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider == null) return;

            var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = Localization.T("settings.import"),
                AllowMultiple = false,
                FileTypeFilter = new[] { new FilePickerFileType("JSON") { Patterns = new[] { "*.json" } } },
            });
            var file = files.FirstOrDefault();
            if (file == null) return;

            try
            {
                await using var stream = await file.OpenReadAsync();
                using var reader = new StreamReader(stream, Encoding.UTF8);
                string json = await reader.ReadToEndAsync();
                AppSettingsStore.ImportJson(json);
                LoadFromStore();
                UpdateDiscoveryRestartHint();
                TbMsg.Text = Localization.T("msg.settings.imported");
                SettingsSaved?.Invoke(_loaded);
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "settings import failed", ex);
                TbMsg.Text = string.Format(Localization.T("msg.settings.importfailed"), ex.Message);
            }
        }

        public event Action? UpdateCheckRequested;
        public void ShowUpdateStatus(string text) => TbUpdateStatus.Text = text;

        public void HideAppUpdateControls()
        {
            PnlAppUpdate.IsVisible = false;
            TbUpdateStatus.IsVisible = false;
        }

        private void BtnUpdateCheck_Click(object? sender, RoutedEventArgs e) => UpdateCheckRequested?.Invoke();

        private async void BtnDiag_Click(object? sender, RoutedEventArgs e)
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider == null) return;

            string defaultPath = DiagnosticBundle.DefaultPath();
            var file = await topLevel.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = Localization.T("settings.diag"),
                SuggestedFileName = Path.GetFileName(defaultPath),
                SuggestedStartLocation = await topLevel.StorageProvider.TryGetFolderFromPathAsync(Path.GetDirectoryName(defaultPath) ?? UserDataPaths.Root),
                DefaultExtension = "zip",
                FileTypeChoices = new[] { new FilePickerFileType("ZIP") { Patterns = new[] { "*.zip" } } },
            });
            if (file == null) return;

            try
            {
                ScanHistoryStore? history = _history;
                string? localPath = file.TryGetLocalPath();
                if (!string.IsNullOrEmpty(localPath))
                {
                    string created = await Task.Run(() => DiagnosticBundle.Create(localPath, history: history));
                    TbMsg.Text = string.Format(Localization.T("msg.diag.created"), created);
                    return;
                }

                string tempZip = Path.Combine(Path.GetTempPath(), $"ketwork-diag-{Guid.NewGuid():N}.zip");
                try
                {
                    await Task.Run(() => DiagnosticBundle.Create(tempZip, history: history));
                    await using var src = File.OpenRead(tempZip);
                    await using var dst = await file.OpenWriteAsync();
                    await src.CopyToAsync(dst);
                    TbMsg.Text = string.Format(Localization.T("msg.diag.created"), file.Name);
                }
                finally
                {
                    try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
                }
            }
            catch (Exception ex)
            {
                AppLogger.LogError("KetworkScanner", "diagnostic bundle failed", ex);
                TbMsg.Text = string.Format(Localization.T("msg.diag.failed"), ex.Message);
            }
        }
    }
}
