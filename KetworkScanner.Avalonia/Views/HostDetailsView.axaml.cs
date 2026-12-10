using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using KetworkScanner.Avalonia.Helpers;
using KetworkScanner.Discovery;
using KetworkScanner.Vulnerability;

namespace KetworkScanner.Avalonia.Views;

// IPInfo 한 건의 상세 뷰(데스크톱 HostDetailsWindow와 Android 모달 오버레이에서 공통 사용).
public partial class HostDetailsView : UserControl
{
    private IPInfo? _current;

    public event Action? CloseRequested;

    public HostDetailsView()
    {
        InitializeComponent();
    }

    public static async Task ShowAsync(Control caller, IPInfo info)
    {
#if !ANDROID_APP
        if (TopLevel.GetTopLevel(caller) is Window owner)
        {
            var dlg = new HostDetailsWindow();
            dlg.Load(info);
            await dlg.ShowDialog(owner);
            return;
        }
#endif
        IModalOverlayHost? host = ModalOverlayHost.Find(caller);
        if (host == null) return;

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var view = new HostDetailsView();
        view.Load(info);

        var card = new Border
        {
            MaxWidth = 760,
            Margin = new Thickness(12),
            Padding = new Thickness(0),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
            Child = view,
        };
        card.Classes.Add("card");

        view.CloseRequested += () =>
        {
            host.PopOverlay(card);
            tcs.TrySetResult(true);
        };

        host.PushOverlay(card);
        await tcs.Task;
    }

    public static string FormatSummary(IPInfo info)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"IP: {info.Ip}");
        if (!string.IsNullOrEmpty(info.SystemName)) sb.AppendLine($"Name: {info.SystemName}");
        if (!string.IsNullOrEmpty(info.Macaddr)) sb.AppendLine($"MAC: {info.Macaddr}");
        if (!string.IsNullOrEmpty(info.Vendor)) sb.AppendLine($"Vendor: {info.Vendor}");
        if (!string.IsNullOrEmpty(info.Model)) sb.AppendLine($"Model: {info.Model}");
        if (!string.IsNullOrEmpty(info.OsGuess)) sb.AppendLine($"OS: {info.OsGuess} {info.OsVersion}".TrimEnd());
        if (!string.IsNullOrEmpty(info.DeviceType)) sb.AppendLine($"Device: {info.DeviceType}");
        if (!string.IsNullOrEmpty(info.Ports)) sb.AppendLine($"Ports: {info.Ports}");
        if (!string.IsNullOrEmpty(info.Service)) sb.AppendLine($"Service: {info.Service}");
        sb.Append($"Risk: {info.RiskScore}");
        return sb.ToString();
    }

    public void Load(IPInfo info)
    {
        _current = info;
        TbIp.Text = info.Ip;
        TbName.Text = string.IsNullOrEmpty(info.SystemName) ? "" : $"{info.SystemName}  ·  {info.Vendor}";
        TbModel.Text = Dash(info.Model);
        TbMac.Text = Dash(info.Macaddr);
        TbVendor.Text = Dash(info.Vendor);
        TbIpv6.Text = Dash(info.Ipv6);
        TbOs.Text = Dash(info.OsGuess);
        TbDevice.Text = Dash(info.DeviceType);
        TbOsVersion.Text = Dash(info.OsVersion);
        TbSwitchPort.Text = Dash(info.SwitchPort);
        TbPorts.Text = Dash(info.Ports);
        TbService.Text = Dash(info.Service);
        TbSysDescr.Text = Dash(info.SysDescr);
        TbSource.Text = Dash(info.IdentitySource);

        var facts = HostFacts.FromJson(info.Ip, info.FactsJson);
        var factRows = facts.All
            .OrderBy(f => f.Field).ThenByDescending(f => (int)f.Confidence)
            .Select(f => new FactRow(f.Field, f.Value, f.Source, ConfidenceLabel(f.Confidence)))
            .ToList();
        TbFactsHeader.Text = $"{Localization.T("details.facts")} ({factRows.Count})";
        LstFacts.ItemsSource = factRows;

        TbRisk.Text = info.RiskScore.ToString();
        TbRisk.Foreground = info.StatusKey == "warn" ? Risk : Ink;
        TbApproved.Text = info.Approved
            ? "✓" + (string.IsNullOrEmpty(info.Owner) ? "" : $"  ({Localization.T("assets.owner")}: {info.Owner})")
            : "-";

        List<FindingRow> rows = ParseFindings(info.FindingsJson);
        TbFindingsHeader.Text = $"{Localization.T("details.findings")} ({rows.Count})";
        LstFindings.ItemsSource = rows.Count > 0
            ? rows
            : new List<FindingRow> { new(Localization.T("details.nofindings"), "", "", "", "", Ink) };
    }

    private static string Dash(string? value) => string.IsNullOrEmpty(value) ? "-" : value;

    private sealed record FactRow(string Field, string Value, string Source, string Confidence);

    private static string SeverityLabel(Severity s) => Localization.T("severity." + s.ToString().ToLowerInvariant());
    private static string ConfidenceLabel(Confidence c) => Localization.T("confidence." + c.ToString().ToLowerInvariant());

    private static List<FindingRow> ParseFindings(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new List<FindingRow>();
        try
        {
            List<Finding>? findings = JsonSerializer.Deserialize<List<Finding>>(json);
            if (findings == null) return new List<FindingRow>();
            return findings
                .OrderByDescending(f => f.Severity)
                .Select(f => new FindingRow(
                    f.Title,
                    SeverityLabel(f.Severity),
                    f.Detail,
                    f.Reference ?? "",
                    f.Port is int p ? $":{p}  {f.Category}" : f.Category,
                    SeverityBrush(f.Severity)))
                .ToList();
        }
        catch (Exception ex)
        {
            AppLogger.LogWarn("KetworkScanner", "findings parse failed: " + ex.Message);
            return new List<FindingRow>();
        }
    }

    private static readonly IBrush Ink = ThemeBrushes.Get("InkBrush", "#FF14202B");
    private static readonly IBrush Risk = ThemeBrushes.Get("RiskBrush", "#FFB91C1C");
    private static readonly IBrush Warn = ThemeBrushes.Get("WarnBrush", "#FFB45309");
    private static readonly IBrush Slate = ThemeBrushes.Get("SlateBrush", "#FF4A5B6B");
    private static readonly IBrush Muted = ThemeBrushes.Get("MutedBrush", "#FF8A97A4");

    private static IBrush SeverityBrush(Severity s) => s switch
    {
        Severity.Critical or Severity.High => Risk,
        Severity.Medium => Warn,
        Severity.Low => Slate,
        _ => Muted,
    };

    private async void BtnCopySummary_Click(object? sender, RoutedEventArgs e)
    {
        if (_current == null) return;
        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard == null) return;
        await clipboard.SetTextAsync(FormatSummary(_current));
        BtnCopySummary.Content = "✓ " + Localization.T("details.copysummary");
    }

    private void BtnClose_Click(object? sender, RoutedEventArgs e) => CloseRequested?.Invoke();

    public sealed record FindingRow(string Title, string Severity, string Detail, string Reference, string Where, IBrush Brush)
    {
        public bool HasReference => Reference.Length > 0;
    }
}
