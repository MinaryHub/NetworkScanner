using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace KetworkScanner.Avalonia.Helpers
{
    // 다중 입력 대화상자의 한 칸. Initial은 미리 채울 값, Watermark는 빈 칸 안내문.
    public sealed record InputField(string Label, string Initial = "", string Watermark = "");

    // Avalonia에는 WPF의 MessageBox 같은 내장 대화상자가 없어, 필요한 최소 기능만 담은 헬퍼.
    // 데스크톱에서는 소유 Window 위에 모달 창을 띄우고, 단일 뷰 플랫폼(Android 등)에서는 IModalOverlayHost 위에 카드 오버레이를 띄운다.
    public static class SimpleDialogs
    {
        public static Task ShowMessageAsync(Control owner, string message, string? title = null)
        {
            if (TopLevel.GetTopLevel(owner) is Window win)
                return ShowMessageAsync(win, message, title);
            return ShowOverlayMessageAsync(owner, title ?? Localization.T("dialog.notice"), message);
        }

        public static async Task ShowMessageAsync(Window owner, string message, string? title = null)
        {
            var dialog = BuildDialog(title ?? Localization.T("dialog.notice"), message, out var buttonPanel);
            var ok = new Button { Content = Localization.T("dialog.ok"), Width = 80 };
            ok.Classes.Add("primary");
            ok.Click += (_, _) => dialog.Close();
            buttonPanel.Children.Add(ok);

            await dialog.ShowDialog(owner);
        }

        public static Task<bool> ShowConfirmAsync(Control owner, string message, string? title = null)
        {
            if (TopLevel.GetTopLevel(owner) is Window win)
                return ShowConfirmAsync(win, message, title);
            return ShowOverlayConfirmAsync(owner, title ?? Localization.T("dialog.confirm"), message);
        }

        public static async Task<bool> ShowConfirmAsync(Window owner, string message, string? title = null)
        {
            var dialog = BuildDialog(title ?? Localization.T("dialog.confirm"), message, out var buttonPanel);
            bool result = false;

            var yes = new Button { Content = Localization.T("dialog.yes"), Width = 80 };
            yes.Classes.Add("primary");
            yes.Click += (_, _) => { result = true; dialog.Close(); };
            var no = new Button { Content = Localization.T("dialog.no"), Width = 80 };
            no.Click += (_, _) => { result = false; dialog.Close(); };
            buttonPanel.Children.Add(yes);
            buttonPanel.Children.Add(no);

            await dialog.ShowDialog(owner);
            return result;
        }

        public static Task<string[]?> ShowInputAsync(Control owner, string title, params InputField[] fields)
        {
            if (TopLevel.GetTopLevel(owner) is Window win)
                return ShowInputAsync(win, title, fields);
            return ShowOverlayInputAsync(owner, title, fields);
        }

        // 라벨+텍스트박스 여러 줄로 된 입력 대화상자. 취소하면 null, 확인하면 필드 순서대로 값 배열을 돌려준다.
        public static async Task<string[]?> ShowInputAsync(Window owner, string title, params InputField[] fields)
        {
            var form = BuildInputForm(fields, minBoxWidth: 260, out var boxes, out var buttonPanel);

            var layout = new StackPanel { Margin = new Thickness(16), Spacing = 16 };
            layout.Children.Add(form);
            layout.Children.Add(buttonPanel);

            var dialog = new Window
            {
                Title = title,
                Width = 420,
                SizeToContent = SizeToContent.Height,
                CanResize = false,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Content = layout,
            };

            string[]? result = null;
            var ok = new Button { Content = Localization.T("dialog.ok"), Width = 80 };
            ok.Classes.Add("primary");
            ok.Click += (_, _) =>
            {
                result = CollectValues(boxes);
                dialog.Close();
            };
            var cancel = new Button { Content = Localization.T("dialog.cancel"), Width = 80 };
            cancel.Click += (_, _) => dialog.Close();
            buttonPanel.Children.Add(ok);
            buttonPanel.Children.Add(cancel);

            if (boxes.Length > 0) dialog.Opened += (_, _) => boxes[0].Focus();
            await dialog.ShowDialog(owner);
            return result;
        }

        private static async Task ShowOverlayMessageAsync(Control owner, string title, string message)
        {
            IModalOverlayHost? host = ModalOverlayHost.Find(owner);
            if (host == null) return;

            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var card = BuildOverlayCard(title, new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap }, out var buttonPanel);
            var ok = new Button { Content = Localization.T("dialog.ok"), MinWidth = 84 };
            ok.Classes.Add("primary");
            ok.Click += (_, _) =>
            {
                host.PopOverlay(card);
                tcs.TrySetResult(true);
            };
            buttonPanel.Children.Add(ok);

            host.PushOverlay(card);
            await tcs.Task;
        }

        private static async Task<bool> ShowOverlayConfirmAsync(Control owner, string title, string message)
        {
            IModalOverlayHost? host = ModalOverlayHost.Find(owner);
            if (host == null) return false;

            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var card = BuildOverlayCard(title, new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap }, out var buttonPanel);

            var yes = new Button { Content = Localization.T("dialog.yes"), MinWidth = 84 };
            yes.Classes.Add("primary");
            yes.Click += (_, _) =>
            {
                host.PopOverlay(card);
                tcs.TrySetResult(true);
            };
            var no = new Button { Content = Localization.T("dialog.no"), MinWidth = 84 };
            no.Click += (_, _) =>
            {
                host.PopOverlay(card);
                tcs.TrySetResult(false);
            };
            buttonPanel.Children.Add(yes);
            buttonPanel.Children.Add(no);

            host.PushOverlay(card);
            return await tcs.Task;
        }

        private static async Task<string[]?> ShowOverlayInputAsync(Control owner, string title, InputField[] fields)
        {
            IModalOverlayHost? host = ModalOverlayHost.Find(owner);
            if (host == null) return null;

            var tcs = new TaskCompletionSource<string[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var form = BuildInputForm(fields, minBoxWidth: 180, out var boxes, out var buttonPanel);
            var card = BuildOverlayCard(title, form, out var cardButtons);

            var ok = new Button { Content = Localization.T("dialog.ok"), MinWidth = 84 };
            ok.Classes.Add("primary");
            ok.Click += (_, _) =>
            {
                host.PopOverlay(card);
                tcs.TrySetResult(CollectValues(boxes));
            };
            var cancel = new Button { Content = Localization.T("dialog.cancel"), MinWidth = 84 };
            cancel.Click += (_, _) =>
            {
                host.PopOverlay(card);
                tcs.TrySetResult(null);
            };
            cardButtons.Children.Add(ok);
            cardButtons.Children.Add(cancel);

            host.PushOverlay(card);
            if (boxes.Length > 0) boxes[0].Focus();
            return await tcs.Task;
        }

        private static Grid BuildInputForm(InputField[] fields, double minBoxWidth, out TextBox[] boxes, out StackPanel buttonPanel)
        {
            buttonPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Spacing = 8,
            };

            var form = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), RowSpacing = 8, ColumnSpacing = 12 };
            boxes = new TextBox[fields.Length];
            for (int i = 0; i < fields.Length; i++)
            {
                form.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
                var label = new TextBlock { Text = fields[i].Label, VerticalAlignment = VerticalAlignment.Center };
                label.Classes.Add("caption");
                Grid.SetRow(label, i);
                Grid.SetColumn(label, 0);
                form.Children.Add(label);

                boxes[i] = new TextBox { Text = fields[i].Initial, Watermark = fields[i].Watermark, MinWidth = minBoxWidth };
                Grid.SetRow(boxes[i], i);
                Grid.SetColumn(boxes[i], 1);
                form.Children.Add(boxes[i]);
            }
            return form;
        }

        private static string[] CollectValues(TextBox[] boxes)
        {
            var result = new string[boxes.Length];
            for (int i = 0; i < boxes.Length; i++) result[i] = boxes[i].Text ?? "";
            return result;
        }

        private static Border BuildOverlayCard(string title, Control body, out StackPanel buttonPanel)
        {
            buttonPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Spacing = 8,
            };

            var header = new TextBlock
            {
                Text = title,
                FontSize = 16,
                FontWeight = FontWeight.SemiBold,
            };

            var scroll = new ScrollViewer
            {
                MaxHeight = 360,
                Content = body,
            };

            var layout = new StackPanel { Spacing = 16 };
            layout.Children.Add(header);
            layout.Children.Add(scroll);
            layout.Children.Add(buttonPanel);

            var card = new Border
            {
                MaxWidth = 440,
                MinWidth = 280,
                Margin = new Thickness(20),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Child = layout,
            };
            card.Classes.Add("card");
            return card;
        }

        private static Window BuildDialog(string title, string message, out StackPanel buttonPanel)
        {
            buttonPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Spacing = 8,
            };

            var layout = new StackPanel { Margin = new Thickness(16), Spacing = 16 };
            layout.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });
            layout.Children.Add(buttonPanel);

            return new Window
            {
                Title = title,
                Width = 360,
                SizeToContent = SizeToContent.Height,
                CanResize = false,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Content = layout,
            };
        }
    }
}
