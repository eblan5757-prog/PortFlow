using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

namespace WslPortManager;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        ApplyTheme();
        HintText.Text = $"Config: {PortForwardEngine.RulesPath}   State/Log: {PortForwardEngine.AppDir}   Add/Remove applies automatically.";
        SourceInitialized += (_, _) => ApplyTitleBarTheme();
        RefreshGrid();
    }

    private bool _isDark;
    private void ApplyTheme()
    {
        try
        {
            var light = true;
            using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
            {
                var v = key?.GetValue("AppsUseLightTheme");
                if (v is int i) light = i != 0;
            }
            _isDark = !light;

            Color bg = light ? (Color)ColorConverter.ConvertFromString("#F6F7FB") : (Color)ColorConverter.ConvertFromString("#1E1F22");
            Color card = light ? (Color)ColorConverter.ConvertFromString("#FFFFFF") : (Color)ColorConverter.ConvertFromString("#2B2D31");
            Color border = light ? (Color)ColorConverter.ConvertFromString("#E5E7EB") : (Color)ColorConverter.ConvertFromString("#3F4147");
            Color muted = light ? (Color)ColorConverter.ConvertFromString("#666666") : (Color)ColorConverter.ConvertFromString("#B5BAC1");
            Color text = light ? (Color)ColorConverter.ConvertFromString("#111111") : (Color)ColorConverter.ConvertFromString("#F2F3F5");

            Resources["AppBgBrush"] = new SolidColorBrush(bg);
            Resources["CardBrush"] = new SolidColorBrush(card);
            Resources["BorderBrushColor"] = new SolidColorBrush(border);
            Resources["MutedTextBrush"] = new SolidColorBrush(muted);
            Resources["TextBrush"] = new SolidColorBrush(text);
        }
        catch { }
    }

    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private void ApplyTitleBarTheme()
    {
        try
        {
            var hwnd = new System.Windows.Interop.WindowInteropHelper(this).Handle;
            int useDark = _isDark ? 1 : 0;
            // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 2004+), 19 for older builds
            DwmSetWindowAttribute(hwnd, 20, ref useDark, sizeof(int));
            DwmSetWindowAttribute(hwnd, 19, ref useDark, sizeof(int));
        }
        catch { }
    }

    private static bool IsAdmin()
    {
        try
        {
            var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private void RefreshGrid()
    {
        var rules = PortForwardEngine.LoadRules(PortForwardEngine.RulesPath);
        var rows = rules.Select((r, i) =>
        {
            var targetType = (r.TargetType ?? "wsl").ToLowerInvariant();
            var target = targetType == "ip"
                ? $"ip: {r.TargetAddress}"
                : $"wsl: { (string.IsNullOrWhiteSpace(r.Distro) ? "Ubuntu" : r.Distro) }";
            return new RuleRow
            {
                Index = i + 1,
                Name = r.Name ?? "",
                Protocol = (r.Protocol ?? "tcp").ToLower(),
                Listen = $"{r.ListenAddress}:{r.ListenPort}",
                Target = target,
                ConnectPort = r.ConnectPort,
                Enabled = r.Enabled,
                Firewall = r.Firewall
            };
        }).ToList();
        RulesGrid.ItemsSource = rows;

        var admin = IsAdmin() ? "Admin: YES" : "Admin: NO (apply/firewall may fail)";
        StatusText.Text = $"{admin}    Rules: {rows.Count}";
    }

    private async Task ApplyRulesAsync()
    {
        StatusText.Text = "Applying rules...";
        await Task.Run(() => PortForwardEngine.ApplyFromConfig(log: true));
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e)
    {
        RefreshGrid();
        await Task.CompletedTask;
    }

    private async void Apply_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await ApplyRulesAsync();
            RefreshGrid();
            MessageBox.Show("Rules applied.", "OK", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private enum PortConflictChoice { Cancel, AddAnyway, KillAndContinue }

    private PortConflictChoice ShowPortConflictDialog(string proto, string la, int lp, List<PortOwnerInfo> owners)
    {
        var details = string.Join("\n", owners.Select(o => $"PID {o.Pid} ({o.ProcessName})  {o.LocalAddress}:{o.LocalPort}"));
        var msg = $"Port {proto} {la}:{lp} is already in use:\n\n{details}";
        if (la == "0.0.0.0") msg += "\n\nNote: 0.0.0.0 conflicts with listeners on all interfaces.";

        var dlg = new Window
        {
            Title = "Port in use",
            Width = 560,
            Height = 280,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            ResizeMode = ResizeMode.NoResize,
            FontFamily = new System.Windows.Media.FontFamily("Segoe UI"),
            Background = System.Windows.Media.Brushes.White
        };

        var grid = new Grid { Margin = new Thickness(16) };
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var tb = new TextBox { Text = msg, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, BorderThickness = new Thickness(0) };
        Grid.SetRow(tb, 0);
        grid.Children.Add(tb);

        var panel = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        Grid.SetRow(panel, 1);

        var killBtn = new Button { Content = "Kill process and continue", MinWidth = 170, Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(12, 8, 12, 8) };
        var addBtn = new Button { Content = "Add anyway", MinWidth = 100, Margin = new Thickness(0, 0, 8, 0), Padding = new Thickness(12, 8, 12, 8) };
        var cancelBtn = new Button { Content = "Cancel", MinWidth = 90, Padding = new Thickness(12, 8, 12, 8) };

        var choice = PortConflictChoice.Cancel;
        killBtn.Click += (_, _) => { choice = PortConflictChoice.KillAndContinue; dlg.DialogResult = true; };
        addBtn.Click += (_, _) => { choice = PortConflictChoice.AddAnyway; dlg.DialogResult = true; };
        cancelBtn.Click += (_, _) => { choice = PortConflictChoice.Cancel; dlg.DialogResult = false; };

        panel.Children.Add(killBtn);
        panel.Children.Add(addBtn);
        panel.Children.Add(cancelBtn);
        grid.Children.Add(panel);
        dlg.Content = grid;
        dlg.ShowDialog();
        return choice;
    }

    private static void KillPortOwners(List<PortOwnerInfo> owners)
    {
        foreach (var pid in owners.Select(o => o.Pid).Distinct().Where(p => p > 0))
        {
            try
            {
                var p = Process.GetProcessById(pid);
                p.Kill(true);
                p.WaitForExit(3000);
            }
            catch (Exception ex)
            {
                throw new Exception($"Failed to kill PID {pid}: {ex.Message}");
            }
        }
    }

    private void TargetTypeBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (TargetValueLabel == null || TargetValueBox == null) return;
        var type = ((TargetTypeBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "wsl").ToLower();
        if (type == "ip")
        {
            TargetValueLabel.Text = "Target IP";
            if (TargetValueBox.Text == "Ubuntu" || string.IsNullOrWhiteSpace(TargetValueBox.Text))
                TargetValueBox.Text = "192.168.100.120";
        }
        else
        {
            TargetValueLabel.Text = "WSL distro";
            if (string.IsNullOrWhiteSpace(TargetValueBox.Text) || TargetValueBox.Text.Contains('.'))
                TargetValueBox.Text = "Ubuntu";
        }
    }

    private async void Add_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var la = (ListenAddressBox.Text ?? "").Trim();
            if (string.IsNullOrWhiteSpace(la)) la = "0.0.0.0";
            if (!int.TryParse((ListenPortBox.Text ?? "").Trim(), out var lp) || lp <= 0)
            {
                MessageBox.Show("Listen port is required.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            var cpText = (ConnectPortBox.Text ?? "").Trim();
            if (!int.TryParse(cpText, out var cp) || cp <= 0) cp = lp;
            var proto = ((ProtocolBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "tcp").ToLower();
            var name = (NameBox.Text ?? "").Trim();
            if (string.IsNullOrWhiteSpace(name)) name = $"{proto}-{la.Replace('.', '_').Replace(':', '_')}-{lp}";
            var targetType = ((TargetTypeBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "wsl").ToLower();
            var targetValue = (TargetValueBox.Text ?? "").Trim();

            if (targetType == "ip")
            {
                if (string.IsNullOrWhiteSpace(targetValue))
                {
                    MessageBox.Show("Target IP is required.", "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
            }
            else
            {
                if (string.IsNullOrWhiteSpace(targetValue)) targetValue = "Ubuntu";
            }

            var owners = PortForwardEngine.GetPortOwners(la, lp, proto);
            if (owners.Count > 0)
            {
                var choice = ShowPortConflictDialog(proto, la, lp, owners);
                if (choice == PortConflictChoice.Cancel) return;
                if (choice == PortConflictChoice.KillAndContinue)
                {
                    KillPortOwners(owners);
                    await Task.Delay(500);
                }
            }

            var rules = PortForwardEngine.LoadRules(PortForwardEngine.RulesPath);
            if (rules.Any(r => string.Equals(r.ListenAddress, la, StringComparison.OrdinalIgnoreCase)
                               && r.ListenPort == lp
                               && string.Equals(r.Protocol, proto, StringComparison.OrdinalIgnoreCase)))
            {
                MessageBox.Show("Rule already exists.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            rules.Add(new PortRule
            {
                Name = name,
                ListenAddress = la,
                ListenPort = lp,
                ConnectPort = cp,
                Protocol = proto,
                Enabled = true,
                Firewall = FirewallBox.IsChecked == true,
                TargetType = targetType,
                TargetAddress = targetType == "ip" ? targetValue : null,
                Distro = targetType == "wsl" ? targetValue : "Ubuntu"
            });
            PortForwardEngine.SaveRules(PortForwardEngine.RulesPath, rules);
            await ApplyRulesAsync();
            RefreshGrid();

            NameBox.Text = "";
            ListenPortBox.Text = "";
            ConnectPortBox.Text = "";
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void Remove_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (RulesGrid.SelectedItem is not RuleRow row) return;
            var rules = PortForwardEngine.LoadRules(PortForwardEngine.RulesPath);
            var idx = row.Index - 1;
            if (idx < 0 || idx >= rules.Count) return;

            var confirm = MessageBox.Show($"Remove rule #{row.Index} ({row.Protocol} {row.Listen} -> {row.Target}:{row.ConnectPort})?",
                "Confirm", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) return;

            rules.RemoveAt(idx);
            PortForwardEngine.SaveRules(PortForwardEngine.RulesPath, rules);
            await ApplyRulesAsync();
            RefreshGrid();
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OpenRules_Click(object sender, RoutedEventArgs e)
    {
        if (File.Exists(PortForwardEngine.RulesPath))
            Process.Start(new ProcessStartInfo("notepad.exe", PortForwardEngine.RulesPath) { UseShellExecute = true });
    }

    private void OpenLog_Click(object sender, RoutedEventArgs e)
    {
        if (File.Exists(PortForwardEngine.LogPath))
            Process.Start(new ProcessStartInfo("notepad.exe", PortForwardEngine.LogPath) { UseShellExecute = true });
        else
            MessageBox.Show("Log file not found yet.", "Info");
    }

    private static (int code, string output) RunPs(string command, int timeoutMs = 30000)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = "-NoProfile -ExecutionPolicy Bypass -Command \"" + command.Replace("\"", "\\\"") + "\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit(timeoutMs);
        return (p.ExitCode, (stdout + "\n" + stderr).Trim());
    }

    private void EnableAutostart_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var exe = Process.GetCurrentProcess().MainModule?.FileName ?? Path.Combine(PortForwardEngine.AppDir, "PortFlow.exe");
            var ps = "$action = New-ScheduledTaskAction -Execute '" + exe.Replace("'", "''") + "' -Argument '--apply'; " +
                     "$trigger = New-ScheduledTaskTrigger -AtStartup; " +
                     "$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; " +
                     "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero); " +
                     "Register-ScheduledTask -TaskName 'PortFlow-Autostart' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null; " +
                     "Unregister-ScheduledTask -TaskName 'WSL-PortProxy-Autostart' -Confirm:$false -ErrorAction SilentlyContinue; " +
                     "'OK'";
            var (code, output) = RunPs(ps);
            if (code == 0) MessageBox.Show("Autostart enabled (PortFlow-Autostart).", "OK", MessageBoxButton.OK, MessageBoxImage.Information);
            else MessageBox.Show("Failed to enable autostart:\n" + output, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DisableAutostart_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var ps = "Unregister-ScheduledTask -TaskName 'PortFlow-Autostart' -Confirm:$false -ErrorAction SilentlyContinue; " +
                     "Unregister-ScheduledTask -TaskName 'WSL-PortProxy-Autostart' -Confirm:$false -ErrorAction SilentlyContinue; 'OK'";
            var (code, output) = RunPs(ps);
            if (code == 0) MessageBox.Show("Autostart disabled.", "OK", MessageBoxButton.OK, MessageBoxImage.Information);
            else MessageBox.Show("Failed to disable autostart:\n" + output, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}

public class RuleRow
{
    public int Index { get; set; }
    public string Name { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string Listen { get; set; } = "";
    public string Target { get; set; } = "";
    public int ConnectPort { get; set; }
    public bool Enabled { get; set; }
    public bool Firewall { get; set; }
}
