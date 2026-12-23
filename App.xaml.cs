using System;
using System.Linq;
using System.Threading;
using System.Windows;

namespace WslPortManager;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        if (e.Args.Any(a => string.Equals(a, "--apply", StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                PortForwardEngine.ApplyFromConfig(log: true);
                var rules = PortForwardEngine.LoadRules(PortForwardEngine.RulesPath);
                var hasUdp = rules.Any(r => r.Enabled && string.Equals(r.Protocol, "udp", StringComparison.OrdinalIgnoreCase));
                if (hasUdp)
                {
                    // keep process alive for UDP relays
                    while (true) Thread.Sleep(30000);
                }
            }
            catch (Exception ex)
            {
                PortForwardEngine.Log($"FATAL: {ex}");
            }
            Shutdown();
            return;
        }

        var window = new MainWindow();
        window.Show();
    }
}
