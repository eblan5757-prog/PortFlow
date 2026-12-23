using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace WslPortManager;

public static class PortForwardEngine
{
    public static string AppDir => AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    public static string RulesPath => Path.Combine(AppDir, "portflow-rules.json");
    public static string StatePath => Path.Combine(AppDir, "portflow-state.json");
    public static string LogPath => Path.Combine(AppDir, "portflow.log");
    public static string PidPath => Path.Combine(AppDir, "portflow.pid");
    public const string FirewallPrefix = "PORTFLOW";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static readonly List<UdpRelay> _udpRelays = new();

    public static void Log(string msg)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
            File.AppendAllText(LogPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {msg}{Environment.NewLine}");
        }
        catch { }
    }

    public static List<PortRule> LoadRules(string path)
    {
        var target = path;
        if (!File.Exists(target))
        {
            // migration from old names
            var dir = Path.GetDirectoryName(path) ?? AppDir;
            var name = Path.GetFileName(path);
            if (name.Equals("portflow-rules.json", StringComparison.OrdinalIgnoreCase))
            {
                var old = Path.Combine(dir, "portproxy-rules.json");
                if (File.Exists(old)) target = old;
            }
            else if (name.Equals("portflow-state.json", StringComparison.OrdinalIgnoreCase))
            {
                var old = Path.Combine(dir, "portproxy-state.json");
                if (File.Exists(old)) target = old;
            }
        }
        if (!File.Exists(target)) return new List<PortRule>();
        var json = File.ReadAllText(target);
        if (string.IsNullOrWhiteSpace(json)) return new List<PortRule>();
        return JsonSerializer.Deserialize<List<PortRule>>(json, JsonOptions) ?? new List<PortRule>();
    }

    public static void SaveRules(string path, List<PortRule> rules)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(rules, JsonOptions));
    }

    public static string GetWslIp(string distro = "Ubuntu", int attempts = 30, int delayMs = 2000)
    {
        for (int i = 0; i < attempts; i++)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "wsl.exe",
                    Arguments = $"-d {distro} -- hostname -I",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using var p = Process.Start(psi);
                if (p != null)
                {
                    var output = p.StandardOutput.ReadToEnd().Trim();
                    p.WaitForExit(5000);
                    var ip = output.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (!string.IsNullOrWhiteSpace(ip) && IPAddress.TryParse(ip, out _)) return ip;
                }
            }
            catch { }
            Thread.Sleep(delayMs);
        }
        return "";
    }

    public static List<PortOwnerInfo> GetPortOwners(string listenAddress, int port, string protocol)
    {
        var result = new List<PortOwnerInfo>();
        try
        {
            var proto = protocol.ToLowerInvariant();
            var cmd = proto == "tcp"
                ? $"Get-NetTCPConnection -LocalPort {port} -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess"
                : $"Get-NetUDPEndpoint -LocalPort {port} -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess";
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -Command \"" + cmd + " | ForEach-Object { $p=$_.OwningProcess; $n=''; try{$n=(Get-Process -Id $p -ErrorAction SilentlyContinue).ProcessName}catch{}; Write-Output (\"$($_.LocalAddress)|$($_.LocalPort)|$p|$n\") }\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p == null) return result;
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(5000);
            foreach (var line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = line.Split('|');
                if (parts.Length < 4) continue;
                var la = parts[0].Trim();
                var lp = int.TryParse(parts[1].Trim(), out var v) ? v : port;
                var pid = int.TryParse(parts[2].Trim(), out var v2) ? v2 : 0;
                var name = parts[3].Trim();
                if (listenAddress != "0.0.0.0" && la != listenAddress && la != "0.0.0.0" && la != "::") continue;
                result.Add(new PortOwnerInfo { LocalAddress = la, LocalPort = lp, Pid = pid, ProcessName = name });
            }
        }
        catch { }
        return result.GroupBy(x => $"{x.Pid}|{x.LocalAddress}|{x.LocalPort}").Select(g => g.First()).ToList();
    }

    public static string? GetPortOwner(string listenAddress, int port, string protocol)
    {
        var owners = GetPortOwners(listenAddress, port, protocol);
        if (owners.Count == 0) return null;
        return string.Join("; ", owners.Select(o => $"PID={o.Pid} ({o.ProcessName}) {o.LocalAddress}:{o.LocalPort}"));
    }

    private static (int exitCode, string output) Run(string fileName, string args, int timeoutMs = 15000)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = args,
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

    private static void DeletePortProxy(string listenAddress, int listenPort)
    {
        Run("netsh", $"interface portproxy delete v4tov4 listenport={listenPort} listenaddress={listenAddress}");
    }

    private static void AddPortProxy(string listenAddress, int listenPort, string connectAddress, int connectPort)
    {
        var (code, output) = Run("netsh", $"interface portproxy add v4tov4 listenport={listenPort} listenaddress={listenAddress} connectport={connectPort} connectaddress={connectAddress}");
        if (code != 0) throw new Exception($"netsh add failed: {output}");
    }

    private static void ClearManagedFirewall()
    {
        // remove rules with our prefixes (current + legacy)
        var cmd = "Get-NetFirewallRule -DisplayName 'PORTFLOW *','WSL-PP *' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue";
        Run("powershell.exe", $"-NoProfile -Command \"{cmd}\"");
    }

    private static void EnsureFirewallRule(string listenAddress, int listenPort, string protocol, int connectPort)
    {
        var name = $"{FirewallPrefix} {protocol} {listenAddress}:{listenPort}->{connectPort}";
        var proto = protocol.ToUpperInvariant();
        string localAddrArg = "";
        if (!string.IsNullOrWhiteSpace(listenAddress) && listenAddress != "0.0.0.0" && listenAddress != "::")
            localAddrArg = $" localip={listenAddress}";

        // delete then add (idempotent)
        Run("netsh", $"advfirewall firewall delete rule name=\"{name}\"");
        var (code, output) = Run("netsh", $"advfirewall firewall add rule name=\"{name}\" dir=in action=allow protocol={proto} localport={listenPort}{localAddrArg}");
        if (code != 0) Log($"Firewall error {name}: {output}");
        else Log($"Firewall ok: {name}");
    }

    private static void ClearTcpRules(IEnumerable<PortRule> rules)
    {
        foreach (var r in rules)
        {
            if (!string.Equals(r.Protocol, "tcp", StringComparison.OrdinalIgnoreCase)) continue;
            DeletePortProxy(r.ListenAddress ?? "0.0.0.0", r.ListenPort);
        }
    }

    private static void StopPreviousEngineProcess()
    {
        try
        {
            if (!File.Exists(PidPath)) return;
            var txt = File.ReadAllText(PidPath).Trim();
            if (!int.TryParse(txt, out var oldPid) || oldPid <= 0) return;
            if (oldPid == Environment.ProcessId) return;
            var p = Process.GetProcessById(oldPid);
            try
            {
                var name = p.ProcessName.ToLowerInvariant();
                if (name.Contains("powershell") || name.Contains("wslportmanager"))
                {
                    p.Kill(true);
                    Log($"Stopped old engine process PID {oldPid} ({name})");
                }
            }
            catch { }
        }
        catch { }
    }

    public static string ResolveTarget(PortRule rule, Dictionary<string, string> wslIpCache)
    {
        var type = (rule.TargetType ?? "wsl").ToLowerInvariant();
        if (type == "ip" || type == "custom")
        {
            var ip = (rule.TargetAddress ?? "").Trim();
            if (string.IsNullOrWhiteSpace(ip)) throw new Exception("Target IP is empty.");
            return ip;
        }

        var distro = string.IsNullOrWhiteSpace(rule.Distro) ? "Ubuntu" : rule.Distro.Trim();
        if (wslIpCache.TryGetValue(distro, out var cached) && !string.IsNullOrWhiteSpace(cached))
            return cached;

        var resolved = GetWslIp(distro, attempts: 10, delayMs: 1000);
        if (string.IsNullOrWhiteSpace(resolved))
            throw new Exception($"Could not determine WSL IP for distro '{distro}'.");
        wslIpCache[distro] = resolved;
        return resolved;
    }

    public static void ApplyFromConfig(bool log = true)
    {
        StopPreviousEngineProcess();
        StopUdpRelays();
        try { File.WriteAllText(PidPath, Environment.ProcessId.ToString()); } catch { }

        if (log) Log($"=== apply start (PID {Environment.ProcessId}) ===");
        var rules = LoadRules(RulesPath);
        var state = LoadRules(StatePath); // same shape
        var wslIpCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // Clear old TCP mappings (state + current) to remove stale rules
        ClearTcpRules(state);
        ClearTcpRules(rules);

        // Firewall sync
        ClearManagedFirewall();

        foreach (var r in rules.Where(r => r.Enabled))
        {
            var proto = (r.Protocol ?? "tcp").ToLowerInvariant();
            var la = r.ListenAddress ?? "0.0.0.0";
            var lp = r.ListenPort;
            var cp = r.ConnectPort > 0 ? r.ConnectPort : r.ListenPort;

            string target;
            try
            {
                target = ResolveTarget(r, wslIpCache);
            }
            catch (Exception ex)
            {
                Log($"SKIP {proto} {la}:{lp} -> ?: {ex.Message}");
                continue;
            }

            var owner = GetPortOwner(la, lp, proto);
            if (!string.IsNullOrWhiteSpace(owner))
                Log($"WARN {proto} {la}:{lp} in use: {owner}");

            if (proto == "tcp")
            {
                try
                {
                    AddPortProxy(la, lp, target, cp);
                    Log($"TCP ok {la}:{lp} -> {target}:{cp}");
                }
                catch (Exception ex)
                {
                    Log($"TCP fail {la}:{lp} -> {target}:{cp}: {ex.Message}");
                }
            }
            else if (proto == "udp")
            {
                try
                {
                    var relay = new UdpRelay(la, lp, target, cp);
                    relay.Start();
                    _udpRelays.Add(relay);
                    Log($"UDP ok {la}:{lp} -> {target}:{cp}");
                }
                catch (Exception ex)
                {
                    Log($"UDP fail {la}:{lp} -> {target}:{cp}: {ex.Message}");
                }
            }

            if (r.Firewall)
            {
                EnsureFirewallRule(la, lp, proto, cp);
            }
        }

        SaveRules(StatePath, rules);
        if (log) Log("=== apply done ===");
    }

    public static void StopUdpRelays()
    {
        foreach (var r in _udpRelays.ToList())
        {
            try { r.Stop(); } catch { }
        }
        _udpRelays.Clear();
    }
}

public class UdpRelay
{
    private readonly string _listenAddress;
    private readonly int _listenPort;
    private readonly string _targetHost;
    private readonly int _targetPort;
    private UdpClient? _server;
    private CancellationTokenSource? _cts;
    private Task? _task;

    public UdpRelay(string listenAddress, int listenPort, string targetHost, int targetPort)
    {
        _listenAddress = listenAddress;
        _listenPort = listenPort;
        _targetHost = targetHost;
        _targetPort = targetPort;
    }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        var addr = IPAddress.Parse(_listenAddress);
        _server = new UdpClient(new IPEndPoint(addr, _listenPort));
        _task = Task.Run(() => Loop(_cts.Token));
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _server?.Close(); } catch { }
        try { _task?.Wait(1000); } catch { }
    }

    private async Task Loop(CancellationToken ct)
    {
        var clients = new Dictionary<string, (UdpClient Client, DateTime Last)>();
        IPEndPoint target = new IPEndPoint(IPAddress.Parse(_targetHost), _targetPort);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (_server == null) break;
                var recvTask = _server.ReceiveAsync(ct);
                var result = await recvTask;
                var remote = result.RemoteEndPoint;
                var key = remote.ToString();
                if (!clients.TryGetValue(key, out var entry))
                {
                    var c = new UdpClient();
                    c.Connect(target);
                    entry = (c, DateTime.UtcNow);
                    clients[key] = entry;
                }
                entry.Last = DateTime.UtcNow;
                clients[key] = entry;
                await entry.Client.SendAsync(result.Buffer, result.Buffer.Length);

                // pump replies
                foreach (var k in clients.Keys.ToList())
                {
                    var e = clients[k];
                    while (e.Client.Available > 0)
                    {
                        var r = await e.Client.ReceiveAsync(ct);
                        await _server.SendAsync(r.Buffer, r.Buffer.Length, IPEndPoint.Parse(k));
                        e.Last = DateTime.UtcNow;
                        clients[k] = e;
                    }
                    if ((DateTime.UtcNow - e.Last).TotalMinutes > 2)
                    {
                        try { e.Client.Close(); } catch { }
                        clients.Remove(k);
                    }
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex)
            {
                PortForwardEngine.Log($"UDP relay error {_listenAddress}:{_listenPort}: {ex.Message}");
                await Task.Delay(200, CancellationToken.None);
            }
        }

        foreach (var e in clients.Values) { try { e.Client.Close(); } catch { } }
    }
}

public class PortRule
{
    [JsonPropertyName("name")] public string? Name { get; set; }
    [JsonPropertyName("listenAddress")] public string? ListenAddress { get; set; }
    [JsonPropertyName("listenPort")] public int ListenPort { get; set; }
    [JsonPropertyName("connectPort")] public int ConnectPort { get; set; }
    [JsonPropertyName("protocol")] public string? Protocol { get; set; } = "tcp";
    [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
    [JsonPropertyName("firewall")] public bool Firewall { get; set; } = true;

    // "wsl" = resolve distro IP automatically, "ip" = use targetAddress
    [JsonPropertyName("targetType")] public string? TargetType { get; set; } = "wsl";
    [JsonPropertyName("targetAddress")] public string? TargetAddress { get; set; }
    [JsonPropertyName("distro")] public string? Distro { get; set; } = "Ubuntu";
}

public class PortOwnerInfo
{
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
}
