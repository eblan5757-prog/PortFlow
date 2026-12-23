# PortFlow

Lightweight Windows app for managing TCP/UDP port forwarding rules to WSL or any IP, with autostart and firewall sync.

## Features

- GUI (WPF, .NET 8) + CLI apply mode (`--apply`)
- Forward TCP (via `netsh portproxy`) and UDP (built-in relay)
- Route to:
  - WSL distro (auto-resolves IP via `wsl -d <distro> -- hostname -I`)
  - any custom target IP
- Add/remove rules, port-in-use warning, optional process kill
- Automatic Windows Firewall rule sync
- Autostart support (Windows Task Scheduler, runs at system startup)
- Config stored next to the executable

## Files (created next to `PortFlow.exe`)

- `portflow-rules.json` - rules config
- `portflow-state.json` - last applied state
- `portflow.log` - apply log
- `portflow.pid` - engine PID

## Build

```powershell
dotnet publish -c Release -r win-x64 --self-contained false
```

## Usage

- Run `PortFlow.exe` as Administrator (GUI)
- For autostart engine mode: `PortFlow.exe --apply`

## Notes

- TCP forwarding uses native Windows `netsh interface portproxy`.
- UDP forwarding uses a simple built-in relay process (kept alive in `--apply` mode).
- Administrator rights are required for portproxy/firewall changes.

## License

AGPL-3.0
