# portwho

Zero-dependency Python 3.10+ CLI to see what process holds a local port and kill stuck dev servers safely.

Uses Win32 `ctypes` (`iphlpapi`, `kernel32`, `ntdll`) directly on Windows, `/proc` on Linux, and `lsof` + `ps` on macOS. No `wmic`, no slow PowerShell startup, no third-party packages.

<img src="docs/demo.gif" alt="portwho listing listening ports, blocking system PID termination, and freeing port 3000" width="880">

See [docs/portwho-architecture.excalidraw](docs/portwho-architecture.excalidraw) for the architecture diagram.

## Usage

```bash
python portwho.py
python portwho.py 3000 5173
python portwho.py --udp
python portwho.py --all
python portwho.py 3000 --kill --dry-run
python portwho.py 3000 --kill
python portwho.py 3000 --kill --yes --json
```

Example output:

```text
PORT   PROTO  ADDR       PID    PROCESS     PARENT               COMMAND
3000   TCP    127.0.0.1  18432  node.exe    WindowsTerminal.exe  node server.js
5173   TCP    0.0.0.0    9412   node.exe    OpenCode.exe         vite --port 5173
8000   TCP    127.0.0.1  22104  python.exe  cmd.exe              python -m http.server 8000

Summary: 3 listening port(s)
```

## Flags

- `ports`: Optional local port number(s) (`1-65535`) to filter or kill
- `--udp`: Include bound UDP endpoints
- `--all`: Include all TCP/UDP socket states and OS/system PIDs
- `--kill`: Terminate process(es) holding the specified port(s)
- `--yes`: Skip `[y/N]` confirmation prompt for `--kill`
- `--dry-run`: Preview `--kill` targets without terminating
- `--json`: Output JSON (`schema_version: "1.0"`, `tool_version: "0.1.0"`)
- `--version`: Print version (`portwho 0.1.0`)

## Kill safety

`portwho` is read-only by default and enforces multiple guards when `--kill` is passed:

- Refuses bare `portwho --kill` without explicit port numbers (exit `2`)
- Blocks critical OS PIDs and processes (`PID <= 4` / `System` / `svchost.exe` / `lsass.exe` on Windows; `PID <= 1` / `systemd` / `launchd` on POSIX) even with `--yes`
- Blocks terminating `portwho` itself or any parent/ancestor process
- Re-verifies process creation time before termination so a recycled PID is never killed by mistake
- Fails closed in non-TTY or `--json` runs unless `--yes` or `--dry-run` is passed
- Redacts URL credentials, secret CLI flags, and `Bearer` tokens from command output

## Exit codes

- `0`: Matching port(s) found, or `--kill` / `--dry-run` succeeded
- `1`: No matching port found, or a `--kill` target was refused, declined, or failed
- `2`: Invalid port, invalid flags, bare `--kill`, or unsupported platform/backend error

## Tests

```bash
python -m unittest discover -s . -v
```
