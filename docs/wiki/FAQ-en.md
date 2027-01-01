[简体中文](常见问题.md) · **English**

# FAQ

## What is required to use kernel-related features?

Kernel-related features depend on the kernel driver: run OpenSysView as administrator and enable **Kernel Mode** in the toolbar to connect the driver. With standard privileges or when Kernel Mode is not connected, driver-dependent operations show explicit messages; user-mode queries are unaffected.

## What if the offset snapshot for the current Windows build is missing?

Enter kernel mode and open **Settings → Offsets**. If the current build has no local cached or built-in snapshot, the page explains the missing state. Click **Update Offset Snapshot** to download it from the GitHub repository into the `%APPDATA%\OpenSysView\kernel-offsets` cache with a progress bar. If the repository still has no snapshot for that build, click **Submit Issue** to report it with diagnostics, or export a diagnostic baseline. The missing-snapshot banner on kernel pages also provides an **Open Offset Settings** entry. Offset snapshots always prefer the local cache over built-in data.

## Do I need administrator privileges?

Standard privileges are enough to launch the app and perform most read-only queries. Administrator privileges are required to access protected processes, modify services/startup items/firewall/Defender, write memory of high-privilege processes, or perform other system-level operations.

You can elevate via **File → Run as Administrator**; if UAC is denied, it is treated as cancelled and the current instance is not affected.

## How do I exit Invisible Mode or switch back to normal mode?

An invisible instance cannot switch back to normal mode directly. Close the invisible instance and run `OpenSysView.exe` again from its original directory. Invisible Mode does not modify startup with Windows, context menus, or other system settings; related settings have no effect.

## Does Invisible Mode modify my system settings?

No. Invisible Mode only copies the program itself to a random filename under `%TEMP%` and starts it with `--hidden-instance`; it does not synchronize startup with Windows, Explorer context menus, or other system integration settings. See [Invisible Mode & Permissions](Invisible-Mode-and-Permissions-en.md) for details.

## MCP service fails to start or clients cannot connect?

Check in this order:

1. In **Settings → MCP**, confirm the service is started and check the actual listen address, port, and token.
2. Confirm the client requests `POST /mcp` (default `http://127.0.0.1:15334/mcp`) and sends `Authorization: Bearer <token>`.
3. Check whether the port is occupied; you can change the port in Settings and update the client configuration.
4. Check `%APPDATA%\OpenSysView\logs` for startup/authentication errors.
5. Confirm the client supports Streamable HTTP transport.

See [MCP Automation](MCP-Automation-en.md) for more information.

## Is MCP safe? Why are parameters in the logs?

MCP listens on `127.0.0.1` only by default, and all tool calls require Bearer Token authentication. By design, the audit log records raw call parameters without redaction, so do not pass passwords, keys, or other sensitive information through MCP. The token is stored in plaintext in `%APPDATA%\OpenSysView\config.toml`; do not share that file publicly. See [MCP Automation](MCP-Automation-en.md) for details.

## Memory read/write or process operations fail. What should I do?

Common causes:

- Insufficient privileges for the current process: try running as administrator.
- Target process is protected, has exited, or the architecture/address range is invalid.
- Target memory region protection does not allow writing.
- Current privileges, OS version, or kernel driver state do not support the operation.

Underlying error details are preserved on failure; check logs or UI messages to identify the exact cause.

## Where are configuration and data stored? How do I restore defaults?

All data is stored in `%APPDATA%\OpenSysView`. Fully exit the program, back up and delete or rename `config.toml`, then restart to regenerate configuration from defaults. Logs are in `%APPDATA%\OpenSysView\logs`.

## How do I build from source?

Requires Windows 10/11 x64, Rust stable (Edition 2024), Visual Studio Build Tools, and Git:

```powershell
git clone https://github.com/piz-ewing/OpenSysView.git
cd OpenSysView
cargo build --release
```

Optionally compress with UPX:

```powershell
upx --best .\target\release\OpenSysView.exe
```

Close any running `OpenSysView.exe` before compressing. See [Developer Guide](Developer-Guide-en.md) for more.

## Do updates require reinstalling?

No. OpenSysView is a single portable executable; download the new version and replace the old EXE. Configuration and data remain in `%APPDATA%\OpenSysView`. You can also check for updates via **Help → Check for Updates...**.

## Which systems are supported?

Currently only Windows 10 / Windows 11 x64 is supported; other platforms are not guaranteed to build or run.
