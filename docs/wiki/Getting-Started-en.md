[简体中文](快速开始.md) · **English**

# Getting Started

## System Requirements

- Windows 10 / Windows 11 x64
- No extra runtime installation required; using a Release build is recommended
- Some system-level operations require administrator privileges

## Download and Run

Go to [GitHub Releases](https://github.com/piz-ewing/OpenSysView/releases/latest) and download the latest Windows x64 archive. Extract it and run `OpenSysView.exe`.

The application is a single portable executable, and its configuration and runtime data are stored in:

```text
%APPDATA%\OpenSysView
```

Common contents:

| Path | Description |
| --- | --- |
| `config.toml` | User configuration (stores only overrides from defaults) |
| `logs/` | Daily rotating runtime logs |
| `symbols/` | PDB debug symbol cache |
| `kernel-offsets/` | Kernel offset snapshots downloaded manually from GitHub |
| `files/` | Toolbox directory |
| `traffic_stats.json` | Historical traffic statistics |

## First Use

After launch, you can adjust language, theme, font, scale, opacity, and startup behavior in **Options → Settings**. Common settings include:

- **Appearance**: Cold Moon, China Red, New Year's Day, Graffiti, Utility, Classic, Geek, and Christmas themes; follow system / light / dark mode; font scale presets and window opacity.
- **Language**: Switch between Simplified Chinese and English at any time.
- **Startup and integration**: Start with Windows, start minimized to tray, minimize to tray on close, Explorer context menu, single-instance mode, and run as administrator by default.
- **Refresh interval**: 1 second, 2 seconds, 5 seconds, or pause auto refresh.
- **MCP**: Configure local MCP service auto-start, listen address and port, token, and disabled tools.

Changing some appearance settings prompts for an application restart; follow the prompt for the changes to take effect.

## Interface Navigation

The top of the main window provides six primary pages:

1. **Process**: process list, process tree, filtering/search, and the process property inspector on the right.
2. **Kernel**: kernel entry, driver management, system callbacks, and object/I/O/GUI/memory/storage/network/security/debugging/startup management and dynamic monitoring.
3. **CoderKit**: text encoding, math calculations, constant information, cryptographic algorithms, and assembly tools.
4. **File Scanner**: PE / ELF / Mach-O file structure and string analysis, PE dumping, UPX, and security checks.
5. **System Check**: log analysis and system data collection, with TXT / JSON / HTML reports and history.
6. **Toolbox**: tool search, Windows / Linux / Android / development dependencies / system tools categories, and junk cleanup.

The top menu provides Run, Open, Save, Export, Run in Invisible Mode, Run as Administrator, Console, Settings, and other entries. The bottom status bar and console help monitor status; open the console via **View → Console**.

## Permissions and Invisible Mode

- Standard privileges are enough to launch the app and perform most read-only queries.
- Use administrator privileges when writing system state, accessing protected processes, or operating on services/kernel objects.
- To temporarily hide runtime traces, use **File → Run in Invisible Mode**.

See [Invisible Mode & Permissions](Invisible-Mode-and-Permissions-en.md) for details on privilege switching and Invisible Mode.

## Data and Reset

All user data is stored in `%APPDATA%\OpenSysView`. To restore default settings:

1. Exit OpenSysView completely.
2. Back up and delete or rename `%APPDATA%\OpenSysView\config.toml`.
3. Restart the program; a new configuration will be generated from built-in defaults.

## Run from Source

Requirements: Windows 10/11 x64, Rust stable (Edition 2024), Visual Studio Build Tools, Git.

```powershell
git clone https://github.com/piz-ewing/OpenSysView.git
cd OpenSysView
cargo run
```

See [Developer Guide](Developer-Guide-en.md) for Release builds, UPX compression, and development conventions.
