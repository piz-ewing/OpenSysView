[简体中文](Home.md) · **English**

# OpenSysView

**A Windows-native system analysis and anti-rootkit tool built with Rust and [CPUI](https://github.com/piz-ewing/cpui)**

Single-file native EXE · Direct Win32 / NT API calls · Built-in local MCP server

![OpenSysView main window](../images/new-year.png)

## Overview

OpenSysView grew out of long-term use of [OpenArk](http://openark.blackint3.com:88/zh/): while keeping the familiar all-in-one system analysis and reverse-engineering experience, it aims to provide a fully open-source, transparent, reproducible, and sustainably maintained native alternative.

The project calls Win32 / NT APIs directly, with a clear and auditable source and dependency chain. Its interface is rendered with the Rust immediate-mode UI framework CPUI, with no Electron, WebView2, or extra runtime dependencies. A local MCP server is built in for AI and automation clients.

## Core Features

| Feature | Description |
| --- | --- |
| **Native and lightweight** | Rust + CPUI native rendering in a single runnable file, with no browser engine or extra runtime. |
| **All-in-one analysis** | Processes, kernel, memory, network, startup items, security status, file scanning, and reverse-engineering tools in one interface. |
| **MCP automation** | Built-in local Streamable HTTP MCP server with Bearer Token authentication, asynchronous long-running tasks, and cancellation. |
| **Responsive interaction** | Native immediate-mode UI with multiple themes, Chinese/English localization, administrator privilege switching, Invisible Mode, and process tree filtering. |

## Main Features

- **Processes and system**: process tree, real-time resource usage and traffic, process properties, threads, modules, handles, windows, privileges, environment variables, PEB, memory scanning, process protection, and more.
- **Kernel and drivers**: kernel entry, driver management, system callbacks, hotkeys, I/O, objects, GUI, memory, storage, network, security, debugging, startup management, and dynamic monitoring.
- **Memory and network**: process memory read/write and search, memory regions/statistics, ports and connections, routing, WFP, SPI, firewall, and traffic statistics.
- **Storage and security**: file/registry browsing, file unlocking, startup items, scheduled tasks, services, image hijacking, Defender and Windows Update management, and junk cleanup.
- **Scanning and reverse engineering**: PE / ELF / Mach-O parsing, imports/exports, resources, relocations, debug information, .NET, string search, PE dumping, UPX, and packer detection.
- **Utilities**: CoderKit, System Check reports, log analysis, console commands, and an updatable Toolbox repository.

## Quick Start

1. Go to [GitHub Releases](https://github.com/piz-ewing/OpenSysView/releases/latest) and download the Windows x64 archive.
2. Extract it and run `OpenSysView.exe` directly.
3. Application configuration and data are stored in `%APPDATA%\OpenSysView` by default.

See [Getting Started](Getting-Started-en.md) for details.

## Wiki Navigation

| Page | Contents |
| --- | --- |
| [Getting Started](Getting-Started-en.md) | System requirements, first run, data directory, and basic settings |
| [Feature Guide](Feature-Guide-en.md) | Usage instructions for each page and main feature |
| [MCP Automation](MCP-Automation-en.md) | Local MCP server, client integration, and security notes |
| [Invisible Mode & Permissions](Invisible-Mode-and-Permissions-en.md) | Administrator elevation, Invisible Mode, and single-instance behavior |
| [Supported Kernel Builds](Supported-Kernel-Versions-en.md) | Windows 11 x64 builds supported by the kernel driver |
| [Developer Guide](Developer-Guide-en.md) | Building from source, test commands, and daily development conventions |
| [FAQ](FAQ-en.md) | Kernel mode, MCP connections, permissions, and data reset questions |

## Related Links

- [GitHub Repository](https://github.com/piz-ewing/OpenSysView)
- [Issue Tracker](https://github.com/piz-ewing/OpenSysView/issues)

## License

OpenSysView is released under the **MITNC-1.1** license. See [`LICENSE.txt`](https://github.com/piz-ewing/OpenSysView/blob/main/LICENSE.txt) in the repository for the full terms.
