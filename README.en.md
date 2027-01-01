<p align="center">
  <a href="./README.md">简体中文</a> · <strong>English</strong>
</p>

<h1 align="center">OpenSysView</h1>

<p align="center">
  <strong>A Windows-native system analysis and anti-rootkit tool built with Rust and <a href="https://github.com/piz-ewing/cpui">CPUI</a></strong><br />
  Single-file native EXE · Direct Win32 / NT API calls · Built-in local MCP server
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4?style=flat-square" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-Edition%202024-DEA584?style=flat-square" />
  <img alt="UI" src="https://img.shields.io/badge/UI-CPUI%20Native-22C55E?style=flat-square" />
  <img alt="MCP" src="https://img.shields.io/badge/MCP-Streamable%20HTTP-7C3AED?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/license-MITNC--1.1-3B82F6?style=flat-square" />
  <img alt="Downloads" src="https://img.shields.io/github/downloads/piz-ewing/OpenSysView/total?style=flat-square&color=F97316" />
</p>

<p align="center">
  <a href="https://github.com/piz-ewing/OpenSysView/releases/latest">Download latest release</a> ·
  <a href="https://github.com/piz-ewing/OpenSysView/wiki/Developer-Guide-en">Developer Guide</a> ·
  <a href="https://github.com/piz-ewing/OpenSysView/wiki/Home-en">Wiki</a> ·
  <a href="https://github.com/piz-ewing/OpenSysView/issues">Report an issue</a>
</p>

![OpenSysView main window](docs/images/new-year.png)

## Overview and Core Features

OpenSysView grew out of long-term use of OpenArk: while keeping the familiar all-in-one system analysis and reverse-engineering experience, it aims to provide a **fully open-source, transparent, reproducible, and sustainably maintained** native alternative. The project calls Win32 / NT APIs directly, keeps its source and dependency chain clear and auditable, and includes built-in local MCP support designed for Windows 11 and AI automation workflows.

| Feature | Description |
| --- | --- |
| **Native and lightweight** | Rust + CPUI native rendering in a single runnable file, with no Electron, WebView2, or extra runtime dependencies. |
| **All-in-one analysis** | Combines system troubleshooting and reverse engineering into one interface so you no longer have to switch between multiple tools. |
| **MCP automation** | Built-in local MCP server lets AI and automation clients reuse system analysis capabilities directly; long-running tasks run asynchronously and can be cancelled at any time. |
| **Responsive interaction** | Native immediate-mode UI with multiple themes and Chinese/English localization, balancing high-frequency workflows, privilege switching, and Invisible Mode. |

## Quick Start

Download the Windows x64 archive from [GitHub Releases](https://github.com/piz-ewing/OpenSysView/releases/latest), extract it, and run `OpenSysView.exe`. Application configuration and data are stored in `%APPDATA%\OpenSysView` by default.

## MCP Automation Integration

Connect OpenSysView's system capabilities to mainstream AI clients without deploying an extra server:

- **Ready out of the box**: Open **Options → Settings → MCP** in the app, copy the generated configuration containing the current token in one click, and paste it into your AI client.
- **Broad compatibility**: Supports Codex, DeepSeek, Gemini, and any standard MCP client / Agent Harness.
- **Natural-language driven**: Describe a troubleshooting or reverse-engineering goal directly; the AI will plan and call tools to query, locate, and act.

> **Security note**: MCP tools have real local system control capabilities. Keep your access token safe and never expose it to untrusted networks.

## Build from Source

**Requirements**: Windows 10/11 x64, Rust stable (Edition 2024), Visual Studio Build Tools, Git.

```powershell
git clone https://github.com/piz-ewing/OpenSysView.git
cd OpenSysView

# Run in development mode
cargo run

# Build a release binary
cargo build --release

# Optional: compress size with UPX
upx --best .\target\release\OpenSysView.exe
```

To build together with the kernel driver (requires WDK + `cargo-wdk`): `.\build.ps1` defaults to release mode (`--sign-mode off`, output to `dist/`, without the test certificate or test install scripts); `.\build.ps1 -SignMode test` builds a test-signed package into a separate `dist-test/` (including `WDRLocalTestCert.cer` and install/uninstall scripts). The script fails immediately when required artifacts are missing. There are no driver-side unit tests (`test = false`); local verification has covered compilation via `build.ps1` / `cargo check` / `cargo clippy --lib -- -D warnings`.

## Roadmap

* [x] **Kernel driver backend integration**: Real FltMgr communication port, read-only/PPL/kernel-table access, core interception, monitoring, and control capabilities are connected and verified; see [Supported Kernel Builds](https://github.com/piz-ewing/OpenSysView/wiki/Supported-Kernel-Versions-en) for the supported kernel versions.

See [`ROADMAP.md`](ROADMAP.md) for roadmap status and the daily/weekly maintenance cadence, [`TODO.md`](TODO.md) for the detailed backlog, and [`buglist.md`](buglist.md) for known limitations and baseline drift.

## Community and Acknowledgements

- **[CPUI](https://github.com/piz-ewing/cpui)** — The immediate-mode UI framework used by this project, providing a native, lightweight, high-performance CPU-only rendering foundation.
- **[OpenArk](http://openark.blackint3.com:88/zh/)** — Provided important inspiration for the system analysis tool layout and feature design.
- **goblin / iced-x86 / rmcp / windows-rs** — Thanks to these excellent open-source projects and all dependency authors.

## License

OpenSysView is released under the **MITNC-1.1** license. See [`LICENSE.txt`](LICENSE.txt) for the full terms.
