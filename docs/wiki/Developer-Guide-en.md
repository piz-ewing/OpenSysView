[简体中文](开发指南.md) · **English**

# Developer Guide

> Related pages: [Getting Started](Getting-Started-en.md) · [FAQ](FAQ-en.md)

This page explains how to set up the environment, build, test, and contribute to OpenSysView development.

## Requirements

- Windows 10 / 11 x64
- Rust stable (Edition 2024)
- Visual Studio Build Tools (MSVC toolchain)
- Git

## Get the Source and Build

```powershell
git clone https://github.com/piz-ewing/OpenSysView.git
cd OpenSysView

cargo check
cargo build
cargo run
```

Release build:

```powershell
cargo build --release
```

The default output is `target\release\OpenSysView.exe`. `.cargo/config.toml` enables the static CRT for x64 MSVC and configures the crates mirror.

To build together with the kernel driver, use `build.ps1` (see `driver/README.md` in the repository):

- `.\build.ps1`: release mode, output to `dist/`, without the test certificate or test install scripts.
- `.\build.ps1 -SignMode test`: test-signing mode, output to a separate `dist-test/`.

## Testing

```powershell
cargo test --bin OpenSysView -- --test-threads=1
```

Filter a single test:

```powershell
cargo test --bin OpenSysView <test_name> -- --test-threads=1
```

Notes:

- The project supports Windows only; some tests depend on Windows APIs.
- `translations_are_complete` validates the completeness of the Chinese and English Fluent catalogs; make sure it passes after changing text.
- For async changes, verify at least: cancel, close window, and switching targets so stale results do not overwrite new state; failures/stale results do not clear existing data; loading state is cleaned up correctly.
- `flexi_logger` is a default feature; `--no-default-features` falls back to in-memory console logging only.

## Where Code Goes

Dependency direction is `ui → application → services / windows → domain`:

| Content | Location |
| --- | --- |
| Pure data, parsing, validation, sorting/filtering | `src/domain/` |
| Win32 / NT / COM / WMI / registry / ETW calls | `src/windows/<domain>/` |
| Configuration, logging, caching, background services, export | `src/services/` |
| Typed requests, validation, error conversion, async submission | `src/application/<domain>.rs` |
| App state and async result integration | `src/app/` |
| Pages, windows, table actions, and themes | `src/ui/` |
| Static data and icons | `assets/`, `src/data.rs` |
| Chinese and English text | `locales/*/app.ftl`, `src/messages.rs` |

## Development Conventions

- Call Win32 / NT APIs or mature crates directly for system capabilities; do not use PowerShell, `wmic`, or `netsh` CLI output as a backend.
- Use `thiserror` for errors, not `anyhow`; public/backend boundaries must not return `Result<T, String>`.
- Features requiring unified error handling or involving write operations go through the unified operation request entry point.
- Do not perform blocking IO or deep-clone large tables/layouts in UI render frames; use `Arc` / `&'static` for static resources.
- Preserve existing data when refresh fails, is cancelled, or returns stale results.
- Use atomic writes for configuration, traffic history, exports, and other persisted files.
- When changing UI text, update both Chinese and English Fluent catalogs and keep mapping tests passing.
- Use neutral placeholders in tests and embedded resources; do not include real local paths, usernames, computer names, tokens, or email addresses.
- Before changing tables, lists, trees, overlays, or async refresh, confirm relevant invariants such as selection, focus, empty states, and retaining data on refresh failure.

## Debugging and Logs

- Logs are written to `%APPDATA%\OpenSysView\logs` by default and rotate daily.
- Open the console via **View → Console**; `.err` shows recent errors or queries LastError / NTSTATUS.
- For MCP issues, check the Settings page status, logs, and service endpoint configuration; see [MCP Automation](MCP-Automation-en.md).

## Pre-commit Checklist

- [ ] `cargo check` has no warnings.
- [ ] `cargo test --bin OpenSysView -- --test-threads=1` passes.
- [ ] New operations have typed requests and correct async/error handling.
- [ ] Cancel, failure, and stale scenarios do not clear existing data.
- [ ] Chinese and English text stay in sync and tests pass.
- [ ] No real local paths or private information are included.
- [ ] If CPUI extension points changed, `[OpenSysView cpui extension]` markers were searched and each item was regression-tested.
