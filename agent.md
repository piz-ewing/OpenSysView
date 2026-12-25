# agent.md

Guidance for coding agents working in this repository.

## Project overview

OpenSysView is a Windows-only native desktop system-analysis and anti-rootkit utility written in Rust (edition 2024). It uses the local `cpui` immediate-mode UI fork and calls Win32/NT APIs directly through `windows-sys`, `windows`, `windows-registry`, and other crates. The binary is a single crate (`src/main.rs`, `#![windows_subsystem = "windows"]`), with an embedded local MCP server (`rmcp` + `axum`).

Read `README.md` for user-facing behavior and `docs/wiki/架构与开发对接指南.md` for the full architecture, async rules, templates, and PR checklist before changing operations or layers.

## Commands (Windows repository root)

```powershell
cargo check
cargo build
cargo build --release
cargo run
cargo test --bin OpenSysView -- --test-threads=1
```

- Single test: `cargo test --bin OpenSysView <test_name> -- --test-threads=1`.
- `flexi_logger` is a default feature for rolling file logs; `--no-default-features` falls back to in-memory console logging.
- The project is Windows-only; do not expect non-Windows builds to work.
- Runtime data lives under `%APPDATA%\OpenSysView` (`config.toml`, `logs/`, `symbols/`, `files/`, `traffic_stats.json`).
- `target/` is local and ignored; never commit it or include local paths or personal data in tracked files.

## Non-negotiable conventions

- **Direct system access**: use Win32/NT APIs or appropriate crates, not PowerShell/`wmic`/`netsh` CLI output as a backend. Explicit user tools (`cmd.exe` console `.cmd`, tool launcher, UPX external tool) are allowed only as deliberate user actions.
- **Typed errors**: `thiserror` only; `anyhow` is forbidden. Public/backend boundaries must not return `Result<T, String>`. Use `BackendError`/`KernelError`/`AppError` variants and `presenter` for user-facing text.
- **Neutral fixtures**: never put real local paths, usernames, machine names, emails, tokens, or credentials into source, fixtures, embedded assets, or tests. Use neutral placeholders such as `C:\Users\Example\...`.
- **Driver backend is a documented stub**: `src/windows/kernel/driver_control.rs` currently uses `DriverControlStub` (`STUB_DRIVER_BACKEND = true`); kernel-dependent features must return clear errors until real driver wiring. Keep `with_driver`/`call_driver` semantics explicit and see README TODO.
- **Hidden/stealth mode**: determined automatically by running from `%TEMP%` (copied random exe, random title, `--hidden-instance` marker, atomic copy index). Hidden mode cannot switch out; do not modify system settings (autostart/context menu) while hidden. Privilege-restart readiness is by child PID + visible window + elevation token, not window title.
- **Atomic persistence**: use `services::atomic_file` (or existing helpers) for durable config/traffic/manifest/export writes; avoid plain `fs::write` for critical system/user files.
- **No per-frame heavy work**: no blocking I/O in `ui()`; avoid deep-cloning large `TableDef`/rows/layout per frame. Use `table_pane_dynamic`, `Arc` static data, and versioned caches. Never clear existing rows/details on refresh failure/cancel/stale result.
- **MCP**: keep the server bound to loopback by default; privileged tools must remain behind bearer auth. `SO_REUSEADDR` supports handoff between normal and elevated instances, and audit logging records raw parameter values.

## Architecture (layering)

Dependency direction is strictly `ui → application → services / windows → domain` (UI may read `domain` display types):

- `src/domain/` — pure data structures and logic with no Win32/UI/background dependencies: process tree/view state, process-details models, scanner/PE/crypto/coder helpers, validation, time, tool repo models.
- `src/windows/` — all Win32/system interaction grouped by domain: `process/`, `memory/`, `kernel/`, `network/`, `storage/`, `security/`, `system/`, `support/`. `Handle` in `src/windows/mod.rs` wraps Win32 handles. Backends return data or typed errors (`BackendError`/`KernelError`); never depend on UI/Fluent.
- `src/application/` — stable UI/backend boundary:
  - `operation.rs`: `OperationRequest`/`OperationContext`/`OperationRuntime`/`OperationCompletion`, `UiOrigin`, `Invocation`/`PassiveOrigin`;
  - `checker.rs`: `OperationRunner` logging/validation/result recording;
  - `error.rs`: `ValidationError`, `PreconditionError`, `BackendError`, `KernelError`, `BackgroundError`, `AppError`;
  - `presenter.rs`: typed error → Fluent key/Toast level/detail;
  - domain request modules (`process.rs`, `memory.rs`, `network.rs`, `storage.rs`, `security.rs`, `kernel/`, `window.rs`, `shell.rs`, `handle.rs`, `files.rs`, `check.rs`, `stealth.rs`, `update.rs`);
  - `mcp/`: headless MCP business adapters independent of rmcp/tokio/App/UI.
- `src/services/` — app infrastructure: `background.rs` (`OneShot`, `TaskCenter`, `CancelToken`, `Wake`, `DataJobKey/Value`), `config.rs`, `logs.rs`/`log_data.rs`, `process.rs`/`scanner.rs` long-running services, `system.rs`, `traffic.rs`, `export.rs`, `atomic_file.rs`, `cache.rs`, `pe_analysis.rs`, `upx.rs`, `update.rs`, and `mcp/` (rmcp server, auth, audit, jobs, tools).
- `src/ui/` — cpui rendering:
  - `pages/`: main pages process, kernel (+ kernel_monitor/storage panes), coder, scanner, check/utilities, toolbox.
  - `windows/`: secondary windows (process properties, memory editor/RW, settings, dialogs, driver info, scan, module search, details, tools, update, feature map).
  - `shell/`: main window shell, tabs, menus, toolbar, status bar, console.
  - `controls/`: table rendering/extensions, menus, scroll restore, completion, progress; table actions under `controls/table/actions/{mod,process,memory,kernel,network,storage,scanner}.rs` and `property_actions.rs`.
  - `theme/`: cold moon, utility, classic, geek, Christmas presets + tokens.
- `src/data.rs` — deserializes embedded static JSON (`assets/data/*.json`, `include_str!`) into `Data`/`TableDef`/`TreeNode`; tables/layouts use `Arc`/`&'static`.
- `src/messages.rs` — Fluent install, `tr()` runtime mapping, `ArcSwap` translation caches; keep `locales/en-US/app.ftl` and `locales/zh-CN/app.ftl` in sync.
- `src/main.rs` — startup: logging, stealth initialize, config load, i18n, CLI actions/elevation/single-instance markers, cpui options; `app::{state,update,operations,jobs,mcp,window_state}.rs` split `App` logic.

## Operation pipeline (required for all user operations/background work)

1. UI builds a typed `OperationRequest` (optional `UiOrigin { page, entry }`) and calls `App::execute_user(Ok(request))` for user actions or `App::execute_passive(Ok(request), PassiveOrigin)` for page enter/auto refresh (or `App::with_auto_refresh`).
2. `execute_with_invocation` assigns per-call `correlation_id`, builds `OperationContext`, and runs `OperationRunner`.
3. `OperationRunner` logs start, calls `validate()`, executes, and logs `completed`/`submitted`/`failed`. The request type itself is the identity.
4. `OperationCompletion<T>`: `Completed(T)` (sync), `Submitted` (App-level async), `SubmittedWith(T)` (window-private `OneShot` handle), `Failed`. Use `.completed()` for sync output and `.submitted_value()` for window jobs.
5. Failures are presented once by `App` through `presenter::present_error` + Fluent keys; UI must not re-toast or classify by error text.
6. Async:
   - App-level keyed jobs: add `DataJobKey`/`DataJobValue` in `services/background.rs`, submit method in `app/jobs.rs`, result branch in `poll_data_jobs()`, trigger from typed request; check `correlation_id`/generation/staleness and preserve existing data on cancel/error/stale.
   - Window-private jobs: request `execute` starts `OneShot` and returns `SubmittedWith(job)`; window state owns/polls it. Never look up the currently rendered window in `App.windows` inside `execute` (its state is temporarily removed during `render_window`).
   - Long-running services (`ProcessService`, `ScannerService`) stay separate and are polled in `App::update()`.
7. Keep `application/` thin: validate fields, call backend or `ctx.runtime.app_mut().*_job()`, convert typed errors; copy any needed UI fields before spawning background work.

## Async, caching, and rendering

- `OneShot` supports spawn/cancellable/wake/dedicated-thread variants; Drop cancels. Use `poll_slot(&mut Option<OneShot<_>>)`.
- `TaskCenter` deduplicates/replaces by key; global worker pool has bounded queue and nested parallelism uses work permits.
- Prefer `DerivedCache` and table caches (`TableFilterCache`, `TableTreeCache`) over rebuilding or deep-cloning per frame.
- Tables: `table_pane` for static `Arc<TableDef>`, `table_pane_def`/`table_pane_dynamic` for borrowed dynamic rows with `version`; use `Data::table_mut` (bumps version) or `table_mut_keep_version`.
- Static assets/layout/defaults are `Arc`/`&'static`; do not reintroduce per-frame deep clones (`TableDef`, `Vec<Vec<String>>`, layout specs) or sync file writes on the UI thread.
- Config save is debounced then serialized/atomic-written in a background `OneShot`; blocking flush remains for shutdown. Traffic saves follow the same pattern.
- `text_report`/`html_report`/`json_report` etc. are presentation helpers; new heavy work should be backgrounded.

## Localization and assets

- Use `cpui::t!` for UI strings; update both `locales/en-US/app.ftl` and `locales/zh-CN/app.ftl`.
- Dynamic/fixture strings go through `messages::tr()` + `message_id` mapping + both catalogs.
- Error semantics are mapped in `src/application/presenter.rs` with tests; never use `error.to_string()` as final localized UI text.
- `translations_are_complete` test validates catalogs; keep it passing.
- Icons `assets/icon.ico` + `assets/icons/**` are embedded by `build.rs` (`OUT_DIR/embedded_assets.rs`) and loaded through `src/ui/icons.rs`; data JSON/defaults/toolrepo are embedded with `include_str!`.
- Keep fixtures neutral: no real local paths/usernames/machine names/tokens.

## cpui extensions

Markers `[OpenSysView cpui extension]` indicate app-level behavior on top of the local `cpui` fork. Current locations include:
- `src/ui/controls/scroll.rs` (scroll preservation)
- `src/ui/controls/table.rs` (tree row drag range selection)
- `src/ui/controls/table/render.rs` (row/cell selection, menu pass-through guard, blank-click clear, focus selection retention)
- `src/ui/pages/process.rs` (multi-select sync)
- `src/ui/shell/tabs.rs` (custom main tab rendering)
- `src/ui/windows/memory_editor/views.rs` (hit-test based cell selection)

Search all markers and regress them before upgrading cpui or changing table selection/rendering. `cpui` is a git dependency on branch `local/OpenSysView`.

## Regression discipline and bug ledger

- **Every user-visible bug fix ships with a regression test that fails on the pre-fix behavior and passes after the fix.** Tests must exercise the user-visible path or invariant, not only an internal helper or a "does not panic" call. For UI hit-testing, overlays, focus, selection, async refresh, trees and tables, include layering/occlusion/empty/loading cases where the old bug lived. State in the handoff how the test was verified red before the fix.
- **Maintain `buglist.md` as the baseline-drift ledger.** Before touching lists, trees, tables, overlays, async refresh or collection code, read the relevant entries and invariants. When fixing or discovering a foundational drift issue, add/update its entry with root cause, invariant, guard test(s), commit and status. Never silently delete a fixed entry; if it recurs, append a recurrence record explaining why the previous test missed it and add the missing guard. Run the guard tests for the touched area before pushing.

## Change checklist

- [ ] Typed request (or allowed read-only display helper); backend typed errors only, no `anyhow`.
- [ ] Correct `OperationMode`/`OperationCompletion`; UI uses `execute_user`/`execute_passive`.
- [ ] App-level async updates `DataJobKey/Value`, `*_job`, `poll_data_jobs`; window async uses `SubmittedWith`.
- [ ] Cancellation/staleness/error path preserves existing data and clears loading correctly.
- [ ] Presenter + en-US/zh-CN Fluent + `messages::tr` mapping updated/tests when error/text semantics change.
- [ ] Regression test fails on old behavior and passes on the fix; `buglist.md` updated for baseline-drift issues.
- [ ] No per-frame deep clone/blocking IO; atomic writes for durable files.
- [ ] No real local paths or private data in source/assets/tests; neutral placeholders only.
- [ ] `cargo check` warning-free; `cargo test --bin OpenSysView -- --test-threads=1` passes.
