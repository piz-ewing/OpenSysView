# OpenSysView regression suites

Two suites are provided:

## Configuration

Copy the template once and fill in values for the current machine:

```powershell
Copy-Item scripts\regression\config.example.json scripts\regression\config.local.json
```

`scripts\regression\config.local.json` is git-ignored and holds machine-specific
paths, VM connection details and credentials. Never commit it or put real
values into other repository files.

Supported keys: `mcp_url`, `mcp_token`, `vmx`, `vmrun`, `vm_encryption_password`,
`guest_user`, `guest_password`, `install_dir`, `driver_install_command`,
`driver_restore_command`, `wdk_root`, `snapshot`, `timeout`.
Empty `vmrun` auto-detects VMware Workstation on the host. Use
`--config <path>` (or `OSV_REGRESSION_CONFIG`) for a different config file.

`run_vm.py` resolves values in this order: CLI flags, environment variables
(`OSV_MCP_URL`, `OSV_MCP_TOKEN`, `OSV_VM_VMX`, `OSV_VM_GUEST_USER`,
`OSV_VM_GUEST_PASSWORD`, `OSV_VM_ENCRYPTION_PASSWORD`, `OSV_VM_INSTALL_DIR`,
`OSV_VM_DRIVER_INSTALL_COMMAND`, `OSV_VM_DRIVER_RESTORE_COMMAND`,
`OSV_WDK_ROOT`, `OSV_VM_TIMEOUT`), then `config.local.json`. `run_local.ps1`
uses `-WdkRoot`, `WDKContentRoot`, then `wdk_root` from `config.local.json`.

## 1. Local regression (fast, no VM required)

```powershell
powershell -File scripts\regression\run_local.ps1
```

Runs:

- `cargo test --bin OpenSysView -- --test-threads=1`
- `cargo test --manifest-path crates/proto/Cargo.toml`
- `cargo check --all-targets`
- `cargo clippy --manifest-path driver/Cargo.toml --lib -- -D warnings`
- optional release build with `-Build`

Use `-SkipDriverClippy` when the WDK content root is not available. The
`ignored` tests are left out on purpose; they require external PDB files,
interactive Task Scheduler entries or administrator-only setup.

## 2. VM kernel/UI regression

The VM suite talks to the embedded MCP server and checks driver-backed tables,
kernel actions, network-rule snapshot compilation (WFP ALE callout path), the
file event monitor, NDIS properties, driver dispatch tables and a GUI window
smoke check. It can optionally run the protocol-level `port-probe.ps1` probe
and fuzz cases.

Run against an already running VM/app (fastest):

```powershell
py scripts\regression\run_vm.py --skip-deploy
```

Run a full clean deployment from a snapshot:

```powershell
py scripts\regression\run_vm.py `
  --snapshot 'Clean' `
  --build `
  --run-port-probe `
  --fuzz
```

Both commands read `config.local.json` automatically. CLI flags still override
the config for one-off runs.

### VM prerequisites

- VMware Tools and `vmrun.exe` available on the host.
- The VM snapshot has an `OpenSysView` service pointing at
  `<InstallDir>\OpenSysView.sys` (as prepared by the local driver test setup) and the
  OpenSysView MCP server configured to listen on the given URL with the given
  bearer token.
- Optional `driver_install_command` and `driver_restore_command` are
  machine-local commands run around `sc start` with `<InstallDir>` as the working
  directory. Keep any custom loader setup in the ignored `config.local.json`
  (or environment/CLI), never in tracked files.
- Guest account has administrator rights; CPU/OS must match the supported
  26200/26300 driver snapshots.

### What is automated

- Local unit/protocol tests and compile/clippy/build gates
- VM deployment through `vmrun` + `guest_deploy.ps1` (with optional local install/restore commands)
- All read-only kernel tables through MCP paging
- NDIS properties and driver device/dispatch paths
- Safe `kernel_action` read paths (type methods, page table, system thread
  info/stack, driver devices/dispatch, built-in signature scan)
- Network AUDIT rule snapshot set/status/clear (WFP callout readiness)
- Kernel file monitor start/pull/stop lifecycle
- GUI window list/info smoke check for the running OpenSysView executable
- Optional `port-probe.ps1 -Phase1 -Offsets [-Fuzz]` protocol regression

### Not automated by default

- Destructive controls (`remove_gui_hook`, callback removal, WFP/NDIS/registry
  mutation) need dedicated fixture processes/snapshots and are intentionally
  not run against arbitrary VMs.
- Visual pixel regression and titlebar rendering; UI logic is covered by unit
  tests and the window smoke check.
- Driver Verifier enable/reboot/reset is a separate slow environment step.

Machine-specific values live only in the ignored local config file (or
ephemeral environment variables/CLI flags); tracked files contain neutral
placeholders only.
