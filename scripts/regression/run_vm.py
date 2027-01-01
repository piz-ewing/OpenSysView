#!/usr/bin/env python3
"""OpenSysView VM regression runner.

Runs against an already-running VM (`--skip-deploy`) or deploys the current
`dist/OpenSysView.{exe,sys}` build to a Windows VM through vmrun, starts it with
the configured driver install command (or `sc start` by default), then exercises
the embedded MCP server with assertion-based regression checks. Machine-specific
values are read from the ignored local config file
`scripts/regression/config.local.json`, with environment variables and CLI
flags overriding it; nothing machine-specific is stored in tracked files.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = Path(__file__).resolve().with_name("config.local.json")
CONFIG_STRING_KEYS = (
    "mcp_url",
    "mcp_token",
    "vmx",
    "vmrun",
    "vm_encryption_password",
    "guest_user",
    "guest_password",
    "install_dir",
    "driver_install_command",
    "driver_restore_command",
    "snapshot",
    "wdk_root",
)
CONFIG_KEYS = set(CONFIG_STRING_KEYS) | {"timeout"}
SECRET_ARG_FLAGS = {"-vp", "-gp"}
DEFAULT_GUEST_TEMP = r"C:\Windows\Temp\osv-regression"
POWERSHELL_GUEST = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
REQUIRED_TABLES = [
    "idt",
    "gdt",
    "ssdt",
    "shadow_ssdt",
    "notify_callbacks",
    "notify_filters",
    "notify_minifilters",
    "minifilter_operations",
    "notify_timers",
    "notify_workers",
    "debug_callbacks",
    "debug_exceptions",
    "hotkeys",
    "gui_message_hooks",
    "gui_event_hooks",
    "gui_window_timers",
    "gui_handles",
    "wfp_callouts",
    "ndis",
    "object_callbacks",
    "afd",
    "tdx",
    "nsi_proxy",
    "tcpip",
    "system_handles",
    "unloaded_drivers",
]
ALWAYS_NONEMPTY = {
    "idt",
    "gdt",
    "ssdt",
    "shadow_ssdt",
    "notify_callbacks",
    "notify_filters",
    "notify_minifilters",
    "minifilter_operations",
    "notify_timers",
    "notify_workers",
    "debug_callbacks",
    "debug_exceptions",
    "wfp_callouts",
    "ndis",
    "object_callbacks",
    "system_handles",
}


class RegressionError(RuntimeError):
    pass


class McpError(RegressionError):
    def __init__(self, tool: str, code: str | None, message: str):
        super().__init__(f"{tool}: {code or 'error'}: {message}")
        self.tool = tool
        self.code = code
        self.message = message


class McpClient:
    def __init__(self, url: str, token: str, timeout: int = 90):
        self.url = url
        self.token = token
        self.timeout = timeout
        self._next_id = 1

    def _request(self, payload: dict, timeout: int) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {self.token}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            raise RegressionError(f"MCP HTTP {error.code}: {body[:300]}") from error
        if raw.startswith("data:") or "\ndata:" in raw:
            raw = "\n".join(
                line[5:].strip() for line in raw.splitlines() if line.startswith("data:")
            )
        try:
            return json.loads(raw)
        except json.JSONDecodeError as error:
            raise RegressionError(f"MCP returned invalid JSON: {raw[:300]}") from error

    def _rpc(self, method: str, params: dict | None, timeout: int) -> dict:
        request_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        obj = self._request(payload, timeout)
        if "error" in obj:
            error = obj["error"]
            raise RegressionError(f"MCP RPC error: {error}")
        return obj.get("result", {})

    def list_tools(self, timeout: int = 30) -> list[dict]:
        result = self._rpc("tools/list", None, timeout)
        return result.get("tools", [])

    def call_raw(self, tool: str, arguments: dict | None = None, timeout: int | None = None) -> dict:
        result = self._rpc(
            "tools/call",
            {"name": tool, "arguments": arguments or {}},
            timeout or self.timeout,
        )
        return result

    def call(self, tool: str, arguments: dict | None = None, timeout: int | None = None):
        result = self.call_raw(tool, arguments, timeout)
        structured = result.get("structuredContent")
        content = result.get("content") or []
        text = content[0].get("text") if content and content[0].get("type") == "text" else ""
        if result.get("isError"):
            code = None
            message = text or "tool returned an error"
            if isinstance(structured, dict):
                error = structured.get("error")
                if isinstance(error, dict):
                    code = error.get("code")
                    message = error.get("message") or message
            raise McpError(tool, code, str(message)[:500])
        if structured is not None:
            return structured
        if text:
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return text
        return result

    def try_call(self, tool: str, arguments: dict | None = None, timeout: int | None = None):
        try:
            return True, self.call(tool, arguments, timeout)
        except McpError as error:
            return False, error


class VmRunner:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.vmrun = args.vmrun
        self.vmx = args.vmx
        self.vm_base = [self.vmrun, "-T", "ws"]
        if args.vm_encryption_password:
            self.vm_base += ["-vp", args.vm_encryption_password]
        self.guest_base = list(self.vm_base)
        if args.guest_user:
            self.guest_base += ["-gu", args.guest_user]
        if args.guest_password:
            self.guest_base += ["-gp", args.guest_password]

    def run_vm(self, *command: str, timeout: int = 120, check: bool = True):
        return self._run(self.vm_base + list(command), timeout=timeout, check=check)

    def run_guest(self, *command: str, timeout: int = 120, check: bool = True):
        return self._run(self.guest_base + list(command), timeout=timeout, check=check)

    @staticmethod
    def _run(command: list[str], timeout: int, check: bool):
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        if check and result.returncode != 0:
            raise RegressionError(
                f"command failed ({result.returncode}): {redact_command(command)}\n{result.stdout[-1200:]}"
            )
        return result

    def stop_vm(self):
        self.run_vm("stop", self.vmx, "soft", timeout=90, check=False)

    def revert_snapshot(self):
        self._require_guest_credentials()
        self.run_vm("stop", self.vmx, "soft", timeout=90, check=False)
        time.sleep(2)
        self.run_vm("revertToSnapshot", self.vmx, self.args.snapshot, timeout=180)
        self.run_vm("start", self.vmx, timeout=180)
        deadline = time.time() + self.args.timeout
        while time.time() < deadline:
            probe = self.run_guest(
                "directoryExistsInGuest",
                self.vmx,
                r"C:\Windows\System32",
                timeout=30,
                check=False,
            )
            if probe.returncode == 0:
                return
            time.sleep(2)
        raise RegressionError("VM did not become ready after snapshot revert")

    def _require_guest_credentials(self):
        missing = [
            name
            for name, value in [
                ("--vmx", self.args.vmx),
                ("--guest-user", self.args.guest_user),
                ("--guest-password", self.args.guest_password),
            ]
            if not value
        ]
        if missing:
            raise RegressionError("missing VM parameters: " + ", ".join(missing))

    def ensure_guest_temp(self):
        self._require_guest_credentials()
        self.run_guest(
            "runProgramInGuest",
            self.vmx,
            r"C:\Windows\System32\cmd.exe",
            f'/c if not exist "{DEFAULT_GUEST_TEMP}" mkdir "{DEFAULT_GUEST_TEMP}"',
            timeout=30,
        )

    def upload(self, local_path: Path, guest_name: str) -> str:
        self._require_guest_credentials()
        if not local_path.is_file():
            raise RegressionError(f"missing local file: {local_path}")
        guest_path = DEFAULT_GUEST_TEMP + "\\" + guest_name
        self.run_guest(
            "copyFileFromHostToGuest",
            self.vmx,
            str(local_path),
            guest_path,
            timeout=180,
        )
        return guest_path

    def download(self, guest_path: str, local_path: Path):
        self._require_guest_credentials()
        local_path.parent.mkdir(parents=True, exist_ok=True)
        self.run_guest(
            "copyFileFromGuestToHost",
            self.vmx,
            guest_path,
            str(local_path),
            timeout=120,
            check=False,
        )

    def upload_text(self, text: str, guest_name: str) -> str:
        local_path = Path(tempfile.gettempdir()) / f"osv-vm-regression-{guest_name}"
        local_path.write_text(text, encoding="utf-8")
        return self.upload(local_path, guest_name)

    def deploy_build(self):
        self._require_guest_credentials()
        dist = ROOT / "dist"
        sys_path = dist / "OpenSysView.sys"
        exe_path = dist / "OpenSysView.exe"
        for path in (sys_path, exe_path):
            if not path.is_file():
                raise RegressionError(f"missing build artifact: {path}; run build.ps1 or pass --build")
        self.ensure_guest_temp()
        self.upload(sys_path, "OpenSysView_new.sys")
        self.upload(exe_path, "OpenSysView_new.exe")
        self.upload(ROOT / "scripts" / "regression" / "guest_deploy.ps1", "guest_deploy.ps1")
        install_arg = f' -InstallDir "{self.args.install_dir}"' if self.args.install_dir else ""
        if self.args.driver_install_command:
            self.upload_text(self.args.driver_install_command, "driver_install_command.txt")
            install_arg += (
                f' -DriverInstallCommandFile "{DEFAULT_GUEST_TEMP}\\driver_install_command.txt"'
            )
        if self.args.driver_restore_command:
            self.upload_text(self.args.driver_restore_command, "driver_restore_command.txt")
            install_arg += (
                f' -DriverRestoreCommandFile "{DEFAULT_GUEST_TEMP}\\driver_restore_command.txt"'
            )
        bat = (
            "@echo off\r\n"
            "setlocal\r\n"
            "set \"ROOT=%~dp0\"\r\n"
            "if \"%ROOT:~-1%\"==\"\\\" set \"ROOT=%ROOT:~0,-1%\"\r\n"
            f"\"{POWERSHELL_GUEST}\" -NoProfile -ExecutionPolicy Bypass -File \"%ROOT%\\guest_deploy.ps1\" -StagedDir \"%ROOT%\"{install_arg} > \"%ROOT%\\deploy_stdout.txt\" 2>&1\r\n"
            "set EXITCODE=%ERRORLEVEL%\r\n"
            "echo %EXITCODE% > \"%ROOT%\\deploy.exit\"\r\n"
            "exit /b %EXITCODE%\r\n"
        )
        bat_path = Path(tempfile.gettempdir()) / "osv-vm-regression-deploy.bat"
        bat_path.write_text(bat, encoding="ascii", newline="")
        self.upload(bat_path, "run-deploy.bat")
        result = self.run_guest(
            "runProgramInGuest",
            self.vmx,
            r"C:\Windows\System32\cmd.exe",
            f'/c "{DEFAULT_GUEST_TEMP}\\run-deploy.bat"',
            timeout=180,
            check=False,
        )
        log_local = Path(tempfile.gettempdir()) / "osv-vm-regression-deploy.log"
        stdout_local = Path(tempfile.gettempdir()) / "osv-vm-regression-deploy-stdout.log"
        exit_local = Path(tempfile.gettempdir()) / "osv-vm-regression-deploy.exit"
        self.download(DEFAULT_GUEST_TEMP + "\\deploy.log", log_local)
        self.download(DEFAULT_GUEST_TEMP + "\\deploy_stdout.txt", stdout_local)
        self.download(DEFAULT_GUEST_TEMP + "\\deploy.exit", exit_local)
        log_text = (
            log_local.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
            if log_local.exists()
            else ""
        )
        stdout_text = (
            stdout_local.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
            if stdout_local.exists()
            else ""
        )
        exit_text = exit_local.read_text(encoding="utf-8", errors="replace").strip() if exit_local.exists() else ""
        failed = exit_text != "0" or result.returncode != 0
        if failed:
            if log_text:
                print("--- guest deploy log ---")
                print(log_text.rstrip())
            if stdout_text.strip():
                print("--- guest deploy stdout ---")
                print(stdout_text.rstrip()[-2000:])
            raise RegressionError(
                f"guest deployment failed (guest exit={exit_text!r}, vmrun exit={result.returncode})"
            )
        summary_lines = [line for line in log_text.splitlines() if line.strip()]
        if summary_lines:
            print("--- guest deploy summary ---")
            print("\n".join(summary_lines[-6:]))

    def run_port_probe(self):
        self._require_guest_credentials()
        self.ensure_guest_temp()
        self.upload(ROOT / "driver" / "scripts" / "port-probe.ps1", "port-probe.ps1")
        probe_args = "-Phase1 -Offsets"
        if self.args.fuzz:
            probe_args += " -Fuzz"
        bat = (
            "@echo off\r\n"
            "setlocal\r\n"
            "set DIR=%~dp0\r\n"
            f"\"{POWERSHELL_GUEST}\" -NoProfile -ExecutionPolicy Bypass -File \"%DIR%port-probe.ps1\" {probe_args} > \"%DIR%port-probe.log\" 2>&1\r\n"
            "echo %ERRORLEVEL% > \"%DIR%port-probe.exit\"\r\n"
        )
        bat_path = Path(tempfile.gettempdir()) / "osv-vm-regression-port-probe.bat"
        bat_path.write_text(bat, encoding="ascii", newline="")
        self.upload(bat_path, "run-port-probe.bat")
        self.run_guest(
            "runProgramInGuest",
            self.vmx,
            r"C:\Windows\System32\cmd.exe",
            f'/c "{DEFAULT_GUEST_TEMP}\\run-port-probe.bat"',
            timeout=max(self.args.timeout, 240),
            check=False,
        )
        log_local = Path(tempfile.gettempdir()) / "osv-vm-regression-port-probe.log"
        exit_local = Path(tempfile.gettempdir()) / "osv-vm-regression-port-probe.exit"
        self.download(DEFAULT_GUEST_TEMP + "\\port-probe.log", log_local)
        self.download(DEFAULT_GUEST_TEMP + "\\port-probe.exit", exit_local)
        log_text = log_local.read_text(encoding="utf-8", errors="replace") if log_local.exists() else ""
        exit_text = exit_local.read_text(encoding="utf-8", errors="replace").strip() if exit_local.exists() else ""
        if exit_text != "0":
            raise RegressionError(f"port-probe failed (guest exit={exit_text!r})\n{log_text[-2000:]}")
        required_markers = [
            "Connected to \\OpenSysViewPort",
            "[HELLO] HRESULT=0x00000000",
            "[GET_CAPABILITIES] HRESULT=0x00000000",
            "[GET_DRIVER_VERSION] HRESULT=0x00000000",
            "[GET_STATUS] HRESULT=0x00000000",
            "[TABLE_IDT] HRESULT=0x00000000",
            "[TABLE_SSDT] HRESULT=0x00000000",
            "[TABLE_WFP_CALLOUTS] HRESULT=0x00000000",
            "[TABLE_NDIS] HRESULT=0x00000000",
            "[GET_UNLOADED_DRIVERS_MM] HRESULT=0x00000000",
        ]
        if self.args.fuzz:
            required_markers.append("[GET_STATUS_AFTER_FUZZ] HRESULT=0x00000000")
        missing = [marker for marker in required_markers if marker not in log_text]
        if missing:
            raise RegressionError(
                "port-probe log missing expected markers: " + ", ".join(missing) + "\n" + log_text[-2000:]
            )
        if "FilterSendMessage failed" in log_text:
            raise RegressionError("port-probe reported FilterSendMessage failure")
        print("port-probe protocol regression passed")


class VmRegressionSuite:
    def __init__(self, client: McpClient):
        self.client = client
        self.failures: list[str] = []
        self.passed = 0
        self.created_files: list[str] = []

    def check(self, name: str, func):
        try:
            func()
        except Exception as error:  # noqa: BLE001 - report every regression failure with test name
            self.failures.append(f"{name}: {error}")
            print(f"[FAIL] {name}: {error}")
        else:
            self.passed += 1
            print(f"[PASS] {name}")

    def call(self, tool: str, args: dict | None = None, timeout: int | None = None):
        return self.client.call(tool, args, timeout)

    def reset_kernel_state(self):
        self.client.try_call("kernel_monitor_stop", {}, timeout=20)
        self.client.try_call("kernel_rule_set", {"rules": []}, timeout=30)

    def cleanup(self):
        self.reset_kernel_state()
        for path in self.created_files:
            try:
                self.client.call("file_delete", {"path": path, "permanent": True}, timeout=20)
            except Exception:
                pass

    def test_system_status(self):
        status = self.call("system_status")
        assert isinstance(status, dict), "system_status should return an object"
        assert status.get("version"), "missing OpenSysView version"
        assert status.get("mcp", {}).get("running") is True, f"MCP not running: {status.get('mcp')}"
        assert status.get("elevated") is True, "kernel regression requires elevated OpenSysView"
        assert status.get("mcp", {}).get("tools", 0) >= 100, "MCP tool catalog is unexpectedly small"

    def test_tool_catalog(self):
        tools = {tool["name"] for tool in self.client.list_tools()}
        required = {
            "system_status",
            "kernel_table",
            "kernel_action",
            "kernel_rule_set",
            "kernel_rule_status",
            "kernel_monitor_start",
            "kernel_monitor_stop",
            "kernel_monitor_pull",
            "kernel_ndis_properties",
            "kernel_system_handles",
            "unloaded_drivers_list",
            "kernel_driver_devices",
            "kernel_driver_dispatch",
            "window_list",
            "window_info",
        }
        missing = sorted(required - tools)
        assert not missing, f"missing MCP tools: {missing}"

    def test_kernel_tables(self):
        for table in REQUIRED_TABLES:
            if table == "unloaded_drivers":
                data = self.call("unloaded_drivers_list", {"offset": 0, "limit": 3})
                assert isinstance(data.get("rows"), list), "unloaded rows missing"
                assert isinstance(data.get("total"), int), "unloaded total missing"
                assert isinstance(data.get("source"), str) and data["source"], "unloaded source missing"
                continue
            data = self.call("kernel_table", {"table": table, "offset": 0, "limit": 3})
            assert isinstance(data.get("total"), int), f"{table}: total missing"
            assert isinstance(data.get("rows"), list), f"{table}: rows missing"
            assert len(data["rows"]) <= 3, f"{table}: page limit ignored"
            assert len(data["rows"]) == min(3, data["total"]), (
                f"{table}: expected {min(3, data['total'])} rows, got {len(data['rows'])}"
            )
            for row in data["rows"]:
                assert isinstance(row, list) and all(isinstance(cell, str) for cell in row), (
                    f"{table}: row is not a string matrix: {row!r}"
                )
            if table in ALWAYS_NONEMPTY:
                assert data["total"] > 0, f"{table}: expected non-empty table"

    def test_kernel_table_paging(self):
        first = self.call("kernel_table", {"table": "idt", "offset": 0, "limit": 4})
        second = self.call("kernel_table", {"table": "idt", "offset": 4, "limit": 4})
        assert first["total"] == second["total"] and first["total"] >= 8
        assert len(first["rows"]) == 4 and len(second["rows"]) == 4
        assert first["rows"] != second["rows"], "IDT pages returned identical rows"

    def test_ndis_properties(self):
        ndis = self.call("kernel_table", {"table": "ndis", "offset": 0, "limit": 1})
        assert ndis["rows"], "NDIS table is empty"
        row = ndis["rows"][0]
        assert len(row) >= 8, f"NDIS row is missing columns: {row!r}"
        properties = self.call(
            "kernel_ndis_properties",
            {
                "block_type": row[0],
                "block_address": row[1],
                "next_block": row[2],
                "related_block_object": row[3],
                "driver_path": row[4],
                "status": row[5],
                "interface_index": row[6],
                "name": row[7],
            },
        )
        items = properties.get("items") or []
        assert isinstance(items, list) and len(items) >= 8, f"too few NDIS properties: {len(items)}"
        names = {item.get("name") for item in items}
        assert "类型" in names and "Block 地址" in names, f"unexpected NDIS property names: {names}"

    def test_system_handles_and_unloaded(self):
        handles = self.call("kernel_system_handles", {"pid": 4, "offset": 0, "limit": 2})
        assert handles["total"] > 0 and 0 < len(handles["rows"]) <= 2
        unloaded = self.call("unloaded_drivers_list", {"offset": 0, "limit": 2})
        assert unloaded["source"] and isinstance(unloaded["total"], int)
        if unloaded["total"] > 0:
            assert len(unloaded["rows"]) == min(2, unloaded["total"])

    def test_driver_info_paths(self):
        devices = self.call("kernel_driver_devices", {"driver": r"\Driver\Null"})
        assert devices["total"] >= 1 and devices["rows"], "Null driver has no device rows"
        dispatch = self.call("kernel_driver_dispatch", {"driver": r"\Driver\Null"})
        assert dispatch["total"] >= 10 and dispatch["rows"], "Null driver dispatch table is empty"
        assert any(row and row[0] == "IRP_MJ_CREATE" for row in dispatch["rows"]), (
            "IRP_MJ_CREATE missing from dispatch rows"
        )

    def test_kernel_actions(self):
        for action, target in [
            ("view_type_methods", "Process"),
            ("view_driver_devices", "Null"),
            ("view_driver_io_dispatch", "Null"),
        ]:
            result = self.call("kernel_action", {"action": action, "target": target})
            assert result.get("ok") is True, f"{action} did not succeed: {result}"
        threads = self.call("process_details", {"pid": 4, "scopes": ["THREADS"], "offset": 0, "limit": 1})
        rows = (((threads.get("tables") or {}).get("threads") or {}).get("rows") or [])
        assert rows, "PID 4 has no queryable threads"
        tid = rows[0][1]
        for action in ("view_system_thread_info", "view_system_thread_stack"):
            result = self.call("kernel_action", {"action": action, "target": tid})
            assert result.get("ok") is True, f"{action}({tid}) did not succeed: {result}"
        drivers = self.call("driver_list", {"offset": 0, "limit": 64})
        nt = next(
            (item for item in drivers.get("drivers", []) if "ntoskrnl" in item.get("name", "").lower()),
            None,
        )
        assert nt, "ntoskrnl.exe missing from driver_list"
        target = f"PID 4 address={nt['base']}"
        result = self.call("kernel_action", {"action": "view_process_page_table", "target": target})
        assert result.get("ok") is True, f"view_process_page_table failed: {result}"

    def test_network_rule_snapshot(self):
        rule = {
            "rule_id": 424242,
            "priority": 0,
            "enabled": True,
            "case_sensitive": False,
            "negate": False,
            "domain": 8,
            "action": 1,
            "subject_pid": 0,
            "subject_start_key": 0,
            "target_pid": 0,
            "access_mask": 1,
            "strip_mask": 0,
            "subject_pattern": "",
            "target_pattern": "",
            "network_field": 0,
        }
        try:
            applied = self.call("kernel_rule_set", {"rules": [rule]})
            assert applied.get("accepted_rules") == 1, f"network rule rejected: {applied}"
            assert applied.get("rejected_rules") == 0, f"network rule rejected: {applied}"
            status = self.call("kernel_rule_status")
            assert status.get("rule_count") == 1, f"rule count mismatch: {status}"
            assert status.get("generation", 0) >= 1, f"generation not advanced: {status}"
        finally:
            cleared = self.call("kernel_rule_set", {"rules": []})
            assert cleared.get("accepted_rules") == 0, f"rule snapshot clear failed: {cleared}"
            status = self.call("kernel_rule_status")
            assert status.get("rule_count") == 0, f"rules not cleared: {status}"

    def test_kernel_monitor(self):
        self.client.try_call("kernel_monitor_stop", {}, timeout=20)
        started = self.call("kernel_monitor_start", {"domains": ["file"]})
        assert started.get("active") is True, f"monitor not active: {started}"
        assert started.get("flags", 0) & 1, f"file monitor flag missing: {started}"
        path = r"C:\Windows\Temp\osv-regression-" + uuid.uuid4().hex[:8] + ".txt"
        try:
            self.call("file_create", {"path": path, "content": "opensysview regression probe"})
            self.created_files.append(path)
            time.sleep(0.5)
            pulled = self.call("kernel_monitor_pull", {"limit": 64})
            assert isinstance(pulled.get("events"), list), "monitor pull events missing"
            assert isinstance(pulled.get("total_events"), int), "monitor total_events missing"
            for event in pulled["events"]:
                assert isinstance(event, dict)
                assert {"domain", "action", "decision", "path"} <= set(event.keys()), (
                    f"unexpected monitor event shape: {event}"
                )
        finally:
            stopped = self.call("kernel_monitor_stop", {})
            assert stopped.get("active") is False, f"monitor not stopped: {stopped}"

    def test_window_smoke(self):
        windows = self.call("window_list", {"search": "OpenSysView", "limit": 20})
        rows = windows.get("rows") or []
        assert rows, "OpenSysView window not found in window_list"
        main_row = next(
            (row for row in rows if len(row) > 1 and row[1].startswith("OpenSysView")),
            rows[0],
        )
        info = self.call("window_info", {"hwnd": main_row[0]})
        assert isinstance(info, dict) and info.get("hwnd"), f"window_info failed: {info}"
        assert info.get("path", "").lower().endswith("opensysview.exe"), (
            f"unexpected window owner path: {info.get('path')}"
        )

    def run(self) -> int:
        self.reset_kernel_state()
        tests = [
            ("system_status", self.test_system_status),
            ("mcp_tool_catalog", self.test_tool_catalog),
            ("kernel_tables", self.test_kernel_tables),
            ("kernel_table_paging", self.test_kernel_table_paging),
            ("ndis_properties", self.test_ndis_properties),
            ("system_handles_and_unloaded", self.test_system_handles_and_unloaded),
            ("driver_info_paths", self.test_driver_info_paths),
            ("kernel_actions", self.test_kernel_actions),
            ("network_rule_snapshot", self.test_network_rule_snapshot),
            ("kernel_monitor", self.test_kernel_monitor),
            ("window_smoke", self.test_window_smoke),
        ]
        try:
            for name, func in tests:
                self.check(name, func)
        finally:
            self.cleanup()
        total = len(tests)
        print(f"VM regression: {self.passed}/{total} passed")
        if self.failures:
            print("Failures:")
            for failure in self.failures:
                print(" - " + failure)
            return 1
        return 0


def wait_for_mcp(client: McpClient, timeout: int) -> None:
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            status = client.call("system_status", timeout=10)
            if isinstance(status, dict) and status.get("mcp", {}).get("running"):
                return
        except Exception as error:  # noqa: BLE001 - poll until timeout and report last failure
            last_error = error
        time.sleep(2)
    raise RegressionError(f"MCP did not become ready within {timeout}s: {last_error}")


def redact_command(command: list[str]) -> str:
    redacted: list[str] = []
    hide_next = False
    for argument in command:
        if hide_next:
            redacted.append("***")
            hide_next = False
        elif argument in SECRET_ARG_FLAGS:
            redacted.append(argument)
            hide_next = True
        else:
            redacted.append(argument)
    return " ".join(redacted)


def load_config(path: Path, required: bool = False) -> dict:
    if not path.is_file():
        if required:
            raise RegressionError(f"config file not found: {path}")
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        raise RegressionError(f"failed to read config {path}: {error}") from error
    if not isinstance(data, dict):
        raise RegressionError(f"config {path} must be a JSON object")
    unknown = sorted(set(data) - CONFIG_KEYS)
    if unknown:
        raise RegressionError(f"config {path} has unknown keys: {', '.join(unknown)}")
    for key in CONFIG_STRING_KEYS:
        value = data.get(key)
        if value is not None and not isinstance(value, str):
            raise RegressionError(f"config {path}: {key!r} must be a string")
    timeout = data.get("timeout")
    if timeout is not None and (
        not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0
    ):
        raise RegressionError(f"config {path}: 'timeout' must be a positive integer")
    return data


def resolve_config(argv: list[str]) -> tuple[Path, dict]:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", default=os.environ.get("OSV_REGRESSION_CONFIG", ""))
    known, _ = pre.parse_known_args(argv)
    path = Path(known.config).expanduser() if known.config else DEFAULT_CONFIG_PATH
    return path, load_config(path, required=bool(known.config))


def find_vmrun(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    for candidate in [
        r"C:\Program Files\VMware\VMware Workstation\vmrun.exe",
        r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
    ]:
        if Path(candidate).is_file():
            return candidate
    return shutil.which("vmrun")


def parse_args(argv: list[str]) -> argparse.Namespace:
    config_path, config = resolve_config(argv)

    def value(env_name: str, config_key: str, fallback: str | None = "") -> str | None:
        env_value = os.environ.get(env_name)
        if env_value not in (None, ""):
            return env_value
        config_value = config.get(config_key)
        if config_value is not None:
            return config_value
        return fallback

    timeout_value = value("OSV_VM_TIMEOUT", "timeout", "180")
    try:
        timeout = int(timeout_value or "180")
    except ValueError as error:
        raise RegressionError("timeout must be an integer") from error
    parser = argparse.ArgumentParser(description="OpenSysView VM regression runner")
    parser.add_argument(
        "--config",
        default=str(config_path) if config_path.is_file() else "",
        help="path to local JSON config (default: scripts/regression/config.local.json)",
    )
    parser.add_argument("--vmx", default=value("OSV_VM_VMX", "vmx", ""))
    parser.add_argument("--vmrun", default=find_vmrun(value("OSV_VMRUN", "vmrun", "")) or "")
    parser.add_argument(
        "--vm-encryption-password",
        default=value("OSV_VM_ENCRYPTION_PASSWORD", "vm_encryption_password", None),
    )
    parser.add_argument("--guest-user", default=value("OSV_VM_GUEST_USER", "guest_user", ""))
    parser.add_argument("--guest-password", default=value("OSV_VM_GUEST_PASSWORD", "guest_password", ""))
    parser.add_argument("--mcp-url", default=value("OSV_MCP_URL", "mcp_url", ""))
    parser.add_argument("--mcp-token", default=value("OSV_MCP_TOKEN", "mcp_token", ""))
    parser.add_argument("--install-dir", default=value("OSV_VM_INSTALL_DIR", "install_dir", ""))
    parser.add_argument(
        "--driver-install-command",
        default=value("OSV_VM_DRIVER_INSTALL_COMMAND", "driver_install_command", ""),
    )
    parser.add_argument(
        "--driver-restore-command",
        default=value("OSV_VM_DRIVER_RESTORE_COMMAND", "driver_restore_command", ""),
    )
    parser.add_argument("--snapshot", default=value("", "snapshot", ""))
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--wdk-root", default=value("OSV_WDK_ROOT", "wdk_root", ""))
    parser.add_argument("--skip-deploy", action="store_true")
    parser.add_argument("--run-port-probe", action="store_true")
    parser.add_argument("--fuzz", action="store_true")
    parser.add_argument("--timeout", type=int, default=timeout)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    try:
        args = parse_args(argv or sys.argv[1:])
        if not args.mcp_url or not args.mcp_token:
            raise RegressionError(
                "missing --mcp-url / --mcp-token (set them in scripts/regression/config.local.json, "
                "OSV_MCP_URL / OSV_MCP_TOKEN, or CLI flags)"
            )
        client = McpClient(args.mcp_url, args.mcp_token)
        vm = None
        if not args.skip_deploy or args.snapshot or args.run_port_probe:
            args.vmrun = find_vmrun(args.vmrun)
            if not args.vmrun:
                raise RegressionError("vmrun.exe not found; pass --vmrun or set OSV_VMRUN")
            vm = VmRunner(args)
        if args.build:
            if not args.wdk_root:
                raise RegressionError(
                    "--build requires --wdk-root (or wdk_root in config.local.json / OSV_WDK_ROOT)"
                )
            print("[..] building release artifacts")
            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(ROOT / "build.ps1"),
                    "-Profile",
                    "release",
                    "-WdkRoot",
                    args.wdk_root,
                ],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=900,
            )
            print(result.stdout[-1200:])
            if result.returncode != 0:
                raise RegressionError(f"build.ps1 failed with exit {result.returncode}")
        if args.snapshot:
            if not vm:
                raise RegressionError("snapshot revert requires VM configuration")
            print(f"[..] reverting snapshot {args.snapshot!r}")
            vm.revert_snapshot()
        if not args.skip_deploy:
            if not vm:
                raise RegressionError("deploy requires VM configuration")
            print("[..] deploying build to VM")
            vm.deploy_build()
        print("[..] waiting for MCP")
        wait_for_mcp(client, args.timeout)
        if args.run_port_probe:
            if not vm:
                raise RegressionError("--run-port-probe requires VM configuration")
            print("[..] running protocol port-probe")
            vm.run_port_probe()
        print("[..] running MCP regression checks")
        suite = VmRegressionSuite(client)
        return suite.run()
    except RegressionError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("[ERROR] interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
