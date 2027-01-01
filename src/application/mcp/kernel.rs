//! 内核、驱动、内核表、ETW 与 hosts 的 headless 适配。

use std::sync::Mutex;

use serde_json::{Value, json};

use crate::application::kernel::actions;
use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{
    decode_base64_limited, decode_hex_limited, encode_base64, encode_hex, rows_page, validate_name,
    validate_path,
};
use crate::windows::kernel::driver_control::{
    GuiHookKind, KernelAction, KernelTable, NotifyAction,
};
use crate::windows::kernel::drivers::{UnloadedDriverSource, driver_modules, loaded_drivers};

pub fn kernel_status() -> Result<Value, ToolError> {
    let rows = crate::windows::kernel::system::kernel_status();
    let mut object = serde_json::Map::new();
    for (key, value) in rows {
        object.insert(key, Value::String(value));
    }
    Ok(Value::Object(object))
}

pub fn driver_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let modules = driver_modules()?;
    let total = modules.len();
    let (offset, limit) = crate::application::mcp::util::page_bounds(offset, limit);
    let items: Vec<Value> = modules
        .into_iter()
        .skip(offset)
        .take(limit)
        .enumerate()
        .map(|(index, module)| {
            json!({
                "index": offset + index,
                "name": module.name,
                "base": format!("0x{:016X}", module.base),
                "size": module.size,
                "path": module.path,
                "company": module.company,
                "version": module.version,
                "description": module.description,
                "existed": module.existed,
            })
        })
        .collect();
    Ok(json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "drivers": items,
    }))
}

pub fn driver_rows(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let list = loaded_drivers()?;
    Ok(rows_page(&list.rows, offset, limit))
}

fn parse_unloaded_source(source: Option<&str>) -> Result<UnloadedDriverSource, ToolError> {
    let source = source.unwrap_or("mm_unloaded_drivers").trim();
    if let Ok(index) = source.parse::<usize>() {
        return UnloadedDriverSource::ALL
            .get(index)
            .copied()
            .ok_or_else(|| {
                ToolError::invalid(format!(
                    "unknown unloaded driver source index: {index}; expected 0-3"
                ))
            });
    }
    match source.to_ascii_lowercase().as_str() {
        "mm_unloaded_drivers" | "mmunloadeddrivers" | "0" => {
            Ok(UnloadedDriverSource::MmUnloadedDrivers)
        }
        "pi_ddbc_cache_table" | "piddbccachetable" | "1" => {
            Ok(UnloadedDriverSource::PiDdbcCacheTable)
        }
        "kernel_hash_bucket_list" | "g_kernelhashbucketlist" | "2" => {
            Ok(UnloadedDriverSource::KernelHashBucketList)
        }
        "pe_process_hash_bucket_list" | "g_peprocesshashbucketlist" | "3" => {
            Ok(UnloadedDriverSource::PeProcessHashBucketList)
        }
        other => Err(ToolError::invalid(format!(
            "unknown unloaded driver source: {other}; expected mm_unloaded_drivers/pi_ddbc_cache_table/kernel_hash_bucket_list/pe_process_hash_bucket_list or index 0-3"
        ))),
    }
}

pub fn unloaded_drivers_list(
    source: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let source = parse_unloaded_source(source)?;
    let list = crate::windows::kernel::driver_control::with_driver(|driver| driver.get_unloaded_drivers(source))?;
    let mut value = rows_page(&list.rows, offset, limit);
    value["source"] = json!(source.label());
    Ok(value)
}

pub fn unloaded_drivers_clear_cache(source: Option<&str>) -> Result<Value, ToolError> {
    let source = parse_unloaded_source(source)?;
    crate::windows::kernel::driver_control::with_driver(|driver| driver.clear_unloaded_driver_cache(source))?;
    Ok(json!({ "source": source.label(), "cleared": true }))
}

pub fn kernel_force_delete_file(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    crate::windows::kernel::driver_control::with_driver(|driver| driver.force_delete_file(&path))?;
    Ok(json!({ "path": path, "deleted": true }))
}

pub fn kernel_rule_status() -> Result<Value, ToolError> {
    let status = crate::windows::kernel::rules::query_rule_status()?;
    Ok(json!({
        "schema_version": status.schema_version,
        "active": status.active != 0,
        "generation": status.generation,
        "rule_count": status.rule_count,
        "monitor_flags": status.monitor_flags,
        "monitor_active": status.monitor_active != 0,
        "dropped_count": status.dropped_count,
        "enqueued_count": status.enqueued_count,
        "coalesced_count": status.coalesced_count,
        "next_sequence": status.next_sequence,
    }))
}

pub fn kernel_rule_set(
    rules: &[crate::windows::kernel::rules::RuleSpec],
) -> Result<Value, ToolError> {
    let snapshot = crate::windows::kernel::rules::RuleSnapshot::compile_for_driver(rules)?;
    let response = crate::windows::kernel::rules::enforce_rule_snapshot(&snapshot)?;
    Ok(json!({
        "schema_version": response.schema_version,
        "generation": response.generation,
        "accepted_rules": response.accepted_rules,
        "pool_units": response.pool_units,
        "rejected_rules": response.rejected_rules,
    }))
}

pub fn kernel_monitor_start(flags: u32) -> Result<Value, ToolError> {
    let response = crate::windows::kernel::rules::start_monitor(flags)?;
    Ok(json!({
        "active": response.active != 0,
        "flags": response.flags,
        "dropped_count": response.dropped_count,
        "coalesced_count": response.coalesced_count,
        "next_sequence": response.next_sequence,
    }))
}

pub fn kernel_monitor_stop() -> Result<Value, ToolError> {
    let response = crate::windows::kernel::rules::stop_monitor()?;
    Ok(json!({
        "active": response.active != 0,
        "flags": response.flags,
        "dropped_count": response.dropped_count,
        "coalesced_count": response.coalesced_count,
        "next_sequence": response.next_sequence,
    }))
}

pub fn kernel_monitor_pull(limit: Option<u32>) -> Result<Value, ToolError> {
    let batch = crate::windows::kernel::rules::pull_events(limit.unwrap_or(16))?;
    let events: Vec<Value> = batch
        .events
        .iter()
        .map(|event| {
            json!({
                "sequence": event.sequence,
                "timestamp": event.timestamp,
                "rule_id": event.rule_id,
                "domain": crate::windows::kernel::kernel_monitor::event_domain_label(event.domain),
                "action": event.action,
                "decision": crate::windows::kernel::kernel_monitor::event_decision_label(event.decision),
                "pid": event.pid,
                "tid": event.tid,
                "access": format!("0x{:X}", event.access),
                "path": event.path,
                "detail": event.detail,
            })
        })
        .collect();
    Ok(json!({
        "dropped_count": batch.dropped_count,
        "coalesced_count": batch.coalesced_count,
        "total_events": batch.total_events,
        "next_sequence": batch.next_sequence,
        "events": events,
    }))
}

fn kernel_table_variants() -> &'static [(&'static str, KernelTable)] {
    &[
        ("hotkeys", KernelTable::Hotkeys),
        ("notify_callbacks", KernelTable::NotifyCallbacks),
        ("object_callbacks", KernelTable::ObjectCallbacks),
        ("notify_filters", KernelTable::NotifyFilters),
        ("notify_minifilters", KernelTable::NotifyMinifilters),
        ("minifilter_operations", KernelTable::MinifilterOperations),
        ("notify_timers", KernelTable::NotifyTimers),
        ("notify_workers", KernelTable::NotifyWorkers),
        ("ssdt", KernelTable::Ssdt),
        ("shadow_ssdt", KernelTable::ShadowSsdt),
        ("idt", KernelTable::Idt),
        ("gdt", KernelTable::Gdt),
        ("gui_message_hooks", KernelTable::GuiMessageHooks),
        ("gui_event_hooks", KernelTable::GuiEventHooks),
        ("gui_window_timers", KernelTable::GuiWindowTimers),
        ("gui_handles", KernelTable::GuiHandles),
        ("wfp_filters", KernelTable::WfpFilters),
        ("wfp_callouts", KernelTable::WfpCallouts),
        ("afd", KernelTable::Afd),
        ("tdx", KernelTable::Tdx),
        ("nsi_proxy", KernelTable::NsiProxy),
        ("tcpip", KernelTable::Tcpip),
        ("ndis", KernelTable::Ndis),
        ("spi", KernelTable::Spi),
        ("debug_callbacks", KernelTable::DebugCallbacks),
        ("debug_exceptions", KernelTable::DebugExceptions),
        ("system_handles", KernelTable::SystemHandles),
    ]
}

fn parse_kernel_table(name: &str) -> Result<KernelTable, ToolError> {
    let normalized = name.trim().to_ascii_lowercase().replace('-', "_");
    for (key, table) in kernel_table_variants() {
        if *key == normalized
            || table.table_key().eq_ignore_ascii_case(&normalized)
            || table.table_key().eq_ignore_ascii_case(&name.trim())
        {
            return Ok(*table);
        }
    }
    Err(ToolError::invalid(format!(
        "unknown kernel table: {name}; expected one of {}",
        kernel_table_variants()
            .iter()
            .map(|(key, _)| *key)
            .collect::<Vec<_>>()
            .join("/")
    )))
}

fn system_handles_response(
    pid: u32,
    offset: Option<u64>,
    limit: Option<u64>,
    include_pid: bool,
) -> Result<Value, ToolError> {
    let (offset, limit) = crate::application::mcp::util::page_bounds(offset, limit);
    let offset_u32 =
        u32::try_from(offset).map_err(|_| ToolError::invalid("offset is too large"))?;
    let (total, rows) = actions::system_handles_rows(pid, offset_u32, limit)?;
    let mut value = json!({
        "table": "kernelHandles",
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": rows,
    });
    if include_pid {
        value["pid"] = json!(pid);
    }
    Ok(value)
}

pub fn kernel_table(
    table: &str,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let table = parse_kernel_table(table)?;
    if table == KernelTable::SystemHandles {
        return system_handles_response(0, offset, limit, false);
    }
    let rows = actions::kernel_table_rows(table).map_err(ToolError::from)?;
    let mut value = rows_page(&rows, offset, limit);
    value["table"] = json!(table.table_key());
    Ok(value)
}

pub fn kernel_system_handles(
    pid: Option<u32>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    system_handles_response(pid.unwrap_or(0), offset, limit, true)
}

fn parse_kernel_action(action: &str) -> Result<KernelAction, ToolError> {
    let normalized = action.trim().to_ascii_lowercase().replace('-', "_");
    Ok(match normalized.as_str() {
        "view_type_methods" => KernelAction::ViewTypeMethods,
        "view_process_page_table" => KernelAction::ViewProcessPageTable,
        "suspend_system_thread" => KernelAction::SuspendSystemThread,
        "resume_system_thread" => KernelAction::ResumeSystemThread,
        "view_system_thread_info" => KernelAction::ViewSystemThreadInfo,
        "view_system_thread_stack" => KernelAction::ViewSystemThreadStack,
        "view_driver_devices" => KernelAction::ViewDriverDevices,
        "view_driver_io_dispatch" => KernelAction::ViewDriverIoDispatch,
        "set_process_protection" => KernelAction::SetProcessProtection,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown kernel action: {other}; expected view_type_methods/view_process_page_table/suspend_system_thread/resume_system_thread/view_system_thread_info/view_system_thread_stack/view_driver_devices/view_driver_io_dispatch/set_process_protection"
            )));
        }
    })
}

pub fn kernel_action(action: &str, target: &str) -> Result<Value, ToolError> {
    let action = parse_kernel_action(action)?;
    let target_text = validate_name(target, "target")?;
    let target = crate::application::kernel::parse_kernel_action_target(action, &target_text)
        .map_err(ToolError::from_validation)?;
    crate::windows::kernel::driver_control::with_driver(|driver| driver.kernel_action(action, &target))?;
    Ok(json!({ "action": action.label(), "target": target_text, "ok": true }))
}

pub fn kernel_driver_devices(driver: &str) -> Result<Value, ToolError> {
    let driver = validate_name(driver, "driver")?;
    let rows = crate::windows::kernel::driver_control::with_driver(|control| control.get_driver_devices(&driver))?;
    Ok(json!({ "driver": driver, "total": rows.len(), "rows": rows }))
}

pub fn kernel_driver_dispatch(
    driver: &str,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let driver = validate_name(driver, "driver")?;
    let rows = crate::windows::kernel::driver_control::with_driver(|control| control.get_driver_io_dispatch(&driver))?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn kernel_driver_dispatch_action(
    driver: &str,
    function_code: &str,
    enabled: bool,
) -> Result<Value, ToolError> {
    let driver = validate_name(driver, "driver")?;
    let function_code = validate_name(function_code, "function_code")?;
    crate::windows::kernel::driver_control::with_driver(|ctx| {
        ctx.set_driver_dispatch_enabled(&driver, &function_code, enabled)
    })?;
    Ok(json!({
        "driver": driver,
        "function_code": function_code,
        "enabled": enabled,
    }))
}

pub fn kernel_thread_ethread(pid: u32, tid: u32) -> Result<Value, ToolError> {
    if pid == 0 || tid == 0 {
        return Err(ToolError::invalid("pid and tid must be positive"));
    }
    let rows = crate::windows::kernel::driver_control::with_driver(|driver| driver.get_thread_ethread(pid, tid))?;
    Ok(json!({ "pid": pid, "tid": tid, "total": rows.len(), "rows": rows }))
}

pub fn kernel_memory_read(
    pid: u32,
    address: &str,
    size: u64,
    physical: bool,
) -> Result<Value, ToolError> {
    let address = crate::application::mcp::util::parse_address(address, "address")?;
    let size = size as usize;
    if size == 0 || size > 1024 * 1024 {
        return Err(ToolError::invalid("size must be between 1 and 1048576"));
    }
    let bytes = if physical {
        crate::windows::kernel::driver_control::with_driver(|driver| driver.read_physical_memory(address, size))?
    } else {
        crate::windows::kernel::driver_control::with_driver(|driver| driver.read_memory(pid, address, size))?
    };
    Ok(json!({
        "pid": pid,
        "address": format!("0x{address:X}"),
        "size": bytes.len(),
        "base64": encode_base64(&bytes),
        "hex": encode_hex(&bytes),
    }))
}

pub fn kernel_memory_write(
    pid: u32,
    address: &str,
    data_base64: Option<&str>,
    data_hex: Option<&str>,
    physical: bool,
) -> Result<Value, ToolError> {
    let address = crate::application::mcp::util::parse_address(address, "address")?;
    const MAX_KERNEL_WRITE: usize = 1024 * 1024;
    let payload = match (data_base64, data_hex) {
        (Some(text), None) => decode_base64_limited(text, MAX_KERNEL_WRITE)?,
        (None, Some(text)) => decode_hex_limited(text, MAX_KERNEL_WRITE)?,
        (Some(_), Some(_)) => {
            return Err(ToolError::invalid(
                "provide either data_base64 or data_hex, not both",
            ));
        }
        (None, None) => return Err(ToolError::invalid("data_base64 or data_hex is required")),
    };
    if payload.is_empty() {
        return Err(ToolError::invalid(
            "payload size must be between 1 and 1048576",
        ));
    }
    if physical {
        crate::windows::kernel::driver_control::with_driver(|driver| driver.write_physical_memory(address, &payload))?;
    } else {
        crate::windows::kernel::driver_control::with_driver(|driver| driver.write_memory(pid, address, &payload))?;
    }
    Ok(json!({
        "pid": pid,
        "address": format!("0x{address:X}"),
        "written": payload.len(),
    }))
}

pub fn kernel_ndis_properties(fields: &crate::application::kernel::commands::NdisPropertiesFields) -> Result<Value, ToolError> {
    let rows = actions::ndis_properties(fields)?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(key, value)| json!({"name": key, "value": value}))
        .collect();
    Ok(json!({ "items": items }))
}

pub fn ioctl(
    device: &str,
    code: &str,
    input_base64: Option<&str>,
    input_hex: Option<&str>,
    output_len: u64,
) -> Result<Value, ToolError> {
    let device = validate_path(device, "device")?;
    let code = crate::application::mcp::util::parse_u32(code, "code")?;
    const MAX_IOCTL_INPUT: usize = 1024 * 1024;
    let input = match (input_base64, input_hex) {
        (Some(text), None) => decode_base64_limited(text, MAX_IOCTL_INPUT)?,
        (None, Some(text)) => decode_hex_limited(text, MAX_IOCTL_INPUT)?,
        (None, None) => Vec::new(),
        (Some(_), Some(_)) => {
            return Err(ToolError::invalid(
                "provide either input_base64 or input_hex, not both",
            ));
        }
    };
    let output_len = output_len.clamp(0, 16 * 1024 * 1024) as usize;
    let output = crate::windows::kernel::device_io::send_ioctl(&device, code, &input, output_len)?;
    Ok(json!({
        "device": device,
        "code": format!("0x{code:X}"),
        "bytes_returned": output.bytes_returned,
        "size": output.output.len(),
        "base64": encode_base64(&output.output),
        "hex": encode_hex(&output.output),
    }))
}

pub fn driver_action(
    action: &str,
    params: &serde_json::Map<String, Value>,
) -> Result<Value, ToolError> {
    use crate::windows::kernel::drivers as api;
    let text = |key: &str| -> Result<String, ToolError> {
        params
            .get(key)
            .and_then(Value::as_str)
            .map(|value| validate_name(value, key))
            .transpose()?
            .ok_or_else(|| ToolError::invalid(format!("{key} is required")))
    };
    match action.trim().to_ascii_lowercase().as_str() {
        "write_registry" => {
            let file_path = text("file_path")?;
            let service = text("service")?;
            Ok(json!({"result": api::write_driver_registry(&file_path, &service)?}))
        }
        "delete_registry" => {
            api::delete_driver_registry(&text("service")?)?;
            Ok(json!({"ok": true}))
        }
        "load" => {
            api::load_driver(&text("service")?)?;
            Ok(json!({"ok": true}))
        }
        "unload" => {
            api::unload_driver(&text("service")?)?;
            Ok(json!({"ok": true}))
        }
        "find_service_for_path" => {
            Ok(json!({"service": api::find_service_for_driver_path(&text("path")?)?}))
        }
        "unload_by_path" => Ok(json!({"result": api::unload_driver_by_path(&text("path")?)?})),
        "delete_by_path" => Ok(json!({"result": api::delete_driver_by_path(&text("path")?)?})),
        "install_wdm" => {
            let result = api::install_wdm_driver(&text("inf_path")?, &text("hardware_id")?)?;
            Ok(json!({"installed": result}))
        }
        "install_external" => {
            let exe = text("exe")?;
            let args = params.get("args").and_then(Value::as_str).unwrap_or("");
            let driver_path = text("driver_path")?;
            api::install_external_driver(&exe, args, &driver_path)?;
            Ok(json!({"ok": true}))
        }
        other => Err(ToolError::invalid(format!(
            "unknown driver action: {other}; expected write_registry/delete_registry/load/unload/find_service_for_path/unload_by_path/delete_by_path/install_wdm/install_external"
        ))),
    }
}

fn parse_notify_action(action: &str) -> Result<NotifyAction, ToolError> {
    let normalized = action.trim().to_ascii_lowercase().replace('-', "_");
    Ok(match normalized.as_str() {
        "remove_callback" => NotifyAction::RemoveCallback,
        "remove_debug_callback" => NotifyAction::RemoveDebugCallback,
        "remove_exception_callback" => NotifyAction::RemoveExceptionCallback,
        "disable_callback" => NotifyAction::DisableCallback,
        "enable_callback" => NotifyAction::EnableCallback,
        "delete_filter" => NotifyAction::DeleteFilter,
        "disable_minifilter" => NotifyAction::DisableMinifilter,
        "enable_minifilter" => NotifyAction::EnableMinifilter,
        "remove_timer" => NotifyAction::RemoveTimer,
        "remove_hotkey" => NotifyAction::RemoveHotkey,
        "disable_wfp_callout" => NotifyAction::DisableWfpCallout,
        "enable_wfp_callout" => NotifyAction::EnableWfpCallout,
        "delete_wfp_callout" => NotifyAction::DeleteWfpCallout,
        "remove_object_callback" => NotifyAction::RemoveObjectCallback,
        "disable_object_callback" => NotifyAction::DisableObjectCallback,
        "enable_object_callback" => NotifyAction::EnableObjectCallback,
        "disable_ndis_filter" => NotifyAction::DisableNdisFilter,
        "enable_ndis_filter" => NotifyAction::EnableNdisFilter,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown notify action: {other}; expected remove_callback/remove_debug_callback/remove_exception_callback/disable_callback/enable_callback/delete_filter/disable_minifilter/enable_minifilter/remove_timer/remove_hotkey/disable_wfp_callout/enable_wfp_callout/delete_wfp_callout/remove_object_callback/disable_object_callback/enable_object_callback/disable_ndis_filter/enable_ndis_filter"
            )));
        }
    })
}

pub fn notify_action(
    action: &str,
    fields: &crate::application::kernel::commands::NotifyActionFields,
) -> Result<Value, ToolError> {
    let action = parse_notify_action(action)?;
    let payload = crate::application::kernel::commands::NotifyActionPayload::from_named(
        action, fields,
    )?;
    actions::apply_notify_action(action, &payload)?;
    Ok(json!({ "action": action.label(), "ok": true }))
}

pub fn remove_gui_hook(
    kind: &str,
    fields: &crate::application::kernel::commands::GuiHookFields,
) -> Result<Value, ToolError> {
    let kind_enum = match kind.trim().to_ascii_lowercase().as_str() {
        "message" => GuiHookKind::Message,
        "event" => GuiHookKind::Event,
        "window_timer" | "timer" => GuiHookKind::WindowTimer,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown GUI hook kind: {other}; expected message/event/window_timer"
            )));
        }
    };
    let spec = crate::application::kernel::commands::GuiHookSpec::from_named(kind_enum, fields);
    actions::apply_remove_gui_hook(&spec)?;
    Ok(json!({ "kind": kind, "ok": true }))
}

struct EtwSession {
    id: u64,
    session: crate::windows::kernel::etw_monitor::EtwMonitorSession,
}

static ETW_SESSION: Mutex<Option<EtwSession>> = Mutex::new(None);
static ETW_NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub fn etw_start(
    categories: [bool; 4],
    rules: &[serde_json::Map<String, Value>],
) -> Result<Value, ToolError> {
    if !categories.iter().any(|enabled| *enabled) {
        return Err(ToolError::invalid("at least one ETW category is required"));
    }
    let rules: Vec<_> = rules
        .iter()
        .map(|rule| crate::windows::kernel::etw_monitor::EtwFilterRule {
            field: rule
                .get("field")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            condition: rule
                .get("condition")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            value: rule
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            action: rule
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            logic: rule
                .get("logic")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
        .collect();
    let session = crate::windows::kernel::etw_monitor::start_monitor_named(
        categories,
        rules,
        true,
        Some("mcp"),
    )?;
    let id = ETW_NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut guard = ETW_SESSION
        .lock()
        .map_err(|_| ToolError::internal("ETW session lock poisoned"))?;
    if let Some(old) = guard.take() {
        old.session.stop();
    }
    *guard = Some(EtwSession { id, session });
    Ok(json!({ "session_id": id, "started": true }))
}

pub fn etw_stop() -> Result<Value, ToolError> {
    let mut guard = ETW_SESSION
        .lock()
        .map_err(|_| ToolError::internal("ETW session lock poisoned"))?;
    let stopped = guard.take().map(|entry| {
        let id = entry.id;
        entry.session.stop();
        id
    });
    drop(guard);
    Ok(json!({ "stopped": stopped.is_some(), "session_id": stopped }))
}

/// 停止并清空由 MCP 持有的 ETW 会话；用于 MCP 服务停止/退出时释放会话与线程。
pub fn etw_shutdown() -> Option<u64> {
    let mut guard = ETW_SESSION.lock().ok()?;
    let entry = guard.take()?;
    let id = entry.id;
    entry.session.stop();
    Some(id)
}

pub fn etw_events(limit: Option<u64>) -> Result<Value, ToolError> {
    let limit = limit.unwrap_or(200).clamp(1, 2000) as usize;
    let guard = ETW_SESSION
        .lock()
        .map_err(|_| ToolError::internal("ETW session lock poisoned"))?;
    let Some(entry) = guard.as_ref() else {
        return Err(ToolError::new("not_found", "ETW monitor is not running"));
    };
    let mut events = Vec::new();
    while events.len() < limit {
        match entry.session.events_rx.try_recv() {
            Ok(event) => {
                events.push(json!({
                    "time": event.time,
                    "full_time": event.full_time,
                    "category": crate::windows::kernel::etw_monitor::category_label(event.category),
                    "event": event.event,
                    "pid": event.pid,
                    "thread_id": event.thread_id,
                    "ppid": event.ppid,
                    "process": event.process,
                    "process_path": event.process_path,
                    "command_line": event.command_line,
                    "target": event.target,
                    "details": event.details,
                    "properties": event
                        .properties
                        .iter()
                        .map(|(key, value)| json!({"name": key, "value": value}))
                        .collect::<Vec<_>>(),
                    "provider": event.provider,
                    "provider_guid": event.provider_guid,
                    "event_id": event.event_id,
                    "opcode": event.opcode,
                    "version": event.version,
                    "stack": event.stack.iter().map(|address| format!("0x{address:X}")).collect::<Vec<_>>(),
                }));
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => break,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
        }
    }
    let status = match entry.session.status_rx.try_recv() {
        Ok(crate::windows::kernel::etw_monitor::EtwMonitorStatus::Started(messages)) => {
            json!({"state": "started", "messages": messages})
        }
        Ok(crate::windows::kernel::etw_monitor::EtwMonitorStatus::Error(message)) => {
            json!({"state": "error", "message": message})
        }
        Ok(crate::windows::kernel::etw_monitor::EtwMonitorStatus::Stopped) => {
            json!({"state": "stopped"})
        }
        Err(_) => json!({"state": "running"}),
    };
    Ok(json!({
        "session_id": entry.id,
        "events": events,
        "dropped": entry.session.dropped_events(),
        "status": status,
    }))
}

pub fn hosts_read(path: Option<&str>) -> Result<Value, ToolError> {
    let path = match path {
        Some(path) if !path.trim().is_empty() => validate_path(path, "path")?,
        _ => crate::windows::kernel::system::hosts_path()
            .display()
            .to_string(),
    };
    let content = std::fs::read_to_string(&path)
        .map_err(|error| ToolError::from_io("read hosts file", error))?;
    Ok(json!({ "path": path, "content": content }))
}

pub fn hosts_write(
    path: Option<&str>,
    content: &str,
    backup_name: Option<&str>,
) -> Result<Value, ToolError> {
    let system_hosts = crate::windows::kernel::system::hosts_path();
    let path = match path {
        Some(path) if !path.trim().is_empty() => {
            let path = validate_path(path, "path")?;
            let is_system_hosts = match (
                std::path::Path::new(&path).canonicalize(),
                system_hosts.canonicalize(),
            ) {
                (Ok(target), Ok(expected)) => target == expected,
                _ => {
                    path.to_ascii_lowercase() == system_hosts.to_string_lossy().to_ascii_lowercase()
                }
            };
            if !is_system_hosts {
                return Err(ToolError::invalid(
                    "hosts_write may only modify the system hosts file",
                ));
            }
            path
        }
        _ => system_hosts.display().to_string(),
    };
    let target = std::path::Path::new(&path);
    let mut backup_path: Option<String> = None;
    if let Some(name) = backup_name.map(str::trim).filter(|name| !name.is_empty()) {
        let invalid = name.contains(['/', '\\'])
            || std::path::Path::new(name).components().count() != 1
            || name == "."
            || name == "..";
        if invalid {
            return Err(ToolError::invalid(
                "backup_name must be a plain file name without path separators",
            ));
        }
        let parent = target.parent().unwrap_or_else(|| std::path::Path::new("."));
        let backup = parent.join(name);
        let previous = std::fs::read(target).unwrap_or_default();
        crate::services::atomic_file::atomic_write(&backup, &previous)
            .map_err(|error| ToolError::from_io("backup hosts file", error))?;
        backup_path = Some(backup.display().to_string());
    }
    crate::services::atomic_file::atomic_write(target, content.as_bytes())
        .map_err(|error| ToolError::from_io("write hosts file", error))?;
    Ok(json!({
        "path": path,
        "written": content.len(),
        "backup_name": backup_name,
        "backup_path": backup_path,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_table_parser_covers_user_mode_wfp_filters_and_spi() {
        assert_eq!(
            parse_kernel_table("wfp_filters").unwrap(),
            KernelTable::WfpFilters
        );
        assert_eq!(parse_kernel_table("spi").unwrap(), KernelTable::Spi);
        assert_eq!(
            parse_kernel_table("minifilter_operations").unwrap(),
            KernelTable::MinifilterOperations
        );
        assert_eq!(
            parse_kernel_table("system_handles").unwrap(),
            KernelTable::SystemHandles
        );
        for unsupported in [
            "monitor_etw",
            "monitor_callback",
            "monitor_intercept",
            "address_translation",
        ] {
            assert!(
                parse_kernel_table(unsupported).is_err(),
                "{unsupported} must be rejected instead of routed to the kernel table handler"
            );
        }
    }

    #[test]
    fn unloaded_source_parser_rejects_out_of_range_indexes() {
        assert_eq!(
            parse_unloaded_source(Some("2")).unwrap(),
            UnloadedDriverSource::KernelHashBucketList
        );
        assert_eq!(
            parse_unloaded_source(Some("3")).unwrap(),
            UnloadedDriverSource::PeProcessHashBucketList
        );
        assert!(parse_unloaded_source(Some("4")).is_err());
        assert!(parse_unloaded_source(Some("9")).is_err());
    }

    #[test]
    fn kernel_action_parser_covers_all_supported_actions() {
        for (name, expected) in [
            ("view_type_methods", KernelAction::ViewTypeMethods),
            ("view_process_page_table", KernelAction::ViewProcessPageTable),
            ("suspend_system_thread", KernelAction::SuspendSystemThread),
            ("resume_system_thread", KernelAction::ResumeSystemThread),
            ("view_system_thread_info", KernelAction::ViewSystemThreadInfo),
            ("view_system_thread_stack", KernelAction::ViewSystemThreadStack),
            ("view_driver_devices", KernelAction::ViewDriverDevices),
            ("view_driver_io_dispatch", KernelAction::ViewDriverIoDispatch),
            ("set_process_protection", KernelAction::SetProcessProtection),
        ] {
            assert_eq!(parse_kernel_action(name).unwrap(), expected);
        }
        assert!(parse_kernel_action("legacy_unknown").is_err());
    }

    #[test]
    fn notify_action_parser_covers_ndis_filter_actions() {
        assert_eq!(
            parse_notify_action("disable_ndis_filter").unwrap(),
            NotifyAction::DisableNdisFilter
        );
        assert_eq!(
            parse_notify_action("enable-ndis-filter").unwrap(),
            NotifyAction::EnableNdisFilter
        );
    }
}
