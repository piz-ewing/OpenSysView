//! 服务、计划任务、启动项、劫持项、Defender 与更新暂停的 headless 适配。

use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{rows_page, validate_name, validate_path};

pub fn services_list(
    search: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let list = crate::windows::security::services::service_rows()?;
    let search = search.unwrap_or("").trim().to_ascii_lowercase();
    let rows: Vec<Vec<String>> = if search.is_empty() {
        list.rows
    } else {
        list.rows
            .into_iter()
            .filter(|row| {
                row.iter()
                    .any(|value| value.to_ascii_lowercase().contains(&search))
            })
            .collect()
    };
    let mut value = rows_page(&rows, offset, limit);
    value["columns"] = json!([
        "name",
        "display_name",
        "kind",
        "state",
        "start_type",
        "pid",
        "path",
        "module",
        "company",
        "version",
        "description"
    ]);
    Ok(value)
}

pub fn service_action(
    action: &str,
    name: &str,
    start_type: Option<u32>,
) -> Result<Value, ToolError> {
    let name = validate_name(name, "name")?;
    match action.trim().to_ascii_lowercase().as_str() {
        "start" => crate::windows::security::services::start_service(&name)?,
        "stop" => crate::windows::security::services::stop_service(&name)?,
        "restart" => crate::windows::security::services::restart_service(&name)?,
        "set_start_type" => {
            let start_type =
                start_type.ok_or_else(|| ToolError::invalid("start_type is required"))?;
            crate::windows::security::services::set_service_start_type(&name, start_type)?;
        }
        "delete" => crate::windows::security::services::delete_service(&name)?,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown service action: {other}; expected start/stop/restart/set_start_type/delete"
            )));
        }
    }
    Ok(json!({ "name": name, "action": action, "ok": true }))
}

pub fn tasks_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let list = crate::windows::security::tasks::task_list()?;
    Ok(rows_page(&list.rows, offset, limit))
}

pub fn task_action(action: &str, path: &str, enabled: Option<bool>) -> Result<Value, ToolError> {
    let path = validate_name(path, "path")?;
    match action.trim().to_ascii_lowercase().as_str() {
        "run" => crate::windows::security::tasks::run_task(&path)?,
        "stop" => crate::windows::security::tasks::stop_task(&path)?,
        "restart" => crate::windows::security::tasks::restart_task(&path)?,
        "set_enabled" => {
            let enabled =
                enabled.ok_or_else(|| ToolError::invalid("enabled is required for set_enabled"))?;
            crate::windows::security::tasks::set_task_enabled(&path, enabled)?;
        }
        "delete" => crate::windows::security::tasks::delete_task(&path)?,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown task action: {other}; expected run/stop/restart/set_enabled/delete"
            )));
        }
    }
    Ok(json!({ "path": path, "action": action, "ok": true }))
}

pub fn startup_tree() -> Result<Value, ToolError> {
    let tree = crate::windows::security::startup::startup_tree()?;
    serde_json::to_value(tree).map_err(|error| ToolError::internal(error.to_string()))
}

pub fn startup_delete(id: &str) -> Result<Value, ToolError> {
    let id = validate_name(id, "id")?;
    let name = crate::windows::security::startup::delete_startup_item(&id)?;
    Ok(json!({ "id": id, "name": name, "deleted": true }))
}

pub fn startup_locate(id: &str) -> Result<Value, ToolError> {
    let id = validate_name(id, "id")?;
    let registry = crate::windows::security::startup::hijack_registry_path(&id).or_else(|| {
        crate::windows::security::startup::startup_registry_target(&id).map(|(path, _)| path)
    });
    let file = crate::windows::security::startup::startup_file_path(&id);
    Ok(json!({
        "id": id,
        "registry_path": registry,
        "file_path": file,
    }))
}

pub fn hijack_tree() -> Result<Value, ToolError> {
    let tree = crate::windows::security::startup::hijack_tree()?;
    serde_json::to_value(tree).map_err(|error| ToolError::internal(error.to_string()))
}

pub fn hijack_delete(id: &str) -> Result<Value, ToolError> {
    let id = validate_name(id, "id")?;
    let name = crate::windows::security::startup::delete_hijack_item(&id)?;
    Ok(json!({ "id": id, "name": name, "deleted": true }))
}

pub fn antivirus_products(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::security::security::antivirus_products()?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn defender_exclusions(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::security::security::defender_exclusions()?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn defender_exclusion_add(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    crate::windows::security::security::add_defender_exclusion(&path)?;
    Ok(json!({ "path": path, "added": true }))
}

pub fn defender_exclusion_remove(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    crate::windows::security::security::remove_defender_exclusion(&path)?;
    Ok(json!({ "path": path, "removed": true }))
}

pub fn defender_action(action: &str, enabled: Option<bool>) -> Result<Value, ToolError> {
    let action = match action.trim().to_ascii_lowercase().as_str() {
        "realtime" => {
            crate::windows::security::security::DefenderAction::Realtime(enabled.unwrap_or(true))
        }
        "temp_disable" => crate::windows::security::security::DefenderAction::TempDisable,
        "temp_enable" => crate::windows::security::security::DefenderAction::TempEnable,
        "permanent_disable" => crate::windows::security::security::DefenderAction::PermanentDisable,
        "restore" => crate::windows::security::security::DefenderAction::Restore,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown Defender action: {other}; expected realtime/temp_disable/temp_enable/permanent_disable/restore"
            )));
        }
    };
    action.run()?;
    Ok(json!({ "action": action.label(), "ok": true }))
}

pub fn defender_status() -> Result<Value, ToolError> {
    let summary = crate::windows::security::security::defender_policy_backup_summary();
    Ok(json!({
        "policy_backup_exists": crate::windows::security::security::defender_policy_backup_exists(),
        "policy_backup": summary.map(|(count, timestamp)| json!({"values": count, "timestamp": timestamp})),
    }))
}

pub fn update_pause_rows(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::security::security::update_pause_rows()?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn update_pause_set(enabled: bool, start: &str, end: &str) -> Result<Value, ToolError> {
    crate::windows::security::security::set_update_pause(enabled, start.trim(), end.trim())?;
    Ok(json!({ "enabled": enabled, "start": start, "end": end }))
}

pub fn hyperv_status() -> Result<Value, ToolError> {
    let data = crate::windows::security::security::hyperv_status()?;
    let info =
        serde_json::to_value(data.info).map_err(|error| ToolError::internal(error.to_string()))?;
    let hyper =
        serde_json::to_value(data.hyper).map_err(|error| ToolError::internal(error.to_string()))?;
    let security = serde_json::to_value(data.security)
        .map_err(|error| ToolError::internal(error.to_string()))?;
    Ok(json!({
        "summary": data.summary,
        "info": info,
        "hyper": hyper,
        "security": security,
        "processes": data.processes,
    }))
}
