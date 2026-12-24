//! 窗口、桌面、Atom 与 Shell 操作的 headless 适配。

use std::time::Duration;

use serde_json::{Value, json};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FLASHW_ALL, FLASHW_TIMERNOFG, FLASHW_TRAY, FLASHWINFO, FlashWindowEx, IsWindow,
};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::validate_path;
use crate::application::mcp::util::{
    page_bounds, parse_address, rows_page, validate_name, validate_pid,
};

fn parse_hwnd(text: &str) -> Result<u64, ToolError> {
    let value = parse_address(text, "hwnd")?;
    if value == 0 {
        return Err(ToolError::invalid("hwnd must not be 0"));
    }
    Ok(value)
}

pub fn window_list(
    pid: Option<u32>,
    search: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let rows = crate::windows::system::gui::windows();
    let search = search.unwrap_or("").trim().to_ascii_lowercase();
    let filtered: Vec<Vec<String>> = rows
        .into_iter()
        .filter(|row| {
            if let Some(pid) = pid
                && row.get(6).and_then(|value| value.parse::<u32>().ok()) != Some(pid)
            {
                return false;
            }
            if !search.is_empty()
                && !row
                    .iter()
                    .any(|value| value.to_ascii_lowercase().contains(&search))
            {
                return false;
            }
            true
        })
        .collect();
    let total = filtered.len();
    let (offset, limit) = page_bounds(offset, limit);
    let page: Vec<&Vec<String>> = filtered.iter().skip(offset).take(limit).collect();
    Ok(json!({
        "columns": ["hwnd", "title", "class", "visible", "wndproc", "parent", "pid", "tid", "path"],
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": page,
    }))
}

pub fn window_info(hwnd: &str) -> Result<Value, ToolError> {
    let hwnd = parse_hwnd(hwnd)?;
    let info = crate::windows::system::gui::window_info(hwnd)
        .ok_or_else(|| ToolError::not_found(format!("window not found: 0x{hwnd:X}")))?;
    let state = crate::windows::system::gui::window_state(hwnd)
        .ok_or_else(|| ToolError::not_found(format!("window not found: 0x{hwnd:X}")))?;
    Ok(json!({
        "hwnd": format!("0x{:08X}", info.hwnd),
        "pid": info.pid,
        "tid": state.tid,
        "parent": if state.parent == 0 { Value::Null } else { Value::String(format!("0x{:08X}", state.parent)) },
        "title": info.title,
        "class": info.class,
        "wndproc": format!("0x{:X}", info.wndproc),
        "path": info.path,
        "style": format!("0x{:08X}", info.style),
        "exstyle": format!("0x{:08X}", info.exstyle),
        "visible": state.visible,
        "minimized": state.minimized,
        "foreground": state.foreground,
    }))
}

pub fn window_process_id(hwnd: &str) -> Result<Value, ToolError> {
    let hwnd = parse_hwnd(hwnd)?;
    let pid = crate::windows::system::gui::window_process_id(hwnd)
        .ok_or_else(|| ToolError::not_found(format!("window not found: 0x{hwnd:X}")))?;
    Ok(json!({ "hwnd": format!("0x{hwnd:X}"), "pid": pid }))
}

fn wait_for_foreground(hwnd: u64) -> bool {
    for _ in 0..12 {
        if crate::windows::system::gui::is_foreground(hwnd) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    crate::windows::system::gui::is_foreground(hwnd)
}

#[allow(clippy::too_many_arguments)]
pub fn window_op(
    hwnd: &str,
    action: &str,
    visible: Option<bool>,
    topmost: Option<bool>,
    saved_x: Option<i32>,
    saved_y: Option<i32>,
    title: Option<&str>,
    style: Option<&str>,
    exstyle: Option<&str>,
) -> Result<Value, ToolError> {
    use crate::windows::system::window as api;
    let hwnd = parse_hwnd(hwnd)?;
    match action.trim().to_ascii_lowercase().as_str() {
        "show" => api::show_window(hwnd, visible.unwrap_or(true))?,
        "close" => api::close_window(hwnd)?,
        "activate" => {
            api::activate_window(hwnd)?;
            let activated = wait_for_foreground(hwnd);
            return Ok(json!({
                "hwnd": format!("0x{hwnd:X}"),
                "action": "activate",
                "ok": activated,
                "activated": activated,
                "foreground": activated,
                "note": if activated {
                    Value::Null
                } else {
                    Value::String("SetForegroundWindow did not make the window foreground (Windows foreground lock)".into())
                },
            }));
        }
        "freeze" => api::freeze_window(hwnd)?,
        "minimize" => api::minimize_window(hwnd)?,
        "maximize" => api::maximize_window(hwnd)?,
        "restore" => api::restore_window(hwnd)?,
        "set_topmost" => api::set_topmost(hwnd, topmost.unwrap_or(true))?,
        "move_offscreen" => {
            let position = api::move_window_offscreen(hwnd)?;
            return Ok(json!({
                "hwnd": format!("0x{hwnd:X}"),
                "action": "move_offscreen",
                "saved": [position.0, position.1],
            }));
        }
        "move_onscreen" => {
            let saved = saved_x.zip(saved_y);
            api::move_window_onscreen(hwnd, saved)?
        }
        "apply" => {
            let style_value = match style {
                Some(text) if !text.trim().is_empty() => Some(parse_address(text, "style")? as u32),
                _ => None,
            };
            let exstyle_value = match exstyle {
                Some(text) if !text.trim().is_empty() => {
                    Some(parse_address(text, "exstyle")? as u32)
                }
                _ => None,
            };
            if title.is_none() && style_value.is_none() && exstyle_value.is_none() {
                return Err(ToolError::invalid(
                    "apply requires at least one of title, style, exstyle",
                ));
            }
            if let Some(title) = title {
                api::set_window_text(hwnd, title)?;
            }
            if let Some(style) = style_value {
                api::set_window_style(hwnd, style)?;
            }
            if let Some(exstyle) = exstyle_value {
                api::set_window_exstyle(hwnd, exstyle)?;
            }
            if style_value.is_some() && exstyle_value.is_none() {
                api::refresh_window_frame(hwnd)?;
            }
        }
        other => {
            return Err(ToolError::invalid(format!(
                "unknown window action: {other}; expected show/close/activate/freeze/minimize/maximize/restore/set_topmost/move_offscreen/move_onscreen/apply"
            )));
        }
    }
    Ok(json!({
        "hwnd": format!("0x{hwnd:X}"),
        "action": action,
        "ok": true,
    }))
}

pub fn window_flash(hwnd: &str, mode: &str, count: Option<u32>) -> Result<Value, ToolError> {
    let hwnd = parse_hwnd(hwnd)?;
    if unsafe { IsWindow(hwnd as HWND) } == 0 {
        return Err(ToolError::not_found(format!(
            "window not found: 0x{hwnd:X}"
        )));
    }
    match mode.trim().to_ascii_lowercase().as_str() {
        "border" => {
            let cycles = count.unwrap_or(3).clamp(1, 20);
            let mut flash =
                crate::windows::system::locator::WindowFlash::start_with_cycles(hwnd, cycles)
                    .map_err(|error| {
                        if error.kind() == std::io::ErrorKind::InvalidInput {
                            ToolError::not_found(error.to_string())
                        } else {
                            ToolError::from_io("window flash", error)
                        }
                    })?;
            while !flash.poll() {
                std::thread::sleep(Duration::from_millis(40));
            }
            Ok(json!({
                "hwnd": format!("0x{hwnd:X}"),
                "mode": "border",
                "cycles": cycles,
                "flashed": true,
            }))
        }
        "taskbar" => {
            let cycles = count.unwrap_or(3).clamp(1, 20);
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd: hwnd as HWND,
                dwFlags: FLASHW_ALL | FLASHW_TRAY | FLASHW_TIMERNOFG,
                uCount: cycles,
                dwTimeout: 0,
            };
            let ok = unsafe { FlashWindowEx(&info) };
            if ok == 0 {
                return Err(ToolError::from_io(
                    "FlashWindowEx",
                    std::io::Error::last_os_error(),
                ));
            }
            Ok(json!({
                "hwnd": format!("0x{hwnd:X}"),
                "mode": "taskbar",
                "cycles": cycles,
                "flashed": true,
            }))
        }
        other => Err(ToolError::invalid(format!(
            "unknown flash mode: {other}; expected border/taskbar"
        ))),
    }
}

pub fn atom_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::system::gui::atoms();
    Ok(rows_page(&rows, offset, limit))
}

pub fn atom_add(name: &str) -> Result<Value, ToolError> {
    let name = validate_name(name, "name")?;
    let atom = crate::windows::system::gui::add_atom(&name)?;
    Ok(json!({ "atom": format!("0x{atom:x}"), "value": atom, "name": name }))
}

pub fn atom_delete(atom: u16) -> Result<Value, ToolError> {
    crate::windows::system::gui::delete_atom(atom)?;
    Ok(json!({ "atom": format!("0x{atom:x}"), "deleted": true }))
}

pub fn clipboard_set_text(text: &str) -> Result<Value, ToolError> {
    let count = crate::windows::system::desktop::set_clipboard_text(text)?;
    Ok(json!({ "written": count }))
}

pub fn env_get(name: &str) -> Result<Value, ToolError> {
    let name = validate_name(name, "name")?;
    let value = crate::windows::system::desktop::read_environment_variable(&name);
    Ok(json!({ "name": name, "value": value, "exists": value.is_some() }))
}

pub fn env_set(name: &str, value: Option<&str>) -> Result<Value, ToolError> {
    let name = validate_name(name, "name")?;
    crate::windows::system::desktop::set_environment_variable(&name, value)?;
    Ok(json!({ "name": name, "deleted": value.is_none() }))
}

pub fn flush_dns() -> Result<Value, ToolError> {
    crate::windows::system::desktop::flush_dns()?;
    Ok(json!({ "flushed": true }))
}

pub fn open_target(target: &str, value: Option<&str>) -> Result<Value, ToolError> {
    use crate::windows::system::desktop as api;
    let target = target.trim().to_ascii_lowercase();
    let value = value.unwrap_or("").trim();
    match target.as_str() {
        "url" => api::open_url(required(value, "value")?)?,
        "folder" => api::open_folder(required(value, "value")?)?,
        "file" => api::open_file(required(value, "value")?)?,
        "explorer" => api::show_in_explorer(required(value, "value")?)?,
        "properties" => api::show_file_properties(required(value, "value")?)?,
        "system_console" => api::open_system_console(required(value, "value")?)?,
        "registry_editor" => api::open_registry_editor()?,
        "cmd_prompt" => api::open_cmd_prompt(std::path::Path::new(required(value, "value")?))?,
        "edit_text_file" => api::edit_text_file(required(value, "value")?)?,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown target: {other}; expected url/folder/file/explorer/properties/system_console/registry_editor/cmd_prompt/edit_text_file"
            )));
        }
    }
    Ok(json!({ "target": target, "opened": true }))
}

fn required<'a>(value: &'a str, field: &str) -> Result<&'a str, ToolError> {
    if value.trim().is_empty() {
        Err(ToolError::invalid(format!("{field} is required")))
    } else {
        Ok(value)
    }
}

pub fn run_as_user(pid: u32) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    crate::windows::system::desktop::run_as_user(pid)
        .map_err(|error| ToolError::from_io("run as user", error))?;
    Ok(json!({ "pid": pid, "started": true }))
}

pub fn set_autostart(enabled: bool) -> Result<Value, ToolError> {
    crate::windows::storage::registry::set_autostart(enabled)?;
    Ok(json!({ "enabled": enabled }))
}

pub fn set_context_menu(enabled: bool) -> Result<Value, ToolError> {
    crate::windows::storage::registry::set_context_menu(enabled)?;
    Ok(json!({ "enabled": enabled }))
}

pub fn launch_tool(name: Option<&str>, repo_dir: &str) -> Result<Value, ToolError> {
    let repo_dir = validate_path(repo_dir, "repo_dir")?;
    if let Some(name) = name {
        let name = validate_name(name, "name")?;
        crate::windows::system::desktop::launch_tool(&name, &repo_dir)?;
        Ok(json!({ "name": name, "launched": true }))
    } else {
        Err(ToolError::invalid("name is required"))
    }
}

pub fn open_text_in_notepad(pid: u32, content: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let directory = std::env::temp_dir().join("OpenSysView");
    std::fs::create_dir_all(&directory)
        .map_err(|error| ToolError::from_io("create temp directory", error))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let path = directory.join(format!("mcp_mem_{pid}_{stamp}.txt"));
    crate::services::atomic_file::atomic_write(&path, content.as_bytes())
        .map_err(|error| ToolError::from_io("write temp text", error))?;
    let path_text = path.display().to_string();
    crate::windows::system::desktop::edit_text_file(&path_text)?;
    Ok(json!({ "path": path_text, "opened": true }))
}
