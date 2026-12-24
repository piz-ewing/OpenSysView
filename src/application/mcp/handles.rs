//! 进程句柄操作的 headless 适配。

use std::sync::{Mutex, OnceLock};

use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{
    encoded_byte_fields, parse_address, parse_byte_encoding, validate_pid,
};
use crate::windows::Handle;

const MAX_KEPT_HANDLES: usize = 256;

fn kept_handles() -> &'static Mutex<Vec<Handle>> {
    static HANDLES: OnceLock<Mutex<Vec<Handle>>> = OnceLock::new();
    HANDLES.get_or_init(|| Mutex::new(Vec::new()))
}

fn keep_handle(handle: Handle) -> Result<u64, ToolError> {
    let value = handle.0 as usize as u64;
    let mut handles = kept_handles()
        .lock()
        .map_err(|_| ToolError::internal("handle table poisoned"))?;
    if handles.len() >= MAX_KEPT_HANDLES {
        return Err(ToolError::busy(format!(
            "too many duplicated handles kept alive (max {MAX_KEPT_HANDLES})"
        )));
    }
    handles.push(handle);
    Ok(value)
}

pub fn handle_release(handle: Option<&str>) -> Result<Value, ToolError> {
    let parsed = match handle.map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) => Some(parse_address(text, "handle")?),
        None => None,
    };
    let mut handles = kept_handles()
        .lock()
        .map_err(|_| ToolError::internal("handle table poisoned"))?;
    if let Some(value) = parsed {
        let Some(index) = handles
            .iter()
            .position(|stored| stored.0 as usize as u64 == value)
        else {
            return Err(ToolError::not_found(format!(
                "duplicated handle 0x{value:X} is not held by OpenSysView"
            )));
        };
        handles.remove(index);
        Ok(json!({
            "released": 1,
            "handle": format!("0x{value:X}"),
            "remaining": handles.len(),
        }))
    } else {
        let released = handles.len();
        handles.clear();
        Ok(json!({
            "released": released,
            "remaining": 0,
        }))
    }
}

pub fn release_all_kept_handles() -> usize {
    let Ok(mut handles) = kept_handles().lock() else {
        return 0;
    };
    let count = handles.len();
    handles.clear();
    count
}

pub fn handle_close(pid: u32, handle: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let handle = parse_address(handle, "handle")?;
    crate::windows::process::process_handles::close_handle(pid, handle)?;
    Ok(json!({ "pid": pid, "handle": format!("0x{handle:X}"), "closed": true }))
}

pub fn handle_duplicate(pid: u32, handle: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let handle = parse_address(handle, "handle")?;
    let duplicated = crate::windows::process::process_handles::duplicate_handle(pid, handle)?;
    let value = keep_handle(duplicated)?;
    Ok(json!({
        "pid": pid,
        "source_handle": format!("0x{handle:X}"),
        "handle": format!("0x{value:X}"),
        "handle_value": value,
    }))
}

pub fn handle_set_access(pid: u32, handle: &str, access: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let handle = parse_address(handle, "handle")?;
    let access_value = parse_address(access, "access")?;
    let access_u32 = u32::try_from(access_value)
        .map_err(|_| ToolError::invalid("access exceeds 32-bit range"))?;
    let value =
        crate::windows::process::process_handles::set_handle_access(pid, handle, access_u32)?;
    Ok(json!({
        "pid": pid,
        "handle": format!("0x{value:X}"),
        "handle_value": value,
        "access": format!("0x{access_u32:X}"),
    }))
}

pub fn handle_read_file(
    pid: u32,
    handle: &str,
    max_bytes: Option<u64>,
    encoding: Option<&str>,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let handle = parse_address(handle, "handle")?;
    let encoding = parse_byte_encoding(encoding)?;
    const MAX_DUAL_ENCODED_BYTES: u64 = 512 * 1024;
    let limit = max_bytes
        .unwrap_or(MAX_DUAL_ENCODED_BYTES)
        .clamp(1, MAX_DUAL_ENCODED_BYTES) as usize;
    let (bytes, truncated) = crate::windows::process::process_handles::read_file_handle_prefix(
        pid,
        handle,
        Some(limit),
    )?;
    let mut payload = json!({
        "pid": pid,
        "handle": format!("0x{handle:X}"),
        "size": bytes.len(),
        "truncated": truncated,
    });
    if let Some(object) = payload.as_object_mut() {
        for (key, value) in encoded_byte_fields(&bytes, encoding) {
            object.insert(key.to_owned(), Value::String(value));
        }
    }
    Ok(payload)
}
