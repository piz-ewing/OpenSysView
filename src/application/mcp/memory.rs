//! 内存统计、读取、写入、保护与搜索的 headless 适配。

use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{
    decode_base64_limited, decode_hex_limited, encode_base64, encode_hex, parse_address, parse_u32,
    validate_name, validate_pid,
};
use crate::services::background::CancelToken;

pub const MAX_MEMORY_READ: usize = 1024 * 1024;
pub const MAX_MEMORY_WRITE: usize = 1024 * 1024;

pub fn memory_stats() -> Result<Value, ToolError> {
    let rows = crate::windows::memory::memory::memory_stats()?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|mut row| {
            if row.len() >= 2 {
                let value = row.remove(1);
                json!({"name": row.remove(0), "value": value})
            } else {
                json!({"value": row.join(" ")})
            }
        })
        .collect();
    Ok(json!({ "items": items }))
}

pub fn memory_layout() -> Result<Value, ToolError> {
    let tree = crate::windows::memory::memory::memory_layout_tree();
    serde_json::to_value(tree).map_err(|error| ToolError::internal(error.to_string()))
}

pub fn memory_read(pid: u32, address: &str, size: u64) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let address = parse_address(address, "address")?;
    let size = size as usize;
    if size == 0 || size > MAX_MEMORY_READ {
        return Err(ToolError::invalid(format!(
            "size must be between 1 and {MAX_MEMORY_READ} bytes"
        )));
    }
    let bytes = crate::windows::kernel::sys_ops::read_process_memory(pid, address, size)?;
    Ok(json!({
        "pid": pid,
        "address": format!("0x{address:X}"),
        "size": bytes.len(),
        "base64": encode_base64(&bytes),
        "hex": encode_hex(&bytes),
    }))
}

pub fn memory_write(
    pid: u32,
    address: &str,
    data_base64: Option<&str>,
    data_hex: Option<&str>,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let address = parse_address(address, "address")?;
    let payload = match (data_base64, data_hex) {
        (Some(text), None) => decode_base64_limited(text, MAX_MEMORY_WRITE)?,
        (None, Some(text)) => decode_hex_limited(text, MAX_MEMORY_WRITE)?,
        (Some(_), Some(_)) => {
            return Err(ToolError::invalid(
                "provide either data_base64 or data_hex, not both",
            ));
        }
        (None, None) => return Err(ToolError::invalid("data_base64 or data_hex is required")),
    };
    if payload.is_empty() {
        return Err(ToolError::invalid(format!(
            "payload size must be between 1 and {MAX_MEMORY_WRITE} bytes"
        )));
    }
    use crate::windows::memory::memory_backend::{MemoryBackend, SystemMemoryBackend};
    let backend = SystemMemoryBackend::new(pid);
    let written = backend.write(address, &payload)?;
    Ok(json!({
        "pid": pid,
        "address": format!("0x{address:X}"),
        "requested": payload.len(),
        "written": written,
    }))
}

pub fn memory_protect(
    pid: u32,
    address: &str,
    size: u64,
    new_protect: &str,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let address = parse_address(address, "address")?;
    if size == 0 {
        return Err(ToolError::invalid("size must be positive"));
    }
    let new_protect = parse_u32(new_protect, "new_protect")?;
    crate::windows::process::process_details::set_memory_protection(
        pid,
        address,
        size,
        new_protect,
    )?;
    Ok(json!({
        "pid": pid,
        "address": format!("0x{address:X}"),
        "size": size,
        "new_protect": format!("0x{new_protect:X}"),
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn memory_search(
    query: &str,
    search_type: usize,
    wildcard: bool,
    match_case: bool,
    threads: usize,
    max_results: usize,
    range_start: Option<&str>,
    range_end: Option<&str>,
    pids: Option<&[u32]>,
    all_processes: bool,
    kernel_start: Option<&str>,
    kernel_end: Option<&str>,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    let query = validate_name(query, "query")?;
    if search_type > 2 {
        return Err(ToolError::invalid(
            "search_type must be 0 (UTF-8), 1 (hex), or 2 (UTF-16LE)",
        ));
    }
    let limit_range = match (range_start, range_end) {
        (Some(start), Some(end)) => Some((
            parse_address(start, "range_start")?,
            parse_address(end, "range_end")?,
        )),
        (None, None) => None,
        _ => {
            return Err(ToolError::invalid(
                "range_start and range_end must be provided together",
            ));
        }
    };
    let target = if let (Some(start), Some(end)) = (kernel_start, kernel_end) {
        crate::windows::memory::memory_search::MemorySearchTarget::KernelRange {
            start: start.trim().to_owned(),
            end: end.trim().to_owned(),
        }
    } else {
        let pid_list = pids
            .map(|list| {
                list.iter()
                    .map(|pid| pid.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        crate::windows::memory::memory_search::MemorySearchTarget::Processes {
            all_processes: all_processes || pid_list.is_empty(),
            pid_list,
        }
    };
    let request = crate::windows::memory::memory_search::MemorySearchRequest {
        query,
        search_type,
        wildcard,
        match_case,
        threads: threads.clamp(1, 64),
        max_results: max_results.clamp(1, 100_000),
        limit_range,
        target,
    };
    let outcome =
        crate::windows::memory::memory_search::search_memory_cancellable_outcome(request, cancel)?;
    let total = outcome.rows.len();
    Ok(json!({
        "total": total,
        "truncated": outcome.truncated,
        "cancelled": outcome.cancelled,
        "rows": outcome.rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_read_uses_shared_sys_ops_path() {
        let marker: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
        let address = format!("0x{:X}", marker.as_ptr() as usize);
        let value = memory_read(std::process::id(), &address, marker.len() as u64)
            .expect("current process memory read");
        assert_eq!(value["size"].as_u64(), Some(marker.len() as u64));
        assert_eq!(value["hex"].as_str(), Some("deadbeef"));
        assert_eq!(value["base64"].as_str(), Some("3q2+7w=="));
    }
}
