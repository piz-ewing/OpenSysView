//! 文件浏览、读写、PE/扫描、签名、占用与解锁的 headless 适配。

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{
    decode_base64_limited, decode_hex_limited, encoded_byte_fields, page_bounds, parse_address,
    parse_byte_encoding, rows_page, scan_table_page, validate_name, validate_path,
};
use crate::services::background::CancelToken;

pub const MAX_FILE_READ: usize = 512 * 1024;
pub const MAX_FILE_WRITE: usize = 4 * 1024 * 1024;

pub fn file_list(path: &str, offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let rows = crate::windows::storage::storage::directory_entries(&path)?;
    let total = rows.len();
    let (offset, limit) = page_bounds(offset, limit);
    let page: Vec<&Vec<String>> = rows.iter().skip(offset).take(limit).collect();
    Ok(json!({
        "path": path,
        "columns": ["name", "size", "kind", "modified"],
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": page,
    }))
}

fn unix_secs(time: std::io::Result<std::time::SystemTime>) -> Option<u64> {
    time.ok()
        .and_then(|value| value.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
}

pub fn file_stat(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let metadata = fs::metadata(&path).map_err(|error| ToolError::from_io("stat file", error))?;
    Ok(json!({
        "path": path,
        "size": metadata.len(),
        "is_file": metadata.is_file(),
        "is_dir": metadata.is_dir(),
        "readonly": metadata.permissions().readonly(),
        "modified": unix_secs(metadata.modified()),
        "created": unix_secs(metadata.created()),
        "accessed": unix_secs(metadata.accessed()),
    }))
}

pub fn file_read(
    path: &str,
    offset: Option<&str>,
    size: Option<u64>,
    encoding: Option<&str>,
) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let encoding = parse_byte_encoding(encoding)?;
    let offset = match offset {
        Some(text) if !text.trim().is_empty() => parse_address(text, "offset")?,
        _ => 0,
    };
    let mut file = fs::File::open(&path).map_err(|error| ToolError::from_io("open file", error))?;
    let file_len = file
        .metadata()
        .map_err(|error| ToolError::from_io("stat file", error))?
        .len();
    let remaining = file_len.saturating_sub(offset);
    let size = match size {
        Some(size) => {
            if size == 0 || size > MAX_FILE_READ as u64 {
                return Err(ToolError::invalid(format!(
                    "size must be between 1 and {MAX_FILE_READ} bytes"
                )));
            }
            size as usize
        }
        // By default read the whole remaining file up to the response-size cap instead of a
        // small fixed chunk, so ordinary files are not silently truncated.
        None => remaining.min(MAX_FILE_READ as u64) as usize,
    };
    if size == 0 {
        let mut payload = json!({
            "path": path,
            "offset": offset,
            "file_size": file_len,
            "size": 0,
            "eof": true,
            "truncated": false,
            "next_offset": Value::Null,
        });
        if let Some(object) = payload.as_object_mut() {
            for (key, value) in encoded_byte_fields(&[], encoding) {
                object.insert(key.to_owned(), Value::String(value));
            }
        }
        return Ok(payload);
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| ToolError::from_io("seek file", error))?;
    let mut buffer = vec![0u8; size];
    let count = file
        .read(&mut buffer)
        .map_err(|error| ToolError::from_io("read file", error))?;
    buffer.truncate(count);
    let next = offset.saturating_add(buffer.len() as u64);
    let truncated = next < file_len;
    let mut payload = json!({
        "path": path,
        "offset": offset,
        "file_size": file_len,
        "size": buffer.len(),
        "eof": !truncated,
        "truncated": truncated,
        "next_offset": if truncated { Value::String(next.to_string()) } else { Value::Null },
    });
    if let Some(object) = payload.as_object_mut() {
        for (key, value) in encoded_byte_fields(&buffer, encoding) {
            object.insert(key.to_owned(), Value::String(value));
        }
    }
    Ok(payload)
}

pub fn file_write(
    path: &str,
    data_base64: Option<&str>,
    data_hex: Option<&str>,
    text: Option<&str>,
    overwrite: bool,
    create: bool,
    append: bool,
) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let payload = match (data_base64, data_hex, text) {
        (Some(text), None, None) => decode_base64_limited(text, MAX_FILE_WRITE)?,
        (None, Some(text), None) => decode_hex_limited(text, MAX_FILE_WRITE)?,
        (None, None, Some(text)) => {
            if text.len() > MAX_FILE_WRITE {
                return Err(ToolError::invalid(format!(
                    "payload exceeds {MAX_FILE_WRITE} bytes"
                )));
            }
            text.as_bytes().to_vec()
        }
        (None, None, None) => {
            return Err(ToolError::invalid(
                "data_base64, data_hex, or text is required",
            ));
        }
        _ => {
            return Err(ToolError::invalid(
                "provide only one of data_base64, data_hex, text",
            ));
        }
    };
    let exists = Path::new(&path).exists();
    if !exists && !create {
        return Err(ToolError::not_found(format!("file does not exist: {path}")));
    }
    if exists && !overwrite && !append {
        return Err(ToolError::invalid(format!(
            "file already exists: {path}; set overwrite=true or append=true"
        )));
    }
    let mut options = OpenOptions::new();
    if append {
        options.create(true).append(true);
    } else if exists && overwrite {
        options.write(true).truncate(true);
    } else {
        options.write(true).create_new(true);
    }
    let mut file = options
        .open(&path)
        .map_err(|error| ToolError::from_io("open file for write", error))?;
    file.write_all(&payload)
        .map_err(|error| ToolError::from_io("write file", error))?;
    file.flush()
        .map_err(|error| ToolError::from_io("flush file", error))?;
    Ok(json!({
        "path": path,
        "written": payload.len(),
        "append": append,
    }))
}

pub fn file_create(path: &str, content: Option<&str>) -> Result<Value, ToolError> {
    file_write(
        path,
        None,
        None,
        Some(content.unwrap_or("")),
        false,
        true,
        false,
    )
}

pub fn file_delete(path: &str, permanent: bool) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    crate::windows::storage::storage::delete_path(&path, permanent)?;
    Ok(json!({ "path": path, "permanent": permanent, "deleted": true }))
}

pub fn file_mkdir(parent: &str, name: &str) -> Result<Value, ToolError> {
    let parent = validate_path(parent, "parent")?;
    let name = validate_name(name, "name")?;
    let created = crate::windows::storage::storage::create_directory(&parent, &name)?;
    Ok(json!({ "path": created, "created": true }))
}

pub fn file_rmdir(path: &str, permanent: bool) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let metadata = fs::metadata(&path).map_err(|error| ToolError::from_io("stat folder", error))?;
    if !metadata.is_dir() {
        return Err(ToolError::invalid(format!("not a directory: {path}")));
    }
    crate::windows::storage::storage::delete_path(&path, permanent)?;
    Ok(json!({ "path": path, "permanent": permanent, "deleted": true }))
}

pub fn file_rename(path: &str, new_name: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let new_name = validate_name(new_name, "new_name")?;
    let result = crate::windows::storage::storage::rename_path(&path, &new_name)?;
    Ok(json!({ "path": result, "renamed": true }))
}

pub fn file_copy(source: &str, destination_dir: &str) -> Result<Value, ToolError> {
    let source = validate_path(source, "source")?;
    let destination_dir = validate_path(destination_dir, "destination_dir")?;
    let result = crate::windows::storage::storage::copy_path(&source, &destination_dir)?;
    Ok(json!({ "path": result, "copied": true }))
}

pub fn file_set_access(path: &str, deny: bool) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    crate::windows::storage::storage::set_file_access(&path, deny)?;
    Ok(json!({ "path": path, "deny": deny }))
}

pub fn file_set_attributes(path: &str, enable: bool) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    crate::windows::storage::storage::set_rhs_attributes(&path, enable)?;
    Ok(json!({ "path": path, "enable": enable }))
}

pub fn pending_operations(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::storage::storage::pending_file_operations()?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn pending_operation_remove(index: usize) -> Result<Value, ToolError> {
    crate::windows::storage::storage::remove_pending_operation(index)?;
    Ok(json!({ "index": index, "removed": true }))
}

pub fn pending_operation_clear() -> Result<Value, ToolError> {
    crate::windows::storage::storage::clear_pending_operations()?;
    Ok(json!({ "cleared": true }))
}

pub fn file_handles(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let rows = crate::windows::storage::storage::file_handles(&path)?;
    Ok(json!({
        "path": path,
        "total": rows.len(),
        "rows": rows,
    }))
}

pub fn file_unlock(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let (closed, failed) = crate::windows::process::process_handles::unlock_file(&path)?;
    Ok(json!({
        "path": path,
        "closed": closed,
        "failed": failed,
    }))
}

fn format_name(format: usize) -> &'static str {
    match format {
        1 => "pe",
        2 => "elf",
        3 => "mach-o",
        _ => "generic",
    }
}

pub fn file_scan(
    target: &str,
    selected_tables: Option<&[String]>,
    offset: Option<u64>,
    limit: Option<u64>,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    let target = validate_path(target, "target")?;
    let generation = 1u64;
    let current = Arc::new(AtomicU64::new(generation));
    let result = crate::domain::scanner::scan_cancellable(&target, generation, &current, &|| {
        cancel.is_cancelled()
    });
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("file scan cancelled"));
    }
    let report = result.map_err(|error| ToolError::new("backend_error", error))?;
    let general: Vec<Value> = report
        .general
        .iter()
        .map(|(key, value)| json!({"name": key, "value": value}))
        .collect();
    let mut available = serde_json::Map::new();
    for (name, table) in &report.tables {
        available.insert(name.clone(), json!(table.rows.len()));
    }
    let mut tables = serde_json::Map::new();
    if let Some(selected) = selected_tables {
        for name in selected {
            if let Some((_, table)) = report.tables.iter().find(|(key, _)| key == name) {
                tables.insert(name.clone(), scan_table_page(table, offset, limit));
            }
        }
    }
    let mut value = json!({
        "target": target,
        "format": format_name(report.format),
        "format_id": report.format,
        "general": general,
        "warning": report.warning,
        "available_tables": available,
        "tables": tables,
    });
    if selected_tables.is_some() {
        value["summary_up"] = report
            .summary_up
            .as_ref()
            .map(|table| scan_table_page(table, offset, limit))
            .unwrap_or(Value::Null);
        value["summary_down"] = report
            .summary_down
            .as_ref()
            .map(|table| scan_table_page(table, offset, limit))
            .unwrap_or(Value::Null);
    }
    Ok(value)
}

pub fn file_scan_strings(
    target: &str,
    offset: Option<u64>,
    limit: Option<u64>,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    let target = validate_path(target, "target")?;
    let generation = 1u64;
    let current = Arc::new(AtomicU64::new(generation));
    let result =
        crate::domain::scanner::collect_strings_cancellable(&target, generation, &current, &|| {
            cancel.is_cancelled()
        });
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("string collection cancelled"));
    }
    let table = result.map_err(|error| ToolError::new("backend_error", error))?;
    Ok(json!({
        "target": target,
        "strings": scan_table_page(&table, offset, limit),
    }))
}

pub fn file_signature_verify(paths: &[String]) -> Result<Value, ToolError> {
    if paths.is_empty() {
        return Err(ToolError::invalid("paths must not be empty"));
    }
    if paths.len() > 128 {
        return Err(ToolError::invalid("too many paths (max 128)"));
    }
    let mut valid_paths = Vec::with_capacity(paths.len());
    for path in paths {
        valid_paths.push(validate_path(path, "path")?);
    }
    let items: Vec<Value> = crate::services::signature::verify_signatures(&valid_paths, None, None)
        .into_iter()
        .map(|item| {
            json!({
                "path": item.path,
                "status": item.result.status.code(),
                "signer": item.result.signer,
                "error": item.result.error,
                "cached": item.cached,
            })
        })
        .collect();
    Ok(json!({ "total": items.len(), "items": items }))
}

fn resource_id(text: &str) -> Result<crate::windows::system::pe_resources::ResourceId, ToolError> {
    use crate::windows::system::pe_resources::ResourceId;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid("resource id/name is empty"));
    }
    if let Some(value) = crate::domain::common::parse_u64_auto(trimmed) {
        return u16::try_from(value)
            .map(ResourceId::Id)
            .map_err(|_| ToolError::invalid(format!("invalid resource id: {text}")));
    }
    Ok(ResourceId::Name(trimmed.to_owned()))
}

pub fn resource_delete(
    path: &str,
    kind: &str,
    name: &str,
    language: u16,
) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let key = crate::windows::system::pe_resources::ResourceKey {
        kind: resource_id(kind)?,
        name: resource_id(name)?,
        language,
    };
    crate::windows::system::pe_resources::delete_resource(&path, &key)?;
    Ok(json!({ "path": path, "deleted": true }))
}

#[allow(clippy::too_many_arguments)]
pub fn modify_pe_icon(
    exe_path: &str,
    ico_path: &str,
    group: &str,
    language: u16,
    icons: &[(u16, u16)],
) -> Result<Value, ToolError> {
    let exe_path = validate_path(exe_path, "path")?;
    let ico_path = validate_path(ico_path, "ico_path")?;
    let group = resource_id(group)?;
    crate::windows::system::pe_resources::replace_icon_group(
        &exe_path, &ico_path, &group, language, icons,
    )?;
    Ok(json!({
        "path": exe_path,
        "ico_path": ico_path,
        "modified": true,
    }))
}

pub fn section_read(
    path: &str,
    offset: &str,
    size: u64,
    encoding: Option<&str>,
) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let encoding = parse_byte_encoding(encoding)?;
    let offset = parse_address(offset, "offset")?;
    let size = size as usize;
    if size == 0 || size > 1024 * 1024 {
        return Err(ToolError::invalid("size must be between 1 and 1048576"));
    }
    let bytes = crate::windows::system::objects::section_read(&path, offset, size)?;
    let mut payload = json!({
        "path": path,
        "offset": format!("0x{offset:X}"),
        "size": bytes.len(),
    });
    if let Some(object) = payload.as_object_mut() {
        for (key, value) in encoded_byte_fields(&bytes, encoding) {
            object.insert(key.to_owned(), Value::String(value));
        }
    }
    Ok(payload)
}

pub fn section_write(
    path: &str,
    offset: &str,
    data_base64: Option<&str>,
    data_hex: Option<&str>,
) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let offset = parse_address(offset, "offset")?;
    let payload = match (data_base64, data_hex) {
        (Some(text), None) => decode_base64_limited(text, MAX_FILE_WRITE)?,
        (None, Some(text)) => decode_hex_limited(text, MAX_FILE_WRITE)?,
        (Some(_), Some(_)) => {
            return Err(ToolError::invalid(
                "provide either data_base64 or data_hex, not both",
            ));
        }
        (None, None) => return Err(ToolError::invalid("data_base64 or data_hex is required")),
    };
    let written = crate::windows::system::objects::section_write(&path, offset, &payload)?;
    Ok(json!({
        "path": path,
        "offset": format!("0x{offset:X}"),
        "written": written,
    }))
}

pub fn section_dump(path: &str, size: u64, destination: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let destination = validate_path(destination, "destination")?;
    let mut total = 0u64;
    crate::services::atomic_file::atomic_write_with(std::path::Path::new(&destination), |file| {
        let mut offset = 0u64;
        while offset < size {
            let chunk = (size - offset).min(1024 * 1024) as usize;
            let bytes = crate::windows::system::objects::section_read(&path, offset, chunk)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            if bytes.is_empty() {
                break;
            }
            file.write_all(&bytes)?;
            offset += bytes.len() as u64;
            total += bytes.len() as u64;
            if bytes.len() < chunk {
                break;
            }
        }
        Ok(())
    })
    .map_err(|error| ToolError::from_io("write section dump", error))?;
    Ok(json!({
        "path": path,
        "destination": destination,
        "size": total,
        "written": true,
    }))
}

pub fn object_types(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::system::objects::object_types()?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn memory_sections(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::system::objects::memory_sections()?;
    Ok(rows_page(&rows, offset, limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrite_truncates_and_append_keeps_existing_bytes() {
        let path = std::env::temp_dir().join(format!(
            "opensysview-mcp-overwrite-{}.txt",
            std::process::id()
        ));
        let path_text = path.to_string_lossy().into_owned();
        file_write(&path_text, None, None, Some("abcdef"), false, true, false).unwrap();
        file_write(&path_text, None, None, Some("xy"), true, true, false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"xy");
        file_write(&path_text, None, None, Some("Z"), false, true, true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"xyZ");
        let _ = std::fs::remove_file(&path);
    }
}
