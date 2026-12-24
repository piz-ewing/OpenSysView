//! 存储管理：文件浏览、注册表浏览、文件占用句柄与挂起文件操作。

use crate::application::error::BackendError;
use crate::domain::common::format_size;
use crate::windows::{format_local_filetime, wide};
use cpui::t;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::SystemTime;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
use windows_sys::Win32::System::Registry::{
    KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_QWORD, REG_SZ,
};

const REGISTERED_ROOT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
const PENDING_VALUE: &str = "PendingFileRenameOperations";

fn format_system_time(time: SystemTime) -> String {
    format_local_filetime(crate::domain::time::system_time_to_filetime_ticks(time))
}

pub fn list_drives() -> Vec<Vec<String>> {
    let _ = crate::windows::kernel::system_cache::refresh_dos_device_map();
    let mask = unsafe { GetLogicalDrives() };
    let mut rows = Vec::new();
    for index in 0..26u32 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let letter = (b'A' + index as u8) as char;
        let root = format!("{letter}:\\");
        let modified = fs::metadata(&root)
            .and_then(|meta| meta.modified())
            .map(format_system_time)
            .unwrap_or_else(|_| "-".into());
        rows.push(vec![root, modified]);
    }
    rows
}

/// 收集“最近打开”文件列表（Windows Recent 文件夹，解析快捷方式目标）。
pub fn recent_files() -> Result<Vec<Vec<String>>, BackendError> {
    let dirs = [
        crate::windows::expand_windows_env(r"%AppData%\Microsoft\Windows\Recent"),
        crate::windows::expand_windows_env(r"%AppData%\Microsoft\Office\Recent"),
    ];
    let mut rows: Vec<(Option<SystemTime>, Vec<String>)> = Vec::new();
    let mut last_error = None;
    let mut any_ok = false;
    for dir in dirs {
        if dir.trim().is_empty() {
            continue;
        }
        let read = match fs::read_dir(&dir) {
            Ok(read) => {
                any_ok = true;
                read
            }
            Err(error) => {
                last_error = Some(error.to_string());
                continue;
            }
        };
        for entry in read.flatten() {
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path_text = path.to_string_lossy().into_owned();
            let target = if name.to_ascii_lowercase().ends_with(".lnk") {
                crate::windows::security::startup::resolve_lnk(&path_text)
            } else {
                path_text
            };
            let modified_time = metadata.modified().ok();
            let modified = modified_time
                .map(format_system_time)
                .unwrap_or_else(|| "-".into());
            rows.push((
                modified_time,
                vec![
                    name,
                    if target.is_empty() {
                        "-".into()
                    } else {
                        target
                    },
                    format_size(metadata.len()),
                    modified,
                ],
            ));
        }
    }
    if !any_ok {
        return Err(BackendError::other(
            last_error.unwrap_or_else(|| "无法读取最近文件目录".to_owned()),
        ));
    }
    rows.sort_by(|left, right| right.0.cmp(&left.0));
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

pub fn list_subdirectories(path: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    let Ok(read) = fs::read_dir(path) else {
        return rows;
    };
    for entry in read.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let modified = metadata
            .modified()
            .map(format_system_time)
            .unwrap_or_else(|_| "-".into());
        rows.push((name, modified));
    }
    rows.sort_by_cached_key(|(name, _)| name.to_lowercase());
    rows
}

/// 返回目录行数据及对应的真实图标映射。
pub fn directory_entries(path: &str) -> Result<Vec<Vec<String>>, BackendError> {
    let directory = if path.trim().is_empty() {
        std::env::current_dir().map_err(|error| BackendError::other(error.to_string()))?
    } else {
        PathBuf::from(path.trim())
    };
    let mut entries: Vec<(bool, String, String, String, String)> = Vec::new();
    let read = fs::read_dir(&directory).map_err(|error| BackendError::io("filesystem", error))?;
    for entry in read.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let is_dir = metadata.is_dir();
        let name = entry.file_name().to_string_lossy().into_owned();
        let size = if is_dir {
            String::new()
        } else {
            format_size(metadata.len())
        };
        let modified = metadata
            .modified()
            .map(format_system_time)
            .unwrap_or_else(|_| "-".into());
        let kind = if is_dir {
            t!("folder").to_string()
        } else {
            t!("file").to_string()
        };
        entries.push((is_dir, name, size, kind, modified));
    }
    entries.sort_by_cached_key(|(is_dir, name, _, _, _)| (!*is_dir, name.to_lowercase()));
    let rows = entries
        .into_iter()
        .map(|(_, name, size, kind, modified)| vec![name, size, kind, modified])
        .collect();
    Ok(rows)
}

fn split_reg_path(path: &str) -> Result<(&'static windows_registry::Key, String), BackendError> {
    let trimmed = path.trim().trim_end_matches('\\');
    let (prefix, rest) = trimmed
        .split_once('\\')
        .map_or((trimmed, ""), |(prefix, rest)| (prefix, rest));
    let root = match prefix.to_ascii_uppercase().as_str() {
        "HKEY_LOCAL_MACHINE" | "HKLM" => windows_registry::LOCAL_MACHINE,
        "HKEY_CURRENT_USER" | "HKCU" => windows_registry::CURRENT_USER,
        "HKEY_CLASSES_ROOT" | "HKCR" => windows_registry::CLASSES_ROOT,
        "HKEY_USERS" | "HKU" => windows_registry::USERS,
        "HKEY_CURRENT_CONFIG" | "HKCC" => windows_registry::CURRENT_CONFIG,
        _ => return Err(BackendError::invalid_request("registry_root")),
    };
    Ok((root, rest.to_owned()))
}

fn open_reg_key(path: &str, access: u32) -> Result<windows_registry::Key, BackendError> {
    let (root, subkey) = split_reg_path(path)?;
    root.options()
        .access(access)
        .wow64_64()
        .open(&subkey)
        .map_err(|error| BackendError::from_hresult("registry", error.code().0))
}

pub fn list_registry_subkey_names(path: &str) -> Result<Vec<String>, BackendError> {
    let key = open_reg_key(path, KEY_READ)?;
    let mut names: Vec<String> = key
        .keys()
        .map_err(|error| BackendError::other(error.to_string()))?
        .collect();
    names.sort_by_cached_key(|name| name.to_lowercase());
    Ok(names)
}

pub fn registry_key_has_subkeys(path: &str) -> bool {
    let Ok(key) = open_reg_key(path, KEY_READ) else {
        return false;
    };
    key.keys()
        .map(|mut keys| keys.next().is_some())
        .unwrap_or(false)
}

fn decode_wide_bytes(data: &[u8]) -> String {
    crate::windows::support::wide_ext::decode_utf16le_until_nul(data)
}

fn decode_registry_value(kind: u32, data: &[u8]) -> String {
    match kind {
        REG_SZ | REG_EXPAND_SZ => decode_wide_bytes(data),
        REG_MULTI_SZ => crate::windows::support::wide_ext::multisz_from_bytes(data).join("\n"),
        REG_DWORD => {
            let value = data
                .get(..4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_le_bytes)
                .unwrap_or(0);
            format!("0x{value:08X} ({value})")
        }
        REG_QWORD => {
            let value = data
                .get(..8)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_le_bytes)
                .unwrap_or(0);
            format!("0x{value:016X} ({value})")
        }
        REG_BINARY => data
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" "),
        _ => data
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

pub(crate) fn registry_type_name(kind: u32) -> String {
    match kind {
        REG_SZ => "REG_SZ".into(),
        REG_EXPAND_SZ => "REG_EXPAND_SZ".into(),
        REG_MULTI_SZ => "REG_MULTI_SZ".into(),
        REG_DWORD => "REG_DWORD".into(),
        REG_QWORD => "REG_QWORD".into(),
        REG_BINARY => "REG_BINARY".into(),
        other => format!("REG_{other}"),
    }
}

pub fn list_registry_values(path: &str) -> Result<Vec<Vec<String>>, BackendError> {
    let key = open_reg_key(path, KEY_QUERY_VALUE)?;
    let mut rows = Vec::new();
    for (name, value) in key
        .values()
        .map_err(|error| BackendError::other(error.to_string()))?
    {
        let kind = u32::from(value.ty());
        let name = if name.is_empty() {
            t!("registry_default_value").to_string()
        } else {
            name
        };
        let data = decode_registry_value(kind, &value);
        rows.push(vec![
            name,
            registry_type_name(kind),
            if data.is_empty() {
                t!("registry_value_unset").to_string()
            } else {
                data
            },
        ]);
    }
    let default_label = t!("registry_default_value").to_string();
    if !rows.iter().any(|row| row.first() == Some(&default_label)) {
        rows.insert(
            0,
            vec![
                default_label,
                "REG_SZ".into(),
                t!("registry_value_unset").to_string(),
            ],
        );
    }
    Ok(rows)
}

pub fn file_handles(path: &str) -> Result<Vec<Vec<String>>, BackendError> {
    let input = path.trim().trim_matches('"');
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let target = fs::canonicalize(input)
        .unwrap_or_else(|_| PathBuf::from(input))
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase();
    let snapshot = crate::windows::process::process::snapshot_processes()
        .map_err(|e| BackendError::other(e.to_string()))?;
    let processes: Vec<(u32, String)> = snapshot
        .into_iter()
        .filter(|(pid, _, _)| *pid != 0)
        .map(|(pid, _, name)| (pid, name))
        .collect();
    let entries =
        crate::windows::process::process_handles::search_file_handles(&processes, &target)
            .map_err(|error| BackendError::other(error.to_string()))?;
    let mut paths: HashMap<u32, String> = HashMap::new();
    let mut rows = Vec::new();
    for entry in entries {
        let process_path = paths
            .entry(entry.pid)
            .or_insert_with(|| crate::windows::system::gui::process_path(entry.pid))
            .clone();
        rows.push(vec![
            entry.process,
            entry.pid.to_string(),
            entry.name,
            process_path,
            "FILE".into(),
            format!("0x{:X}", entry.object),
            format!("0x{:X}", entry.handle),
        ]);
    }
    Ok(rows)
}

fn read_pending_strings() -> Result<Vec<String>, BackendError> {
    let key = open_reg_key(
        &format!(r"HKEY_LOCAL_MACHINE\{REGISTERED_ROOT}"),
        KEY_QUERY_VALUE,
    )?;
    let Ok(value) = key.get_value(PENDING_VALUE) else {
        return Ok(Vec::new());
    };
    let buffer = value.as_ref();
    let units: Vec<u16> = buffer
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Ok(decode_multi_sz(&units))
}

fn decode_multi_sz(units: &[u16]) -> Vec<String> {
    crate::windows::support::wide_ext::multisz_from_units(units)
}

fn strip_nt_prefix(path: &str) -> String {
    let trimmed = path.trim();
    if let Some(index) = trimmed.find(r"\??\") {
        return trimmed[index + 4..].to_owned();
    }
    if let Some(index) = trimmed.find(r"\\?\") {
        return trimmed[index + 4..].to_owned();
    }
    trimmed.to_owned()
}

pub fn pending_file_operations() -> Result<Vec<Vec<String>>, BackendError> {
    let strings = read_pending_strings()?;
    let mut rows = Vec::new();
    let mut index = 0usize;
    while index < strings.len() {
        let source = strip_nt_prefix(&strings[index]);
        let target = strings
            .get(index + 1)
            .map(|value| strip_nt_prefix(value))
            .unwrap_or_default();
        let operation = if target.is_empty() {
            t!("delete_operation").to_string()
        } else {
            t!("rename_operation").to_string()
        };
        let exists = if Path::new(&source).exists() {
            t!("yes").to_string()
        } else {
            t!("no").to_string()
        };
        rows.push(vec![operation, source, target, exists]);
        index += 2;
    }
    Ok(rows)
}

fn write_pending_strings(strings: &[String]) -> Result<(), BackendError> {
    let key = open_reg_key(
        &format!(r"HKEY_LOCAL_MACHINE\{REGISTERED_ROOT}"),
        KEY_SET_VALUE | KEY_QUERY_VALUE,
    )?;
    if strings.is_empty() {
        return match key.remove_value(PENDING_VALUE) {
            Ok(()) => Ok(()),
            Err(error)
                if crate::windows::storage::registry_ext::is_missing_key_code(error.code().0) =>
            {
                Ok(())
            }
            Err(error) => Err(BackendError::other(error.to_string())),
        };
    }
    let bytes = crate::windows::support::wide_ext::multisz_bytes(strings);
    key.set_bytes(PENDING_VALUE, windows_registry::Type::MultiString, &bytes)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn remove_pending_operation(index: usize) -> Result<(), BackendError> {
    let mut strings = read_pending_strings()?;
    let start = index.saturating_mul(2);
    if start < strings.len() {
        strings.drain(start..(start + 2).min(strings.len()));
    }
    write_pending_strings(&strings)
}

pub fn clear_pending_operations() -> Result<(), BackendError> {
    write_pending_strings(&[])
}

fn split_reg_parent(
    path: &str,
) -> Result<(&'static windows_registry::Key, String, String), BackendError> {
    let (root, rest) = split_reg_path(path)?;
    let (parent, leaf) = match rest.rsplit_once('\\') {
        Some((parent, leaf)) => (parent.to_owned(), leaf.to_owned()),
        None => (String::new(), rest),
    };
    Ok((root, parent, leaf))
}

fn open_parent_key(
    root: &'static windows_registry::Key,
    parent: &str,
    access: u32,
) -> Result<windows_registry::Key, BackendError> {
    root.options()
        .access(access)
        .wow64_64()
        .open(parent)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn create_registry_key(parent_path: &str, name: &str) -> Result<String, BackendError> {
    let name = name.trim();
    if name.is_empty() || name.contains('\\') {
        return Err(BackendError::invalid_request("registry_key_name"));
    }
    let (root, subkey) = split_reg_path(parent_path)?;
    let full = if subkey.is_empty() {
        name.to_owned()
    } else {
        format!("{subkey}\\{name}")
    };
    let key = root
        .options()
        .access(KEY_WRITE)
        .wow64_64()
        .create()
        .open(&full)
        .map_err(|error| BackendError::other(error.to_string()))?;
    drop(key);
    Ok(full)
}

fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, BackendError> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != ',')
        .collect();
    hex::decode(cleaned).map_err(|_| BackendError::Parse("invalid hexadecimal data".into()))
}

fn parse_u64_number(text: &str) -> Result<u64, BackendError> {
    crate::domain::common::parse_u64_auto(text)
        .ok_or_else(|| BackendError::Parse("invalid number".into()))
}

pub fn parse_registry_data(kind: u32, text: &str) -> Result<Vec<u8>, BackendError> {
    match kind {
        REG_SZ | REG_EXPAND_SZ => Ok(crate::windows::support::wide_ext::utf16z_bytes(text)),
        REG_MULTI_SZ => {
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            Ok(crate::windows::support::wide_ext::multisz_bytes(&lines))
        }
        REG_DWORD => {
            let value = parse_u64_number(text)?;
            let value =
                u32::try_from(value).map_err(|_| BackendError::out_of_range("registry_dword"))?;
            Ok(value.to_le_bytes().to_vec())
        }
        REG_QWORD => Ok(parse_u64_number(text)?.to_le_bytes().to_vec()),
        REG_BINARY => parse_hex_bytes(text),
        _ => parse_hex_bytes(text),
    }
}

pub fn get_registry_value_for_edit(
    key_path: &str,
    name: &str,
) -> Result<(u32, String), BackendError> {
    let key = open_reg_key(key_path, KEY_QUERY_VALUE)?;
    match key.get_value(name) {
        Ok(value) => {
            let kind = u32::from(value.ty());
            let text = match kind {
                REG_DWORD => {
                    let value = value
                        .get(..4)
                        .and_then(|bytes| bytes.try_into().ok())
                        .map(u32::from_le_bytes)
                        .unwrap_or(0);
                    format!("0x{value:08X}")
                }
                REG_QWORD => {
                    let value = value
                        .get(..8)
                        .and_then(|bytes| bytes.try_into().ok())
                        .map(u64::from_le_bytes)
                        .unwrap_or(0);
                    format!("0x{value:016X}")
                }
                _ => decode_registry_value(kind, &value),
            };
            Ok((kind, text))
        }
        Err(error)
            if name.is_empty()
                && crate::windows::storage::registry_ext::is_missing_key_code(error.code().0) =>
        {
            Ok((REG_SZ, String::new()))
        }
        Err(error) => Err(BackendError::other(error.to_string())),
    }
}

pub fn set_registry_value(
    key_path: &str,
    name: &str,
    kind: u32,
    data_text: &str,
) -> Result<(), BackendError> {
    let bytes = parse_registry_data(kind, data_text)?;
    let key = open_reg_key(key_path, KEY_SET_VALUE)?;
    key.set_bytes(name, windows_registry::Type::from(kind), &bytes)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn delete_registry_key(path: &str) -> Result<(), BackendError> {
    let (root, parent, leaf) = split_reg_parent(path)?;
    if leaf.is_empty() {
        return Err(BackendError::invalid_request("registry_root"));
    }
    let parent_key = open_parent_key(root, &parent, KEY_WRITE)?;
    parent_key
        .remove_tree(&leaf)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn rename_registry_key(
    parent_path: &str,
    old_name: &str,
    new_name: &str,
) -> Result<(), BackendError> {
    let new_name = new_name.trim();
    if new_name.is_empty() || new_name.contains('\\') {
        return Err(BackendError::invalid_request("registry_key_name"));
    }
    let key = open_reg_key(parent_path, KEY_WRITE)?;
    key.rename(old_name, new_name)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn delete_registry_value(key_path: &str, name: &str) -> Result<(), BackendError> {
    let key = open_reg_key(key_path, KEY_SET_VALUE)?;
    key.remove_value(name)
        .map_err(|error| BackendError::other(error.to_string()))
}

fn read_registry_raw(
    key: &windows_registry::Key,
    name: &str,
) -> Result<(u32, Vec<u8>), BackendError> {
    let value = key
        .get_value(name)
        .map_err(|error| BackendError::other(error.to_string()))?;
    Ok((u32::from(value.ty()), value.as_ref().to_vec()))
}

pub fn rename_registry_value(
    key_path: &str,
    old_name: &str,
    new_name: &str,
) -> Result<(), BackendError> {
    if new_name.trim().is_empty() {
        return Err(BackendError::invalid_request("registry_value"));
    }
    let key = open_reg_key(key_path, KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    let (kind, data) = read_registry_raw(&key, old_name)?;
    key.remove_value(old_name)
        .map_err(|error| BackendError::other(error.to_string()))?;
    key.set_bytes(new_name.trim(), windows_registry::Type::from(kind), &data)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub const REGISTRY_TYPE_OPTIONS: [(u32, &str); 6] = [
    (REG_SZ, "REG_SZ"),
    (REG_BINARY, "REG_BINARY"),
    (REG_DWORD, "REG_DWORD"),
    (REG_QWORD, "REG_QWORD"),
    (REG_MULTI_SZ, "REG_MULTI_SZ"),
    (REG_EXPAND_SZ, "REG_EXPAND_SZ"),
];

pub fn create_directory(parent: &str, name: &str) -> Result<String, BackendError> {
    let name = name.trim();
    if name.is_empty() || name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        return Err(BackendError::invalid_request("folder_name"));
    }
    let target = Path::new(parent).join(name);
    fs::create_dir_all(&target).map_err(|error| BackendError::io("filesystem", error))?;
    Ok(target.to_string_lossy().into_owned())
}

pub fn delete_path(path: &str, permanent: bool) -> Result<(), BackendError> {
    let target = Path::new(path);
    if !target.exists() {
        return Err(BackendError::not_found("path"));
    }
    if permanent {
        if target.is_dir() {
            fs::remove_dir_all(target).map_err(|error| BackendError::io("filesystem", error))
        } else {
            let mut permissions = fs::metadata(target)
                .map_err(|error| BackendError::io("filesystem", error))?
                .permissions();
            if permissions.readonly() {
                permissions.set_readonly(false);
                if let Err(error) = fs::set_permissions(target, permissions) {
                    log::warn!("无法清除文件的只读属性：{error}");
                }
            }
            fs::remove_file(target).map_err(|error| BackendError::io("filesystem", error))
        }
    } else {
        delete_to_recycle(path)
    }
}

pub fn delete_to_recycle(path: &str) -> Result<(), BackendError> {
    use windows_sys::Win32::UI::Shell::{
        FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, SHFILEOPSTRUCTW,
        SHFileOperationW,
    };
    let mut from: Vec<u16> = path.encode_utf16().collect();
    from.push(0);
    from.push(0);
    let mut operation = SHFILEOPSTRUCTW {
        hwnd: ptr::null_mut(),
        wFunc: FO_DELETE,
        pFrom: from.as_ptr(),
        pTo: ptr::null(),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as u16,
        fAnyOperationsAborted: 0,
        hNameMappings: ptr::null_mut(),
        lpszProgressTitle: ptr::null(),
    };
    let result = unsafe { SHFileOperationW(&mut operation) };
    if result == 0 && operation.fAnyOperationsAborted == 0 {
        Ok(())
    } else {
        Err(BackendError::other(format!(
            "SHFileOperation failed: {result}"
        )))
    }
}

pub fn rename_path(path: &str, new_name: &str) -> Result<String, BackendError> {
    let new_name = new_name.trim();
    if new_name.is_empty() || new_name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        return Err(BackendError::invalid_request("file_name"));
    }
    let source = Path::new(path);
    let parent = source
        .parent()
        .ok_or_else(|| BackendError::invalid_request("path"))?;
    let target = parent.join(new_name);
    fs::rename(source, &target).map_err(|error| BackendError::io("filesystem", error))?;
    Ok(target.to_string_lossy().into_owned())
}

pub fn copy_path(source: &str, destination_dir: &str) -> Result<String, BackendError> {
    let source = Path::new(source);
    let name = source
        .file_name()
        .ok_or_else(|| BackendError::invalid_request("path"))?;
    let destination = Path::new(destination_dir).join(name);
    if source.is_dir() {
        let source_canonical =
            fs::canonicalize(source).map_err(|error| BackendError::io("filesystem", error))?;
        let destination_canonical = fs::canonicalize(destination_dir)
            .map_err(|error| BackendError::io("filesystem", error))?;
        if destination_canonical.starts_with(&source_canonical) {
            return Err(BackendError::invalid_request("destination_dir"));
        }
        copy_directory_recursive(source, &destination)?;
    } else {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|error| BackendError::io("filesystem", error))?;
        }
        fs::copy(source, &destination).map_err(|error| BackendError::io("filesystem", error))?;
    }
    Ok(destination.to_string_lossy().into_owned())
}

fn copy_directory_recursive(source: &Path, destination: &Path) -> Result<(), BackendError> {
    fs::create_dir_all(destination).map_err(|error| BackendError::io("filesystem", error))?;
    for entry in fs::read_dir(source)
        .map_err(|error| BackendError::io("filesystem", error))?
        .flatten()
    {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let target = destination.join(entry.file_name());
        if metadata.is_dir() {
            copy_directory_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)
                .map_err(|error| BackendError::io("filesystem", error))?;
        }
    }
    Ok(())
}

pub fn set_rhs_attributes(path: &str, enable: bool) -> Result<(), BackendError> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
        FILE_ATTRIBUTE_SYSTEM, GetFileAttributesW, INVALID_FILE_ATTRIBUTES, SetFileAttributesW,
    };
    let wide_path = wide(path);
    let attributes = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(BackendError::last_os("Win32"));
    }
    let mask = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
    let updated = if enable {
        attributes | mask
    } else {
        let cleared = attributes & !mask;
        if cleared == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleared
        }
    };
    let ok = unsafe { SetFileAttributesW(wide_path.as_ptr(), updated) };
    if ok != 0 {
        Ok(())
    } else {
        Err(BackendError::last_os("Win32"))
    }
}

pub fn set_file_access(path: &str, deny: bool) -> Result<(), BackendError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation, AddAce,
        AllocateAndInitializeSid, DACL_SECURITY_INFORMATION, EqualSid, FreeSid, GetAce,
        GetAclInformation, GetLengthSid, InitializeAcl, PSID, SECURITY_WORLD_SID_AUTHORITY,
    };
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    let mut everyone: PSID = ptr::null_mut();
    let allocated = unsafe {
        AllocateAndInitializeSid(
            &SECURITY_WORLD_SID_AUTHORITY,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut everyone,
        )
    };
    if allocated == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    let _free_everyone = std::mem::DropGuard::new(everyone, |sid| {
        unsafe { FreeSid(sid) };
    });
    let sid_length = unsafe { GetLengthSid(everyone) } as usize;

    let wide_path = wide(path);
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    let _free_descriptor = std::mem::DropGuard::new(descriptor, |descriptor| {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as _) };
        }
    });

    let mut kept: Vec<Vec<u8>> = Vec::new();
    if !old_dacl.is_null() {
        let mut info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        let ok = unsafe {
            GetAclInformation(
                old_dacl,
                &mut info as *mut _ as *mut _,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok != 0 {
            for index in 0..info.AceCount {
                let mut ace_ptr: *mut std::ffi::c_void = ptr::null_mut();
                if unsafe { GetAce(old_dacl, index, &mut ace_ptr) } == 0 {
                    continue;
                }
                let bytes = unsafe { std::slice::from_raw_parts(ace_ptr as *const u8, 4) };
                let ace_type = bytes[0];
                let ace_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
                if ace_size < 8 {
                    continue;
                }
                let ace_slice =
                    unsafe { std::slice::from_raw_parts(ace_ptr as *const u8, ace_size) };
                let is_everyone_deny = ace_type == ACCESS_DENIED_ACE_TYPE
                    && ace_size >= 8 + sid_length
                    && unsafe { EqualSid(ace_slice[8..].as_ptr() as PSID, everyone) } != 0;
                if is_everyone_deny {
                    continue;
                }
                kept.push(ace_slice.to_vec());
            }
        }
    }

    let new_ace_size = 8 + sid_length;
    let total_aces: usize = new_ace_size + kept.iter().map(Vec::len).sum::<usize>();
    let acl_size = std::mem::size_of::<ACL>() + total_aces;
    let mut acl_buffer = vec![0u8; acl_size];
    let new_acl = acl_buffer.as_mut_ptr() as *mut ACL;
    if unsafe { InitializeAcl(new_acl, acl_size as u32, ACL_REVISION) } == 0 {
        let error = BackendError::last_os("Win32");
        return Err(error);
    }
    let mut ace_index = 0u32;
    if deny {
        if unsafe {
            windows_sys::Win32::Security::AddAccessDeniedAceEx(
                new_acl,
                ACL_REVISION,
                0,
                FILE_ALL_ACCESS,
                everyone,
            )
        } == 0
        {
            let error = BackendError::last_os("Win32");
            return Err(error);
        }
        ace_index += 1;
    }
    for ace in &kept {
        if unsafe {
            AddAce(
                new_acl,
                ACL_REVISION,
                ace_index,
                ace.as_ptr() as *const _,
                ace.len() as u32,
            )
        } == 0
        {
            let error = BackendError::last_os("Win32");
            return Err(error);
        }
        ace_index += 1;
    }
    if !deny {
        if unsafe {
            windows_sys::Win32::Security::AddAccessAllowedAceEx(
                new_acl,
                ACL_REVISION,
                0,
                FILE_ALL_ACCESS,
                everyone,
            )
        } == 0
        {
            let error = BackendError::last_os("Win32");
            return Err(error);
        }
    }
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr() as *mut u16,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl,
            ptr::null(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(BackendError::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_multi_sz_with_empty_partner_strings() {
        let text = "*1\\??\\C:\\a\0\0*2\\??\\C:\\b\0\0\0";
        let units: Vec<u16> = text.encode_utf16().collect();
        let decoded = decode_multi_sz(&units);
        assert_eq!(
            decoded,
            vec![
                "*1\\??\\C:\\a".to_owned(),
                String::new(),
                "*2\\??\\C:\\b".to_owned(),
                String::new(),
            ]
        );
        assert_eq!(strip_nt_prefix(&decoded[0]), "C:\\a");
        assert_eq!(strip_nt_prefix(&decoded[2]), "C:\\b");
    }

    #[test]
    fn registry_editor_roundtrip_uses_windows_registry() {
        let name = format!("OpenSysViewStorageSelfTest_{}", std::process::id());
        let path = create_registry_key("HKCU\\Software", &name).expect("create key");
        let key_path = format!("HKCU\\{path}");
        set_registry_value(&key_path, "probe", REG_SZ, "hello").expect("set registry value");
        let (kind, text) =
            get_registry_value_for_edit(&key_path, "probe").expect("read registry value");
        assert_eq!(kind, REG_SZ);
        assert_eq!(text, "hello");
        let rows = list_registry_values(&key_path).expect("list values");
        assert!(
            rows.iter()
                .any(|row| row.first().map(String::as_str) == Some("probe"))
        );
        let child = create_registry_key(&key_path, "child").expect("create child");
        assert_eq!(child, format!("{path}\\child"));
        let names = list_registry_subkey_names(&key_path).expect("list subkeys");
        assert!(names.iter().any(|entry| entry == "child"));
        assert!(registry_key_has_subkeys(&key_path));

        rename_registry_value(&key_path, "probe", "renamed").expect("rename value");
        assert!(get_registry_value_for_edit(&key_path, "probe").is_err());
        let (_, renamed) =
            get_registry_value_for_edit(&key_path, "renamed").expect("read renamed value");
        assert_eq!(renamed, "hello");
        delete_registry_value(&key_path, "renamed").expect("delete value");

        let renamed_key = format!("{name}_renamed");
        rename_registry_key("HKCU\\Software", &name, &renamed_key).expect("rename key");
        let renamed_path = format!("HKCU\\Software\\{renamed_key}");
        delete_registry_key(&renamed_path).expect("delete key");
        assert!(open_reg_key(&renamed_path, KEY_READ).is_err());

        // 根键（空子路径）也应能直接枚举。
        assert!(list_registry_subkey_names("HKEY_LOCAL_MACHINE").is_ok());
    }
}
