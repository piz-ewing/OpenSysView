//! 启动管理：启动项、镜像劫持（IFEO Debugger）。

use crate::application::error::BackendError;
use crate::data::TreeNode;
use crate::windows::process::process_details::file_version_info;
use crate::windows::{expand_windows_env, wide};
use cpui::t;
use std::path::Path;
use std::ptr;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Startup, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows_sys::Win32::System::Registry::{
    KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_BINARY, REG_EXPAND_SZ, REG_SZ,
};

mod hijack;
pub(crate) use hijack::*;

fn open_key(
    root: &'static windows_registry::Key,
    subkey: &str,
    access: u32,
    view: u32,
) -> Result<windows_registry::Key, BackendError> {
    crate::windows::storage::registry_ext::open_key(root, subkey, access, view)
        .map_err(|error| BackendError::other(error.to_string()))
}

fn query_string_value(key: &windows_registry::Key, name: &str) -> Option<String> {
    key.get_string(name).ok()
}

fn enum_values(key: &windows_registry::Key) -> Vec<(String, String, u32)> {
    let values = match key.values() {
        Ok(values) => values,
        Err(error) => {
            log::warn!("RegEnumValueW 枚举失败；启动项列表可能不完整：{error}");
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (name, value) in values {
        let kind = u32::from(value.ty());
        if kind == REG_SZ || kind == REG_EXPAND_SZ {
            out.push((
                name,
                crate::windows::support::wide_ext::decode_utf16le_until_nul(&value),
                kind,
            ));
        }
    }
    out
}

fn enum_subkeys(key: &windows_registry::Key) -> Vec<String> {
    match key.keys() {
        Ok(names) => names.collect(),
        Err(error) => {
            log::warn!("RegEnumKeyExW 枚举失败；子键列表可能不完整：{error}");
            Vec::new()
        }
    }
}

fn known_folder(id: &windows::core::GUID) -> Option<String> {
    let raw = match unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) } {
        Ok(raw) => raw,
        Err(error) => {
            log::warn!("SHGetKnownFolderPath 失败：{error}");
            return None;
        }
    };
    let path = match unsafe { raw.to_string() } {
        Ok(path) => Some(path),
        Err(error) => {
            log::warn!("无法转换已知文件夹路径：{error}");
            None
        }
    };
    unsafe {
        windows::Win32::System::Com::CoTaskMemFree(Some(raw.0 as *const std::ffi::c_void));
    }
    path
}

fn reg_type_name(kind: u32) -> String {
    crate::windows::storage::storage::registry_type_name(kind)
}

pub(crate) fn resolve_lnk(path: &str) -> String {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{Interface, PCWSTR};
    crate::windows::system::desktop::ensure_com();
    let link =
        match unsafe { CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER) }
        {
            Ok(link) => link,
            Err(error) => {
                log::warn!("无法创建 ShellLink 解析快捷方式：{error}");
                return String::new();
            }
        };
    let persist = match link.cast::<IPersistFile>() {
        Ok(persist) => persist,
        Err(error) => {
            log::warn!("无法获取快捷方式的 IPersistFile：{error}");
            return String::new();
        }
    };
    let wide_path = wide(path);
    if unsafe { persist.Load(PCWSTR::from_raw(wide_path.as_ptr()), STGM_READ) }.is_err() {
        return String::new();
    }
    let mut buffer = vec![0u16; 1024];
    if unsafe { link.GetPath(&mut buffer, ptr::null_mut(), 0) }.is_ok() {
        let len = buffer.iter().position(|ch| *ch == 0).unwrap_or(0);
        String::from_utf16_lossy(&buffer[..len])
    } else {
        String::new()
    }
}

/// Resolves a startup/hijack entry path to its executable target (including `.lnk` shortcuts).
pub(crate) fn executable_target(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.to_ascii_lowercase().ends_with(".lnk") {
        let target = resolve_lnk(trimmed);
        if target.trim().is_empty() {
            return String::new();
        }
        return crate::windows::resolve_executable_path(&target);
    }
    crate::windows::resolve_executable_path(trimmed)
}

pub(crate) struct EntryFileInfo {
    exists: bool,
    company: String,
    version: String,
    description: String,
}

fn entry_file_info(path: &str) -> EntryFileInfo {
    let exe = executable_target(path);
    if exe.is_empty() || !Path::new(&exe).is_file() {
        return EntryFileInfo {
            exists: false,
            company: String::new(),
            version: String::new(),
            description: t!("file_not_found_marker").to_string(),
        };
    }
    let info = file_version_info(&exe);
    EntryFileInfo {
        exists: true,
        company: info.company,
        version: info.version,
        description: info.description,
    }
}

fn entry_row_class(info: &EntryFileInfo) -> Option<String> {
    if !info.exists {
        Some("row-red".into())
    } else if !crate::windows::is_microsoft_company(&info.company) {
        Some("row-yellow".into())
    } else {
        None
    }
}

fn group_node(id: &str, label: &str, icon: &str, children: Vec<TreeNode>) -> TreeNode {
    TreeNode {
        id: Some(id.to_owned()),
        icon: Some(icon.to_owned()),
        cells: vec![
            label.to_owned(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ],
        children: if children.is_empty() {
            Some(Vec::new())
        } else {
            Some(children)
        },
        row_class: Some("row-group".into()),
        check: None,
        resource: None,
    }
}

const STARTUP_APPROVED_BASE: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

fn approval_bucket_for_subkey(subkey: &str, view_label: &str) -> Option<&'static str> {
    let lower = subkey.to_ascii_lowercase();
    if lower.ends_with(r"\run") || lower.ends_with(r"\runonce") {
        Some(if view_label == "32" { "Run32" } else { "Run" })
    } else {
        None
    }
}

fn approval_enabled(hive: &str, bucket: &str, value_name: &str) -> bool {
    let root = if hive == "HKLM" {
        windows_registry::LOCAL_MACHINE
    } else {
        windows_registry::CURRENT_USER
    };
    let subkey = format!(r"{STARTUP_APPROVED_BASE}\{bucket}");
    let Ok(key) = open_key(root, &subkey, KEY_READ, KEY_WOW64_64KEY) else {
        return true;
    };
    let Ok(value) = key.get_value(value_name) else {
        return true;
    };
    if u32::from(value.ty()) != REG_BINARY || value.is_empty() || value.len() > 64 {
        return true;
    }
    value[0] & 1 == 0
}

fn create_registry_key(
    root: &'static windows_registry::Key,
    subkey: &str,
    access: u32,
    view: u32,
) -> Result<windows_registry::Key, BackendError> {
    let mut current = String::new();
    let parts: Vec<&str> = subkey.split('\\').filter(|part| !part.is_empty()).collect();
    for (index, part) in parts.iter().enumerate() {
        if !current.is_empty() {
            current.push('\\');
        }
        current.push_str(part);
        let mut options = root.options();
        options.access(access | 0x0004);
        crate::windows::storage::registry_ext::apply_view(&mut options, view);
        let key = options
            .create()
            .open(&current)
            .map_err(|error| BackendError::other(error.to_string()))?;
        if index + 1 == parts.len() {
            return Ok(key);
        }
        drop(key);
    }
    Err(BackendError::invalid_request("registry_path"))
}

fn write_approval(
    hive: &str,
    bucket: &str,
    value_name: &str,
    enabled: bool,
) -> Result<(), BackendError> {
    let root = if hive == "HKLM" {
        windows_registry::LOCAL_MACHINE
    } else {
        windows_registry::CURRENT_USER
    };
    let subkey = format!(r"{STARTUP_APPROVED_BASE}\{bucket}");
    let key = create_registry_key(root, &subkey, KEY_SET_VALUE, KEY_WOW64_64KEY)?;
    let mut data = [0u8; 12];
    data[0] = if enabled { 0x02 } else { 0x03 };
    key.set_bytes(value_name, windows_registry::Type::Bytes, &data)
        .map_err(|error| BackendError::other(error.to_string()))?;
    if approval_enabled(hive, bucket, value_name) != enabled {
        return Err(BackendError::other("StartupApproved state did not change"));
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) enum DisabledStartupSource {
    Registry {
        hive: String,
        view: String,
        subkey: String,
        value_name: String,
        value_type: u32,
        data: Vec<u8>,
    },
    File {
        path: String,
        backup: String,
    },
}

#[derive(Clone)]
pub(crate) struct DisabledStartup {
    pub id: String,
    pub group_id: String,
    pub cells: Vec<String>,
    pub icon: String,
    pub source: DisabledStartupSource,
    pub order: usize,
    pub prev_id: Option<String>,
    pub next_id: Option<String>,
}

fn startup_registry_root(hive: &str) -> Option<&'static windows_registry::Key> {
    match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(windows_registry::LOCAL_MACHINE),
        "HKCU" | "HKEY_CURRENT_USER" => Some(windows_registry::CURRENT_USER),
        _ => None,
    }
}

fn startup_view_flag(view: &str) -> u32 {
    if view == "32" {
        KEY_WOW64_32KEY
    } else {
        KEY_WOW64_64KEY
    }
}

fn query_raw_value(
    key: &windows_registry::Key,
    name: &str,
) -> Result<(u32, Vec<u8>), BackendError> {
    let value = key
        .get_value(name)
        .map_err(|error| BackendError::other(error.to_string()))?;
    Ok((u32::from(value.ty()), value.as_ref().to_vec()))
}

fn startup_group_id_for_registry(hive: &str, view: &str, subkey: &str, value: &str) -> String {
    let lower = subkey.to_ascii_lowercase();
    let run_style = [r"\run", r"\runonce", r"\runservices", r"\runservicesonce"]
        .iter()
        .any(|suffix| lower.ends_with(suffix));
    if run_style {
        format!("startup-group|reg|{hive}|{view}|{subkey}")
    } else {
        format!("startup-group|reg|{hive}|{view}|{subkey}|{value}")
    }
}

fn startup_group_id_for_file(path: &Path) -> String {
    let parent = path
        .parent()
        .map(|parent| parent.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let common = known_folder(&FOLDERID_CommonStartup)
        .map(|folder| folder.to_ascii_lowercase())
        .unwrap_or_default();
    if !common.is_empty() && parent == common {
        "startup-group|folder|common".to_owned()
    } else {
        "startup-group|folder|user".to_owned()
    }
}

/// 取消勾选：把启动项从注册表/启动文件夹中删除，并返回可用于恢复的描述。
pub(crate) fn disable_startup_item(id: &str) -> Result<DisabledStartup, BackendError> {
    if let Some(rest) = strip_prefix(id, "startup|reg|") {
        let parts: Vec<&str> = rest.splitn(4, '|').collect();
        if parts.len() != 4 {
            return Err(BackendError::invalid_request("startup_id"));
        }
        let (hive, view, subkey, value_name) = (parts[0], parts[1], parts[2], parts[3]);
        let root =
            startup_registry_root(hive).ok_or_else(|| BackendError::invalid_request("hive"))?;
        let key = open_key(
            root,
            subkey,
            KEY_READ | KEY_SET_VALUE,
            startup_view_flag(view),
        )?;
        let (value_type, data) = query_raw_value(&key, value_name)?;
        key.remove_value(value_name)
            .map_err(|error| BackendError::other(error.to_string()))?;
        let raw_text = if value_type == REG_SZ || value_type == REG_EXPAND_SZ {
            crate::windows::support::wide_ext::decode_utf16le_until_nul(&data)
        } else {
            String::new()
        };
        let display = if raw_text.is_empty() {
            raw_text
        } else {
            expand_windows_env(&raw_text)
        };
        let info = if display.is_empty() {
            EntryFileInfo {
                exists: false,
                company: String::new(),
                version: String::new(),
                description: t!("file_not_found_marker").to_string(),
            }
        } else {
            entry_file_info(&display)
        };
        let cells = vec![
            value_name.to_owned(),
            reg_type_name(value_type),
            display,
            info.company,
            info.version,
            info.description,
        ];
        let group_id = startup_group_id_for_registry(hive, view, subkey, value_name);
        Ok(DisabledStartup {
            id: id.to_owned(),
            group_id,
            cells,
            icon: "../assets/icons/systools/regedit.ico".into(),
            source: DisabledStartupSource::Registry {
                hive: hive.to_owned(),
                view: view.to_owned(),
                subkey: subkey.to_owned(),
                value_name: value_name.to_owned(),
                value_type,
                data,
            },
            order: 0,
            prev_id: None,
            next_id: None,
        })
    } else if let Some(path) = strip_prefix(id, "startup|file|") {
        let path_obj = Path::new(path);
        if !path_obj.is_file() {
            return Err(BackendError::not_found("file"));
        }
        let name = path_obj
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(path)
            .to_owned();
        let info = entry_file_info(path);
        let cells = vec![
            name.clone(),
            t!("startup_folder_type").to_string(),
            path.to_owned(),
            info.company,
            info.version,
            info.description,
        ];
        let backup_dir = crate::services::config::config_path().with_file_name("startup_backup");
        std::fs::create_dir_all(&backup_dir)
            .map_err(|error| BackendError::io("create startup backup directory", error))?;
        let stamp = crate::services::system::timestamp();
        let backup_path = backup_dir.join(format!("{stamp}-{name}"));
        std::fs::rename(path_obj, &backup_path)
            .map_err(|error| BackendError::io("move startup file to backup", error))?;
        Ok(DisabledStartup {
            id: id.to_owned(),
            group_id: startup_group_id_for_file(path_obj),
            cells,
            icon: "../assets/icons/kernel/file.png".into(),
            source: DisabledStartupSource::File {
                path: path.to_owned(),
                backup: backup_path.to_string_lossy().into_owned(),
            },
            order: 0,
            prev_id: None,
            next_id: None,
        })
    } else {
        Err(BackendError::invalid_request("startup_id"))
    }
}

/// 勾选已禁用的条目：把之前删除的启动项写回原位置。
pub(crate) fn restore_startup_item(entry: &DisabledStartup) -> Result<String, BackendError> {
    let name = entry
        .cells
        .first()
        .cloned()
        .unwrap_or_else(|| entry.id.clone());
    match &entry.source {
        DisabledStartupSource::Registry {
            hive,
            view,
            subkey,
            value_name,
            value_type,
            data,
        } => {
            let root =
                startup_registry_root(hive).ok_or_else(|| BackendError::invalid_request("hive"))?;
            let key = create_registry_key(root, subkey, KEY_SET_VALUE, startup_view_flag(view))?;
            key.set_bytes(value_name, windows_registry::Type::from(*value_type), data)
                .map_err(|error| BackendError::other(error.to_string()))?;
            Ok(name)
        }
        DisabledStartupSource::File { path, backup } => {
            let path_obj = Path::new(path);
            let backup_obj = Path::new(backup);
            if let Some(parent) = path_obj.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| BackendError::io("create startup directory", error))?;
            }
            if std::fs::rename(backup_obj, path_obj).is_err() {
                std::fs::copy(backup_obj, path_obj)
                    .map_err(|error| BackendError::io("restore startup file", error))?;
                let _ = std::fs::remove_file(backup_obj);
            }
            Ok(name)
        }
    }
}

/// 启动项之前被 Windows StartupApproved 禁用时，勾选恢复为启用。
pub(crate) fn enable_startup_approved(id: &str) -> Result<String, BackendError> {
    if let Some(rest) = strip_prefix(id, "startup|reg|") {
        let parts: Vec<&str> = rest.splitn(4, '|').collect();
        if parts.len() != 4 {
            return Err(BackendError::invalid_request("startup_id"));
        }
        let (hive, view, subkey, value_name) = (parts[0], parts[1], parts[2], parts[3]);
        if let Some(bucket) = approval_bucket_for_subkey(subkey, view) {
            write_approval(hive, bucket, value_name, true)?;
        }
        Ok(value_name.to_owned())
    } else if let Some(path) = strip_prefix(id, "startup|file|") {
        let path_obj = Path::new(path);
        let file_name = path_obj
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| BackendError::invalid_request("startup_id"))?;
        let parent = path_obj
            .parent()
            .map(|parent| parent.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let common =
            known_folder(&FOLDERID_CommonStartup).map(|folder| folder.to_ascii_lowercase());
        let hive = if common.is_some_and(|folder| folder == parent) {
            "HKLM"
        } else {
            "HKCU"
        };
        write_approval(hive, "StartupFolder", file_name, true)?;
        Ok(file_name.to_owned())
    } else {
        Err(BackendError::invalid_request("startup_id"))
    }
}

pub(crate) fn tree_node_position_info(
    nodes: &[TreeNode],
    id: &str,
) -> Option<(String, usize, Option<String>, Option<String>, Vec<String>)> {
    for group in nodes {
        let Some(group_id) = group.id.as_ref() else {
            continue;
        };
        let Some(children) = group.children.as_ref() else {
            continue;
        };
        if let Some(position) = children
            .iter()
            .position(|child| child.id.as_deref() == Some(id))
        {
            let prev_id = position
                .checked_sub(1)
                .and_then(|index| children.get(index))
                .and_then(|node| node.id.clone());
            let next_id = children.get(position + 1).and_then(|node| node.id.clone());
            let sibling_ids = children.iter().filter_map(|node| node.id.clone()).collect();
            return Some((group_id.clone(), position, prev_id, next_id, sibling_ids));
        }
    }
    None
}

pub(crate) fn apply_group_order(
    nodes: &mut [TreeNode],
    orders: &mut std::collections::HashMap<String, Vec<String>>,
) {
    for group in nodes {
        let Some(group_id) = group.id.clone() else {
            continue;
        };
        let Some(children) = group.children.as_mut() else {
            continue;
        };
        if children.is_empty() {
            continue;
        }
        let current_ids: Vec<String> = children
            .iter()
            .filter_map(|child| child.id.clone())
            .collect();
        let stored = orders
            .entry(group_id)
            .or_insert_with(|| current_ids.clone());
        let index: std::collections::HashMap<String, usize> = stored
            .iter()
            .enumerate()
            .map(|(position, id)| (id.clone(), position))
            .collect();
        children.sort_by_key(|child| {
            child
                .id
                .as_ref()
                .and_then(|id| index.get(id).copied())
                .unwrap_or(usize::MAX)
        });
        *stored = children
            .iter()
            .filter_map(|child| child.id.clone())
            .collect();
    }
}

pub(crate) fn tree_node_position(
    nodes: &[TreeNode],
    id: &str,
) -> Option<(usize, Option<String>, Option<String>)> {
    for node in nodes {
        let Some(children) = node.children.as_ref() else {
            continue;
        };
        if let Some(position) = children
            .iter()
            .position(|child| child.id.as_deref() == Some(id))
        {
            let prev_id = position
                .checked_sub(1)
                .and_then(|index| children.get(index))
                .and_then(|node| node.id.clone());
            let next_id = children.get(position + 1).and_then(|node| node.id.clone());
            return Some((position, prev_id, next_id));
        }
        if let Some(found) = tree_node_position(children, id) {
            return Some(found);
        }
    }
    None
}

fn disabled_node(entry: &DisabledStartup) -> TreeNode {
    TreeNode {
        id: Some(entry.id.clone()),
        icon: Some(entry.icon.clone()),
        cells: entry.cells.clone(),
        children: None,
        row_class: Some("row-gray".to_owned()),
        check: Some(false),
        resource: None,
    }
}

fn insert_disabled_node(
    children: &mut Vec<TreeNode>,
    node: TreeNode,
    prev_id: Option<&str>,
    next_id: Option<&str>,
    order: usize,
) {
    if let Some(next) = next_id
        && let Some(index) = children
            .iter()
            .position(|child| child.id.as_deref() == Some(next))
    {
        children.insert(index, node);
        return;
    }
    if let Some(prev) = prev_id
        && let Some(index) = children
            .iter()
            .position(|child| child.id.as_deref() == Some(prev))
    {
        children.insert(index + 1, node);
        return;
    }
    let index = order.min(children.len());
    children.insert(index, node);
}

pub(crate) fn merge_disabled_startup(nodes: &mut [TreeNode], disabled: &[DisabledStartup]) {
    let mut entries: Vec<&DisabledStartup> = disabled.iter().collect();
    entries.sort_by_key(|entry| entry.order);
    for entry in entries {
        let Some(group) = nodes
            .iter_mut()
            .find(|group| group.id.as_deref() == Some(entry.group_id.as_str()))
        else {
            continue;
        };
        let children = group.children.get_or_insert_with(Vec::new);
        insert_disabled_node(
            children,
            disabled_node(entry),
            entry.prev_id.as_deref(),
            entry.next_id.as_deref(),
            entry.order,
        );
    }
}
fn startup_row_class(info: &EntryFileInfo, checked: bool) -> Option<String> {
    if !checked {
        return Some("row-gray".to_owned());
    }
    if !info.exists {
        Some("row-red".to_owned())
    } else if !crate::windows::is_microsoft_company(&info.company) {
        Some("row-yellow".to_owned())
    } else {
        None
    }
}

/// 切换启动项启用状态后立即同步行样式，避免等待异步刷新。
pub(crate) fn startup_item_row_class(cells: &[String], enabled: bool) -> Option<String> {
    if !enabled {
        return Some("row-gray".to_owned());
    }
    let marker = t!("file_not_found_marker").to_string();
    let missing = cells
        .get(5)
        .is_some_and(|description| description == &marker);
    if missing {
        Some("row-red".to_owned())
    } else if !crate::windows::is_microsoft_company(cells.get(3).map(String::as_str).unwrap_or(""))
    {
        Some("row-yellow".to_owned())
    } else {
        None
    }
}

fn startup_item_node(
    id: String,
    name: String,
    kind: String,
    path: String,
    info: EntryFileInfo,
    checked: bool,
    ok_icon: &str,
) -> TreeNode {
    let cells = vec![
        name,
        kind,
        path,
        info.company.clone(),
        info.version.clone(),
        info.description.clone(),
    ];
    let row_class = startup_row_class(&info, checked);
    let icon = if info.exists {
        ok_icon
    } else {
        "../assets/icons/kernel/error.png"
    };
    TreeNode {
        id: Some(id),
        icon: Some(icon.into()),
        cells,
        children: None,
        row_class,
        check: Some(checked),
        resource: None,
    }
}

fn explicit_wow64_subkey(subkey: &str) -> Option<String> {
    let lower = subkey.to_ascii_lowercase();
    lower
        .starts_with("software\\")
        .then(|| format!("Software\\WOW6432Node\\{}", &subkey[9..]))
}

fn run_key_children(
    root: &'static windows_registry::Key,
    subkey: &str,
    view: u32,
    hive_name: &str,
    view_label: &str,
    approval_bucket: Option<&str>,
) -> Vec<TreeNode> {
    let (read_subkey, read_view) = if view_label == "32"
        && let Some(wow_subkey) = explicit_wow64_subkey(subkey)
    {
        (wow_subkey, KEY_WOW64_64KEY)
    } else {
        (subkey.to_owned(), view)
    };
    let Ok(key) = open_key(root, &read_subkey, KEY_READ, read_view) else {
        return Vec::new();
    };
    let values = enum_values(&key);
    let mut children = Vec::new();
    for (name, raw_value, kind) in values {
        let value = expand_windows_env(&raw_value);
        let id = format!("startup|reg|{hive_name}|{view_label}|{subkey}|{name}");
        let info = entry_file_info(&value);
        let checked =
            approval_bucket.is_none_or(|bucket| approval_enabled(hive_name, bucket, &name));
        children.push(startup_item_node(
            id,
            name,
            reg_type_name(kind),
            value,
            info,
            checked,
            "../assets/icons/systools/regedit.ico",
        ));
    }
    children
}

fn run_key_group(
    _id: String,
    label: &str,
    root: &'static windows_registry::Key,
    subkey: &str,
    view: u32,
    hive_name: &str,
    view_label: &str,
    approval_bucket: Option<&str>,
) -> TreeNode {
    let children = run_key_children(root, subkey, view, hive_name, view_label, approval_bucket);
    let id = format!("startup-group|reg|{hive_name}|{view_label}|{subkey}");
    group_node(&id, label, "../assets/icons/systools/regedit.ico", children)
}

fn extra_value_group(
    _id: String,
    label: &str,
    root: &'static windows_registry::Key,
    subkey: &str,
    value_name: &str,
    view: u32,
    hive_name: &str,
    view_label: &str,
    ok_icon: &str,
) -> TreeNode {
    let mut children = Vec::new();
    let (read_subkey, read_view) = if view_label == "32"
        && let Some(wow_subkey) = explicit_wow64_subkey(subkey)
    {
        (wow_subkey, KEY_WOW64_64KEY)
    } else {
        (subkey.to_owned(), view)
    };
    if let Ok(key) = open_key(root, &read_subkey, KEY_READ, read_view) {
        if let Some(raw_value) = query_string_value(&key, value_name) {
            let mut raw = raw_value.trim();
            if value_name == "Userinit" {
                raw = raw.trim_end_matches(',').trim_end();
            }
            if !raw.is_empty() {
                let value = expand_windows_env(raw);
                let info = entry_file_info(&value);
                let item_id = format!("startup|reg|{hive_name}|{view_label}|{subkey}|{value_name}");
                children.push(startup_item_node(
                    item_id,
                    value_name.to_owned(),
                    "REG_SZ".into(),
                    value,
                    info,
                    true,
                    ok_icon,
                ));
            }
        }
    }
    let id = format!("startup-group|reg|{hive_name}|{view_label}|{subkey}|{value_name}");
    group_node(&id, label, "../assets/icons/systools/regedit.ico", children)
}

pub fn startup_tree() -> Result<Vec<TreeNode>, BackendError> {
    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_ONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    let mut groups = Vec::new();

    // 固定顺序：RunServicesOnce / RunServices / Winlogon / RunOnce / Run / Load / AppInit / SafeBoot / 启动文件夹
    groups.push(run_key_group(
        "startup-group|reg|HKLM|64|RunServicesOnce".into(),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        windows_registry::LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        KEY_WOW64_64KEY,
        "HKLM",
        "64",
        None,
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKCU|64|RunServicesOnce".into(),
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        windows_registry::CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
        KEY_WOW64_64KEY,
        "HKCU",
        "64",
        None,
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKLM|64|RunServices".into(),
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices",
        windows_registry::LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\RunServices",
        KEY_WOW64_64KEY,
        "HKLM",
        "64",
        None,
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKCU|64|RunServices".into(),
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices",
        windows_registry::CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\RunServices",
        KEY_WOW64_64KEY,
        "HKCU",
        "64",
        None,
    ));
    groups.push(extra_value_group(
        "startup-group|reg|HKLM|64|Winlogon|Userinit".into(),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
        windows_registry::LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Userinit",
        KEY_WOW64_64KEY,
        "HKLM",
        "64",
        "../assets/icons/systools/regedit.ico",
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKLM|64|RunOnce".into(),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        windows_registry::LOCAL_MACHINE,
        RUN_ONCE_SUBKEY,
        KEY_WOW64_64KEY,
        "HKLM",
        "64",
        Some("Run"),
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKLM|32|RunOnce".into(),
        r"HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        windows_registry::LOCAL_MACHINE,
        RUN_ONCE_SUBKEY,
        KEY_WOW64_32KEY,
        "HKLM",
        "32",
        Some("Run32"),
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKLM|64|Run".into(),
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        windows_registry::LOCAL_MACHINE,
        RUN_SUBKEY,
        KEY_WOW64_64KEY,
        "HKLM",
        "64",
        Some("Run"),
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKLM|32|Run".into(),
        r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        windows_registry::LOCAL_MACHINE,
        RUN_SUBKEY,
        KEY_WOW64_32KEY,
        "HKLM",
        "32",
        Some("Run32"),
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKCU|64|Run".into(),
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        windows_registry::CURRENT_USER,
        RUN_SUBKEY,
        KEY_WOW64_64KEY,
        "HKCU",
        "64",
        Some("Run"),
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKCU|32|Run".into(),
        r"HKCU\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        windows_registry::CURRENT_USER,
        RUN_SUBKEY,
        KEY_WOW64_32KEY,
        "HKCU",
        "32",
        Some("Run32"),
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKCU|64|RunOnce".into(),
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        windows_registry::CURRENT_USER,
        RUN_ONCE_SUBKEY,
        KEY_WOW64_64KEY,
        "HKCU",
        "64",
        Some("Run"),
    ));
    groups.push(run_key_group(
        "startup-group|reg|HKCU|32|RunOnce".into(),
        r"HKCU\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        windows_registry::CURRENT_USER,
        RUN_ONCE_SUBKEY,
        KEY_WOW64_32KEY,
        "HKCU",
        "32",
        Some("Run32"),
    ));
    groups.push(extra_value_group(
        "startup-group|reg|HKCU|64|Windows|Load".into(),
        r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows\Load",
        windows_registry::CURRENT_USER,
        r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
        "Load",
        KEY_WOW64_64KEY,
        "HKCU",
        "64",
        "../assets/icons/systools/regedit.ico",
    ));
    groups.push(extra_value_group(
        "startup-group|reg|HKLM|64|Windows|AppInit_DLLs".into(),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs",
        windows_registry::LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs",
        KEY_WOW64_64KEY,
        "HKLM",
        "64",
        "../assets/icons/systools/regedit.ico",
    ));
    groups.push(extra_value_group(
        "startup-group|reg|HKLM|32|Windows|AppInit_DLLs".into(),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs",
        windows_registry::LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs",
        KEY_WOW64_32KEY,
        "HKLM",
        "32",
        "../assets/icons/systools/regedit.ico",
    ));
    groups.push(extra_value_group(
        "startup-group|reg|HKLM|64|SafeBoot|AlternateShell".into(),
        r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\AlternateShell",
        windows_registry::LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SafeBoot",
        "AlternateShell",
        KEY_WOW64_64KEY,
        "HKLM",
        "64",
        "../assets/icons/systools/regedit.ico",
    ));
    for (id, folder_id, hive) in [
        ("startup-group|folder|user", &FOLDERID_Startup, "HKCU"),
        (
            "startup-group|folder|common",
            &FOLDERID_CommonStartup,
            "HKLM",
        ),
    ] {
        let Some(folder) = known_folder(folder_id) else {
            continue;
        };
        let mut children = Vec::new();
        if let Ok(read) = std::fs::read_dir(&folder) {
            let mut entries: Vec<_> = read.flatten().collect();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                if path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let checked = approval_enabled(hive, "StartupFolder", &name);
                let path_text = path.to_string_lossy().into_owned();
                let info = entry_file_info(&path_text);
                children.push(startup_item_node(
                    format!("startup|file|{path_text}"),
                    name,
                    t!("startup_folder_type").to_string(),
                    path_text,
                    info,
                    checked,
                    "../assets/icons/kernel/file.png",
                ));
            }
        }
        groups.push(group_node(
            id,
            &folder,
            "../assets/icons/procs/folder.png",
            children,
        ));
    }
    Ok(groups)
}

fn strip_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value.strip_prefix(prefix)
}

fn remove_registry_value(
    hive: &str,
    view: &str,
    subkey: &str,
    name: &str,
) -> Result<(), BackendError> {
    let root = match hive {
        "HKLM" => windows_registry::LOCAL_MACHINE,
        "HKCU" => windows_registry::CURRENT_USER,
        _ => return Err(BackendError::invalid_request("hive")),
    };
    let view_flag = if view == "32" {
        KEY_WOW64_32KEY
    } else {
        KEY_WOW64_64KEY
    };
    let key = open_key(root, subkey, KEY_SET_VALUE, view_flag)?;
    key.remove_value(name)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn delete_startup_item(id: &str) -> Result<String, BackendError> {
    if let Some(rest) = strip_prefix(id, "startup|reg|") {
        let parts: Vec<&str> = rest.splitn(4, '|').collect();
        if parts.len() != 4 {
            return Err(BackendError::invalid_request("startup_id"));
        }
        remove_registry_value(parts[0], parts[1], parts[2], parts[3])?;
        Ok(parts[3].to_owned())
    } else if let Some(path) = strip_prefix(id, "startup|file|") {
        std::fs::remove_file(path).map_err(|error| BackendError::io("filesystem", error))?;
        Ok(path.to_owned())
    } else {
        Err(BackendError::invalid_request("startup_id"))
    }
}

fn sorted_subkeys(key: &windows_registry::Key) -> Vec<String> {
    let mut names = enum_subkeys(key);
    names.sort_by_cached_key(|name| name.to_lowercase());
    names
}

fn enum_raw_values(key: &windows_registry::Key) -> Vec<(String, u32, Vec<u8>)> {
    let values = match key.values() {
        Ok(values) => values,
        Err(error) => {
            log::warn!("RegEnumValueW 枚举失败；镜像劫持列表可能不完整：{error}");
            return Vec::new();
        }
    };
    values
        .map(|(name, value)| (name, u32::from(value.ty()), value.as_ref().to_vec()))
        .collect()
}

fn raw_value_text(value_type: u32, data: &[u8]) -> String {
    if value_type == REG_SZ || value_type == REG_EXPAND_SZ {
        crate::windows::support::wide_ext::decode_utf16le_until_nul(data)
    } else {
        String::new()
    }
}

fn write_raw_value(
    key: &windows_registry::Key,
    name: &str,
    value_type: u32,
    data: &[u8],
) -> Result<(), BackendError> {
    crate::windows::storage::registry_ext::set_raw_value(key, name, value_type, data)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn hijack_registry_path(id: &str) -> Option<String> {
    let rest = strip_prefix(id, "hijack|")?;
    let parts: Vec<&str> = rest.splitn(4, '|').collect();
    match parts.first().copied() {
        Some("ifeo") if parts.len() == 3 => Some(format!(
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{}",
            parts[2]
        )),
        Some("lch") if parts.len() == 4 => {
            let path = lch_leaf_path(parts[1], parts[2], parts[3]);
            Some(format!("HKEY_LOCAL_MACHINE\\{path}"))
        }
        Some("lightweight") if parts.len() == 2 => Some(format!(
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Network\LightweightCallHandlers\{}",
            parts[1]
        )),
        Some("htmlfile") => {
            Some(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Htmlfile\Shell\Open\command".to_owned())
        }
        Some("apppath") if parts.len() == 3 => {
            let hive = registry_hive_name(parts[1])?;
            Some(format!(
                r"{hive}\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{}",
                parts[2]
            ))
        }
        _ => None,
    }
}

fn registry_hive_name(hive: &str) -> Option<&'static str> {
    match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some("HKEY_LOCAL_MACHINE"),
        "HKCU" | "HKEY_CURRENT_USER" => Some("HKEY_CURRENT_USER"),
        "HKCR" | "HKEY_CLASSES_ROOT" => Some("HKEY_CLASSES_ROOT"),
        "HKU" | "HKEY_USERS" => Some("HKEY_USERS"),
        "HKCC" | "HKEY_CURRENT_CONFIG" => Some("HKEY_CURRENT_CONFIG"),
        _ => None,
    }
}

fn registry_wow64_subkey(view: &str, subkey: &str) -> String {
    if view != "32" {
        return subkey.to_owned();
    }
    let lower = subkey.to_ascii_lowercase();
    if lower.starts_with("software\\") {
        format!("Software\\WOW6432Node\\{}", &subkey[9..])
    } else if lower == "software" {
        "Software\\WOW6432Node".to_owned()
    } else {
        subkey.to_owned()
    }
}

fn registry_key_path(hive: &str, view: &str, subkey: &str) -> Option<String> {
    let hive = registry_hive_name(hive)?;
    Some(format!("{hive}\\{}", registry_wow64_subkey(view, subkey)))
}

fn parse_registry_target(rest: &str) -> Option<(String, Option<String>)> {
    let parts: Vec<&str> = rest.splitn(4, '|').collect();
    if parts.len() < 3 {
        return None;
    }
    let path = registry_key_path(parts[0], parts[1], parts[2])?;
    let value = parts
        .get(3)
        .map(|value| (*value).to_owned())
        .filter(|value| !value.is_empty());
    Some((path, value))
}

/// 启动项（叶子）对应的注册表键路径与值名。
pub fn startup_registry_target(id: &str) -> Option<(String, Option<String>)> {
    parse_registry_target(strip_prefix(id, "startup|reg|")?)
}

/// 启动项分组对应的注册表键路径与可选值名。
pub fn startup_group_target(id: &str) -> Option<(String, Option<String>)> {
    parse_registry_target(strip_prefix(id, "startup-group|reg|")?)
}

pub fn startup_file_path(id: &str) -> Option<String> {
    strip_prefix(id, "startup|file|").map(str::to_owned)
}

/// 分组行显示的注册表路径文案转成完整 HKEY_ 开头的路径。
pub fn startup_group_registry_path(label: &str) -> Option<String> {
    let trimmed = label.trim();
    if let Some(rest) = trimmed.strip_prefix(r"HKLM\") {
        return Some(format!(r"HKEY_LOCAL_MACHINE\{rest}"));
    }
    if let Some(rest) = trimmed.strip_prefix(r"HKCU\") {
        return Some(format!(r"HKEY_CURRENT_USER\{rest}"));
    }
    if trimmed.starts_with(r"HKEY_LOCAL_MACHINE\")
        || trimmed.starts_with(r"HKEY_CURRENT_USER\")
        || trimmed.starts_with(r"HKEY_CLASSES_ROOT\")
        || trimmed.starts_with(r"HKEY_USERS\")
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{KEY_READ, KEY_WRITE, REG_SZ};

    fn test_key(name: &str) -> String {
        format!(
            r"Software\OpenSysViewStartupSelfTest_{}_{}",
            name,
            std::process::id()
        )
    }

    struct TestKeyGuard {
        key: String,
    }

    impl Drop for TestKeyGuard {
        fn drop(&mut self) {
            let _ = windows_registry::CURRENT_USER.remove_tree(&self.key);
        }
    }

    #[test]
    fn restored_item_keeps_order_across_refresh() {
        let node = |id: &str| TreeNode {
            id: Some(id.to_owned()),
            children: None,
            cells: vec![id.to_owned()],
            ..Default::default()
        };
        let mut nodes = vec![TreeNode {
            id: Some("group".into()),
            children: Some(vec![node("A"), node("C"), node("D"), node("B")]),
            ..Default::default()
        }];
        let mut orders = std::collections::HashMap::new();
        orders.insert(
            "group".to_owned(),
            vec!["A".into(), "B".into(), "C".into(), "D".into()],
        );
        apply_group_order(&mut nodes, &mut orders);
        let ids: Vec<&str> = nodes[0]
            .children
            .as_ref()
            .unwrap()
            .iter()
            .map(|child| child.id.as_deref().unwrap())
            .collect();
        assert_eq!(ids, vec!["A", "B", "C", "D"]);
    }

    #[test]
    fn disabled_items_keep_original_position() {
        let node = |id: &str| TreeNode {
            id: Some(id.to_owned()),
            children: None,
            cells: vec![id.to_owned()],
            ..Default::default()
        };
        let mut nodes = vec![TreeNode {
            id: Some("group".into()),
            children: Some(vec![node("A"), node("C"), node("D")]),
            ..Default::default()
        }];
        let entry = DisabledStartup {
            id: "B".into(),
            group_id: "group".into(),
            cells: vec!["B".into()],
            icon: String::new(),
            source: DisabledStartupSource::File {
                path: String::new(),
                backup: String::new(),
            },
            order: 1,
            prev_id: Some("A".into()),
            next_id: Some("C".into()),
        };
        merge_disabled_startup(&mut nodes, &[entry]);
        let ids: Vec<&str> = nodes[0]
            .children
            .as_ref()
            .unwrap()
            .iter()
            .map(|child| child.id.as_deref().unwrap())
            .collect();
        assert_eq!(ids, vec!["A", "B", "C", "D"]);
        assert_eq!(
            nodes[0].children.as_ref().unwrap()[1].row_class.as_deref(),
            Some("row-gray")
        );
    }

    #[test]
    fn startup_registry_targets_parse_key_and_value() {
        let (path, value) = startup_registry_target(
            r"startup|reg|HKLM|64|Software\Microsoft\Windows\CurrentVersion\Run|SecurityHealth",
        )
        .expect("target");
        assert_eq!(
            path,
            r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run"
        );
        assert_eq!(value.as_deref(), Some("SecurityHealth"));

        let (path, value) = startup_registry_target(
            r"startup|reg|HKLM|32|Software\Microsoft\Windows\CurrentVersion\Run|Legacy",
        )
        .expect("target");
        assert_eq!(
            path,
            r"HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
        );
        assert_eq!(value.as_deref(), Some("Legacy"));

        let (path, value) = startup_group_target(
            r"startup-group|reg|HKLM|64|SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Userinit",
        )
        .expect("target");
        assert_eq!(
            path,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        );
        assert_eq!(value.as_deref(), Some("Userinit"));
        assert_eq!(
            startup_group_registry_path(
                r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\AlternateShell"
            ),
            Some(
                r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot\AlternateShell"
                    .into()
            )
        );
    }

    #[test]
    fn startup_tree_contains_reference_groups() {
        let groups = startup_tree().expect("startup tree");
        assert_eq!(groups.len(), 19);
        assert!(groups.iter().any(|group| {
            group.id.as_deref()
                == Some(
                    r"startup-group|reg|HKLM|64|SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Userinit",
                )
        }));
        assert!(groups.iter().any(|group| {
            group.id.as_deref()
                == Some(
                    r"startup-group|reg|HKLM|64|SYSTEM\CurrentControlSet\Control\SafeBoot|AlternateShell",
                )
        }));
        assert!(
            groups
                .iter()
                .any(|group| { group.id.as_deref() == Some("startup-group|folder|user") })
        );
    }

    #[test]
    fn delete_startup_item_removes_registry_value() {
        let key_path = test_key("delete_reg");
        let _guard = TestKeyGuard {
            key: key_path.clone(),
        };
        let key = create_registry_key(
            windows_registry::CURRENT_USER,
            &key_path,
            KEY_WRITE | KEY_READ,
            KEY_WOW64_64KEY,
        )
        .expect("create test key");
        let data: Vec<u16> = "cmd.exe\0".encode_utf16().collect();
        let bytes: Vec<u8> = data.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        key.set_bytes("probe", windows_registry::Type::String, &bytes)
            .expect("set probe value");

        let id = format!("startup|reg|HKCU|64|{key_path}|probe");
        delete_startup_item(&id).expect("delete startup value");

        let key = open_key(
            windows_registry::CURRENT_USER,
            &key_path,
            KEY_READ,
            KEY_WOW64_64KEY,
        )
        .expect("open test key after delete");
        let error = key
            .get_value("probe")
            .expect_err("deleted probe value should be missing");
        assert_eq!(error.code().0, 0x8007_0002u32 as i32);
    }

    #[test]
    fn disable_and_restore_startup_registry_value() {
        let key_path = test_key("restore_reg");
        let _guard = TestKeyGuard {
            key: key_path.clone(),
        };
        let key = create_registry_key(
            windows_registry::CURRENT_USER,
            &key_path,
            KEY_WRITE | KEY_READ,
            KEY_WOW64_64KEY,
        )
        .expect("create test key");
        let data: Vec<u16> = "cmd.exe /selftest\0".encode_utf16().collect();
        let bytes: Vec<u8> = data.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        key.set_bytes("probe", windows_registry::Type::String, &bytes)
            .expect("set probe value");

        let id = format!("startup|reg|HKCU|64|{key_path}|probe");
        let entry = disable_startup_item(&id).expect("disable startup value");
        assert_eq!(entry.cells.first().map(String::as_str), Some("probe"));
        let key = open_key(
            windows_registry::CURRENT_USER,
            &key_path,
            KEY_READ,
            KEY_WOW64_64KEY,
        )
        .expect("open test key after disable");
        let error = key
            .get_value("probe")
            .expect_err("deleted probe value should be missing");
        assert_eq!(error.code().0, 0x8007_0002u32 as i32);

        restore_startup_item(&entry).expect("restore startup value");
        let key = open_key(
            windows_registry::CURRENT_USER,
            &key_path,
            KEY_READ,
            KEY_WOW64_64KEY,
        )
        .expect("open test key after restore");
        let (kind, restored) = query_raw_value(&key, "probe").expect("restored value");
        assert_eq!(kind, REG_SZ);
        assert_eq!(
            crate::windows::support::wide_ext::decode_utf16le_until_nul(&restored),
            "cmd.exe /selftest"
        );
    }

    #[test]
    fn disable_and_restore_startup_file() {
        let path = std::env::temp_dir().join(format!(
            "opensysview_startup_restore_{}.tmp",
            std::process::id()
        ));
        std::fs::write(&path, b"startup-file-content").expect("write test file");
        let id = format!("startup|file|{}", path.display());
        let entry = disable_startup_item(&id).expect("disable startup file");
        assert!(!path.exists());
        restore_startup_item(&entry).expect("restore startup file");
        assert_eq!(
            std::fs::read(&path).expect("read restored file"),
            b"startup-file-content"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn delete_startup_item_removes_file() {
        let path = std::env::temp_dir().join(format!(
            "opensysview_startup_selftest_{}.tmp",
            std::process::id()
        ));
        std::fs::write(&path, b"test").expect("write test file");
        let id = format!("startup|file|{}", path.display());
        delete_startup_item(&id).expect("delete startup file");
        assert!(!path.exists());
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod hijack_tests {
    use super::*;
    use windows_sys::Win32::System::Registry::{KEY_READ, KEY_WRITE, REG_SZ};

    struct AppPathTestGuard {
        path: String,
    }

    impl Drop for AppPathTestGuard {
        fn drop(&mut self) {
            let _ = delete_registry_tree_root(
                windows_registry::CURRENT_USER,
                &self.path,
                KEY_WOW64_64KEY,
            );
        }
    }

    #[test]
    fn hijack_tree_matches_reference_structure() {
        let groups = hijack_tree().expect("hijack tree");
        assert_eq!(groups.len(), 5);
        assert_eq!(
            groups[0].cells.first().map(String::as_str),
            Some(
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
            )
        );
        assert_eq!(
            groups[1].cells.first().map(String::as_str),
            Some(
                r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Network\LightweightCallHandlers"
            )
        );
        assert_eq!(
            groups[2].cells.first().map(String::as_str),
            Some(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Htmlfile\Shell\Open")
        );
        assert_eq!(
            groups[3].cells.first().map(String::as_str),
            Some(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths")
        );
        assert_eq!(
            groups[4].cells.first().map(String::as_str),
            Some(r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths")
        );
        for child in groups[1].children.as_deref().unwrap_or(&[]) {
            assert!(
                matches!(
                    child.cells.get(1).map(String::as_str),
                    Some("LCH EXE" | "LCH DLL")
                ),
                "unexpected LCH type: {:?}",
                child.cells
            );
            assert!(
                child
                    .id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("hijack|lch|"))
            );
        }
        for group in &groups[3..] {
            for child in group.children.as_deref().unwrap_or(&[]) {
                let path = child.cells.get(2).map(String::as_str).unwrap_or("");
                assert!(!path.is_empty(), "empty path in {:?}", child.cells);
                assert!(
                    !path.starts_with("HKLM\\") && !path.starts_with("HKCU\\"),
                    "fallback registry path leaked into App Paths: {:?}",
                    child.cells
                );
            }
        }
        assert!(
            groups[2]
                .children
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .all(
                    |child| child.cells.get(1).map(String::as_str) == Some("Htmlfile Open Command")
                )
        );
    }

    #[test]
    fn disable_and_restore_hijack_apppath() {
        let subkey = format!("OpenSysViewHijackSelfTest_{}.exe", std::process::id());
        let path = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{subkey}");
        let _guard = AppPathTestGuard { path: path.clone() };
        let key = create_registry_key(
            windows_registry::CURRENT_USER,
            &path,
            KEY_WRITE | KEY_READ,
            KEY_WOW64_64KEY,
        )
        .expect("create test App Paths key");
        let data: Vec<u16> = r"C:\Windows\System32\cmd.exe"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let bytes: Vec<u8> = data.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        key.set_bytes("", windows_registry::Type::String, &bytes)
            .expect("set default value");

        let id = format!("hijack|apppath|HKCU|{subkey}");
        let entry = disable_hijack_item(&id).expect("disable hijack app path");
        assert!(
            open_key(
                windows_registry::CURRENT_USER,
                &path,
                KEY_READ,
                KEY_WOW64_64KEY
            )
            .is_err()
        );

        restore_hijack_item(&entry).expect("restore hijack app path");
        let key = open_key(
            windows_registry::CURRENT_USER,
            &path,
            KEY_READ,
            KEY_WOW64_64KEY,
        )
        .expect("reopen restored App Paths key");
        let (kind, restored) = query_raw_value(&key, "").expect("restored default value");
        assert_eq!(kind, REG_SZ);
        assert_eq!(
            crate::windows::support::wide_ext::decode_utf16le_until_nul(&restored),
            r"C:\Windows\System32\cmd.exe"
        );
        let name = delete_hijack_item(&id).expect("delete hijack app path");
        assert_eq!(name, subkey);
        assert!(
            open_key(
                windows_registry::CURRENT_USER,
                &path,
                KEY_READ,
                KEY_WOW64_64KEY
            )
            .is_err()
        );
    }
}
