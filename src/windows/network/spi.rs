//! Winsock SPI（Service Provider Interface）目录列表与备份/恢复/移除。

use crate::application::error::BackendError;
use crate::windows::process::process_details::{VersionInfo, version_info_cached};
use crate::windows::{expand_windows_env, is_microsoft_company};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Networking::WinSock::{
    SOCKET_ERROR, WSAENOBUFS, WSAPROTOCOL_INFOW, WSCEnumProtocols, WSCEnumProtocols32,
    WSCGetProviderPath, WSCGetProviderPath32,
};
use windows_sys::Win32::System::Registry::{
    KEY_ALL_ACCESS, KEY_CREATE_SUB_KEY, KEY_READ, KEY_WRITE,
};

const ENTRIES_32: &str =
    r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries";
const ENTRIES_64: &str =
    r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64";

pub struct SpiList {
    pub rows: Vec<Vec<String>>,
    pub row_classes: Vec<Option<&'static str>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpiAction {
    Remove { is_64: bool, id: u32 },
    BackupAll,
    RestoreAll,
}

impl SpiAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Remove { .. } => "移除SPI",
            Self::BackupAll => "备份所有SPI",
            Self::RestoreAll => "恢复所有SPI",
        }
    }
}

fn wide_field(field: &[u16]) -> String {
    let len = field.iter().position(|ch| *ch == 0).unwrap_or(field.len());
    String::from_utf16_lossy(&field[..len])
}

type GuidKey = (u32, u16, u16, [u8; 8]);

fn guid_key(guid: &windows_sys::core::GUID) -> GuidKey {
    (guid.data1, guid.data2, guid.data3, guid.data4)
}

/// PackedCatalogItem：260 字节 provider 路径前缀 + WSAPROTOCOL_INFOW（dwCatalogEntryId 偏移 36）。
const PACKED_PROVIDER_PATH_BYTES: usize = 260;
const PACKED_CATALOG_ID_OFFSET: usize = PACKED_PROVIDER_PATH_BYTES + 36;

fn packed_catalog_id(bytes: &[u8]) -> Option<u32> {
    let raw = bytes.get(PACKED_CATALOG_ID_OFFSET..PACKED_CATALOG_ID_OFFSET + 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn enumerate_protocols(native_64: bool) -> Result<Vec<WSAPROTOCOL_INFOW>, BackendError> {
    let mut length = 0u32;
    let mut errno = 0i32;
    let call = |buffer: *mut WSAPROTOCOL_INFOW, size: &mut u32, err: &mut i32| unsafe {
        if native_64 {
            WSCEnumProtocols(ptr::null(), buffer, size, err)
        } else {
            WSCEnumProtocols32(ptr::null(), buffer, size, err)
        }
    };
    let first = call(ptr::null_mut(), &mut length, &mut errno);
    if first == SOCKET_ERROR && errno != WSAENOBUFS {
        return Err(BackendError::from_raw_os_error(errno));
    }
    let count = (length as usize)
        .div_ceil(size_of::<WSAPROTOCOL_INFOW>())
        .max(1);
    let mut buffer = vec![WSAPROTOCOL_INFOW::default(); count];
    let mut size = (buffer.len() * size_of::<WSAPROTOCOL_INFOW>()) as u32;
    let returned = call(buffer.as_mut_ptr(), &mut size, &mut errno);
    if returned == SOCKET_ERROR {
        return Err(BackendError::from_raw_os_error(errno));
    }
    buffer.truncate(returned.max(0) as usize);
    Ok(buffer)
}

fn provider_path(
    provider_id: &windows_sys::core::GUID,
    native_64: bool,
    cache: &mut HashMap<(bool, GuidKey), String>,
) -> String {
    let key = (native_64, guid_key(provider_id));
    if let Some(path) = cache.get(&key) {
        return path.clone();
    }
    let mut buffer = vec![0u16; 1024];
    let mut length = buffer.len() as i32;
    let mut errno = 0i32;
    let status = unsafe {
        if native_64 {
            WSCGetProviderPath(provider_id, buffer.as_mut_ptr(), &mut length, &mut errno)
        } else {
            WSCGetProviderPath32(provider_id, buffer.as_mut_ptr(), &mut length, &mut errno)
        }
    };
    let path = if status == 0 {
        let len = (length.max(0) as usize).min(buffer.len());
        let raw = String::from_utf16_lossy(&buffer[..len]);
        let raw = raw.trim_end_matches('\0');
        expand_windows_env(raw).trim().to_owned()
    } else {
        String::new()
    };
    let path = if path.is_empty() {
        "-".to_owned()
    } else {
        path
    };
    cache.insert(key, path.clone());
    path
}

fn collect_family(
    native_64: bool,
    path_cache: &mut HashMap<(bool, GuidKey), String>,
    version_cache: &mut HashMap<String, VersionInfo>,
) -> Result<(Vec<Vec<String>>, Vec<Option<&'static str>>), BackendError> {
    let mut entries = enumerate_protocols(native_64)?;
    entries.sort_by_key(|entry| entry.dwCatalogEntryId);
    let type_label = if native_64 { "Protocol64" } else { "Protocol" };
    let mut rows = Vec::with_capacity(entries.len());
    let mut classes = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = provider_path(&entry.ProviderId, native_64, path_cache);
        let info = if path == "-" {
            VersionInfo::default()
        } else {
            version_info_cached(version_cache, &path).clone()
        };
        let company = if info.company.trim().is_empty() {
            "-".to_owned()
        } else {
            info.company
        };
        let description = if info.description.trim().is_empty() {
            "-".to_owned()
        } else {
            info.description
        };
        let class = if !is_microsoft_company(&company) {
            Some("row-yellow")
        } else {
            None
        };
        rows.push(vec![
            type_label.to_owned(),
            format!("{:011}", entry.dwCatalogEntryId),
            wide_field(&entry.szProtocol),
            path,
            company,
            description,
        ]);
        classes.push(class);
    }
    Ok((rows, classes))
}

/// 枚举 32 位和 64 位 Winsock SPI 目录条目（用户态，不依赖内核驱动）。
pub fn rows() -> Result<SpiList, BackendError> {
    let mut path_cache = HashMap::new();
    let mut version_cache = HashMap::new();
    let (mut rows, mut classes) = collect_family(false, &mut path_cache, &mut version_cache)?;
    let (mut rows64, mut classes64) = collect_family(true, &mut path_cache, &mut version_cache)?;
    rows.append(&mut rows64);
    classes.append(&mut classes64);
    Ok(SpiList {
        rows,
        row_classes: classes,
    })
}

fn entries_path(is_64: bool) -> &'static str {
    if is_64 { ENTRIES_64 } else { ENTRIES_32 }
}

fn open_key(subkey: &str, access: u32) -> Result<windows_registry::Key, BackendError> {
    crate::windows::storage::registry_ext::open_key(
        windows_registry::LOCAL_MACHINE,
        subkey,
        access,
        crate::windows::storage::registry_ext::VIEW_DEFAULT,
    )
    .map_err(|error| BackendError::other(error.to_string()))
}

fn open_key_optional(
    subkey: &str,
    access: u32,
) -> Result<Option<windows_registry::Key>, BackendError> {
    crate::windows::storage::registry_ext::open_key_optional(
        windows_registry::LOCAL_MACHINE,
        subkey,
        access,
        crate::windows::storage::registry_ext::VIEW_DEFAULT,
    )
    .map_err(|error| BackendError::other(error.to_string()))
}

fn enum_subkeys(key: &windows_registry::Key) -> Result<Vec<String>, BackendError> {
    let mut names = Vec::new();
    for name in key
        .keys()
        .map_err(|error| BackendError::other(error.to_string()))?
    {
        names.push(name);
    }
    Ok(names)
}

fn query_raw(key: &windows_registry::Key, name: &str) -> Option<(u32, Vec<u8>)> {
    crate::windows::storage::registry_ext::get_raw_value(key, name)
        .ok()
        .flatten()
}

#[derive(Serialize, Deserialize)]
struct BackupEntry {
    name: String,
    packed: String,
    protocol_name: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct SpiBackup {
    version: u32,
    entries32: Vec<BackupEntry>,
    entries64: Vec<BackupEntry>,
}

fn read_backup_entries(is_64: bool) -> Result<Vec<BackupEntry>, BackendError> {
    let Some(key) = open_key_optional(entries_path(is_64), KEY_READ)? else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    for name in enum_subkeys(&key)? {
        let child = key
            .open(&name)
            .map_err(|error| BackendError::other(error.to_string()))?;
        let packed = query_raw(&child, "PackedCatalogItem");
        let protocol_name = query_raw(&child, "ProtocolName").map(|(kind, data)| {
            if kind == u32::from(windows_registry::Type::String) {
                crate::windows::support::wide_ext::decode_utf16le_until_nul(&data)
            } else {
                String::new()
            }
        });
        if let Some((_, data)) = packed {
            entries.push(BackupEntry {
                name,
                packed: hex::encode(data),
                protocol_name,
            });
        }
    }
    Ok(entries)
}

fn backup_path() -> std::path::PathBuf {
    crate::services::config::config_path().with_file_name("spi_backup.json")
}

/// 备份 32/64 位 SPI 目录到 `%APPDATA%\OpenSysView\spi_backup.json`。
pub fn backup_all() -> Result<usize, BackendError> {
    let entries32 = read_backup_entries(false)?;
    let entries64 = read_backup_entries(true)?;
    let count = entries32.len() + entries64.len();
    let backup = SpiBackup {
        version: 1,
        entries32,
        entries64,
    };
    let path = backup_path();
    let data = serde_json::to_vec_pretty(&backup)
        .map_err(|error| BackendError::Parse(error.to_string()))?;
    crate::services::atomic_file::atomic_write(&path, &data)
        .map_err(|error| BackendError::io("write SPI backup", error))?;
    Ok(count)
}

fn write_value(
    key: &windows_registry::Key,
    name: &str,
    kind: u32,
    data: &[u8],
) -> Result<(), BackendError> {
    crate::windows::storage::registry_ext::set_raw_value(key, name, kind, data)
        .map_err(|error| BackendError::other(error.to_string()))
}

fn replace_backup_entries(is_64: bool, entries: &[BackupEntry]) -> Result<usize, BackendError> {
    let path = entries_path(is_64);
    if let Err(error) = crate::windows::storage::registry_ext::remove_tree_if_exists(
        windows_registry::LOCAL_MACHINE,
        path,
    ) {
        return Err(BackendError::other(error.to_string()));
    }
    let key = windows_registry::LOCAL_MACHINE
        .options()
        .access(KEY_WRITE | KEY_CREATE_SUB_KEY | KEY_READ)
        .create()
        .open(path)
        .map_err(|error| BackendError::other(error.to_string()))?;
    let mut restored = 0usize;
    for entry in entries {
        let child = key
            .options()
            .access(KEY_WRITE)
            .create()
            .open(&entry.name)
            .map_err(|error| BackendError::other(error.to_string()))?;
        let packed =
            hex::decode(&entry.packed).map_err(|error| BackendError::other(error.to_string()))?;
        child
            .set_bytes("PackedCatalogItem", windows_registry::Type::Bytes, &packed)
            .map_err(|error| BackendError::other(error.to_string()))?;
        if let Some(name) = entry.protocol_name.as_deref() {
            let data = crate::windows::support::wide_ext::utf16z_bytes(name);
            write_value(
                &child,
                "ProtocolName",
                u32::from(windows_registry::Type::String),
                &data,
            )?;
        }
        restored += 1;
    }
    Ok(restored)
}

fn write_backup_entries(is_64: bool, entries: &[BackupEntry]) -> Result<usize, BackendError> {
    let previous = read_backup_entries(is_64)?;
    match replace_backup_entries(is_64, entries) {
        Ok(restored) => Ok(restored),
        Err(error) => {
            if let Err(rollback_error) = replace_backup_entries(is_64, &previous) {
                return Err(BackendError::other(format!(
                    "{error}（回滚失败：{rollback_error}）"
                )));
            }
            Err(BackendError::other(format!("{error}（已恢复原 SPI 目录）")))
        }
    }
}

/// 从备份文件恢复全部 SPI 目录条目。
pub fn restore_all() -> Result<usize, BackendError> {
    let data = std::fs::read_to_string(backup_path())
        .map_err(|error| BackendError::io("filesystem", error))?;
    let backup: SpiBackup =
        serde_json::from_str(&data).map_err(|error| BackendError::Parse(error.to_string()))?;
    if backup.entries32.is_empty() && backup.entries64.is_empty() {
        return Err(BackendError::invalid_request("spi_backup"));
    }
    let previous32 = read_backup_entries(false)?;
    let previous64 = read_backup_entries(true)?;
    match write_backup_entries(false, &backup.entries32).and_then(|restored32| {
        write_backup_entries(true, &backup.entries64).map(|restored64| restored32 + restored64)
    }) {
        Ok(restored) => Ok(restored),
        Err(error) => {
            let rollback32 = replace_backup_entries(false, &previous32);
            let rollback64 = replace_backup_entries(true, &previous64);
            if rollback32.is_ok() && rollback64.is_ok() {
                Err(BackendError::other(format!("{error}（已恢复原 SPI 目录）")))
            } else {
                Err(BackendError::other(format!(
                    "{error}（回滚失败：32位={:?}, 64位={:?}）",
                    rollback32.err(),
                    rollback64.err()
                )))
            }
        }
    }
}

fn find_entry_subkey(is_64: bool, id: u32) -> Result<Option<String>, BackendError> {
    let Some(key) = open_key_optional(entries_path(is_64), KEY_READ)? else {
        return Ok(None);
    };
    for name in enum_subkeys(&key)? {
        let Ok(child) = key.open(&name) else {
            continue;
        };
        if let Some((_, bytes)) = query_raw(&child, "PackedCatalogItem")
            && packed_catalog_id(&bytes) == Some(id)
        {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// 移除指定 SPI 目录条目（删除对应注册表 Catalog_Entries 子键）。
pub fn remove_entry(is_64: bool, id: u32) -> Result<(), BackendError> {
    let Some(subkey) = find_entry_subkey(is_64, id)? else {
        return Err(BackendError::not_found("spi_entry"));
    };
    let key = open_key(entries_path(is_64), KEY_ALL_ACCESS)?;
    key.remove_tree(&subkey)
        .map_err(|error| BackendError::other(error.to_string()))
}

/// 返回指定 SPI 条目在注册表中的完整路径，供“转到注册表”定位。
pub fn entry_registry_path(is_64: bool, id: u32) -> Result<String, BackendError> {
    let subkey =
        find_entry_subkey(is_64, id)?.ok_or_else(|| BackendError::not_found("spi_entry"))?;
    Ok(format!(
        r"HKEY_LOCAL_MACHINE\{}\{}",
        entries_path(is_64),
        subkey
    ))
}
