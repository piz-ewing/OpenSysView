//! Windows Filtering Platform（用户态 API）：枚举/删除过滤器，以及按进程可执行文件路径阻断网络访问。

use crate::application::error::BackendError;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use windows::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_FLAG_CALLOUT, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_MATCH_EQUAL,
    FWP_UINT8, FWPM_ACTION0, FWPM_CALLOUT0, FWPM_CONDITION_ALE_APP_ID, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_NONE, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmCalloutGetByKey0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0,
    FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, PCWSTR, PWSTR};

fn status_error(api: &'static str, status: u32) -> BackendError {
    // Fwpm* returns HRESULT-style WFP statuses (e.g. FWP_E_FILTER_NOT_FOUND = 0x80320003);
    // keep small Win32 error codes distinct so both map to the right presenter category.
    if status & 0x8000_0000 != 0 {
        BackendError::Hresult {
            api,
            code: status as i32,
        }
    } else {
        BackendError::Win32 { api, code: status }
    }
}

fn error_text(status: u32) -> BackendError {
    status_error("WFP", status)
}

fn context_error(api: &'static str, status: u32) -> BackendError {
    status_error(api, status)
}

struct WfpEngine(HANDLE);

impl WfpEngine {
    fn open() -> Result<Self, BackendError> {
        let session = FWPM_SESSION0::default();
        let mut handle = HANDLE::default();
        let status =
            unsafe { FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, Some(&session), &mut handle) };
        if status != 0 {
            return Err(error_text(status));
        }
        Ok(Self(handle))
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn guid_text(guid: &GUID) -> String {
    uuid::Uuid::from_fields(guid.data1, guid.data2, guid.data3, &guid.data4)
        .hyphenated()
        .to_string()
}

unsafe fn wide_string(value: PWSTR) -> String {
    if value.0.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *value.0.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(value.0, len))
    }
}

fn callout_id_for(
    engine: HANDLE,
    key: &GUID,
    cache: &mut HashMap<GUID, Option<u32>>,
) -> Option<u32> {
    let cache_key = *key;
    if let Some(cached) = cache.get(&cache_key) {
        return *cached;
    }
    let mut callout: *mut FWPM_CALLOUT0 = ptr::null_mut();
    let status = unsafe { FwpmCalloutGetByKey0(engine, key, &mut callout) };
    let result = if status == 0 && !callout.is_null() {
        Some(unsafe { (*callout).calloutId })
    } else {
        None
    };
    if !callout.is_null() {
        let mut raw = callout as *mut c_void;
        unsafe { FwpmFreeMemory0(&mut raw) };
    }
    cache.insert(cache_key, result);
    result
}

/// Enumerate WFP filters (including boot-time and disabled entries). Columns:
/// FilterId, CalloutId/Action, CalloutKey, Name, Description. Callout filters
/// resolve their CalloutId; Permit/Block and other terminal actions keep the
/// action in the second column and "-" as the key.
pub fn filter_rows() -> Result<Vec<Vec<String>>, BackendError> {
    let engine = WfpEngine::open()?;
    let mut enum_handle = HANDLE::default();
    let status = unsafe { FwpmFilterCreateEnumHandle0(engine.0, None, &mut enum_handle) };
    if status != 0 {
        return Err(error_text(status));
    }
    let mut rows = Vec::new();
    let mut callout_cache: HashMap<GUID, Option<u32>> = HashMap::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
        let mut returned = 0u32;
        let status =
            unsafe { FwpmFilterEnum0(engine.0, enum_handle, 128, &mut entries, &mut returned) };
        if status != 0 {
            unsafe {
                FwpmFilterDestroyEnumHandle0(engine.0, enum_handle);
            }
            return Err(error_text(status));
        }
        if returned == 0 {
            break;
        }
        if !entries.is_null() {
            let slice = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            for &filter_ptr in slice {
                if filter_ptr.is_null() {
                    continue;
                }
                let filter = unsafe { &*filter_ptr };
                let action_kind = filter.action.r#type.0;
                let (callout_id, callout_key) = if action_kind & FWP_ACTION_FLAG_CALLOUT != 0 {
                    let key = unsafe { filter.action.Anonymous.calloutKey };
                    filter_action_columns(action_kind, callout_id_for(engine.0, &key, &mut callout_cache), key)
                } else {
                    filter_action_columns(action_kind, None, GUID::default())
                };
                let (name, description) = unsafe {
                    let display = &filter.displayData;
                    let name = wide_string(display.name);
                    let description = wide_string(display.description);
                    (
                        if name.is_empty() { "-".into() } else { name },
                        if description.is_empty() {
                            "-".into()
                        } else {
                            description
                        },
                    )
                };
                rows.push(vec![
                    format!("0x{:X}", filter.filterId),
                    callout_id,
                    callout_key,
                    name,
                    description,
                ]);
            }
            let mut raw = entries as *mut c_void;
            unsafe { FwpmFreeMemory0(&mut raw) };
        }
        // FwpmFilterEnum0 可能在还有剩余过滤器时返回少于请求数量的批次，
        // 因此只能以 returned == 0 作为枚举结束条件。
    }
    unsafe {
        FwpmFilterDestroyEnumHandle0(engine.0, enum_handle);
    }
    rows.sort_by(|left, right| {
        left.get(0)
            .cmp(&right.get(0))
            .then_with(|| left.get(3).cmp(&right.get(3)))
    });
    Ok(rows)
}

fn filter_action_columns(
    action_kind: u32,
    callout_id: Option<u32>,
    callout_key: GUID,
) -> (String, String) {
    if action_kind & FWP_ACTION_FLAG_CALLOUT != 0 {
        let id = callout_id
            .map(|id| format!("0x{id:X}"))
            .unwrap_or_else(|| "-".into());
        return (id, guid_text(&callout_key));
    }
    let action = if action_kind == FWP_ACTION_BLOCK.0 {
        "BLOCK".to_owned()
    } else if action_kind == FWP_ACTION_PERMIT.0 {
        "PERMIT".to_owned()
    } else {
        format!("ACTION_0x{action_kind:X}")
    };
    (action, "-".into())
}

const BLOCK_LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

const BLOCK_SUBLAYER_KEY: GUID = GUID::from_u128(0xC105EA4B_0001_4E57_9A1C_7E3D5B2F8A11);

fn block_filter_key(path: &str, layer: &GUID) -> GUID {
    let mut hasher = Sha256::new();
    hasher.update(b"OpenSysView WFP Block\0");
    hasher.update(path.to_ascii_lowercase().as_bytes());
    hasher.update(layer.data1.to_be_bytes());
    hasher.update(layer.data2.to_be_bytes());
    hasher.update(layer.data3.to_be_bytes());
    hasher.update(layer.data4);
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    GUID::from_u128(u128::from_be_bytes(bytes))
}

fn block_filter_keys(path: &str) -> [GUID; BLOCK_LAYERS.len()] {
    let mut keys = [GUID::default(); BLOCK_LAYERS.len()];
    for (index, layer) in BLOCK_LAYERS.iter().enumerate() {
        keys[index] = block_filter_key(path, layer);
    }
    keys
}

fn ensure_block_sublayer(engine: &WfpEngine) -> Result<(), BackendError> {
    let mut name = wide_units("OpenSysView WFP Block");
    let mut description = wide_units("OpenSysView process network access blocking");
    let mut sublayer = FWPM_SUBLAYER0::default();
    sublayer.subLayerKey = BLOCK_SUBLAYER_KEY;
    sublayer.displayData.name = PWSTR::from_raw(name.as_mut_ptr());
    sublayer.displayData.description = PWSTR::from_raw(description.as_mut_ptr());
    sublayer.weight = 0xFFFF;
    let status = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, None) };
    if status == 0 || status == FWP_E_ALREADY_EXISTS.0 as u32 {
        Ok(())
    } else {
        Err(context_error("FwpmSubLayerAdd0", status))
    }
}

fn wide_units(value: &str) -> Vec<u16> {
    crate::windows::wide(value)
}

struct WfpAppIdGuard(*mut FWP_BYTE_BLOB);

impl Drop for WfpAppIdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut raw = self.0 as *mut c_void;
            unsafe { FwpmFreeMemory0(&mut raw) };
        }
    }
}

fn delete_block_filters(engine: &WfpEngine, path: &str) -> Result<usize, BackendError> {
    let mut removed = 0usize;
    for key in block_filter_keys(path) {
        let status = unsafe { FwpmFilterDeleteByKey0(engine.0, &key) };
        if status == 0 {
            removed += 1;
        } else if status != FWP_E_FILTER_NOT_FOUND.0 as u32 {
            log::warn!("删除 WFP 阻断过滤器失败：{}", error_text(status));
            return Err(error_text(status));
        }
    }
    Ok(removed)
}

fn block_filter_ids(engine: &WfpEngine) -> Result<Vec<u64>, BackendError> {
    let mut enum_handle = HANDLE::default();
    let status = unsafe { FwpmFilterCreateEnumHandle0(engine.0, None, &mut enum_handle) };
    if status != 0 {
        return Err(error_text(status));
    }
    let mut ids = Vec::new();
    let result = (|| -> Result<(), BackendError> {
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
            let mut returned = 0u32;
            let status =
                unsafe { FwpmFilterEnum0(engine.0, enum_handle, 128, &mut entries, &mut returned) };
            if status != 0 {
                return Err(error_text(status));
            }
            if returned == 0 {
                break;
            }
            if !entries.is_null() {
                let slice = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
                for &filter_ptr in slice {
                    if filter_ptr.is_null() {
                        continue;
                    }
                    let filter = unsafe { &*filter_ptr };
                    if filter.subLayerKey == BLOCK_SUBLAYER_KEY {
                        ids.push(filter.filterId);
                    }
                }
                let mut raw = entries as *mut c_void;
                unsafe { FwpmFreeMemory0(&mut raw) };
            }
        }
        Ok(())
    })();
    unsafe { FwpmFilterDestroyEnumHandle0(engine.0, enum_handle) };
    result?;
    Ok(ids)
}

fn remove_block_sublayer_if_empty(engine: &WfpEngine) {
    let empty = match block_filter_ids(engine) {
        Ok(ids) => ids.is_empty(),
        Err(error) => {
            log::warn!("无法枚举 OpenSysView WFP 过滤器：{error}");
            return;
        }
    };
    if !empty {
        return;
    }
    let status = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &BLOCK_SUBLAYER_KEY) };
    if status != 0 && status != FWP_E_SUBLAYER_NOT_FOUND.0 as u32 {
        log::warn!("删除 OpenSysView WFP 子层失败：{}", error_text(status));
    }
}

fn with_wfp_transaction<T>(
    engine: &WfpEngine,
    action: impl FnOnce() -> Result<T, BackendError>,
) -> Result<T, BackendError> {
    let status = unsafe { FwpmTransactionBegin0(engine.0, 0) };
    if status != 0 {
        return Err(context_error("FwpmTransactionBegin0", status));
    }
    match action() {
        Ok(value) => {
            let status = unsafe { FwpmTransactionCommit0(engine.0) };
            if status == 0 {
                Ok(value)
            } else {
                let abort = unsafe { FwpmTransactionAbort0(engine.0) };
                if abort != 0 {
                    log::warn!(
                        "FwpmTransactionAbort0 failed after commit failure: {}",
                        error_text(abort)
                    );
                }
                Err(context_error("FwpmTransactionCommit0", status))
            }
        }
        Err(error) => {
            let abort = unsafe { FwpmTransactionAbort0(engine.0) };
            if abort != 0 {
                log::warn!(
                    "FwpmTransactionAbort0 failed: {} (original: {error})",
                    error_text(abort)
                );
            }
            Err(error)
        }
    }
}

/// 按进程可执行文件路径添加应用层 WFP 阻断过滤器（出站连接与入站接受，IPv4/IPv6）。
/// 过滤器使用独立高权重子层，返回创建的过滤器数量；重复调用会在事务中替换旧规则。
pub fn block_network_access(path: &str) -> Result<usize, BackendError> {
    let path = path.trim();
    if path.is_empty() {
        return Err(BackendError::invalid_request("process_path"));
    }
    if !std::path::Path::new(path).is_file() {
        return Err(BackendError::other(format!("进程可执行文件不存在: {path}")));
    }
    let engine = WfpEngine::open()?;
    let path_wide = wide_units(path);
    let mut app_id_ptr: *mut FWP_BYTE_BLOB = ptr::null_mut();
    let status =
        unsafe { FwpmGetAppIdFromFileName0(PCWSTR::from_raw(path_wide.as_ptr()), &mut app_id_ptr) };
    if status != 0 || app_id_ptr.is_null() {
        return Err(context_error("FwpmGetAppIdFromFileName0", status));
    }
    let _app_id_guard = WfpAppIdGuard(app_id_ptr);
    ensure_block_sublayer(&engine)?;
    let file_name = std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path);
    let mut display_name = wide_units(&format!("OpenSysView WFP Block: {file_name}"));
    let mut description = wide_units(&format!("Block network access for {path} (OpenSysView)"));
    let result = with_wfp_transaction(&engine, || {
        delete_block_filters(&engine, path)?;
        let mut created = 0usize;
        for layer in BLOCK_LAYERS {
            let key = block_filter_key(path, &layer);
            let mut condition = FWPM_FILTER_CONDITION0::default();
            condition.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            condition.matchType = FWP_MATCH_EQUAL;
            condition.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            condition.conditionValue.Anonymous.byteBlob = app_id_ptr;
            let mut filter = FWPM_FILTER0::default();
            filter.filterKey = key;
            filter.displayData.name = PWSTR::from_raw(display_name.as_mut_ptr());
            filter.displayData.description = PWSTR::from_raw(description.as_mut_ptr());
            filter.flags = FWPM_FILTER_FLAG_NONE;
            filter.layerKey = layer;
            filter.subLayerKey = BLOCK_SUBLAYER_KEY;
            filter.weight.r#type = FWP_UINT8;
            filter.weight.Anonymous.uint8 = 15;
            filter.numFilterConditions = 1;
            filter.filterCondition = &mut condition;
            filter.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: Default::default(),
            };
            let status = unsafe { FwpmFilterAdd0(engine.0, &filter, None, None) };
            if status != 0 {
                return Err(context_error("FwpmFilterAdd0", status));
            }
            created += 1;
        }
        Ok(created)
    });
    if result.is_err() {
        remove_block_sublayer_if_empty(&engine);
    }
    result
}

/// 移除按进程可执行文件路径创建的 OpenSysView WFP 阻断过滤器。
pub fn restore_network_access(path: &str) -> Result<usize, BackendError> {
    let path = path.trim();
    if path.is_empty() {
        return Err(BackendError::invalid_request("process_path"));
    }
    let engine = WfpEngine::open()?;
    let removed = delete_block_filters(&engine, path)?;
    remove_block_sublayer_if_empty(&engine);
    if removed == 0 {
        return Err(BackendError::not_found("wfp_rule"));
    }
    Ok(removed)
}

/// 清除所有由 OpenSysView 创建的 WFP 网络阻断过滤器及专用子层。
pub fn restore_all_network_access() -> Result<usize, BackendError> {
    let engine = WfpEngine::open()?;
    let ids = block_filter_ids(&engine)?;
    let mut removed = 0usize;
    let mut denied = false;
    let mut errors = Vec::new();
    for id in ids {
        let status = unsafe { FwpmFilterDeleteById0(engine.0, id) };
        if status == 0 {
            removed += 1;
        } else if status != FWP_E_FILTER_NOT_FOUND.0 as u32 {
            if status == 5 {
                denied = true;
            }
            errors.push(format!("filter 0x{id:X}: {}", error_text(status)));
        }
    }
    remove_block_sublayer_if_empty(&engine);
    if errors.is_empty() {
        Ok(removed)
    } else if denied {
        Err(context_error("FwpmFilterDeleteById0", 5))
    } else {
        Err(BackendError::other(errors.join("; ")))
    }
}

/// 按 FilterId 删除 WFP 过滤器。
pub fn delete_filter(filter_id: u64) -> Result<(), BackendError> {
    let engine = WfpEngine::open()?;
    let status = unsafe { FwpmFilterDeleteById0(engine.0, filter_id) };
    if status == 0 {
        Ok(())
    } else {
        Err(error_text(status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfp_status_keeps_hresult_and_win32_categories() {
        let denied = error_text(5);
        assert!(matches!(denied, BackendError::Win32 { code: 5, .. }));
        let hresult = context_error("FwpmFilterDeleteById0", 0x8032_0003);
        assert!(matches!(
            hresult,
            BackendError::Hresult { code, .. } if code == 0x8032_0003u32 as i32
        ));
        let access = context_error("FwpmSubLayerAdd0", 0x8007_0005);
        assert!(matches!(
            access,
            BackendError::Hresult { code, .. } if code == 0x8007_0005u32 as i32
        ));
    }

    #[test]
    fn filter_action_columns_cover_callout_permit_block_and_other_actions() {
        assert_eq!(
            filter_action_columns(FWP_ACTION_BLOCK.0, None, GUID::default()),
            ("BLOCK".to_owned(), "-".to_owned())
        );
        assert_eq!(
            filter_action_columns(FWP_ACTION_PERMIT.0, None, GUID::default()),
            ("PERMIT".to_owned(), "-".to_owned())
        );
        assert_eq!(
            filter_action_columns(0x99, None, GUID::default()),
            ("ACTION_0x99".to_owned(), "-".to_owned())
        );
        let key = GUID::from_u128(0x11223344_5566_7788_99AA_BBCCDDEEFF00);
        let (id, key_text) =
            filter_action_columns(FWP_ACTION_FLAG_CALLOUT | 0x2, Some(42), key);
        assert_eq!(id, "0x2A");
        assert_eq!(key_text, guid_text(&key));
        assert_eq!(
            filter_action_columns(FWP_ACTION_FLAG_CALLOUT | 0x2, None, key).0,
            "-"
        );
    }

    #[test]
    fn block_filter_keys_are_stable_and_layer_specific() {
        let first = block_filter_keys("C:\\Windows\\System32\\app.exe");
        let second = block_filter_keys("C:\\Windows\\System32\\app.exe");
        let other = block_filter_keys("C:\\Windows\\System32\\other.exe");
        assert_eq!(first, second);
        assert_ne!(first[0], first[1]);
        assert_ne!(first[0], other[0]);
        assert_eq!(first.len(), BLOCK_LAYERS.len());
    }
}
