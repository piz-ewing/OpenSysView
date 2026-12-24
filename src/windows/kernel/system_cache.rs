//! 低频变化的系统映射缓存（可显式刷新）。
use std::sync::{Arc, OnceLock, RwLock};

use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

fn build_dos_device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buffer = vec![0u16; 1024];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wdrive = crate::windows::wide(&drive);
        let len =
            unsafe { QueryDosDeviceW(wdrive.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
        if len == 0 {
            continue;
        }
        let device = crate::windows::decode_wide_units(&buffer[..len as usize]);
        if !device.is_empty() {
            map.push((device, drive));
        }
    }
    map.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    map
}

fn cache() -> &'static RwLock<Arc<Vec<(String, String)>>> {
    static CACHE: OnceLock<RwLock<Arc<Vec<(String, String)>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(Arc::new(build_dos_device_map())))
}

pub(crate) fn dos_device_map() -> Arc<Vec<(String, String)>> {
    let value = cache().read().unwrap_or_else(|error| error.into_inner());
    Arc::clone(&value)
}

/// 重新枚举盘符到 NT 设备路径的映射，并在后续查询中复用新结果。
pub(crate) fn refresh_dos_device_map() -> Arc<Vec<(String, String)>> {
    let next = Arc::new(build_dos_device_map());
    let mut value = cache().write().unwrap_or_else(|error| error.into_inner());
    *value = Arc::clone(&next);
    next
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_updates_the_same_cache_read_by_dos_device_map() {
        let _before = dos_device_map();
        let refreshed = refresh_dos_device_map();
        let current = dos_device_map();
        assert!(Arc::ptr_eq(&refreshed, &current));
    }
}
