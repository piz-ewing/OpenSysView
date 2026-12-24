//! PE 资源编辑：通过 Windows 资源更新 API 删除资源、替换图标资源。
use super::super::wide;
use crate::application::error::BackendError;
use core::ffi::c_void;
use std::fs;
use std::io::Cursor;
use std::ptr;
use windows_sys::Win32::System::LibraryLoader::{
    BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceId {
    Id(u16),
    Name(String),
}

#[derive(Clone, Debug)]
pub struct ResourceKey {
    pub kind: ResourceId,
    pub name: ResourceId,
    pub language: u16,
}

fn last_error() -> BackendError {
    BackendError::last_os("Win32")
}

unsafe fn update_resource(
    handle: windows_sys::Win32::Foundation::HANDLE,
    kind: &ResourceId,
    name: &ResourceId,
    language: u16,
    data: Option<&[u8]>,
) -> Result<(), BackendError> {
    let kind_wide = match kind {
        ResourceId::Name(value) => Some(wide(value)),
        ResourceId::Id(_) => None,
    };
    let name_wide = match name {
        ResourceId::Name(value) => Some(wide(value)),
        ResourceId::Id(_) => None,
    };
    let kind_ptr = match kind {
        ResourceId::Id(id) => *id as usize as *const u16,
        ResourceId::Name(_) => kind_wide.as_ref().unwrap().as_ptr(),
    };
    let name_ptr = match name {
        ResourceId::Id(id) => *id as usize as *const u16,
        ResourceId::Name(_) => name_wide.as_ref().unwrap().as_ptr(),
    };
    let (data_ptr, data_len) = match data {
        Some(bytes) => (bytes.as_ptr().cast::<c_void>(), bytes.len() as u32),
        None => (ptr::null(), 0),
    };
    let ok = unsafe { UpdateResourceW(handle, kind_ptr, name_ptr, language, data_ptr, data_len) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

fn with_update_handle<T>(
    path: &str,
    operation: impl FnOnce(windows_sys::Win32::Foundation::HANDLE) -> Result<T, BackendError>,
) -> Result<T, BackendError> {
    let path_wide = wide(path);
    unsafe {
        let handle = BeginUpdateResourceW(path_wide.as_ptr(), 0);
        if handle.is_null() {
            return Err(BackendError::other(format!(
                "BeginUpdateResourceW: {}",
                last_error()
            )));
        }
        let result = operation(handle);
        let discard = if result.is_err() { 1 } else { 0 };
        let commit = EndUpdateResourceW(handle, discard);
        match result {
            Err(error) => Err(error),
            Ok(value) => {
                if commit == 0 {
                    Err(BackendError::other(format!(
                        "EndUpdateResourceW: {}",
                        last_error()
                    )))
                } else {
                    Ok(value)
                }
            }
        }
    }
}

pub fn delete_resource(path: &str, key: &ResourceKey) -> Result<(), BackendError> {
    with_update_handle(path, |handle| unsafe {
        update_resource(handle, &key.kind, &key.name, key.language, None)
    })
}

struct IconEntryData<'a> {
    width: u8,
    height: u8,
    color_count: u8,
    reserved: u8,
    planes: u16,
    bit_count: u16,
    data: &'a [u8],
}

fn group_icon_bytes(entries: &[(IconEntryData<'_>, u16)]) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(&0u16.to_le_bytes());
    output.extend_from_slice(&1u16.to_le_bytes());
    output.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (entry, id) in entries {
        output.push(entry.width);
        output.push(entry.height);
        output.push(entry.color_count);
        output.push(entry.reserved);
        output.extend_from_slice(&entry.planes.to_le_bytes());
        output.extend_from_slice(&entry.bit_count.to_le_bytes());
        output.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        output.extend_from_slice(&id.to_le_bytes());
    }
    output
}

/// 用 `.ico` 文件替换 PE 的图标组及其图标资源。
///
/// `group_name` / `group_lang` 指定目标图标组；`existing_icons` 为当前已有的
/// 数字图标资源 ID 及其语言，可复用原有 ID。
pub fn replace_icon_group(
    path: &str,
    ico_path: &str,
    group_name: &ResourceId,
    group_lang: u16,
    existing_icons: &[(u16, u16)],
) -> Result<(), BackendError> {
    let ico_bytes = fs::read(ico_path).map_err(|error| BackendError::io("filesystem", error))?;
    let directory = ico::IconDir::read(Cursor::new(ico_bytes))
        .map_err(|error| BackendError::other(error.to_string()))?;
    let entries: Vec<&ico::IconDirEntry> = directory
        .entries()
        .iter()
        .filter(|entry| matches!(entry.resource_type(), ico::ResourceType::Icon))
        .collect();
    if entries.is_empty() {
        return Err(BackendError::other("ICO 文件中没有图标"));
    }
    let mut used_ids: Vec<u16> = existing_icons.iter().map(|(id, _)| *id).collect();
    let mut next_id = used_ids.iter().copied().max().unwrap_or(0).wrapping_add(1);
    if next_id == 0 {
        next_id = 1;
    }
    with_update_handle(path, |handle| unsafe {
        let mut group_entries = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let (icon_id, icon_lang) = if let Some((id, lang)) = existing_icons.get(index) {
                (*id, *lang)
            } else {
                while used_ids.contains(&next_id) || next_id == 0 {
                    next_id = next_id.wrapping_add(1);
                    if next_id == 0 {
                        next_id = 1;
                    }
                }
                let id = next_id;
                used_ids.push(id);
                next_id = next_id.wrapping_add(1);
                (id, group_lang)
            };
            let width = if entry.width() >= 256 {
                0
            } else {
                entry.width() as u8
            };
            let height = if entry.height() >= 256 {
                0
            } else {
                entry.height() as u8
            };
            let icon_entry = IconEntryData {
                width,
                height,
                color_count: 0,
                reserved: 0,
                planes: 1,
                bit_count: entry.bits_per_pixel(),
                data: entry.data(),
            };
            update_resource(
                handle,
                &ResourceId::Id(3),
                &ResourceId::Id(icon_id),
                icon_lang,
                Some(entry.data()),
            )?;
            group_entries.push((icon_entry, icon_id));
        }
        let group_data = group_icon_bytes(&group_entries);
        update_resource(
            handle,
            &ResourceId::Id(14),
            group_name,
            group_lang,
            Some(&group_data),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{
        FindResourceExW, LOAD_LIBRARY_AS_DATAFILE, LoadLibraryExW, LoadResource, LockResource,
        SizeofResource,
    };

    fn query_resource(path: &str, kind: u16, name: u16, language: u16) -> Option<Vec<u8>> {
        let path_wide = wide(path);
        let module: HMODULE = unsafe {
            LoadLibraryExW(
                path_wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE,
            )
        };
        if module.is_null() {
            return None;
        }
        let _free_module = std::mem::DropGuard::new(module, |module| unsafe {
            FreeLibrary(module);
        });
        let info = unsafe {
            FindResourceExW(
                module,
                kind as usize as *const u16,
                name as usize as *const u16,
                language,
            )
        };
        let data = if info.is_null() {
            None
        } else {
            let size = unsafe { SizeofResource(module, info) };
            let handle = unsafe { LoadResource(module, info) };
            let pointer = unsafe { LockResource(handle) };
            if pointer.is_null() {
                None
            } else {
                Some(unsafe {
                    std::slice::from_raw_parts(pointer as *const u8, size as usize).to_vec()
                })
            }
        };
        data
    }

    #[test]
    fn updates_and_deletes_resources_in_temp_copy() {
        let dir = std::env::temp_dir().join(format!("opensysview-res-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let exe_path = dir.join("sample.exe");
        let ico_path = dir.join("sample.ico");
        fs::copy(std::env::current_exe().unwrap(), &exe_path).unwrap();
        fs::write(&ico_path, include_bytes!("../../../assets/icon.ico")).unwrap();
        let exe_path_text = exe_path.to_string_lossy().into_owned();
        let ico_path_text = ico_path.to_string_lossy().into_owned();
        replace_icon_group(
            &exe_path_text,
            &ico_path_text,
            &ResourceId::Id(1),
            1033,
            &[],
        )
        .expect("replace icon");

        let ico_bytes = fs::read(&ico_path).unwrap();
        let directory = ico::IconDir::read(Cursor::new(ico_bytes)).unwrap();
        let expected: Vec<&ico::IconDirEntry> = directory
            .entries()
            .iter()
            .filter(|entry| matches!(entry.resource_type(), ico::ResourceType::Icon))
            .collect();
        let group = query_resource(&exe_path_text, 14, 1, 1033).expect("group icon written");
        assert_eq!(u16::from_le_bytes([group[0], group[1]]), 0);
        assert_eq!(u16::from_le_bytes([group[2], group[3]]), 1);
        assert_eq!(
            u16::from_le_bytes([group[4], group[5]]) as usize,
            expected.len()
        );
        assert_eq!(group.len(), 6 + expected.len() * 14);
        for (index, entry) in expected.iter().enumerate() {
            let offset = 6 + index * 14;
            let id = u16::from_le_bytes([group[offset + 12], group[offset + 13]]);
            let written = query_resource(&exe_path_text, 3, id, 1033).expect("icon image written");
            assert_eq!(written, entry.data());
        }

        delete_resource(
            &exe_path_text,
            &ResourceKey {
                kind: ResourceId::Id(14),
                name: ResourceId::Id(1),
                language: 1033,
            },
        )
        .expect("delete icon group");
        assert!(
            query_resource(&exe_path_text, 14, 1, 1033).is_none(),
            "icon group should be gone after delete"
        );
        let _ = fs::remove_file(exe_path);
        let _ = fs::remove_file(ico_path);
        let _ = fs::remove_dir(dir);
    }
}
