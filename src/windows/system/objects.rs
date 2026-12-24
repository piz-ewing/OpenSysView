//! 对象管理：对象类型表与内存区对象（用户态可枚举）。

use crate::application::error::BackendError;
use crate::windows::process::process_handles::query_object_type_entries;
use crate::windows::{Handle, wide};
use std::collections::HashSet;
use std::ffi::c_void;
use std::ptr;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSEnumerateSessionsW, WTSFreeMemory,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const SECTION_BASIC_INFORMATION: u32 = 0;
const SECTION_QUERY: u32 = 0x0001;
const SECTION_MAP_WRITE: u32 = 0x0002;
const SECTION_MAP_READ: u32 = 0x0004;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const VIEW_UNMAP: u32 = 2;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;

#[repr(C)]
struct ObjectDirectoryInformation {
    name: NtUnicodeString,
    type_name: NtUnicodeString,
}

#[repr(C)]
struct NtUnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut NtUnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySection(
        section: HANDLE,
        class: u32,
        info: *mut c_void,
        len: u32,
        returned: *mut u32,
    ) -> i32;
}

unsafe fn nt_open_directory_object(
    directory_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
) -> i32 {
    unsafe {
        windows_sys::Wdk::Storage::FileSystem::NtOpenDirectoryObject(
            directory_handle,
            desired_access,
            object_attributes.cast::<windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES>(),
        )
    }
}

unsafe fn nt_query_directory_object(
    directory_handle: HANDLE,
    buffer: *mut c_void,
    length: u32,
    return_single_entry: u8,
    restart_scan: u8,
    context: *mut u32,
    return_length: *mut u32,
) -> i32 {
    unsafe {
        windows_sys::Wdk::Storage::FileSystem::NtQueryDirectoryObject(
            directory_handle,
            buffer,
            length,
            return_single_entry,
            restart_scan,
            context,
            return_length,
        )
    }
}

unsafe fn nt_open_section(
    section_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
) -> i32 {
    unsafe {
        windows_sys::Wdk::System::Memory::NtOpenSection(
            section_handle,
            desired_access,
            object_attributes.cast::<windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES>(),
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn nt_map_view_of_section(
    section_handle: HANDLE,
    process_handle: HANDLE,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> i32 {
    unsafe {
        windows_sys::Wdk::System::Memory::NtMapViewOfSection(
            section_handle,
            process_handle,
            base_address,
            zero_bits,
            commit_size,
            section_offset,
            view_size,
            inherit_disposition as i32,
            allocation_type,
            win32_protect,
        )
    }
}

unsafe fn nt_unmap_view_of_section(process_handle: HANDLE, base_address: *mut c_void) -> i32 {
    unsafe {
        windows_sys::Wdk::System::Memory::NtUnmapViewOfSection(
            process_handle,
            base_address.cast_const(),
        )
    }
}

pub fn object_types() -> Result<Vec<Vec<String>>, BackendError> {
    let entries = query_object_type_entries()?;
    Ok(entries
        .into_iter()
        .map(|entry| {
            vec![
                "-".into(),
                entry.type_index.to_string(),
                entry.name,
                entry.total_objects.to_string(),
                entry.total_handles.to_string(),
            ]
        })
        .collect())
}

fn query_section_size(handle: HANDLE) -> Option<u64> {
    let mut info = [0u8; 24];
    let mut returned = 0u32;
    let status = unsafe {
        NtQuerySection(
            handle,
            SECTION_BASIC_INFORMATION,
            info.as_mut_ptr().cast(),
            info.len() as u32,
            &mut returned,
        )
    };
    if status < 0 || (returned as usize) < 24 {
        return None;
    }
    let size = i64::from_ne_bytes(info[16..24].try_into().ok()?);
    u64::try_from(size).ok()
}

fn wts_sessions() -> Vec<(u32, String)> {
    let mut sessions = Vec::new();
    let mut info: *mut WTS_SESSION_INFOW = ptr::null_mut();
    let mut count = 0u32;
    let ok =
        unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) };
    if ok == 0 {
        log::warn!("WTSEnumerateSessionsW 失败；会话列表将显示为空");
    }
    if ok != 0 && !info.is_null() {
        for index in 0..count as usize {
            let session = unsafe { ptr::read(info.add(index)) };
            let mut name = String::new();
            if !session.pWinStationName.is_null() {
                let mut len = 0usize;
                while unsafe { *session.pWinStationName.add(len) } != 0 {
                    len += 1;
                }
                name = String::from_utf16_lossy(unsafe {
                    std::slice::from_raw_parts(session.pWinStationName, len)
                });
            }
            sessions.push((session.SessionId, name));
        }
        unsafe { WTSFreeMemory(info as *mut c_void) };
    }
    sessions.sort_by_key(|(id, _)| *id);
    sessions
}

unsafe fn read_nt_unicode_string(us: &NtUnicodeString, base: *const u8, bytes: usize) -> String {
    let length = us.length as usize;
    if length == 0 || us.buffer.is_null() {
        return String::new();
    }
    let start = base as usize;
    let ptr = us.buffer as usize;
    if ptr < start || ptr.saturating_add(length) > start.saturating_add(bytes) {
        return String::new();
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(us.buffer, length / 2) })
}

fn enumerate_directory_sections(
    directory_path: &str,
    directory_label: &str,
    session_id: &str,
    session_name: &str,
    rows: &mut Vec<Vec<String>>,
    seen_names: &mut HashSet<String>,
) {
    let wide_path = wide(directory_path);
    let mut us = NtUnicodeString {
        length: ((wide_path.len().saturating_sub(1)) * 2) as u16,
        maximum_length: (wide_path.len() * 2) as u16,
        buffer: wide_path.as_ptr() as *mut u16,
    };
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut directory: HANDLE = ptr::null_mut();
    let status = unsafe { nt_open_directory_object(&mut directory, 0x0001, &mut attributes) };
    if status < 0 {
        log::warn!("NtOpenDirectoryObject failed");
        return;
    }
    let directory = match Handle::new(directory) {
        Ok(directory) => directory,
        Err(error) => {
            log::warn!("无法托管目录对象句柄：{error}");
            return;
        }
    };
    let mut storage = vec![0u64; 8192];
    let bytes = storage.len() * std::mem::size_of::<u64>();
    let mut context = 0u32;
    let mut first = true;
    let mut size_failures = 0usize;
    let mut first_size_error = String::new();
    loop {
        let mut returned = 0u32;
        let status = unsafe {
            nt_query_directory_object(
                directory.0,
                storage.as_mut_ptr().cast(),
                bytes as u32,
                1,
                if first { 1 } else { 0 },
                &mut context,
                &mut returned,
            )
        };
        if status < 0 {
            if status != STATUS_NO_MORE_ENTRIES {
                log::warn!("NtQueryDirectoryObject 失败；目录枚举可能不完整");
            }
            break;
        }
        first = false;
        let base = storage.as_ptr() as *const u8;
        let info = unsafe { &*(base as *const ObjectDirectoryInformation) };
        let type_name = unsafe { read_nt_unicode_string(&info.type_name, base, bytes) };
        if type_name.eq_ignore_ascii_case("Section") {
            let name = unsafe { read_nt_unicode_string(&info.name, base, bytes) };
            if !name.is_empty() {
                let full_name = if session_id.is_empty() {
                    format!(r"{directory_label}\{name}")
                } else {
                    format!(r"\Sessions\{session_id}\BaseNamedObjects\{name}")
                };
                let key = full_name.to_ascii_lowercase();
                if seen_names.insert(key) {
                    let size = match open_section_by_name(&full_name, false) {
                        Ok(handle) => match query_section_size(handle.0) {
                            Some(size) => size,
                            None => {
                                size_failures += 1;
                                if first_size_error.is_empty() {
                                    first_size_error = "NtQuerySection 失败".to_owned();
                                }
                                0
                            }
                        },
                        Err(status) => {
                            size_failures += 1;
                            if first_size_error.is_empty() {
                                first_size_error = format!("NTSTATUS 0x{:08X}", status as u32);
                            }
                            0
                        }
                    };
                    let size = format!("0x{size:x}");
                    rows.push(vec![
                        directory_label.to_owned(),
                        name,
                        size,
                        session_id.to_owned(),
                        session_name.to_owned(),
                    ]);
                }
            }
        }
    }
    if size_failures > 0 {
        log::warn!("无法读取部分内存区对象的大小；这些内存区大小将显示为 0x0");
    }
}

pub fn memory_sections() -> Result<Vec<Vec<String>>, BackendError> {
    let _type_index = query_object_type_entries()?
        .into_iter()
        .find(|entry| entry.name == "Section")
        .map(|entry| entry.type_index)
        .ok_or_else(|| BackendError::not_found("section_type"))?;
    let mut rows = Vec::new();
    let mut seen_names = HashSet::new();
    enumerate_directory_sections(
        r"\BaseNamedObjects",
        r"\BaseNamedObjects",
        "",
        "Global",
        &mut rows,
        &mut seen_names,
    );
    for (session_id, session_name) in wts_sessions() {
        let directory = format!(r"\Sessions\{session_id}\BaseNamedObjects");
        enumerate_directory_sections(
            &directory,
            &directory,
            &session_id.to_string(),
            &session_name,
            &mut rows,
            &mut seen_names,
        );
    }
    Ok(rows)
}

/// 由“内存区目录 / 内存区名 / 会话ID”还原对象管理器的完整 NT 路径。
pub fn section_full_name(directory: &str, name: &str, session_id: &str) -> String {
    if directory.eq_ignore_ascii_case(r"\BaseNamedObjects") {
        if session_id.trim().is_empty() {
            return format!(r"\BaseNamedObjects\{name}");
        }
        return format!(r"\Sessions\{}\BaseNamedObjects\{name}", session_id.trim());
    }
    if directory == "\\" {
        format!("\\{name}")
    } else {
        format!("{}{}{name}", directory.trim_end_matches('\\'), '\\')
    }
}

fn section_status_error(status: i32, _write: bool) -> BackendError {
    BackendError::from_ntstatus("section", status)
}

pub fn is_section_permission_error(error: &crate::application::error::AppError) -> bool {
    error.is_section_permission_denied()
}

fn open_section_by_name(path: &str, write: bool) -> Result<Handle, i32> {
    let wide_path = wide(path);
    let mut us = NtUnicodeString {
        length: ((wide_path.len().saturating_sub(1)) * 2) as u16,
        maximum_length: (wide_path.len() * 2) as u16,
        buffer: wide_path.as_ptr() as *mut u16,
    };
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &mut us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let access = SECTION_QUERY | SECTION_MAP_READ | if write { SECTION_MAP_WRITE } else { 0 };
    let mut handle: HANDLE = ptr::null_mut();
    let status = unsafe { nt_open_section(&mut handle, access, &mut attributes) };
    if status >= 0 {
        Handle::new(handle).map_err(|_| STATUS_ACCESS_DENIED)
    } else {
        Err(status)
    }
}

fn open_section_handle(path: &str, write: bool) -> Result<Handle, BackendError> {
    open_section_by_name(path, write).map_err(|status| section_status_error(status, write))
}

pub fn check_section_read_access(path: &str) -> Result<(), BackendError> {
    open_section_by_name(path, false)
        .map(|_| ())
        .map_err(|status| section_status_error(status, false))
}

fn with_section_view<T>(
    path: &str,
    write: bool,
    action: impl FnOnce(*const u8, usize) -> Result<T, BackendError>,
) -> Result<T, BackendError> {
    let handle = open_section_handle(path, write)?;
    let mut base: *mut c_void = ptr::null_mut();
    let mut view_size = 0usize;
    let status = unsafe {
        nt_map_view_of_section(
            handle.0,
            GetCurrentProcess(),
            &mut base,
            0,
            0,
            ptr::null_mut(),
            &mut view_size,
            VIEW_UNMAP,
            0,
            if write { PAGE_READWRITE } else { PAGE_READONLY },
        )
    };
    if status < 0 {
        return Err(section_status_error(status, write));
    }
    let result = action(base as *const u8, view_size);
    unsafe {
        nt_unmap_view_of_section(GetCurrentProcess(), base);
    }
    result
}

pub fn section_read(path: &str, offset: u64, size: usize) -> Result<Vec<u8>, BackendError> {
    if size == 0 || size > 1024 * 1024 {
        return Err(BackendError::out_of_range("section_length"));
    }
    let offset =
        usize::try_from(offset).map_err(|_| BackendError::out_of_range("section_offset"))?;
    with_section_view(path, false, |base, view_size| {
        if offset >= view_size {
            return Err(BackendError::out_of_range("section_offset_range"));
        }
        let length = size.min(view_size - offset);
        let bytes = unsafe { std::slice::from_raw_parts(base.add(offset), length) };
        Ok(bytes.to_vec())
    })
}

pub fn section_write(path: &str, offset: u64, data: &[u8]) -> Result<usize, BackendError> {
    if data.is_empty() || data.len() > 1024 * 1024 {
        return Err(BackendError::out_of_range("section_length"));
    }
    let offset =
        usize::try_from(offset).map_err(|_| BackendError::out_of_range("section_offset"))?;
    with_section_view(path, true, |base, view_size| {
        let end = offset
            .checked_add(data.len())
            .ok_or_else(|| BackendError::out_of_range("section_offset_range"))?;
        if end > view_size {
            return Err(BackendError::out_of_range("section_offset_range"));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), base.add(offset) as *mut u8, data.len());
        }
        Ok(data.len())
    })
}
