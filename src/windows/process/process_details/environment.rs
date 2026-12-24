use super::*;

// Windows 10+ x64 PEB / RTL_USER_PROCESS_PARAMETERS 固定字段偏移；仅用于 64 位目标。
const PEB_PROCESS_PARAMETERS_OFFSET: usize = 0x20;
const PROCESS_PARAMETERS_CURRENT_DIRECTORY_OFFSET: usize = 0x38;
const PROCESS_PARAMETERS_ENVIRONMENT_OFFSET: usize = 0x80;
const PROCESS_PARAMETERS_ENVIRONMENT_SIZE_OFFSET: usize = 0x3F0;
const MIN_SUPPORTED_BUILD_FOR_PROCESS_LAYOUT: u32 = 10_240;

fn validate_process_layout(pid: u32) -> Result<(), BackendError> {
    let build = windows_version::OsVersion::current().build;
    if build < MIN_SUPPORTED_BUILD_FOR_PROCESS_LAYOUT {
        return Err(BackendError::other(format!(
            "当前 Windows 构建 {build} 不支持 64 位进程参数布局"
        )));
    }
    if process_bitness(pid) != 64 {
        return Err(BackendError::invalid_request("env_target"));
    }
    Ok(())
}

pub(crate) fn read_mem<T: Copy + Default>(handle: HANDLE, address: usize) -> Option<T> {
    if address == 0 {
        return None;
    }
    let mut value = T::default();
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            address as *const c_void,
            (&mut value as *mut T).cast(),
            size_of::<T>(),
            &mut read,
        )
    };
    (ok != 0 && read == size_of::<T>()).then_some(value)
}

pub(crate) fn read_unicode_string(handle: HANDLE, address: usize) -> Option<String> {
    let us: UnicodeString = read_mem(handle, address)?;
    if us.buffer == 0 || us.length == 0 {
        return Some(String::new());
    }
    let chars = (us.length as usize).min(32768 * 2) / 2;
    let mut buffer = vec![0u16; chars];
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            us.buffer as *const c_void,
            buffer.as_mut_ptr().cast(),
            chars * 2,
            &mut read,
        )
    };
    if ok == 0 {
        return None;
    }
    let count = (read / 2).min(chars);
    Some(String::from_utf16_lossy(&buffer[..count]))
}

pub(crate) fn read_environment_block(
    handle: HANDLE,
    address: usize,
) -> Option<Vec<(String, String)>> {
    if address == 0 {
        return None;
    }
    let mut text: Vec<u16> = Vec::new();
    let mut offset = 0usize;
    for _ in 0..64 {
        let mut chunk = vec![0u16; 2048];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                address.wrapping_add(offset) as *const c_void,
                chunk.as_mut_ptr().cast(),
                2048 * 2,
                &mut read,
            )
        };
        if ok == 0 {
            break;
        }
        let count = read / 2;
        if count == 0 {
            break;
        }
        let before = text.len();
        text.extend_from_slice(&chunk[..count]);
        let mut ended = false;
        let mut i = before.saturating_sub(1);
        while i + 1 < text.len() {
            if text[i] == 0 && text[i + 1] == 0 {
                ended = true;
                break;
            }
            i += 1;
        }
        if ended {
            break;
        }
        offset += count * 2;
        if count < 2048 {
            break;
        }
    }
    let mut entries = Vec::new();
    let mut start = 0usize;
    for i in 0..text.len() {
        if text[i] == 0 {
            if i == start {
                break;
            }
            let entry = String::from_utf16_lossy(&text[start..i]);
            if let Some(pos) = entry.find('=') {
                let name = &entry[..pos];
                if !name.is_empty() {
                    entries.push((name.to_owned(), entry[pos + 1..].to_owned()));
                }
            }
            start = i + 1;
        }
    }
    Some(entries)
}

pub(crate) fn read_environment_raw(handle: HANDLE, address: usize) -> Option<Vec<String>> {
    if address == 0 {
        return None;
    }
    let mut text: Vec<u16> = Vec::new();
    let mut offset = 0usize;
    let mut ended = false;
    for _ in 0..64 {
        let mut chunk = vec![0u16; 2048];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                address.wrapping_add(offset) as *const c_void,
                chunk.as_mut_ptr().cast(),
                2048 * 2,
                &mut read,
            )
        };
        if ok == 0 {
            break;
        }
        let count = read / 2;
        if count == 0 {
            break;
        }
        let before = text.len();
        text.extend_from_slice(&chunk[..count]);
        let mut i = before.saturating_sub(1);
        while i + 1 < text.len() {
            if text[i] == 0 && text[i + 1] == 0 {
                ended = true;
                break;
            }
            i += 1;
        }
        if ended {
            break;
        }
        offset += count * 2;
        if count < 2048 {
            break;
        }
    }
    if !ended {
        return None;
    }
    let mut entries = Vec::new();
    let mut start = 0usize;
    for index in 0..text.len() {
        if text[index] == 0 {
            if index == start {
                break;
            }
            entries.push(String::from_utf16_lossy(&text[start..index]));
            start = index + 1;
        }
    }
    Some(entries)
}

/// 尽力读取目标进程的当前目录与原始环境块；权限不足时返回 `None`。
pub(crate) fn process_cwd_and_env(pid: u32) -> (Option<String>, Option<Vec<String>>) {
    let Ok(handle) = open_process_result(pid, true) else {
        return (None, None);
    };
    let Some(basic) = (unsafe { query_process_basic(handle.0) }) else {
        return (None, None);
    };
    let peb = basic.peb_base_address;
    if peb == 0 {
        return (None, None);
    }
    let params = read_mem::<usize>(handle.0, peb + PEB_PROCESS_PARAMETERS_OFFSET).unwrap_or(0);
    if params == 0 {
        return (None, None);
    }
    let cwd = read_unicode_string(
        handle.0,
        params + PROCESS_PARAMETERS_CURRENT_DIRECTORY_OFFSET,
    )
    .filter(|value| !value.is_empty());
    let env = read_mem::<usize>(handle.0, params + PROCESS_PARAMETERS_ENVIRONMENT_OFFSET)
        .and_then(|address| read_environment_raw(handle.0, address))
        .filter(|entries| !entries.is_empty());
    (cwd, env)
}

pub(crate) fn environment_entry_name(entry: &str) -> Option<&str> {
    let (name, _) = entry.split_once('=')?;
    if name.is_empty() { None } else { Some(name) }
}

pub(crate) fn environment_entry_key(entry: &str) -> String {
    environment_entry_name(entry)
        .unwrap_or(entry)
        .to_ascii_lowercase()
}

/// 修改运行中进程的环境变量块：新增、修改或删除（`new_name` 为 `None` 表示删除）。
pub(crate) fn edit_process_environment(
    pid: u32,
    original_name: Option<&str>,
    new_name: Option<&str>,
    new_value: Option<&str>,
) -> Result<(), BackendError> {
    if let Some(name) = new_name {
        if name.trim().is_empty() || name.contains('=') || name.contains('\0') {
            return Err(BackendError::invalid_request("env_name"));
        }
        if new_value.is_some_and(|value| value.contains('\0')) {
            return Err(BackendError::invalid_request("env_value"));
        }
    }
    validate_process_layout(pid)?;
    let handle = Handle::new(unsafe {
        OpenProcess(
            PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
            0,
            pid,
        )
    })
    .or_else(|_| {
        Handle::new(unsafe {
            OpenProcess(
                PROCESS_VM_OPERATION
                    | PROCESS_VM_WRITE
                    | PROCESS_VM_READ
                    | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        })
    })
    .map_err(|error| BackendError::other(error.to_string()))?;
    let peb = unsafe { query_process_basic(handle.0) }
        .map(|info| info.peb_base_address)
        .filter(|address| *address != 0)
        .ok_or_else(|| BackendError::other("无法获取进程 PEB"))?;
    let params = read_mem::<usize>(handle.0, peb + PEB_PROCESS_PARAMETERS_OFFSET)
        .filter(|address| *address != 0)
        .ok_or_else(|| BackendError::other("无法获取进程参数"))?;
    let environment = read_mem::<usize>(handle.0, params + PROCESS_PARAMETERS_ENVIRONMENT_OFFSET)
        .filter(|address| *address != 0)
        .ok_or_else(|| BackendError::other("无法读取进程环境变量"))?;
    let mut entries = read_environment_raw(handle.0, environment)
        .ok_or_else(|| BackendError::other("无法读取进程环境变量"))?;
    if let Some(name) = original_name {
        let target = name.to_ascii_lowercase();
        let before = entries.len();
        entries.retain(|entry| {
            environment_entry_name(entry)
                .is_none_or(|candidate| candidate.to_ascii_lowercase() != target)
        });
        if entries.len() == before {
            return Err(BackendError::not_found("env_var"));
        }
    }
    if let (Some(name), Some(value)) = (new_name, new_value) {
        let target = name.to_ascii_lowercase();
        entries.retain(|entry| {
            environment_entry_name(entry)
                .is_none_or(|candidate| candidate.to_ascii_lowercase() != target)
        });
        entries.push(format!("{name}={value}"));
    }
    entries.sort_by_key(|entry| environment_entry_key(entry));
    let mut block: Vec<u16> = Vec::new();
    for entry in &entries {
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    let byte_len = block.len() * size_of::<u16>();
    let new_environment = unsafe {
        VirtualAllocEx(
            handle.0,
            ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if new_environment.is_null() {
        return Err(BackendError::last_os("Win32"));
    }
    let handle_raw = handle.0;
    let _free_environment = std::mem::DropGuard::new(new_environment, move |memory| {
        unsafe { VirtualFreeEx(handle_raw, memory, 0, MEM_RELEASE) };
    });
    let mut written = 0usize;
    let write_block = unsafe {
        WriteProcessMemory(
            handle.0,
            new_environment,
            block.as_ptr().cast(),
            byte_len,
            &mut written,
        )
    };
    if write_block == 0 || written != byte_len {
        let error = BackendError::last_os("Win32");
        return Err(error);
    }
    let write_pointer = unsafe {
        WriteProcessMemory(
            handle.0,
            (params + PROCESS_PARAMETERS_ENVIRONMENT_OFFSET) as *const c_void,
            (&new_environment as *const *mut c_void).cast(),
            size_of::<usize>(),
            &mut written,
        )
    };
    if write_pointer == 0 {
        let error = BackendError::last_os("Win32");
        return Err(error);
    }
    let size_value = byte_len as u32;
    let write_size = unsafe {
        WriteProcessMemory(
            handle.0,
            (params + PROCESS_PARAMETERS_ENVIRONMENT_SIZE_OFFSET) as *const c_void,
            (&size_value as *const u32).cast(),
            size_of::<u32>(),
            &mut written,
        )
    };
    if write_size == 0 {
        let error = BackendError::last_os("Win32");
        return Err(error);
    }
    Ok(())
}
