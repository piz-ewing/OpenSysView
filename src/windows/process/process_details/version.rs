use super::*;

pub(crate) struct VersionInfoCache {
    entries: std::collections::HashMap<String, (u64, u128, VersionInfo)>,
    order: std::collections::VecDeque<String>,
}

pub(crate) fn file_version_info(path: &str) -> VersionInfo {
    if path.is_empty() {
        return VersionInfo::default();
    }
    let metadata = fs::metadata(path).ok();
    let modified_text = metadata
        .as_ref()
        .and_then(|meta| meta.modified().ok())
        .map(|time| {
            crate::windows::format_local_filetime_dash(
                crate::domain::time::system_time_to_filetime_ticks(time),
            )
        })
        .unwrap_or_default();
    let stamp = metadata.as_ref().map(|meta| {
        let modified = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        (meta.len(), modified)
    });
    let key = fs::canonicalize(path)
        .unwrap_or_else(|_| std::path::PathBuf::from(path))
        .to_string_lossy()
        .to_ascii_lowercase();
    if let Some((size, modified)) = stamp {
        static CACHE: OnceLock<Mutex<VersionInfoCache>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| {
            Mutex::new(VersionInfoCache {
                entries: std::collections::HashMap::new(),
                order: std::collections::VecDeque::new(),
            })
        });
        let guard = cache.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((cached_size, cached_modified, info)) = guard.entries.get(&key)
            && *cached_size == size
            && *cached_modified == modified
        {
            return info.clone();
        }
        drop(guard);
        let mut info = load_file_version_info(path);
        info.modified = modified_text;
        let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
        if guard.entries.contains_key(&key) {
            guard.order.retain(|entry| entry != &key);
        } else {
            while guard.entries.len() >= 512 {
                let Some(oldest) = guard.order.pop_front() else {
                    break;
                };
                guard.entries.remove(&oldest);
            }
        }
        guard.order.push_back(key.clone());
        guard.entries.insert(key, (size, modified, info.clone()));
        return info;
    }
    let mut info = load_file_version_info(path);
    info.modified = modified_text;
    info
}

pub(crate) fn load_file_version_info(path: &str) -> VersionInfo {
    unsafe {
        let wpath = wide(path);
        let size = GetFileVersionInfoSizeW(wpath.as_ptr(), ptr::null_mut());
        if size == 0 {
            return VersionInfo::default();
        }
        let mut data = vec![0u64; (size as usize).div_ceil(size_of::<u64>()).max(1)];
        if GetFileVersionInfoW(wpath.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return VersionInfo::default();
        }
        let block = data.as_ptr().cast::<c_void>();
        let mut info = VersionInfo::default();
        let mut ptr_buf: *mut c_void = ptr::null_mut();
        let mut len = 0u32;
        let root = wide("\\");
        if VerQueryValueW(block, root.as_ptr(), &mut ptr_buf, &mut len) != 0
            && !ptr_buf.is_null()
            && (len as usize) >= size_of::<VS_FIXEDFILEINFO>()
        {
            let fixed = ptr::read_unaligned(ptr_buf as *const VS_FIXEDFILEINFO);
            info.version = format!(
                "{}.{}.{}.{}",
                fixed.dwFileVersionMS >> 16,
                fixed.dwFileVersionMS & 0xFFFF,
                fixed.dwFileVersionLS >> 16,
                fixed.dwFileVersionLS & 0xFFFF
            );
            info.product_version = format!(
                "{}.{}.{}.{}",
                fixed.dwProductVersionMS >> 16,
                fixed.dwProductVersionMS & 0xFFFF,
                fixed.dwProductVersionLS >> 16,
                fixed.dwProductVersionLS & 0xFFFF
            );
        }
        let trans_key = wide("\\VarFileInfo\\Translation");
        let mut trans_ptr: *mut c_void = ptr::null_mut();
        let mut trans_len = 0u32;
        let mut pairs: Vec<(u16, u16)> = Vec::new();
        if VerQueryValueW(block, trans_key.as_ptr(), &mut trans_ptr, &mut trans_len) != 0
            && !trans_ptr.is_null()
            && trans_len >= 4
        {
            let count = (trans_len / 4) as usize;
            let values = trans_ptr as *const u16;
            for index in 0..count {
                let lang = *values.add(index * 2);
                let codepage = *values.add(index * 2 + 1);
                pairs.push((lang, codepage));
            }
        }
        for pair in [
            (0x0409u16, 0x04B0u16),
            (0x0409, 0x04E4),
            (0x0000, 0x04B0),
            (0x0000, 0x04E4),
        ] {
            if !pairs.contains(&pair) {
                pairs.push(pair);
            }
        }
        let query = |lang: u16, codepage: u16, key: &str| -> String {
            let sub = wide(&format!(
                "\\StringFileInfo\\{lang:04X}{codepage:04X}\\{key}"
            ));
            let mut p: *mut c_void = ptr::null_mut();
            let mut l = 0u32;
            if VerQueryValueW(block, sub.as_ptr(), &mut p, &mut l) == 0 || p.is_null() || l == 0 {
                return String::new();
            }
            let slice = slice::from_raw_parts(p as *const u16, l as usize);
            wide_buf_to_string(slice)
        };
        for (lang, codepage) in pairs {
            if info.description.is_empty() {
                info.description = query(lang, codepage, "FileDescription");
            }
            if info.company.is_empty() {
                info.company = query(lang, codepage, "CompanyName");
            }
            if !info.description.is_empty() && !info.company.is_empty() {
                break;
            }
        }
        info
    }
}

/// 读取 PE 头的机器类型和编译时间戳。
pub(crate) fn pe_metadata(path: &str) -> (String, String) {
    let mut bits = String::new();
    let mut compile_time = String::new();
    if path.is_empty() {
        return (bits, compile_time);
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(_) => return (bits, compile_time),
    };
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() {
        return (bits, compile_time);
    }
    let Some(offset) = crate::windows::system::pe_layout::pe_offset(&dos) else {
        return (bits, compile_time);
    };
    if file.seek(SeekFrom::Start(u64::from(offset))).is_err() {
        return (bits, compile_time);
    }
    let mut header = [0u8; 24];
    if file.read_exact(&mut header).is_err() {
        return (bits, compile_time);
    }
    let Some(header) = crate::windows::system::pe_layout::parse_pe_header(&header) else {
        return (bits, compile_time);
    };
    let machine = header.machine;
    bits = match machine {
        0x8664 | 0xAA64 | 0x0200 => "64-bits".into(),
        0x014C | 0x01C0 | 0x01C4 => "32-bits".into(),
        _ => String::new(),
    };
    let timestamp = header.timestamp;
    if timestamp != 0 {
        let ticks = crate::domain::time::unix_secs_to_filetime_ticks(u64::from(timestamp));
        compile_time = crate::windows::format_local_filetime_dash(ticks);
    }
    (bits, compile_time)
}

/// 查询 PID 对应的 Windows 服务名。
pub(crate) fn service_for_pid(pid: u32) -> String {
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if manager.is_null() {
            return String::new();
        }
        let manager = crate::windows::security::services::ScHandle::from_raw(manager);
        let mut needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        let mut buffer: Vec<u8> = Vec::new();
        for _ in 0..2 {
            let ok = EnumServicesStatusExW(
                manager.raw(),
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                if buffer.is_empty() {
                    ptr::null_mut()
                } else {
                    buffer.as_mut_ptr()
                },
                buffer.len() as u32,
                &mut needed,
                &mut returned,
                &mut resume,
                ptr::null(),
            );
            if ok != 0 {
                break;
            }
            if needed == 0 {
                return String::new();
            }
            buffer = vec![0u8; needed as usize];
            resume = 0;
        }
        let mut names = Vec::new();
        if !buffer.is_empty() && returned > 0 {
            let entries = buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
            for index in 0..returned.min(4096) as usize {
                let entry = ptr::read_unaligned(entries.add(index));
                if entry.ServiceStatusProcess.dwProcessId == pid && !entry.lpServiceName.is_null() {
                    let mut len = 0usize;
                    while *entry.lpServiceName.add(len) != 0 {
                        len += 1;
                    }
                    let name =
                        String::from_utf16_lossy(slice::from_raw_parts(entry.lpServiceName, len));
                    if !name.is_empty() {
                        names.push(name);
                    }
                }
            }
        }
        names.join(", ")
    }
}

pub(crate) fn version_info_cached<'a>(
    cache: &'a mut HashMap<String, VersionInfo>,
    path: &str,
) -> &'a VersionInfo {
    let key = path.to_ascii_lowercase();
    match cache.entry(key) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(entry) => entry.insert(file_version_info(path)),
    }
}

pub(crate) fn version_fields(path: &str) -> (String, String, String) {
    let info = file_version_info(path);
    (info.description, info.company, info.version)
}
