use super::*;

pub(crate) fn sid_to_sid_string(sid: PSID) -> String {
    if sid.is_null() {
        return String::new();
    }
    let mut raw: *mut u16 = std::ptr::null_mut();
    let ok = unsafe {
        windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &mut raw)
    };
    if ok == 0 || raw.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    while unsafe { *raw.add(length) } != 0 {
        length += 1;
    }
    let text = unsafe { std::slice::from_raw_parts(raw, length) };
    let result = String::from_utf16_lossy(text);
    unsafe {
        windows_sys::Win32::Foundation::LocalFree(raw as *mut _);
    }
    result
}
pub(crate) fn group_flags(attributes: u32) -> String {
    let mut flags = Vec::new();
    if attributes & 0x1 != 0 {
        flags.push("必需");
    }
    if attributes & 0x2 != 0 {
        flags.push("默认启用");
    }
    if attributes & 0x4 != 0 {
        flags.push("已启用");
    }
    if attributes & 0x10 != 0 {
        flags.push("仅用于拒绝");
    }
    if attributes & 0x8 != 0 {
        flags.push("所有者");
    }
    if attributes & 0x2000_0000 != 0 {
        flags.push("资源");
    }
    if attributes & 0xC000_0000 == 0xC000_0000 {
        flags.push("登录 ID");
    }
    if flags.is_empty() {
        format!("0x{attributes:08X}")
    } else {
        flags.join(", ")
    }
}

pub(crate) fn open_process_for_token(pid: u32) -> io::Result<Handle> {
    Handle::new(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid) })
        .or_else(|_| Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }))
}

/// 在目标进程令牌上启用、禁用或移除一个特权。
pub(crate) fn adjust_process_privilege(
    pid: u32,
    name: &str,
    action: PrivilegeAction,
) -> io::Result<()> {
    unsafe {
        let process = open_process_for_token(pid)?;
        let mut raw = ptr::null_mut();
        if OpenProcessToken(process.0, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle::new(raw)?;
        let mut luid = LUID::default();
        let wname = wide(name);
        if LookupPrivilegeValueW(ptr::null(), wname.as_ptr(), &mut luid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let attributes = match action {
            PrivilegeAction::Enable => SE_PRIVILEGE_ENABLED,
            PrivilegeAction::Disable => 0,
            PrivilegeAction::Remove => SE_PRIVILEGE_REMOVED,
        };
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: attributes,
            }],
        };
        SetLastError(ERROR_SUCCESS);
        if AdjustTokenPrivileges(token.0, 0, &state, 0, ptr::null_mut(), ptr::null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NOT_ALL_ASSIGNED as i32) {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        }
        Ok(())
    }
}

/// 修改目标进程令牌的完整性级别。
pub(crate) fn set_process_integrity(pid: u32, rid: u32) -> io::Result<()> {
    unsafe {
        let process = open_process_for_token(pid)?;
        let mut raw = ptr::null_mut();
        if OpenProcessToken(process.0, TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle::new(raw)?;
        let authority = SID_IDENTIFIER_AUTHORITY {
            Value: [0, 0, 0, 0, 0, 16],
        };
        let mut sid: PSID = ptr::null_mut();
        if AllocateAndInitializeSid(&authority, 1, rid, 0, 0, 0, 0, 0, 0, 0, &mut sid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: 0x20,
            },
        };
        let size = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid);
        let ok = SetTokenInformation(
            token.0,
            TokenIntegrityLevel,
            (&label as *const TOKEN_MANDATORY_LABEL).cast(),
            size,
        );
        let error = io::Error::last_os_error();
        FreeSid(sid);
        if ok == 0 { Err(error) } else { Ok(()) }
    }
}

pub(crate) fn integrity_name(rid: u32) -> &'static str {
    match rid {
        0x0000 => "Untrusted",
        0x1000 => "Low",
        0x2000 => "Medium",
        0x2100 => "Medium Plus",
        0x3000 => "High",
        0x4000 => "System",
        0x5000 => "Protected",
        _ if rid < 0x1000 => "Untrusted",
        _ if rid < 0x2000 => "Low",
        _ if rid < 0x3000 => "Medium",
        _ if rid < 0x4000 => "High",
        _ if rid < 0x5000 => "System",
        _ => "Protected",
    }
}

/// 读取进程令牌的用户名与完整性级别，供进程列表对应列使用。
pub(crate) fn token_user_and_integrity(process: HANDLE) -> (String, Option<&'static str>) {
    unsafe {
        let mut raw = ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut raw) == 0 {
            return (String::new(), None);
        }
        let Ok(token) = Handle::new(raw) else {
            return (String::new(), None);
        };
        let mut user = String::new();
        if let Some(buffer) = token_buffer(token.0, TokenUser) {
            let base = buffer.as_ptr() as *const u8;
            let info = ptr::read_unaligned(base as *const TOKEN_USER);
            user = sid_to_string(info.User.Sid);
        }
        let mut integrity = None;
        if let Some(buffer) = token_buffer(token.0, TokenIntegrityLevel) {
            let base = buffer.as_ptr() as *const u8;
            let label = ptr::read_unaligned(base as *const TOKEN_MANDATORY_LABEL);
            if !label.Label.Sid.is_null() {
                let count = *GetSidSubAuthorityCount(label.Label.Sid);
                if count > 0 {
                    let rid = *GetSidSubAuthority(label.Label.Sid, (count - 1) as u32);
                    integrity = Some(integrity_name(rid));
                }
            }
        }
        (user, integrity)
    }
}

pub(crate) fn session_id_for_pid(pid: u32) -> String {
    let mut id = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut id) } != 0 {
        id.to_string()
    } else {
        String::new()
    }
}

pub(crate) fn command_line_for_handle(process: HANDLE) -> String {
    unsafe {
        let Some(info) = query_process_basic(process) else {
            return String::new();
        };
        let peb = info.peb_base_address as usize;
        let params = read_mem::<usize>(process, peb + 0x20).unwrap_or(0);
        if params == 0 {
            return String::new();
        }
        read_unicode_string(process, params + 0x70).unwrap_or_default()
    }
}
