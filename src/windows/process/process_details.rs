//! 进程属性窗口使用的 Windows API 采集实现。
//! 全部通过只读查询完成，权限不足时退化为空表或 "-"，不阻塞进程列表采集。

use crate::application::error::BackendError;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::mem::size_of;
use std::net::Ipv6Addr;
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
    Security::*,
    Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    },
    System::{
        Diagnostics::Debug::{
            AddrModeFlat, CONTEXT, CONTEXT_FULL_AMD64, GetThreadContext, ReadProcessMemory,
            STACKFRAME64, SYMBOL_INFOW, SYMOPT_DEFERRED_LOADS, SYMOPT_UNDNAME, StackWalk64,
            SymCleanup, SymFromAddrW, SymFunctionTableAccess64, SymGetModuleBase64, SymInitialize,
            SymInitializeW, SymLoadModuleExW, SymSetOptions, WriteProcessMemory,
        },
        Diagnostics::ToolHelp::*,
        Memory::*,
        ProcessStatus::*,
        RemoteDesktop::ProcessIdToSessionId,
        Services::*,
        SystemInformation::IMAGE_FILE_MACHINE_AMD64,
        Threading::*,
    },
    UI::WindowsAndMessaging::*,
};

use super::super::{
    Handle, filetime_ticks, format_filetime, format_local_filetime, format_local_filetime_dash,
    wide,
};
use crate::domain::common::encode_hex_upper;
use crate::domain::process_details::*;
use crate::messages::tr;
use crate::windows::process::process_codec;
use crate::windows::kernel::nt::{NtQueryInformationProcess, NtQueryInformationThread};
use crate::windows::process::process::{
    EStatsRead, TcpConnectionKey, estats_delta, format_rate, format_total, tcp_table, tcp4_payload,
    tcp6_payload,
};
use crate::windows::process::process_handles::HandleEntry;
use crate::windows::process::process_ops::process_bitness;

const PROCESS_PROTECTION_INFORMATION_CLASS: u32 = 61;

pub(crate) use crate::windows::process::snapshot::query_process_threads;

mod environment;
mod memory;
mod symbols;
mod token;
mod version;
pub(crate) use environment::*;
pub(crate) use memory::*;
pub(crate) use token::*;
pub(crate) use version::*;

pub use symbols::*;

mod network;
pub use network::{close_tcp_connection, query_network};

mod windows;
use windows::{collect_peb, collect_windows};

mod modules;
mod threads;
pub(crate) use modules::list_process_modules;
use modules::{attach_load_times, collect_modules, module_for_address};
use threads::collect_threads;

fn wait_reason_name(reason: u32) -> &'static str {
    const NAMES: [&str; 43] = [
        "Executive",
        "FreePage",
        "PageIn",
        "PoolAllocation",
        "DelayExecution",
        "Suspended",
        "UserRequest",
        "WrExecutive",
        "WrFreePage",
        "WrPageIn",
        "WrPoolAllocation",
        "WrDelayExecution",
        "WrSuspended",
        "WrUserRequest",
        "WrEventPair",
        "WrQueue",
        "WrLpcReceive",
        "WrLpcReply",
        "WrVirtualMemory",
        "WrPageOut",
        "WrRendezvous",
        "WrKeyedEvent",
        "WrTerminated",
        "WrProcessInSwap",
        "WrCpuRateControl",
        "WrCalloutStack",
        "WrKernel",
        "WrResource",
        "WrPushLock",
        "WrMutex",
        "WrQuantumEnd",
        "WrDispatchInt",
        "WrPreempted",
        "WrYieldExecution",
        "WrFastMutex",
        "WrGuardedMutex",
        "WrRundown",
        "WrAlertByThreadId",
        "WrDeferredPreempt",
        "WrPhysicalFault",
        "WrIoRing",
        "WrMdlCache",
        "WrRcu",
    ];
    NAMES.get(reason as usize).copied().unwrap_or("Unknown")
}

pub(crate) fn thread_state_text(state: u32, wait_reason: u32) -> String {
    match state {
        0 => "Initialized".into(),
        1 => "Ready".into(),
        2 => "Running".into(),
        3 => "Standby".into(),
        4 => "Terminated".into(),
        5 => format!("Wait ({})", wait_reason_name(wait_reason)),
        6 => "Transition".into(),
        7 => "DeferredReady".into(),
        8 => "GateWait".into(),
        _ => "-".into(),
    }
}

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const THREAD_BASIC_INFORMATION_CLASS: u32 = 0;
const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ThreadBasicInformation {
    exit_status: i32,
    teb_base_address: usize,
    unique_process_id: usize,
    unique_thread: usize,
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TokenClaim {
    scope: u32,
    name: String,
    value_type: u16,
    flags: u32,
    values: Vec<String>,
    truncated: bool,
}

struct TokenData {
    user: String,
    sid: String,
    integrity: String,
    groups: Vec<(String, u32)>,
    capabilities: Vec<(String, u32)>,
    privileges: Vec<(String, String, String)>,
    app_container: String,
    elevation_type: u32,
    elevated: bool,
    linked_token_present: bool,
    linked_token_user: String,
    linked_token_sid: String,
    linked_token_integrity: String,
    linked_token_elevation_type: u32,
    linked_token_elevated: bool,
    claims: Vec<TokenClaim>,
    claims_truncated: bool,
}

impl TokenData {
    fn empty() -> Self {
        Self {
            user: String::new(),
            sid: String::new(),
            integrity: String::new(),
            groups: Vec::new(),
            capabilities: Vec::new(),
            privileges: Vec::new(),
            app_container: String::new(),
            elevation_type: 0,
            elevated: false,
            linked_token_present: false,
            linked_token_user: String::new(),
            linked_token_sid: String::new(),
            linked_token_integrity: String::new(),
            linked_token_elevation_type: 0,
            linked_token_elevated: false,
            claims: Vec::new(),
            claims_truncated: false,
        }
    }
}

fn elevation_type_name(value: u32) -> &'static str {
    match value {
        1 => "Default",
        2 => "Full",
        3 => "Limited",
        _ => "Unknown",
    }
}

fn elevation_summary(value: u32, elevated: bool) -> String {
    if value == 0 {
        return "-".into();
    }
    format!(
        "{} ({})",
        elevation_type_name(value),
        if elevated {
            "Elevated"
        } else {
            "Not elevated"
        }
    )
}

fn format_linked_token(token: &TokenData) -> String {
    if !token.linked_token_present {
        return "-".into();
    }
    let identity = match (
        token.linked_token_user.as_str(),
        token.linked_token_sid.as_str(),
    ) {
        ("", "") => "Present".to_owned(),
        (user, "") => user.to_owned(),
        ("", sid) => sid.to_owned(),
        (user, sid) => format!("{user} ({sid})"),
    };
    let integrity = if token.linked_token_integrity.is_empty() {
        "Unknown"
    } else {
        token.linked_token_integrity.as_str()
    };
    format!(
        "{identity}; Integrity: {integrity}; Elevation: {}",
        elevation_summary(
            token.linked_token_elevation_type,
            token.linked_token_elevated
        )
    )
}

fn claim_type_name(value_type: u16) -> &'static str {
    match value_type as u32 {
        opensysview_proto::token_claim_type::INT64 => "Int64",
        opensysview_proto::token_claim_type::UINT64 => "UInt64",
        opensysview_proto::token_claim_type::STRING => "String",
        opensysview_proto::token_claim_type::FQBN => "FQBN",
        opensysview_proto::token_claim_type::SID => "SID",
        opensysview_proto::token_claim_type::BOOLEAN => "Boolean",
        opensysview_proto::token_claim_type::OCTET_STRING => "OctetString",
        _ => "Unknown",
    }
}

const SID_REVISION: u8 = 1;
const SID_MAX_SUB_AUTHORITIES: usize = 15;

/// 校验原生 SID 内存布局；畸形数据绝不传给 Win32 SID API。
fn valid_sid_slice(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 8 || bytes.len() > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    if bytes[0] != SID_REVISION {
        return None;
    }
    let count = bytes[1] as usize;
    if count == 0 || count > SID_MAX_SUB_AUTHORITIES {
        return None;
    }
    let required = 8 + count * 4;
    if required > bytes.len() {
        return None;
    }
    Some(&bytes[..required])
}

fn format_claim_sid_bytes(bytes: &[u8]) -> String {
    let Some(valid) = valid_sid_slice(bytes) else {
        return String::new();
    };
    let text = sid_to_sid_string(valid.as_ptr() as PSID);
    if text.is_empty() {
        format!("0x{}", encode_hex_upper(valid))
    } else {
        text
    }
}

fn format_claim_octet_bytes(bytes: &[u8]) -> String {
    format!("0x{}", encode_hex_upper(bytes))
}

fn format_claim_fqbn(version: u64, name: &str) -> String {
    format!(
        "Version {}.{}.{}.{}: {name}",
        (version >> 48) & 0xFFFF,
        (version >> 32) & 0xFFFF,
        (version >> 16) & 0xFFFF,
        version & 0xFFFF
    )
}

#[derive(Default, Clone)]
pub(crate) struct VersionInfo {
    pub(crate) description: String,
    pub(crate) company: String,
    pub(crate) version: String,
    pub(crate) product_version: String,
    pub(crate) modified: String,
}

pub(crate) struct ModuleInfo {
    name: String,
    base: u64,
    size: u64,
    path: String,
    load_time: String,
}

fn wide_buf_to_string(buf: &[u16]) -> String {
    crate::windows::decode_wide_units(buf)
}

fn format_duration(value: u64) -> String {
    let total_ms = value / 10_000;
    let ms = total_ms % 1000;
    let total_s = total_ms / 1000;
    let s = total_s % 60;
    let m = (total_s / 60) % 60;
    let h = total_s / 3600;
    format!("{h}:{m:02}:{s:02}.{ms:03}")
}

fn open_process_result(pid: u32, vm_read: bool) -> io::Result<Handle> {
    let primary = if vm_read {
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION
    } else {
        PROCESS_QUERY_LIMITED_INFORMATION
    };
    let fallback = if vm_read {
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ
    } else {
        PROCESS_QUERY_LIMITED_INFORMATION
    };
    Handle::new(unsafe { OpenProcess(primary, 0, pid) })
        .or_else(|_| Handle::new(unsafe { OpenProcess(fallback, 0, pid) }))
}

fn query_image_path(handle: HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
    (ok != 0).then(|| String::from_utf16_lossy(&buffer[..size as usize]))
}

pub fn process_parent_pid(handle: HANDLE) -> Option<u32> {
    unsafe { query_process_basic(handle).map(|info| info.inherited_from_unique_process_id as u32) }
}

unsafe fn query_process_basic(handle: HANDLE) -> Option<ProcessBasicInformation> {
    let mut info = ProcessBasicInformation::default();
    let mut returned = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&mut info as *mut ProcessBasicInformation).cast(),
            size_of::<ProcessBasicInformation>() as u32,
            &mut returned,
        )
    };
    (status >= 0).then_some(info)
}

unsafe fn query_thread_basic(handle: HANDLE) -> Option<ThreadBasicInformation> {
    let mut info = ThreadBasicInformation::default();
    let mut returned = 0u32;
    let status = unsafe {
        NtQueryInformationThread(
            handle,
            THREAD_BASIC_INFORMATION_CLASS,
            (&mut info as *mut ThreadBasicInformation).cast(),
            size_of::<ThreadBasicInformation>() as u32,
            &mut returned,
        )
    };
    (status >= 0).then_some(info)
}

unsafe fn query_thread_start_address(handle: HANDLE) -> Option<u64> {
    let mut address: usize = 0;
    let mut returned = 0u32;
    let status = unsafe {
        NtQueryInformationThread(
            handle,
            THREAD_QUERY_SET_WIN32_START_ADDRESS,
            (&mut address as *mut usize).cast(),
            size_of::<usize>() as u32,
            &mut returned,
        )
    };
    (status >= 0 && address != 0).then_some(address as u64)
}

fn process_times(handle: HANDLE) -> (Option<u64>, u64, u64) {
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    let ok = unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) };
    if ok == 0 {
        return (None, 0, 0);
    }
    (
        Some(filetime_ticks(created)),
        filetime_ticks(kernel),
        filetime_ticks(user),
    )
}

fn thread_times(handle: HANDLE) -> (Option<u64>, u64, u64) {
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    let ok = unsafe { GetThreadTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) };
    if ok == 0 {
        return (None, 0, 0);
    }
    (
        Some(filetime_ticks(created)),
        filetime_ticks(kernel),
        filetime_ticks(user),
    )
}

fn process_working_set(handle: HANDLE) -> Option<usize> {
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &mut counters,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    (ok != 0).then_some(counters.WorkingSetSize)
}

fn process_relations(pid: u32) -> Option<(u32, String, String)> {
    let processes = match crate::windows::process::process::snapshot_processes() {
        Ok(processes) => processes,
        Err(error) => {
            log::warn!("无法创建进程快照读取父子关系：{error}；父进程信息将缺失");
            return None;
        }
    };
    let (ppid, name) = processes
        .iter()
        .find(|(id, _, _)| *id == pid)
        .map(|(_, ppid, name)| (*ppid, name.clone()))?;
    let parent_name = processes
        .iter()
        .find(|(id, _, _)| *id == ppid)
        .map(|(_, _, name)| name.clone())
        .unwrap_or_default();
    Some((ppid, parent_name, name))
}

unsafe fn token_buffer(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    let mut len = 0u32;
    unsafe { GetTokenInformation(token, class, ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return None;
    }
    let words = (len as usize).div_ceil(size_of::<u64>()).max(1);
    let mut buffer = vec![0u64; words];
    let capacity = (words * size_of::<u64>()) as u32;
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast(),
            capacity,
            &mut returned,
        )
    };
    (ok != 0).then_some(buffer)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivilegeAction {
    Enable,
    Disable,
    Remove,
}

unsafe fn sid_to_string(sid: PSID) -> String {
    if sid.is_null() {
        return String::new();
    }
    let mut name = vec![0u16; 256];
    let mut domain = vec![0u16; 256];
    let mut name_len = name.len() as u32;
    let mut domain_len = domain.len() as u32;
    let mut use_type = 0;
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut use_type,
        )
    };
    if ok == 0 {
        return String::new();
    }
    let name = String::from_utf16_lossy(&name[..(name_len as usize).min(name.len())]);
    let domain = String::from_utf16_lossy(&domain[..(domain_len as usize).min(domain.len())]);
    if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    }
}

unsafe fn privilege_name(luid: &LUID) -> Option<String> {
    let mut len = 128u32;
    let mut buffer = vec![0u16; len as usize];
    let ok = unsafe { LookupPrivilegeNameW(ptr::null(), luid, buffer.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(
        &buffer[..(len as usize).min(buffer.len())],
    ))
}

unsafe fn privilege_display(name: &str) -> String {
    let wname = wide(name);
    let mut len = 256u32;
    let mut buffer = vec![0u16; len as usize];
    let mut lang = 0u32;
    let ok = unsafe {
        LookupPrivilegeDisplayNameW(
            ptr::null(),
            wname.as_ptr(),
            buffer.as_mut_ptr(),
            &mut len,
            &mut lang,
        )
    };
    if ok == 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buffer[..(len as usize).min(buffer.len())])
}


fn kernel_sid_strings(bytes: &[u8]) -> (String, String) {
    let Some(valid) = valid_sid_slice(bytes) else {
        return (String::new(), String::new());
    };
    let sid = valid.as_ptr() as PSID;
    let user = unsafe { sid_to_string(sid) };
    let sid_text = sid_to_sid_string(sid);
    (user, sid_text)
}

fn kernel_integrity(bytes: &[u8]) -> String {
    let Some(valid) = valid_sid_slice(bytes) else {
        return String::new();
    };
    let count = valid[1] as usize;
    let offset = 8 + (count - 1) * 4;
    let rid = u32::from_le_bytes([
        valid[offset],
        valid[offset + 1],
        valid[offset + 2],
        valid[offset + 3],
    ]);
    integrity_name(rid).to_owned()
}

fn take_token_bytes<'a>(
    payload: &'a [u8],
    offset: &mut usize,
    len: usize,
) -> Option<&'a [u8]> {
    let end = offset.checked_add(len)?;
    if end > payload.len() {
        return None;
    }
    let bytes = &payload[*offset..end];
    *offset = end;
    Some(bytes)
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    if !bytes.len().is_multiple_of(2) {
        return String::new();
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn parse_payload_sid_entries(
    payload: &[u8],
    offset: &mut usize,
    count: usize,
    destination: &mut Vec<(String, u32)>,
) -> Option<()> {
    for _ in 0..count {
        let bytes = take_token_bytes(payload, offset, opensysview_proto::ProcessSidEntry::SIZE)?;
        let entry = opensysview_proto::ProcessSidEntry::decode(bytes)?;
        let sid_len = (entry.sid_len as usize).min(entry.sid.len());
        let (name, sid_text) = kernel_sid_strings(&entry.sid[..sid_len]);
        let display = if name.is_empty() { sid_text } else { name };
        if !display.is_empty() {
            destination.push((display, entry.attributes));
        }
    }
    Some(())
}

fn parse_claim_values(
    value_type: u32,
    value_count: u32,
    bytes: &[u8],
) -> Option<Vec<String>> {
    let mut values = Vec::new();
    let mut offset = 0usize;
    let count = value_count.min(opensysview_proto::MAX_TOKEN_CLAIM_VALUES);
    for _ in 0..count {
        let value = match value_type {
            opensysview_proto::token_claim_type::INT64 => {
                let raw = take_token_bytes(bytes, &mut offset, 8)?;
                let value = i64::from_le_bytes(raw.try_into().ok()?);
                value.to_string()
            }
            opensysview_proto::token_claim_type::UINT64 => {
                let raw = take_token_bytes(bytes, &mut offset, 8)?;
                let value = u64::from_le_bytes(raw.try_into().ok()?);
                value.to_string()
            }
            opensysview_proto::token_claim_type::BOOLEAN => {
                let raw = take_token_bytes(bytes, &mut offset, 8)?;
                let value = u64::from_le_bytes(raw.try_into().ok()?);
                if value != 0 {
                    "True".to_owned()
                } else {
                    "False".to_owned()
                }
            }
            opensysview_proto::token_claim_type::STRING => {
                let raw = take_token_bytes(bytes, &mut offset, 4)?;
                let len = u32::from_le_bytes(raw.try_into().ok()?) as usize;
                if !len.is_multiple_of(2)
                    || len > opensysview_proto::MAX_TOKEN_CLAIM_STRING_UNITS * 2
                {
                    return None;
                }
                let text = take_token_bytes(bytes, &mut offset, len)?;
                decode_utf16_le(text)
            }
            opensysview_proto::token_claim_type::FQBN => {
                let version_raw = take_token_bytes(bytes, &mut offset, 8)?;
                let version = u64::from_le_bytes(version_raw.try_into().ok()?);
                let len_raw = take_token_bytes(bytes, &mut offset, 4)?;
                let len = u32::from_le_bytes(len_raw.try_into().ok()?) as usize;
                if !len.is_multiple_of(2)
                    || len > opensysview_proto::MAX_TOKEN_CLAIM_STRING_UNITS * 2
                {
                    return None;
                }
                let name = take_token_bytes(bytes, &mut offset, len)?;
                format_claim_fqbn(version, &decode_utf16_le(name))
            }
            opensysview_proto::token_claim_type::SID
            | opensysview_proto::token_claim_type::OCTET_STRING => {
                let raw = take_token_bytes(bytes, &mut offset, 4)?;
                let len = u32::from_le_bytes(raw.try_into().ok()?) as usize;
                if len > opensysview_proto::MAX_TOKEN_CLAIM_VALUE_BYTES {
                    return None;
                }
                let value = take_token_bytes(bytes, &mut offset, len)?;
                if value_type == opensysview_proto::token_claim_type::SID {
                    format_claim_sid_bytes(value)
                } else {
                    format_claim_octet_bytes(value)
                }
            }
            _ => break,
        };
        values.push(value);
    }
    Some(values)
}

#[cfg(test)]
fn parse_kernel_token_payload(payload: &[u8]) -> Option<TokenData> {
    parse_kernel_token_payload_with_details(payload, true)
}

fn parse_kernel_token_payload_with_details(
    payload: &[u8],
    include_security_tables: bool,
) -> Option<TokenData> {
    let header = process_codec::query_process_token_header(payload)?;
    let mut offset = opensysview_proto::ProcessTokenHeader::SIZE;
    let user_len = header.user_sid_len as usize;
    if user_len > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    let user_sid = take_token_bytes(payload, &mut offset, user_len)?;
    let integrity_len = header.integrity_sid_len as usize;
    if integrity_len > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    let integrity_sid = take_token_bytes(payload, &mut offset, integrity_len)?;
    let app_container_len = header.app_container_sid_len as usize;
    if app_container_len > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    let app_container_sid = take_token_bytes(payload, &mut offset, app_container_len)?;
    let linked_user_len = header.linked_user_sid_len as usize;
    if linked_user_len > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    let linked_user_sid = take_token_bytes(payload, &mut offset, linked_user_len)?;
    let linked_integrity_len = header.linked_integrity_sid_len as usize;
    if linked_integrity_len > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    let linked_integrity_sid =
        take_token_bytes(payload, &mut offset, linked_integrity_len)?;

    let (user, sid) = kernel_sid_strings(user_sid);
    let mut data = TokenData::empty();
    data.user = user;
    data.sid = sid;
    data.integrity = kernel_integrity(integrity_sid);
    if app_container_len > 0 {
        let (_, app_container_text) = kernel_sid_strings(app_container_sid);
        data.app_container = app_container_text;
    }
    data.elevation_type = header.elevation_type;
    data.elevated = header.flags & opensysview_proto::token_flags::ELEVATED != 0;
    data.linked_token_present =
        header.flags & opensysview_proto::token_flags::LINKED_TOKEN != 0;
    data.linked_token_elevation_type = header.linked_elevation_type;
    data.linked_token_elevated =
        header.flags & opensysview_proto::token_flags::LINKED_TOKEN_ELEVATED != 0;
    if data.linked_token_present {
        let (linked_user, linked_sid) = kernel_sid_strings(linked_user_sid);
        data.linked_token_user = linked_user;
        data.linked_token_sid = linked_sid;
        data.linked_token_integrity = kernel_integrity(linked_integrity_sid);
    }
    data.claims_truncated =
        header.flags & opensysview_proto::token_flags::CLAIMS_TRUNCATED != 0;
    if !include_security_tables {
        return Some(data);
    }

    let group_count = header.group_count.min(opensysview_proto::MAX_TOKEN_GROUPS) as usize;
    parse_payload_sid_entries(payload, &mut offset, group_count, &mut data.groups)?;
    let privilege_count =
        header.privilege_count.min(opensysview_proto::MAX_TOKEN_PRIVILEGES) as usize;
    for _ in 0..privilege_count {
        let bytes = take_token_bytes(
            payload,
            &mut offset,
            opensysview_proto::ProcessPrivilegeEntry::SIZE,
        )?;
        let entry = opensysview_proto::ProcessPrivilegeEntry::decode(bytes)?;
        let luid = LUID {
            LowPart: entry.luid_low,
            HighPart: entry.luid_high as i32,
        };
        let name = unsafe { privilege_name(&luid) }
            .unwrap_or_else(|| format!("0x{:X}", entry.luid_low));
        let state = if entry.attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT != 0 {
            "默认启用"
        } else if entry.attributes & SE_PRIVILEGE_ENABLED != 0 {
            "已启用"
        } else {
            "已禁用"
        };
        let desc = unsafe { privilege_display(&name) };
        data.privileges.push((name, state.to_owned(), desc));
    }
    let capability_count =
        header.capability_count.min(opensysview_proto::MAX_TOKEN_CAPABILITIES) as usize;
    parse_payload_sid_entries(
        payload,
        &mut offset,
        capability_count,
        &mut data.capabilities,
    )?;

    let claim_count = header.claim_count.min(opensysview_proto::MAX_TOKEN_CLAIMS) as usize;
    for _ in 0..claim_count {
        let entry_bytes = take_token_bytes(
            payload,
            &mut offset,
            opensysview_proto::ProcessClaimEntry::SIZE,
        )?;
        let entry = opensysview_proto::ProcessClaimEntry::decode(entry_bytes)?;
        if entry.value_type > u16::MAX as u32
            || entry.scope > opensysview_proto::token_claim_scope::DEVICE
        {
            return None;
        }
        let name_len = (entry.name_len as usize).checked_mul(2)?;
        if name_len > opensysview_proto::MAX_TOKEN_CLAIM_NAME_UNITS * 2 {
            return None;
        }
        let name_bytes = take_token_bytes(payload, &mut offset, name_len)?;
        let values_len = entry.values_bytes_len as usize;
        if values_len > opensysview_proto::MAX_TOKEN_CLAIM_PAYLOAD_BYTES {
            return None;
        }
        let values_bytes = take_token_bytes(payload, &mut offset, values_len)?;
        let values = parse_claim_values(entry.value_type, entry.value_count, values_bytes)?;
        data.claims.push(TokenClaim {
            scope: entry.scope,
            name: decode_utf16_le(name_bytes),
            value_type: entry.value_type as u16,
            flags: entry.flags,
            values,
            truncated: false,
        });
    }
    Some(data)
}

fn parse_kernel_token_user_integrity(payload: &[u8]) -> Option<(String, String)> {
    let header = process_codec::query_process_token_header(payload)?;
    let mut offset = opensysview_proto::ProcessTokenHeader::SIZE;
    let user_len = header.user_sid_len as usize;
    if user_len > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    let user_sid = take_token_bytes(payload, &mut offset, user_len)?;
    let integrity_len = header.integrity_sid_len as usize;
    if integrity_len > opensysview_proto::SID_MAX_SIZE {
        return None;
    }
    let integrity_sid = take_token_bytes(payload, &mut offset, integrity_len)?;
    let (user, _) = kernel_sid_strings(user_sid);
    Some((user, kernel_integrity(integrity_sid)))
}

fn kernel_token_from_driver(pid: u32, include_security_tables: bool) -> Option<TokenData> {
    let payload = crate::windows::kernel::driver_control::with_driver(|driver| driver.query_process_token(pid)).ok()?;
    parse_kernel_token_payload_with_details(&payload, include_security_tables)
}

/// 进程列表在用户态令牌读取失败（PPL/权限不足）时，按进程仅查询一次驱动令牌摘要。
/// 只解析用户名与完整性级别，不遍历特权/组/Claim 或执行 Win32 特权名称查询。
pub(crate) fn driver_token_user_integrity(pid: u32) -> Option<(String, String)> {
    let payload = crate::windows::kernel::driver_control::with_driver(|driver| driver.query_process_token_summary(pid)).ok()?;
    parse_kernel_token_user_integrity(&payload)
}

unsafe fn read_utf16_pointer(
    pointer: *const u16,
    max_units: usize,
    truncated: &mut bool,
) -> Vec<u16> {
    let mut units = Vec::new();
    if pointer.is_null() {
        return units;
    }
    if units.try_reserve_exact(max_units).is_err() {
        *truncated = true;
        return units;
    }
    for index in 0..max_units {
        let unit = unsafe { *pointer.add(index) };
        if unit == 0 {
            return units;
        }
        units.push(unit);
    }
    *truncated = true;
    units
}

unsafe fn format_user_claim_value(
    value_type: u16,
    values: &CLAIM_SECURITY_ATTRIBUTE_V1_0,
    index: usize,
    truncated: &mut bool,
) -> Option<String> {
    match value_type as u32 {
        opensysview_proto::token_claim_type::INT64 => {
            let pointer = unsafe { values.pInt64 };
            if pointer.is_null() {
                return None;
            }
            Some(unsafe { *pointer.add(index) }.to_string())
        }
        opensysview_proto::token_claim_type::UINT64 => {
            let pointer = unsafe { values.pUint64 };
            if pointer.is_null() {
                return None;
            }
            Some(unsafe { *pointer.add(index) }.to_string())
        }
        opensysview_proto::token_claim_type::BOOLEAN => {
            let pointer = unsafe { values.pUint64 };
            if pointer.is_null() {
                return None;
            }
            Some(if unsafe { *pointer.add(index) } != 0 {
                "True".into()
            } else {
                "False".into()
            })
        }
        opensysview_proto::token_claim_type::STRING => {
            let pointer = unsafe { values.ppString };
            if pointer.is_null() {
                return None;
            }
            let text = unsafe { *pointer.add(index) };
            let units = unsafe {
                read_utf16_pointer(
                    text,
                    opensysview_proto::MAX_TOKEN_CLAIM_STRING_UNITS,
                    truncated,
                )
            };
            Some(String::from_utf16_lossy(&units))
        }
        opensysview_proto::token_claim_type::FQBN => {
            let pointer = unsafe { values.pFqbn };
            if pointer.is_null() {
                return None;
            }
            let fqbn = unsafe { *pointer.add(index) };
            let units = unsafe {
                read_utf16_pointer(
                    fqbn.Name,
                    opensysview_proto::MAX_TOKEN_CLAIM_STRING_UNITS,
                    truncated,
                )
            };
            Some(format_claim_fqbn(fqbn.Version, &String::from_utf16_lossy(&units)))
        }
        opensysview_proto::token_claim_type::SID
        | opensysview_proto::token_claim_type::OCTET_STRING => {
            let pointer = unsafe { values.pOctetString };
            if pointer.is_null() {
                return None;
            }
            let octet = unsafe { *pointer.add(index) };
            let declared = octet.ValueLength as usize;
            let length = declared.min(opensysview_proto::MAX_TOKEN_CLAIM_VALUE_BYTES);
            if declared > length {
                *truncated = true;
            }
            if length == 0 {
                return Some(if value_type as u32 == opensysview_proto::token_claim_type::SID {
                    String::new()
                } else {
                    "0x".into()
                });
            }
            if octet.pValue.is_null() {
                return None;
            }
            let bytes = unsafe {
                std::slice::from_raw_parts(octet.pValue.cast::<u8>(), length)
            };
            Some(if value_type as u32 == opensysview_proto::token_claim_type::SID {
                format_claim_sid_bytes(bytes)
            } else {
                format_claim_octet_bytes(bytes)
            })
        }
        _ => None,
    }
}

unsafe fn parse_user_claims(
    buffer: &[u64],
    scope: u32,
    out: &mut Vec<TokenClaim>,
    truncated: &mut bool,
) {
    if buffer.len().saturating_mul(8) < size_of::<CLAIM_SECURITY_ATTRIBUTES_INFORMATION>() {
        *truncated = true;
        return;
    }
    let info = unsafe {
        ptr::read_unaligned(buffer.as_ptr() as *const CLAIM_SECURITY_ATTRIBUTES_INFORMATION)
    };
    let attribute_pointer = unsafe { info.Attribute.pAttributeV1 };
    let declared = info.AttributeCount as usize;
    let remaining = (opensysview_proto::MAX_TOKEN_CLAIMS as usize).saturating_sub(out.len());
    let limit = declared.min(remaining);
    if declared > limit {
        *truncated = true;
    }
    if limit == 0 {
        return;
    }
    if attribute_pointer.is_null() {
        *truncated = true;
        return;
    }
    for index in 0..limit {
        let attribute = unsafe { ptr::read_unaligned(attribute_pointer.add(index)) };
        let mut claim = TokenClaim {
            scope,
            name: String::new(),
            value_type: attribute.ValueType,
            flags: attribute.Flags,
            values: Vec::new(),
            truncated: false,
        };
        let name_units = unsafe {
            read_utf16_pointer(
                attribute.Name,
                opensysview_proto::MAX_TOKEN_CLAIM_NAME_UNITS,
                &mut claim.truncated,
            )
        };
        claim.name = String::from_utf16_lossy(&name_units);
        let declared_values = attribute.ValueCount as usize;
        let value_limit = declared_values.min(opensysview_proto::MAX_TOKEN_CLAIM_VALUES as usize);
        if declared_values > value_limit {
            claim.truncated = true;
        }
        for value_index in 0..value_limit {
            match unsafe {
                format_user_claim_value(
                    attribute.ValueType,
                    &attribute.Values,
                    value_index,
                    &mut claim.truncated,
                )
            } {
                Some(value) => claim.values.push(value),
                None => {
                    claim.truncated = true;
                    break;
                }
            }
        }
        out.push(claim);
    }
}

unsafe fn token_handle_user(token: HANDLE) -> (String, String) {
    let Some(buffer) = (unsafe { token_buffer(token, TokenUser) }) else {
        return (String::new(), String::new());
    };
    let user = unsafe { ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_USER) };
    (unsafe { sid_to_string(user.User.Sid) }, sid_to_sid_string(user.User.Sid))
}

unsafe fn token_handle_integrity(token: HANDLE) -> String {
    let Some(buffer) = (unsafe { token_buffer(token, TokenIntegrityLevel) }) else {
        return String::new();
    };
    let label = unsafe { ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    if label.Label.Sid.is_null() {
        return String::new();
    }
    let count = unsafe { *GetSidSubAuthorityCount(label.Label.Sid) };
    if count == 0 {
        return String::new();
    }
    let rid = unsafe { *GetSidSubAuthority(label.Label.Sid, (count - 1) as u32) };
    integrity_name(rid).to_owned()
}

unsafe fn token_handle_elevation(token: HANDLE) -> (u32, bool) {
    let elevation_type = unsafe { token_buffer(token, TokenElevationType) }
        .and_then(|buffer| {
            (buffer.len().saturating_mul(8) >= 4)
                .then(|| unsafe { *(buffer.as_ptr() as *const u32) })
        })
        .unwrap_or(0);
    let elevated = unsafe { token_buffer(token, TokenElevation) }
        .and_then(|buffer| {
            (buffer.len().saturating_mul(8) >= size_of::<TOKEN_ELEVATION>()).then(|| {
                unsafe { ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_ELEVATION) }
                    .TokenIsElevated
                    != 0
            })
        })
        .unwrap_or(false);
    (elevation_type, elevated)
}

fn parse_user_sid_list(buffer: &[u64], destination: &mut Vec<(String, u32)>) {
    if buffer.len().saturating_mul(8) < std::mem::offset_of!(TOKEN_GROUPS, Groups) {
        return;
    }
    let base = buffer.as_ptr() as *const u8;
    let count = unsafe { *(base as *const u32) } as usize;
    let groups = unsafe {
        base.add(std::mem::offset_of!(TOKEN_GROUPS, Groups)) as *const SID_AND_ATTRIBUTES
    };
    for index in 0..count.min(4096) {
        let group = unsafe { *groups.add(index) };
        let name = unsafe { sid_to_string(group.Sid) };
        if !name.is_empty() {
            destination.push((name, group.Attributes));
        }
    }
}

fn parse_user_privileges(buffer: &[u64], destination: &mut Vec<(String, String, String)>) {
    if buffer.len().saturating_mul(8) < std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges) {
        return;
    }
    let base = buffer.as_ptr() as *const u8;
    let count = unsafe { *(base as *const u32) } as usize;
    let privileges = unsafe {
        base.add(std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges))
            as *const LUID_AND_ATTRIBUTES
    };
    for index in 0..count.min(4096) {
        let privilege = unsafe { *privileges.add(index) };
        let name = unsafe { privilege_name(&privilege.Luid) }
            .unwrap_or_else(|| format!("0x{:X}", privilege.Luid.LowPart));
        let state = if privilege.Attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT != 0 {
            "默认启用"
        } else if privilege.Attributes & SE_PRIVILEGE_ENABLED != 0 {
            "已启用"
        } else {
            "已禁用"
        };
        let desc = unsafe { privilege_display(&name) };
        destination.push((name, state.to_owned(), desc));
    }
}

unsafe fn query_token(process: HANDLE, include_security_tables: bool) -> Option<TokenData> {
    let mut raw = ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return None;
    }
    let token = Handle::new(raw).ok()?;
    let mut data = TokenData::empty();
    let (user, sid) = unsafe { token_handle_user(token.0) };
    data.user = user;
    data.sid = sid;
    data.integrity = unsafe { token_handle_integrity(token.0) };
    if include_security_tables {
        if let Some(buffer) = unsafe { token_buffer(token.0, TokenGroups) } {
            parse_user_sid_list(&buffer, &mut data.groups);
        }
        if let Some(buffer) = unsafe { token_buffer(token.0, TokenCapabilities) } {
            parse_user_sid_list(&buffer, &mut data.capabilities);
        }
        if let Some(buffer) = unsafe { token_buffer(token.0, TokenPrivileges) } {
            parse_user_privileges(&buffer, &mut data.privileges);
        }
    }
    if let Some(buffer) = unsafe { token_buffer(token.0, TokenAppContainerSid) } {
        if buffer.len().saturating_mul(8) >= size_of::<TOKEN_APPCONTAINER_INFORMATION>() {
            let info = unsafe {
                ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION)
            };
            if !info.TokenAppContainer.is_null() {
                data.app_container = sid_to_sid_string(info.TokenAppContainer);
            }
        }
    }
    let (elevation_type, elevated) = unsafe { token_handle_elevation(token.0) };
    data.elevation_type = elevation_type;
    data.elevated = elevated;
    if matches!(elevation_type, 2 | 3) {
        if let Some(buffer) = unsafe { token_buffer(token.0, TokenLinkedToken) } {
            if buffer.len().saturating_mul(8) >= size_of::<TOKEN_LINKED_TOKEN>() {
                let linked = unsafe {
                    ptr::read_unaligned(buffer.as_ptr() as *const TOKEN_LINKED_TOKEN)
                }
                .LinkedToken;
                if !linked.is_null() {
                    if let Ok(linked_handle) = Handle::new(linked) {
                        data.linked_token_present = true;
                        let (linked_user, linked_sid) =
                            unsafe { token_handle_user(linked_handle.0) };
                        data.linked_token_user = linked_user;
                        data.linked_token_sid = linked_sid;
                        data.linked_token_integrity =
                            unsafe { token_handle_integrity(linked_handle.0) };
                        let (linked_type, linked_elevated) =
                            unsafe { token_handle_elevation(linked_handle.0) };
                        data.linked_token_elevation_type = linked_type;
                        data.linked_token_elevated = linked_elevated;
                    }
                }
            }
        }
    }
    if include_security_tables {
        let mut claims_truncated = false;
        if let Some(buffer) = unsafe { token_buffer(token.0, TokenUserClaimAttributes) } {
            unsafe {
                parse_user_claims(
                    &buffer,
                    opensysview_proto::token_claim_scope::USER,
                    &mut data.claims,
                    &mut claims_truncated,
                );
            }
        }
        if let Some(buffer) = unsafe { token_buffer(token.0, TokenDeviceClaimAttributes) } {
            unsafe {
                parse_user_claims(
                    &buffer,
                    opensysview_proto::token_claim_scope::DEVICE,
                    &mut data.claims,
                    &mut claims_truncated,
                );
            }
        }
        data.claims_truncated = claims_truncated;
    }
    Some(data)
}

unsafe extern "system" fn stack_read_memory(
    process: HANDLE,
    address: u64,
    buffer: *mut c_void,
    size: u32,
    read: *mut u32,
) -> i32 {
    let mut bytes = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            address as *const c_void,
            buffer,
            size as usize,
            &mut bytes,
        )
    };
    if !read.is_null() {
        unsafe { *read = bytes as u32 };
    }
    ok
}

/// Empty/unresolved stack frames are never classified as system modules.
fn stack_frame_is_system(path: &str, company: &str) -> bool {
    let path = path.trim();
    if path.is_empty() {
        return false;
    }
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    let company = company.trim().to_ascii_lowercase();
    normalized.starts_with("c:\\windows\\") || company.contains("microsoft")
}

pub fn query_handles(pid: u32) -> (DetailTable, Vec<HandleInfo>) {
    match crate::windows::kernel::sys_ops::query_process_handles(pid) {
        Ok(mut entries) => {
            entries.sort_by_cached_key(|entry| {
                (
                    entry.kind.to_ascii_lowercase(),
                    entry.name.to_ascii_lowercase(),
                    entry.handle,
                )
            });
            build_handle_table(&entries)
        }
        Err(error) => {
            log::warn!("failed to enumerate process handles for pid {pid}: {error}");
            (handles_table(), Vec::new())
        }
    }
}

fn build_handle_table(entries: &[HandleEntry]) -> (DetailTable, Vec<HandleInfo>) {
    let mut table = handles_table();
    let mut records = Vec::with_capacity(entries.len());
    for entry in entries {
        table.row_keys.push(records.len().to_string());
        table.push(vec![
            entry.kind.clone(),
            entry.name.clone(),
            format!("0x{:X}", entry.handle),
            format!("0x{:X}", entry.access),
            format!("0x{:X}", entry.object),
        ]);
        records.push(HandleInfo {
            kind: entry.kind.clone(),
            name: entry.name.clone(),
            name_known: entry.name_known,
            handle: entry.handle,
            access: entry.access,
            object: entry.object,
        });
    }
    (table, records)
}

fn system_root() -> &'static str {
    static SYSTEM_ROOT: OnceLock<String> = OnceLock::new();
    SYSTEM_ROOT
        .get_or_init(|| std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
        .trim_end_matches(['\\', '/'])
}

pub(crate) fn module_dos_path(path: &str) -> String {
    let mut path = path.trim().to_owned();
    if let Some(rest) = path.strip_prefix(r"\??\") {
        path = rest.to_owned();
    }
    let system_root = system_root();
    if let Some(rest) = path.strip_prefix(r"\SystemRoot\") {
        path = format!("{system_root}\\{rest}");
    } else if let Some(rest) = path
        .strip_prefix("System32\\")
        .or_else(|| path.strip_prefix("system32\\"))
    {
        path = format!("{system_root}\\System32\\{rest}");
    }
    path
}

fn collect_kcb(
    peb_address: usize,
    vm_process: Option<&Handle>,
    modules: &[ModuleInfo],
    version_cache: &mut HashMap<String, VersionInfo>,
) -> (DetailTable, Vec<CallbackInfo>) {
    let mut table = kcb_table();
    let mut records = Vec::new();
    let (Some(process), true) = (vm_process, peb_address != 0) else {
        return (table, records);
    };
    let callback_table = read_mem::<usize>(process.0, peb_address + 0x58).unwrap_or(0);
    if callback_table == 0 {
        return (table, records);
    }
    let mut export_cache: HashMap<u64, HashMap<u64, String>> = HashMap::new();
    for index in 0..512u32 {
        let address = match read_mem::<usize>(
            process.0,
            callback_table.wrapping_add(index as usize * size_of::<usize>()),
        ) {
            Some(address) if address != 0 => address as u64,
            _ => break,
        };
        let module = modules
            .iter()
            .filter(|module| {
                module.base != 0
                    && address >= module.base
                    && address < module.base.saturating_add(module.size)
            })
            .max_by_key(|module| module.base);
        let mut name = String::new();
        let mut path = String::new();
        let (module_base, module_size) = if let Some(module) = module {
            path = module.path.clone();
            let exports = export_cache
                .entry(module.base)
                .or_insert_with(|| module_export_map(&module.path));
            if let Some(found) = exports.get(&(address - module.base)) {
                name = found.clone();
            }
            (module.base, module.size)
        } else {
            (0, 0)
        };
        let version = if path.is_empty() {
            VersionInfo::default()
        } else {
            version_info_cached(version_cache, &path).clone()
        };
        let display_name = if name.is_empty() {
            "-".into()
        } else {
            name.clone()
        };
        table.row_keys.push(records.len().to_string());
        table.push(vec![
            index.to_string(),
            display_name,
            format!("0x{address:X}"),
            if path.is_empty() {
                "-".into()
            } else {
                path.clone()
            },
            if version.description.is_empty() {
                "-".into()
            } else {
                version.description
            },
            if version.company.is_empty() {
                "-".into()
            } else {
                version.company
            },
        ]);
        records.push(CallbackInfo {
            name,
            address,
            path,
            module_base,
            module_size,
        });
    }
    (table, records)
}

fn modules_from_driver(pid: u32) -> Vec<ModuleInfo> {
    let Ok(entries) =
        crate::windows::kernel::driver_control::with_driver(|driver| driver.query_process_modules(pid))
    else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter_map(|entry| {
            let name = process_codec::decode_utf16_field(&entry.name);
            let path = process_codec::decode_utf16_field(&entry.path);
            if name.is_empty() && path.is_empty() && entry.base == 0 {
                return None;
            }
            let load_time = if entry.load_time == 0 {
                String::new()
            } else {
                format_local_filetime_dash(entry.load_time)
            };
            Some(ModuleInfo {
                name,
                base: entry.base,
                size: entry.size,
                path,
                load_time,
            })
        })
        .collect()
}

/// 按“最小刷新原则”只采集 `scope` 指定的数据组；首次进入传 `ALL`。
/// 仅采集指定线程的详细信息并返回其调用栈表，避免为取单个 tid 采集进程全部线程。
pub fn query_thread_stack(pid: u32, tid: u32) -> Result<DetailTable, BackendError> {
    let driver_connected = crate::windows::kernel::driver_control::is_connected();
    let vm_process = match open_process_result(pid, true) {
        Ok(handle) => Some(handle),
        Err(error) => {
            if driver_connected {
                log::debug!("线程栈改用驱动读取：{error}");
            } else {
                log::warn!("无法读取进程内存：{error}；线程栈将显示为空");
            }
            None
        }
    };
    let modules = if vm_process.is_none() && driver_connected {
        modules_from_driver(pid)
    } else {
        let mut modules = collect_modules(pid);
        if modules.is_empty() && driver_connected {
            modules = modules_from_driver(pid);
        }
        modules
    };
    let mut version_cache: HashMap<String, VersionInfo> = HashMap::new();
    let (_table, details) = threads::collect_threads_filtered(
        pid,
        &modules,
        &mut version_cache,
        vm_process.as_ref(),
        Some(tid),
    );
    Ok(details
        .into_iter()
        .next()
        .map(|thread| thread.stack)
        .unwrap_or_else(thread_stack_table))
}

pub fn query_scoped(pid: u32, scope: ProcessDetailsScope) -> Result<ProcessDetails, BackendError> {
    query_scoped_inner(pid, scope, None)
}

pub fn query_scoped_cancellable(
    pid: u32,
    scope: ProcessDetailsScope,
    cancel: &crate::services::background::CancelToken,
) -> Result<ProcessDetails, BackendError> {
    query_scoped_inner(pid, scope, Some(cancel))
}

fn query_scoped_inner(
    pid: u32,
    scope: ProcessDetailsScope,
    cancel: Option<&crate::services::background::CancelToken>,
) -> Result<ProcessDetails, BackendError> {
    let cancelled = || cancel.is_some_and(|token| token.is_cancelled());
    let mut details = ProcessDetails::empty(pid);
    if scope.is_empty() {
        details.base_loaded = true;
        return Ok(details);
    }
    let need_basic = scope.contains(ProcessDetailsScope::BASIC);
    let need_modules = scope.contains(ProcessDetailsScope::MODULES);
    let need_threads = scope.contains(ProcessDetailsScope::THREADS);
    let need_security = scope.contains(ProcessDetailsScope::SECURITY);
    let need_env = scope.contains(ProcessDetailsScope::ENV);
    let need_windows = scope.contains(ProcessDetailsScope::WINDOWS);
    let need_kcb = scope.contains(ProcessDetailsScope::KCB);
    let need_peb = scope.contains(ProcessDetailsScope::PEB);
    let need_protection = scope.contains(ProcessDetailsScope::PROTECTION);
    let need_network = scope.contains(ProcessDetailsScope::NETWORK);
    let need_token = need_basic || need_security;
    // 一次采集内只读一次连接状态，避免逐字段反复加锁；驱动未连接时不发起任何回退查询。
    let driver_connected = crate::windows::kernel::driver_control::is_connected();

    let relations = if need_basic {
        process_relations(pid)
    } else {
        None
    };
    let relations_known = relations.is_some();
    let (mut ppid, parent_name, mut proc_name) = relations.unwrap_or_default();
    let need_process_handle = need_basic
        || need_security
        || need_env
        || need_kcb
        || need_peb
        || need_windows
        || need_network
        || need_modules;
    let process = if need_process_handle {
        match open_process_result(pid, false) {
            Ok(handle) => Some(handle),
            Err(error) => {
                log::warn!(
                    "无法打开进程：{error}（权限不足或进程已退出）；需要进程句柄的属性将显示为空"
                );
                None
            }
        }
    } else {
        None
    };
    let need_vm_process =
        need_basic || need_threads || need_env || need_kcb || need_peb || need_modules;
    let vm_process = if need_vm_process {
        match open_process_result(pid, true) {
            Ok(handle) => Some(handle),
            Err(error) => {
                if driver_connected {
                    log::debug!("进程属性改用驱动读取：{error}");
                } else {
                    log::warn!("无法读取进程内存：{error}；内存、PEB、环境变量等列表将显示为空");
                }
                None
            }
        }
    } else {
        None
    };
    let need_peb_address = need_basic || need_env || need_kcb || need_peb || need_modules;
    let peb_address = if need_peb_address {
        let peb_info = process
            .as_ref()
            .and_then(|handle| unsafe { query_process_basic(handle.0) });
        let address = peb_info.map(|info| info.peb_base_address).unwrap_or(0);
        if vm_process.is_some() && address == 0 {
            log::warn!("无法读取进程的 PEB：进程可能已退出；PEB、环境变量与内核回调表将显示为空");
        }
        address
    } else {
        0
    };
    let mut path = if need_basic || need_windows || need_network {
        process
            .as_ref()
            .and_then(|handle| query_image_path(handle.0))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let mut modules = if (need_modules || need_threads || need_kcb) && !cancelled() {
        if vm_process.is_none() && driver_connected {
            modules_from_driver(pid)
        } else {
            let mut modules = collect_modules(pid);
            if modules.is_empty() && driver_connected {
                modules = modules_from_driver(pid);
            }
            modules
        }
    } else {
        Vec::new()
    };
    if need_modules && !modules.is_empty() {
        attach_load_times(&mut modules, peb_address, vm_process.as_ref());
    }
    if cancelled() {
        details.cancelled = true;
        return Ok(details);
    }
    let mut version_cache: HashMap<String, VersionInfo> = HashMap::new();
    let token = if need_token {
        let mut token = process
            .as_ref()
            .and_then(|handle| unsafe { query_token(handle.0, need_security) });
        let missing = token
            .as_ref()
            .is_none_or(|token| token.user.is_empty() || token.sid.is_empty());
        if missing
            && driver_connected
            && let Some(kernel_token) = kernel_token_from_driver(pid, need_security)
        {
            token = Some(kernel_token);
        }
        if token.is_none() {
            log::warn!("cannot read process token: access denied or driver disconnected");
        }
        token
    } else {
        None
    };

    let mut user = "-".to_owned();
    let mut integrity = "-".to_owned();
    if let Some(token) = &token {
        if !token.user.is_empty() {
            user = token.user.clone();
        }
        if !token.integrity.is_empty() {
            integrity = token.integrity.clone();
        }
    }
    let mut session = "-".to_owned();
    let mut session_known = false;
    if need_token {
        let mut id = 0u32;
        if unsafe { ProcessIdToSessionId(pid, &mut id) } != 0 {
            session = id.to_string();
            session_known = true;
        }
    }
    let mut created = if need_basic {
        process
            .as_ref()
            .map(|handle| process_times(handle.0).0)
            .unwrap_or(None)
    } else {
        None
    };
    let mut command_line = String::new();
    let mut current_dir = String::new();
    let mut image_base = 0u64;
    let mut env_entries: Vec<(String, String)> = Vec::new();
    let mut params = 0usize;
    if let Some(handle) = &vm_process
        && peb_address != 0
    {
        if need_basic {
            image_base = read_mem::<u64>(handle.0, peb_address + 0x10).unwrap_or(0);
        }
        if need_basic || need_env || need_peb {
            params = read_mem::<usize>(handle.0, peb_address + 0x20).unwrap_or(0);
        }
        if need_basic && params != 0 {
            command_line = read_unicode_string(handle.0, params + 0x70).unwrap_or_default();
            current_dir = read_unicode_string(handle.0, params + 0x38).unwrap_or_default();
        }
        if need_env && params != 0 {
            if let Some(environment) = read_mem::<usize>(handle.0, params + 0x80) {
                if let Some(entries) = read_environment_block(handle.0, environment) {
                    env_entries = entries;
                }
            }
        }
    }
    if image_base == 0 {
        image_base = modules.first().map(|m| m.base).unwrap_or(0);
        if image_base == 0 && need_basic && !(need_modules || need_threads || need_kcb) {
            image_base = collect_modules(pid).first().map(|m| m.base).unwrap_or(0);
        }
    }
    let pe_metadata_before_summary = if need_basic && !path.is_empty() {
        Some(pe_metadata(&path))
    } else {
        None
    };
    // 仅当用户态采集确实缺少 summary 能补齐的字段时才调用驱动摘要；
    // 正常可打开的进程 Basic/Security 查询不再无条件触发驱动 IOCTL。
    let need_driver_summary = driver_connected
        && ((need_basic
            && (process.is_none()
                || path.is_empty()
                || !relations_known
                || proc_name.is_empty()
                || created.is_none()
                || image_base == 0
                || pe_metadata_before_summary
                    .as_ref()
                    .is_some_and(|(bits, _)| bits.is_empty())))
            || (need_token && !session_known)
            || ((need_windows || need_network) && path.is_empty()));
    let kernel_summary = if need_driver_summary {
        crate::windows::kernel::driver_control::with_driver(|driver| driver.query_process_summary(pid)).ok()
    } else {
        None
    };
    if let Some(summary) = &kernel_summary {
        if ppid == 0 {
            ppid = summary.ppid;
        }
        if proc_name.is_empty() {
            proc_name = process_codec::process_name(summary);
        }
        if path.is_empty() {
            path = process_codec::process_path(summary);
        }
        if need_token && !session_known {
            session = summary.session_id.to_string();
        }
        if created.is_none() && summary.create_time != 0 {
            created = Some(summary.create_time);
        }
        if image_base == 0 {
            image_base = summary.image_base;
        }
    }
    let push = |table: &mut DetailTable, key: &str, value: String| {
        table.push(vec![
            key.to_owned(),
            if value.is_empty() { "-".into() } else { value },
        ]);
    };

    if need_basic {
        let version = version_info_cached(&mut version_cache, &path).clone();
        let file_size = if path.is_empty() {
            None
        } else {
            fs::metadata(&path)
                .map_err(|error| {
                    log::warn!("无法读取进程映像的大小：{error}");
                })
                .ok()
                .map(|meta| meta.len())
        };
        let working_set = process
            .as_ref()
            .and_then(|handle| process_working_set(handle.0));
        let name = if proc_name.is_empty() {
            path.rsplit(['\\', '/']).next().unwrap_or("").to_owned()
        } else {
            proc_name
        };
        let (mut image_bits, compile_time) =
            pe_metadata_before_summary.unwrap_or_else(|| pe_metadata(&path));
        if image_bits.is_empty()
            && let Some(summary) = &kernel_summary
        {
            image_bits = format!("{}-bits", summary.image_bits);
        }
        details.name = name.clone();
        details.path = path.clone();
        details.command_line = command_line.clone();
        details.current_dir = current_dir;
        details.file_version = version.version.clone();
        details.product_version = version.product_version.clone();
        details.company = version.company.clone();
        details.description = version.description.clone();
        details.start_time = created.map(format_local_filetime).unwrap_or_default();
        details.parent_display = if ppid == 0 {
            "-".into()
        } else if parent_name.is_empty() {
            format!("({ppid})")
        } else {
            format!("{parent_name}({ppid})")
        };
        details.image_bits = image_bits;
        details.compile_time = compile_time;
        details.service = service_for_pid(pid);
        let basic = Arc::make_mut(&mut details.basic);
        push(basic, "进程ID", pid.to_string());
        push(basic, "进程名", name);
        push(
            basic,
            "父进程ID",
            if ppid == 0 {
                "-".into()
            } else {
                ppid.to_string()
            },
        );
        push(basic, "父进程名", parent_name);
        push(basic, "用户", user.clone());
        push(basic, "会话", session.clone());
        push(basic, "完整性级别", integrity.clone());
        push(basic, "路径", path.clone());
        push(basic, "命令行", command_line);
        push(
            basic,
            "启动时间",
            created.map(format_filetime).unwrap_or_default(),
        );
        push(basic, "退出时间", String::new());
        push(basic, "文件描述", version.description.clone());
        push(basic, "公司", version.company.clone());
        push(basic, "版本", version.version.clone());
        push(
            basic,
            "文件大小",
            file_size
                .map(|size| format!("{:.2} MB", size as f64 / 1048576.0))
                .unwrap_or_default(),
        );
        push(basic, "MD5", String::new());
        push(basic, "SHA1", String::new());
        push(
            basic,
            "PEB",
            if peb_address != 0 {
                format!("0x{peb_address:X}")
            } else {
                String::new()
            },
        );
        push(
            basic,
            "映像基址",
            if image_base != 0 {
                format!("0x{image_base:X}")
            } else {
                String::new()
            },
        );
        push(
            basic,
            "内存",
            working_set
                .map(|size| format!("{:.2} MB", size as f64 / 1048576.0))
                .unwrap_or_default(),
        );
    }

    if need_token {
        details.security_user = if user.is_empty() { "-".into() } else { user };
        details.security_sid = token
            .as_ref()
            .map(|token| token.sid.clone())
            .filter(|sid| !sid.is_empty())
            .unwrap_or_else(|| "-".into());
        details.security_session = session;
        details.security_integrity = if integrity.is_empty() { "-".into() } else { integrity };
        details.security_app_container = token
            .as_ref()
            .map(|token| token.app_container.clone())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "-".into());
        details.security_elevation_type = token
            .as_ref()
            .map(|token| elevation_summary(token.elevation_type, token.elevated))
            .unwrap_or_else(|| "-".into());
        details.security_linked_token = token
            .as_ref()
            .map(format_linked_token)
            .unwrap_or_else(|| "-".into());
    }

    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_modules {
        for (index, module) in modules.iter().enumerate() {
            if cancelled() {
                break;
            }
            use crate::domain::process_details::{
                MODULE_COL_BASE, MODULE_COL_COMPANY, MODULE_COL_DESCRIPTION, MODULE_COL_INDEX,
                MODULE_COL_LOAD_TIME, MODULE_COL_MODIFIED, MODULE_COL_NAME, MODULE_COL_PATH,
                MODULE_COL_SIGNATURE_STATUS, MODULE_COL_SIGNER, MODULE_COL_SIZE,
                MODULE_COL_VERSION,
            };
            let version = version_info_cached(&mut version_cache, &module.path).clone();
            let mut row = vec![String::new(); MODULE_COL_LOAD_TIME + 1];
            row[MODULE_COL_INDEX] = index.to_string();
            row[MODULE_COL_NAME] = module.name.clone();
            row[MODULE_COL_BASE] = format!("0x{:X}", module.base);
            row[MODULE_COL_SIZE] = format!("0x{:X}", module.size);
            row[MODULE_COL_PATH] = module.path.clone();
            row[MODULE_COL_DESCRIPTION] = if version.description.is_empty() {
                "-".into()
            } else {
                version.description
            };
            row[MODULE_COL_VERSION] = if version.version.is_empty() {
                "-".into()
            } else {
                version.version
            };
            row[MODULE_COL_COMPANY] = if version.company.is_empty() {
                "-".into()
            } else {
                version.company
            };
            row[MODULE_COL_SIGNATURE_STATUS] = String::new();
            row[MODULE_COL_MODIFIED] = if version.modified.is_empty() {
                "-".into()
            } else {
                version.modified
            };
            row[MODULE_COL_LOAD_TIME] = if module.load_time.is_empty() {
                "-".into()
            } else {
                module.load_time.clone()
            };
            row[MODULE_COL_SIGNER] = "-".into();
            Arc::make_mut(&mut details.modules).push(row);
        }
    }

    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_threads {
        let (threads, thread_details) =
            collect_threads(pid, &modules, &mut version_cache, vm_process.as_ref());
        details.threads = Arc::new(threads);
        details.thread_details = thread_details;
    }
    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_network {
        let (network, network_records) = query_network(pid, &path);
        details.network = Arc::new(network);
        details.network_records = network_records;
    }
    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_windows {
        let (windows, window_records) = collect_windows(pid, &path);
        details.windows = Arc::new(windows);
        details.window_records = window_records;
    }
    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_kcb {
        let (kcb, kcb_records) = collect_kcb(
            peb_address,
            vm_process.as_ref(),
            &modules,
            &mut version_cache,
        );
        details.kcb = Arc::new(kcb);
        details.kcb_records = kcb_records;
    }
    if need_token {
        if let Some(token) = &token {
            let groups = Arc::make_mut(&mut details.groups);
            for (name, attributes) in &token.groups {
                groups.push(vec![name.clone(), group_flags(*attributes)]);
            }
            for (name, attributes) in &token.capabilities {
                groups.push(vec![
                    format!("Capability: {name}"),
                    group_flags(*attributes),
                ]);
            }
            let privileges = Arc::make_mut(&mut details.privileges);
            for (name, state, desc) in &token.privileges {
                let row_class = (state == "已禁用").then_some("row-gray");
                privileges.push_row(
                    0,
                    vec![name.clone(), state.clone(), desc.clone()],
                    row_class,
                );
            }
            let claims = Arc::make_mut(&mut details.claims);
            for claim in &token.claims {
                let scope = if claim.scope == opensysview_proto::token_claim_scope::DEVICE {
                    "Device"
                } else {
                    "User"
                };
                let values = if claim.values.is_empty() {
                    "-".to_owned()
                } else {
                    claim.values.join("; ")
                };
                claims.push_row(
                    0,
                    vec![
                        scope.to_owned(),
                        claim.name.clone(),
                        claim_type_name(claim.value_type).to_owned(),
                        format!("0x{:X}", claim.flags),
                        values,
                    ],
                    claim.truncated.then_some("row-yellow"),
                );
            }
            if token.claims_truncated {
                claims.push_row(
                    0,
                    vec![
                        "-".into(),
                        "(truncated)".into(),
                        "-".into(),
                        "-".into(),
                        "Additional claims omitted".into(),
                    ],
                    Some("row-yellow"),
                );
            }
        }
    }
    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_env {
        let env = Arc::make_mut(&mut details.env);
        for (name, value) in env_entries {
            let key = env.rows.len().to_string();
            env.row_keys.push(key);
            env.push(vec![name, value]);
        }
        if env.is_empty() {
            log::warn!("无法读取进程的环境变量：权限不足或进程已退出，列表将显示为空");
        }
    }
    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_peb {
        details.peb = Arc::new(collect_peb(vm_process.as_ref(), peb_address, params));
    }
    if cancelled() {
        details.cancelled = true;
        details.base_loaded = true;
        return Ok(details);
    }
    if need_protection {
        let protection = match query_process_protection(pid) {
            Ok(protection) => Some(protection),
            Err(error) => {
                if let Some(summary) = &kernel_summary {
                    Some(summary.protection_raw as u8)
                } else if driver_connected {
                    match crate::windows::kernel::driver_control::with_driver(|driver| driver.query_process_protection(pid)) {
                        Ok(response) => Some(response.raw as u8),
                        Err(driver_error) => {
                            log::warn!(
                                "failed to read process protection: {error}; driver query failed: {driver_error}"
                            );
                            None
                        }
                    }
                } else {
                    log::warn!("failed to read process protection: {error}");
                    None
                }
            }
        };
        details.process_protection = protection;
        details.eprocess = Arc::new(collect_eprocess(details.process_protection));
    }
    details.base_loaded = true;
    Ok(details)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process;

    #[test]
    fn empty_stack_frame_is_not_system() {
        assert!(!stack_frame_is_system("", ""));
        assert!(!stack_frame_is_system("", "Microsoft Corporation"));
        assert!(stack_frame_is_system(
            "C:\\Windows\\System32\\ntdll.dll",
            ""
        ));
        assert!(!stack_frame_is_system(
            "C:\\Tools\\OpenSysView64.exe",
            "OpenSysView"
        ));
    }

    #[test]
    fn kernel_integrity_parses_sid_subauthority() {
        let sid = [1u8, 1, 0, 0, 0, 0, 0, 0, 0x00, 0x20, 0, 0];
        assert_eq!(kernel_integrity(&sid), "Medium");
        assert_eq!(kernel_integrity(&[]), "");
    }

    fn test_sid(authority: [u8; 6], sub_authorities: &[u32]) -> Vec<u8> {
        let mut sid = vec![1, sub_authorities.len() as u8];
        sid.extend_from_slice(&authority);
        for sub_authority in sub_authorities {
            sid.extend_from_slice(&sub_authority.to_le_bytes());
        }
        sid
    }

    #[test]
    fn sid_helpers_reject_malformed_layouts_before_win32() {
        let valid = test_sid([0, 0, 0, 0, 0, 5], &[32, 544]);
        let (_, sid_text) = kernel_sid_strings(&valid);
        assert_eq!(sid_text, "S-1-5-32-544");
        assert_eq!(format_claim_sid_bytes(&valid), "S-1-5-32-544");

        let mut too_many = vec![1u8, 16];
        too_many.extend_from_slice(&[0, 0, 0, 0, 0, 5]);
        too_many.extend_from_slice(&[0u8; 16 * 4]);

        let mut truncated = vec![1u8, 2];
        truncated.extend_from_slice(&[0, 0, 0, 0, 0, 5]);
        truncated.extend_from_slice(&[0u8; 4]);

        let malformed: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![1, 0, 0, 0, 0, 0, 0, 0],
            vec![2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            vec![1, 1, 0, 0, 0, 0, 0, 0, 0],
            truncated,
            too_many,
        ];
        for bytes in malformed {
            assert_eq!(
                kernel_sid_strings(&bytes),
                (String::new(), String::new()),
                "malformed SID must not reach Win32"
            );
            assert!(
                format_claim_sid_bytes(&bytes).is_empty(),
                "malformed claim SID must format as empty"
            );
            assert_eq!(kernel_integrity(&bytes), "");
        }
    }

    #[test]
    fn lightweight_driver_token_summary_only_reads_user_and_integrity() {
        let payload = sample_token_payload();
        let (user, integrity) =
            parse_kernel_token_user_integrity(&payload).expect("valid token payload");
        assert!(!user.is_empty());
        assert_eq!(integrity, "Medium");
        assert!(parse_kernel_token_user_integrity(&[]).is_none());
        assert!(
            parse_kernel_token_user_integrity(
                &payload[..opensysview_proto::ProcessTokenHeader::SIZE]
            )
            .is_none()
        );

        let lightweight = parse_kernel_token_payload_with_details(&payload, false)
            .expect("lightweight payload");
        assert_eq!(lightweight.sid, "S-1-5-32-544");
        assert_eq!(lightweight.integrity, "Medium");
        assert!(lightweight.groups.is_empty());
        assert!(lightweight.capabilities.is_empty());
        assert!(lightweight.privileges.is_empty());
        assert!(lightweight.claims.is_empty());

        let full = parse_kernel_token_payload(&payload).expect("full payload");
        assert_eq!(full.sid, lightweight.sid);
        assert!(!full.groups.is_empty());
        assert!(!full.privileges.is_empty());
        assert!(!full.claims.is_empty());
    }

    fn append_claim(
        payload: &mut Vec<u8>,
        name: &str,
        scope: u32,
        value_type: u32,
        flags: u32,
        values: &[u8],
        value_count: u32,
    ) {
        let units: Vec<u16> = name.encode_utf16().collect();
        let entry = opensysview_proto::ProcessClaimEntry {
            scope,
            value_type,
            flags,
            value_count,
            name_len: units.len() as u32,
            values_bytes_len: values.len() as u32,
        };
        let mut bytes = [0u8; opensysview_proto::ProcessClaimEntry::SIZE];
        assert!(entry.encode(&mut bytes));
        payload.extend_from_slice(&bytes);
        for unit in units {
            payload.extend_from_slice(&unit.to_le_bytes());
        }
        payload.extend_from_slice(values);
    }

    fn claim_string_value(value: &str) -> Vec<u8> {
        let units: Vec<u16> = value.encode_utf16().collect();
        let mut bytes = ((units.len() * 2) as u32).to_le_bytes().to_vec();
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn sample_token_payload() -> Vec<u8> {
        let user_sid = test_sid([0, 0, 0, 0, 0, 5], &[32, 544]);
        let integrity_sid = test_sid([0, 0, 0, 0, 0, 16], &[0x2000]);
        let app_sid = test_sid([0, 0, 0, 0, 0, 15], &[2, 1234]);
        let linked_integrity_sid = test_sid([0, 0, 0, 0, 0, 16], &[0x3000]);
        let group_sid = test_sid([0, 0, 0, 0, 0, 5], &[18]);
        let capability_sid = test_sid([0, 0, 0, 0, 0, 15], &[3, 5678]);
        let header = opensysview_proto::ProcessTokenHeader {
            session_id: 3,
            user_sid_len: user_sid.len() as u32,
            integrity_sid_len: integrity_sid.len() as u32,
            group_count: 1,
            privilege_count: 1,
            app_container_sid_len: app_sid.len() as u32,
            capability_count: 1,
            claim_count: 2,
            linked_user_sid_len: user_sid.len() as u32,
            linked_integrity_sid_len: linked_integrity_sid.len() as u32,
            elevation_type: 3,
            linked_elevation_type: 2,
            flags: opensysview_proto::token_flags::ELEVATED
                | opensysview_proto::token_flags::APP_CONTAINER
                | opensysview_proto::token_flags::LINKED_TOKEN
                | opensysview_proto::token_flags::LINKED_TOKEN_ELEVATED,
            reserved: 0,
        };
        let mut payload = vec![0u8; opensysview_proto::ProcessTokenHeader::SIZE];
        assert!(header.encode(&mut payload));
        payload.extend_from_slice(&user_sid);
        payload.extend_from_slice(&integrity_sid);
        payload.extend_from_slice(&app_sid);
        payload.extend_from_slice(&user_sid);
        payload.extend_from_slice(&linked_integrity_sid);

        let group = opensysview_proto::ProcessSidEntry {
            attributes: 0x7,
            sid_len: group_sid.len() as u32,
            sid: {
                let mut sid = [0u8; opensysview_proto::SID_MAX_SIZE];
                sid[..group_sid.len()].copy_from_slice(&group_sid);
                sid
            },
        };
        let mut group_bytes = [0u8; opensysview_proto::ProcessSidEntry::SIZE];
        assert!(group.encode(&mut group_bytes));
        payload.extend_from_slice(&group_bytes);
        let privilege = opensysview_proto::ProcessPrivilegeEntry {
            luid_low: 19,
            luid_high: 0,
            attributes: SE_PRIVILEGE_ENABLED,
            reserved: 0,
        };
        let mut privilege_bytes = [0u8; opensysview_proto::ProcessPrivilegeEntry::SIZE];
        assert!(privilege.encode(&mut privilege_bytes));
        payload.extend_from_slice(&privilege_bytes);
        let capability = opensysview_proto::ProcessSidEntry {
            attributes: 0x1,
            sid_len: capability_sid.len() as u32,
            sid: {
                let mut sid = [0u8; opensysview_proto::SID_MAX_SIZE];
                sid[..capability_sid.len()].copy_from_slice(&capability_sid);
                sid
            },
        };
        let mut capability_bytes = [0u8; opensysview_proto::ProcessSidEntry::SIZE];
        assert!(capability.encode(&mut capability_bytes));
        payload.extend_from_slice(&capability_bytes);

        let mut string_values = claim_string_value("alpha");
        string_values.extend_from_slice(&claim_string_value("beta"));
        append_claim(
            &mut payload,
            "user_claim",
            opensysview_proto::token_claim_scope::USER,
            opensysview_proto::token_claim_type::STRING,
            0,
            &string_values,
            2,
        );
        let mut uint_values = 42u64.to_le_bytes().to_vec();
        uint_values.extend_from_slice(&u64::MAX.to_le_bytes());
        append_claim(
            &mut payload,
            "device_claim",
            opensysview_proto::token_claim_scope::DEVICE,
            opensysview_proto::token_claim_type::UINT64,
            0x2,
            &uint_values,
            2,
        );
        payload
    }

    #[test]
    fn kernel_token_payload_parses_appcontainer_claims_and_linked_token() {
        let payload = sample_token_payload();
        let data = parse_kernel_token_payload(&payload).expect("valid token payload");
        assert_eq!(data.sid, "S-1-5-32-544");
        assert_eq!(data.integrity, "Medium");
        assert_eq!(data.app_container, "S-1-15-2-1234");
        assert_eq!(data.groups.len(), 1);
        assert_eq!(data.groups[0].1, 0x7);
        assert_eq!(data.capabilities.len(), 1);
        assert_eq!(data.capabilities[0].1, 0x1);
        assert_eq!(data.privileges.len(), 1);
        assert!(data.claims.len() == 2);
        assert_eq!(data.claims[0].scope, opensysview_proto::token_claim_scope::USER);
        assert_eq!(data.claims[0].name, "user_claim");
        assert_eq!(data.claims[0].value_type, opensysview_proto::token_claim_type::STRING as u16);
        assert_eq!(data.claims[0].values, vec!["alpha", "beta"]);
        assert_eq!(data.claims[1].scope, opensysview_proto::token_claim_scope::DEVICE);
        assert_eq!(data.claims[1].flags, 0x2);
        assert_eq!(
            data.claims[1].values,
            vec!["42".to_owned(), u64::MAX.to_string()]
        );
        assert_eq!(data.elevation_type, 3);
        assert!(data.elevated);
        assert!(data.linked_token_present);
        assert_eq!(data.linked_token_sid, "S-1-5-32-544");
        assert_eq!(data.linked_token_integrity, "High");
        assert_eq!(data.linked_token_elevation_type, 2);
        assert!(data.linked_token_elevated);
        assert!(!data.claims_truncated);
        let linked = format_linked_token(&data);
        assert!(linked.contains("S-1-5-32-544"));
        assert!(linked.contains("Integrity: High"));
        assert!(linked.contains("Full (Elevated)"));
    }

    #[test]
    fn claim_value_parser_handles_numeric_boolean_sid_fqbn_and_octet() {
        let int_values = (-5i64).to_le_bytes().to_vec();
        assert_eq!(
            parse_claim_values(
                opensysview_proto::token_claim_type::INT64,
                1,
                &int_values
            )
            .unwrap(),
            vec!["-5"]
        );
        let bool_values = 1u64.to_le_bytes().to_vec();
        assert_eq!(
            parse_claim_values(
                opensysview_proto::token_claim_type::BOOLEAN,
                1,
                &bool_values
            )
            .unwrap(),
            vec!["True"]
        );
        let sid = test_sid([0, 0, 0, 0, 0, 5], &[32, 544]);
        let mut sid_value = (sid.len() as u32).to_le_bytes().to_vec();
        sid_value.extend_from_slice(&sid);
        assert_eq!(
            parse_claim_values(
                opensysview_proto::token_claim_type::SID,
                1,
                &sid_value
            )
            .unwrap(),
            vec!["S-1-5-32-544"]
        );
        let mut octet_value = 3u32.to_le_bytes().to_vec();
        octet_value.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
        assert_eq!(
            parse_claim_values(
                opensysview_proto::token_claim_type::OCTET_STRING,
                1,
                &octet_value
            )
            .unwrap(),
            vec!["0xDEADBE"]
        );
        let mut fqbn_value = 0x0001_0002_0003_0004u64.to_le_bytes().to_vec();
        let fqbn_name = "contoso.example";
        fqbn_value.extend_from_slice(&claim_string_value(fqbn_name));
        assert_eq!(
            parse_claim_values(
                opensysview_proto::token_claim_type::FQBN,
                1,
                &fqbn_value
            )
            .unwrap(),
            vec![format!("Version 1.2.3.4: {fqbn_name}")]
        );
    }

    #[test]
    fn malformed_claim_payload_is_rejected() {
        let mut payload = sample_token_payload();
        let truncated = payload.len() - 1;
        payload.truncate(truncated);
        assert!(parse_kernel_token_payload(&payload).is_none());
    }

    #[test]
    fn current_process_token_extensions_are_populated() {
        let details =
            query_scoped(process::id(), ProcessDetailsScope::SECURITY).expect("security details");
        assert!(!details.security_app_container.is_empty());
        assert!(!details.security_elevation_type.is_empty());
        assert!(!details.security_linked_token.is_empty());
        assert_eq!(details.claims.columns.len(), 5);
        assert!(!details.groups.rows.is_empty());
        assert!(!details.privileges.rows.is_empty());
    }

    #[test]
    fn memory_protection_description_matches_flags() {
        assert_eq!(protect_text(0x04 | 0x100), "RW-+G");
        assert_eq!(protect_text(PAGE_EXECUTE_READ), "R-X");
        assert_eq!(protect_text(PAGE_EXECUTE_READWRITE | PAGE_GUARD), "RWX+G");
        assert_eq!(protect_text(PAGE_EXECUTE_READ | PAGE_NOCACHE), "R-X+N");
        assert_eq!(
            protect_text(PAGE_WRITECOPY | PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE),
            "RWC+G+N+WC"
        );
        for (raw, expected) in [
            (PAGE_NOACCESS, "---"),
            (PAGE_READONLY, "R--"),
            (PAGE_READWRITE, "RW-"),
            (PAGE_EXECUTE, "--X"),
            (PAGE_EXECUTE_READ, "R-X"),
            (PAGE_EXECUTE_READWRITE, "RWX"),
            (PAGE_WRITECOPY, "RWC"),
            (PAGE_EXECUTE_WRITECOPY, "RWXC"),
        ] {
            assert_eq!(protect_text(raw), expected);
        }
    }

    #[test]
    fn module_only_scope_populates_load_time_with_signer_after_status() {
        let pid = process::id();
        let details =
            query_scoped(pid, ProcessDetailsScope::MODULES).expect("current process modules");
        let row = details
            .modules
            .rows
            .iter()
            .find(|row| row.len() > crate::domain::process_details::MODULE_COL_LOAD_TIME)
            .expect("module row has all columns");
        assert_eq!(row[crate::domain::process_details::MODULE_COL_SIGNER], "-");
        assert_ne!(
            row[crate::domain::process_details::MODULE_COL_LOAD_TIME].trim(),
            ""
        );
        assert_ne!(
            row[crate::domain::process_details::MODULE_COL_LOAD_TIME].trim(),
            "-"
        );
        assert_ne!(
            row[crate::domain::process_details::MODULE_COL_MODIFIED].trim(),
            ""
        );
    }

    #[test]
    fn thread_state_names_match_reference_format() {
        assert_eq!(thread_state_text(5, 6), "Wait (UserRequest)");
        assert_eq!(thread_state_text(5, 15), "Wait (WrQueue)");
        assert_eq!(thread_state_text(2, 0), "Running");
        assert_eq!(thread_state_text(1, 0), "Ready");
    }

    #[test]
    fn handle_table_formats_type_name_handle_and_access() {
        let entries = vec![
            HandleEntry {
                kind: "File".into(),
                name: r"\Device\HarddiskVolume3\Windows\test.txt".into(),
                name_known: true,
                handle: 0x4C,
                access: 0x001F_0003,
                attributes: 0,
                object: 0xFFFF_8000_1234_5678,
            },
            HandleEntry {
                kind: "Event".into(),
                name: String::new(),
                name_known: false,
                handle: 0x80,
                access: 0x001F_0003,
                attributes: 0x40,
                object: 0xFFFF_8000_8765_4321,
            },
        ];
        let (table, records) = build_handle_table(&entries);
        assert_eq!(table.columns.len(), 5);
        assert_eq!(table.row_keys, vec!["0".to_owned(), "1".to_owned()]);
        assert_eq!(table.rows.len(), records.len());
        assert_eq!(table.rows[0][0], "File");
        assert_eq!(table.rows[0][1], entries[0].name);
        assert_eq!(table.rows[0][2], "0x4C");
        assert_eq!(table.rows[0][3], "0x1F0003");
        assert_eq!(table.rows[0][4], "0xFFFF800012345678");
        assert_eq!(table.rows[1][1], "");
        assert!(!records[1].name_known);
        assert_eq!(records[1].handle, 0x80);
    }

    #[test]
    fn current_process_details_are_populated() {
        let pid = process::id();
        let details = query_scoped(pid, ProcessDetailsScope::ALL).unwrap();
        assert!(
            details
                .basic
                .rows
                .iter()
                .any(|row| row[0] == "进程ID" && row[1] == pid.to_string())
        );
        assert!(!details.modules.rows.is_empty());
        assert!(!details.threads.rows.is_empty());
        for row in &details.threads.rows {
            assert!(row[1].parse::<u32>().is_ok());
            assert!(row[2].parse::<i32>().is_ok());
            assert!(row[3].parse::<u32>().is_ok());
            assert!(!row[4].is_empty() && row[4] != "-");
            assert!(row[5] == "-" || row[5].starts_with("0x"));
        }
        let (memory, memory_records) = query_memory(pid);
        assert!(!memory.rows.is_empty());
        assert_eq!(memory.rows.len(), memory_records.len());
        assert!(
            memory
                .rows
                .iter()
                .any(|row| row.get(6).is_some_and(|area| !area.is_empty()))
        );
        assert!(!details.groups.rows.is_empty());
        assert!(!details.privileges.rows.is_empty());
        assert_eq!(details.process_protection, Some(0));
        assert!(
            details
                .eprocess
                .rows
                .iter()
                .any(|row| row.get(1).is_some_and(|name| name == "Protection"))
        );
        assert!(!details.peb.rows.is_empty());
        assert_eq!(details.peb.rows.len(), details.peb.row_keys.len());
        assert!(
            details
                .peb
                .row_keys
                .iter()
                .all(|key| u64::from_str_radix(key, 16).is_ok())
        );
        let peb_base = u64::from_str_radix(&details.peb.row_keys[0], 16).unwrap();
        let params_index = details
            .peb
            .rows
            .iter()
            .position(|row| row.get(1).is_some_and(|name| name == "ProcessParameters"))
            .unwrap();
        assert_eq!(
            u64::from_str_radix(&details.peb.row_keys[params_index], 16).unwrap(),
            peb_base + 0x20
        );
        let params_value = details.peb.rows[params_index][2].trim_start_matches("0x");
        let params_base = u64::from_str_radix(params_value, 16).unwrap();
        let current_dir_index = details
            .peb
            .rows
            .iter()
            .position(|row| row.get(1).is_some_and(|name| name == "CurrentDirectory"))
            .unwrap();
        assert_eq!(
            u64::from_str_radix(&details.peb.row_keys[current_dir_index], 16).unwrap(),
            params_base + 0x38
        );
        assert!(!details.thread_details.is_empty());
        // 线程可能在枚举与查询之间退出，因此只要求至少有一个线程能读到完整 TEB/基础信息。
        let populated = details
            .thread_details
            .iter()
            .find(|thread| thread.teb.rows.len() > 1)
            .expect("expected at least one accessible thread TEB");
        let basic = &populated.basic.rows;
        assert!(basic.iter().any(|row| row[0] == "状态" && row[1] != "-"));
        assert!(
            basic
                .iter()
                .any(|row| row[0] == "切换次数" && row[1] != "-")
        );
        assert!(
            details
                .thread_details
                .iter()
                .any(|thread| !thread.stack.rows.is_empty()),
            "expected at least one walkable thread stack"
        );
        let teb = &populated.teb;
        assert_eq!(teb.depths.first().copied(), Some(0));
        assert_eq!(
            teb.row_classes.first().and_then(|c| c.as_deref()),
            Some("row-struct")
        );
        assert!(
            teb.rows
                .first()
                .is_some_and(|row| row.get(1).is_some_and(|v| v == "TEB64"))
        );
        let stack = &details
            .thread_details
            .iter()
            .find(|thread| !thread.stack.rows.is_empty())
            .unwrap()
            .stack;
        assert_eq!(stack.row_classes.len(), stack.rows.len());
        assert!(stack.depths.iter().all(|depth| *depth == 0));
    }

    #[test]
    fn memscan_applies_base_relocations_to_expected_bytes() {
        use goblin::pe::section_table::SectionTable;
        let mut section = SectionTable::default();
        section.virtual_address = 0x1000;
        section.virtual_size = 16;
        section.size_of_raw_data = 16;
        section.pointer_to_raw_data = 0;
        let mut file = vec![0u8; 16];
        let pointer = 0x140001234u64;
        file[4..12].copy_from_slice(&pointer.to_le_bytes());
        let loaded_base = 0x7FF700000000u64;
        let preferred_base = 0x140000000u64;
        let expected = super::expected_section_bytes(
            &file,
            &section,
            &[(0x1004, 10)],
            loaded_base,
            preferred_base,
        )
        .unwrap();
        let relocated = u64::from_le_bytes(expected[4..12].try_into().unwrap());
        assert_eq!(
            relocated,
            pointer.wrapping_add(loaded_base.wrapping_sub(preferred_base))
        );
    }

    #[test]
    fn current_process_memscan_rows_match_records() {
        let (table, records) = query_memscan(process::id());
        assert_eq!(table.rows.len(), records.len());
        assert_eq!(table.row_keys.len(), records.len());
        for (row, record) in table.rows.iter().zip(records.iter()) {
            assert_ne!(record.origin, record.hooked);
            assert_eq!(row[2], format!("0x{:X}", record.address));
            assert_eq!(row[3], encode_hex_upper(&[record.origin]));
            assert_eq!(row[4], encode_hex_upper(&[record.hooked]));
        }
    }
}
