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
use crate::windows::kernel::nt::{NtQueryInformationProcess, NtQueryInformationThread};
use crate::windows::process::process::{
    EStatsRead, TcpConnectionKey, estats_delta, format_rate, format_total, tcp_table, tcp4_payload,
    tcp6_payload,
};
use crate::windows::process::process_handles::list_process_handles;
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

struct TokenData {
    user: String,
    sid: String,
    integrity: String,
    groups: Vec<(String, u32)>,
    privileges: Vec<(String, String, String)>,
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

unsafe fn query_token(process: HANDLE) -> Option<TokenData> {
    let mut raw = ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return None;
    }
    let token = Handle::new(raw).ok()?;
    let mut data = TokenData {
        user: String::new(),
        sid: String::new(),
        integrity: String::new(),
        groups: Vec::new(),
        privileges: Vec::new(),
    };
    if let Some(buffer) = unsafe { token_buffer(token.0, TokenUser) } {
        let base = buffer.as_ptr() as *const u8;
        let user = unsafe { ptr::read_unaligned(base as *const TOKEN_USER) };
        data.user = unsafe { sid_to_string(user.User.Sid) };
        data.sid = sid_to_sid_string(user.User.Sid);
    }
    if let Some(buffer) = unsafe { token_buffer(token.0, TokenIntegrityLevel) } {
        let base = buffer.as_ptr() as *const u8;
        let label = unsafe { ptr::read_unaligned(base as *const TOKEN_MANDATORY_LABEL) };
        if !label.Label.Sid.is_null() {
            let count = unsafe { *GetSidSubAuthorityCount(label.Label.Sid) };
            if count > 0 {
                let rid = unsafe { *GetSidSubAuthority(label.Label.Sid, (count - 1) as u32) };
                data.integrity = integrity_name(rid).to_owned();
            }
        }
    }
    if let Some(buffer) = unsafe { token_buffer(token.0, TokenGroups) } {
        let base = buffer.as_ptr() as *const u8;
        let count = unsafe { *(base as *const u32) } as usize;
        let groups = unsafe {
            base.add(std::mem::offset_of!(TOKEN_GROUPS, Groups)) as *const SID_AND_ATTRIBUTES
        };
        for i in 0..count.min(4096) {
            let group = unsafe { *groups.add(i) };
            let name = unsafe { sid_to_string(group.Sid) };
            if !name.is_empty() {
                data.groups.push((name, group.Attributes));
            }
        }
    }
    if let Some(buffer) = unsafe { token_buffer(token.0, TokenPrivileges) } {
        let base = buffer.as_ptr() as *const u8;
        let count = unsafe { *(base as *const u32) } as usize;
        let privileges = unsafe {
            base.add(std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges))
                as *const LUID_AND_ATTRIBUTES
        };
        for i in 0..count.min(4096) {
            let privilege = unsafe { *privileges.add(i) };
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
            data.privileges.push((name, state.to_owned(), desc));
        }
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
    let mut table = handles_table();
    let mut records = Vec::new();
    match list_process_handles(pid) {
        Ok(entries) => {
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
                    kind: entry.kind,
                    name: entry.name,
                    handle: entry.handle,
                    access: entry.access,
                    object: entry.object,
                });
            }
        }
        Err(error) => {
            log::warn!("无法枚举进程句柄：{error}；句柄列表将显示为空");
        }
    }
    (table, records)
}

pub(crate) fn module_dos_path(path: &str) -> String {
    let mut path = path.trim().to_owned();
    if let Some(rest) = path.strip_prefix(r"\??\") {
        path = rest.to_owned();
    }
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    if let Some(rest) = path.strip_prefix(r"\SystemRoot\") {
        path = format!("{}\\{}", system_root.trim_end_matches(['\\', '/']), rest);
    } else if let Some(rest) = path
        .strip_prefix("System32\\")
        .or_else(|| path.strip_prefix("system32\\"))
    {
        path = format!(
            "{}\\System32\\{}",
            system_root.trim_end_matches(['\\', '/']),
            rest
        );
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

/// 按“最小刷新原则”只采集 `scope` 指定的数据组；首次进入传 `ALL`。
/// 仅采集指定线程的详细信息并返回其调用栈表，避免为取单个 tid 采集进程全部线程。
pub fn query_thread_stack(pid: u32, tid: u32) -> Result<DetailTable, BackendError> {
    let vm_process = match open_process_result(pid, true) {
        Ok(handle) => Some(handle),
        Err(error) => {
            log::warn!("无法读取进程内存：{error}；线程栈将显示为空");
            None
        }
    };
    let modules = collect_modules(pid);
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

    let (ppid, parent_name, proc_name) = if need_basic {
        process_relations(pid).unwrap_or((0, String::new(), String::new()))
    } else {
        (0, String::new(), String::new())
    };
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
                log::warn!("无法读取进程内存：{error}；内存、PEB、环境变量等列表将显示为空");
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
    let path = if need_basic || need_windows || need_network {
        process
            .as_ref()
            .and_then(|handle| query_image_path(handle.0))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let mut modules = if (need_modules || need_threads || need_kcb) && !cancelled() {
        collect_modules(pid)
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
        let token = process
            .as_ref()
            .and_then(|handle| unsafe { query_token(handle.0) });
        if token.is_none() {
            log::warn!(
                "无法读取进程的令牌：权限不足；用户、完整性级别、用户组与特权列表将显示为空"
            );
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
    let session = if need_token {
        let mut id = 0u32;
        if unsafe { ProcessIdToSessionId(pid, &mut id) } != 0 {
            id.to_string()
        } else {
            "-".into()
        }
    } else {
        "-".into()
    };
    let created = if need_basic {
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
        let (image_bits, compile_time) = pe_metadata(&path);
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
        details.security_user = user;
        details.security_sid = token
            .as_ref()
            .map(|token| token.sid.clone())
            .filter(|sid| !sid.is_empty())
            .unwrap_or_else(|| "-".into());
        details.security_session = session;
        details.security_integrity = integrity;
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
            let privileges = Arc::make_mut(&mut details.privileges);
            for (name, state, desc) in &token.privileges {
                let row_class = (state == "已禁用").then_some("row-gray");
                privileges.push_row(
                    0,
                    vec![name.clone(), state.clone(), desc.clone()],
                    row_class,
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
        details.process_protection = match query_process_protection(pid) {
            Ok(protection) => Some(protection),
            Err(error) => {
                log::warn!("无法获取进程的保护级别：{error}；进程保护列表将显示为空");
                None
            }
        };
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
