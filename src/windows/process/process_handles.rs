//! 进程句柄枚举与基础操作（用户态，不需要内核驱动）。
use super::super::Handle;
use crate::application::error::BackendError;
use crate::domain::common::WildcardMatcher;
use crate::windows::process::process_details::{dos_device_map, nt_to_dos_path};
use std::collections::HashMap;
use std::io;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_BEGIN, GetFileSizeEx, GetFinalPathNameByHandleW, ReadFile, SetFilePointerEx,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE};

const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
pub(crate) const OBJECT_NAME_INFORMATION: u32 = 1;
const OBJECT_TYPE_INFORMATION_CLASS: u32 = 2;
const OBJECT_TYPES_INFORMATION_CLASS: u32 = 3;

use crate::windows::kernel::nt::NtDuplicateObject;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    pub kind: String,
    pub name: String,
    pub name_known: bool,
    pub handle: u64,
    pub access: u32,
    pub attributes: u32,
    pub object: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct SystemHandleTableEntryInfoEx {
    pub(crate) object: usize,
    pub(crate) unique_process_id: usize,
    pub(crate) handle_value: usize,
    pub(crate) granted_access: u32,
    pub(crate) creator_back_trace_index: u16,
    pub(crate) object_type_index: u16,
    pub(crate) handle_attributes: u32,
    pub(crate) reserved: u32,
}

pub(crate) struct ObjectTypeEntry {
    pub(crate) type_index: u16,
    pub(crate) name: String,
    pub(crate) total_objects: u32,
    pub(crate) total_handles: u32,
}

#[repr(C)]
struct ObjectTypeInformation {
    type_name: windows_sys::Win32::Foundation::UNICODE_STRING,
    total_objects: u32,
    total_handles: u32,
    total_paged_pool_usage: u32,
    total_non_paged_pool_usage: u32,
    total_name_pool_usage: u32,
    total_handle_table_usage: u32,
    high_water_objects: u32,
    high_water_handles: u32,
    high_water_paged_pool_usage: u32,
    high_water_non_paged_pool_usage: u32,
    high_water_name_pool_usage: u32,
    high_water_handle_table_usage: u32,
    invalid_attributes: u32,
    generic_mapping: [u32; 4],
    valid_access_mask: u32,
    security_required: u8,
    maintain_handle_count: u8,
    type_index: u8,
    reserved_byte: u8,
    pool_type: u32,
    default_paged_pool_charge: u32,
    default_non_paged_pool_charge: u32,
}

fn last_error() -> BackendError {
    BackendError::last_os("Win32")
}

fn status_string(status: i32) -> BackendError {
    BackendError::from_ntstatus("NtQuerySystemInformation", status)
}

fn read_unicode_string(data: &[u8], offset: usize) -> Option<String> {
    if offset + 16 > data.len() {
        return None;
    }
    let length = u16::from_ne_bytes([data[offset], data[offset + 1]]) as usize;
    let buffer = usize::from_ne_bytes(data[offset + 8..offset + 16].try_into().ok()?);
    if length == 0 || buffer == 0 {
        return None;
    }
    let base = data.as_ptr() as usize;
    if buffer < base || buffer + length > base + data.len() {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(buffer as *const u16, length / 2) };
    Some(String::from_utf16_lossy(slice))
}

pub(crate) fn query_object_type_entries() -> Result<Vec<ObjectTypeEntry>, BackendError> {
    let buffer = crate::windows::kernel::nt_query::query_object_information(
        INVALID_HANDLE_VALUE,
        OBJECT_TYPES_INFORMATION_CLASS,
        0x4000,
        16 * 1024 * 1024,
    )
    .map_err(status_string)?;
    let buffer = buffer.bytes();
    debug_assert_eq!(core::mem::size_of::<ObjectTypeInformation>(), 104);
    if buffer.len() < 4 {
        return Ok(Vec::new());
    }
    let count = u32::from_ne_bytes(buffer[0..4].try_into().unwrap()) as usize;
    let mut offset = core::mem::size_of::<usize>();
    let mut types = Vec::with_capacity(count);
    for index in 0..count {
        if offset + core::mem::size_of::<ObjectTypeInformation>() > buffer.len() {
            break;
        }
        let info = unsafe {
            ptr::read_unaligned(buffer.as_ptr().add(offset) as *const ObjectTypeInformation)
        };
        let length = info.type_name.Length as usize;
        let name_ptr = info.type_name.Buffer as usize;
        let base = buffer.as_ptr() as usize;
        let name = if length > 0 && name_ptr >= base && name_ptr + length <= base + buffer.len() {
            let slice = unsafe { std::slice::from_raw_parts(name_ptr as *const u16, length / 2) };
            String::from_utf16_lossy(slice)
        } else {
            String::new()
        };
        let type_index = if info.type_index != 0 {
            info.type_index as u16
        } else {
            (index + 2) as u16
        };
        types.push(ObjectTypeEntry {
            type_index,
            name,
            total_objects: info.total_objects,
            total_handles: info.total_handles,
        });
        let maximum_length = info.type_name.MaximumLength as usize;
        let name_bytes = maximum_length.max(length + 2);
        let entry_size = core::mem::size_of::<ObjectTypeInformation>() + name_bytes;
        offset +=
            entry_size.div_ceil(core::mem::size_of::<usize>()) * core::mem::size_of::<usize>();
    }
    Ok(types)
}

pub(crate) fn query_object_types() -> HashMap<u16, String> {
    match query_object_type_entries() {
        Ok(entries) => entries
            .into_iter()
            .map(|entry| (entry.type_index, entry.name))
            .collect(),
        Err(error) => {
            log::warn!("无法枚举对象类型：{error}；句柄类型将显示为 Type #<索引>");
            HashMap::new()
        }
    }
}

pub(crate) fn query_object_string(handle: HANDLE, class: u32) -> Option<String> {
    let buffer = crate::windows::kernel::nt_query::query_object_information(
        handle,
        class,
        1024,
        1024 * 1024,
    )
    .ok()?;
    read_unicode_string(buffer.bytes(), 0)
}

fn normalize_file_path(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    }
}

fn query_file_path_raw(handle: HANDLE) -> Option<String> {
    let mut buffer = vec![0u16; 512];
    loop {
        let length = unsafe {
            GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), buffer.len() as u32, 0)
        };
        if length == 0 {
            return None;
        }
        if length as usize >= buffer.len() {
            buffer.resize(length as usize + 1, 0);
            continue;
        }
        return Some(String::from_utf16_lossy(&buffer[..length as usize]));
    }
}

const QUERY_TIMEOUT: Duration = Duration::from_millis(60);
const QUERY_TOTAL_BUDGET: Duration = Duration::from_millis(250);

#[derive(Clone, Copy)]
enum NameOp {
    ObjectName,
    TypeName,
    FilePath,
}

struct NameJob {
    handle: Handle,
    op: NameOp,
    reply: Sender<Option<String>>,
}

const MAX_NAME_WORKER_THREADS: usize = 16;
static LIVE_NAME_WORKER_THREADS: AtomicUsize = AtomicUsize::new(0);

struct NameWorkerThreadGuard;

impl Drop for NameWorkerThreadGuard {
    fn drop(&mut self) {
        LIVE_NAME_WORKER_THREADS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct NameWorker {
    tx: Option<Sender<NameJob>>,
    disabled: bool,
}

impl NameWorker {
    fn idle() -> Self {
        Self {
            tx: None,
            disabled: false,
        }
    }

    fn spawn() -> Self {
        let mut live = LIVE_NAME_WORKER_THREADS.load(Ordering::Relaxed);
        loop {
            if live >= MAX_NAME_WORKER_THREADS {
                log::warn!(
                    "句柄名称查询线程已达到上限（{MAX_NAME_WORKER_THREADS}），其余句柄名称将显示为空"
                );
                return Self {
                    tx: None,
                    disabled: true,
                };
            }
            match LIVE_NAME_WORKER_THREADS.compare_exchange_weak(
                live,
                live + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => live = actual,
            }
        }
        let (tx, rx) = mpsc::channel::<NameJob>();
        let mut sender = Some(tx);
        let spawned = std::thread::Builder::new()
            .name("opensysview-handle-name".into())
            .spawn(move || {
                let _thread_guard = NameWorkerThreadGuard;
                while let Ok(job) = rx.recv() {
                    let handle = job.handle.0;
                    let result = match job.op {
                        NameOp::ObjectName => query_object_string(handle, OBJECT_NAME_INFORMATION),
                        NameOp::TypeName => {
                            query_object_string(handle, OBJECT_TYPE_INFORMATION_CLASS)
                        }
                        NameOp::FilePath => query_file_path_raw(handle)
                            .or_else(|| query_object_string(handle, OBJECT_NAME_INFORMATION)),
                    };
                    // `job.handle` is dropped at the end of the iteration, even if the
                    // caller has already timed out and moved on.
                    let _ = job.reply.send(result);
                }
            });
        if let Err(error) = spawned {
            LIVE_NAME_WORKER_THREADS.fetch_sub(1, Ordering::Relaxed);
            log::warn!("无法启动句柄名称查询线程：{error}；句柄名称将显示为空");
            sender = None;
        }
        Self {
            tx: sender,
            disabled: false,
        }
    }

    /// Runs `op` on the worker with a timeout. On timeout the worker is abandoned (never
    /// terminated: a kernel-blocked NtQueryObject cannot be safely killed) and a fresh
    /// worker is started for the next query.
    fn query(&mut self, handle: Handle, op: NameOp, deadline: Instant) -> Option<String> {
        if self.disabled || Instant::now() >= deadline {
            return None;
        }
        if self.tx.is_none() {
            *self = Self::spawn();
        }
        if self.disabled {
            return None;
        }
        let (reply_tx, reply_rx): (Sender<Option<String>>, Receiver<Option<String>>) =
            mpsc::channel();
        let sent = self.tx.as_ref().is_some_and(|tx| {
            tx.send(NameJob {
                handle,
                op,
                reply: reply_tx,
            })
            .is_ok()
        });
        if !sent {
            // Worker disappeared unexpectedly; the dropped NameJob closed the handle.
            return None;
        }
        let wait = QUERY_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
        match reply_rx.recv_timeout(wait) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.tx = None;
                None
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.tx = None;
                None
            }
        }
    }
}

fn query_file_name_bounded(
    worker: &mut NameWorker,
    duplicate: Handle,
    deadline: Instant,
    dos_map: &[(String, String)],
) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
    let file_type = unsafe { GetFileType(duplicate.0) };
    if file_type == FILE_TYPE_DISK {
        worker
            .query(duplicate, NameOp::FilePath, deadline)
            .map(|raw| {
                let path = normalize_file_path(&raw);
                nt_to_dos_path(&path, dos_map)
            })
    } else {
        worker.query(duplicate, NameOp::ObjectName, deadline)
    }
}

pub(crate) fn query_system_handles() -> io::Result<Vec<SystemHandleTableEntryInfoEx>> {
    static BUFFER_HINT: AtomicUsize = AtomicUsize::new(0);
    const INITIAL_LENGTH: usize = 1024 * 1024;
    const MAX_LENGTH: usize = 256 * 1024 * 1024;
    let initial = BUFFER_HINT.load(Ordering::Relaxed).max(INITIAL_LENGTH);
    let owned = crate::windows::kernel::nt_query::query_system_information(
        SYSTEM_EXTENDED_HANDLE_INFORMATION,
        initial,
        MAX_LENGTH,
    )
    .map_err(|status| {
        if status == crate::windows::kernel::nt_query::STATUS_INFO_LENGTH_MISMATCH {
            io::Error::other("系统句柄表超过 256 MiB 上限")
        } else {
            io::Error::other(format!(
                "NtQuerySystemInformation: {}",
                status_string(status)
            ))
        }
    })?;
    BUFFER_HINT.store(owned.capacity_bytes(), Ordering::Relaxed);
    let buffer = owned.bytes();
    if buffer.len() < 8 {
        return Ok(Vec::new());
    }
    let count = usize::from_ne_bytes(buffer[0..8].try_into().unwrap());
    let header = 2 * core::mem::size_of::<usize>();
    let entry_size = core::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let available = buffer.len().saturating_sub(header) / entry_size;
    let count = count.min(available);
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let offset = header + index * entry_size;
        let entry = unsafe {
            ptr::read_unaligned(buffer.as_ptr().add(offset) as *const SystemHandleTableEntryInfoEx)
        };
        entries.push(entry);
    }
    Ok(entries)
}

pub fn list_process_handles(pid: u32) -> io::Result<Vec<HandleEntry>> {
    let entries = query_system_handles()?;
    let mut type_names = query_object_types();
    let dos_map = dos_device_map();
    let process = match Handle::new(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) }) {
        Ok(handle) => Some(handle),
        Err(error) => {
            log::warn!(
                "无法打开进程以查询句柄名称：{error}；句柄列表仅显示句柄值、类型与访问权限，名称为空"
            );
            None
        }
    };
    let current = unsafe { GetCurrentProcess() };
    let deadline = Instant::now() + QUERY_TOTAL_BUDGET;
    let mut worker = NameWorker::idle();
    let mut result = Vec::new();
    let mut duplicate_failures = 0usize;
    for entry in entries
        .into_iter()
        .filter(|entry| entry.unique_process_id == pid as usize)
    {
        let handle_value = entry.handle_value as u64;
        let mut kind = type_names
            .get(&entry.object_type_index)
            .cloned()
            .unwrap_or_default();
        let mut name = String::new();
        let mut name_known = process.is_some();
        if let Some(process) = process.as_ref() {
            let mut duplicated: HANDLE = ptr::null_mut();
            let ok = unsafe {
                DuplicateHandle(
                    process.0,
                    entry.handle_value as HANDLE,
                    current,
                    &mut duplicated,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok == 0 {
                duplicate_failures += 1;
                name_known = false;
            } else if let Ok(duplicate) = Handle::new(duplicated) {
                if kind.is_empty() {
                    if let Some(found) = worker.query(duplicate, NameOp::TypeName, deadline) {
                        type_names.insert(entry.object_type_index, found.clone());
                        kind = found;
                    }
                } else if kind == "File" {
                    name = query_file_name_bounded(&mut worker, duplicate, deadline, &dos_map)
                        .unwrap_or_default();
                } else if should_query_name(&kind) {
                    name = worker
                        .query(duplicate, NameOp::ObjectName, deadline)
                        .unwrap_or_default();
                }
                // If we did not hand the handle to the worker it was dropped here.
            } else {
                duplicate_failures += 1;
                name_known = false;
            }
        }
        if kind.is_empty() {
            kind = format!("Type #{}", entry.object_type_index);
        }
        result.push(HandleEntry {
            kind,
            name,
            name_known,
            handle: handle_value,
            access: entry.granted_access,
            attributes: entry.handle_attributes,
            object: entry.object as u64,
        });
    }
    if duplicate_failures > 0 {
        log::warn!("无法复制进程句柄；这些句柄的名称将为空");
    }
    result.sort_by_cached_key(|entry| {
        (
            entry.kind.to_ascii_lowercase(),
            entry.name.to_ascii_lowercase(),
            entry.handle,
        )
    });
    Ok(result)
}

#[derive(Clone, Debug)]
pub struct ProcessHandleEntry {
    pub pid: u32,
    pub process: String,
    pub kind: String,
    pub name: String,
    pub handle: u64,
    pub access: u32,
    pub object: u64,
}

/// 搜索所有进程的句柄。
///
/// 系统句柄表只查询一次，按进程分组后由 `workers` 个线程并行查询名称；
/// 每完成一个进程调用一次 `on_processed`，便于界面更新进度条。
pub fn search_handles(
    processes: &[(u32, String)],
    keyword: &str,
    workers: usize,
    on_processed: &(dyn Fn() + Sync),
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> io::Result<Vec<ProcessHandleEntry>> {
    let all_entries = query_system_handles()?;
    let type_names = query_object_types();
    let dos_map = dos_device_map();
    let matcher = WildcardMatcher::new(keyword, true);
    let mut grouped: HashMap<u32, Vec<SystemHandleTableEntryInfoEx>> = HashMap::new();
    for entry in all_entries {
        grouped
            .entry(entry.unique_process_id as u32)
            .or_default()
            .push(entry);
    }
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    let worker_count = crate::services::background::parallel_worker_limit(workers, processes.len());
    thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                let _permit = crate::services::background::acquire_work_permit();
                let mut local_types = type_names.clone();
                let mut worker = NameWorker::idle();
                let current = unsafe { GetCurrentProcess() };
                let mut local_results: Vec<ProcessHandleEntry> = Vec::new();
                loop {
                    if is_cancelled() {
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some((pid, process_name)) = processes.get(index) else {
                        break;
                    };
                    let Some(entries) = grouped.get(pid) else {
                        on_processed();
                        continue;
                    };
                    let process = match Handle::new(unsafe {
                        OpenProcess(PROCESS_DUP_HANDLE, 0, *pid)
                    }) {
                        Ok(handle) => Some(handle),
                        Err(error) => {
                            log::warn!("无法打开进程以查询句柄名称：{error}；该进程的句柄仅显示类型与访问权限，名称为空");
                            None
                        }
                    };
                    let deadline = Instant::now() + QUERY_TOTAL_BUDGET;
                    let mut duplicate_failures = 0usize;
                    for entry in entries {
                        if is_cancelled() {
                            break;
                        }
                        let handle_value = entry.handle_value as u64;
                        let mut kind = local_types
                            .get(&entry.object_type_index)
                            .cloned()
                            .unwrap_or_default();
                        let mut name = String::new();
                        if let Some(process) = process.as_ref() {
                            let mut duplicated: HANDLE = ptr::null_mut();
                            let ok = unsafe {
                                DuplicateHandle(
                                    process.0,
                                    entry.handle_value as HANDLE,
                                    current,
                                    &mut duplicated,
                                    0,
                                    0,
                                    DUPLICATE_SAME_ACCESS,
                                )
                            };
                            if ok == 0 {
                                duplicate_failures += 1;
                            } else if let Ok(duplicate) = Handle::new(duplicated) {
                                if kind.is_empty() {
                                    if let Some(found) =
                                        worker.query(duplicate, NameOp::TypeName, deadline)
                                    {
                                        local_types
                                            .insert(entry.object_type_index, found.clone());
                                        kind = found;
                                    }
                                } else if kind == "File" {
                                    name = query_file_name_bounded(
                                        &mut worker,
                                        duplicate,
                                        deadline,
                                        &dos_map,
                                    )
                                    .unwrap_or_default();
                                } else if should_query_name(&kind) {
                                    name = worker
                                        .query(duplicate, NameOp::ObjectName, deadline)
                                        .unwrap_or_default();
                                }
                            } else {
                                duplicate_failures += 1;
                            }
                        }
                        if kind.is_empty() {
                            kind = format!("Type #{}", entry.object_type_index);
                        }
                        if matcher.matches_any(&[
                            process_name.as_str(),
                            kind.as_str(),
                            name.as_str(),
                        ]) {
                            local_results.push(ProcessHandleEntry {
                                pid: *pid,
                                process: process_name.clone(),
                                kind,
                                name,
                                handle: handle_value,
                                access: entry.granted_access,
                                object: entry.object as u64,
                            });
                        }
                    }
                    if duplicate_failures > 0 {
                        log::warn!("无法复制进程句柄；这些句柄的名称将为空");
                    }
                    on_processed();
                }
                if !local_results.is_empty() {
                    results.lock().unwrap().extend(local_results);
                }
            });
        }
    });
    let mut rows = results
        .into_inner()
        .unwrap_or_else(|error| error.into_inner());
    rows.sort_by_cached_key(|entry| {
        (
            entry.pid,
            entry.kind.to_ascii_lowercase(),
            entry.name.to_ascii_lowercase(),
            entry.handle,
        )
    });
    Ok(rows)
}

fn should_query_name(kind: &str) -> bool {
    !matches!(
        kind,
        "Process"
            | "Thread"
            | "Token"
            | "IoCompletion"
            | "WaitCompletionPacket"
            | "Timer"
            | "TpWorkerFactory"
            | "Type"
    )
}

/// 仅枚举指定路径的 File 句柄，跳过其他对象类型，避免全量句柄命名开销。
pub(crate) fn search_file_handles(
    processes: &[(u32, String)],
    target_lower: &str,
) -> io::Result<Vec<ProcessHandleEntry>> {
    // 管理员令牌默认禁用 SeDebugPrivilege；启用后可访问更多系统/受保护进程的句柄表。
    if let Err(error) = crate::windows::system::desktop::enable_privilege("SeDebugPrivilege") {
        log::warn!("无法启用 SeDebugPrivilege：{error}");
    }
    let all_entries = query_system_handles()?;
    let type_names = query_object_types();
    let Some(file_type) = type_names
        .iter()
        .find_map(|(index, name)| (name == "File").then_some(*index))
    else {
        log::warn!("无法识别 File 对象类型：对象类型表为空或缺少 File；无法搜索文件句柄");
        return Ok(Vec::new());
    };
    let dos_map = dos_device_map();
    let mut process_names: HashMap<u32, String> = HashMap::new();
    for (pid, name) in processes {
        process_names.insert(*pid, name.clone());
    }
    let mut grouped: HashMap<u32, Vec<SystemHandleTableEntryInfoEx>> = HashMap::new();
    for entry in all_entries {
        if entry.object_type_index != file_type {
            continue;
        }
        let pid = entry.unique_process_id as u32;
        if !process_names.contains_key(&pid) {
            continue;
        }
        grouped.entry(pid).or_default().push(entry);
    }
    let current = unsafe { GetCurrentProcess() };
    let mut worker = NameWorker::idle();
    let mut results = Vec::new();
    let mut open_failures = 0usize;
    let mut open_error = String::new();
    let mut duplicate_failures_total = 0usize;
    for (pid, entries) in grouped {
        let process_name = process_names.get(&pid).cloned().unwrap_or_default();
        let process = match Handle::new(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) }) {
            Ok(process) => process,
            Err(error) => {
                open_failures += 1;
                if open_error.is_empty() {
                    open_error = error.to_string();
                }
                continue;
            }
        };
        let mut duplicate_failures = 0usize;
        for entry in entries {
            let mut duplicated: HANDLE = ptr::null_mut();
            let ok = unsafe {
                DuplicateHandle(
                    process.0,
                    entry.handle_value as HANDLE,
                    current,
                    &mut duplicated,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok == 0 {
                duplicate_failures += 1;
                continue;
            }
            let Ok(duplicate) = Handle::new(duplicated) else {
                duplicate_failures += 1;
                continue;
            };
            if unsafe { windows_sys::Win32::Storage::FileSystem::GetFileType(duplicate.0) }
                != windows_sys::Win32::Storage::FileSystem::FILE_TYPE_DISK
            {
                continue;
            }
            let deadline = Instant::now() + QUERY_TIMEOUT;
            let Some(raw) = worker.query(duplicate, NameOp::FilePath, deadline) else {
                continue;
            };
            let normalized = normalize_file_path(&raw);
            let dos = nt_to_dos_path(&normalized, &dos_map);
            let matched = normalize_file_path(&dos).eq_ignore_ascii_case(target_lower)
                || normalized.eq_ignore_ascii_case(target_lower);
            if matched {
                results.push(ProcessHandleEntry {
                    pid,
                    process: process_name.clone(),
                    kind: "File".into(),
                    name: dos,
                    handle: entry.handle_value as u64,
                    access: entry.granted_access,
                    object: entry.object as u64,
                });
            }
        }
        duplicate_failures_total = duplicate_failures_total.saturating_add(duplicate_failures);
    }
    if open_failures > 0 {
        log::warn!("无法打开 {open_failures} 个进程以搜索文件句柄：{open_error}；已跳过这些进程");
    }
    if duplicate_failures_total > 0 {
        log::warn!("无法复制 {duplicate_failures_total} 个文件句柄；这些句柄的名称将无法读取");
    }
    results.sort_by_cached_key(|entry| (entry.pid, entry.name.to_ascii_lowercase(), entry.handle));
    Ok(results)
}

fn open_dup_process(pid: u32) -> Result<Handle, BackendError> {
    Handle::new(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) })
        .map_err(|error| BackendError::other(error.to_string()))
}

/// 关闭其他进程对指定文件的占用句柄，返回（成功关闭数，失败数）。
pub fn unlock_file(path: &str) -> Result<(usize, usize), BackendError> {
    let input = path.trim().trim_matches('"');
    if input.is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    let target = std::fs::canonicalize(input)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| input.to_owned());
    let target = normalize_file_path(&target).to_ascii_lowercase();
    let snapshot = super::process::snapshot_processes()
        .map_err(|error| BackendError::other(error.to_string()))?;
    let processes: Vec<(u32, String)> = snapshot
        .into_iter()
        .filter(|(pid, _, _)| *pid != 0)
        .map(|(pid, _, name)| (pid, name))
        .collect();
    let entries = search_file_handles(&processes, &target)
        .map_err(|error| BackendError::other(error.to_string()))?;
    let mut closed = 0usize;
    let mut failed = 0usize;
    for entry in entries {
        match close_handle(entry.pid, entry.handle) {
            Ok(()) => closed += 1,
            Err(error) => {
                failed += 1;
                log::error!("Failed to close file handle: {error}");
            }
        }
    }
    if closed > 0 || failed > 0 {
        log::info!("Unlock completed");
    }
    Ok((closed, failed))
}

pub fn close_handle(pid: u32, handle: u64) -> Result<(), BackendError> {
    let process = open_dup_process(pid)?;
    let status = unsafe {
        NtDuplicateObject(
            process.0,
            handle as usize as HANDLE,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            0,
            DUPLICATE_CLOSE_SOURCE as u32,
        )
    };
    if status < 0 {
        Err(status_string(status))
    } else {
        Ok(())
    }
}

pub fn duplicate_handle(pid: u32, handle: u64) -> Result<Handle, BackendError> {
    let process = open_dup_process(pid)?;
    let mut duplicated: HANDLE = ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            process.0,
            handle as usize as HANDLE,
            GetCurrentProcess(),
            &mut duplicated,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Handle::new(duplicated).map_err(|error| BackendError::other(error.to_string()))
    }
}

fn duplicate_handle_with_access(
    pid: u32,
    handle: u64,
    access: u32,
) -> Result<Handle, BackendError> {
    let process = open_dup_process(pid)?;
    let mut duplicated: HANDLE = ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            process.0,
            handle as usize as HANDLE,
            GetCurrentProcess(),
            &mut duplicated,
            access,
            0,
            0,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Handle::new(duplicated).map_err(|error| BackendError::other(error.to_string()))
    }
}

fn security_object_type(kind: &str) -> i32 {
    use windows_sys::Win32::Security::Authorization::{
        SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_REGISTRY_KEY,
    };
    let normalized = kind.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "file" | "directory" => SE_FILE_OBJECT,
        "key" | "registry" | "registrykey" => SE_REGISTRY_KEY,
        _ => SE_KERNEL_OBJECT,
    }
}

pub fn get_handle_security_sddl(
    pid: u32,
    handle: u64,
    kind: &str,
) -> Result<String, BackendError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    let duplicate = duplicate_handle_with_access(pid, handle, READ_CONTROL | WRITE_DAC)?;
    let object_type = security_object_type(kind);
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            duplicate.0,
            object_type,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    let _free_descriptor = std::mem::DropGuard::new(descriptor, |descriptor| {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as _) };
        }
    });
    let mut text: windows_sys::core::PWSTR = ptr::null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let _free_text = std::mem::DropGuard::new(text, |text| {
        if !text.is_null() {
            unsafe { LocalFree(text as _) };
        }
    });
    if text.is_null() {
        return Err(BackendError::other("security descriptor has no SDDL"));
    }
    let mut len = 0usize;
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    Ok(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(text, len)
    }))
}

pub fn set_handle_security_sddl(
    pid: u32,
    handle: u64,
    kind: &str,
    sddl: &str,
) -> Result<String, BackendError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR,
    };
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    let sddl = sddl.trim();
    if sddl.is_empty() {
        return Err(BackendError::invalid_request("sddl"));
    }
    let wide_sddl = crate::windows::wide(sddl);
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let _free_descriptor = std::mem::DropGuard::new(descriptor, |descriptor| {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor as _) };
        }
    });
    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    let ok = unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    if dacl_present == 0 {
        return Err(BackendError::invalid_request("sddl_dacl"));
    }
    let duplicate = duplicate_handle_with_access(pid, handle, READ_CONTROL | WRITE_DAC)?;
    let status = unsafe {
        SetSecurityInfo(
            duplicate.0,
            security_object_type(kind),
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(BackendError::from_raw_os_error(status as i32));
    }
    get_handle_security_sddl(pid, handle, kind)
}

pub fn set_handle_access(pid: u32, handle: u64, access: u32) -> Result<u64, BackendError> {
    let process = open_dup_process(pid)?;
    let mut new_handle: HANDLE = ptr::null_mut();
    let status = unsafe {
        NtDuplicateObject(
            process.0,
            handle as usize as HANDLE,
            process.0,
            &mut new_handle,
            access,
            0,
            DUPLICATE_CLOSE_SOURCE as u32,
        )
    };
    if status < 0 {
        return Err(status_string(status));
    }
    Ok(new_handle as usize as u64)
}

pub fn read_file_handle(pid: u32, handle: u64) -> Result<Vec<u8>, BackendError> {
    read_file_handle_prefix(pid, handle, None).map(|(bytes, _)| bytes)
}

/// 读取被复制文件句柄的内容，可选只读取前 `max_bytes` 字节；返回 (数据, 是否截断)。
pub fn read_file_handle_prefix(
    pid: u32,
    handle: u64,
    max_bytes: Option<usize>,
) -> Result<(Vec<u8>, bool), BackendError> {
    let process = open_dup_process(pid)?;
    let mut duplicated: HANDLE = ptr::null_mut();
    // Prefer a read-only copy so write-only or attribute-only handles can still be
    // dumped when the object's DACL allows it; fall back to the existing access.
    const FILE_READ_DATA: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let mut ok = unsafe {
        DuplicateHandle(
            process.0,
            handle as usize as HANDLE,
            GetCurrentProcess(),
            &mut duplicated,
            FILE_READ_DATA | SYNCHRONIZE,
            0,
            0,
        )
    };
    if ok == 0 {
        ok = unsafe {
            DuplicateHandle(
                process.0,
                handle as usize as HANDLE,
                GetCurrentProcess(),
                &mut duplicated,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
    }
    if ok == 0 {
        return Err(last_error());
    }
    let duplicate =
        Handle::new(duplicated).map_err(|error| BackendError::other(error.to_string()))?;
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
    if unsafe { GetFileType(duplicate.0) } != FILE_TYPE_DISK {
        return Err(BackendError::invalid_request("handle_dump"));
    }
    let mut size = 0i64;
    if unsafe { GetFileSizeEx(duplicate.0, &mut size) } == 0 {
        return Err(last_error());
    }
    if size < 0 || size > 512 * 1024 * 1024 {
        return Err(BackendError::out_of_range("file_size"));
    }
    if unsafe { SetFilePointerEx(duplicate.0, 0, ptr::null_mut(), FILE_BEGIN) } == 0 {
        return Err(last_error());
    }
    let total_size = size as usize;
    let truncated = max_bytes.is_some_and(|limit| total_size > limit);
    let wanted = max_bytes
        .map(|limit| limit.min(total_size))
        .unwrap_or(total_size);
    let mut output = vec![0u8; wanted];
    let mut read_total = 0usize;
    while read_total < output.len() {
        let mut read = 0u32;
        let want = (output.len() - read_total).min(u32::MAX as usize) as u32;
        if unsafe {
            ReadFile(
                duplicate.0,
                output[read_total..].as_mut_ptr(),
                want,
                &mut read,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        if read == 0 {
            break;
        }
        read_total += read as usize;
    }
    output.truncate(read_total);
    Ok((output, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_own_handles_with_names_and_types() {
        let types = query_object_types();
        assert!(
            types.values().any(|name| name == "File"),
            "object type map should contain File, got {types:?}"
        );
        let entries = list_process_handles(std::process::id()).unwrap();
        assert!(!entries.is_empty());
        assert!(
            entries.iter().any(|entry| entry.kind == "File"),
            "own process should expose File handles"
        );
        assert!(
            entries
                .iter()
                .all(|entry| !entry.kind.starts_with("Type #")),
            "type names should resolve: {:?}",
            entries
                .iter()
                .filter(|entry| entry.kind.starts_with("Type #"))
                .take(5)
                .collect::<Vec<_>>()
        );
        assert!(
            entries.iter().any(|entry| !entry.name.is_empty()),
            "own process should have at least one named handle"
        );
    }

    #[test]
    fn duplicates_modifies_and_closes_own_event_handle() {
        use windows_sys::Win32::System::Threading::CreateEventW;
        let pid = std::process::id();
        let raw = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        assert!(!raw.is_null());
        let value = raw as usize as u64;
        let duplicated = duplicate_handle(pid, value).expect("duplicate handle");
        assert!(!duplicated.0.is_null());
        drop(duplicated);
        let new_value =
            set_handle_access(pid, value, 0x0010_0000 | 0x0002).expect("change handle access");
        assert_ne!(new_value, 0);
        let current = Handle::new(new_value as usize as HANDLE).expect("new handle");
        let other = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        assert!(!other.is_null());
        close_handle(pid, other as usize as u64).expect("close handle");
        drop(current);
    }

    #[test]
    fn reads_and_updates_object_security_sddl() {
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};
        let pid = std::process::id();
        let raw = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
        assert!(!raw.is_null());
        let value = raw as usize as u64;
        let sddl = get_handle_security_sddl(pid, value, "Process").expect("read security");
        assert!(sddl.contains("D:"), "unexpected SDDL: {sddl}");
        let updated = set_handle_security_sddl(pid, value, "Process", &sddl)
            .expect("write security");
        assert_eq!(updated, sddl);
        close_handle(pid, value).expect("close process handle");
    }

    #[test]
    fn reads_bytes_from_a_duplicated_file_handle() {
        use std::io::Write;
        use std::os::windows::io::AsRawHandle;
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("opensysview-handle-read-{}.bin", pid));
        {
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(b"opensysview-handle-test").unwrap();
        }
        let file = std::fs::File::open(&path).unwrap();
        let bytes = read_file_handle(pid, file.as_raw_handle() as usize as u64)
            .expect("read duplicated file handle");
        assert_eq!(bytes, b"opensysview-handle-test");
        drop(file);
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod unlock_tests {
    #[test]
    fn file_unlock_manual_probe() {
        let Ok(path) = std::env::var("OPENSYSVIEW_UNLOCK_TEST_FILE") else {
            return;
        };
        let handles =
            crate::windows::storage::storage::file_handles(&path).expect("enumerate handles");
        assert!(
            !handles.is_empty(),
            "expected foreign handle rows for {path}"
        );
        let (closed, failed) = super::unlock_file(&path).expect("unlock file");
        assert!(closed >= 1, "closed={closed} failed={failed}");
        assert_eq!(failed, 0);
    }
}
