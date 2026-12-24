//! 进程/线程快照统一入口：一次操作内按需调用，避免调用方自行维护 NT/Toolhelp 双路径。
use std::collections::HashMap;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::{
    Foundation::*,
    System::Diagnostics::ToolHelp::*,
    System::WindowsProgramming::{SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION},
};

use super::super::Handle;

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;

#[derive(Clone, Copy, Default)]
pub(crate) struct SystemThreadInfo {
    pub(crate) start_address: u64,
    pub(crate) base_priority: i32,
    pub(crate) context_switches: u32,
    pub(crate) state: u32,
    pub(crate) wait_reason: u32,
    pub(crate) created: u64,
    pub(crate) kernel: u64,
    pub(crate) user: u64,
}

/// Toolhelp 进程快照：`(PID, 父 PID, 进程名)`。
pub(crate) fn snapshot_processes() -> std::io::Result<Vec<(u32, u32, String)>> {
    let snapshot = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut processes = Vec::new();
    let mut has = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
    while has {
        let pid = entry.th32ProcessID;
        let length = entry
            .szExeFile
            .iter()
            .position(|ch| *ch == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = if pid == 0 {
            "System Idle Process".to_owned()
        } else {
            String::from_utf16_lossy(&entry.szExeFile[..length])
        };
        processes.push((pid, entry.th32ParentProcessID, name));
        has = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
    }
    let error = unsafe { GetLastError() };
    if error != ERROR_NO_MORE_FILES {
        return Err(std::io::Error::from_raw_os_error(error as i32));
    }
    Ok(processes)
}

/// 优先用 NtQuerySystemInformation 获取线程信息，失败或无结果时回退 Toolhelp。
pub(crate) fn query_process_threads(pid: u32) -> HashMap<u32, SystemThreadInfo> {
    let mut result = HashMap::new();
    unsafe {
        let buffer = match crate::windows::kernel::nt_query::query_system_information(
            SYSTEM_PROCESS_INFORMATION_CLASS,
            64 * 1024,
            256 * 1024 * 1024,
        ) {
            Ok(buffer) => buffer,
            Err(_) => {
                log::warn!(
                    "无法查询进程线程列表：NtQuerySystemInformation 查询失败；线程列表将回退到 Toolhelp 或显示为空"
                );
                return result;
            }
        };
        let bytes = buffer.bytes();
        let total = bytes.len();
        let base = bytes.as_ptr();
        let mut offset = 0usize;
        loop {
            if offset + size_of::<SYSTEM_PROCESS_INFORMATION>() > total {
                break;
            }
            let info = ptr::read_unaligned(base.add(offset).cast::<SYSTEM_PROCESS_INFORMATION>());
            let current_pid = info.UniqueProcessId as usize as u32;
            if current_pid == pid {
                let count = info.NumberOfThreads as usize;
                let threads_offset = offset + size_of::<SYSTEM_PROCESS_INFORMATION>();
                let thread_size = size_of::<SYSTEM_THREAD_INFORMATION>();
                if count > 0
                    && count <= 65536
                    && threads_offset.saturating_add(count.saturating_mul(thread_size)) <= total
                {
                    let threads = base.add(threads_offset).cast::<SYSTEM_THREAD_INFORMATION>();
                    for index in 0..count {
                        let thread = ptr::read_unaligned(threads.add(index));
                        let tid = thread.ClientId.UniqueThread as usize as u32;
                        result.insert(
                            tid,
                            SystemThreadInfo {
                                start_address: thread.StartAddress as usize as u64,
                                base_priority: thread.BasePriority,
                                context_switches: thread.Reserved3,
                                state: thread.ThreadState,
                                wait_reason: thread.WaitReason,
                                created: thread.Reserved1[2] as u64,
                                kernel: thread.Reserved1[0] as u64,
                                user: thread.Reserved1[1] as u64,
                            },
                        );
                    }
                }
                break;
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset = offset.saturating_add(info.NextEntryOffset as usize);
        }
    }
    result
}

fn toolhelp_threads(pid: u32) -> Vec<(u32, i32)> {
    let mut threads = Vec::new();
    match Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }) {
        Ok(snapshot) => {
            let mut entry = THREADENTRY32 {
                dwSize: size_of::<THREADENTRY32>() as u32,
                ..Default::default()
            };
            let mut ok = unsafe { Thread32First(snapshot.0, &mut entry) } != 0;
            while ok {
                if entry.th32OwnerProcessID == pid {
                    threads.push((entry.th32ThreadID, entry.tpBasePri));
                }
                ok = unsafe { Thread32Next(snapshot.0, &mut entry) } != 0;
            }
        }
        Err(error) => {
            log::warn!("无法创建进程的线程快照：{error}；线程列表将显示为空");
        }
    }
    threads
}

/// 返回 `(NT 线程详情, 排序后的 (TID, 基础优先级))`；NT 无结果时线程列表使用 Toolhelp fallback。
pub(crate) fn snapshot_threads(pid: u32) -> (HashMap<u32, SystemThreadInfo>, Vec<(u32, i32)>) {
    let system = query_process_threads(pid);
    let mut tids = if system.is_empty() {
        toolhelp_threads(pid)
    } else {
        system
            .iter()
            .map(|(tid, info)| (*tid, info.base_priority))
            .collect()
    };
    tids.sort_unstable_by_key(|(tid, _)| *tid);
    (system, tids)
}
