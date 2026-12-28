//! 进程线程与调用栈采集。

use super::*;
use crate::application::error::BackendError;
use crate::windows::process::process_ops::MemoryRegionInfo;
use windows_sys::Win32::System::Memory::{MEM_FREE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE};

pub(crate) fn entry_region_label(
    module: Option<&str>,
    region: Option<&MemoryRegionInfo>,
    address: u64,
    heap_base: u64,
    stacks: &[(u64, u64, u32)],
) -> String {
    if let Some(name) = module.filter(|name| !name.trim().is_empty()) {
        return name.to_owned();
    }
    let Some(region) = region else {
        return "-".into();
    };
    if region.state == MEM_FREE {
        return "Free".into();
    }
    if let Some((_, _, tid)) = stacks
        .iter()
        .find(|(limit, end, _)| address >= *limit && address < *end)
    {
        return format!("Stack (TID {tid})");
    }
    if heap_base != 0 && region.allocation_base == heap_base {
        return "Heap (Default)".into();
    }
    match region.kind {
        MEM_MAPPED => "Mapped Memory".into(),
        MEM_IMAGE => "Image".into(),
        MEM_PRIVATE => format!(
            "Private Memory (MEM_PRIVATE, {})",
            crate::windows::process::process_details::protect_name(region.protect)
        ),
        _ => "-".into(),
    }
}

fn read_process_bytes(handle: HANDLE, address: usize, len: usize) -> Option<Vec<u8>> {
    if len == 0 || address == 0 {
        return None;
    }
    let mut buffer = vec![0u8; len];
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            address as *const c_void,
            buffer.as_mut_ptr().cast(),
            len,
            &mut read,
        )
    };
    (ok != 0 && read == len).then_some(buffer)
}

fn read_paged_field(pages: &HashMap<usize, Vec<u8>>, offset: usize, kind: &str) -> Option<String> {
    let page = offset & !0xFFF;
    let local = offset - page;
    let bytes = pages.get(&page)?;
    let read_uint = |width: usize| -> Option<u64> {
        let end = local + width;
        if end > bytes.len() {
            return None;
        }
        let mut raw = [0u8; 8];
        raw[..width].copy_from_slice(&bytes[local..end]);
        Some(u64::from_le_bytes(raw))
    };
    match kind {
        "u64" => read_uint(8).map(|value| format!("0x{value:X}")),
        "u64dec" => read_uint(8).map(|value| value.to_string()),
        "u32" => read_uint(4).map(|value| format!("0x{value:X}")),
        "u32dec" => read_uint(4).map(|value| value.to_string()),
        "u16" => read_uint(2).map(|value| format!("0x{value:X}")),
        _ => read_uint(1).map(|value| format!("0x{value:X}")),
    }
}

pub(super) fn collect_thread_stack(
    tid: u32,
    process: &Handle,
    modules: &[ModuleInfo],
    version_cache: &mut HashMap<String, VersionInfo>,
) -> DetailTable {
    let mut table = thread_stack_table();
    let mut thread = match Handle::new(unsafe {
        OpenThread(
            THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
            0,
            tid,
        )
    }) {
        Ok(handle) => Some(handle),
        Err(first_error) => match Handle::new(unsafe {
            OpenThread(
                THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                0,
                tid,
            )
        }) {
            Ok(handle) => Some(handle),
            Err(_) => {
                log::warn!("无法打开线程读取堆栈：{first_error}");
                None
            }
        },
    };
    if thread.is_none() {
        return table;
    }
    if tid == unsafe { GetCurrentThreadId() } {
        log::warn!("当前线程正在运行，无法暂停读取堆栈：tid={tid}");
        return table;
    }
    let handle = thread.take().unwrap();
    let suspended = unsafe { SuspendThread(handle.0) };
    if suspended == u32::MAX {
        log::warn!("无法暂停线程读取堆栈：tid={tid}");
        return table;
    }
    let mut context = CONTEXT::default();
    context.ContextFlags = CONTEXT_FULL_AMD64;
    let ok = unsafe { GetThreadContext(handle.0, &mut context) } != 0;
    unsafe { ResumeThread(handle.0) };
    if !ok {
        log::warn!("无法获取线程上下文：tid={tid}");
        return table;
    }
    let mut frame = STACKFRAME64::default();
    frame.AddrPC.Offset = context.Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = context.Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Offset = context.Rsp;
    frame.AddrStack.Mode = AddrModeFlat;
    let mut last_pc = 0u64;
    for index in 0..128usize {
        let walked = unsafe {
            StackWalk64(
                IMAGE_FILE_MACHINE_AMD64 as u32,
                process.0,
                handle.0,
                &mut frame,
                (&mut context as *mut CONTEXT).cast(),
                Some(stack_read_memory),
                Some(SymFunctionTableAccess64),
                Some(SymGetModuleBase64),
                None,
            )
        };
        if walked == 0 {
            break;
        }
        let pc = frame.AddrPC.Offset;
        if pc == 0 || (index > 0 && pc == last_pc) {
            break;
        }
        last_pc = pc;
        let module = module_for_address(modules, pc);
        let (module_name, module_path, offset) = match &module {
            Some((name, path, offset)) => (name.clone(), path.clone(), *offset),
            None => (String::new(), String::new(), 0),
        };
        let vi = if module_path.is_empty() {
            VersionInfo::default()
        } else {
            version_info_cached(version_cache, &module_path).clone()
        };
        let alias = if module_name.is_empty() {
            String::new()
        } else {
            format!("{module_name}+0x{offset:x}")
        };
        let is_non_microsoft = !stack_frame_is_system(&module_path, &vi.company);
        table.push_row(
            0,
            vec![index.to_string(), format!("0x{pc:X}"), alias, module_path],
            is_non_microsoft.then_some("row-yellow"),
        );
    }
    if table.is_empty() {
        log::warn!("无法回溯线程堆栈：tid={tid}");
    }
    table
}

pub(super) fn collect_threads(
    pid: u32,
    modules: &[ModuleInfo],
    version_cache: &mut HashMap<String, VersionInfo>,
    vm_process: Option<&Handle>,
) -> (DetailTable, Vec<ThreadDetails>) {
    collect_threads_filtered(pid, modules, version_cache, vm_process, None)
}

pub(super) fn collect_threads_filtered(
    pid: u32,
    modules: &[ModuleInfo],
    version_cache: &mut HashMap<String, VersionInfo>,
    vm_process: Option<&Handle>,
    only_tid: Option<u32>,
) -> (DetailTable, Vec<ThreadDetails>) {
    let _dbghelp_guard = symbols::dbghelp_guard();
    let mut table = threads_table();
    let mut details = Vec::new();
    let (system_threads, tids) = crate::windows::process::snapshot::snapshot_threads(pid);
    let tids: Vec<(u32, i32)> = tids
        .into_iter()
        .filter(|(tid, _)| only_tid.is_none_or(|wanted| *tid == wanted))
        .collect();

    let heap_base = vm_process
        .and_then(|handle| unsafe { query_process_basic(handle.0) })
        .map(|info| info.peb_base_address)
        .filter(|peb| *peb != 0)
        .and_then(|peb| vm_process.and_then(|handle| read_mem::<usize>(handle.0, peb + 0x30)))
        .unwrap_or(0) as u64;
    let stacks = vm_process
        .map(|handle| thread_stacks(pid, handle))
        .unwrap_or_default();
    let mut region_cache: HashMap<u64, Option<MemoryRegionInfo>> = HashMap::new();
    let stack_process = vm_process.map(|handle| handle.0);
    let stack_state: Result<(), BackendError> = match stack_process {
        None => Err(BackendError::other(
            "OpenProcess(PROCESS_VM_READ) 失败，无法读取线程堆栈",
        )),
        Some(process) => unsafe {
            SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_UNDNAME);
            if SymInitialize(process, ptr::null(), 1) != 0 {
                Ok(())
            } else {
                Err(BackendError::other(format!(
                    "SymInitialize: {}",
                    io::Error::last_os_error()
                )))
            }
        },
    };
    if let Err(error) = &stack_state {
        log::warn!("无法初始化进程的线程堆栈回溯：{error}；线程堆栈将显示为空");
    }
    let stack_initialized = stack_state.is_ok();
    let mut ethread_error_logged = false;
    let mut thread_open_failures = 0usize;
    let mut first_thread_open_error = String::new();

    for (tid, fallback_priority) in tids {
        let system = system_threads.get(&tid).copied();
        let thread = match Handle::new(unsafe {
            OpenThread(
                THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
                0,
                tid,
            )
        }) {
            Ok(handle) => Some(handle),
            Err(error) => {
                thread_open_failures += 1;
                if first_thread_open_error.is_empty() {
                    first_thread_open_error = error.to_string();
                }
                None
            }
        };
        let thread_basic = thread
            .as_ref()
            .and_then(|handle| unsafe { query_thread_basic(handle.0) });
        let start_address = system
            .map(|info| info.start_address)
            .filter(|address| *address != 0)
            .or_else(|| {
                thread
                    .as_ref()
                    .and_then(|handle| unsafe { query_thread_start_address(handle.0) })
            });
        let live_times = thread.as_ref().map(|handle| thread_times(handle.0));
        let (created, kernel, user) = match (system, live_times) {
            (Some(info), _) if info.created != 0 => (Some(info.created), info.kernel, info.user),
            (_, Some(times)) => times,
            _ => (None, 0, 0),
        };
        let state_text = system
            .map(|info| thread_state_text(info.state, info.wait_reason))
            .unwrap_or_else(|| "-".into());
        let priority = system
            .map(|info| info.base_priority)
            .filter(|_| !system_threads.is_empty())
            .or_else(|| thread_basic.map(|info| info.base_priority))
            .unwrap_or(fallback_priority);
        let switch_text = system
            .map(|info| info.context_switches.to_string())
            .unwrap_or_else(|| "-".into());
        let module = start_address.and_then(|addr| module_for_address(modules, addr));
        let (module_name, module_path, offset) = match &module {
            Some((name, path, offset)) => (name.clone(), path.clone(), *offset),
            None => (String::new(), String::new(), 0),
        };
        let vi = if module_path.is_empty() {
            VersionInfo::default()
        } else {
            version_info_cached(version_cache, &module_path).clone()
        };
        let address_text = start_address
            .map(|addr| format!("0x{addr:X}"))
            .unwrap_or_else(|| "-".into());
        let non_module = start_address.is_some_and(|address| address != 0) && module.is_none();
        let entry_region = if !module_name.is_empty() {
            module_name.clone()
        } else if let Some(address) = start_address.filter(|address| *address != 0) {
            let region = region_cache
                .entry(address)
                .or_insert_with(|| {
                    crate::windows::process::process_ops::memory_region_info(pid, address)
                })
                .clone();
            entry_region_label(None, region.as_ref(), address, heap_base, &stacks)
        } else {
            "-".into()
        };
        let mut row = vec![String::new(); 10];
        row[0] = "-".into();
        row[crate::domain::process_details::THREAD_COL_TID] = tid.to_string();
        row[2] = priority.to_string();
        row[3] = switch_text.clone();
        row[4] = state_text.clone();
        row[crate::domain::process_details::THREAD_COL_ADDRESS] = address_text.clone();
        row[crate::domain::process_details::THREAD_COL_PATH] = if module_path.is_empty() {
            "-".into()
        } else {
            module_path.clone()
        };
        row[crate::domain::process_details::THREAD_COL_COMPANY] = if vi.company.is_empty() {
            "-".into()
        } else {
            vi.company.clone()
        };
        row[8] = if vi.description.is_empty() {
            "-".into()
        } else {
            vi.description.clone()
        };
        row[crate::domain::process_details::THREAD_COL_ENTRY_REGION] = entry_region;
        table.row_keys.push(tid.to_string());
        table.push_row(0, row, non_module.then_some("row-non-module"));

        let mut basic = thread_basic_table();
        basic.push(vec!["线程ID".into(), tid.to_string()]);
        basic.push(vec!["线程对象".into(), "-".into()]);
        basic.push(vec!["线程入口".into(), address_text.clone()]);
        let alias = if module_name.is_empty() {
            "-".to_owned()
        } else {
            format!("{module_name}+0x{offset:X}")
        };
        basic.push(vec!["线程入口别名".into(), alias]);
        basic.push(vec!["模块".into(), module_name]);
        basic.push(vec!["状态".into(), state_text.clone()]);
        basic.push(vec!["优先级".into(), priority.to_string()]);
        basic.push(vec!["切换次数".into(), switch_text.clone()]);
        basic.push(vec![
            "创建时间".into(),
            created.map(format_filetime).unwrap_or_default(),
        ]);
        basic.push(vec!["用户态时间".into(), format_duration(user)]);
        basic.push(vec!["内核态时间".into(), format_duration(kernel)]);

        let mut teb = thread_peb_table();
        if let (Some(thread), Some(process)) = (thread_basic, vm_process) {
            let address = thread.teb_base_address;
            if address != 0 {
                teb.push_row(
                    0,
                    vec![
                        format!("0x{address:X}"),
                        "TEB64".into(),
                        String::new(),
                        String::new(),
                    ],
                    Some("row-struct"),
                );
                let fields: &[(usize, &str, &str)] = &[
                    (0x0, "NtTib.ExceptionList", "u64"),
                    (0x8, "NtTib.StackBase", "u64"),
                    (0x10, "NtTib.StackLimit", "u64"),
                    (0x18, "NtTib.SubSystemTib", "u64"),
                    (0x20, "NtTib.FiberData", "u64"),
                    (0x28, "NtTib.ArbitraryUserPointer", "u64"),
                    (0x30, "NtTib.Self", "u64"),
                    (0x38, "EnvironmentPointer", "u64"),
                    (0x40, "ClientId.UniqueProcess", "u64dec"),
                    (0x48, "ClientId.UniqueThread", "u64dec"),
                    (0x50, "ActiveRpcHandle", "u64"),
                    (0x58, "ThreadLocalStoragePointer", "u64"),
                    (0x60, "ProcessEnvironmentBlock", "u64"),
                    (0x68, "LastErrorValue", "u32"),
                    (0x6C, "CountOfOwnedCriticalSections", "u32dec"),
                    (0x70, "CsrClientThread", "u64"),
                    (0x78, "Win32ThreadInfo", "u64"),
                    (0x100, "WOW32Reserved", "u64"),
                    (0x108, "CurrentLocale", "u32"),
                    (0x10C, "FpSoftwareStatusRegister", "u32"),
                    (0x258, "HeapFlsData", "u64"),
                    (0x280, "PlaceholderCompatibilityMode", "u8"),
                    (0x281, "PlaceholderHydrationAlwaysExplicit", "u8"),
                    (0x28C, "ProxiedProcessId", "u32"),
                    (0x2C0, "ExceptionCode", "u32"),
                    (0x2C8, "ActivationContextStackPointer", "u64"),
                    (0x2D0, "InstrumentationCallbackSp", "u64"),
                    (0x2D8, "InstrumentationCallbackPreviousPc", "u64"),
                    (0x2E0, "InstrumentationCallbackPreviousSp", "u64"),
                    (0x2E8, "TxFsContext", "u32"),
                    (0x2EC, "InstrumentationCallbackDisabled", "u8"),
                    (0x2ED, "UnalignedLoadStoreExceptions", "u8"),
                    (0x7D8, "RealClientId.UniqueProcess", "u64dec"),
                    (0x7E0, "RealClientId.UniqueThread", "u64dec"),
                    (0x7E8, "GdiCachedProcessHandle", "u64"),
                    (0x7F0, "GdiClientPID", "u32"),
                    (0x7F4, "GdiClientTID", "u32"),
                    (0x7F8, "GdiThreadLocalInfo", "u64"),
                    (0x1220, "glReserved2", "u64"),
                    (0x1228, "glSectionInfo", "u64"),
                    (0x1230, "glSection", "u64"),
                    (0x1238, "glTable", "u64"),
                    (0x1240, "glCurrentRC", "u64"),
                    (0x1248, "glContext", "u64"),
                    (0x1250, "LastStatusValue", "u32"),
                    (0x1478, "DeallocationStack", "u64"),
                    (0x1690, "Vdm", "u64"),
                    (0x1698, "ReservedForNtRpc", "u64"),
                    (0x16B0, "HardErrorMode", "u32"),
                    (0x1720, "SubProcessTag", "u64"),
                    (0x1728, "PerflibData", "u64"),
                    (0x1730, "EtwTraceData", "u64"),
                    (0x1738, "WinSockData", "u64"),
                    (0x1740, "GdiBatchCount", "u32"),
                    (0x1744, "IdealProcessorValue", "u32"),
                    (0x1747, "IdealProcessor", "u8"),
                    (0x1748, "GuaranteedStackBytes", "u32"),
                    (0x1750, "ReservedForPerf", "u64"),
                    (0x1758, "ReservedForOle", "u64"),
                    (0x1760, "WaitingOnLoaderLock", "u32"),
                    (0x1768, "SavedPriorityState", "u64"),
                    (0x1770, "ReservedForCodeCoverage", "u64"),
                    (0x1778, "ThreadPoolData", "u64"),
                    (0x1780, "TlsExpansionSlots", "u64"),
                    (0x1788, "ChpeV2CpuAreaInfo", "u64"),
                    (0x1790, "Unused", "u64"),
                    (0x1798, "MuiGeneration", "u32"),
                    (0x179C, "IsImpersonating", "u32"),
                    (0x17A0, "NlsCache", "u64"),
                    (0x17A8, "pShimData", "u64"),
                    (0x17B0, "HeapData", "u32"),
                    (0x17B8, "CurrentTransactionHandle", "u64"),
                    (0x17C0, "ActiveFrame", "u64"),
                    (0x17C8, "FlsData", "u64"),
                    (0x17D0, "PreferredLanguages", "u64"),
                    (0x17D8, "UserPrefLanguages", "u64"),
                    (0x17E0, "MergedPrefLanguages", "u64"),
                    (0x17E8, "MuiImpersonation", "u32"),
                    (0x17EC, "CrossTebFlags", "u16"),
                    (0x17EE, "SameTebFlags", "u16"),
                    (0x17F0, "TxnScopeEnterCallback", "u64"),
                    (0x17F8, "TxnScopeExitCallback", "u64"),
                    (0x1800, "TxnScopeContext", "u64"),
                    (0x1808, "LockCount", "u32"),
                    (0x180C, "WowTebOffset", "u32"),
                    (0x1810, "ResourceRetValue", "u64"),
                    (0x1818, "ReservedForWdf", "u64"),
                    (0x1820, "ReservedForCrt", "u64"),
                    (0x1838, "LastSleepCounter", "u64"),
                    (0x1840, "SpinCallCount", "u32"),
                    (0x1848, "ExtendedFeatureDisableMask", "u64"),
                    (0x1850, "SchedulerSharedDataSlot", "u64"),
                    (0x1858, "HeapWalkContext", "u64"),
                ];
                let last_end = fields
                    .iter()
                    .map(|(offset, _, kind)| {
                        offset
                            + match *kind {
                                "u64" | "u64dec" => 8,
                                "u32" | "u32dec" => 4,
                                "u16" => 2,
                                _ => 1,
                            }
                    })
                    .max()
                    .unwrap_or(0);
                let mut pages: HashMap<usize, Vec<u8>> = HashMap::new();
                let mut page_offset = 0usize;
                while page_offset < last_end {
                    let len = (last_end - page_offset).min(0x1000);
                    if let Some(bytes) =
                        read_process_bytes(process.0, address.wrapping_add(page_offset), len)
                    {
                        pages.insert(page_offset, bytes);
                    }
                    page_offset += 0x1000;
                }
                for (offset, name, kind) in fields {
                    let address = address.wrapping_add(*offset);
                    let value =
                        read_paged_field(&pages, *offset, kind).unwrap_or_else(|| {
                            match *kind {
                                "u64" => read_mem::<u64>(process.0, address)
                                    .map(|value| format!("0x{value:X}")),
                                "u64dec" => read_mem::<u64>(process.0, address)
                                    .map(|value| value.to_string()),
                                "u32" => read_mem::<u32>(process.0, address)
                                    .map(|value| format!("0x{value:X}")),
                                "u32dec" => read_mem::<u32>(process.0, address)
                                    .map(|value| value.to_string()),
                                "u16" => read_mem::<u16>(process.0, address)
                                    .map(|value| format!("0x{value:X}")),
                                _ => read_mem::<u8>(process.0, address)
                                    .map(|value| format!("0x{value:X}")),
                            }
                            .unwrap_or_else(|| "-".into())
                        });
                    teb.push_row(
                        1,
                        vec![
                            format!("0x{offset:X}"),
                            (*name).into(),
                            value,
                            String::new(),
                        ],
                        None,
                    );
                }
            }
        }
        if teb.is_empty() {
            log::warn!("无法读取 TEB（权限不足或线程已退出）：tid={tid}");
        }

        let mut ethread = thread_peb_table();
        match crate::windows::kernel::driver_control::call_driver(|driver| {
            driver.get_thread_ethread(pid, tid)
        }) {
            Ok(rows) => {
                for row in rows {
                    ethread.push(row);
                }
            }
            Err(error) => {
                if !ethread_error_logged {
                    ethread_error_logged = true;
                    log::warn!(
                        "DriverControl::get_thread_ethread 失败：{error}；ETHREAD 列表将显示为空"
                    );
                }
            }
        }

        let stack = if stack_initialized {
            if let (Some(process), false) = (vm_process, tid == unsafe { GetCurrentThreadId() }) {
                collect_thread_stack(tid, process, modules, version_cache)
            } else {
                log::warn!("当前线程正在运行，无法暂停读取堆栈：tid={tid}");
                thread_stack_table()
            }
        } else {
            thread_stack_table()
        };
        details.push(ThreadDetails {
            tid,
            basic,
            teb,
            ethread,
            stack,
            stack_symbols_auto_attempted: false,
        });
    }
    if stack_initialized && let Some(process) = stack_process {
        unsafe { SymCleanup(process) };
    }
    if thread_open_failures > 0 {
        log::warn!("无法打开部分线程；这些线程的详细信息与堆栈将缺失");
    }
    (table, details)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(kind: u32, state: u32, protect: u32, allocation_base: u64) -> MemoryRegionInfo {
        MemoryRegionInfo {
            base: 0x1000,
            size: 0x1000,
            allocation_base,
            protect,
            state,
            kind,
            module_path: String::new(),
        }
    }

    #[test]
    fn entry_region_labels_cover_modules_private_heap_stack_mapped_free_and_unknown() {
        let stacks = [(0x2000, 0x3000, 77)];
        assert_eq!(
            entry_region_label(Some("ntdll.dll"), None, 0x1234, 0, &stacks),
            "ntdll.dll"
        );
        assert_eq!(entry_region_label(None, None, 0x1234, 0, &stacks), "-");
        let free = region(0, MEM_FREE, 0, 0);
        assert_eq!(
            entry_region_label(None, Some(&free), 0x1234, 0, &stacks),
            "Free"
        );
        let private = region(MEM_PRIVATE, 0x1000, 0x40, 0x1000);
        assert_eq!(
            entry_region_label(None, Some(&private), 0x1234, 0, &stacks),
            "Private Memory (MEM_PRIVATE, RWX)"
        );
        assert_eq!(
            entry_region_label(None, Some(&private), 0x1234, 0x1000, &stacks),
            "Heap (Default)"
        );
        let stack_region = region(MEM_PRIVATE, 0x1000, 0x04, 0x2000);
        assert_eq!(
            entry_region_label(None, Some(&stack_region), 0x2100, 0, &stacks),
            "Stack (TID 77)"
        );
        let mapped = region(MEM_MAPPED, 0x1000, 0x04, 0x1000);
        assert_eq!(
            entry_region_label(None, Some(&mapped), 0x1234, 0, &stacks),
            "Mapped Memory"
        );
    }
}
