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

fn read_process_exact(
    pid: u32,
    process: Option<&Handle>,
    address: u64,
    len: usize,
    driver_connected: bool,
) -> Option<Vec<u8>> {
    if len == 0 || address == 0 {
        return None;
    }
    if let Some(handle) = process
        && let Some(bytes) = read_process_bytes(handle.0, address as usize, len)
    {
        return Some(bytes);
    }
    if driver_connected {
        return crate::windows::kernel::driver_control::with_driver(|driver| {
            driver.read_memory(pid, address, len)
        })
        .ok()
        .filter(|bytes| bytes.len() == len);
    }
    None
}

fn read_process_field(
    pid: u32,
    process: Option<&Handle>,
    address: u64,
    kind: &str,
    driver_connected: bool,
) -> Option<String> {
    let width = match kind {
        "u64" | "u64dec" => 8,
        "u32" | "u32dec" => 4,
        "u16" => 2,
        _ => 1,
    };
    let bytes = read_process_exact(pid, process, address, width, driver_connected)?;
    let mut raw = [0u8; 8];
    raw[..width].copy_from_slice(&bytes);
    let value = u64::from_le_bytes(raw);
    Some(match kind {
        "u64" => format!("0x{value:X}"),
        "u64dec" => value.to_string(),
        "u32" => format!("0x{value:X}"),
        "u32dec" => value.to_string(),
        "u16" => format!("0x{value:X}"),
        _ => format!("0x{value:X}"),
    })
}

fn valid_user_address(address: u64) -> bool {
    (0x1_0000..0x0000_8000_0000_0000).contains(&address)
}

/// 驱动栈回溯的块读取缓存：一次读取覆盖多个栈帧，避免每帧 1-2 次串行 IOCTL。
const DRIVER_STACK_CHUNK_SIZE: usize = 0x400;

struct DriverStackMemory {
    pid: u32,
    chunks: HashMap<u64, Option<Vec<u8>>>,
}

impl DriverStackMemory {
    fn new(pid: u32) -> Self {
        Self {
            pid,
            chunks: HashMap::new(),
        }
    }

    fn read_u64(&mut self, address: u64) -> Option<u64> {
        if !valid_user_address(address) {
            return None;
        }
        let chunk_base = address & !(DRIVER_STACK_CHUNK_SIZE as u64 - 1);
        let offset = (address - chunk_base) as usize;
        if offset + 8 <= DRIVER_STACK_CHUNK_SIZE {
            if !self.chunks.contains_key(&chunk_base) {
                let bytes = crate::windows::kernel::driver_control::with_driver(|driver| {
                    driver.read_memory(self.pid, chunk_base, DRIVER_STACK_CHUNK_SIZE)
                })
                .ok()
                .filter(|bytes| !bytes.is_empty());
                self.chunks.insert(chunk_base, bytes);
            }
            let cached = self.chunks.get(&chunk_base).and_then(|chunk| {
                let bytes = chunk.as_ref()?;
                let end = offset + 8;
                (end <= bytes.len()).then(|| {
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&bytes[offset..end]);
                    u64::from_le_bytes(raw)
                })
            });
            if cached.is_some() {
                return cached;
            }
        }
        self.read_u64_exact(address)
    }

    fn read_u64_exact(&mut self, address: u64) -> Option<u64> {
        let bytes = crate::windows::kernel::driver_control::with_driver(|driver| {
            driver.read_memory(self.pid, address, 8)
        })
        .ok()?;
        if bytes.len() != 8 {
            return None;
        }
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }
}

fn driver_next_stack_frame(
    memory: &mut DriverStackMemory,
    rsp: u64,
    rbp: u64,
) -> Option<(u64, u64, u64)> {
    if rbp != 0 && rbp >= rsp && rbp.saturating_sub(rsp) <= 0x10_0000 {
        let next_rbp = memory.read_u64(rbp);
        let return_address = rbp
            .checked_add(8)
            .and_then(|address| memory.read_u64(address));
        if let (Some(next_rbp), Some(return_address)) = (next_rbp, return_address)
            && valid_user_address(return_address)
            && (next_rbp == 0 || next_rbp > rbp)
        {
            return Some((return_address, rbp.saturating_add(16), next_rbp));
        }
    }
    let return_address = memory.read_u64(rsp)?;
    valid_user_address(return_address).then_some((
        return_address,
        rsp.saturating_add(8),
        rbp,
    ))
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
        push_stack_row(&mut table, index, pc, modules, version_cache);
    }
    if table.is_empty() {
        log::warn!("无法回溯线程堆栈：tid={tid}");
    }
    table
}

fn push_stack_row(
    table: &mut DetailTable,
    index: usize,
    pc: u64,
    modules: &[ModuleInfo],
    version_cache: &mut HashMap<String, VersionInfo>,
) {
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

pub(super) fn collect_thread_stack_driver(
    pid: u32,
    tid: u32,
    modules: &[ModuleInfo],
    version_cache: &mut HashMap<String, VersionInfo>,
) -> DetailTable {
    if let Ok(unwind) = crate::windows::kernel::driver_control::with_driver(|driver| {
        driver.query_thread_unwind(pid, tid)
    }) {
        let count = (unwind.frame_count as usize).min(unwind.frames.len());
        let kernel_modules = kernel_module_infos();
        let frame_modules: &[ModuleInfo] = if kernel_modules.is_empty() {
            modules
        } else {
            &kernel_modules
        };
        let mut table = thread_stack_table();
        let mut last = 0u64;
        let mut index = 0usize;
        for pc in unwind.frames[..count].iter().copied() {
            if !valid_kernel_address(pc) || pc == last {
                continue;
            }
            push_stack_row(&mut table, index, pc, frame_modules, version_cache);
            last = pc;
            index += 1;
        }
        if index > 0 {
            return table;
        }
    }
    let mut table = thread_stack_table();
    let context = match crate::windows::kernel::driver_control::with_driver(|driver| {
        driver.query_thread_context(pid, tid)
    }) {
        Ok(context) => context,
        Err(error) => {
            let fallback = crate::windows::kernel::driver_control::with_driver(|driver| {
                driver.get_thread_details(pid, tid)
            })
            .ok()
                .filter(|details| {
                    details.detail_flags & opensysview_proto::thread_flags::EXTENDED_FIELDS != 0
                        && details.kernel_stack != 0
                });
            if let Some(details) = fallback {
                log::debug!(
                    "线程上下文不可用，改用内核栈字段回溯：tid={tid}: {error}"
                );
                let context = opensysview_proto::ThreadContextResponse {
                    rip: details.start_address,
                    rsp: details.kernel_stack,
                    rbp: 0,
                    eflags: 0,
                    reserved: 0,
                };
                return collect_kernel_stack_driver(
                    &context,
                    details.stack_limit,
                    details.stack_base,
                    version_cache,
                );
            }
            log::debug!("驱动读取线程上下文失败：tid={tid}: {error}");
            return table;
        }
    };
    if context.rip >= KERNEL_ADDRESS_MIN {
        let details = crate::windows::kernel::driver_control::with_driver(|driver| {
            driver.get_thread_details(pid, tid)
        })
        .ok();
        let (stack_limit, stack_base) = details
            .as_ref()
            .map(|details| (details.stack_limit, details.stack_base))
            .unwrap_or((0, 0));
        return collect_kernel_stack_driver(&context, stack_limit, stack_base, version_cache);
    }
    let mut rip = context.rip;
    let mut rsp = context.rsp;
    let mut rbp = context.rbp;
    let mut last_pc = 0u64;
    let mut memory = DriverStackMemory::new(pid);
    for index in 0..48usize {
        if !valid_user_address(rip) || rip == last_pc {
            break;
        }
        push_stack_row(&mut table, index, rip, modules, version_cache);
        last_pc = rip;
        let Some((next_rip, next_rsp, next_rbp)) = driver_next_stack_frame(&mut memory, rsp, rbp)
        else {
            break;
        };
        rip = next_rip;
        rsp = next_rsp;
        rbp = next_rbp;
        if !valid_user_address(rip) || rip == last_pc {
            break;
        }
    }
    if table.is_empty() {
        log::debug!("驱动线程栈回溯为空：tid={tid} rip=0x{rip:X} rsp=0x{rsp:X} rbp=0x{rbp:X}");
    }
    table
}

const KERNEL_ADDRESS_MIN: u64 = 0xFFFF_8000_0000_0000;

struct KernelStackMemory {
    chunks: HashMap<u64, Option<Vec<u8>>>,
    limit: u64,
    base: u64,
}

impl KernelStackMemory {
    fn new(limit: u64, base: u64) -> Self {
        Self {
            chunks: HashMap::new(),
            limit,
            base,
        }
    }

    fn read_u64(&mut self, address: u64) -> Option<u64> {
        let (read_base, offset, max_len) =
            kernel_stack_chunk_window(address, self.limit, self.base)?;
        if !self.chunks.contains_key(&read_base) {
            let bytes = crate::windows::kernel::driver_control::with_driver(|driver| {
                driver.read_memory(0, read_base, max_len)
            })
            .ok()
            .filter(|bytes| bytes.len() == max_len);
            self.chunks.insert(read_base, bytes);
        }
        let chunk = self.chunks.get(&read_base)?;
        let bytes = chunk.as_ref()?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[offset..offset + 8]);
        Some(u64::from_le_bytes(raw))
    }
}

fn kernel_stack_chunk_window(address: u64, limit: u64, base: u64) -> Option<(u64, usize, usize)> {
    if !valid_kernel_address(address)
        || (limit != 0 && address < limit)
        || (base != 0 && address.saturating_add(8) > base)
    {
        return None;
    }
    let chunk_base = address & !(DRIVER_STACK_CHUNK_SIZE as u64 - 1);
    let read_base = if limit != 0 && chunk_base < limit {
        limit
    } else {
        chunk_base
    };
    let max_len = if base != 0 {
        base.saturating_sub(read_base)
            .min(DRIVER_STACK_CHUNK_SIZE as u64)
    } else {
        DRIVER_STACK_CHUNK_SIZE as u64
    };
    if max_len < 8 {
        return None;
    }
    let offset = usize::try_from(address.checked_sub(read_base)?).ok()?;
    let max_len = usize::try_from(max_len).ok()?;
    (offset.checked_add(8)? <= max_len).then_some((read_base, offset, max_len))
}

fn kernel_stack_scan_range(
    requested_rsp: u64,
    stack_limit: u64,
    stack_base: u64,
) -> Option<(u64, u64)> {
    let start = if stack_limit != 0 && requested_rsp < stack_limit {
        stack_limit
    } else {
        requested_rsp
    };
    if !valid_kernel_address(start) {
        return None;
    }
    let end = if stack_base != 0 {
        start.saturating_add(0x8000).min(stack_base)
    } else {
        start.saturating_add(0x8000)
    };
    (end > start).then_some((start, end))
}

fn valid_kernel_address(address: u64) -> bool {
    address >= KERNEL_ADDRESS_MIN && address < 0xFFFF_FFFF_FFFF_F000
}

fn kernel_module_infos() -> Vec<ModuleInfo> {
    crate::windows::kernel::drivers::driver_modules()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|module| {
            (module.base != 0 && module.size != 0 && !module.path.is_empty()).then_some(
                ModuleInfo {
                    name: module.name,
                    base: module.base,
                    size: module.size as u64,
                    path: module.path,
                    load_time: String::new(),
                },
            )
        })
        .collect()
}

fn collect_kernel_stack_driver(
    context: &opensysview_proto::ThreadContextResponse,
    stack_limit: u64,
    stack_base: u64,
    version_cache: &mut HashMap<String, VersionInfo>,
) -> DetailTable {
    let mut table = thread_stack_table();
    let kernel_modules = kernel_module_infos();
    if kernel_modules.is_empty() {
        return table;
    }
    let mut frames: Vec<u64> = Vec::new();
    push_kernel_frame(&mut frames, &kernel_modules, context.rip);
    let push_frame = |frames: &mut Vec<u64>, pc: u64| {
        push_kernel_frame(frames, &kernel_modules, pc);
    };
    let Some((rsp, scan_end)) =
        kernel_stack_scan_range(context.rsp, stack_limit, stack_base)
    else {
        return table;
    };
    let memory_limit = if stack_limit != 0 { stack_limit } else { rsp };
    let mut memory = KernelStackMemory::new(memory_limit, stack_base.max(scan_end));
    let mut rbp = context.rbp;
    for _ in 0..48 {
        if !valid_kernel_address(rbp) || rbp < rsp || rbp >= scan_end || rbp & 7 != 0 {
            break;
        }
        let Some(next_rbp) = memory.read_u64(rbp) else {
            break;
        };
        let Some(return_address) = memory.read_u64(rbp.saturating_add(8)) else {
            break;
        };
        if !valid_kernel_address(return_address)
            || module_for_address(&kernel_modules, return_address).is_none()
        {
            break;
        }
        push_frame(&mut frames, return_address);
        if next_rbp <= rbp || next_rbp & 7 != 0 || next_rbp >= scan_end {
            break;
        }
        rbp = next_rbp;
    }
    if frames.len() < 2 && valid_kernel_address(rsp) {
        let mut address = rsp.saturating_add(7) & !7u64;
        while address < scan_end {
            let Some(value) = memory.read_u64(address) else {
                break;
            };
            if valid_kernel_address(value)
                && module_for_address(&kernel_modules, value).is_some()
            {
                push_frame(&mut frames, value);
                if frames.len() >= 64 {
                    break;
                }
            }
            address = address.saturating_add(8);
        }
    }
    for (index, pc) in frames.into_iter().enumerate() {
        push_stack_row(&mut table, index, pc, &kernel_modules, version_cache);
    }
    table
}

fn push_kernel_frame(frames: &mut Vec<u64>, kernel_modules: &[ModuleInfo], pc: u64) {
    if !valid_kernel_address(pc) || frames.contains(&pc) || frames.len() >= 64 {
        return;
    }
    if module_for_address(kernel_modules, pc).is_some() {
        frames.push(pc);
    }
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
    let driver_connected = crate::windows::kernel::driver_control::is_connected();
    let stack_process = vm_process.map(|handle| handle.0);
    let stack_state: Result<(), BackendError> = match stack_process {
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
        None if driver_connected => Ok(()),
        None => Err(BackendError::other(
            "OpenProcess(PROCESS_VM_READ) 失败，无法读取线程堆栈",
        )),
    };
    if let Err(error) = &stack_state {
        log::warn!("无法初始化进程的线程堆栈回溯：{error}；线程堆栈将显示为空");
    }
    let stack_initialized = stack_state.is_ok();
    let user_stack_initialized = stack_initialized && stack_process.is_some();
    let mut ethread_error_logged = false;
    let mut thread_open_failures = 0usize;
    let mut first_thread_open_error = String::new();
    let mut thread_offsets_checked = false;
    let mut thread_offsets_ready = false;

    for (tid, fallback_priority) in tids {
        let system = system_threads.get(&tid).copied();
        let mut thread_open_error: Option<String> = None;
        let thread = match Handle::new(unsafe {
            OpenThread(
                THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION,
                0,
                tid,
            )
        }) {
            Ok(handle) => Some(handle),
            Err(error) => {
                thread_open_error = Some(error.to_string());
                None
            }
        };
        // 仅在线程句柄/进程内存/系统线程快照缺失时才走驱动回退；
        // 驱动未连接时绝不在这里触发 connect/日志风暴。
        let need_driver_thread_details =
            driver_connected && (thread.is_none() || vm_process.is_none() || system.is_none());
        let kernel_details = if need_driver_thread_details {
            if !thread_offsets_checked {
                thread_offsets_checked = true;
                thread_offsets_ready =
                    crate::windows::kernel::offsets::ensure_module_offsets(
                        opensysview_proto::offset_module::NTOSKRNL,
                    )
                    .is_ok();
            }
            if thread_offsets_ready {
                crate::windows::kernel::driver_control::with_driver(|driver| {
                    driver.get_thread_details(pid, tid)
                })
                .ok()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(error) = &thread_open_error
            && kernel_details.is_none()
        {
            thread_open_failures += 1;
            if first_thread_open_error.is_empty() {
                first_thread_open_error = error.clone();
            }
        }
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
            })
            .or_else(|| {
                kernel_details
                    .as_ref()
                    .map(|details| details.start_address)
                    .filter(|address| *address != 0)
            });
        let live_times = thread.as_ref().map(|handle| thread_times(handle.0));
        let (created, kernel, user) = match (system, live_times) {
            (Some(info), _) if info.created != 0 => (Some(info.created), info.kernel, info.user),
            (_, Some(times)) => times,
            _ => (None, 0, 0),
        };
        let state_text = system
            .map(|info| thread_state_text(info.state, info.wait_reason))
            .or_else(|| {
                kernel_details
                    .as_ref()
                    .map(|details| thread_state_text(details.state, details.wait_reason))
            })
            .unwrap_or_else(|| "-".into());
        let priority = system
            .map(|info| info.base_priority)
            .filter(|_| !system_threads.is_empty())
            .or_else(|| thread_basic.map(|info| info.base_priority))
            .or_else(|| kernel_details.as_ref().map(|details| details.priority as i32))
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
        let teb_address = thread_basic
            .map(|info| info.teb_base_address)
            .filter(|address| *address != 0)
            .or_else(|| {
                kernel_details
                    .as_ref()
                    .map(|details| details.teb as usize)
                    .filter(|address| *address != 0)
            });
        if let Some(address) = teb_address {
            {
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
                    if let Some(bytes) = read_process_exact(
                        pid,
                        vm_process,
                        address.wrapping_add(page_offset) as u64,
                        len,
                        driver_connected,
                    ) {
                        pages.insert(page_offset, bytes);
                    }
                    page_offset += 0x1000;
                }
                for (offset, name, kind) in fields {
                    let address = address.wrapping_add(*offset);
                    let value = read_paged_field(&pages, *offset, kind)
                        .or_else(|| {
                            read_process_field(
                                pid,
                                vm_process,
                                address as u64,
                                kind,
                                driver_connected,
                            )
                        })
                        .unwrap_or_else(|| "-".into());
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
        if let Some(details) = &kernel_details {
            for row in crate::windows::kernel::driver_control::thread_ethread_rows(details) {
                ethread.push(row);
            }
        } else if driver_connected && !need_driver_thread_details && thread_basic.is_none() {
            match crate::windows::kernel::driver_control::with_driver(|driver| {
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
        }

        let kernel_thread = start_address.is_some_and(|address| address >= KERNEL_ADDRESS_MIN)
            || system.is_some_and(|info| info.start_address >= KERNEL_ADDRESS_MIN);
        let stack = if tid == unsafe { GetCurrentThreadId() } {
            log::warn!("当前线程正在运行，无法暂停读取堆栈：tid={tid}");
            thread_stack_table()
        } else if kernel_thread && driver_connected {
            collect_thread_stack_driver(pid, tid, modules, version_cache)
        } else if user_stack_initialized {
            collect_thread_stack(
                tid,
                vm_process.expect("user stack initialized requires a process handle"),
                modules,
                version_cache,
            )
        } else if driver_connected {
            collect_thread_stack_driver(pid, tid, modules, version_cache)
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
    if user_stack_initialized && let Some(process) = stack_process {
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

    #[test]
    fn kernel_stack_reads_stay_inside_ethread_stack_bounds() {
        let limit = 0xFFFF_8000_0010_0000u64;
        let base = 0xFFFF_8000_0010_4000u64;
        assert_eq!(
            kernel_stack_scan_range(limit - 0x200, limit, base),
            Some((limit, base))
        );
        assert_eq!(
            kernel_stack_scan_range(base - 0x10, limit, base),
            Some((base - 0x10, base))
        );
        assert_eq!(
            kernel_stack_scan_range(limit, limit, limit + 0x10_000),
            Some((limit, limit + 0x8000))
        );
        assert_eq!(kernel_stack_scan_range(0, 0, 0), None);
        assert_eq!(kernel_stack_scan_range(limit, limit, limit), None);

        assert_eq!(
            kernel_stack_chunk_window(limit - 8, limit, base),
            None
        );
        assert_eq!(
            kernel_stack_chunk_window(base - 4, limit, base),
            None
        );
        let window = kernel_stack_chunk_window(limit + 0x10, limit, base)
            .expect("in-range address");
        assert_eq!(window.0, limit);
        assert_eq!(window.1, 0x10);
        assert_eq!(window.2, DRIVER_STACK_CHUNK_SIZE);
        let tail = kernel_stack_chunk_window(base - 8, limit, base)
            .expect("last aligned qword before stack base");
        assert_eq!(tail.0, (base - 8) & !(DRIVER_STACK_CHUNK_SIZE as u64 - 1));
        assert_eq!(tail.1 + 8, tail.2);
    }
}
