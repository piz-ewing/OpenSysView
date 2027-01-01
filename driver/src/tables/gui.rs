use super::*;

pub(super) const MAX_GUI_HOOKS: usize = 4096;
pub(super) const MAX_GUI_HOOK_CHAIN: usize = 1024;
pub(super) const MAX_GUI_TIMERS: usize = 4096;
pub(super) const MAX_GUI_TIMER_CHAIN: usize = 4096;
pub(super) const MAX_GUI_RECORD_SIZE: usize = 0x100;
pub(super) const HOOK_ID_MIN: i32 = -1;
pub(super) const HOOK_ID_MAX: i32 = 14;
pub(super) const MAX_HOOK_MODULE_INDEX: i32 = 0x4000;
pub(super) const MAX_USER_HANDLE_TYPES: u8 = 25;
pub(super) const MAX_USER_HANDLE_INDEX: u32 = 0xFFFE;
pub(super) const MAX_USER_HANDLE_ENTRY_SIZE: usize = 0x40;
pub(super) const MAX_USER_HANDLE_DATA_SIZE: usize = 0x40;
pub(super) const MAX_USER_HANDLE_TYPE_INFO_SIZE: usize = 0x40;
pub(super) const USER_HANDLE_FLAG_INVALID: u8 = 0x01;
pub(super) const USER_HANDLE_FLAG_HIGH_BIT: u8 = 0x80;
pub(super) const USER_HANDLE_TYPE_THREAD_OWNED: u16 = 0x0001;
pub(super) const USER_HANDLE_TYPE_PROCESS_OWNED: u16 = 0x0002;
pub(super) const USER_HANDLE_TYPE_FREE: u8 = 0;
pub(super) const MAX_REGISTERED_FILTERS: usize = 1024;
pub(super) const MAX_FILTER_DEVICES: usize = 256;
pub(super) const MAX_NOTIFY_FILTER_ROWS: usize = 4096;

pub(super) struct GuiLayout {
    timer_list_offset: u64,
    event_hook_list_offset: u64,
    process_info_offset: u64,
    module_bases_offset: u64,
    global_hook_table_offset: u64,
    hook_chains_offset: u64,
    global_chains_offset: u64,
    hook_size: usize,
    hook_handle_offset: usize,
    hook_owner_offset: usize,
    hook_next_offset: usize,
    hook_id_offset: usize,
    hook_proc_offset: usize,
    hook_flags_offset: usize,
    hook_module_index_offset: usize,
    hook_target_thread_offset: usize,
    event_hook_size: usize,
    event_handle_offset: usize,
    event_owner_offset: usize,
    event_next_offset: usize,
    event_min_offset: usize,
    event_max_offset: usize,
    event_flags_offset: usize,
    event_thread_id_offset: usize,
    event_proc_offset: usize,
    event_module_index_offset: usize,
    timer_size: usize,
    timer_owner_offset: usize,
    timer_proc_offset: usize,
    timer_interval_offset: usize,
    timer_flags_offset: usize,
    timer_list_entry_offset: usize,
}

pub(super) fn required_struct_size(
    module_id: u32,
    slot_id: u32,
    min: u32,
    max: u32,
) -> Result<u32, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(module_id, slot_id)?;
    if slot.kind != offset_slot_kind::STRUCT_SIZE
        || slot.width != 0
        || slot.value < min
        || slot.value > max
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(slot.value)
}

pub(super) fn resolve_export_fn<T: Copy>(name: &'static str) -> Option<T> {
    crate::exports::resolve_fn(name)
}

pub(super) fn load_gui_layout() -> Result<GuiLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let module = offset_module::WIN32KFULL;
    let session = load_session_state_access()?;
    let session_size = session.session_size;
    let timer_list_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_TIMER_LIST_SLOT,
        16,
        session_size,
    )?;
    let event_hook_list_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_EVENT_HOOK_LIST_SLOT,
        8,
        session_size,
    )?;
    let process_info_size = required_struct_size(
        module,
        m::WIN32KFULL_PROCESS_INFO_SIZE_SLOT,
        0x200,
        0x4000,
    )? as u64;
    let module_bases_offset = required_slot_field(
        module,
        m::WIN32KFULL_PROCESS_INFO_MODULE_BASES_SLOT,
        8,
        process_info_size,
    )?;
    let thread_info_size = required_struct_size(
        module,
        m::WIN32KFULL_THREAD_INFO_SIZE_SLOT,
        0x400,
        0x4000,
    )? as u64;
    let process_info_offset = required_slot_field(
        module,
        m::WIN32KFULL_THREAD_INFO_PROCESS_INFO_SLOT,
        8,
        thread_info_size,
    )?;
    let global_hook_table_offset = required_slot_field(
        module,
        m::WIN32KFULL_THREAD_INFO_GLOBAL_HOOK_TABLE_SLOT,
        8,
        thread_info_size,
    )?;
    let hook_chains_offset = required_slot_field(
        module,
        m::WIN32KFULL_THREAD_INFO_HOOK_CHAINS_SLOT,
        8,
        thread_info_size,
    )?;
    let hook_id_count = (HOOK_ID_MAX - HOOK_ID_MIN + 1) as u64;
    if !range_fits(hook_chains_offset, hook_id_count * 8, thread_info_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let hook_table_size = required_struct_size(
        module,
        m::WIN32KFULL_HOOK_TABLE_SIZE_SLOT,
        0x80,
        0x1000,
    )? as u64;
    let global_chains_offset = required_slot_field(
        module,
        m::WIN32KFULL_HOOK_TABLE_GLOBAL_CHAINS_SLOT,
        8,
        hook_table_size,
    )?;
    if !range_fits(global_chains_offset, hook_id_count * 8, hook_table_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let hook_size = required_struct_size(
        module,
        m::WIN32KFULL_HOOK_SIZE_SLOT,
        0x50,
        MAX_GUI_RECORD_SIZE as u32,
    )? as u64;
    let hook_handle_offset =
        required_slot_field(module, m::WIN32KFULL_HOOK_HANDLE_SLOT, 8, hook_size)? as usize;
    let hook_owner_offset =
        required_slot_field(module, m::WIN32KFULL_HOOK_OWNER_THREAD_SLOT, 8, hook_size)? as usize;
    let hook_next_offset =
        required_slot_field(module, m::WIN32KFULL_HOOK_NEXT_SLOT, 8, hook_size)? as usize;
    let hook_id_offset =
        required_slot_field(module, m::WIN32KFULL_HOOK_ID_SLOT, 4, hook_size)? as usize;
    let hook_proc_offset =
        required_slot_field(module, m::WIN32KFULL_HOOK_PROC_OFFSET_SLOT, 8, hook_size)? as usize;
    let hook_flags_offset =
        required_slot_field(module, m::WIN32KFULL_HOOK_FLAGS_SLOT, 4, hook_size)? as usize;
    let hook_module_index_offset = required_slot_field(
        module,
        m::WIN32KFULL_HOOK_MODULE_INDEX_SLOT,
        4,
        hook_size,
    )? as usize;
    let hook_target_thread_offset = required_slot_field(
        module,
        m::WIN32KFULL_HOOK_TARGET_THREAD_SLOT,
        8,
        hook_size,
    )? as usize;
    let event_hook_size = required_struct_size(
        module,
        m::WIN32KFULL_EVENT_HOOK_SIZE_SLOT,
        0x40,
        MAX_GUI_RECORD_SIZE as u32,
    )? as u64;
    let event_handle_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_HANDLE_SLOT,
        8,
        event_hook_size,
    )? as usize;
    let event_owner_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_OWNER_THREAD_SLOT,
        8,
        event_hook_size,
    )? as usize;
    let event_next_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_NEXT_SLOT,
        8,
        event_hook_size,
    )? as usize;
    let event_min_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_EVENT_MIN_SLOT,
        4,
        event_hook_size,
    )? as usize;
    let event_max_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_EVENT_MAX_SLOT,
        4,
        event_hook_size,
    )? as usize;
    let event_flags_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_FLAGS_SLOT,
        4,
        event_hook_size,
    )? as usize;
    let event_thread_id_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_THREAD_ID_SLOT,
        4,
        event_hook_size,
    )? as usize;
    let event_proc_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_PROC_OFFSET_SLOT,
        8,
        event_hook_size,
    )? as usize;
    let event_module_index_offset = required_slot_field(
        module,
        m::WIN32KFULL_EVENT_HOOK_MODULE_INDEX_SLOT,
        4,
        event_hook_size,
    )? as usize;
    let timer_size = required_struct_size(
        module,
        m::WIN32KFULL_TIMER_SIZE_SLOT,
        0x70,
        MAX_GUI_RECORD_SIZE as u32,
    )? as u64;
    let timer_owner_offset =
        required_slot_field(module, m::WIN32KFULL_TIMER_OWNER_THREAD_SLOT, 8, timer_size)?
            as usize;
    let timer_proc_offset =
        required_slot_field(module, m::WIN32KFULL_TIMER_PROC_SLOT, 8, timer_size)? as usize;
    let timer_interval_offset =
        required_slot_field(module, m::WIN32KFULL_TIMER_INTERVAL_SLOT, 4, timer_size)? as usize;
    let timer_flags_offset =
        required_slot_field(module, m::WIN32KFULL_TIMER_FLAGS_SLOT, 4, timer_size)? as usize;
    let timer_list_entry_offset = required_slot_field(
        module,
        m::WIN32KFULL_TIMER_LIST_ENTRY_SLOT,
        16,
        timer_size,
    )? as usize;
    Ok(GuiLayout {
        timer_list_offset,
        event_hook_list_offset,
        process_info_offset,
        module_bases_offset,
        global_hook_table_offset,
        hook_chains_offset,
        global_chains_offset,
        hook_size: hook_size as usize,
        hook_handle_offset,
        hook_owner_offset,
        hook_next_offset,
        hook_id_offset,
        hook_proc_offset,
        hook_flags_offset,
        hook_module_index_offset,
        hook_target_thread_offset,
        event_hook_size: event_hook_size as usize,
        event_handle_offset,
        event_owner_offset,
        event_next_offset,
        event_min_offset,
        event_max_offset,
        event_flags_offset,
        event_thread_id_offset,
        event_proc_offset,
        event_module_index_offset,
        timer_size: timer_size as usize,
        timer_owner_offset,
        timer_proc_offset,
        timer_interval_offset,
        timer_flags_offset,
        timer_list_entry_offset,
    })
}

pub(super) fn gui_page_context() -> Result<(GuiLayout, u64), NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::offset_context::session_context_allowed(offset_module::WIN32KFULL) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let win32kfull_base = snapshot
        .find_base_by_stem("win32kfull")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_gui_layout()?;
    let session_state = resolve_user_session_state(win32kfull_base, &snapshot)?;
    Ok((layout, session_state))
}

pub(super) fn resolve_user_module_address(
    base_pti: u64,
    module_index: i32,
    proc_offset: u64,
    layout: &GuiLayout,
) -> Option<u64> {
    if module_index == -1 {
        return (proc_offset != 0 && proc_offset < KERNEL_POINTER_MIN).then_some(proc_offset);
    }
    if !(0..=MAX_HOOK_MODULE_INDEX).contains(&module_index) || base_pti < KERNEL_POINTER_MIN {
        return None;
    }
    let process_info = base_pti
        .checked_add(layout.process_info_offset)
        .and_then(read_kernel_u64_checked)?;
    if process_info < KERNEL_POINTER_MIN {
        return None;
    }
    let slot = process_info
        .checked_add(layout.module_bases_offset)?
        .checked_add((module_index as u64).checked_mul(8)?)?;
    let module_base = read_kernel_u64_checked(slot)?;
    if module_base == 0 || module_base >= KERNEL_POINTER_MIN {
        return None;
    }
    module_base.checked_add(proc_offset)
}

pub(super) fn current_pti() -> Option<u64> {
    let get_thread_win32: unsafe extern "system" fn() -> PVOID =
        resolve_export_fn("PsGetCurrentThreadWin32Thread")?;
    let win32_thread = unsafe { get_thread_win32() };
    if win32_thread.is_null() {
        return None;
    }
    let win32_address = win32_thread as usize as u64;
    if win32_address < KERNEL_POINTER_MIN {
        return None;
    }
    read_kernel_u64_checked(win32_address).filter(|pti| *pti >= KERNEL_POINTER_MIN)
}

pub(super) fn read_gui_record(address: u64, size: usize) -> Option<[u8; MAX_GUI_RECORD_SIZE]> {
    if address < KERNEL_POINTER_MIN || size == 0 || size > MAX_GUI_RECORD_SIZE {
        return None;
    }
    let mut record = [0u8; MAX_GUI_RECORD_SIZE];
    if !read_kernel(address, &mut record[..size]) {
        return None;
    }
    Some(record)
}

pub(super) struct HookRecord {
    handle: u64,
    owner: u64,
    next: u64,
    hook_id: i32,
    proc_offset: u64,
    flags: u32,
    module_index: i32,
    target_thread: u64,
}

pub(super) fn read_hook_record(address: u64, layout: &GuiLayout) -> Option<HookRecord> {
    let record = read_gui_record(address, layout.hook_size)?;
    let bytes = &record[..layout.hook_size];
    Some(HookRecord {
        handle: le_u64_at(bytes, layout.hook_handle_offset)?,
        owner: le_u64_at(bytes, layout.hook_owner_offset)?,
        next: le_u64_at(bytes, layout.hook_next_offset)?,
        hook_id: le_u32_at(bytes, layout.hook_id_offset)? as i32,
        proc_offset: le_u64_at(bytes, layout.hook_proc_offset)?,
        flags: le_u32_at(bytes, layout.hook_flags_offset)?,
        module_index: le_u32_at(bytes, layout.hook_module_index_offset)? as i32,
        target_thread: le_u64_at(bytes, layout.hook_target_thread_offset)?,
    })
}

pub(super) fn hook_type_name(hook_id: i32) -> &'static str {
    match hook_id {
        -1 => "WH_MSGFILTER",
        0 => "WH_JOURNALRECORD",
        1 => "WH_JOURNALPLAYBACK",
        2 => "WH_KEYBOARD",
        3 => "WH_GETMESSAGE",
        4 => "WH_CALLWNDPROC",
        5 => "WH_CBT",
        6 => "WH_SYSMSGFILTER",
        7 => "WH_MOUSE",
        8 => "WH_HARDWARE",
        9 => "WH_DEBUG",
        10 => "WH_SHELL",
        11 => "WH_FOREGROUNDIDLE",
        12 => "WH_CALLWNDPROCRET",
        13 => "WH_KEYBOARD_LL",
        14 => "WH_MOUSE_LL",
        _ => "WH_UNKNOWN",
    }
}

pub(super) struct RawMessageHook {
    handle: u64,
    hook_id: i32,
    flags: u32,
    func: u64,
    owner_pti: u64,
    pid: u32,
    tid: u32,
}

pub(super) fn collect_message_hooks(
    layout: &GuiLayout,
    _session_state: u64,
) -> Result<Vec<RawMessageHook>, NTSTATUS> {
    let mut rows: Vec<RawMessageHook> = Vec::new();
    if let Some(pti) = current_pti() {
        if let Some(table) = pti
            .checked_add(layout.global_hook_table_offset)
            .and_then(read_kernel_u64_checked)
        {
            if table >= KERNEL_POINTER_MIN {
                for chain_id in HOOK_ID_MIN..=HOOK_ID_MAX {
                    let chain_index = (chain_id - HOOK_ID_MIN) as u64;
                    let Some(head_address) = table
                        .checked_add(layout.global_chains_offset)
                        .and_then(|base| base.checked_add(chain_index * 8))
                    else {
                        continue;
                    };
                    let Some(mut node) = read_kernel_u64_checked(head_address) else {
                        continue;
                    };
                    let mut steps = 0usize;
                    while node >= KERNEL_POINTER_MIN
                        && steps < MAX_GUI_HOOK_CHAIN
                        && rows.len() < MAX_GUI_HOOKS
                    {
                        steps += 1;
                        let Some(hook) = read_hook_record(node, layout) else {
                            break;
                        };
                        if hook.flags & 0x80 == 0 {
                            let hook_id = if (HOOK_ID_MIN..=HOOK_ID_MAX).contains(&hook.hook_id) {
                                hook.hook_id
                            } else {
                                chain_id
                            };
                            let func = resolve_user_module_address(
                                hook.owner,
                                hook.module_index,
                                hook.proc_offset,
                                layout,
                            )
                            .unwrap_or(0);
                            rows.try_reserve(1)
                                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                            rows.push(RawMessageHook {
                                handle: hook.handle,
                                hook_id,
                                flags: hook.flags,
                                func,
                                owner_pti: hook.owner,
                                pid: 0,
                                tid: 0,
                            });
                        }
                        if hook.next == 0 || hook.next == node || hook.next < KERNEL_POINTER_MIN {
                            break;
                        }
                        node = hook.next;
                    }
                    if rows.len() >= MAX_GUI_HOOKS {
                        break;
                    }
                }
            }
        }
    }
    let current_session = crate::offset_context::current_session_id();
    let get_thread_win32: Option<unsafe extern "system" fn(PETHREAD) -> PVOID> =
        resolve_export_fn("PsGetThreadWin32Thread");
    let io_thread_to_process: Option<unsafe extern "system" fn(PETHREAD) -> PEPROCESS> =
        resolve_export_fn("IoThreadToProcess");
    let get_process_session: Option<unsafe extern "system" fn(PEPROCESS) -> u32> =
        resolve_export_fn("PsGetProcessSessionId");
    if let (Some(get_thread_win32), Some(io_thread_to_process), Some(get_process_session)) =
        (get_thread_win32, io_thread_to_process, get_process_session)
    {
        let info = query_system_process_information()?;
        let bytes = info.as_slice();
        let mut offset = 0usize;
        let mut guard = 0usize;
        'processes: while offset.saturating_add(SYSTEM_PROCESS_HEADER_SIZE) <= bytes.len()
            && guard < MAX_SYSTEM_PROCESS_ENTRIES
            && rows.len() < MAX_GUI_HOOKS
        {
            guard += 1;
            let Some(next_offset) = le_u32_at(bytes, offset) else {
                break;
            };
            let Some(thread_count) = le_u32_at(bytes, offset + 4) else {
                break;
            };
            let entry_end = if next_offset == 0 {
                bytes.len()
            } else {
                offset
                    .checked_add(next_offset as usize)
                    .map(|end| end.min(bytes.len()))
                    .unwrap_or(bytes.len())
            };
            if entry_end <= offset {
                break;
            }
            let Some(threads_start) = offset.checked_add(SYSTEM_PROCESS_HEADER_SIZE) else {
                break;
            };
            if threads_start <= entry_end {
                let available =
                    entry_end.saturating_sub(threads_start) / SYSTEM_THREAD_ENTRY_SIZE;
                let count = (thread_count as usize).min(available);
                for index in 0..count {
                    if rows.len() >= MAX_GUI_HOOKS {
                        break 'processes;
                    }
                    let Some(base) = threads_start.checked_add(index * SYSTEM_THREAD_ENTRY_SIZE)
                    else {
                        break;
                    };
                    let Some(unique_process) = le_u64_at(bytes, base + 0x28) else {
                        continue;
                    };
                    let Some(unique_thread) = le_u64_at(bytes, base + 0x30) else {
                        continue;
                    };
                    let pid = unique_process as u32;
                    let tid = unique_thread as u32;
                    if pid == 0 || tid == 0 {
                        continue;
                    }
                    let mut thread: PETHREAD = null_mut();
                    let status =
                        unsafe { PsLookupThreadByThreadId(tid as usize as HANDLE, &mut thread) };
                    if status < 0 || thread.is_null() {
                        continue;
                    }
                    let process = unsafe { io_thread_to_process(thread) };
                    let accepted = !process.is_null()
                        && unsafe { get_process_session(process) } == current_session;
                    let mut pti_value = None;
                    if accepted {
                        let win32_thread = unsafe { get_thread_win32(thread) };
                        if !win32_thread.is_null() {
                            let win32_address = win32_thread as usize as u64;
                            if win32_address >= KERNEL_POINTER_MIN {
                                pti_value = read_kernel_u64_checked(win32_address)
                                    .filter(|pti| *pti >= KERNEL_POINTER_MIN);
                            }
                        }
                    }
                    unsafe {
                        ObfDereferenceObject(thread.cast());
                    }
                    let Some(pti) = pti_value else {
                        continue;
                    };
                    for chain_id in HOOK_ID_MIN..=HOOK_ID_MAX {
                        if rows.len() >= MAX_GUI_HOOKS {
                            break 'processes;
                        }
                        let chain_index = (chain_id - HOOK_ID_MIN) as u64;
                        let Some(head_address) = pti
                            .checked_add(layout.hook_chains_offset)
                            .and_then(|base| base.checked_add(chain_index * 8))
                        else {
                            continue;
                        };
                        let Some(mut node) = read_kernel_u64_checked(head_address) else {
                            continue;
                        };
                        let mut steps = 0usize;
                        while node >= KERNEL_POINTER_MIN
                            && steps < MAX_GUI_HOOK_CHAIN
                            && rows.len() < MAX_GUI_HOOKS
                        {
                            steps += 1;
                            let Some(hook) = read_hook_record(node, layout) else {
                                break;
                            };
                            if hook.flags & 0x80 == 0 {
                                let hook_id =
                                    if (HOOK_ID_MIN..=HOOK_ID_MAX).contains(&hook.hook_id) {
                                        hook.hook_id
                                    } else {
                                        chain_id
                                    };
                                let func = resolve_user_module_address(
                                    pti,
                                    hook.module_index,
                                    hook.proc_offset,
                                    layout,
                                )
                                .unwrap_or(0);
                                rows.try_reserve(1)
                                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                                rows.push(RawMessageHook {
                                    handle: hook.handle,
                                    hook_id,
                                    flags: hook.flags,
                                    func,
                                    owner_pti: 0,
                                    pid,
                                    tid,
                                });
                            }
                            if hook.next == 0
                                || hook.next == node
                                || hook.next < KERNEL_POINTER_MIN
                            {
                                break;
                            }
                            node = hook.next;
                        }
                    }
                }
            }
            if next_offset == 0 {
                break;
            }
            let Some(next) = offset.checked_add(next_offset as usize) else {
                break;
            };
            if next <= offset || next >= bytes.len() {
                break;
            }
            offset = next;
        }
    }
    Ok(rows)
}

pub(super) struct RawEventHook {
    handle: u64,
    event_min: u32,
    event_max: u32,
    flags: u32,
    func: u64,
    owner_pti: u64,
    thread_id: u32,
}

pub(super) fn collect_event_hooks(
    layout: &GuiLayout,
    session_state: u64,
) -> Result<Vec<RawEventHook>, NTSTATUS> {
    let list_address = session_state
        .checked_add(layout.event_hook_list_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let mut node = read_kernel_u64_checked(list_address).unwrap_or(0);
    let mut rows: Vec<RawEventHook> = Vec::new();
    let mut steps = 0usize;
    while node >= KERNEL_POINTER_MIN && steps < MAX_GUI_HOOKS && rows.len() < MAX_GUI_HOOKS {
        steps += 1;
        let Some(record) = read_gui_record(node, layout.event_hook_size) else {
            break;
        };
        let bytes = &record[..layout.event_hook_size];
        let handle = le_u64_at(bytes, layout.event_handle_offset).unwrap_or(0);
        let owner = le_u64_at(bytes, layout.event_owner_offset).unwrap_or(0);
        let next = le_u64_at(bytes, layout.event_next_offset).unwrap_or(0);
        let event_min = le_u32_at(bytes, layout.event_min_offset).unwrap_or(0);
        let event_max = le_u32_at(bytes, layout.event_max_offset).unwrap_or(0);
        let flags = le_u32_at(bytes, layout.event_flags_offset).unwrap_or(0);
        let thread_id = le_u32_at(bytes, layout.event_thread_id_offset).unwrap_or(0);
        let proc_offset = le_u64_at(bytes, layout.event_proc_offset).unwrap_or(0);
        let module_index =
            le_u32_at(bytes, layout.event_module_index_offset).unwrap_or(u32::MAX) as i32;
        if flags & 1 == 0 {
            let func =
                resolve_user_module_address(owner, module_index, proc_offset, layout).unwrap_or(0);
            rows.try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            rows.push(RawEventHook {
                handle,
                event_min,
                event_max,
                flags,
                func,
                owner_pti: owner,
                thread_id,
            });
        }
        if next == 0 || next == node || next < KERNEL_POINTER_MIN {
            break;
        }
        node = next;
    }
    Ok(rows)
}

pub(super) struct RawWindowTimer {
    object: u64,
    interval: u32,
    flags: u32,
    func: u64,
    owner_pti: u64,
}

pub(super) fn collect_window_timers(
    layout: &GuiLayout,
    session_state: u64,
) -> Result<Vec<RawWindowTimer>, NTSTATUS> {
    let head_address = session_state
        .checked_add(layout.timer_list_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let mut entry = read_kernel_u64_checked(head_address).unwrap_or(0);
    let mut rows: Vec<RawWindowTimer> = Vec::new();
    let mut steps = 0usize;
    while entry != 0
        && entry != head_address
        && entry >= KERNEL_POINTER_MIN
        && steps < MAX_GUI_TIMER_CHAIN
        && rows.len() < MAX_GUI_TIMERS
    {
        steps += 1;
        let Some(object) = entry.checked_sub(layout.timer_list_entry_offset as u64) else {
            break;
        };
        let Some(record) = read_gui_record(object, layout.timer_size) else {
            break;
        };
        let bytes = &record[..layout.timer_size];
        let owner = le_u64_at(bytes, layout.timer_owner_offset).unwrap_or(0);
        let proc = le_u64_at(bytes, layout.timer_proc_offset).unwrap_or(0);
        let interval = le_u32_at(bytes, layout.timer_interval_offset).unwrap_or(0);
        let flags = le_u32_at(bytes, layout.timer_flags_offset).unwrap_or(0);
        let next = le_u64_at(bytes, layout.timer_list_entry_offset).unwrap_or(0);
        rows.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rows.push(RawWindowTimer {
            object,
            interval,
            flags,
            func: proc,
            owner_pti: owner,
        });
        if next == 0 || next == entry || next == head_address || next < KERNEL_POINTER_MIN {
            break;
        }
        entry = next;
    }
    Ok(rows)
}

pub(super) struct GuiMessageHookRow {
    handle: u64,
    kind: &'static str,
    flags: u32,
    func: u64,
    pid: u32,
    tid: u32,
    process: String,
}

pub(super) fn collect_gui_message_hook_snapshot() -> Result<Vec<GuiMessageHookRow>, NTSTATUS> {
    let (layout, session_state) = gui_page_context()?;
    let rows = collect_message_hooks(&layout, session_state)?;
    let mut targets: Vec<u64> = Vec::new();
    for row in &rows {
        if row.pid == 0
            && row.owner_pti >= KERNEL_POINTER_MIN
            && !targets.contains(&row.owner_pti)
            && targets.len() < MAX_HOTKEY_OWNERS
        {
            targets
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            targets.push(row.owner_pti);
        }
    }
    let owners = map_ptis_to_threads(&targets)?;
    let mut identities: Vec<(u32, String, String)> = Vec::new();
    let mut final_rows: Vec<GuiMessageHookRow> = Vec::new();
    final_rows
        .try_reserve(rows.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for row in &rows {
        let mut pid = row.pid;
        let mut tid = row.tid;
        if pid == 0 && row.owner_pti >= KERNEL_POINTER_MIN {
            if let Some(owner) = owners.iter().find(|owner| owner.pti == row.owner_pti) {
                pid = owner.pid;
                tid = 0;
            }
        }
        let process = if pid != 0 {
            cached_process_identity(pid, &mut identities)?.0
        } else {
            String::new()
        };
        final_rows.push(GuiMessageHookRow {
            handle: row.handle,
            kind: hook_type_name(row.hook_id),
            flags: row.flags,
            func: row.func,
            pid,
            tid,
            process,
        });
    }
    final_rows.sort_unstable_by(|left, right| {
        (left.pid, left.tid, left.kind, left.handle).cmp(&(
            right.pid,
            right.tid,
            right.kind,
            right.handle,
        ))
    });
    Ok(final_rows)
}

pub(super) fn render_gui_message_hooks_page(
    rows: &[GuiMessageHookRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::GUI_MESSAGE_HOOKS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(8);
        if row.handle != 0 {
            out.push_cell_fmt(format_args!("0x{:X}", row.handle));
        } else {
            out.push_table_cell("-");
        }
        out.push_table_cell(row.kind);
        out.push_cell_fmt(format_args!("0x{:X}", row.flags));
        if row.func != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.func));
        } else {
            out.push_table_cell("-");
        }
        out.push_table_cell("-");
        if row.pid != 0 {
            out.push_cell_fmt(format_args!("{}", row.pid));
        } else {
            out.push_table_cell("-");
        }
        out.push_cell_fmt(format_args!("{}", row.tid));
        let process = truncate_utf16_units(&row.process, 64);
        out.push_table_cell(if process.is_empty() { "-" } else { &process });
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::GUI_MESSAGE_HOOKS,
        total,
        if cursor.saturating_add(written) < total {
            cursor.saturating_add(written)
        } else {
            0
        },
        written,
    );
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}

pub(super) fn build_gui_message_hooks_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    GUI_MESSAGE_HOOK_SNAPSHOT.with_snapshot(
        (table_id::GUI_MESSAGE_HOOKS, 0),
        cursor == 0,
        collect_gui_message_hook_snapshot,
        |rows| render_gui_message_hooks_page(rows, cursor, limit),
    )
}

pub(super) struct GuiEventHookRow {
    handle: u64,
    event_min: u32,
    event_max: u32,
    flags: u32,
    func: u64,
    pid: u32,
    thread_id: u32,
    process: String,
}

pub(super) fn collect_gui_event_hook_snapshot() -> Result<Vec<GuiEventHookRow>, NTSTATUS> {
    let (layout, session_state) = gui_page_context()?;
    let rows = collect_event_hooks(&layout, session_state)?;
    let mut targets: Vec<u64> = Vec::new();
    for row in &rows {
        if row.owner_pti >= KERNEL_POINTER_MIN && !targets.contains(&row.owner_pti) {
            targets
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            targets.push(row.owner_pti);
        }
    }
    let owners = map_ptis_to_threads(&targets)?;
    let mut identities: Vec<(u32, String, String)> = Vec::new();
    let mut final_rows: Vec<GuiEventHookRow> = Vec::new();
    final_rows
        .try_reserve(rows.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for row in &rows {
        let owner = owners.iter().find(|owner| owner.pti == row.owner_pti);
        let pid = owner.map(|owner| owner.pid).unwrap_or(0);
        let process = if pid != 0 {
            cached_process_identity(pid, &mut identities)?.0
        } else {
            String::new()
        };
        final_rows.push(GuiEventHookRow {
            handle: row.handle,
            event_min: row.event_min,
            event_max: row.event_max,
            flags: row.flags,
            func: row.func,
            pid,
            thread_id: row.thread_id,
            process,
        });
    }
    final_rows.sort_unstable_by(|left, right| {
        (
            left.pid,
            left.thread_id,
            left.event_min,
            left.event_max,
            left.handle,
        )
            .cmp(&(
                right.pid,
                right.thread_id,
                right.event_min,
                right.event_max,
                right.handle,
            ))
    });
    Ok(final_rows)
}

pub(super) fn render_gui_event_hooks_page(
    rows: &[GuiEventHookRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::GUI_EVENT_HOOKS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(9);
        if row.handle != 0 {
            out.push_cell_fmt(format_args!("0x{:X}", row.handle));
        } else {
            out.push_table_cell("-");
        }
        out.push_cell_fmt(format_args!("0x{:X}", row.event_min));
        out.push_cell_fmt(format_args!("0x{:X}", row.event_max));
        out.push_cell_fmt(format_args!("0x{:X}", row.flags));
        if row.func != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.func));
        } else {
            out.push_table_cell("-");
        }
        out.push_table_cell("-");
        if row.pid != 0 {
            out.push_cell_fmt(format_args!("{}", row.pid));
        } else {
            out.push_table_cell("-");
        }
        out.push_cell_fmt(format_args!("{}", row.thread_id));
        let process = truncate_utf16_units(&row.process, 64);
        out.push_table_cell(if process.is_empty() { "-" } else { &process });
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::GUI_EVENT_HOOKS,
        total,
        if cursor.saturating_add(written) < total {
            cursor.saturating_add(written)
        } else {
            0
        },
        written,
    );
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}

pub(super) fn build_gui_event_hooks_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    GUI_EVENT_HOOK_SNAPSHOT.with_snapshot(
        (table_id::GUI_EVENT_HOOKS, 0),
        cursor == 0,
        collect_gui_event_hook_snapshot,
        |rows| render_gui_event_hooks_page(rows, cursor, limit),
    )
}

pub(super) struct GuiWindowTimerRow {
    object: u64,
    interval: u32,
    flags: u32,
    func: u64,
    pid: u32,
    tid: u32,
    path: String,
}

pub(super) fn collect_gui_window_timer_snapshot() -> Result<Vec<GuiWindowTimerRow>, NTSTATUS> {
    let (layout, session_state) = gui_page_context()?;
    let rows = collect_window_timers(&layout, session_state)?;
    let mut targets: Vec<u64> = Vec::new();
    for row in &rows {
        if row.owner_pti >= KERNEL_POINTER_MIN && !targets.contains(&row.owner_pti) {
            targets
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            targets.push(row.owner_pti);
        }
    }
    let owners = map_ptis_to_threads(&targets)?;
    let mut identities: Vec<(u32, String, String)> = Vec::new();
    let mut final_rows: Vec<GuiWindowTimerRow> = Vec::new();
    final_rows
        .try_reserve(rows.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for row in &rows {
        let owner = owners.iter().find(|owner| owner.pti == row.owner_pti);
        let pid = owner.map(|owner| owner.pid).unwrap_or(0);
        let tid = owner.map(|owner| owner.tid).unwrap_or(0);
        let path = if pid != 0 {
            cached_process_identity(pid, &mut identities)?.1
        } else {
            String::new()
        };
        final_rows.push(GuiWindowTimerRow {
            object: row.object,
            interval: row.interval,
            flags: row.flags,
            func: row.func,
            pid,
            tid,
            path,
        });
    }
    final_rows.sort_unstable_by(|left, right| {
        (left.pid, left.tid, left.interval, left.object).cmp(&(
            right.pid,
            right.tid,
            right.interval,
            right.object,
        ))
    });
    Ok(final_rows)
}

pub(super) fn render_gui_window_timers_page(
    rows: &[GuiWindowTimerRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::GUI_WINDOW_TIMERS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(8);
        out.push_cell_fmt(format_args!("0x{:016X}", row.object));
        out.push_cell_fmt(format_args!("{}", row.interval));
        out.push_cell_fmt(format_args!("0x{:X}", row.flags));
        if row.func != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.func));
        } else {
            out.push_table_cell("-");
        }
        out.push_table_cell("-");
        if row.pid != 0 {
            out.push_cell_fmt(format_args!("{}", row.pid));
        } else {
            out.push_table_cell("-");
        }
        if row.tid != 0 {
            out.push_cell_fmt(format_args!("{}", row.tid));
        } else {
            out.push_table_cell("-");
        }
        let path = truncate_utf16_units(&row.path, 220);
        out.push_table_cell(if path.is_empty() { "-" } else { &path });
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::GUI_WINDOW_TIMERS,
        total,
        if cursor.saturating_add(written) < total {
            cursor.saturating_add(written)
        } else {
            0
        },
        written,
    );
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}

pub(super) fn build_gui_window_timers_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    GUI_WINDOW_TIMER_SNAPSHOT.with_snapshot(
        (table_id::GUI_WINDOW_TIMERS, 0),
        cursor == 0,
        collect_gui_window_timer_snapshot,
        |rows| render_gui_window_timers_page(rows, cursor, limit),
    )
}

pub(super) struct GuiHandleLayout {
    max_index_offset: u64,
    active_count_offset: u64,
    data_array_offset: u64,
    entry_array_offset: u64,
    entry_stride_offset: u64,
    entry_size: usize,
    entry_owner_offset: usize,
    entry_type_offset: usize,
    entry_flags_offset: usize,
    entry_uniqueness_offset: usize,
    data_size: usize,
    data_object_offset: usize,
    gahti_rva: u32,
    type_info_size: usize,
    type_name_offset: usize,
    type_flags_offset: usize,
}

#[derive(Clone, Copy)]
pub(super) struct HandleTypeInfo {
    name: [u8; 4],
    flags: u16,
}

pub(super) fn load_gui_handle_layout() -> Result<GuiHandleLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let module = offset_module::WIN32KFULL;
    let session = load_session_state_access()?;
    let session_size = session.session_size;
    let max_index_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_HANDLE_MAX_INDEX_SLOT,
        4,
        session_size,
    )?;
    let active_count_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_HANDLE_ACTIVE_COUNT_SLOT,
        4,
        session_size,
    )?;
    let data_array_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_HANDLE_DATA_ARRAY_SLOT,
        8,
        session_size,
    )?;
    let entry_array_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_HANDLE_ENTRY_ARRAY_SLOT,
        8,
        session_size,
    )?;
    let entry_stride_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_HANDLE_ENTRY_STRIDE_SLOT,
        4,
        session_size,
    )?;
    let entry_size = required_struct_size(
        module,
        m::WIN32KFULL_USER_HANDLE_ENTRY_SIZE_SLOT,
        0x10,
        MAX_USER_HANDLE_ENTRY_SIZE as u32,
    )? as usize;
    let entry_owner_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_HANDLE_ENTRY_OWNER_ID_SLOT,
        8,
        entry_size as u64,
    )? as usize;
    let entry_type_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_HANDLE_ENTRY_TYPE_SLOT,
        1,
        entry_size as u64,
    )? as usize;
    let entry_flags_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_HANDLE_ENTRY_FLAGS_SLOT,
        1,
        entry_size as u64,
    )? as usize;
    let entry_uniqueness_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_HANDLE_ENTRY_UNIQUENESS_SLOT,
        2,
        entry_size as u64,
    )? as usize;
    let data_size = required_struct_size(
        module,
        m::WIN32KFULL_USER_HANDLE_DATA_SIZE_SLOT,
        0x28,
        MAX_USER_HANDLE_DATA_SIZE as u32,
    )? as usize;
    let data_object_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_HANDLE_DATA_OBJECT_SLOT,
        8,
        data_size as u64,
    )? as usize;
    let gahti = crate::offsets::lookup_slot(offset_module::WIN32KBASE, m::WIN32KBASE_GAHTI_SLOT)?;
    if gahti.kind != offset_slot_kind::DATA_RVA
        || gahti.width != 8
        || gahti.struct_size != 0
        || gahti.value == 0
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let type_info_size = required_struct_size(
        offset_module::WIN32KBASE,
        m::WIN32KBASE_HANDLE_TYPE_INFO_SIZE_SLOT,
        0x18,
        MAX_USER_HANDLE_TYPE_INFO_SIZE as u32,
    )? as usize;
    let type_name_offset = required_slot_field(
        offset_module::WIN32KBASE,
        m::WIN32KBASE_HANDLE_TYPE_INFO_NAME_SLOT,
        4,
        type_info_size as u64,
    )? as usize;
    let type_flags_offset = required_slot_field(
        offset_module::WIN32KBASE,
        m::WIN32KBASE_HANDLE_TYPE_INFO_FLAGS_SLOT,
        2,
        type_info_size as u64,
    )? as usize;
    Ok(GuiHandleLayout {
        max_index_offset,
        active_count_offset,
        data_array_offset,
        entry_array_offset,
        entry_stride_offset,
        entry_size,
        entry_owner_offset,
        entry_type_offset,
        entry_flags_offset,
        entry_uniqueness_offset,
        data_size,
        data_object_offset,
        gahti_rva: gahti.value,
        type_info_size,
        type_name_offset,
        type_flags_offset,
    })
}

pub(super) fn read_handle_type_info(
    gahti_base: u64,
    layout: &GuiHandleLayout,
) -> Result<[HandleTypeInfo; MAX_USER_HANDLE_TYPES as usize], NTSTATUS> {
    let mut types = [HandleTypeInfo {
        name: [0u8; 4],
        flags: 0,
    }; MAX_USER_HANDLE_TYPES as usize];
    for (index, slot) in types.iter_mut().enumerate() {
        let offset = (index as u64)
            .checked_mul(layout.type_info_size as u64)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        let address = gahti_base
            .checked_add(offset)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        let mut record = [0u8; MAX_USER_HANDLE_TYPE_INFO_SIZE];
        if !read_kernel(address, &mut record[..layout.type_info_size]) {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let mut name = [0u8; 4];
        name.copy_from_slice(
            &record[layout.type_name_offset..layout.type_name_offset.saturating_add(4)],
        );
        let flags = le_u16_at(&record[..layout.type_info_size], layout.type_flags_offset)
            .unwrap_or(0);
        *slot = HandleTypeInfo { name, flags };
    }
    Ok(types)
}

pub(super) fn handle_type_name(type_index: u8, info: &HandleTypeInfo) -> Result<String, NTSTATUS> {
    let mut len = info.name.len();
    while len > 0 && (info.name[len - 1] == 0 || info.name[len - 1] == b' ') {
        len -= 1;
    }
    if len == 0 {
        return format_to_string(format_args!("Type{}", type_index));
    }
    let mut name = String::new();
    name.try_reserve(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for byte in &info.name[..len] {
        name.push(if byte.is_ascii_graphic() || *byte == b' ' {
            char::from(*byte)
        } else {
            '?'
        });
    }
    Ok(name)
}

pub(super) struct RawGuiHandle {
    handle: u32,
    type_index: u8,
    flags: u8,
    object: u64,
    owner_id: u32,
    type_flags: u16,
}

pub(super) fn collect_gui_handles(
    layout: &GuiHandleLayout,
    session_state: u64,
    types: &[HandleTypeInfo; MAX_USER_HANDLE_TYPES as usize],
) -> Result<Vec<RawGuiHandle>, NTSTATUS> {
    let active_address = session_state
        .checked_add(layout.active_count_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let active_count = read_kernel_u32_checked(active_address).ok_or(STATUS_UNSUCCESSFUL)?;
    if active_count == 0 {
        return Ok(Vec::new());
    }
    let max_index_address = session_state
        .checked_add(layout.max_index_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let max_index = read_kernel_u32_checked(max_index_address)
        .ok_or(STATUS_UNSUCCESSFUL)?
        .min(MAX_USER_HANDLE_INDEX);
    let entry_array_address = session_state
        .checked_add(layout.entry_array_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let data_array_address = session_state
        .checked_add(layout.data_array_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let entry_array = read_kernel_u64_checked(entry_array_address).ok_or(STATUS_UNSUCCESSFUL)?;
    let data_array = read_kernel_u64_checked(data_array_address).ok_or(STATUS_UNSUCCESSFUL)?;
    if entry_array < KERNEL_POINTER_MIN || data_array < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let entry_stride_address = session_state
        .checked_add(layout.entry_stride_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let entry_stride = read_kernel_u32_checked(entry_stride_address).ok_or(STATUS_UNSUCCESSFUL)?;
    if entry_stride as usize > MAX_USER_HANDLE_ENTRY_SIZE
        || (entry_stride as usize) < layout.entry_size
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let mut rows: Vec<RawGuiHandle> = Vec::new();
    for index in 0..=max_index {
        let entry_offset = (index as u64)
            .checked_mul(entry_stride as u64)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        let entry_address = entry_array
            .checked_add(entry_offset)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        let mut entry = [0u8; MAX_USER_HANDLE_ENTRY_SIZE];
        if !read_kernel(entry_address, &mut entry[..layout.entry_size]) {
            break;
        }
        let type_index = entry[layout.entry_type_offset];
        if type_index == USER_HANDLE_TYPE_FREE || type_index >= MAX_USER_HANDLE_TYPES {
            continue;
        }
        let flags = entry[layout.entry_flags_offset];
        if flags & USER_HANDLE_FLAG_INVALID != 0 {
            continue;
        }
        let uniqueness = le_u16_at(&entry[..layout.entry_size], layout.entry_uniqueness_offset)
            .unwrap_or(0);
        let mut handle = index | ((uniqueness as u32) << 16);
        if flags & USER_HANDLE_FLAG_HIGH_BIT != 0 {
            handle |= 0x8000_0000;
        }
        if handle == 0 {
            continue;
        }
        let data_offset = (index as u64)
            .checked_mul(layout.data_size as u64)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        let data_address = data_array
            .checked_add(data_offset)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        let mut data = [0u8; MAX_USER_HANDLE_DATA_SIZE];
        if !read_kernel(data_address, &mut data[..layout.data_size]) {
            break;
        }
        let object = le_u64_at(&data[..layout.data_size], layout.data_object_offset).unwrap_or(0);
        let owner_id =
            le_u64_at(&entry[..layout.entry_size], layout.entry_owner_offset).unwrap_or(0) as u32;
        rows.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rows.push(RawGuiHandle {
            handle,
            type_index,
            flags,
            object,
            owner_id,
            type_flags: types[type_index as usize].flags,
        });
    }
    Ok(rows)
}

pub(super) fn resolve_thread_owner_pid(owner_tid: u32) -> u32 {
    if owner_tid == 0 || owner_tid == u32::MAX {
        return 0;
    }
    let mut thread: PETHREAD = null_mut();
    let status = unsafe {
        PsLookupThreadByThreadId(owner_tid as usize as HANDLE, &mut thread)
    };
    if status < 0 || thread.is_null() {
        return 0;
    }
    let pid = unsafe { PsGetThreadProcessId(thread) as usize as u32 };
    unsafe {
        ObfDereferenceObject(thread.cast());
    }
    pid
}

pub(super) struct GuiHandleRow {
    handle: u32,
    type_name: String,
    flags: u8,
    object: u64,
    pid: u32,
    tid: u32,
    process: String,
}

pub(super) fn write_gui_handles_page(
    rows: &[GuiHandleRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::GUI_HANDLES,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(7);
        out.push_cell_fmt(format_args!("0x{:X}", row.handle));
        let type_name = truncate_utf16_units(&row.type_name, 16);
        out.push_table_cell(if type_name.is_empty() {
            "-"
        } else {
            &type_name
        });
        out.push_cell_fmt(format_args!("0x{:X}", row.flags));
        if row.object != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.object));
        } else {
            out.push_table_cell("-");
        }
        if row.pid != 0 {
            out.push_cell_fmt(format_args!("{}", row.pid));
        } else {
            out.push_table_cell("-");
        }
        if row.tid != 0 {
            out.push_cell_fmt(format_args!("{}", row.tid));
        } else {
            out.push_table_cell("-");
        }
        let process = truncate_utf16_units(&row.process, 64);
        out.push_table_cell(if process.is_empty() { "-" } else { &process });
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::GUI_HANDLES,
        total,
        if cursor.saturating_add(written) < total {
            cursor.saturating_add(written)
        } else {
            0
        },
        written,
    );
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}

pub(super) fn collect_gui_handle_snapshot() -> Result<Vec<GuiHandleRow>, NTSTATUS> {

    let snapshot = ModuleSnapshot::capture()?;
    let win32kfull_base = snapshot
        .find_base_by_stem("win32kfull")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let win32kbase_base = snapshot
        .find_base_by_stem("win32kbase")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_gui_handle_layout()?;
    let session_state =
        resolve_user_session_state(win32kfull_base, &snapshot)?;
    let gahti_base = win32kbase_base
        .checked_add(layout.gahti_rva as u64)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let types = read_handle_type_info(gahti_base, &layout)?;
    let raw = collect_gui_handles(&layout, session_state, &types)?;
    let mut rows: Vec<GuiHandleRow> = Vec::new();
    rows.try_reserve(raw.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut identities: Vec<(u32, String, String)> = Vec::new();
    let mut thread_pids: Vec<(u32, u32)> = Vec::new();
    for item in raw {
        let type_flags = item.type_flags;
        let (pid, tid) = if type_flags & USER_HANDLE_TYPE_PROCESS_OWNED != 0 {
            (item.owner_id, 0)
        } else if type_flags & USER_HANDLE_TYPE_THREAD_OWNED != 0 {
            let tid = item.owner_id;
            let pid = if tid == 0 || tid == u32::MAX {
                0
            } else if let Some(found) = thread_pids.iter().find(|(cached, _)| *cached == tid) {
                found.1
            } else {
                let pid = resolve_thread_owner_pid(tid);
                thread_pids
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                thread_pids.push((tid, pid));
                pid
            };
            (pid, tid)
        } else {
            (0, 0)
        };
        let process = if pid != 0 {
            cached_process_identity(pid, &mut identities)?.0
        } else {
            String::new()
        };
        let type_info = types[item.type_index as usize];
        rows.push(GuiHandleRow {
            handle: item.handle,
            type_name: handle_type_name(item.type_index, &type_info)?,
            flags: item.flags,
            object: item.object,
            pid,
            tid,
            process,
        });
    }
    rows.sort_unstable_by(|left, right| {
        (left.pid, left.tid, left.handle, left.object).cmp(&(
            right.pid,
            right.tid,
            right.handle,
            right.object,
        ))
    });
    Ok(rows)
}

pub(super) fn build_gui_handles_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::offset_context::session_context_allowed(offset_module::WIN32KFULL)
        || !crate::offset_context::session_context_allowed(offset_module::WIN32KBASE)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    GUI_HANDLE_SNAPSHOT.with_snapshot(
        (table_id::GUI_HANDLES, 0),
        cursor == 0,
        collect_gui_handle_snapshot,
        |rows| write_gui_handles_page(rows, cursor, limit),
    )
}



#[derive(Clone, Copy)]
struct GuiRemovalApis {
    user_enter_crit: unsafe extern "system" fn(),
    user_leave_crit: unsafe extern "system" fn(),
    temp_ctor: unsafe extern "system" fn(*mut c_void),
    temp_dtor: unsafe extern "system" fn(*mut c_void),
    atomic_arm: unsafe extern "system" fn(*mut c_void),
    atomic_disarm: unsafe extern "system" fn(*mut c_void),
    get_dlt_hook: unsafe extern "system" fn() -> u32,
    get_dlt_winevent: unsafe extern "system" fn() -> u32,
    get_domain_lock_ref: unsafe extern "system" fn(u32) -> *mut c_void,
    lock_exclusive: unsafe extern "system" fn(*mut c_void),
    unlock_exclusive: unsafe extern "system" fn(*mut c_void),
    hook_remove: unsafe extern "system" fn(u64) -> i32,
    event_destroy: unsafe extern "system" fn(u64),
    free_timer: unsafe extern "system" fn(u64),
}

fn gui_code_function<F: Copy>(
    module_id: u32,
    module_base: u64,
    slot_id: u32,
) -> Result<F, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(module_id, slot_id)?;
    if slot.kind != offset_slot_kind::CODE_RVA || slot.width != 16 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let address = module_base
        .checked_add(slot.value as u64)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if address < KERNEL_POINTER_MIN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(unsafe { core::mem::transmute_copy::<u64, F>(&address) })
}

fn resolve_gui_removal_apis(snapshot: &ModuleSnapshot) -> Result<GuiRemovalApis, NTSTATUS> {
    use crate::offset_manifest as m;
    let full_base = snapshot
        .find_base_by_stem("win32kfull")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let base_base = snapshot
        .find_base_by_stem("win32kbase")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(GuiRemovalApis {
        user_enter_crit: gui_code_function::<unsafe extern "system" fn()>(
            offset_module::WIN32KBASE,
            base_base,
            m::WIN32KBASE_USER_ENTER_CRIT_SLOT,
        )?,
        user_leave_crit: gui_code_function::<unsafe extern "system" fn()>(
            offset_module::WIN32KBASE,
            base_base,
            m::WIN32KBASE_USER_LEAVE_CRIT_SLOT,
        )?,
        temp_ctor: gui_code_function::<unsafe extern "system" fn(*mut c_void)>(
            offset_module::WIN32KFULL,
            full_base,
            m::WIN32KFULL_CTEMP_W32THREAD_CTOR_SLOT,
        )?,
        temp_dtor: gui_code_function::<unsafe extern "system" fn(*mut c_void)>(
            offset_module::WIN32KFULL,
            full_base,
            m::WIN32KFULL_CTEMP_W32THREAD_DTOR_SLOT,
        )?,
        atomic_arm: gui_code_function::<unsafe extern "system" fn(*mut c_void)>(
            offset_module::WIN32KFULL,
            full_base,
            m::WIN32KFULL_ATOMIC_EXECUTION_ARM_SLOT,
        )?,
        atomic_disarm: gui_code_function::<unsafe extern "system" fn(*mut c_void)>(
            offset_module::WIN32KFULL,
            full_base,
            m::WIN32KFULL_ATOMIC_EXECUTION_DISARM_SLOT,
        )?,
        get_dlt_hook: gui_code_function::<unsafe extern "system" fn() -> u32>(
            offset_module::WIN32KBASE,
            base_base,
            m::WIN32KBASE_GET_DLT_HOOK_SLOT,
        )?,
        get_dlt_winevent: gui_code_function::<unsafe extern "system" fn() -> u32>(
            offset_module::WIN32KBASE,
            base_base,
            m::WIN32KBASE_GET_DLT_WINEVENT_SLOT,
        )?,
        get_domain_lock_ref: gui_code_function::<unsafe extern "system" fn(u32) -> *mut c_void>(
            offset_module::WIN32KBASE,
            base_base,
            m::WIN32KBASE_GET_DOMAIN_LOCK_REF_SLOT,
        )?,
        lock_exclusive: gui_code_function::<unsafe extern "system" fn(*mut c_void)>(
            offset_module::WIN32KBASE,
            base_base,
            m::WIN32KBASE_DOMAIN_LOCK_EXCLUSIVE_SLOT,
        )?,
        unlock_exclusive: gui_code_function::<unsafe extern "system" fn(*mut c_void)>(
            offset_module::WIN32KBASE,
            base_base,
            m::WIN32KBASE_DOMAIN_UNLOCK_EXCLUSIVE_SLOT,
        )?,
        hook_remove: gui_code_function::<unsafe extern "system" fn(u64) -> i32>(
            offset_module::WIN32KFULL,
            full_base,
            m::WIN32KFULL_HOOK_REMOVE_SLOT,
        )?,
        event_destroy: gui_code_function::<unsafe extern "system" fn(u64)>(
            offset_module::WIN32KFULL,
            full_base,
            m::WIN32KFULL_EVENT_HOOK_DESTROY_SLOT,
        )?,
        free_timer: gui_code_function::<unsafe extern "system" fn(u64)>(
            offset_module::WIN32KFULL,
            full_base,
            m::WIN32KFULL_TIMER_FREETIMER_SLOT,
        )?,
    })
}

struct GuiRemovalContext {
    layout: GuiLayout,
    session_state: u64,
    apis: GuiRemovalApis,
}

fn gui_removal_context() -> Result<GuiRemovalContext, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::offset_context::session_context_allowed(offset_module::WIN32KFULL)
        || !crate::offset_context::session_context_allowed(offset_module::WIN32KBASE)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let win32kfull_base = snapshot
        .find_base_by_stem("win32kfull")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_gui_layout()?;
    let session_state = resolve_user_session_state(win32kfull_base, &snapshot)?;
    let apis = resolve_gui_removal_apis(&snapshot)?;
    Ok(GuiRemovalContext {
        layout,
        session_state,
        apis,
    })
}

struct TempW32ThreadGuard {
    storage: NonNull<u8>,
    dtor: unsafe extern "system" fn(*mut c_void),
}

impl TempW32ThreadGuard {
    fn enter(
        ctor: unsafe extern "system" fn(*mut c_void),
        dtor: unsafe extern "system" fn(*mut c_void),
    ) -> Result<Self, NTSTATUS> {
        let storage = crate::pool::alloc_nonpaged(0xb8).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        unsafe {
            core::ptr::write_bytes(storage.as_ptr(), 0, 0xb8);
            ctor(storage.as_ptr().cast());
        }
        Ok(Self { storage, dtor })
    }

    fn set_pti(&self, pti: u64) {
        unsafe {
            core::ptr::write(self.storage.as_ptr().cast::<u64>(), pti);
        }
    }

    fn with_borrowed_pti<R>(&self, pti: u64, operation: impl FnOnce() -> R) -> R {
        if pti < KERNEL_POINTER_MIN {
            return operation();
        }
        self.set_pti(pti);
        let result = operation();
        self.set_pti(0);
        result
    }
}

impl Drop for TempW32ThreadGuard {
    fn drop(&mut self) {
        unsafe {
            (self.dtor)(self.storage.as_ptr().cast());
            crate::pool::free_pool(self.storage);
        }
    }
}

struct UserCritGuard {
    leave: unsafe extern "system" fn(),
}

impl UserCritGuard {
    fn enter(apis: &GuiRemovalApis) -> Self {
        unsafe {
            (apis.user_enter_crit)();
        }
        Self {
            leave: apis.user_leave_crit,
        }
    }
}

impl Drop for UserCritGuard {
    fn drop(&mut self) {
        unsafe {
            (self.leave)();
        }
    }
}

#[repr(C)]
struct AtomicExecutionCheck {
    armed: u8,
    padding: [u8; 7],
    owner: u64,
}

struct AtomicExecutionGuard {
    disarm: unsafe extern "system" fn(*mut c_void),
    check: AtomicExecutionCheck,
}

impl AtomicExecutionGuard {
    fn arm(apis: &GuiRemovalApis) -> Self {
        let mut check = AtomicExecutionCheck {
            armed: 0,
            padding: [0; 7],
            owner: 0,
        };
        unsafe {
            (apis.atomic_arm)((&mut check as *mut AtomicExecutionCheck).cast());
        }
        Self {
            disarm: apis.atomic_disarm,
            check,
        }
    }
}

impl Drop for AtomicExecutionGuard {
    fn drop(&mut self) {
        unsafe {
            (self.disarm)((&mut self.check as *mut AtomicExecutionCheck).cast());
        }
    }
}

struct DomainLockGuard {
    lock: *mut c_void,
    unlock: unsafe extern "system" fn(*mut c_void),
}

impl DomainLockGuard {
    fn lock(apis: &GuiRemovalApis, dlt: u32) -> Result<Self, NTSTATUS> {
        let lock = unsafe { (apis.get_domain_lock_ref)(dlt) };
        if lock.is_null() {
            return Err(STATUS_NOT_SUPPORTED);
        }
        unsafe {
            (apis.lock_exclusive)(lock);
        }
        Ok(Self {
            lock,
            unlock: apis.unlock_exclusive,
        })
    }
}

impl Drop for DomainLockGuard {
    fn drop(&mut self) {
        unsafe {
            (self.unlock)(self.lock);
        }
    }
}

fn find_hook_in_chain_head(
    head_address: u64,
    handle: u64,
    layout: &GuiLayout,
) -> Option<u64> {
    let mut node = read_kernel_u64_checked(head_address)?;
    let mut steps = 0usize;
    while node >= KERNEL_POINTER_MIN && steps < MAX_GUI_HOOK_CHAIN {
        steps += 1;
        let hook = read_hook_record(node, layout)?;
        if hook.flags & 0x80 == 0 && hook.handle == handle {
            return Some(node);
        }
        if hook.next == 0 || hook.next == node || hook.next < KERNEL_POINTER_MIN {
            break;
        }
        node = hook.next;
    }
    None
}

fn find_hook_in_chain_array(
    base: u64,
    chains_offset: u64,
    handle: u64,
    layout: &GuiLayout,
) -> Option<u64> {
    for chain_id in HOOK_ID_MIN..=HOOK_ID_MAX {
        let chain_index = (chain_id - HOOK_ID_MIN) as u64;
        let Some(head_address) = base
            .checked_add(chains_offset)
            .and_then(|address| address.checked_add(chain_index * 8))
        else {
            continue;
        };
        if let Some(found) = find_hook_in_chain_head(head_address, handle, layout) {
            return Some(found);
        }
    }
    None
}

fn find_message_hook_in_pti(pti: u64, handle: u64, layout: &GuiLayout) -> Option<u64> {
    if let Some(table) = pti
        .checked_add(layout.global_hook_table_offset)
        .and_then(read_kernel_u64_checked)
    {
        if table >= KERNEL_POINTER_MIN {
            if let Some(found) =
                find_hook_in_chain_array(table, layout.global_chains_offset, handle, layout)
            {
                return Some(found);
            }
        }
    }
    find_hook_in_chain_array(pti, layout.hook_chains_offset, handle, layout)
}

fn find_message_hook_object(
    handle: u64,
    layout: &GuiLayout,
) -> Result<Option<u64>, NTSTATUS> {
    if handle == 0 {
        return Ok(None);
    }
    if let Some(pti) = current_pti() {
        if let Some(found) = find_message_hook_in_pti(pti, handle, layout) {
            return Ok(Some(found));
        }
    }
    let Some(get_thread_win32) =
        resolve_export_fn::<unsafe extern "system" fn(PETHREAD) -> PVOID>("PsGetThreadWin32Thread")
    else {
        return Ok(None);
    };
    let Some(io_thread_to_process) =
        resolve_export_fn::<unsafe extern "system" fn(PETHREAD) -> PEPROCESS>("IoThreadToProcess")
    else {
        return Ok(None);
    };
    let Some(get_process_session) =
        resolve_export_fn::<unsafe extern "system" fn(PEPROCESS) -> u32>("PsGetProcessSessionId")
    else {
        return Ok(None);
    };
    let current_session = crate::offset_context::current_session_id();
    let info = query_system_process_information()?;
    let bytes = info.as_slice();
    let mut offset = 0usize;
    let mut guard = 0usize;
    while offset.saturating_add(SYSTEM_PROCESS_HEADER_SIZE) <= bytes.len()
        && guard < MAX_SYSTEM_PROCESS_ENTRIES
    {
        guard += 1;
        let Some(next_offset) = le_u32_at(bytes, offset) else {
            break;
        };
        let Some(thread_count) = le_u32_at(bytes, offset + 4) else {
            break;
        };
        let entry_end = if next_offset == 0 {
            bytes.len()
        } else {
            offset
                .checked_add(next_offset as usize)
                .map(|end| end.min(bytes.len()))
                .unwrap_or(bytes.len())
        };
        if entry_end <= offset {
            break;
        }
        let Some(threads_start) = offset.checked_add(SYSTEM_PROCESS_HEADER_SIZE) else {
            break;
        };
        if threads_start <= entry_end {
            let available = entry_end.saturating_sub(threads_start) / SYSTEM_THREAD_ENTRY_SIZE;
            let count = (thread_count as usize).min(available);
            for index in 0..count {
                let Some(base) = threads_start.checked_add(index * SYSTEM_THREAD_ENTRY_SIZE)
                else {
                    break;
                };
                let Some(unique_thread) = le_u64_at(bytes, base + 0x30) else {
                    continue;
                };
                let tid = unique_thread as u32;
                if tid == 0 {
                    continue;
                }
                let mut thread: PETHREAD = null_mut();
                let status = unsafe { PsLookupThreadByThreadId(tid as usize as HANDLE, &mut thread) };
                if status < 0 || thread.is_null() {
                    continue;
                }
                let mut found = None;
                let process = unsafe { io_thread_to_process(thread) };
                if !process.is_null() && unsafe { get_process_session(process) } == current_session {
                    let win32_thread = unsafe { get_thread_win32(thread) };
                    if !win32_thread.is_null() {
                        let win32_address = win32_thread as usize as u64;
                        if win32_address >= KERNEL_POINTER_MIN {
                            if let Some(pti) = read_kernel_u64_checked(win32_address) {
                                if pti >= KERNEL_POINTER_MIN {
                                    found = find_message_hook_in_pti(pti, handle, layout);
                                }
                            }
                        }
                    }
                }
                unsafe {
                    ObfDereferenceObject(thread.cast());
                }
                if let Some(found) = found {
                    return Ok(Some(found));
                }
            }
        }
        if next_offset == 0 {
            break;
        }
        let Some(next) = offset.checked_add(next_offset as usize) else {
            break;
        };
        if next <= offset || next >= bytes.len() {
            break;
        }
        offset = next;
    }
    Ok(None)
}

fn find_event_hook_object(
    handle: u64,
    layout: &GuiLayout,
    session_state: u64,
) -> Result<Option<u64>, NTSTATUS> {
    if handle == 0 {
        return Ok(None);
    }
    let list_address = session_state
        .checked_add(layout.event_hook_list_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let mut node = read_kernel_u64_checked(list_address).unwrap_or(0);
    let mut steps = 0usize;
    while node >= KERNEL_POINTER_MIN && steps < MAX_GUI_HOOKS {
        steps += 1;
        let Some(record) = read_gui_record(node, layout.event_hook_size) else {
            break;
        };
        let bytes = &record[..layout.event_hook_size];
        let current_handle = le_u64_at(bytes, layout.event_handle_offset).unwrap_or(0);
        let flags = le_u32_at(bytes, layout.event_flags_offset).unwrap_or(0);
        let next = le_u64_at(bytes, layout.event_next_offset).unwrap_or(0);
        if flags & 1 == 0 && current_handle == handle {
            return Ok(Some(node));
        }
        if next == 0 || next == node || next < KERNEL_POINTER_MIN {
            break;
        }
        node = next;
    }
    Ok(None)
}

fn timer_object_in_list(object: u64, layout: &GuiLayout, session_state: u64) -> bool {
    let Some(head_address) = session_state.checked_add(layout.timer_list_offset) else {
        return false;
    };
    let mut entry = read_kernel_u64_checked(head_address).unwrap_or(0);
    let mut steps = 0usize;
    while entry != 0
        && entry != head_address
        && entry >= KERNEL_POINTER_MIN
        && steps < MAX_GUI_TIMER_CHAIN
    {
        steps += 1;
        if entry.checked_sub(layout.timer_list_entry_offset as u64) == Some(object) {
            return true;
        }
        let Some(next) = read_kernel_u64_checked(entry) else {
            break;
        };
        if next == 0 || next == entry || next == head_address || next < KERNEL_POINTER_MIN {
            break;
        }
        entry = next;
    }
    false
}

fn remove_gui_message_hook(handle: u64) -> Result<u32, NTSTATUS> {
    let context = gui_removal_context()?;
    let _temp = TempW32ThreadGuard::enter(context.apis.temp_ctor, context.apis.temp_dtor)?;
    let _crit = UserCritGuard::enter(&context.apis);
    let dlt = unsafe { (context.apis.get_dlt_hook)() };
    let _lock = DomainLockGuard::lock(&context.apis, dlt)?;
    let object = find_message_hook_object(handle, &context.layout)?.ok_or(STATUS_NOT_FOUND)?;
    let hook = read_hook_record(object, &context.layout).ok_or(STATUS_NOT_FOUND)?;
    let borrowed_pti = if hook.target_thread >= KERNEL_POINTER_MIN {
        hook.target_thread
    } else {
        hook.owner
    };
    let removed = _temp.with_borrowed_pti(borrowed_pti, || unsafe {
        (context.apis.hook_remove)(object)
    });
    if removed == 0 {
        return Err(STATUS_NOT_FOUND);
    }
    if find_message_hook_object(handle, &context.layout)?.is_some() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(1)
}

fn remove_gui_event_hook(handle: u64) -> Result<u32, NTSTATUS> {
    let context = gui_removal_context()?;
    let _temp = TempW32ThreadGuard::enter(context.apis.temp_ctor, context.apis.temp_dtor)?;
    let _crit = UserCritGuard::enter(&context.apis);
    let _atomic = AtomicExecutionGuard::arm(&context.apis);
    let dlt = unsafe { (context.apis.get_dlt_winevent)() };
    let _lock = DomainLockGuard::lock(&context.apis, dlt)?;
    let object = find_event_hook_object(handle, &context.layout, context.session_state)?
        .ok_or(STATUS_NOT_FOUND)?;
    let owner_pti = read_gui_record(object, context.layout.event_hook_size)
        .and_then(|record| {
            le_u64_at(
                &record[..context.layout.event_hook_size],
                context.layout.event_owner_offset,
            )
        })
        .unwrap_or(0);
    _temp.with_borrowed_pti(owner_pti, || unsafe {
        (context.apis.event_destroy)(object);
    });
    if find_event_hook_object(handle, &context.layout, context.session_state)?.is_some() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(1)
}

fn remove_gui_window_timer(object: u64) -> Result<u32, NTSTATUS> {
    let context = gui_removal_context()?;
    let _temp = TempW32ThreadGuard::enter(context.apis.temp_ctor, context.apis.temp_dtor)?;
    let _crit = UserCritGuard::enter(&context.apis);
    let _atomic = AtomicExecutionGuard::arm(&context.apis);
    if !timer_object_in_list(object, &context.layout, context.session_state) {
        return Err(STATUS_NOT_FOUND);
    }
    let record = read_gui_record(object, context.layout.timer_size).ok_or(STATUS_NOT_FOUND)?;
    let bytes = &record[..context.layout.timer_size];
    let flags = le_u32_at(bytes, context.layout.timer_flags_offset).ok_or(STATUS_NOT_FOUND)?;
    if flags & 0x1000 != 0 {
        return Err(STATUS_NOT_FOUND);
    }
    let owner_pti =
        le_u64_at(bytes, context.layout.timer_owner_offset).unwrap_or(0);
    _temp.with_borrowed_pti(owner_pti, || unsafe {
        (context.apis.free_timer)(object);
    });
    if timer_object_in_list(object, &context.layout, context.session_state) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(1)
}

pub(crate) fn remove_gui_object(kind: u32, target: u64, _auxiliary: u64) -> Result<u32, NTSTATUS> {
    if target == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    match kind {
        0 => remove_gui_message_hook(target),
        1 => remove_gui_event_hook(target),
        2 => {
            if target < KERNEL_POINTER_MIN || target & 7 != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            remove_gui_window_timer(target)
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}
