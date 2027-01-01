use super::*;

pub(super) struct TimerRow {
    timer: u64,
    dpc: u64,
    routine: u64,
    period: u32,
    timer_type: u16,
    device_object: u64,
    is_io_timer: bool,
    io_active: bool,
    is_dpc: bool,
}

pub(super) fn append_kprcb_dpc_rows(kprcb: u64, rows: &mut Vec<TimerRow>) -> Result<(), NTSTATUS> {
    let kprcb_size = bound_struct_size(crate::offset_manifest::KPRCB_SIZE_SLOT)?;
    let (dpc_data_offset, dpc_data_width) =
        bound_field(crate::offset_manifest::KPRCB_DPC_DATA_SLOT)?;
    let kdpc_data_size = bound_struct_size(crate::offset_manifest::KDPC_DATA_SIZE_SLOT)?;
    let (dpc_list_offset, dpc_list_width) =
        bound_field(crate::offset_manifest::KDPC_DATA_DPC_LIST_SLOT)?;
    let kdpc_list_size = bound_struct_size(crate::offset_manifest::KDPC_LIST_SIZE_SLOT)?;
    let (list_head_next_offset, list_head_next_width) =
        bound_field(crate::offset_manifest::KDPC_LIST_HEAD_NEXT_SLOT)?;
    let single_list_size = bound_struct_size(crate::offset_manifest::SINGLE_LIST_ENTRY_SIZE_SLOT)?;
    let (single_next_offset, single_next_width) =
        bound_field(crate::offset_manifest::SINGLE_LIST_ENTRY_NEXT_SLOT)?;
    let kdpc_size = bound_struct_size(crate::offset_manifest::KDPC_SIZE_SLOT)?;
    let (deferred_offset, deferred_width) =
        bound_field(crate::offset_manifest::KDPC_DEFERRED_ROUTINE_SLOT)?;
    let (dpc_list_entry_offset, dpc_list_entry_width) =
        bound_field(crate::offset_manifest::KDPC_DPC_LIST_ENTRY_SLOT)?;

    if kdpc_data_size == 0
        || kdpc_data_size > 0x200
        || dpc_data_width == 0
        || dpc_data_width % kdpc_data_size != 0
        || !range_fits(dpc_data_offset, dpc_data_width as u64, kprcb_size as u64)
        || dpc_list_width != 16
        || !range_fits(dpc_list_offset, 16, kdpc_data_size as u64)
        || kdpc_list_size < 16
        || list_head_next_width != 8
        || !range_fits(list_head_next_offset, 8, kdpc_list_size as u64)
        || single_list_size < 8
        || single_next_width != 8
        || !range_fits(single_next_offset, 8, single_list_size as u64)
        || kdpc_size == 0
        || kdpc_size > 0x200
        || deferred_width != 8
        || !range_fits(deferred_offset, 8, kdpc_size as u64)
        || dpc_list_entry_width != 8
        || !range_fits(dpc_list_entry_offset, 8, kdpc_size as u64)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let data_count = (dpc_data_width / kdpc_data_size).min(64) as usize;
    let mut data_buf = [0u8; 0x200];
    let mut dpc_buf = [0u8; 0x200];
    for index in 0..data_count {
        if rows.len() >= MAX_TIMERS_TOTAL {
            break;
        }
        let Some(data_addr) = kprcb
            .checked_add(dpc_data_offset)
            .and_then(|base| {
                base.checked_add((index as u64).saturating_mul(kdpc_data_size as u64))
            })
        else {
            break;
        };
        if !read_kernel(data_addr, &mut data_buf[..kdpc_data_size as usize]) {
            continue;
        }
        let data_slice = &data_buf[..kdpc_data_size as usize];
        let Some(next_inner) = (dpc_list_offset as usize)
            .checked_add(list_head_next_offset as usize)
            .and_then(|offset| le_u64_at(data_slice, offset))
        else {
            continue;
        };
        let mut current = next_inner;
        let mut guard = 0u32;
        while current != 0 {
            if current < KERNEL_POINTER_MIN || guard >= MAX_DPCS_PER_LIST {
                break;
            }
            guard += 1;
            let Some(next) = current
                .checked_add(single_next_offset)
                .and_then(read_kernel_u64_checked)
            else {
                break;
            };
            let Some(dpc) = current.checked_sub(dpc_list_entry_offset) else {
                break;
            };
            if dpc >= KERNEL_POINTER_MIN && read_kernel(dpc, &mut dpc_buf[..kdpc_size as usize]) {
                let dpc_slice = &dpc_buf[..kdpc_size as usize];
                if let Some(routine) = le_u64_at(dpc_slice, deferred_offset as usize) {
                    if routine != 0 {
                        if rows.len() >= MAX_TIMERS_TOTAL {
                            break;
                        }
                        rows.try_reserve(1)
                            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                        rows.push(TimerRow {
                            timer: dpc,
                            dpc,
                            routine,
                            period: 0,
                            timer_type: 0,
                            device_object: 0,
                            is_io_timer: false,
                            io_active: false,
                            is_dpc: true,
                        });
                    }
                }
            }
            current = next;
        }
    }
    Ok(())
}

pub(super) fn list_head_matches(head: u64, flink_offset: u64, blink_offset: u64) -> Option<bool> {
    if head < KERNEL_POINTER_MIN {
        return Some(false);
    }
    let Some(flink) = head
        .checked_add(flink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Some(false);
    };
    let Some(blink) = head
        .checked_add(blink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Some(false);
    };
    if flink < KERNEL_POINTER_MIN || blink < KERNEL_POINTER_MIN {
        return Some(false);
    }
    if flink == head && blink == head {
        return Some(true);
    }
    let Some(flink_back) = flink
        .checked_add(blink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Some(false);
    };
    let Some(blink_next) = blink
        .checked_add(flink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Some(false);
    };
    Some(flink_back == head && blink_next == head)
}

pub(super) fn resolve_list_head(candidate: u64, flink_offset: u64, blink_offset: u64) -> Option<u64> {
    if list_head_matches(candidate, flink_offset, blink_offset) == Some(true) {
        return Some(candidate);
    }
    let pointer = read_kernel_u64_checked(candidate)?;
    if list_head_matches(pointer, flink_offset, blink_offset) == Some(true) {
        Some(pointer)
    } else {
        None
    }
}

pub(super) fn append_io_timer_rows(nt_base: u64, rows: &mut Vec<TimerRow>) -> Result<(), NTSTATUS> {
    let io_timer_size = bound_struct_size(crate::offset_manifest::IO_TIMER_SIZE_SLOT)?;
    let (timer_list_offset, timer_list_width) =
        bound_field(crate::offset_manifest::IO_TIMER_TIMER_LIST_SLOT)?;
    let (routine_offset, routine_width) =
        bound_field(crate::offset_manifest::IO_TIMER_TIMER_ROUTINE_SLOT)?;
    let (device_offset, device_width) =
        bound_field(crate::offset_manifest::IO_TIMER_DEVICE_OBJECT_SLOT)?;
    let (flag_offset, flag_width) =
        bound_field(crate::offset_manifest::IO_TIMER_TIMER_FLAG_SLOT)?;
    let (flink_offset, flink_width) =
        bound_field(crate::offset_manifest::LIST_ENTRY_FLINK_SLOT)?;
    let (blink_offset, blink_width) =
        bound_field(crate::offset_manifest::LIST_ENTRY_BLINK_SLOT)?;
    if io_timer_size == 0
        || io_timer_size > 0x200
        || timer_list_width != 16
        || !range_fits(timer_list_offset, 16, io_timer_size as u64)
        || routine_width != 8
        || !range_fits(routine_offset, 8, io_timer_size as u64)
        || device_width != 8
        || !range_fits(device_offset, 8, io_timer_size as u64)
        || flag_width != 2
        || !range_fits(flag_offset, 2, io_timer_size as u64)
        || flink_width != 8
        || blink_width != 8
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let queue_head_symbol =
        bound_data_symbol(nt_base, crate::offset_manifest::IOP_TIMER_QUEUE_HEAD_SLOT, 8)?;
    let Some(head) = resolve_list_head(queue_head_symbol, flink_offset, blink_offset) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    let Some(mut current) = head
        .checked_add(flink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    let mut timer_buf = [0u8; 0x200];
    let mut guard = 0u32;
    while current != head {
        if current < KERNEL_POINTER_MIN || guard >= MAX_IO_TIMERS {
            break;
        }
        guard += 1;
        let Some(next) = current
            .checked_add(flink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        let Some(timer) = current.checked_sub(timer_list_offset) else {
            break;
        };
        if timer >= KERNEL_POINTER_MIN
            && read_kernel(timer, &mut timer_buf[..io_timer_size as usize])
        {
            let slice = &timer_buf[..io_timer_size as usize];
            let routine = le_u64_at(slice, routine_offset as usize);
            let device_object = le_u64_at(slice, device_offset as usize).unwrap_or(0);
            let timer_flag = le_u16_at(slice, flag_offset as usize).unwrap_or(0);
            if let Some(routine) = routine {
                if routine != 0 {
                    if rows.len() >= MAX_TIMERS_TOTAL {
                        break;
                    }
                    rows.try_reserve(1)
                        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                    rows.push(TimerRow {
                        timer,
                        dpc: 0,
                        routine,
                        period: 0,
                        timer_type: 0,
                        device_object,
                        is_io_timer: true,
                        io_active: timer_flag != 0,
                        is_dpc: false,
                    });
                }
            }
        }
        current = next;
    }
    Ok(())
}

pub fn stop_io_timer(timer_address: u64, device_address: u64) -> Result<u32, NTSTATUS> {
    let io_timer_size = bound_struct_size(crate::offset_manifest::IO_TIMER_SIZE_SLOT)?;
    let (routine_offset, routine_width) =
        bound_field(crate::offset_manifest::IO_TIMER_TIMER_ROUTINE_SLOT)?;
    let (device_offset, device_width) =
        bound_field(crate::offset_manifest::IO_TIMER_DEVICE_OBJECT_SLOT)?;
    let (flag_offset, flag_width) =
        bound_field(crate::offset_manifest::IO_TIMER_TIMER_FLAG_SLOT)?;
    if io_timer_size == 0
        || io_timer_size > 0x200
        || routine_width != 8
        || !range_fits(routine_offset, 8, io_timer_size as u64)
        || device_width != 8
        || !range_fits(device_offset, 8, io_timer_size as u64)
        || flag_width != 2
        || !range_fits(flag_offset, 2, io_timer_size as u64)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    if timer_address < KERNEL_POINTER_MIN
        || timer_address & 7 != 0
        || device_address < KERNEL_POINTER_MIN
        || device_address & 7 != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut timer_buf = [0u8; 0x200];
    if !read_kernel(timer_address, &mut timer_buf[..io_timer_size as usize]) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let slice = &timer_buf[..io_timer_size as usize];
    let routine = le_u64_at(slice, routine_offset as usize).unwrap_or(0);
    if routine < KERNEL_POINTER_MIN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let recorded_device = le_u64_at(slice, device_offset as usize).unwrap_or(0);
    if recorded_device != device_address {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut device_head = [0u8; 0x40];
    if !read_kernel(device_address, &mut device_head) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let device_type = u16::from_le_bytes([device_head[0], device_head[1]]);
    if device_type != 3 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let expected_timer = le_u64_at(
        &device_head,
        core::mem::offset_of!(DEVICE_OBJECT, Timer),
    )
    .unwrap_or(0);
    if expected_timer != timer_address {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if le_u16_at(slice, flag_offset as usize).unwrap_or(0) == 0 {
        return Ok(0);
    }
    type IoStopTimerFn = unsafe extern "system" fn(PDEVICE_OBJECT);
    let stop = crate::exports::resolve_fn::<IoStopTimerFn>("IoStopTimer")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    unsafe {
        stop(device_address as PDEVICE_OBJECT);
    }
    let flag_address = timer_address
        .checked_add(flag_offset)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut flag_bytes = [0u8; 2];
    if !read_kernel(flag_address, &mut flag_bytes) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    if u16::from_le_bytes(flag_bytes) != 0 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(1)
}

pub(super) fn collect_timer_rows() -> Result<Vec<TimerRow>, NTSTATUS> {

    let table_size = bound_struct_size(crate::offset_manifest::KTIMER_TABLE_SIZE_SLOT)?;
    let (entries_offset, entries_width) =
        bound_field(crate::offset_manifest::KTIMER_TABLE_ENTRIES_SLOT)?;
    let entry_size = bound_struct_size(crate::offset_manifest::KTIMER_TABLE_ENTRY_SIZE_SLOT)?;
    let (entry_list_offset, entry_list_width) =
        bound_field(crate::offset_manifest::KTIMER_TABLE_ENTRY_ENTRY_SLOT)?;
    let ktimer_size = bound_struct_size(crate::offset_manifest::KTIMER_SIZE_SLOT)?;
    let (timer_list_offset, timer_list_width) =
        bound_field(crate::offset_manifest::KTIMER_LIST_ENTRY_SLOT)?;
    let (dpc_offset, dpc_width) = bound_field(crate::offset_manifest::KTIMER_DPC_SLOT)?;
    let (period_offset, period_width) = bound_field(crate::offset_manifest::KTIMER_PERIOD_SLOT)?;
    let (timer_type_offset, timer_type_width) =
        bound_field(crate::offset_manifest::KTIMER_TIMER_TYPE_SLOT)?;
    let kdpc_size = bound_struct_size(crate::offset_manifest::KDPC_SIZE_SLOT)?;
    let (deferred_routine_offset, deferred_width) =
        bound_field(crate::offset_manifest::KDPC_DEFERRED_ROUTINE_SLOT)?;
    let kprcb_size = bound_struct_size(crate::offset_manifest::KPRCB_SIZE_SLOT)?;
    let (kprcb_timer_table_offset, kprcb_timer_table_width) =
        bound_field(crate::offset_manifest::KPRCB_TIMER_TABLE_SLOT)?;
    let (flink_offset, flink_width) =
        bound_field(crate::offset_manifest::LIST_ENTRY_FLINK_SLOT)?;

    if entry_size == 0
        || entry_size > table_size
        || entries_width < entry_size
        || !range_fits(entries_offset, entries_width as u64, table_size as u64)
        || entry_list_width != 16
        || !range_fits(entry_list_offset, 16, entry_size as u64)
        || ktimer_size > 0x400
        || timer_list_width != 16
        || !range_fits(timer_list_offset, 16, ktimer_size as u64)
        || dpc_width != 8
        || !range_fits(dpc_offset, 8, ktimer_size as u64)
        || period_width != 4
        || !range_fits(period_offset, 4, ktimer_size as u64)
        || timer_type_width != 2
        || !range_fits(timer_type_offset, 2, ktimer_size as u64)
        || deferred_width != 8
        || !range_fits(deferred_routine_offset, 8, kdpc_size as u64)
        || kprcb_timer_table_width != table_size
        || !range_fits(
            kprcb_timer_table_offset,
            table_size as u64,
            kprcb_size as u64,
        )
        || flink_width != 8
    {
        return Err(STATUS_NOT_SUPPORTED);
    }

    let entry_count = (entries_width / entry_size).min(MAX_TIMER_ENTRIES) as usize;
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let processor_block =
        bound_data_symbol(nt_base, crate::offset_manifest::KI_PROCESSOR_BLOCK_SLOT, 8)?;
    let wait_never_va = bound_data_symbol(nt_base, crate::offset_manifest::KI_WAIT_NEVER_SLOT, 8)?;
    let wait_always_va =
        bound_data_symbol(nt_base, crate::offset_manifest::KI_WAIT_ALWAYS_SLOT, 8)?;
    let wait_never =
        read_kernel_u64_checked(wait_never_va).ok_or(STATUS_UNSUCCESSFUL)?;
    let wait_always =
        read_kernel_u64_checked(wait_always_va).ok_or(STATUS_UNSUCCESSFUL)?;

    let mut table_buf = Vec::new();
    table_buf
        .try_reserve_exact(table_size as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    table_buf.resize(table_size as usize, 0);
    let mut timer_buf = [0u8; 0x400];
    let mut rows: Vec<TimerRow> = Vec::new();
    let cpu_count = active_cpu_count().min(MAX_TIMER_CPUS);
    'cpu_loop: for cpu in 0..cpu_count {
        let Some(block_addr) = processor_block.checked_add(cpu as u64 * 8) else {
            break;
        };
        let Some(kprcb) = read_kernel_u64_checked(block_addr) else {
            continue;
        };
        if kprcb < KERNEL_POINTER_MIN {
            continue;
        }
        if let Err(status) = append_kprcb_dpc_rows(kprcb, &mut rows) {
            if status != STATUS_NOT_SUPPORTED {
                return Err(status);
            }
        }
        let Some(timer_table_addr) = kprcb.checked_add(kprcb_timer_table_offset) else {
            continue;
        };
        if !read_kernel(timer_table_addr, &mut table_buf) {
            continue;
        }
        for entry_index in 0..entry_count {
            if rows.len() >= MAX_TIMERS_TOTAL {
                break 'cpu_loop;
            }
            let Some(entry_base) = entries_offset
                .checked_add((entry_index as u64).saturating_mul(entry_size as u64))
            else {
                break;
            };
            let Some(entry_base_usize) = usize::try_from(entry_base).ok() else {
                break;
            };
            let Some(list_head_offset) = entry_base_usize
                .checked_add(entry_list_offset as usize)
            else {
                break;
            };
            let Some(flink_pos) = list_head_offset.checked_add(flink_offset as usize) else {
                break;
            };
            let Some(mut current) = le_u64_at(&table_buf, flink_pos) else {
                break;
            };
            let Some(list_head) = timer_table_addr.checked_add(list_head_offset as u64) else {
                break;
            };
            let mut guard = 0u32;
            while current != list_head {
                if current < KERNEL_POINTER_MIN || guard >= MAX_TIMERS_PER_LIST {
                    break;
                }
                guard += 1;
                let Some(flink_addr) = current.checked_add(flink_offset) else {
                    break;
                };
                let Some(next) = read_kernel_u64_checked(flink_addr) else {
                    break;
                };
                let Some(timer) = current.checked_sub(timer_list_offset) else {
                    break;
                };
                if timer >= KERNEL_POINTER_MIN
                    && read_kernel(timer, &mut timer_buf[..ktimer_size as usize])
                {
                    let timer_slice = &timer_buf[..ktimer_size as usize];
                    let dpc_encoded = le_u64_at(timer_slice, dpc_offset as usize);
                    let period = le_u32_at(timer_slice, period_offset as usize).unwrap_or(0);
                    let timer_type = le_u16_at(timer_slice, timer_type_offset as usize).unwrap_or(0);
                    if let Some(dpc_encoded) = dpc_encoded {
                        let dpc =
                            decode_timer_pointer(dpc_encoded, timer, wait_never, wait_always);
                        if dpc >= KERNEL_POINTER_MIN {
                            let routine = dpc
                                .checked_add(deferred_routine_offset)
                                .and_then(read_kernel_u64_checked);
                            if let Some(routine) = routine {
                                if routine != 0 {
                                    if rows.len() >= MAX_TIMERS_TOTAL {
                                        break 'cpu_loop;
                                    }
                                    rows.try_reserve(1)
                                        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                                    rows.push(TimerRow {
                                        timer,
                                        dpc,
                                        routine,
                                        period,
                                        timer_type,
                                        device_object: 0,
                                        is_io_timer: false,
                                        io_active: false,
                                        is_dpc: false,
                                    });
                                }
                            }
                        }
                    }
                }
                current = next;
            }
        }
    }

    if let Err(status) = append_io_timer_rows(nt_base, &mut rows) {
        if status != STATUS_NOT_SUPPORTED {
            return Err(status);
        }
    }
    rows.sort_unstable_by_key(|row| row.timer);
    Ok(rows)
}

pub(super) fn render_timer_page(
    rows: &[TimerRow],
    cursor: u32,
    limit: u32,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::NOTIFY_TIMERS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(10);
        out.push_cell_fmt(format_args!("0x{:016X}", row.routine));
        if row.is_dpc {
            out.push_table_cell("DPC");
            out.push_table_cell("-");
            out.push_table_cell("Queued");
            write_module_path_row_cell(&mut out, snapshot.find_by_address(row.routine));
            out.push_cell_fmt(format_args!("0x{:016X}", row.dpc));
            out.push_table_cell("-");
        } else if row.is_io_timer {
            out.push_table_cell("IOTimer");
            out.push_table_cell("-");
            out.push_table_cell(if row.io_active { "Active" } else { "Stopped" });
            write_module_path_row_cell(&mut out, snapshot.find_by_address(row.routine));
            out.push_cell_fmt(format_args!("0x{:016X}", row.device_object));
            out.push_cell_fmt(format_args!("0x{:016X}", row.timer));
        } else {
            out.push_table_cell(timer_type_name(row.timer_type));
            out.push_cell_fmt(format_args!("{}", row.period));
            out.push_table_cell("Active");
            write_module_path_row_cell(&mut out, snapshot.find_by_address(row.routine));
            out.push_cell_fmt(format_args!("0x{:016X}", row.dpc));
            out.push_cell_fmt(format_args!("0x{:016X}", row.timer));
        }
        out.push_table_cell("-");
        out.push_table_cell("-");
        out.push_table_cell("-");
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::NOTIFY_TIMERS,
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

pub(super) fn build_timer_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    TIMER_SNAPSHOT.with_snapshot(
        (table_id::NOTIFY_TIMERS, 0),
        cursor == 0,
        collect_timer_rows,
        |rows| render_timer_page(rows, cursor, limit, &snapshot),
    )
}

pub(super) struct WorkerRow {
    thread: u64,
    tid: u32,
    priority: u32,
    context_switches: u32,
    state: u32,
    wait_reason: u32,
    start_address: u64,
}

pub(super) fn worker_state_name(state: u32) -> &'static str {
    match state {
        0 => "Initialized",
        1 => "Ready",
        2 => "Running",
        3 => "Standby",
        4 => "Terminated",
        5 => "Waiting",
        6 => "Transition",
        7 => "DeferredReady",
        8 => "GateWait",
        _ => "Unknown",
    }
}

pub(super) fn query_system_process_information() -> Result<TablesPagedBuf, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut required = 0u32;
    let status = unsafe {
        ZwQuerySystemInformation(
            SYSTEM_PROCESS_INFORMATION_CLASS,
            null_mut(),
            0,
            &mut required,
        )
    };
    if status < 0 && status != STATUS_INFO_LENGTH_MISMATCH {
        return Err(status);
    }
    let mut capacity = if required == 0 {
        256 * 1024
    } else {
        (required as usize).saturating_add(64 * 1024)
    };
    let mut last_status = status;
    for _ in 0..3 {
        if capacity == 0 || capacity > MAX_SYSTEM_PROCESS_INFO_BYTES {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let mut buffer = TablesPagedBuf::new(capacity)?;
        let mut returned = 0u32;
        let call_status = unsafe {
            ZwQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buffer.as_mut_ptr().cast(),
                capacity as u32,
                &mut returned,
            )
        };
        if call_status >= 0 {
            let len = if returned == 0 {
                capacity
            } else {
                (returned as usize).min(capacity)
            };
            buffer.truncate(len);
            return Ok(buffer);
        }
        last_status = call_status;
        if call_status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(call_status);
        }
        capacity = (returned as usize)
            .max(capacity)
            .saturating_add(64 * 1024);
    }
    Err(last_status)
}

pub(super) fn collect_worker_rows() -> Result<Vec<WorkerRow>, NTSTATUS> {
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let worker_address = bound_code_symbol(
        nt_base,
        crate::offset_manifest::EXP_WORKER_THREAD_SLOT,
        CODE_SYMBOL_WIDTH,
    )?;
    let info = query_system_process_information()?;
    let bytes = info.as_slice();
    let mut rows: Vec<WorkerRow> = Vec::new();
    let mut offset = 0usize;
    let mut process_guard = 0usize;
    'scan: while offset.saturating_add(SYSTEM_PROCESS_HEADER_SIZE) <= bytes.len()
        && process_guard < MAX_SYSTEM_PROCESS_ENTRIES
    {
        process_guard += 1;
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
            let available_threads =
                entry_end.saturating_sub(threads_start) / SYSTEM_THREAD_ENTRY_SIZE;
            let count = (thread_count as usize).min(available_threads);
            for index in 0..count {
                let Some(base) = threads_start.checked_add(index * SYSTEM_THREAD_ENTRY_SIZE) else {
                    break;
                };
                let Some(start_address) = le_u64_at(bytes, base + 0x20) else {
                    break;
                };
                if start_address != worker_address {
                    continue;
                }
                let Some(unique_thread) = le_u64_at(bytes, base + 0x30) else {
                    continue;
                };
                let tid = unique_thread as u32;
                if tid == 0 {
                    continue;
                }
                let priority = le_u32_at(bytes, base + 0x38).unwrap_or(0);
                let context_switches = le_u32_at(bytes, base + 0x40).unwrap_or(0);
                let state = le_u32_at(bytes, base + 0x44).unwrap_or(0);
                let wait_reason = le_u32_at(bytes, base + 0x48).unwrap_or(0);
                let mut thread: PETHREAD = null_mut();
                let status =
                    unsafe { PsLookupThreadByThreadId(tid as usize as HANDLE, &mut thread) };
                if status < 0 || thread.is_null() {
                    continue;
                }
                let thread_object = thread as usize as u64;
                unsafe {
                    ObfDereferenceObject(thread.cast());
                }
                if rows.len() >= MAX_WORKER_THREADS {
                    break 'scan;
                }
                rows.try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                rows.push(WorkerRow {
                    thread: thread_object,
                    tid,
                    priority,
                    context_switches,
                    state,
                    wait_reason,
                    start_address,
                });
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

    rows.sort_unstable_by_key(|row| (row.tid, row.thread));
    rows.dedup_by_key(|row| row.thread);
    Ok(rows)
}

pub(super) fn render_worker_page(
    rows: &[WorkerRow],
    cursor: u32,
    limit: u32,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::NOTIFY_WORKERS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(10);
        out.push_cell_fmt(format_args!("0x{:016X}", row.thread));
        out.push_cell_fmt(format_args!("{}", row.tid));
        out.push_cell_fmt(format_args!("{}", row.priority as i32));
        out.push_cell_fmt(format_args!("{}", row.context_switches));
        if row.state == 5 {
            let status_text =
                format_to_string(format_args!("Waiting (wait {})", row.wait_reason))?;
            out.push_table_cell(&status_text);
        } else {
            out.push_table_cell(worker_state_name(row.state));
        }
        if row.start_address == 0 {
            out.push_table_cell("-");
        } else {
            out.push_cell_fmt(format_args!("0x{:016X}", row.start_address));
        }
        write_module_path_row_cell(&mut out, snapshot.find_by_address(row.start_address));
        out.push_table_cell("-");
        out.push_table_cell("-");
        out.push_table_cell("-");
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::NOTIFY_WORKERS,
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

pub(super) fn build_worker_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    WORKER_SNAPSHOT.with_snapshot(
        (table_id::NOTIFY_WORKERS, 0),
        cursor == 0,
        collect_worker_rows,
        |rows| render_worker_page(rows, cursor, limit, &snapshot),
    )
}

