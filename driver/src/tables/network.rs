use super::*;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

extern "system" {
    fn KeDelayExecutionThread(wait_mode: i8, alertable: u8, interval: *const i64) -> NTSTATUS;
}

pub(super) struct WfpCalloutLayout {
    entry_size: u64,
    count_offset: u64,
    table_offset: u64,
    type_offset: u64,
    state_offset: u64,
    classify_offset: u64,
    notify_offset: u64,
    flow_delete_offset: u64,
    fast_classify_offset: u64,
    deleting_offset: u64,
    allocated_offset: u64,
    refcount_offset: u64,
    fast_lock_offset: u64,
}

pub(super) fn load_wfp_callout_layout() -> Result<WfpCalloutLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let global_size =
        bound_struct_size_for(offset_module::NETIO, m::WFP_GLOBAL_SIZE_SLOT)? as u64;
    if !(0x200..=0x2000).contains(&global_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (count_offset, count_width) =
        bound_field_for(offset_module::NETIO, m::WFP_GLOBAL_CALLOUT_COUNT_SLOT)?;
    let (table_offset, table_width) =
        bound_field_for(offset_module::NETIO, m::WFP_GLOBAL_CALLOUT_TABLE_SLOT)?;
    if count_width != 4
        || !range_fits(count_offset, 4, global_size)
        || table_width != 8
        || !range_fits(table_offset, 8, global_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let entry_size =
        bound_struct_size_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_SIZE_SLOT)? as u64;
    if entry_size < 0x40 || entry_size > WFP_CALLOUT_RECORD_MAX as u64 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (type_offset, type_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_TYPE_SLOT)?;
    let (state_offset, state_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_STATE_SLOT)?;
    let (classify_offset, classify_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_CLASSIFY_SLOT)?;
    let (notify_offset, notify_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_NOTIFY_SLOT)?;
    let (flow_delete_offset, flow_delete_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_FLOW_DELETE_SLOT)?;
    let (fast_classify_offset, fast_classify_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_FAST_CLASSIFY_SLOT)?;
    let (flags_offset, flags_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_FLAGS_SLOT)?;
    let (device_offset, device_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_DEVICE_OBJECT_SLOT)?;
    let (deleting_offset, deleting_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_DELETING_SLOT)?;
    let (allocated_offset, allocated_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_ALLOCATED_SLOT)?;
    let (refcount_offset, refcount_width) =
        bound_field_for(offset_module::NETIO, m::WFP_CALLOUT_ENTRY_REFCOUNT_SLOT)?;
    let (fast_lock_offset, fast_lock_width) =
        bound_field_for(offset_module::NETIO, m::WFP_GLOBAL_FAST_LOCK_SLOT)?;
    if type_width != 4
        || !range_fits(type_offset, 4, entry_size)
        || state_width != 4
        || !range_fits(state_offset, 4, entry_size)
        || classify_width != 8
        || !range_fits(classify_offset, 8, entry_size)
        || notify_width != 8
        || !range_fits(notify_offset, 8, entry_size)
        || flow_delete_width != 8
        || !range_fits(flow_delete_offset, 8, entry_size)
        || fast_classify_width != 8
        || !range_fits(fast_classify_offset, 8, entry_size)
        || flags_width != 4
        || !range_fits(flags_offset, 4, entry_size)
        || device_width != 8
        || !range_fits(device_offset, 8, entry_size)
        || deleting_width != 4
        || !range_fits(deleting_offset, 4, entry_size)
        || allocated_width != 1
        || !range_fits(allocated_offset, 1, entry_size)
        || refcount_width != 4
        || !range_fits(refcount_offset, 4, entry_size)
        || fast_lock_width != 8
        || !range_fits(fast_lock_offset, 8, global_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(WfpCalloutLayout {
        entry_size,
        count_offset,
        table_offset,
        type_offset,
        state_offset,
        classify_offset,
        notify_offset,
        flow_delete_offset,
        fast_classify_offset,
        deleting_offset,
        allocated_offset,
        refcount_offset,
        fast_lock_offset,
    })
}

pub(super) struct WfpCalloutRow {
    id: u32,
    entry: u64,
    classify: u64,
    notify: u64,
    flow_delete: u64,
    primary: u64,
    state: u32,
}

pub(super) fn collect_wfp_callout_rows(netio_base: u64) -> Result<Vec<WfpCalloutRow>, NTSTATUS> {
    use crate::offset_manifest as m;
    let layout = load_wfp_callout_layout()?;
    let symbol = bound_data_symbol_for(
        offset_module::NETIO,
        netio_base,
        m::WFP_GLOBAL_POINTER_SLOT,
        8,
    )?;
    let Some(global) = read_kernel_u64_checked(symbol) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    if global == 0 {
        return Ok(Vec::new());
    }
    if global < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let count = global
        .checked_add(layout.count_offset)
        .and_then(read_kernel_u32_checked)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let table = global
        .checked_add(layout.table_offset)
        .and_then(read_kernel_u64_checked)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    if count == 0 {
        return Ok(Vec::new());
    }
    if table < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let capacity = count.min(MAX_WFP_CALLOUTS) as u64;
    let entry_size = layout.entry_size as usize;
    let mut record = [0u8; WFP_CALLOUT_RECORD_MAX];
    let mut rows = Vec::new();
    for index in 0..capacity {
        let Some(offset) = index.checked_mul(layout.entry_size) else {
            break;
        };
        let Some(entry) = table.checked_add(offset) else {
            break;
        };
        if !read_kernel(entry, &mut record[..entry_size]) {
            break;
        }
        let slice = &record[..entry_size];
        let state = le_u32_at(slice, layout.state_offset as usize).unwrap_or(0);
        let allocated = slice[layout.allocated_offset as usize];
        if state == 0 && allocated == 0 {
            continue;
        }
        let kind = le_u32_at(slice, layout.type_offset as usize).unwrap_or(u32::MAX);
        if kind > 4 {
            continue;
        }
        let (classify_offset, alternate_offset) = if kind == 3 {
            (layout.fast_classify_offset, layout.classify_offset)
        } else {
            (layout.classify_offset, layout.fast_classify_offset)
        };
        let mut classify = le_u64_at(slice, classify_offset as usize).unwrap_or(0);
        if classify < KERNEL_POINTER_MIN {
            classify = le_u64_at(slice, alternate_offset as usize).unwrap_or(0);
        }
        let notify = le_u64_at(slice, layout.notify_offset as usize).unwrap_or(0);
        let flow_delete = le_u64_at(slice, layout.flow_delete_offset as usize).unwrap_or(0);
        if classify < KERNEL_POINTER_MIN
            && notify < KERNEL_POINTER_MIN
            && flow_delete < KERNEL_POINTER_MIN
        {
            continue;
        }
        let primary = if classify >= KERNEL_POINTER_MIN {
            classify
        } else if notify >= KERNEL_POINTER_MIN {
            notify
        } else {
            flow_delete
        };
        if rows.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        rows.push(WfpCalloutRow {
            id: index as u32,
            entry,
            classify,
            notify,
            flow_delete,
            primary,
            state,
        });
    }
    Ok(rows)
}

pub fn remove_wfp_callout(callout_id: u32, expected_entry: u64) -> Result<u32, NTSTATUS> {
    if callout_id == 0 || callout_id > MAX_WFP_CALLOUTS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let netio_base = snapshot
        .find_base_by_stem("netio")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let rows = collect_wfp_callout_rows(netio_base)?;
    let row = rows
        .iter()
        .find(|row| row.id == callout_id)
        .ok_or(STATUS_NOT_FOUND)?;
    if expected_entry != 0 && row.entry != expected_entry {
        return Err(STATUS_REVISION_MISMATCH);
    }
    type FwpsCalloutUnregisterById0Fn = unsafe extern "system" fn(u32) -> NTSTATUS;
    let unregister = crate::offset_context::resolve_export_fn::<FwpsCalloutUnregisterById0Fn>(
        offset_module::FWPKCLNT,
        &snapshot,
        b"FwpsCalloutUnregisterById0",
    )
    .ok_or(STATUS_NOT_SUPPORTED)?;
    let status = unsafe { unregister(callout_id) };
    if status < 0 {
        return Err(status);
    }
    Ok(1)
}

fn valid_kernel_range(address: u64, width: u64) -> Option<u64> {
    if address < KERNEL_POINTER_MIN {
        return None;
    }
    let end = address.checked_add(width)?;
    (end > address).then_some(end)
}

fn direct_read_u8(address: u64) -> Option<u8> {
    valid_kernel_range(address, 1)?;
    Some(unsafe { core::ptr::read_unaligned(address as *const u8) })
}

fn direct_read_u32(address: u64) -> Option<u32> {
    valid_kernel_range(address, 4)?;
    Some(unsafe { core::ptr::read_unaligned(address as *const u32) })
}

fn direct_read_u64(address: u64) -> Option<u64> {
    valid_kernel_range(address, 8)?;
    Some(unsafe { core::ptr::read_unaligned(address as *const u64) })
}

fn direct_write_u32(address: u64, value: u32) -> Option<()> {
    valid_kernel_range(address, 4)?;
    unsafe {
        core::ptr::write_volatile(address as *mut u32, value);
    }
    Some(())
}

fn delay_wfp_poll() {
    let interval: i64 = -10_000;
    unsafe {
        KeDelayExecutionThread(0, 0, &interval);
    }
}

pub fn set_wfp_callout_enabled(
    callout_id: u32,
    expected_entry: u64,
    enabled: bool,
) -> Result<u32, NTSTATUS> {
    use crate::offset_manifest as m;
    const STATUS_TIMEOUT: NTSTATUS = 0x0000_0102u32 as i32;
    type AcquireWriteEngineLockFn =
        unsafe extern "system" fn(*mut c_void, u32) -> NTSTATUS;
    type ReleaseFastWriteLockFn = unsafe extern "system" fn(*mut c_void, *mut c_void);
    if callout_id == 0 || callout_id > MAX_WFP_CALLOUTS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let netio_base = snapshot
        .find_base_by_stem("netio")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_wfp_callout_layout()?;
    let global_symbol = bound_data_symbol_for(
        offset_module::NETIO,
        netio_base,
        m::WFP_GLOBAL_POINTER_SLOT,
        8,
    )?;
    let acquire_address = bound_code_symbol_for(
        offset_module::NETIO,
        netio_base,
        m::NETIO_ACQUIRE_WRITE_ENGINE_LOCK_SLOT,
        16,
    )?;
    let release_address = bound_code_symbol_for(
        offset_module::NETIO,
        netio_base,
        m::NETIO_RELEASE_FAST_WRITE_LOCK_SLOT,
        16,
    )?;
    let acquire: AcquireWriteEngineLockFn =
        unsafe { core::mem::transmute::<u64, AcquireWriteEngineLockFn>(acquire_address) };
    let release: ReleaseFastWriteLockFn =
        unsafe { core::mem::transmute::<u64, ReleaseFastWriteLockFn>(release_address) };
    let global = read_kernel_u64_checked(global_symbol).ok_or(STATUS_UNSUCCESSFUL)?;
    if global < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let lock_holder = global
        .checked_add(layout.fast_lock_offset)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut cookie = [0u64; 4];
    let acquire_lock = |cookie: &mut [u64; 4]| -> Result<(), NTSTATUS> {
        let status = unsafe { acquire(cookie.as_mut_ptr().cast(), 0) };
        if status < 0 {
            Err(status)
        } else {
            Ok(())
        }
    };
    let release_lock = |cookie: &mut [u64; 4]| {
        unsafe {
            release(lock_holder as *mut c_void, cookie.as_mut_ptr().cast());
        }
    };
    let desired_state = u32::from(enabled);
    acquire_lock(&mut cookie)?;
    let first = (|| -> Result<u32, NTSTATUS> {
        let count = global
            .checked_add(layout.count_offset)
            .and_then(direct_read_u32)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        if callout_id >= count {
            return Err(STATUS_NOT_FOUND);
        }
        let table = global
            .checked_add(layout.table_offset)
            .and_then(direct_read_u64)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        if table < KERNEL_POINTER_MIN {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let entry = table
            .checked_add(
                (callout_id as u64)
                    .checked_mul(layout.entry_size)
                    .ok_or(STATUS_UNSUCCESSFUL)?,
            )
            .ok_or(STATUS_UNSUCCESSFUL)?;
        if expected_entry != 0 && entry != expected_entry {
            return Err(STATUS_REVISION_MISMATCH);
        }
        let allocated = direct_read_u8(
            entry
                .checked_add(layout.allocated_offset)
                .ok_or(STATUS_UNSUCCESSFUL)?,
        )
        .ok_or(STATUS_UNSUCCESSFUL)?;
        if allocated == 0 {
            return Err(STATUS_NOT_FOUND);
        }
        let deleting = direct_read_u32(
            entry
                .checked_add(layout.deleting_offset)
                .ok_or(STATUS_UNSUCCESSFUL)?,
        )
        .ok_or(STATUS_UNSUCCESSFUL)?;
        if deleting != 0 {
            return Err(STATUS_NOT_FOUND);
        }
        let state = direct_read_u32(
            entry
                .checked_add(layout.state_offset)
                .ok_or(STATUS_UNSUCCESSFUL)?,
        )
        .ok_or(STATUS_UNSUCCESSFUL)?;
        if (state != 0) == enabled {
            return Ok(0);
        }
        let state_address = entry
            .checked_add(layout.state_offset)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        if direct_write_u32(state_address, desired_state).is_none() {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let verified = direct_read_u32(state_address).ok_or(STATUS_UNSUCCESSFUL)?;
        if verified != desired_state {
            return Err(STATUS_UNSUCCESSFUL);
        }
        Ok(1)
    })();
    release_lock(&mut cookie);
    first?;
    if !enabled {
        for attempt in 0..5000u32 {
            if attempt != 0 {
                delay_wfp_poll();
            }
            acquire_lock(&mut cookie)?;
            let refs = (|| -> Result<Option<u32>, NTSTATUS> {
                let count = global
                    .checked_add(layout.count_offset)
                    .and_then(direct_read_u32)
                    .ok_or(STATUS_UNSUCCESSFUL)?;
                if callout_id >= count {
                    return Ok(None);
                }
                let table = global
                    .checked_add(layout.table_offset)
                    .and_then(direct_read_u64)
                    .ok_or(STATUS_UNSUCCESSFUL)?;
                if table < KERNEL_POINTER_MIN {
                    return Ok(None);
                }
                let entry = table
                    .checked_add(
                        (callout_id as u64)
                            .checked_mul(layout.entry_size)
                            .ok_or(STATUS_UNSUCCESSFUL)?,
                    )
                    .ok_or(STATUS_UNSUCCESSFUL)?;
                if expected_entry != 0 && entry != expected_entry {
                    return Ok(None);
                }
                let allocated = direct_read_u8(
                    entry
                        .checked_add(layout.allocated_offset)
                        .ok_or(STATUS_UNSUCCESSFUL)?,
                )
                .ok_or(STATUS_UNSUCCESSFUL)?;
                if allocated == 0 {
                    return Ok(None);
                }
                let state = direct_read_u32(
                    entry
                        .checked_add(layout.state_offset)
                        .ok_or(STATUS_UNSUCCESSFUL)?,
                )
                .ok_or(STATUS_UNSUCCESSFUL)?;
                if state != 0 {
                    return Ok(None);
                }
                let refs = direct_read_u32(
                    entry
                        .checked_add(layout.refcount_offset)
                        .ok_or(STATUS_UNSUCCESSFUL)?,
                )
                .ok_or(STATUS_UNSUCCESSFUL)?;
                Ok(Some(refs))
            })();
            release_lock(&mut cookie);
            match refs? {
                None | Some(0) => return Ok(1),
                Some(_) if attempt + 1 >= 5000 => return Err(STATUS_TIMEOUT),
                Some(_) => {}
            }
        }
    }
    Ok(1)
}

pub(super) fn render_wfp_callouts_page(
    rows: &[WfpCalloutRow],
    cursor: u32,
    limit: u32,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::WFP_CALLOUTS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(10);
        out.push_cell_fmt(format_args!("{}", row.id));
        out.push_cell_fmt(format_args!("0x{:016X}", row.entry));
        if row.classify >= KERNEL_POINTER_MIN {
            out.push_cell_fmt(format_args!("0x{:016X}", row.classify));
        } else {
            out.push_table_cell("-");
        }
        if row.notify >= KERNEL_POINTER_MIN {
            out.push_cell_fmt(format_args!("0x{:016X}", row.notify));
        } else {
            out.push_table_cell("-");
        }
        if row.flow_delete >= KERNEL_POINTER_MIN {
            out.push_cell_fmt(format_args!("0x{:016X}", row.flow_delete));
        } else {
            out.push_table_cell("-");
        }
        write_module_path_row_cell(&mut out, snapshot.find_by_address(row.primary));
        out.push_table_cell("-");
        out.push_table_cell("-");
        out.push_table_cell("-");
        if row.state == 0 {
            out.push_table_cell("Disabled");
        } else {
            out.push_table_cell("Enabled");
        }
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::WFP_CALLOUTS,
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

pub(super) struct NdisLayout {
    filter_size: u32,
    miniport_size: u32,
    unicode_size: u32,
    unicode_length: u64,
    unicode_buffer: u64,
    filter_next: (u64, u32),
    filter_miniport: (u64, u32),
    filter_driver: (u64, u32),
    filter_friendly_name: (u64, u32),
    filter_state: (u64, u32),
    filter_if_index: (u64, u32),
    filter_context: (u64, u32),
    filter_send_handler: (u64, u32),
    filter_receive_handler: (u64, u32),
    filter_driver_image: (u64, u32),
    filter_driver_driver_object: (u64, u32),
    miniport_next: (u64, u32),
    miniport_name: (u64, u32),
    miniport_adapter_name: (u64, u32),
    miniport_driver_handle: (u64, u32),
    miniport_context: (u64, u32),
    miniport_state: (u64, u32),
    miniport_if_index: (u64, u32),
    mdriver_image: (u64, u32),
    mdriver_service: (u64, u32),
    mdriver_driver_object: (u64, u32),
    protocol_next: (u64, u32),
    protocol_name: (u64, u32),
    protocol_image: (u64, u32),
    protocol_associated_driver: (u64, u32),
    protocol_context: (u64, u32),
    protocol_flags: (u64, u32),
    filter_send_callback: (u64, u32),
    filter_receive_callback: (u64, u32),
    filter_next_send_handler: (u64, u32),
    filter_next_send_context: (u64, u32),
    filter_next_indicate_handler: (u64, u32),
    filter_next_indicate_context: (u64, u32),
    miniport_next_send_handler: (u64, u32),
    miniport_next_send_context: (u64, u32),
    miniport_next_indicate_handler: (u64, u32),
    miniport_next_indicate_context: (u64, u32),
}

pub(super) struct NdisRow {
    kind: &'static str,
    block: u64,
    next: u64,
    related: u64,
    driver_path: String,
    state: Option<u32>,
    if_index: Option<u32>,
    name: String,
}

pub(super) fn bound_field_checked(
    module_id: u32,
    slot_id: u32,
    expected_width: u32,
    struct_size: u32,
) -> Result<(u64, u32), NTSTATUS> {
    let (offset, width) = bound_field_for(module_id, slot_id)?;
    if width != expected_width || !range_fits(offset, expected_width as u64, struct_size as u64) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok((offset, width))
}

pub(super) fn load_ndis_layout() -> Result<NdisLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let module_id = offset_module::NDIS;
    let unicode_size = bound_struct_size_for(module_id, m::NDIS_UNICODE_STRING_SIZE_SLOT)?;
    if !(16..=0x40).contains(&unicode_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let unicode_length = bound_field_checked(
        module_id,
        m::NDIS_UNICODE_STRING_LENGTH_SLOT,
        2,
        unicode_size,
    )?;
    let unicode_buffer = bound_field_checked(
        module_id,
        m::NDIS_UNICODE_STRING_BUFFER_SLOT,
        8,
        unicode_size,
    )?;
    let filter_size = bound_struct_size_for(module_id, m::NDIS_FILTER_BLOCK_SIZE_SLOT)?;
    if !(0x40..=0x2000).contains(&filter_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let filter_next = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_NEXT_GLOBAL_FILTER_SLOT,
        8,
        filter_size,
    )?;
    let filter_miniport = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_MINIPORT_SLOT,
        8,
        filter_size,
    )?;
    let filter_driver = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_FILTER_DRIVER_SLOT,
        8,
        filter_size,
    )?;
    let filter_friendly_name = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_FRIENDLY_NAME_SLOT,
        8,
        filter_size,
    )?;
    let filter_state = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_STATE_SLOT,
        1,
        filter_size,
    )?;
    let filter_if_index = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_IF_INDEX_SLOT,
        4,
        filter_size,
    )?;
    let filter_context = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_CONTEXT_SLOT,
        8,
        filter_size,
    )?;
    let filter_send_handler = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_SEND_HANDLER_SLOT,
        8,
        filter_size,
    )?;
    let filter_receive_handler = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_RECEIVE_HANDLER_SLOT,
        8,
        filter_size,
    )?;
    let filter_driver_size =
        bound_struct_size_for(module_id, m::NDIS_FILTER_DRIVER_BLOCK_SIZE_SLOT)?;
    if !(0x40..=0x1000).contains(&filter_driver_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let filter_driver_image = bound_field_checked(
        module_id,
        m::NDIS_FILTER_DRIVER_BLOCK_IMAGE_NAME_SLOT,
        16,
        filter_driver_size,
    )?;
    let filter_driver_driver_object = bound_field_checked(
        module_id,
        m::NDIS_FILTER_DRIVER_BLOCK_DRIVER_OBJECT_SLOT,
        8,
        filter_driver_size,
    )?;
    let miniport_size = bound_struct_size_for(module_id, m::NDIS_MINIPORT_BLOCK_SIZE_SLOT)?;
    if !(0x1000..=0x4000).contains(&miniport_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let miniport_next = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_BLOCK_NEXT_GLOBAL_MINIPORT_SLOT,
        8,
        miniport_size,
    )?;
    let miniport_name = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_BLOCK_MINIPORT_NAME_SLOT,
        16,
        miniport_size,
    )?;
    let miniport_adapter_name = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_BLOCK_ADAPTER_NAME_SLOT,
        8,
        miniport_size,
    )?;
    let miniport_driver_handle = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_BLOCK_DRIVER_HANDLE_SLOT,
        8,
        miniport_size,
    )?;
    let miniport_context = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_BLOCK_CONTEXT_SLOT,
        8,
        miniport_size,
    )?;
    let miniport_state = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_BLOCK_STATE_SLOT,
        4,
        miniport_size,
    )?;
    let miniport_if_index = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_BLOCK_IF_INDEX_SLOT,
        4,
        miniport_size,
    )?;
    let mdriver_size = bound_struct_size_for(module_id, m::NDIS_M_DRIVER_BLOCK_SIZE_SLOT)?;
    if !(0x100..=0x2000).contains(&mdriver_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let mdriver_image = bound_field_checked(
        module_id,
        m::NDIS_M_DRIVER_BLOCK_IMAGE_NAME_SLOT,
        16,
        mdriver_size,
    )?;
    let mdriver_service = bound_field_checked(
        module_id,
        m::NDIS_M_DRIVER_BLOCK_SERVICE_NAME_SLOT,
        16,
        mdriver_size,
    )?;
    let mdriver_driver_object = bound_field_checked(
        module_id,
        m::NDIS_M_DRIVER_BLOCK_DRIVER_OBJECT_SLOT,
        8,
        mdriver_size,
    )?;
    let protocol_size = bound_struct_size_for(module_id, m::NDIS_PROTOCOL_BLOCK_SIZE_SLOT)?;
    if !(0x100..=0x2000).contains(&protocol_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let protocol_next = bound_field_checked(
        module_id,
        m::NDIS_PROTOCOL_BLOCK_NEXT_PROTOCOL_SLOT,
        8,
        protocol_size,
    )?;
    let protocol_name = bound_field_checked(
        module_id,
        m::NDIS_PROTOCOL_BLOCK_NAME_SLOT,
        16,
        protocol_size,
    )?;
    let protocol_image = bound_field_checked(
        module_id,
        m::NDIS_PROTOCOL_BLOCK_IMAGE_NAME_SLOT,
        16,
        protocol_size,
    )?;
    let protocol_associated_driver = bound_field_checked(
        module_id,
        m::NDIS_PROTOCOL_BLOCK_ASSOCIATED_DRIVER_SLOT,
        8,
        protocol_size,
    )?;
    let protocol_context = bound_field_checked(
        module_id,
        m::NDIS_PROTOCOL_BLOCK_CONTEXT_SLOT,
        8,
        protocol_size,
    )?;
    let protocol_flags = bound_field_checked(
        module_id,
        m::NDIS_PROTOCOL_BLOCK_FLAGS_SLOT,
        4,
        protocol_size,
    )?;
    let filter_send_callback = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_SEND_CALLBACK_SLOT,
        8,
        filter_size,
    )?;
    let filter_receive_callback = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_RECEIVE_CALLBACK_SLOT,
        8,
        filter_size,
    )?;
    let filter_next_send_handler = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_NEXT_SEND_HANDLER_SLOT,
        8,
        filter_size,
    )?;
    let filter_next_send_context = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_NEXT_SEND_CONTEXT_SLOT,
        8,
        filter_size,
    )?;
    let filter_next_indicate_handler = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_NEXT_INDICATE_HANDLER_SLOT,
        8,
        filter_size,
    )?;
    let filter_next_indicate_context = bound_field_checked(
        module_id,
        m::NDIS_FILTER_BLOCK_NEXT_INDICATE_CONTEXT_SLOT,
        8,
        filter_size,
    )?;
    let miniport_size = bound_struct_size_for(module_id, m::NDIS_MINIPORT_BLOCK_SIZE_SLOT)?;
    let miniport_next_send_handler = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_NEXT_SEND_HANDLER_SLOT,
        8,
        miniport_size,
    )?;
    let miniport_next_send_context = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_NEXT_SEND_CONTEXT_SLOT,
        8,
        miniport_size,
    )?;
    let miniport_next_indicate_handler = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_NEXT_INDICATE_HANDLER_SLOT,
        8,
        miniport_size,
    )?;
    let miniport_next_indicate_context = bound_field_checked(
        module_id,
        m::NDIS_MINIPORT_NEXT_INDICATE_CONTEXT_SLOT,
        8,
        miniport_size,
    )?;
    Ok(NdisLayout {
        filter_size,
        miniport_size,
        unicode_size,
        unicode_length: unicode_length.0,
        unicode_buffer: unicode_buffer.0,
        filter_next,
        filter_miniport,
        filter_driver,
        filter_friendly_name,
        filter_state,
        filter_if_index,
        filter_context,
        filter_send_handler,
        filter_receive_handler,
        filter_driver_image,
        filter_driver_driver_object,
        miniport_next,
        miniport_name,
        miniport_adapter_name,
        miniport_driver_handle,
        miniport_context,
        miniport_state,
        miniport_if_index,
        mdriver_image,
        mdriver_service,
        mdriver_driver_object,
        protocol_next,
        protocol_name,
        protocol_image,
        protocol_associated_driver,
        protocol_context,
        protocol_flags,
        filter_send_callback,
        filter_receive_callback,
        filter_next_send_handler,
        filter_next_send_context,
        filter_next_indicate_handler,
        filter_next_indicate_context,
        miniport_next_send_handler,
        miniport_next_send_context,
        miniport_next_indicate_handler,
        miniport_next_indicate_context,
    })
}

pub(super) fn read_ndis_unicode_at(address: u64, layout: &NdisLayout) -> Option<String> {
    if address < KERNEL_POINTER_MIN {
        return None;
    }
    let header_size = layout.unicode_size as usize;
    let mut header = [0u8; 0x40];
    if header_size > header.len() || !read_kernel(address, &mut header[..header_size]) {
        return None;
    }
    let length = le_u16_at(&header[..header_size], layout.unicode_length as usize)? as usize;
    let buffer = le_u64_at(&header[..header_size], layout.unicode_buffer as usize)?;
    if length == 0 || buffer < KERNEL_POINTER_MIN {
        return None;
    }
    let units = (length / 2).min(MAX_NDIS_STRING_UNITS);
    if units == 0 {
        return None;
    }
    let mut bytes = [0u8; MAX_NDIS_STRING_UNITS * 2];
    if !read_kernel(buffer, &mut bytes[..units * 2]) {
        return None;
    }
    let mut units_buf = [0u16; MAX_NDIS_STRING_UNITS];
    let mut count = 0usize;
    for index in 0..units {
        let unit = u16::from_le_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
        if unit == 0 {
            break;
        }
        units_buf[count] = unit;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    let mut text = String::new();
    if text.try_reserve(count).is_err() {
        return None;
    }
    for ch in core::char::decode_utf16(units_buf[..count].iter().copied()) {
        text.push(ch.unwrap_or(core::char::REPLACEMENT_CHARACTER));
    }
    let trimmed = text.trim_matches(|ch: char| ch == '\0' || ch.is_whitespace());
    if trimmed.is_empty() {
        None
    } else {
        Some(String::from(trimmed))
    }
}

pub(super) fn ndis_unicode_at(block: u64, field_offset: u64, layout: &NdisLayout) -> String {
    block
        .checked_add(field_offset)
        .and_then(|address| read_ndis_unicode_at(address, layout))
        .unwrap_or_else(|| String::from("-"))
}

pub(super) fn ndis_unicode_ptr(block: u64, field_offset: u64, layout: &NdisLayout) -> String {
    let pointer = block
        .checked_add(field_offset)
        .and_then(read_kernel_u64_checked)
        .unwrap_or(0);
    if pointer < KERNEL_POINTER_MIN {
        return String::from("-");
    }
    read_ndis_unicode_at(pointer, layout).unwrap_or_else(|| String::from("-"))
}

pub(super) fn ndis_field_u64(block: u64, field: (u64, u32)) -> u64 {
    if field.1 != 8 {
        return 0;
    }
    block
        .checked_add(field.0)
        .and_then(read_kernel_u64_checked)
        .unwrap_or(0)
}

pub(super) fn ndis_field_u32(block: u64, field: (u64, u32)) -> Option<u32> {
    let address = block.checked_add(field.0)?;
    match field.1 {
        1 => {
            let mut bytes = [0u8; 1];
            read_kernel(address, &mut bytes).then(|| u32::from(bytes[0]))
        }
        4 => {
            let mut bytes = [0u8; 4];
            read_kernel(address, &mut bytes).then(|| u32::from_le_bytes(bytes))
        }
        _ => None,
    }
}

pub(super) fn read_ndis_list_head(ndis_base: u64, slot_id: u32) -> Result<u64, NTSTATUS> {
    let symbol = bound_data_symbol_for(offset_module::NDIS, ndis_base, slot_id, 8)?;
    read_kernel_u64_checked(symbol).ok_or(STATUS_UNSUCCESSFUL)
}

pub(super) fn collect_ndis_rows(ndis_base: u64, layout: &NdisLayout) -> Result<Vec<NdisRow>, NTSTATUS> {
    use crate::offset_manifest as m;
    let mut rows: Vec<NdisRow> = Vec::new();

    let mut current = read_ndis_list_head(ndis_base, m::NDIS_GLOBAL_FILTER_LIST_SLOT)?;
    let mut seen: Vec<u64> = Vec::new();
    let mut guard = 0u32;
    while current != 0 {
        if current < KERNEL_POINTER_MIN
            || current & 7 != 0
            || guard >= MAX_NDIS_BLOCKS_PER_LIST
            || rows.len() >= MAX_NDIS_ROWS
            || seen.contains(&current)
        {
            break;
        }
        guard += 1;
        seen.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        seen.push(current);
        let next = ndis_field_u64(current, layout.filter_next);
        let miniport = ndis_field_u64(current, layout.filter_miniport);
        let driver_block = ndis_field_u64(current, layout.filter_driver);
        let state = ndis_field_u32(current, layout.filter_state);
        let if_index = ndis_field_u32(current, layout.filter_if_index);
        let name = ndis_unicode_ptr(current, layout.filter_friendly_name.0, layout);
        let driver_path = if driver_block >= KERNEL_POINTER_MIN {
            ndis_unicode_at(driver_block, layout.filter_driver_image.0, layout)
        } else {
            String::from("-")
        };
        rows.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rows.push(NdisRow {
            kind: "LWF Filter Block",
            block: current,
            next,
            related: miniport,
            driver_path,
            state,
            if_index,
            name,
        });
        current = next;
    }

    let mut seen: Vec<u64> = Vec::new();
    let mut current = read_ndis_list_head(ndis_base, m::NDIS_MINIPORT_LIST_SLOT)?;
    let mut guard = 0u32;
    while current != 0 {
        if current < KERNEL_POINTER_MIN
            || current & 7 != 0
            || guard >= MAX_NDIS_BLOCKS_PER_LIST
            || rows.len() >= MAX_NDIS_ROWS
            || seen.contains(&current)
        {
            break;
        }
        guard += 1;
        seen.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        seen.push(current);
        let next = ndis_field_u64(current, layout.miniport_next);
        let driver_block = ndis_field_u64(current, layout.miniport_driver_handle);
        let state = ndis_field_u32(current, layout.miniport_state);
        let if_index = ndis_field_u32(current, layout.miniport_if_index);
        let adapter_name = ndis_unicode_ptr(current, layout.miniport_adapter_name.0, layout);
        let name = if adapter_name != "-" {
            adapter_name
        } else {
            ndis_unicode_at(current, layout.miniport_name.0, layout)
        };
        let driver_path = if driver_block >= KERNEL_POINTER_MIN {
            let image = ndis_unicode_at(driver_block, layout.mdriver_image.0, layout);
            if image != "-" {
                image
            } else {
                ndis_unicode_at(driver_block, layout.mdriver_service.0, layout)
            }
        } else {
            String::from("-")
        };
        rows.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rows.push(NdisRow {
            kind: "Miniport Block",
            block: current,
            next,
            related: driver_block,
            driver_path,
            state,
            if_index,
            name,
        });
        current = next;
    }

    let mut seen: Vec<u64> = Vec::new();
    let mut current = read_ndis_list_head(ndis_base, m::NDIS_PROTOCOL_LIST_SLOT)?;
    let mut guard = 0u32;
    while current != 0 {
        if current < KERNEL_POINTER_MIN
            || current & 7 != 0
            || guard >= MAX_NDIS_BLOCKS_PER_LIST
            || rows.len() >= MAX_NDIS_ROWS
            || seen.contains(&current)
        {
            break;
        }
        guard += 1;
        seen.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        seen.push(current);
        let next = ndis_field_u64(current, layout.protocol_next);
        let associated = ndis_field_u64(current, layout.protocol_associated_driver);
        let driver_path = ndis_unicode_at(current, layout.protocol_image.0, layout);
        let name = ndis_unicode_at(current, layout.protocol_name.0, layout);
        rows.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rows.push(NdisRow {
            kind: "Protocol Block",
            block: current,
            next,
            related: associated,
            driver_path,
            state: None,
            if_index: None,
            name,
        });
        current = next;
    }

    Ok(rows)
}

pub(super) fn collect_ndis_snapshot() -> Result<Vec<NdisRow>, NTSTATUS> {
    let snapshot = ModuleSnapshot::capture()?;
    let ndis_base = snapshot
        .find_base_by_stem("ndis")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_ndis_layout()?;
    let mut rows = collect_ndis_rows(ndis_base, &layout)?;
    rows.sort_unstable_by_key(|row| (row.kind, row.block));
    Ok(rows)
}

pub(super) fn render_ndis_page(rows: &[NdisRow], cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::NDIS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(10);
        out.push_table_cell(row.kind);
        out.push_cell_fmt(format_args!("0x{:016X}", row.block));
        if row.next >= KERNEL_POINTER_MIN {
            out.push_cell_fmt(format_args!("0x{:016X}", row.next));
        } else {
            out.push_table_cell("-");
        }
        if row.related >= KERNEL_POINTER_MIN {
            out.push_cell_fmt(format_args!("0x{:016X}", row.related));
        } else {
            out.push_table_cell("-");
        }
        out.push_table_cell(&row.driver_path);
        match row.state {
            Some(state) => {
                out.push_cell_fmt(format_args!("{} (0x{:X})", state, state));
            }
            None => {
                out.push_table_cell("-");
            }
        }
        match row.if_index {
            Some(index) => {
                out.push_cell_fmt(format_args!("{}", index));
            }
            None => {
                out.push_table_cell("-");
            }
        }
        out.push_table_cell(&row.name);
        out.push_table_cell("-");
        if is_ndis_filter_bypassed(row.block) {
            out.push_table_cell("已绕过");
        } else {
            out.push_table_cell("-");
        }
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::NDIS,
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

pub(super) fn build_wfp_callouts_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let netio_base = snapshot
        .find_base_by_stem("netio")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    WFP_CALLOUT_SNAPSHOT.with_snapshot(
        (table_id::WFP_CALLOUTS, 0),
        cursor == 0,
        || collect_wfp_callout_rows(netio_base),
        |rows| render_wfp_callouts_page(rows, cursor, limit, &snapshot),
    )
}

pub(super) fn build_ndis_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    NDIS_SNAPSHOT.with_snapshot(
        (table_id::NDIS, 0),
        cursor == 0,
        collect_ndis_snapshot,
        |rows| render_ndis_page(rows, cursor, limit),
    )
}

pub(super) fn ndis_pointer_text(value: u64) -> Result<String, NTSTATUS> {
    if value >= KERNEL_POINTER_MIN {
        format_to_string(format_args!("0x{:016X}", value))
    } else {
        try_string_from("-")
    }
}

pub(super) fn push_ndis_property(
    fields: &mut Vec<(&'static str, String)>,
    key: &'static str,
    value: String,
) -> Result<(), NTSTATUS> {
    fields
        .try_reserve(1)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    fields.push((key, value));
    Ok(())
}

pub fn handle_ndis_properties(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = NdisBlockRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != NdisBlockRequest::SIZE
        || request.flags != 0
        || request.block_address < KERNEL_POINTER_MIN
        || request.block_address & 7 != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let ndis_base = snapshot
        .find_base_by_stem("ndis")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_ndis_layout()?;
    let rows = collect_ndis_rows(ndis_base, &layout)?;
    let expected_kind = match request.block_type {
        ndis_block_kind::FILTER => "LWF Filter Block",
        ndis_block_kind::MINIPORT => "Miniport Block",
        ndis_block_kind::PROTOCOL => "Protocol Block",
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    if !rows
        .iter()
        .any(|row| row.block == request.block_address && row.kind == expected_kind)
    {
        return Err(STATUS_NOT_FOUND);
    }
    let block = request.block_address;
    let mut fields: Vec<(&'static str, String)> = Vec::new();
    match request.block_type {
        ndis_block_kind::FILTER => {
            let miniport = ndis_field_u64(block, layout.filter_miniport);
            let driver_block = ndis_field_u64(block, layout.filter_driver);
            let context = ndis_field_u64(block, layout.filter_context);
            let send_handler = ndis_field_u64(block, layout.filter_send_handler);
            let receive_handler = ndis_field_u64(block, layout.filter_receive_handler);
            let driver_object = if driver_block >= KERNEL_POINTER_MIN {
                ndis_field_u64(driver_block, layout.filter_driver_driver_object)
            } else {
                0
            };
            let friendly_name = ndis_unicode_ptr(block, layout.filter_friendly_name.0, &layout);
            push_ndis_property(&mut fields, "友好名称", friendly_name)?;
            push_ndis_property(&mut fields, "上下文", ndis_pointer_text(context)?)?;
            push_ndis_property(&mut fields, "驱动对象", ndis_pointer_text(driver_object)?)?;
            push_ndis_property(
                &mut fields,
                "Filter Driver Block",
                ndis_pointer_text(driver_block)?,
            )?;
            push_ndis_property(&mut fields, "Miniport Block", ndis_pointer_text(miniport)?)?;
            push_ndis_property(
                &mut fields,
                "发送处理函数",
                ndis_pointer_text(send_handler)?,
            )?;
            push_ndis_property(
                &mut fields,
                "接收处理函数",
                ndis_pointer_text(receive_handler)?,
            )?;
            let send_callback = ndis_field_u64(block, layout.filter_send_callback);
            let receive_callback = ndis_field_u64(block, layout.filter_receive_callback);
            push_ndis_property(&mut fields, "发送回调", ndis_pointer_text(send_callback)?)?;
            push_ndis_property(
                &mut fields,
                "接收回调",
                ndis_pointer_text(receive_callback)?,
            )?;
            push_ndis_property(
                &mut fields,
                "绕过状态",
                String::from(if is_ndis_filter_bypassed(block) {
                    "已绕过"
                } else {
                    "正常"
                }),
            )?;
            let (send_calls, receive_calls) = ndis_bypass_counters();
            push_ndis_property(
                &mut fields,
                "发送绕过计数",
                format_to_string(format_args!("{}", send_calls))?,
            )?;
            push_ndis_property(
                &mut fields,
                "接收绕过计数",
                format_to_string(format_args!("{}", receive_calls))?,
            )?;
        }
        ndis_block_kind::MINIPORT => {
            let driver_block = ndis_field_u64(block, layout.miniport_driver_handle);
            let context = ndis_field_u64(block, layout.miniport_context);
            let name = ndis_unicode_at(block, layout.miniport_name.0, &layout);
            let friendly_name = ndis_unicode_ptr(block, layout.miniport_adapter_name.0, &layout);
            let driver_object = if driver_block >= KERNEL_POINTER_MIN {
                ndis_field_u64(driver_block, layout.mdriver_driver_object)
            } else {
                0
            };
            let service_name = if driver_block >= KERNEL_POINTER_MIN {
                ndis_unicode_at(driver_block, layout.mdriver_service.0, &layout)
            } else {
                String::from("-")
            };
            if name != "-" {
                push_ndis_property(&mut fields, "名称", name)?;
            }
            push_ndis_property(&mut fields, "友好名称", friendly_name)?;
            push_ndis_property(&mut fields, "上下文", ndis_pointer_text(context)?)?;
            push_ndis_property(&mut fields, "驱动对象", ndis_pointer_text(driver_object)?)?;
            if service_name != "-" {
                push_ndis_property(&mut fields, "驱动服务", service_name)?;
            }
        }
        ndis_block_kind::PROTOCOL => {
            let context = ndis_field_u64(block, layout.protocol_context);
            let flags = ndis_field_u32(block, layout.protocol_flags).unwrap_or(0);
            let associated = ndis_field_u64(block, layout.protocol_associated_driver);
            let driver_object = if associated >= KERNEL_POINTER_MIN {
                ndis_field_u64(associated, layout.mdriver_driver_object)
            } else {
                0
            };
            let service_name = if associated >= KERNEL_POINTER_MIN {
                ndis_unicode_at(associated, layout.mdriver_service.0, &layout)
            } else {
                String::from("-")
            };
            push_ndis_property(&mut fields, "上下文", ndis_pointer_text(context)?)?;
            push_ndis_property(
                &mut fields,
                "标志",
                format_to_string(format_args!("0x{:08X}", flags))?,
            )?;
            push_ndis_property(&mut fields, "驱动对象", ndis_pointer_text(driver_object)?)?;
            if service_name != "-" {
                push_ndis_property(&mut fields, "驱动服务", service_name)?;
            }
        }
        _ => return Err(STATUS_INVALID_PARAMETER),
    }
    let total = fields.len() as u32;
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(0, total, 0, total))?;
    for (key, value) in &fields {
        out.begin_table_row(2);
        out.push_table_cell(key);
        out.push_table_cell(value);
    }
    let header = table_header(0, total, 0, total);
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}



// --- NDIS lightweight-filter bypass control ---------------------------------

const NDIS_BYPASS_MAX: usize = 16;
const NDIS_BYPASS_FREE: u32 = 0;
const NDIS_BYPASS_ACTIVE: u32 = 1;
const NDIS_BYPASS_MAX_PATCHES: usize = 16;
const NDIS_BYPASS_PATCH_TARGET_SEND: u32 = 1;
const NDIS_BYPASS_PATCH_TARGET_RECEIVE: u32 = 2;
const NDIS_BYPASS_PATCH_CHAIN: u32 = 3;

extern "system" {
    fn ExAcquireSpinLockExclusive(lock: *mut i32) -> u8;
    fn ExReleaseSpinLockExclusive(lock: *mut i32, old_irql: u8);
}

#[repr(C, align(4))]
struct BypassSpinLock(UnsafeCell<i32>);

unsafe impl Sync for BypassSpinLock {}

impl BypassSpinLock {
    const fn new() -> Self {
        Self(UnsafeCell::new(0))
    }
}

use core::cell::UnsafeCell;

struct NdisBypassPatch {
    field: AtomicU64,
    owner: AtomicU64,
    original: AtomicU64,
    kind: AtomicU32,
}

impl NdisBypassPatch {
    const fn new() -> Self {
        Self {
            field: AtomicU64::new(0),
            owner: AtomicU64::new(0),
            original: AtomicU64::new(0),
            kind: AtomicU32::new(0),
        }
    }
}

struct NdisBypassEntry {
    state: AtomicU32,
    block: AtomicU64,
    context: AtomicU64,
    patch_count: AtomicU32,
    patches: [NdisBypassPatch; NDIS_BYPASS_MAX_PATCHES],
}

impl NdisBypassEntry {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(NDIS_BYPASS_FREE),
            block: AtomicU64::new(0),
            context: AtomicU64::new(0),
            patch_count: AtomicU32::new(0),
            patches: [const { NdisBypassPatch::new() }; NDIS_BYPASS_MAX_PATCHES],
        }
    }
}

static NDIS_BYPASS_LOCK: BypassSpinLock = BypassSpinLock::new();
static NDIS_BYPASS: [NdisBypassEntry; NDIS_BYPASS_MAX] =
    [const { NdisBypassEntry::new() }; NDIS_BYPASS_MAX];
static NDIS_FSEND_FN: AtomicU64 = AtomicU64::new(0);
static NDIS_FINDICATE_FN: AtomicU64 = AtomicU64::new(0);
static NDIS_BYPASS_SEND_CALLS: AtomicU64 = AtomicU64::new(0);
static NDIS_BYPASS_RECEIVE_CALLS: AtomicU64 = AtomicU64::new(0);

type NdisFSendNetBufferListsFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, u32, u32);
type NdisFIndicateReceiveNetBufferListsFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, u32, u32, u32);

fn bypass_lock() -> u8 {
    unsafe { ExAcquireSpinLockExclusive(NDIS_BYPASS_LOCK.0.get()) }
}

fn bypass_unlock(irql: u8) {
    unsafe { ExReleaseSpinLockExclusive(NDIS_BYPASS_LOCK.0.get(), irql) }
}

fn bypass_read_u64(address: u64) -> Option<u64> {
    if address < KERNEL_POINTER_MIN || address & 7 != 0 {
        return None;
    }
    Some(unsafe { core::ptr::read_volatile(address as *const u64) })
}

fn bypass_write_u64(address: u64, value: u64) -> bool {
    if address < KERNEL_POINTER_MIN || address & 7 != 0 {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(address as *mut u64, value);
        core::ptr::read_volatile(address as *const u64) == value
    }
}

fn lookup_bypass_block(context: u64) -> Option<u64> {
    for entry in &NDIS_BYPASS {
        if entry.state.load(Ordering::Acquire) == NDIS_BYPASS_ACTIVE
            && entry.context.load(Ordering::Acquire) == context
        {
            let block = entry.block.load(Ordering::Acquire);
            if block != 0 {
                return Some(block);
            }
        }
    }
    None
}

unsafe extern "system" fn ndis_bypass_send(
    context: *mut c_void,
    buffers: *mut c_void,
    port: u32,
    flags: u32,
) {
    NDIS_BYPASS_SEND_CALLS.fetch_add(1, Ordering::Relaxed);
    let context_value = context as usize as u64;
    let Some(block) = lookup_bypass_block(context_value) else {
        return;
    };
    let function = NDIS_FSEND_FN.load(Ordering::Acquire);
    if function < KERNEL_POINTER_MIN {
        return;
    }
    let send: NdisFSendNetBufferListsFn = unsafe { core::mem::transmute(function) };
    unsafe {
        send(block as *mut c_void, buffers, port, flags);
    }
}

unsafe extern "system" fn ndis_bypass_receive(
    context: *mut c_void,
    buffers: *mut c_void,
    port: u32,
    count: u32,
    flags: u32,
) {
    NDIS_BYPASS_RECEIVE_CALLS.fetch_add(1, Ordering::Relaxed);
    let context_value = context as usize as u64;
    let Some(block) = lookup_bypass_block(context_value) else {
        return;
    };
    let function = NDIS_FINDICATE_FN.load(Ordering::Acquire);
    if function < KERNEL_POINTER_MIN {
        return;
    }
    let indicate: NdisFIndicateReceiveNetBufferListsFn =
        unsafe { core::mem::transmute(function) };
    unsafe {
        indicate(block as *mut c_void, buffers, port, count, flags);
    }
}

pub(crate) fn is_ndis_filter_bypassed(block: u64) -> bool {
    if block == 0 {
        return false;
    }
    let irql = bypass_lock();
    let mut found = false;
    for entry in &NDIS_BYPASS {
        if entry.state.load(Ordering::Relaxed) == NDIS_BYPASS_ACTIVE
            && entry.block.load(Ordering::Relaxed) == block
        {
            found = true;
            break;
        }
    }
    bypass_unlock(irql);
    found
}

pub(crate) fn ndis_bypass_counters() -> (u64, u64) {
    (
        NDIS_BYPASS_SEND_CALLS.load(Ordering::Relaxed),
        NDIS_BYPASS_RECEIVE_CALLS.load(Ordering::Relaxed),
    )
}

fn ndis_export(snapshot: &ModuleSnapshot, name: &[u8]) -> Result<u64, NTSTATUS> {
    let resolved = crate::offset_context::resolve_executable_export_address(
        offset_module::NDIS,
        snapshot,
        name,
    );
    let address = resolved.ok_or(STATUS_NOT_SUPPORTED)?;
    if address < KERNEL_POINTER_MIN {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(address)
}

fn ndis_filter_layout_and_snapshot() -> Result<
    (
        ModuleSnapshot,
        u64,
        NdisLayout,
        Vec<NdisRow>,
    ),
    NTSTATUS,
> {
    let snapshot = ModuleSnapshot::capture()?;
    let ndis_base = snapshot
        .find_base_by_stem("ndis")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    if !matches!(
        crate::offset_context::analyze_module_with_snapshot(offset_module::NDIS, &snapshot),
        crate::offset_context::ModuleAnalysis::Loaded(_)
    ) || !crate::offsets::binding_status_for_module_readonly(offset_module::NDIS).bound
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let layout = load_ndis_layout()?;
    let rows = collect_ndis_rows(ndis_base, &layout)?;
    Ok((snapshot, ndis_base, layout, rows))
}

fn push_patch(
    patches: &mut Vec<(u64, u64, u64, u32)>,
    owner: u64,
    offset: u64,
    struct_size: u32,
    original: u64,
    kind: u32,
) -> Result<(), NTSTATUS> {
    let end = offset.checked_add(8).ok_or(STATUS_INVALID_PARAMETER)?;
    if end > struct_size as u64 {
        klog_error!(
            "ndis bypass: patch offset=0x{:X} width=8 exceeds struct_size=0x{:X}",
            offset,
            struct_size
        );
        return Err(STATUS_NOT_SUPPORTED);
    }
    let field = owner
        .checked_add(offset)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if field < KERNEL_POINTER_MIN || field & 7 != 0 {
        klog_error!("ndis bypass: invalid patch field=0x{:X}", field);
        return Err(STATUS_INVALID_PARAMETER);
    }
    if patches.iter().any(|(existing, ..)| *existing == field) {
        klog_error!("ndis bypass: duplicate patch field=0x{:X}", field);
        return Err(STATUS_REVISION_MISMATCH);
    }
    patches.push((field, owner, original, kind));
    Ok(())
}

fn patch_field_list(
    layout: &NdisLayout,
    rows: &[NdisRow],
    target: u64,
    layout_context: u64,
    send_callback: u64,
    receive_callback: u64,
) -> Result<Vec<(u64, u64, u64, u32)>, NTSTATUS> {
    let mut patches: Vec<(u64, u64, u64, u32)> = Vec::new();
    if send_callback != 0 {
        push_patch(
            &mut patches,
            target,
            layout.filter_send_callback.0,
            layout.filter_size,
            send_callback,
            NDIS_BYPASS_PATCH_TARGET_SEND,
        )?;
    }
    if receive_callback != 0 {
        push_patch(
            &mut patches,
            target,
            layout.filter_receive_callback.0,
            layout.filter_size,
            receive_callback,
            NDIS_BYPASS_PATCH_TARGET_RECEIVE,
        )?;
    }
    for row in rows {
        if row.kind == "LWF Filter Block" && row.block != target {
            if send_callback != 0
                && ndis_field_u64(row.block, layout.filter_next_send_handler) == send_callback
                && ndis_field_u64(row.block, layout.filter_next_send_context) == layout_context
            {
                push_patch(
                    &mut patches,
                    row.block,
                    layout.filter_next_send_handler.0,
                    layout.filter_size,
                    send_callback,
                    NDIS_BYPASS_PATCH_CHAIN,
                )?;
            }
            if receive_callback != 0
                && ndis_field_u64(row.block, layout.filter_next_indicate_handler)
                    == receive_callback
                && ndis_field_u64(row.block, layout.filter_next_indicate_context)
                    == layout_context
            {
                push_patch(
                    &mut patches,
                    row.block,
                    layout.filter_next_indicate_handler.0,
                    layout.filter_size,
                    receive_callback,
                    NDIS_BYPASS_PATCH_CHAIN,
                )?;
            }
        } else if row.kind == "Miniport Block" {
            if send_callback != 0
                && ndis_field_u64(row.block, layout.miniport_next_send_handler) == send_callback
                && ndis_field_u64(row.block, layout.miniport_next_send_context) == layout_context
            {
                push_patch(
                    &mut patches,
                    row.block,
                    layout.miniport_next_send_handler.0,
                    layout.miniport_size,
                    send_callback,
                    NDIS_BYPASS_PATCH_CHAIN,
                )?;
            }
            if receive_callback != 0
                && ndis_field_u64(row.block, layout.miniport_next_indicate_handler)
                    == receive_callback
                && ndis_field_u64(row.block, layout.miniport_next_indicate_context)
                    == layout_context
            {
                push_patch(
                    &mut patches,
                    row.block,
                    layout.miniport_next_indicate_handler.0,
                    layout.miniport_size,
                    receive_callback,
                    NDIS_BYPASS_PATCH_CHAIN,
                )?;
            }
        }
    }
    Ok(patches)
}

pub(crate) fn set_ndis_filter_bypassed(
    block: u64,
    expected_send: u64,
    bypass: bool,
) -> Result<u32, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if block < KERNEL_POINTER_MIN || block & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (snapshot, _ndis_base, layout, rows) = ndis_filter_layout_and_snapshot()?;
    let filter_row = rows
        .iter()
        .find(|row| row.block == block && row.kind == "LWF Filter Block")
        .ok_or(STATUS_NOT_FOUND)?;
    let _ = filter_row;

    let context = ndis_field_u64(block, layout.filter_context);
    let send_callback = ndis_field_u64(block, layout.filter_send_callback);
    let receive_callback = ndis_field_u64(block, layout.filter_receive_callback);
    if context < KERNEL_POINTER_MIN {
        return Err(STATUS_NOT_SUPPORTED);
    }
    if expected_send != 0 && send_callback != expected_send {
        return Err(STATUS_REVISION_MISMATCH);
    }

    if bypass {
        if send_callback == 0 && receive_callback == 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let send_fn = ndis_export(&snapshot, b"NdisFSendNetBufferLists")?;
        let indicate_fn = ndis_export(&snapshot, b"NdisFIndicateReceiveNetBufferLists")?;
        let f_send = ndis_bypass_send as *const () as usize as u64;
        let f_receive = ndis_bypass_receive as *const () as usize as u64;
        let f_send = if send_callback != 0 {
            f_send
        } else {
            send_callback
        };
        let f_receive = if receive_callback != 0 {
            f_receive
        } else {
            receive_callback
        };
        let mut patch_list = Vec::new();
        for (field, owner, original, kind) in patch_field_list(
            &layout,
            &rows,
            block,
            context,
            send_callback,
            receive_callback,
        )? {
            let new_value = match kind {
                NDIS_BYPASS_PATCH_TARGET_SEND => f_send,
                NDIS_BYPASS_PATCH_TARGET_RECEIVE => f_receive,
                _ => {
                    if original == send_callback {
                        f_send
                    } else {
                        f_receive
                    }
                }
            };
            patch_list.push((field, owner, original, new_value, kind));
        }
        if patch_list.len() > NDIS_BYPASS_MAX_PATCHES {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let irql = bypass_lock();
        let mut slot: Option<usize> = None;
        let mut already = false;
        for (index, entry) in NDIS_BYPASS.iter().enumerate() {
            if entry.state.load(Ordering::Relaxed) == NDIS_BYPASS_ACTIVE {
                if entry.block.load(Ordering::Relaxed) == block {
                    already = true;
                    break;
                }
            } else if slot.is_none() {
                slot = Some(index);
            }
        }
        if already {
            bypass_unlock(irql);
            return Ok(0);
        }
        let Some(index) = slot else {
            bypass_unlock(irql);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        for (field, _owner, original, _new_value, _kind) in &patch_list {
            if bypass_read_u64(*field) != Some(*original) {
                bypass_unlock(irql);
                klog_error!(
                    "ndis bypass: precondition mismatch field=0x{:X} block=0x{:X}",
                    field,
                    block
                );
                return Err(STATUS_REVISION_MISMATCH);
            }
        }
        NDIS_FSEND_FN.store(send_fn, Ordering::Release);
        NDIS_FINDICATE_FN.store(indicate_fn, Ordering::Release);
        let entry = &NDIS_BYPASS[index];
        entry.block.store(block, Ordering::Relaxed);
        entry.context.store(context, Ordering::Relaxed);
        entry.patch_count.store(patch_list.len() as u32, Ordering::Relaxed);
        for (patch_index, (field, owner, original, _new_value, kind)) in
            patch_list.iter().enumerate()
        {
            let patch = &entry.patches[patch_index];
            patch.field.store(*field, Ordering::Relaxed);
            patch.owner.store(*owner, Ordering::Relaxed);
            patch.original.store(*original, Ordering::Relaxed);
            patch.kind.store(*kind, Ordering::Relaxed);
        }
        entry.state.store(NDIS_BYPASS_ACTIVE, Ordering::Release);
        for (patch_index, (field, _owner, _original, new_value, _kind)) in
            patch_list.iter().enumerate()
        {
            if !bypass_write_u64(*field, *new_value) {
                // Roll back every field already written; report rollback failures
                // instead of silently leaving the filter patched.
                let mut rollback_failed = 0u32;
                for (rollback_field, _, rollback_original, _, _) in
                    patch_list.iter().take(patch_index)
                {
                    if !bypass_write_u64(*rollback_field, *rollback_original) {
                        rollback_failed += 1;
                    }
                }
                if rollback_failed > 0 {
                    klog_error!(
                        "ndis bypass: rollback incomplete block=0x{:X} failed={}",
                        block,
                        rollback_failed
                    );
                } else {
                    klog_error!(
                        "ndis bypass: write verification failed field=0x{:X} block=0x{:X}; rolled back",
                        field,
                        block
                    );
                }
                entry.state.store(NDIS_BYPASS_FREE, Ordering::Release);
                entry.block.store(0, Ordering::Relaxed);
                entry.context.store(0, Ordering::Relaxed);
                entry.patch_count.store(0, Ordering::Relaxed);
                bypass_unlock(irql);
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        bypass_unlock(irql);
        klog_info!(
            "ndis bypass: enabled block=0x{:X} context=0x{:X} patches={}",
            block,
            context,
            patch_list.len()
        );
        return Ok(1);
    }

    let live_blocks: Vec<u64> = rows.iter().map(|row| row.block).collect();
    let irql = bypass_lock();
    let mut target_index: Option<usize> = None;
    for (index, entry) in NDIS_BYPASS.iter().enumerate() {
        if entry.state.load(Ordering::Relaxed) == NDIS_BYPASS_ACTIVE
            && entry.block.load(Ordering::Relaxed) == block
        {
            target_index = Some(index);
            break;
        }
    }
    let Some(index) = target_index else {
        bypass_unlock(irql);
        return Ok(0);
    };
    let entry = &NDIS_BYPASS[index];
    let count = entry.patch_count.load(Ordering::Relaxed) as usize;
    let shim_send = ndis_bypass_send as *const () as usize as u64;
    let shim_receive = ndis_bypass_receive as *const () as usize as u64;
    let mut restored = 0u32;
    let mut failed = 0u32;
    for patch in entry.patches.iter().take(count.min(NDIS_BYPASS_MAX_PATCHES)) {
        let field = patch.field.load(Ordering::Relaxed);
        let original = patch.original.load(Ordering::Relaxed);
        let _kind = patch.kind.load(Ordering::Relaxed);
        let owner = patch.owner.load(Ordering::Relaxed);
        if owner == 0 || !live_blocks.contains(&owner) {
            continue;
        }
        match bypass_read_u64(field) {
            Some(value) if value == original => {}
            Some(value) if value == shim_send || value == shim_receive => {
                if bypass_write_u64(field, original) {
                    restored += 1;
                } else {
                    failed += 1;
                    klog_error!(
                        "ndis bypass: failed to restore field=0x{:X} block=0x{:X}",
                        field,
                        block
                    );
                }
            }
            _ => {
                failed += 1;
                klog_error!(
                    "ndis bypass: unexpected field=0x{:X} while restoring block=0x{:X}",
                    field,
                    block
                );
            }
        }
    }
    if failed > 0 {
        // Keep the entry active so a later restore attempt can retry the
        // remaining fields instead of silently dropping the bookkeeping.
        bypass_unlock(irql);
        return Err(STATUS_UNSUCCESSFUL);
    }
    entry.state.store(NDIS_BYPASS_FREE, Ordering::Release);
    entry.block.store(0, Ordering::Relaxed);
    entry.context.store(0, Ordering::Relaxed);
    entry.patch_count.store(0, Ordering::Relaxed);
    bypass_unlock(irql);
    if restored > 0 {
        klog_info!("ndis bypass: restored block=0x{:X} patches={}", block, restored);
    }
    Ok(u32::from(restored > 0))
}

pub(crate) fn restore_all_ndis_bypass() -> bool {
    if !crate::util::at_passive() {
        klog_error!("ndis bypass: restore skipped outside PASSIVE_LEVEL");
        return false;
    }
    let mut all_restored = true;
    for entry in &NDIS_BYPASS {
        let block = entry.block.load(Ordering::Acquire);
        if entry.state.load(Ordering::Acquire) == NDIS_BYPASS_ACTIVE && block != 0 {
            if let Err(status) = set_ndis_filter_bypassed(block, 0, false) {
                all_restored = false;
                klog_error!(
                    "ndis bypass: restore failed block=0x{:X} status=0x{:08X}",
                    block,
                    status as u32
                );
            }
        }
    }
    all_restored
}
