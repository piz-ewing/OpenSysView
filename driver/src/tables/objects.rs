use super::*;
use crate::offset_manifest as m;
use opensysview_proto::{
    ObjectTypeMethodsRequest, ObjectTypeMethodsResponse, MAX_OBJECT_TYPE_METHODS,
    MAX_OBJECT_TYPE_NAME_UNITS,
};
use wdk_sys::ntddk::{
    ExAcquirePushLockExclusiveEx, ExReleasePushLockExclusiveEx, ObUnRegisterCallbacks,
};

const OBJECT_TYPE_INDEX_TABLE_CAPACITY: u32 = 256;
const MAX_OBJECT_CALLBACKS_PER_TYPE: usize = 1024;
const MAX_OBJECT_CALLBACKS_TOTAL: usize = 4096;
const OBJECT_CALLBACK_FLAG_ENABLED: u32 = 1;
const OB_OPERATION_CREATE: u32 = 1;
const OB_OPERATION_DUPLICATE: u32 = 2;
const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0222_u32 as i32;

struct ObjectCallbackLayout {
    name_length: u64,
    name_buffer: u64,
    type_info: u64,
    type_lock: u64,
    callback_list: u64,
    method_offsets: [u64; MAX_OBJECT_TYPE_METHODS],
    entry_list: u64,
    operations: u64,
    flags: u64,
    registration: u64,
    object_type: u64,
    pre_operation: u64,
    post_operation: u64,
    registration_context: u64,
    altitude_length: u64,
    altitude_buffer: u64,
    list_flink: u64,
    list_blink: u64,
}

fn load_object_callback_layout() -> Result<ObjectCallbackLayout, NTSTATUS> {
    let type_size = bound_struct_size_for(
            offset_module::NTOSKRNL,
            m::NTOSKRNL_OBJECT_TYPE_SIZE_SLOT,
        )? as u64;
    if !(0x80..=0x200).contains(&type_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (name_length, name_length_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OBJECT_TYPE_NAME_LENGTH_SLOT,
    )?;
    let (name_buffer, name_buffer_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OBJECT_TYPE_NAME_BUFFER_SLOT,
    )?;
    let (type_info, type_info_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OBJECT_TYPE_TYPE_INFO_SLOT,
    )?;
    let (type_lock, type_lock_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OBJECT_TYPE_TYPE_LOCK_SLOT,
    )?;
    let (callback_list, callback_list_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OBJECT_TYPE_CALLBACK_LIST_SLOT,
    )?;
    let initializer_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_SIZE_SLOT,
    )? as u64;
    if name_length_width != 2
        || !range_fits(name_length, 2, type_size)
        || name_buffer_width != 8
        || !range_fits(name_buffer, 8, type_size)
        || type_lock_width != 8
        || !range_fits(type_lock, 8, type_size)
        || callback_list_width != 16
        || !range_fits(callback_list, 16, type_size)
        || !(0x40..=0x100).contains(&initializer_size)
        || type_info_width != initializer_size as u32
        || !range_fits(type_info, initializer_size, type_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let method_slots = [
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_DUMP_SLOT,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_OPEN_SLOT,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_CLOSE_SLOT,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_DELETE_SLOT,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_PARSE_SLOT,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_SECURITY_SLOT,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_QUERY_NAME_SLOT,
        m::NTOSKRNL_OBJECT_TYPE_INITIALIZER_OKAY_TO_CLOSE_SLOT,
    ];
    let mut method_offsets = [0u64; MAX_OBJECT_TYPE_METHODS];
    for (index, slot_id) in method_slots.into_iter().enumerate() {
        let (offset, width) = bound_field_for(offset_module::NTOSKRNL, slot_id)?;
        if width != 8 || !range_fits(offset, 8, initializer_size) {
            return Err(STATUS_NOT_SUPPORTED);
        }
        method_offsets[index] = offset;
    }
    let entry_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_SIZE_SLOT,
   )? as u64;
    if !(0x20..=0x100).contains(&entry_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (entry_list, entry_list_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_LIST_SLOT,
   )?;
    let (operations, operations_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_OPERATIONS_SLOT,
   )?;
    let (flags, flags_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_FLAGS_SLOT,
   )?;
    let (registration, registration_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_REGISTRATION_SLOT,
   )?;
    let (object_type, object_type_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_OBJECT_TYPE_SLOT,
   )?;
    let (pre_operation, pre_operation_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_PRE_OPERATION_SLOT,
   )?;
    let (post_operation, post_operation_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_POST_OPERATION_SLOT,
   )?;
    let (rundown, rundown_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_ENTRY_RUNDOWN_SLOT,
   )?;
    if entry_list_width != 16
        || !range_fits(entry_list, 16, entry_size)
        || operations_width != 4
        || !range_fits(operations, 4, entry_size)
        || flags_width != 4
        || !range_fits(flags, 4, entry_size)
        || registration_width != 8
        || !range_fits(registration, 8, entry_size)
        || object_type_width != 8
        || !range_fits(object_type, 8, entry_size)
        || pre_operation_width != 8
        || !range_fits(pre_operation, 8, entry_size)
        || post_operation_width != 8
        || !range_fits(post_operation, 8, entry_size)
        || rundown_width != 8
        || !range_fits(rundown, 8, entry_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let registration_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_REGISTRATION_SIZE_SLOT,
   )? as u64;
    if !(0x20..=0x100).contains(&registration_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (registration_count, registration_count_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_REGISTRATION_COUNT_SLOT,
   )?;
    let (registration_context, registration_context_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_REGISTRATION_CONTEXT_SLOT,
   )?;
    let (altitude_length, altitude_length_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_REGISTRATION_ALTITUDE_LENGTH_SLOT,
   )?;
    let (altitude_buffer, altitude_buffer_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::NTOSKRNL_OB_CALLBACK_REGISTRATION_ALTITUDE_BUFFER_SLOT,
   )?;
    if registration_count_width != 2
        || !range_fits(registration_count, 2, registration_size)
        || registration_context_width != 8
        || !range_fits(registration_context, 8, registration_size)
        || altitude_length_width != 2
        || !range_fits(altitude_length, 2, registration_size)
        || altitude_buffer_width != 8
        || !range_fits(altitude_buffer, 8, registration_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (list_flink, list_flink_width) = bound_field(m::LIST_ENTRY_FLINK_SLOT)?;
    let (list_blink, list_blink_width) = bound_field(m::LIST_ENTRY_BLINK_SLOT)?;
    if list_flink_width != 8 || list_blink_width != 8 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(ObjectCallbackLayout {
        name_length,
        name_buffer,
        type_info,
        type_lock,
        callback_list,
        method_offsets,
        entry_list,
        operations,
        flags,
        registration,
        object_type,
        pre_operation,
        post_operation,
        registration_context,
        altitude_length,
        altitude_buffer,
        list_flink,
        list_blink,
    })
}

fn nt_base_from_snapshot(snapshot: &ModuleSnapshot) -> Result<u64, NTSTATUS> {
    snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)
}

fn find_object_type(
    nt_base: u64,
    layout: &ObjectCallbackLayout,
    target: &str,
) -> Result<Option<(u32, u64)>, NTSTATUS> {
    let table = bound_data_symbol(
        nt_base,
        m::NTOSKRNL_OB_TYPE_INDEX_TABLE_SLOT,
        8,
   )?;
    if table < KERNEL_POINTER_MIN {
        return Err(STATUS_NOT_SUPPORTED);
    }
    for index in 0..OBJECT_TYPE_INDEX_TABLE_CAPACITY {
        let Some(slot) = table
            .checked_add(index as u64 * 8)
        else {
            break;
        };
        let Some(object_type) = read_kernel_u64_checked(slot) else {
            continue;
        };
        if object_type < KERNEL_POINTER_MIN || object_type & 7 != 0 {
            continue;
        }
        let Some(name) = read_kernel_unicode_field(
            object_type,
            layout.name_length,
            layout.name_buffer,
        ) else {
            continue;
        };
        if name.eq_ignore_ascii_case(target) {
            return Ok(Some((index, object_type)));
        }
    }
    Ok(None)
}

struct PushLockGuard(*mut u64);

impl Drop for PushLockGuard {
    fn drop(&mut self) {
        unsafe {
            ExReleasePushLockExclusiveEx(self.0, 0);
        }
    }
}

fn acquire_type_lock(
    object_type: u64,
    layout: &ObjectCallbackLayout,
) -> Result<PushLockGuard, NTSTATUS> {
    let lock = object_type
        .checked_add(layout.type_lock)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if lock < KERNEL_POINTER_MIN || lock & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe {
        ExAcquirePushLockExclusiveEx(lock as *mut u64, 0);
    }
    Ok(PushLockGuard(lock as *mut u64))
}

fn read_registration_info(
    registration: u64,
    layout: &ObjectCallbackLayout,
) -> (String, u64) {
    if registration < KERNEL_POINTER_MIN || registration & 7 != 0 {
        return (String::new(), 0);
    }
    let context = registration
        .checked_add(layout.registration_context)
        .and_then(read_kernel_u64_checked)
        .unwrap_or(0);
    let altitude = read_kernel_unicode_field(
        registration,
        layout.altitude_length,
        layout.altitude_buffer,
    )
    .unwrap_or_default();
    (altitude, context)
}

pub(super) struct ObjectCallbackRow {
    object_type: &'static str,
    operations: u32,
    flags: u32,
    pre_operation: u64,
    post_operation: u64,
    registration: u64,
    entry: u64,
    altitude: String,
    context: u64,
}

const OBJECT_CALLBACK_TYPES: [&str; 3] = ["Process", "Thread", "Desktop"];

fn collect_type_object_callbacks(
    object_type: u64,
    object_type_name: &'static str,
    layout: &ObjectCallbackLayout,
    rows: &mut Vec<ObjectCallbackRow>,
) -> Result<(), NTSTATUS> {
    let _guard = acquire_type_lock(object_type, layout)?;
    let head = object_type
        .checked_add(layout.callback_list)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let head_flink = head
        .checked_add(layout.list_flink)
        .and_then(read_kernel_u64_checked)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let mut current = head_flink;
    let mut previous = head;
    let mut seen: Vec<u64> = Vec::new();
    let mut type_count = 0usize;
    while current != head {
        if current < KERNEL_POINTER_MIN
            || current & 7 != 0
            || type_count >= MAX_OBJECT_CALLBACKS_PER_TYPE
            || rows.len() >= MAX_OBJECT_CALLBACKS_TOTAL
            || seen.contains(&current)
        {
            break;
        }
        if seen.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        seen.push(current);
        type_count += 1;
        let Some(entry) = current.checked_sub(layout.entry_list) else {
            break;
        };
        if entry < KERNEL_POINTER_MIN {
            break;
        }
        let Some(next) = current
            .checked_add(layout.list_flink)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        let Some(blink) = current
            .checked_add(layout.list_blink)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        if blink != previous
            || (next != head && (next < KERNEL_POINTER_MIN || next & 7 != 0))
            || next == current
        {
            break;
        }
        let Some(operations) = entry
            .checked_add(layout.operations)
            .and_then(read_kernel_u32_checked)
        else {
            break;
        };
        let Some(flags) = entry
            .checked_add(layout.flags)
            .and_then(read_kernel_u32_checked)
        else {
            break;
        };
        let registration = entry
            .checked_add(layout.registration)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        let entry_object_type = entry
            .checked_add(layout.object_type)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        if entry_object_type != 0 && entry_object_type != object_type {
            previous = current;
            current = next;
            continue;
        }
        let pre_operation = entry
            .checked_add(layout.pre_operation)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        let post_operation = entry
            .checked_add(layout.post_operation)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        let (altitude, context) = read_registration_info(registration, layout);
        if rows.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        rows.push(ObjectCallbackRow {
            object_type: object_type_name,
            operations,
            flags,
            pre_operation,
            post_operation,
            registration,
            entry,
            altitude,
            context,
        });
        previous = current;
        current = next;
    }
    Ok(())
}

pub(super) fn collect_object_callback_rows(
    nt_base: u64,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<ObjectCallbackRow>, NTSTATUS> {
    let _ = snapshot;
    let layout = load_object_callback_layout()?;
    let mut rows = Vec::new();
    for name in OBJECT_CALLBACK_TYPES {
        let Some((_index, object_type)) = find_object_type(nt_base, &layout, name)? else {
            continue;
        };
        collect_type_object_callbacks(object_type, name, &layout, &mut rows)?;
    }
    rows.sort_unstable_by_key(|row| (row.object_type, row.entry));
    rows.dedup_by_key(|row| row.entry);
    Ok(rows)
}

fn format_operations(operations: u32) -> Result<String, NTSTATUS> {
    let create = operations & OB_OPERATION_CREATE != 0;
    let duplicate = operations & OB_OPERATION_DUPLICATE != 0;
    match (create, duplicate) {
        (true, true) => Ok(String::from("Create|Duplicate")),
        (true, false) => Ok(String::from("Create")),
        (false, true) => Ok(String::from("Duplicate")),
        (false, false) if operations == 0 => Ok(String::from("-")),
        (false, false) => format_to_string(format_args!("0x{operations:X}")),
    }
}

pub(super) fn render_object_callbacks_page(
    rows: &[ObjectCallbackRow],
    cursor: u32,
    limit: u32,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::OBJECT_CALLBACKS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(12);
        out.push_table_cell(row.object_type);
        let operations = format_operations(row.operations)?;
        out.push_table_cell(&operations);
        let status = if row.flags & OBJECT_CALLBACK_FLAG_ENABLED != 0 {
            "Enabled"
        } else {
            "Disabled"
        };
        out.push_table_cell(status);
        if row.pre_operation != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.pre_operation));
        } else {
            out.push_table_cell("-");
        }
        if row.post_operation != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.post_operation));
        } else {
            out.push_table_cell("-");
        }
        if row.registration != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.registration));
        } else {
            out.push_table_cell("-");
        }
        out.push_cell_fmt(format_args!("0x{:016X}", row.entry));
        if row.altitude.is_empty() {
            out.push_table_cell("-");
        } else {
            out.push_table_cell(&row.altitude);
        }
        if row.context != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.context));
        } else {
            out.push_table_cell("-");
        }
        let callback_address = if row.pre_operation != 0 {
            row.pre_operation
        } else {
            row.post_operation
        };
        write_module_path_row_cell(&mut out, snapshot.find_by_address(callback_address));
        out.push_table_cell("-");
        out.push_table_cell("-");
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::OBJECT_CALLBACKS,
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

pub(super) fn build_object_callbacks_page(
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = nt_base_from_snapshot(&snapshot)?;
    OBJECT_CALLBACK_SNAPSHOT.with_snapshot(
        (table_id::OBJECT_CALLBACKS, 0),
        cursor == 0,
        || collect_object_callback_rows(nt_base, &snapshot),
        |rows| render_object_callbacks_page(rows, cursor, limit, &snapshot),
    )
}

fn scan_entry_lock(
    entry: u64,
    layout: &ObjectCallbackLayout,
) -> Result<Option<(u64, u64, u32, u32)>, NTSTATUS> {
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = nt_base_from_snapshot(&snapshot)?;
    for name in OBJECT_CALLBACK_TYPES {
        let Some((_index, object_type)) = find_object_type(nt_base, layout, name)? else {
            continue;
        };
        let _guard = acquire_type_lock(object_type, layout)?;
        let head = object_type
            .checked_add(layout.callback_list)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let Some(mut current) = head
            .checked_add(layout.list_flink)
            .and_then(read_kernel_u64_checked)
        else {
            continue;
        };
        let mut previous = head;
        let mut seen: Vec<u64> = Vec::new();
        let mut guard = 0usize;
        while current != head {
            if current < KERNEL_POINTER_MIN
                || current & 7 != 0
                || guard >= MAX_OBJECT_CALLBACKS_PER_TYPE
                || seen.contains(&current)
            {
                break;
            }
            guard += 1;
            if seen.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            seen.push(current);
            let Some(entry_address) = current.checked_sub(layout.entry_list) else {
                break;
            };
            let Some(next) = current
                .checked_add(layout.list_flink)
                .and_then(read_kernel_u64_checked)
            else {
                break;
            };
            let Some(blink) = current
                .checked_add(layout.list_blink)
                .and_then(read_kernel_u64_checked)
            else {
                break;
            };
            if blink != previous || next == current {
                break;
            }
            if entry_address == entry {
                let operations = entry
                    .checked_add(layout.operations)
                    .and_then(read_kernel_u32_checked)
                    .ok_or(STATUS_UNSUCCESSFUL)?;
                let flags = entry
                    .checked_add(layout.flags)
                    .and_then(read_kernel_u32_checked)
                    .ok_or(STATUS_UNSUCCESSFUL)?;
                let registration = entry
                    .checked_add(layout.registration)
                    .and_then(read_kernel_u64_checked)
                    .unwrap_or(0);
                return Ok(Some((registration, object_type, operations, flags)));
            }
            if next < KERNEL_POINTER_MIN && next != head {
                break;
            }
            previous = current;
            current = next;
        }
    }
    Ok(None)
}

pub fn set_object_callback_enabled(entry: u64, enabled: bool) -> Result<u32, NTSTATUS> {
    if !crate::util::at_passive()
        || entry < KERNEL_POINTER_MIN
        || entry & 7 != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let layout = load_object_callback_layout()?;
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = nt_base_from_snapshot(&snapshot)?;
    for name in OBJECT_CALLBACK_TYPES {
        let Some((_index, object_type)) = find_object_type(nt_base, &layout, name)? else {
            continue;
        };
        let _guard = acquire_type_lock(object_type, &layout)?;
        let head = object_type
            .checked_add(layout.callback_list)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let Some(mut current) = head
            .checked_add(layout.list_flink)
            .and_then(read_kernel_u64_checked)
        else {
            continue;
        };
        let mut previous = head;
        let mut seen: Vec<u64> = Vec::new();
        let mut guard = 0usize;
        while current != head {
            if current < KERNEL_POINTER_MIN
                || current & 7 != 0
                || guard >= MAX_OBJECT_CALLBACKS_PER_TYPE
                || seen.contains(&current)
            {
                break;
            }
            guard += 1;
            if seen.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            seen.push(current);
            let Some(entry_address) = current.checked_sub(layout.entry_list) else {
                break;
            };
            let Some(next) = current
                .checked_add(layout.list_flink)
                .and_then(read_kernel_u64_checked)
            else {
                break;
            };
            let Some(blink) = current
                .checked_add(layout.list_blink)
                .and_then(read_kernel_u64_checked)
            else {
                break;
            };
            if blink != previous || next == current {
                break;
            }
            if entry_address == entry {
                let flags_address = entry
                    .checked_add(layout.flags)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                let old = read_kernel_u32_checked(flags_address).ok_or(STATUS_UNSUCCESSFUL)?;
                let new = if enabled {
                    old | OBJECT_CALLBACK_FLAG_ENABLED
                } else {
                    old & !OBJECT_CALLBACK_FLAG_ENABLED
                };
                if new != old {
                    write_kernel_u32(flags_address, new)?;
                }
                return Ok(1);
            }
            if next < KERNEL_POINTER_MIN && next != head {
                break;
            }
            previous = current;
            current = next;
        }
    }
    Err(STATUS_NOT_FOUND)
}

pub fn remove_object_callback(handle: u64, expected_entry: u64) -> Result<u32, NTSTATUS> {
    if !crate::util::at_passive()
        || handle < KERNEL_POINTER_MIN
        || handle & 7 != 0
        || expected_entry < KERNEL_POINTER_MIN
        || expected_entry & 7 != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let layout = load_object_callback_layout()?;
    let Some((registration, _object_type, _operations, _flags)) =
        scan_entry_lock(expected_entry, &layout)?
    else {
        return Err(STATUS_NOT_FOUND);
    };
    if registration != handle {
        return Err(STATUS_NOT_FOUND);
    }
    crate::intercept::forget_object_callback_handle(handle);
    unsafe {
        ObUnRegisterCallbacks(handle as *mut c_void);
    }
    Ok(1)
}

fn push_utf16_name(request: &ObjectTypeMethodsRequest) -> Result<String, NTSTATUS> {
    let end = request
        .object_type
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(MAX_OBJECT_TYPE_NAME_UNITS);
    if end == 0
        || request.object_type[end..].iter().any(|unit| *unit != 0)
        || request.object_type[..end].contains(&0)
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut text = String::new();
    if text.try_reserve(end).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    for unit in core::char::decode_utf16(request.object_type[..end].iter().copied()) {
        match unit {
            Ok(ch) => text.push(ch),
            Err(_) => return Err(STATUS_INVALID_PARAMETER),
        }
    }
    Ok(text)
}

pub fn handle_object_type_methods(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = ObjectTypeMethodsRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ObjectTypeMethodsRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let name = push_utf16_name(&request)?;
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = nt_base_from_snapshot(&snapshot)?;
    let layout = load_object_callback_layout()?;
    let Some((type_index, object_type)) = find_object_type(nt_base, &layout, &name)? else {
        return Err(STATUS_NOT_FOUND);
    };
    let mut addresses = [0u64; MAX_OBJECT_TYPE_METHODS];
    for (index, method_offset) in layout.method_offsets.iter().enumerate() {
        let address = object_type
            .checked_add(layout.type_info)
            .and_then(|base| base.checked_add(*method_offset))
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        addresses[index] = address;
    }
    let response = ObjectTypeMethodsResponse {
        object_type,
        type_index,
        method_count: MAX_OBJECT_TYPE_METHODS as u32,
        addresses,
    };
    let mut out = PayloadBuf::new(ObjectTypeMethodsResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}
