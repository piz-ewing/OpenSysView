use super::*;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use opensysview_proto::kernel_control_kind;
use wdk_sys::ntddk::{ExAcquireResourceExclusiveLite, ExReleaseResourceLite, IoDeleteDevice, IoDetachDevice, ObfDereferenceObject, ObfReferenceObject};

pub(super) struct FilterLayout {
    fs_filter_callbacks_offset: usize,
}

pub(super) fn load_filter_layout() -> Result<FilterLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let module = offset_module::NTOSKRNL;
    let extension_size = required_struct_size(
        module,
        m::NTOSKRNL_DRIVER_EXTENSION_SIZE_SLOT,
        0x28,
        0x200,
    )? as u64;
    let fs_filter_callbacks_offset = required_slot_field(
        module,
        m::NTOSKRNL_DRIVER_EXTENSION_FS_FILTER_CALLBACKS_SLOT,
        8,
        extension_size,
    )? as usize;
    Ok(FilterLayout {
        fs_filter_callbacks_offset,
    })
}

pub(super) fn release_driver_references(drivers: &[PDRIVER_OBJECT]) {
    for &driver in drivers {
        if !driver.is_null() {
            unsafe {
                ObfDereferenceObject(driver.cast());
            }
        }
    }
}

pub(super) fn enumerate_registered_filter_drivers() -> Result<Vec<PDRIVER_OBJECT>, NTSTATUS> {
    for _ in 0..2 {
        let mut actual = 0u32;
        let status = unsafe { IoEnumerateRegisteredFiltersList(null_mut(), 0, &mut actual) };
        if status < 0 && status != STATUS_BUFFER_TOO_SMALL {
            return Err(status);
        }
        if actual == 0 {
            return Ok(Vec::new());
        }
        if actual as usize > MAX_REGISTERED_FILTERS {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let capacity = actual as usize;
        let mut drivers: Vec<PDRIVER_OBJECT> = Vec::new();
        drivers
            .try_reserve_exact(capacity)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        drivers.resize(capacity, null_mut());
        let mut returned = 0u32;
        let status = unsafe {
            IoEnumerateRegisteredFiltersList(
                drivers.as_mut_ptr(),
                (capacity * 8) as u32,
                &mut returned,
            )
        };
        if status == STATUS_BUFFER_TOO_SMALL {
            release_driver_references(&drivers);
            continue;
        }
        if status < 0 {
            release_driver_references(&drivers);
            return Err(status);
        }
        let count = (returned as usize).min(capacity);
        drivers.truncate(count);
        return Ok(drivers);
    }
    Err(STATUS_BUFFER_TOO_SMALL)
}

pub(super) fn driver_pointer_field(driver: PDRIVER_OBJECT, field_offset: usize) -> u64 {
    (driver as usize as u64)
        .checked_add(field_offset as u64)
        .and_then(read_kernel_u64_checked)
        .unwrap_or(0)
}

pub(super) fn driver_module_path(driver: PDRIVER_OBJECT, snapshot: &ModuleSnapshot) -> Option<String> {
    if driver.is_null() {
        return None;
    }
    let start = driver_start_address(driver);
    if start == 0 {
        return None;
    }
    let (_, _, path) = snapshot.find_by_address(start)?;
    let text = utf16_fixed_to_string(&path);
    (!text.is_empty()).then_some(text)
}

pub(super) fn driver_display_name(driver: PDRIVER_OBJECT, snapshot: &ModuleSnapshot) -> String {
    if driver.is_null() {
        return String::new();
    }
    let object_name = object_name_text(driver.cast());
    if !object_name.is_empty() {
        return object_name;
    }
    let name_field = (driver as usize as u64)
        .saturating_add(core::mem::offset_of!(DRIVER_OBJECT, DriverName) as u64);
    let mut name_header = [0u8; 16];
    if read_kernel(name_field, &mut name_header) {
        let length = u16::from_le_bytes([name_header[0], name_header[1]]) as usize;
        let buffer = u64::from_le_bytes([
            name_header[8], name_header[9], name_header[10], name_header[11],
            name_header[12], name_header[13], name_header[14], name_header[15],
        ]);
        if buffer != 0 && length >= 2 {
            if let Some(name) = read_kernel_utf16_string(buffer, length) {
                return name;
            }
        }
    }
    let path = driver_module_path(driver, snapshot).unwrap_or_default();
    path.rsplit(['\\', '/'])
        .next()
        .map(String::from)
        .unwrap_or_default()
}

pub(super) struct NotifyFilterRow {
    object_name: String,
    filter_type: &'static str,
    driver_path: String,
    driver_object: u64,
    device_name: String,
    device_object: u64,
    host_driver_name: String,
    host_driver_object: u64,
}

pub(super) fn write_notify_filters_page(
    rows: &[NotifyFilterRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::NOTIFY_FILTERS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(8);
        let object_name = truncate_utf16_units(&row.object_name, 160);
        out.push_table_cell(if object_name.is_empty() {
            "-"
        } else {
            &object_name
        });
        out.push_table_cell(row.filter_type);
        let driver_path = truncate_utf16_units(&row.driver_path, 220);
        out.push_table_cell(if driver_path.is_empty() {
            "-"
        } else {
            &driver_path
        });
        if row.driver_object != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.driver_object));
        } else {
            out.push_table_cell("-");
        }
        let device_name = truncate_utf16_units(&row.device_name, 160);
        out.push_table_cell(if device_name.is_empty() {
            "-"
        } else {
            &device_name
        });
        if row.device_object != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.device_object));
        } else {
            out.push_table_cell("-");
        }
        let host_driver_name = truncate_utf16_units(&row.host_driver_name, 140);
        out.push_table_cell(if host_driver_name.is_empty() {
            "-"
        } else {
            &host_driver_name
        });
        if row.host_driver_object != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.host_driver_object));
        } else {
            out.push_table_cell("-");
        }
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::NOTIFY_FILTERS,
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

pub(super) fn collect_notify_filter_rows() -> Result<Vec<NotifyFilterRow>, NTSTATUS> {

    let layout = load_filter_layout()?;
    let snapshot = ModuleSnapshot::capture()?;
    let drivers = enumerate_registered_filter_drivers()?;
    let mut rows: Vec<NotifyFilterRow> = Vec::new();
    let mut seen: Vec<usize> = Vec::new();
    let result = (|| -> Result<(), NTSTATUS> {
        for &driver in &drivers {
            if driver.is_null() {
                continue;
            }
            let driver_address = driver as usize;
            if seen.contains(&driver_address) {
                continue;
            }
            seen.try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            seen.push(driver_address);
            let object_name = driver_display_name(driver, &snapshot);
            let driver_path = driver_module_path(driver, &snapshot).unwrap_or_default();
            let driver_extension = driver_pointer_field(
                driver,
                core::mem::offset_of!(DRIVER_OBJECT, DriverExtension),
            );
            let has_fs_callbacks = if driver_extension == 0 {
                false
            } else {
                driver_extension
                    .checked_add(layout.fs_filter_callbacks_offset as u64)
                    .and_then(read_kernel_u64_checked)
                    .is_some_and(|callbacks| callbacks != 0)
            };
            let filter_type = if has_fs_callbacks {
                "FSFilterCb"
            } else {
                "FSFilter"
            };
            let mut device = driver_pointer_field(
                driver,
                core::mem::offset_of!(DRIVER_OBJECT, DeviceObject),
            ) as PDEVICE_OBJECT;
            let mut guard = 0usize;
            let mut has_device = false;
            while !device.is_null() && guard < MAX_FILTER_DEVICES && rows.len() < MAX_NOTIFY_FILTER_ROWS {
                guard += 1;
                has_device = true;
                let device_address = device as usize as u64;
                let device_name = object_name_text(device.cast());
                let host_device = unsafe { IoGetLowerDeviceObject(device) };
                let host_driver = if host_device.is_null() {
                    null_mut()
                } else {
                    device_pointer_field(
                        host_device,
                        core::mem::offset_of!(DEVICE_OBJECT, DriverObject),
                    ) as PDRIVER_OBJECT
                };
                let host_driver_object = host_driver as usize as u64;
                let host_driver_name = driver_display_name(host_driver, &snapshot);
                if !host_device.is_null() {
                    unsafe {
                        ObfDereferenceObject(host_device.cast());
                    }
                }
                rows.try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                rows.push(NotifyFilterRow {
                    object_name: object_name.clone(),
                    filter_type,
                    driver_path: driver_path.clone(),
                    driver_object: driver_address as u64,
                    device_name,
                    device_object: device_address,
                    host_driver_name,
                    host_driver_object,
                });
                device = device_pointer_field(
                    device,
                    core::mem::offset_of!(DEVICE_OBJECT, NextDevice),
                ) as PDEVICE_OBJECT;
            }
            if !has_device && rows.len() < MAX_NOTIFY_FILTER_ROWS {
                rows.try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                rows.push(NotifyFilterRow {
                    object_name,
                    filter_type,
                    driver_path,
                    driver_object: driver_address as u64,
                    device_name: String::new(),
                    device_object: 0,
                    host_driver_name: String::new(),
                    host_driver_object: 0,
                });
            }
        }
        Ok(())
    })();
    release_driver_references(&drivers);
    result?;
    rows.sort_unstable_by(|left, right| {
        (left.driver_object, left.device_object).cmp(&(right.driver_object, right.device_object))
    });
    Ok(rows)
}

pub(super) fn build_notify_filters_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    NOTIFY_FILTER_SNAPSHOT.with_snapshot(
        (table_id::NOTIFY_FILTERS, 0),
        cursor == 0,
        collect_notify_filter_rows,
        |rows| write_notify_filters_page(rows, cursor, limit),
    )
}

pub(super) struct DebugCallbackRow {
    routine: u64,
    kind: &'static str,
    component: String,
}

pub(super) struct DebugCallbackLayout {
    module_id: u32,
    record_size_slot: u32,
    entry_slot: u32,
    routine_slot: u32,
    component_slot: u32,
    state_slot: u32,
    reason_slot: Option<u32>,
    list_head_slot: u32,
    default_kind: &'static str,
}

pub(super) fn bugcheck_reason_name(reason: u32) -> &'static str {
    match reason {
        0 => "KbCallbackInvalid",
        1 => "KbCallbackReserved1",
        2 => "KbCallbackSecondaryDumpData",
        3 => "KbCallbackDumpIo",
        4 => "KbCallbackAddPages",
        5 => "KbCallbackSecondaryMultiPartDumpData",
        6 => "KbCallbackRemovePages",
        7 => "KbCallbackTriageDumpData",
        8 => "KbCallbackReserved2",
        9 => "KbCallbackReserved3",
        _ => "Unknown",
    }
}

pub(super) fn read_component_string(address: u64) -> String {
    const MAX_COMPONENT_BYTES: usize = 64;
    if address < KERNEL_POINTER_MIN {
        return String::from("-");
    }
    let mut bytes = [0u8; MAX_COMPONENT_BYTES];
    let mut len = 0usize;
    while len < MAX_COMPONENT_BYTES {
        let Some(chunk_address) = address.checked_add(len as u64) else {
            return String::from("-");
        };
        let remaining = MAX_COMPONENT_BYTES - len;
        let chunk_len = remaining.min(8);
        let mut chunk = [0u8; 8];
        if !read_kernel(chunk_address, &mut chunk[..chunk_len]) {
            return String::from("-");
        }
        for &byte in &chunk[..chunk_len] {
            if byte == 0 {
                if len == 0 || !bytes[..len].iter().all(|value| (0x20..=0x7E).contains(value)) {
                    return String::from("-");
                }
                return core::str::from_utf8(&bytes[..len])
                    .map(String::from)
                    .unwrap_or_else(|_| String::from("-"));
            }
            if !(0x20..=0x7E).contains(&byte) {
                return String::from("-");
            }
            bytes[len] = byte;
            len += 1;
        }
    }
    String::from("-")
}

pub(super) fn collect_debug_callback_rows(
    nt_base: u64,
    layout: &DebugCallbackLayout,
) -> Result<Vec<DebugCallbackRow>, NTSTATUS> {
    let record_size = bound_struct_size_for(layout.module_id, layout.record_size_slot)?;
    let (entry_offset, entry_width) = bound_field_for(layout.module_id, layout.entry_slot)?;
    let (routine_offset, routine_width) = bound_field_for(layout.module_id, layout.routine_slot)?;
    let (component_offset, component_width) =
        bound_field_for(layout.module_id, layout.component_slot)?;
    let (state_offset, state_width) = bound_field_for(layout.module_id, layout.state_slot)?;
    let (flink_offset, flink_width) = bound_field(crate::offset_manifest::LIST_ENTRY_FLINK_SLOT)?;
    let (blink_offset, blink_width) = bound_field(crate::offset_manifest::LIST_ENTRY_BLINK_SLOT)?;
    let record_size_u64 = record_size as u64;
    if record_size == 0
        || record_size > 0x400
        || entry_width != 16
        || !range_fits(entry_offset, 16, record_size_u64)
        || routine_width != 8
        || !range_fits(routine_offset, 8, record_size_u64)
        || component_width != 8
        || !range_fits(component_offset, 8, record_size_u64)
        || state_width != 1
        || !range_fits(state_offset, 1, record_size_u64)
        || flink_width != 8
        || blink_width != 8
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let reason_offset = match layout.reason_slot {
        Some(slot) => {
            let (offset, width) = bound_field_for(layout.module_id, slot)?;
            if width != 4 || !range_fits(offset, 4, record_size_u64) {
                return Err(STATUS_NOT_SUPPORTED);
            }
            Some(offset as usize)
        }
        None => None,
    };
    let head = bound_data_symbol(nt_base, layout.list_head_slot, 8)?;
    if list_head_matches(head, flink_offset, blink_offset) != Some(true) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let Some(first) = head
        .checked_add(flink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let mut seen: Vec<u64> = Vec::new();
    let mut record = [0u8; 0x400];
    let mut previous = head;
    let mut current = first;
    let mut guard = 0u32;
    while current != head {
        if current < KERNEL_POINTER_MIN
            || guard >= MAX_DEBUG_CALLBACKS_PER_LIST
            || rows.len() >= MAX_DEBUG_CALLBACKS_TOTAL
        {
            break;
        }
        guard += 1;
        if current & 7 != 0 || seen.contains(&current) {
            break;
        }
        seen.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        seen.push(current);
        let Some(record_start) = current.checked_sub(entry_offset) else {
            break;
        };
        if record_start < KERNEL_POINTER_MIN {
            break;
        }
        if !read_kernel(record_start, &mut record[..record_size as usize]) {
            break;
        }
        let slice = &record[..record_size as usize];
        let entry_base = entry_offset as usize;
        let Some(flink) = le_u64_at(slice, entry_base + flink_offset as usize) else {
            break;
        };
        let Some(blink) = le_u64_at(slice, entry_base + blink_offset as usize) else {
            break;
        };
        if blink != previous {
            break;
        }
        let routine = le_u64_at(slice, routine_offset as usize).unwrap_or(0);
        let component = le_u64_at(slice, component_offset as usize).unwrap_or(0);
        let state = le_u8_at(slice, state_offset as usize).unwrap_or(0);
        if routine >= KERNEL_POINTER_MIN && state == 1 {
            let kind = match reason_offset {
                Some(offset) => bugcheck_reason_name(le_u32_at(slice, offset).unwrap_or(0)),
                None => layout.default_kind,
            };
            rows.try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            rows.push(DebugCallbackRow {
                routine,
                kind,
                component: read_component_string(component),
            });
        }
        if flink == current || flink == previous {
            break;
        }
        previous = current;
        current = flink;
    }
    Ok(rows)
}

pub(super) fn debug_callback_layout(table: u32) -> Result<DebugCallbackLayout, NTSTATUS> {
    let layout = if table == table_id::DEBUG_CALLBACKS {
        DebugCallbackLayout {
            module_id: offset_module::NDIS,
            record_size_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_SIZE_SLOT,
            entry_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_ENTRY_SLOT,
            routine_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_ROUTINE_SLOT,
            component_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_COMPONENT_SLOT,
            state_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_STATE_SLOT,
            reason_slot: None,
            list_head_slot: crate::offset_manifest::BUGCHECK_CALLBACK_LIST_HEAD_SLOT,
            default_kind: "Bugcheck",
        }
    } else if table == table_id::DEBUG_EXCEPTIONS {
        DebugCallbackLayout {
            module_id: offset_module::NDIS,
            record_size_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_SIZE_SLOT,
            entry_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_ENTRY_SLOT,
            routine_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_ROUTINE_SLOT,
            component_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_COMPONENT_SLOT,
            state_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_STATE_SLOT,
            reason_slot: Some(
                crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_REASON_SLOT,
            ),
            list_head_slot: crate::offset_manifest::BUGCHECK_REASON_CALLBACK_LIST_HEAD_SLOT,
            default_kind: "BugcheckReason",
        }
    } else {
        return Err(STATUS_NOT_SUPPORTED);
    };
    Ok(layout)
}

pub(super) fn collect_debug_callback_snapshot(table: u32) -> Result<Vec<DebugCallbackRow>, NTSTATUS> {
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = debug_callback_layout(table)?;
    let mut rows = collect_debug_callback_rows(nt_base, &layout)?;
    rows.sort_unstable_by_key(|row| row.routine);
    Ok(rows)
}

pub(super) fn render_debug_callback_page(
    table: u32,
    rows: &[DebugCallbackRow],
    cursor: u32,
    limit: u32,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(6);
        out.push_cell_fmt(format_args!("0x{:016X}", row.routine));
        out.push_table_cell(row.kind);
        write_module_path_row_cell(&mut out, snapshot.find_by_address(row.routine));
        out.push_table_cell(&row.component);
        out.push_table_cell("-");
        out.push_table_cell("-");
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table,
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

pub(super) fn build_debug_callback_page(table: u32, cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if table != table_id::DEBUG_CALLBACKS && table != table_id::DEBUG_EXCEPTIONS {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let snapshot = ModuleSnapshot::capture()?;
    DEBUG_CALLBACK_SNAPSHOT.with_snapshot(
        (table, 0),
        cursor == 0,
        || collect_debug_callback_snapshot(table),
        |rows| render_debug_callback_page(table, rows, cursor, limit, &snapshot),
    )
}

extern "system" {
    fn KeDeregisterBugCheckCallback(record: *mut c_void) -> u8;
    fn KeDeregisterBugCheckReasonCallback(record: *mut c_void) -> u8;
}

pub fn remove_debug_callback_by_routine(kind: u32, routine_target: u64) -> Result<(), NTSTATUS> {
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = match kind {
        opensysview_proto::kernel_control_kind::BUGCHECK_CALLBACK => DebugCallbackLayout {
            module_id: offset_module::NDIS,
            record_size_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_SIZE_SLOT,
            entry_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_ENTRY_SLOT,
            routine_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_ROUTINE_SLOT,
            component_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_COMPONENT_SLOT,
            state_slot: crate::offset_manifest::KBUGCHECK_CALLBACK_RECORD_STATE_SLOT,
            reason_slot: None,
            list_head_slot: crate::offset_manifest::BUGCHECK_CALLBACK_LIST_HEAD_SLOT,
            default_kind: "Bugcheck",
        },
        opensysview_proto::kernel_control_kind::BUGCHECK_REASON_CALLBACK => DebugCallbackLayout {
            module_id: offset_module::NDIS,
            record_size_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_SIZE_SLOT,
            entry_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_ENTRY_SLOT,
            routine_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_ROUTINE_SLOT,
            component_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_COMPONENT_SLOT,
            state_slot: crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_STATE_SLOT,
            reason_slot: Some(
                crate::offset_manifest::KBUGCHECK_REASON_CALLBACK_RECORD_REASON_SLOT,
            ),
            list_head_slot: crate::offset_manifest::BUGCHECK_REASON_CALLBACK_LIST_HEAD_SLOT,
            default_kind: "BugcheckReason",
        },
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    let record_size = bound_struct_size_for(layout.module_id, layout.record_size_slot)?;
    let (entry_offset, entry_width) = bound_field_for(layout.module_id, layout.entry_slot)?;
    let (routine_offset, routine_width) = bound_field_for(layout.module_id, layout.routine_slot)?;
    let (flink_link_offset, flink_width) =
        bound_field(crate::offset_manifest::LIST_ENTRY_FLINK_SLOT)?;
    if record_size == 0
        || record_size > 0x400
        || entry_width != 16
        || !range_fits(entry_offset, 16, record_size as u64)
        || routine_width != 8
        || !range_fits(routine_offset, 8, record_size as u64)
        || flink_width != 8
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let head = bound_data_symbol(nt_base, layout.list_head_slot, 8)?;
    let Some(mut current) = head
        .checked_add(flink_link_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Err(STATUS_NOT_FOUND);
    };
    let mut record = [0u8; 0x400];
    let mut guard = 0u32;
    while current != head {
        if current < KERNEL_POINTER_MIN || guard >= MAX_DEBUG_CALLBACKS_PER_LIST {
            break;
        }
        guard += 1;
        let Some(record_start) = current.checked_sub(entry_offset) else {
            break;
        };
        if record_start < KERNEL_POINTER_MIN || !read_kernel(record_start, &mut record[..record_size as usize]) {
            break;
        }
        let slice = &record[..record_size as usize];
        let routine = le_u64_at(slice, routine_offset as usize).unwrap_or(0);
        if routine == routine_target {
            let removed = if kind == opensysview_proto::kernel_control_kind::BUGCHECK_CALLBACK {
                unsafe { KeDeregisterBugCheckCallback(record_start as *mut c_void) }
            } else {
                unsafe { KeDeregisterBugCheckReasonCallback(record_start as *mut c_void) }
            };
            if removed == 0 {
                return Err(STATUS_UNSUCCESSFUL);
            }
            return Ok(());
        }
        let entry_base = entry_offset as usize;
        let Some(flink) = le_u64_at(slice, entry_base + flink_link_offset as usize) else {
            break;
        };
        if flink == current {
            break;
        }
        current = flink;
    }
    Err(STATUS_NOT_FOUND)
}

pub(super) const NOTIFY_ROUTINE_ENTRY_COUNT: u64 = 0x40;

pub(super) struct NotifyCallbackRow {
    routine: u64,
    kind: &'static str,
    extra: String,
}

pub(super) fn collect_process_notify_rows(nt_base: u64) -> Result<Vec<NotifyCallbackRow>, NTSTATUS> {
    let block_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        crate::offset_manifest::EX_CALLBACK_ROUTINE_BLOCK_SIZE_SLOT,
    )?;
    let (routine_offset, routine_width) = bound_field_for(
        offset_module::NTOSKRNL,
        crate::offset_manifest::EX_CALLBACK_ROUTINE_BLOCK_ROUTINE_SLOT,
    )?;
    if block_size < 0x10
        || routine_width != 8
        || !range_fits(routine_offset, 8, block_size as u64)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let mut rows = Vec::new();
    for (slot_id, kind) in [
        (
            crate::offset_manifest::PSP_CREATE_PROCESS_NOTIFY_ROUTINE_SLOT,
            "ProcessNotify",
        ),
        (
            crate::offset_manifest::PSP_CREATE_THREAD_NOTIFY_ROUTINE_SLOT,
            "ThreadNotify",
        ),
        (
            crate::offset_manifest::PSP_LOAD_IMAGE_NOTIFY_ROUTINE_SLOT,
            "LoadImageNotify",
        ),
    ] {
        let array = bound_data_symbol(nt_base, slot_id, 8)?;
        if array < KERNEL_POINTER_MIN {
            return Err(STATUS_NOT_SUPPORTED);
        }
        for index in 0..NOTIFY_ROUTINE_ENTRY_COUNT {
            let Some(slot_addr) = array.checked_add(index * 8) else {
                break;
            };
            let Some(raw) = read_kernel_u64_checked(slot_addr) else {
                continue;
            };
            let block = raw & !0xF;
            if block < KERNEL_POINTER_MIN {
                continue;
            }
            let Some(routine_addr) = block.checked_add(routine_offset) else {
                continue;
            };
            let Some(routine) = read_kernel_u64_checked(routine_addr) else {
                continue;
            };
            if routine < KERNEL_POINTER_MIN {
                continue;
            }
            if rows.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            rows.push(NotifyCallbackRow {
                routine,
                kind,
                extra: String::from("-"),
            });
        }
    }
    rows.sort_unstable_by_key(|row| (row.routine, row.kind));
    rows.dedup_by_key(|row| (row.routine, row.kind));
    Ok(rows)
}

pub(super) fn collect_registry_notify_rows(nt_base: u64) -> Result<Vec<NotifyCallbackRow>, NTSTATUS> {
    use crate::offset_manifest as m;
    let entry_size =
        bound_struct_size_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_SIZE_SLOT)? as u64;
    if !(0x40..=0x100).contains(&entry_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (list_offset, list_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_LIST_SLOT)?;
    let (cookie_offset, cookie_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_COOKIE_SLOT)?;
    let (context_offset, context_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_CONTEXT_SLOT)?;
    let (function_offset, function_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_FUNCTION_SLOT)?;
    let (altitude_length_offset, altitude_length_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_ALTITUDE_LENGTH_SLOT)?;
    let (altitude_buffer_offset, altitude_buffer_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_ALTITUDE_BUFFER_SLOT)?;
    let (flink_offset, flink_width) = bound_field(m::LIST_ENTRY_FLINK_SLOT)?;
    let (blink_offset, blink_width) = bound_field(m::LIST_ENTRY_BLINK_SLOT)?;
    if list_width != 16
        || !range_fits(list_offset, 16, entry_size)
        || cookie_width != 8
        || !range_fits(cookie_offset, 8, entry_size)
        || context_width != 8
        || !range_fits(context_offset, 8, entry_size)
        || function_width != 8
        || !range_fits(function_offset, 8, entry_size)
        || altitude_length_width != 2
        || !range_fits(altitude_length_offset, 2, entry_size)
        || altitude_buffer_width != 8
        || !range_fits(altitude_buffer_offset, 8, entry_size)
        || flink_width != 8
        || blink_width != 8
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let head = bound_data_symbol(nt_base, m::CM_CALLBACK_LIST_HEAD_SLOT, 8)?;
    if list_head_matches(head, flink_offset, blink_offset) != Some(true) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let Some(mut current_list) = head
        .checked_add(flink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Ok(Vec::new());
    };
    let mut previous_list = head;
    let mut rows = Vec::new();
    let mut seen: Vec<u64> = Vec::new();
    let mut guard = 0u32;
    while current_list != head {
        if current_list < KERNEL_POINTER_MIN
            || current_list & 7 != 0
            || guard >= MAX_UNLOADED_DRIVER_ROWS as u32
            || rows.len() >= MAX_UNLOADED_DRIVER_ROWS
        {
            break;
        }
        guard += 1;
        if seen.contains(&current_list) {
            break;
        }
        if seen.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        seen.push(current_list);
        let Some(flink) = current_list
            .checked_add(flink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        let Some(blink) = current_list
            .checked_add(blink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        if blink != previous_list {
            break;
        }
        if flink != head && (flink < KERNEL_POINTER_MIN || flink & 7 != 0) {
            break;
        }
        let Some(entry) = current_list.checked_sub(list_offset) else {
            break;
        };
        if entry < KERNEL_POINTER_MIN {
            break;
        }
        let Some(function) = entry
            .checked_add(function_offset)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        if function >= KERNEL_POINTER_MIN {
            let cookie = entry
                .checked_add(cookie_offset)
                .and_then(read_kernel_u64_checked)
                .unwrap_or(0);
            let context = entry
                .checked_add(context_offset)
                .and_then(read_kernel_u64_checked)
                .unwrap_or(0);
            let altitude_length = entry
                .checked_add(altitude_length_offset)
                .and_then(|address| {
                    let mut bytes = [0u8; 2];
                    read_kernel(address, &mut bytes).then(|| u16::from_le_bytes(bytes) as usize)
                })
                .unwrap_or(0);
            let altitude_buffer = entry
                .checked_add(altitude_buffer_offset)
                .and_then(read_kernel_u64_checked)
                .unwrap_or(0);
            let altitude = if altitude_length >= 2 {
                read_kernel_utf16_string(altitude_buffer, altitude_length).unwrap_or_default()
            } else {
                String::new()
            };
            let extra = if !altitude.is_empty() {
                format_to_string(format_args!(
                    "Altitude={} Cookie=0x{:X}",
                    altitude, cookie
                ))?
            } else if context >= KERNEL_POINTER_MIN {
                format_to_string(format_args!(
                    "Context=0x{:X} Cookie=0x{:X}",
                    context, cookie
                ))?
            } else {
                format_to_string(format_args!("Cookie=0x{:X}", cookie))?
            };
            if rows.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            rows.push(NotifyCallbackRow {
                routine: function,
                kind: "RegistryNotify",
                extra,
            });
        }
        if flink == current_list || flink == previous_list {
            break;
        }
        previous_list = current_list;
        current_list = flink;
    }
    Ok(rows)
}

pub(super) fn collect_notify_callback_rows(nt_base: u64) -> Result<Vec<NotifyCallbackRow>, NTSTATUS> {
    let mut rows = collect_process_notify_rows(nt_base)?;
    if let Ok(mut registry_rows) = collect_registry_notify_rows(nt_base) {
        rows.append(&mut registry_rows);
    }
    Ok(rows)
}

pub(super) fn render_notify_callback_page(
    rows: &[NotifyCallbackRow],
    cursor: u32,
    limit: u32,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::NOTIFY_CALLBACKS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(8);
        out.push_cell_fmt(format_args!("0x{:016X}", row.routine));
        out.push_table_cell(row.kind);
        write_module_path_row_cell(&mut out, snapshot.find_by_address(row.routine));
        out.push_table_cell("-");
        out.push_table_cell("-");
        out.push_table_cell(&row.extra);
        out.push_table_cell("-");
        out.push_table_cell("-");
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::NOTIFY_CALLBACKS,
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

pub(super) fn build_notify_callback_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    NOTIFY_CALLBACK_SNAPSHOT.with_snapshot(
        (table_id::NOTIFY_CALLBACKS, 0),
        cursor == 0,
        || collect_notify_callback_rows(nt_base),
        |rows| render_notify_callback_page(rows, cursor, limit, &snapshot),
    )
}

// ---------------------------------------------------------------------------
// System callback enable/disable
// ---------------------------------------------------------------------------

const STATUS_NOT_FOUND_CALLBACK: NTSTATUS = 0xC000_0225_u32 as i32;
const STATUS_INVALID_DEVICE_STATE: NTSTATUS = 0xC000_0184_u32 as i32;
const MAX_DISABLED_CALLBACKS: usize = 64;
const NOTIFY_ROUTINE_SLOTS: u32 = 0x40;
const CM_CALLBACK_DELETE_PENDING: u32 = 0x8000_0000;
const CM_CALLBACK_DELETE_WAIT_ITERS: u32 = 5000;
const NOTIFY_RUNDOWN_WAIT_ITERS: u32 = 3000;
const REGISTRY_LIST_MAX_DEPTH: u32 = 512;

extern "system" {
    fn KeEnterCriticalRegion();
    fn KeLeaveCriticalRegion();
    fn ExWaitForRundownProtectionRelease(runref: *mut c_void);
    fn ExFreePoolWithTag(pool: *mut c_void, tag: u32);
    fn RtlCompareAltitudes(altitude1: *const c_void, altitude2: *const c_void) -> i32;
    fn KeDelayExecutionThread(wait_mode: i8, alertable: u8, interval: *const i64) -> NTSTATUS;
}

type ExReferenceCallbackBlockFn = unsafe extern "system" fn(*mut u64) -> u64;
type ExDereferenceCallbackBlockFn = unsafe extern "system" fn(*mut u64, u64);
type ExCompareExchangeCallbackFn = unsafe extern "system" fn(*mut u64, u64, u64) -> u8;
type VoidFn = unsafe extern "system" fn();
type ThreadInfoFn = unsafe extern "system" fn(*mut u64);

#[derive(Clone, Copy)]
struct DisabledCallback {
    active: bool,
    kind: u32,
    slot_index: u32,
    block: u64,
    routine: u64,
    cookie: u64,
    prev: u64,
    next: u64,
    module_base: u64,
    module_path: [u16; 260],
}

const EMPTY_DISABLED_CALLBACK: DisabledCallback = DisabledCallback {
    active: false,
    kind: 0,
    slot_index: 0,
    block: 0,
    routine: 0,
    cookie: 0,
    prev: 0,
    next: 0,
    module_base: 0,
    module_path: [0u16; 260],
};

struct DisabledCallbackCell(UnsafeCell<[DisabledCallback; MAX_DISABLED_CALLBACKS]>);

unsafe impl Sync for DisabledCallbackCell {}

static DISABLED_CALLBACKS: DisabledCallbackCell = DisabledCallbackCell(UnsafeCell::new(
    [EMPTY_DISABLED_CALLBACK; MAX_DISABLED_CALLBACKS],
));

fn disabled_cache_slots() -> *mut [DisabledCallback; MAX_DISABLED_CALLBACKS] {
    DISABLED_CALLBACKS.0.get()
}

fn cache_has_free() -> bool {
    unsafe {
        let slots = &*disabled_cache_slots();
        slots.iter().any(|record| !record.active)
    }
}

fn cache_find_notify(kind: u32, routine: u64) -> Option<usize> {
    unsafe {
        let slots = &*disabled_cache_slots();
        slots.iter().position(|record| {
            record.active && record.kind == kind && record.routine == routine
        })
    }
}

fn cache_find_registry(cookie: u64) -> Option<usize> {
    unsafe {
        let slots = &*disabled_cache_slots();
        slots.iter().position(|record| {
            record.active
                && record.kind == kernel_control_kind::REGISTRY_NOTIFY
                && record.cookie == cookie
        })
    }
}

fn cache_copy(index: usize) -> DisabledCallback {
    unsafe { (*disabled_cache_slots())[index] }
}

fn cache_insert(record: DisabledCallback) -> bool {
    unsafe {
        let slots = &mut *disabled_cache_slots();
        for slot in slots.iter_mut() {
            if !slot.active {
                *slot = record;
                return true;
            }
        }
    }
    false
}

fn cache_remove(index: usize) -> DisabledCallback {
    unsafe {
        let slots = &mut *disabled_cache_slots();
        let old = slots[index];
        slots[index].active = false;
        old
    }
}

fn delay_one_tick() {
    let interval: i64 = -10_000;
    unsafe {
        KeDelayExecutionThread(0, 0, &interval);
    }
}

fn write_kernel_ptr(address: u64, value: u64) -> Result<(), NTSTATUS> {
    if address < KERNEL_POINTER_MIN || address & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe {
        core::ptr::write_volatile(address as *mut u64, value);
    }
    Ok(())
}

fn resolve_notify_helpers(
    nt_base: u64,
) -> Result<
    (
        ExReferenceCallbackBlockFn,
        ExDereferenceCallbackBlockFn,
        ExCompareExchangeCallbackFn,
    ),
    NTSTATUS,
> {
    use crate::offset_manifest as m;
    let reference = bound_code_symbol(nt_base, m::EX_REFERENCE_CALLBACK_BLOCK_SLOT, 16)?;
    let dereference = bound_code_symbol(nt_base, m::EX_DEREFERENCE_CALLBACK_BLOCK_SLOT, 16)?;
    let compare = bound_code_symbol(nt_base, m::EX_COMPARE_EXCHANGE_CALLBACK_SLOT, 16)?;
    Ok(unsafe {
        (
            core::mem::transmute::<u64, ExReferenceCallbackBlockFn>(reference),
            core::mem::transmute::<u64, ExDereferenceCallbackBlockFn>(dereference),
            core::mem::transmute::<u64, ExCompareExchangeCallbackFn>(compare),
        )
    })
}

struct NotifyLayout {
    array_slot: u32,
    routine_offset: u64,
    flags_offset: u64,
}

fn notify_layout(kind: u32) -> Result<NotifyLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let array_slot = match kind {
        kernel_control_kind::PROCESS_NOTIFY => m::PSP_CREATE_PROCESS_NOTIFY_ROUTINE_SLOT,
        kernel_control_kind::THREAD_NOTIFY => m::PSP_CREATE_THREAD_NOTIFY_ROUTINE_SLOT,
        kernel_control_kind::LOAD_IMAGE_NOTIFY => m::PSP_LOAD_IMAGE_NOTIFY_ROUTINE_SLOT,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    let block_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        m::EX_CALLBACK_ROUTINE_BLOCK_SIZE_SLOT,
    )? as u64;
    let (routine_offset, routine_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::EX_CALLBACK_ROUTINE_BLOCK_ROUTINE_SLOT,
    )?;
    let (flags_offset, flags_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::EX_CALLBACK_ROUTINE_BLOCK_FLAGS_SLOT,
    )?;
    if block_size < 0x18
        || routine_width != 8
        || flags_width != 8
        || !range_fits(routine_offset, 8, block_size)
        || !range_fits(flags_offset, 8, block_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(NotifyLayout {
        array_slot,
        routine_offset,
        flags_offset,
    })
}

fn module_identity(snapshot: &ModuleSnapshot, address: u64) -> (u64, [u16; 260]) {
    match snapshot.find_by_address(address) {
        Some((base, _size, path)) => (base, path),
        None => (0, [0u16; 260]),
    }
}

fn module_still_loaded(
    snapshot: &ModuleSnapshot,
    address: u64,
    saved_base: u64,
    saved_path: &[u16; 260],
) -> bool {
    if saved_base < KERNEL_POINTER_MIN {
        return false;
    }
    match snapshot.find_by_address(address) {
        Some((base, _size, path)) => base == saved_base && path == *saved_path,
        None => false,
    }
}

fn wait_notify_block_idle(block: u64) -> bool {
    for _ in 0..NOTIFY_RUNDOWN_WAIT_ITERS {
        match read_kernel_u64_checked(block) {
            Some(0) => return true,
            Some(value) if value & 1 != 0 => return false,
            Some(_) => {}
            None => return false,
        }
        delay_one_tick();
    }
    false
}

fn discard_notify_block(block: u64) {
    if block < KERNEL_POINTER_MIN {
        return;
    }
    unsafe {
        ExWaitForRundownProtectionRelease(block as *mut c_void);
        ExFreePoolWithTag(block as *mut c_void, 0);
    }
}

fn insert_notify_block(
    nt_base: u64,
    layout: &NotifyLayout,
    block: u64,
    preferred_slot: u32,
) -> bool {
    let Ok((_reference, _dereference, compare)) = resolve_notify_helpers(nt_base) else {
        return false;
    };
    let Ok(array) = bound_data_symbol(nt_base, layout.array_slot, 8) else {
        return false;
    };
    if array < KERNEL_POINTER_MIN {
        return false;
    }
    let try_slot = |index: u32| -> bool {
        if index >= NOTIFY_ROUTINE_SLOTS {
            return false;
        }
        let Some(address) = array.checked_add(index as u64 * 8) else {
            return false;
        };
        unsafe { compare(address as *mut u64, block, 0) != 0 }
    };
    if try_slot(preferred_slot) {
        return true;
    }
    for index in 0..NOTIFY_ROUTINE_SLOTS {
        if index == preferred_slot {
            continue;
        }
        if try_slot(index) {
            return true;
        }
    }
    false
}

fn disable_notify(
    nt_base: u64,
    snapshot: &ModuleSnapshot,
    kind: u32,
    routine: u64,
) -> Result<u32, NTSTATUS> {
    let layout = notify_layout(kind)?;
    if cache_find_notify(kind, routine).is_some() {
        return Ok(0);
    }
    if !cache_has_free() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let array = bound_data_symbol(nt_base, layout.array_slot, 8)?;
    if array < KERNEL_POINTER_MIN {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (reference, dereference, compare) = resolve_notify_helpers(nt_base)?;
    let (module_base, module_path) = module_identity(snapshot, routine);
    unsafe {
        KeEnterCriticalRegion();
    }
    let mut found: Option<(u64, u32)> = None;
    for index in 0..NOTIFY_ROUTINE_SLOTS {
        let Some(slot_address) = array.checked_add(index as u64 * 8) else {
            break;
        };
        let Some(raw) = read_kernel_u64_checked(slot_address) else {
            continue;
        };
        if raw == 0 {
            continue;
        }
        let candidate = raw & !0xF;
        if candidate < KERNEL_POINTER_MIN || candidate & 0xF != 0 {
            continue;
        }
        let block = unsafe { reference(slot_address as *mut u64) };
        if block == 0 || block < KERNEL_POINTER_MIN || block & 0xF != 0 {
            continue;
        }
        let matched = block
            .checked_add(layout.routine_offset)
            .and_then(read_kernel_u64_checked)
            == Some(routine);
        if matched {
            let flags_ok = block
                .checked_add(layout.flags_offset)
                .and_then(read_kernel_u64_checked)
                .is_some();
            if flags_ok && unsafe { compare(slot_address as *mut u64, 0, block) } != 0 {
                unsafe {
                    dereference(slot_address as *mut u64, block);
                }
                found = Some((block, index));
                break;
            }
        }
        unsafe {
            dereference(slot_address as *mut u64, block);
        }
    }
    unsafe {
        KeLeaveCriticalRegion();
    }
    let Some((block, slot_index)) = found else {
        return Err(STATUS_NOT_FOUND_CALLBACK);
    };
    let record = DisabledCallback {
        active: true,
        kind,
        slot_index,
        block,
        routine,
        cookie: 0,
        prev: 0,
        next: 0,
        module_base,
        module_path,
    };
    if !cache_insert(record) {
        if wait_notify_block_idle(block)
            && !insert_notify_block(nt_base, &layout, block, slot_index)
        {
            discard_notify_block(block);
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(1)
}

enum EnableOutcome {
    Restored,
    DiscardedHostGone,
}

fn try_restore_notify(
    nt_base: u64,
    snapshot: &ModuleSnapshot,
    record: &DisabledCallback,
) -> Result<EnableOutcome, NTSTATUS> {
    let layout = notify_layout(record.kind)?;
    if !module_still_loaded(
        snapshot,
        record.routine,
        record.module_base,
        &record.module_path,
    ) {
        discard_notify_block(record.block);
        return Ok(EnableOutcome::DiscardedHostGone);
    }
    if !wait_notify_block_idle(record.block) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    if !insert_notify_block(nt_base, &layout, record.block, record.slot_index) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(EnableOutcome::Restored)
}

fn enable_notify(
    nt_base: u64,
    snapshot: &ModuleSnapshot,
    kind: u32,
    routine: u64,
) -> Result<u32, NTSTATUS> {
    let Some(index) = cache_find_notify(kind, routine) else {
        return Err(STATUS_NOT_FOUND_CALLBACK);
    };
    let record = cache_copy(index);
    match try_restore_notify(nt_base, snapshot, &record)? {
        EnableOutcome::Restored => {
            cache_remove(index);
            Ok(1)
        }
        EnableOutcome::DiscardedHostGone => {
            cache_remove(index);
            Ok(2)
        }
    }
}

// ---------------------------------------------------------------------------
// Registry callback enable/disable
// ---------------------------------------------------------------------------

struct RegistryLayout {
    head: u64,
    list_offset: u64,
    flink_offset: u64,
    blink_offset: u64,
    cookie_offset: u64,
    refcount_offset: u64,
    function_offset: u64,
    altitude_offset: u64,
    altitude_buffer_offset: u64,
    object_context_list_offset: u64,
    key_link_offset: u64,
    key_callback_link_offset: u64,
    key_callback_offset: u64,
}

fn registry_layout(nt_base: u64) -> Result<RegistryLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let ctx_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        m::CM_CALLBACK_CONTEXT_SIZE_SLOT,
    )? as u64;
    if !(0x50..=0x200).contains(&ctx_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (list_offset, list_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_LIST_SLOT)?;
    let (cookie_offset, cookie_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_COOKIE_SLOT)?;
    let (function_offset, function_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_CALLBACK_CONTEXT_FUNCTION_SLOT)?;
    let (altitude_offset, altitude_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::CM_CALLBACK_CONTEXT_ALTITUDE_LENGTH_SLOT,
    )?;
    let (altitude_buffer_offset, altitude_buffer_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::CM_CALLBACK_CONTEXT_ALTITUDE_BUFFER_SLOT,
    )?;
    let (refcount_offset, refcount_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::CM_CALLBACK_CONTEXT_REFCOUNT_SLOT,
    )?;
    let (object_context_list_offset, object_context_list_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::CM_CALLBACK_CONTEXT_OBJECT_CONTEXT_LIST_SLOT,
    )?;
    let (flink_offset, flink_width) = bound_field(m::LIST_ENTRY_FLINK_SLOT)?;
    let (blink_offset, blink_width) = bound_field(m::LIST_ENTRY_BLINK_SLOT)?;
    let altitude_end = altitude_offset.checked_add(16);
    if list_width != 16
        || !range_fits(list_offset, 16, ctx_size)
        || cookie_width != 8
        || !range_fits(cookie_offset, 8, ctx_size)
        || function_width != 8
        || !range_fits(function_offset, 8, ctx_size)
        || altitude_width != 2
        || altitude_buffer_width != 8
        || !range_fits(altitude_offset, 2, ctx_size)
        || !range_fits(altitude_buffer_offset, 8, ctx_size)
        || altitude_buffer_offset != altitude_offset.saturating_add(8)
        || altitude_end.is_none_or(|end| end > ctx_size)
        || refcount_width != 4
        || refcount_offset & 3 != 0
        || !range_fits(refcount_offset, 4, ctx_size)
        || object_context_list_width != 16
        || !range_fits(object_context_list_offset, 16, ctx_size)
        || flink_width != 8
        || blink_width != 8
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let key_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        m::CM_KEY_CONTEXT_SIZE_SLOT,
    )? as u64;
    let (key_link_offset, key_link_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_KEY_CONTEXT_KEY_LINK_SLOT)?;
    let (key_callback_link_offset, key_callback_link_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::CM_KEY_CONTEXT_CALLBACK_LINK_SLOT,
    )?;
    let (key_callback_offset, key_callback_width) =
        bound_field_for(offset_module::NTOSKRNL, m::CM_KEY_CONTEXT_CALLBACK_SLOT)?;
    if !(0x30..=0x100).contains(&key_size)
        || key_link_width != 16
        || !range_fits(key_link_offset, 16, key_size)
        || key_callback_link_width != 16
        || !range_fits(key_callback_link_offset, 16, key_size)
        || key_callback_width != 8
        || !range_fits(key_callback_offset, 8, key_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let head = bound_data_symbol(nt_base, m::CM_CALLBACK_LIST_HEAD_SLOT, 8)?;
    if head < KERNEL_POINTER_MIN || head & 7 != 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(RegistryLayout {
        head,
        list_offset,
        flink_offset,
        blink_offset,
        cookie_offset,
        refcount_offset,
        function_offset,
        altitude_offset,
        altitude_buffer_offset,
        object_context_list_offset,
        key_link_offset,
        key_callback_link_offset,
        key_callback_offset,
    })
}

fn resolve_registry_lock_fns(
    nt_base: u64,
) -> Result<(ThreadInfoFn, ThreadInfoFn, VoidFn, VoidFn), NTSTATUS> {
    use crate::offset_manifest as m;
    let init = bound_code_symbol(nt_base, m::CMP_INIT_THREAD_INFO_SLOT, 16)?;
    let cleanup = bound_code_symbol(nt_base, m::CMP_CLEANUP_THREAD_INFO_SLOT, 16)?;
    let lock = bound_code_symbol(nt_base, m::CMP_LOCK_CALLBACK_LIST_EXCLUSIVE_SLOT, 16)?;
    let unlock = bound_code_symbol(nt_base, m::CMP_UNLOCK_CALLBACK_LIST_SLOT, 16)?;
    Ok(unsafe {
        (
            core::mem::transmute::<u64, ThreadInfoFn>(init),
            core::mem::transmute::<u64, ThreadInfoFn>(cleanup),
            core::mem::transmute::<u64, VoidFn>(lock),
            core::mem::transmute::<u64, VoidFn>(unlock),
        )
    })
}

fn resolve_context_list_lock_fns(nt_base: u64) -> Result<(VoidFn, VoidFn), NTSTATUS> {
    use crate::offset_manifest as m;
    let lock = bound_code_symbol(nt_base, m::CMP_LOCK_CONTEXT_LIST_EXCLUSIVE_SLOT, 16)?;
    let unlock = bound_code_symbol(nt_base, m::CMP_UNLOCK_CONTEXT_LIST_SLOT, 16)?;
    Ok(unsafe {
        (
            core::mem::transmute::<u64, VoidFn>(lock),
            core::mem::transmute::<u64, VoidFn>(unlock),
        )
    })
}

struct RegistryContextInfo {
    ctx: u64,
    list_entry: u64,
    prev: u64,
    next: u64,
    refcount: u32,
    function: u64,
}

fn registry_lookup(
    layout: &RegistryLayout,
    cookie: u64,
) -> Result<Option<RegistryContextInfo>, NTSTATUS> {
    let Some(mut current) = layout
        .head
        .checked_add(layout.flink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    let mut guard = 0u32;
    while current != layout.head {
        if guard >= REGISTRY_LIST_MAX_DEPTH || current < KERNEL_POINTER_MIN || current & 7 != 0 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        guard += 1;
        let Some(ctx) = current.checked_sub(layout.list_offset) else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        if ctx < KERNEL_POINTER_MIN {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let Some(cookie_value) = ctx
            .checked_add(layout.cookie_offset)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        let Some(flink) = current
            .checked_add(layout.flink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        if cookie_value == cookie {
            let Some(blink) = current
                .checked_add(layout.blink_offset)
                .and_then(read_kernel_u64_checked)
            else {
                return Err(STATUS_UNSUCCESSFUL);
            };
            let Some(refcount) = ctx
                .checked_add(layout.refcount_offset)
                .and_then(read_kernel_u32_checked)
            else {
                return Err(STATUS_UNSUCCESSFUL);
            };
            let Some(function) = ctx
                .checked_add(layout.function_offset)
                .and_then(read_kernel_u64_checked)
            else {
                return Err(STATUS_UNSUCCESSFUL);
            };
            return Ok(Some(RegistryContextInfo {
                ctx,
                list_entry: current,
                prev: blink,
                next: flink,
                refcount,
                function,
            }));
        }
        if flink == current || flink < KERNEL_POINTER_MIN || flink & 7 != 0 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        current = flink;
    }
    Ok(None)
}

fn registry_unlink(layout: &RegistryLayout, info: &RegistryContextInfo) -> Result<(), NTSTATUS> {
    if info.prev < KERNEL_POINTER_MIN
        || info.next < KERNEL_POINTER_MIN
        || info.prev & 7 != 0
        || info.next & 7 != 0
    {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let prev_next = info
        .prev
        .checked_add(layout.flink_offset)
        .and_then(read_kernel_u64_checked);
    let next_prev = info
        .next
        .checked_add(layout.blink_offset)
        .and_then(read_kernel_u64_checked);
    if prev_next != Some(info.list_entry) || next_prev != Some(info.list_entry) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    write_kernel_ptr(info.prev + layout.flink_offset, info.next)?;
    write_kernel_ptr(info.next + layout.blink_offset, info.prev)?;
    let _ = write_kernel_ptr(info.list_entry + layout.flink_offset, 0);
    let _ = write_kernel_ptr(info.list_entry + layout.blink_offset, 0);
    Ok(())
}

fn registry_try_insert_between(
    layout: &RegistryLayout,
    ctx: u64,
    prev: u64,
    next: u64,
) -> Result<bool, NTSTATUS> {
    let Some(entry) = ctx.checked_add(layout.list_offset) else {
        return Ok(false);
    };
    if entry < KERNEL_POINTER_MIN
        || entry & 7 != 0
        || prev < KERNEL_POINTER_MIN
        || prev & 7 != 0
        || next < KERNEL_POINTER_MIN
        || next & 7 != 0
    {
        return Ok(false);
    }
    if prev == entry || next == entry {
        return Ok(false);
    }
    if prev == next && prev != layout.head {
        return Ok(false);
    }
    if read_kernel_u64_checked(prev + layout.flink_offset) != Some(next)
        || read_kernel_u64_checked(next + layout.blink_offset) != Some(prev)
    {
        return Ok(false);
    }
    write_kernel_ptr(entry + layout.flink_offset, next)?;
    write_kernel_ptr(entry + layout.blink_offset, prev)?;
    write_kernel_ptr(prev + layout.flink_offset, entry)?;
    write_kernel_ptr(next + layout.blink_offset, entry)?;
    Ok(true)
}

fn registry_insert_sorted(layout: &RegistryLayout, ctx: u64) -> Result<(), NTSTATUS> {
    let mut current = layout
        .head
        .checked_add(layout.flink_offset)
        .and_then(read_kernel_u64_checked)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let mut guard = 0u32;
    while current != layout.head {
        if guard >= REGISTRY_LIST_MAX_DEPTH || current < KERNEL_POINTER_MIN || current & 7 != 0 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        guard += 1;
        let existing_ctx = current
            .checked_sub(layout.list_offset)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        if existing_ctx < KERNEL_POINTER_MIN {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let Some(existing_altitude) = existing_ctx.checked_add(layout.altitude_offset) else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        let Some(new_altitude) = ctx.checked_add(layout.altitude_offset) else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        let order = unsafe {
            RtlCompareAltitudes(
                existing_altitude as *const c_void,
                new_altitude as *const c_void,
            )
        };
        if order < 0 {
            let prev = current
                .checked_add(layout.blink_offset)
                .and_then(read_kernel_u64_checked)
                .ok_or(STATUS_UNSUCCESSFUL)?;
            if registry_try_insert_between(layout, ctx, prev, current)? {
                return Ok(());
            }
            return Err(STATUS_UNSUCCESSFUL);
        }
        let next = current
            .checked_add(layout.flink_offset)
            .and_then(read_kernel_u64_checked)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        if next == current {
            return Err(STATUS_UNSUCCESSFUL);
        }
        current = next;
    }
    let tail = layout
        .head
        .checked_add(layout.blink_offset)
        .and_then(read_kernel_u64_checked)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    if !registry_try_insert_between(layout, ctx, tail, layout.head)? {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(())
}

fn disable_registry(
    nt_base: u64,
    snapshot: &ModuleSnapshot,
    cookie: u64,
) -> Result<u32, NTSTATUS> {
    if cache_find_registry(cookie).is_some() {
        return Ok(0);
    }
    if !cache_has_free() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let layout = registry_layout(nt_base)?;
    let (init, cleanup, lock, unlock) = resolve_registry_lock_fns(nt_base)?;
    let mut thread_info = [0u64; 3];
    unsafe {
        init(thread_info.as_mut_ptr());
        lock();
    }
    let mut context_info: Option<RegistryContextInfo> = None;
    let mut status = STATUS_SUCCESS;
    let lookup = registry_lookup(&layout, cookie);
    match lookup {
        Ok(Some(info)) => {
            if info.refcount & CM_CALLBACK_DELETE_PENDING != 0 {
                status = STATUS_NOT_FOUND_CALLBACK;
                unsafe {
                    unlock();
                }
            } else if info.refcount == 0 {
                match registry_unlink(&layout, &info) {
                    Ok(()) => {
                        context_info = Some(info);
                    }
                    Err(error) => {
                        status = error;
                    }
                }
                unsafe {
                    unlock();
                }
            } else {
                let rc_ptr = (info.ctx + layout.refcount_offset) as *const AtomicU32;
                let rc_ref = unsafe { &*rc_ptr };
                let old = rc_ref.fetch_or(CM_CALLBACK_DELETE_PENDING, Ordering::AcqRel);
                if old & CM_CALLBACK_DELETE_PENDING != 0 {
                    status = STATUS_NOT_FOUND_CALLBACK;
                    unsafe {
                        unlock();
                    }
                } else {
                    unsafe {
                        unlock();
                    }
                    let mut drained = false;
                    for _ in 0..CM_CALLBACK_DELETE_WAIT_ITERS {
                        if rc_ref.load(Ordering::Acquire) == CM_CALLBACK_DELETE_PENDING {
                            drained = true;
                            break;
                        }
                        delay_one_tick();
                    }
                    unsafe {
                        lock();
                    }
                    match registry_lookup(&layout, cookie) {
                        Ok(Some(found))
                            if found.ctx == info.ctx
                                && found.refcount == CM_CALLBACK_DELETE_PENDING =>
                        {
                            match registry_unlink(&layout, &found) {
                                Ok(()) => {
                                    rc_ref.store(0, Ordering::Release);
                                    context_info = Some(found);
                                }
                                Err(error) => {
                                    status = error;
                                }
                            }
                        }
                        Ok(Some(found)) if found.ctx == info.ctx => {
                            status = STATUS_UNSUCCESSFUL;
                        }
                        Ok(_) => {
                            status = if drained {
                                STATUS_NOT_FOUND_CALLBACK
                            } else {
                                STATUS_UNSUCCESSFUL
                            };
                        }
                        Err(error) => {
                            status = error;
                        }
                    }
                    if status != STATUS_SUCCESS {
                        if let Ok(Some(found)) = registry_lookup(&layout, cookie) {
                            if found.ctx == info.ctx {
                                let current = rc_ref.load(Ordering::Acquire);
                                if current & CM_CALLBACK_DELETE_PENDING != 0 {
                                    let _ = rc_ref.compare_exchange(
                                        current,
                                        current & !CM_CALLBACK_DELETE_PENDING,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    );
                                }
                            }
                        }
                    }
                    unsafe {
                        unlock();
                    }
                }
            }
        }
        Ok(None) => {
            status = STATUS_NOT_FOUND_CALLBACK;
            unsafe {
                unlock();
            }
        }
        Err(error) => {
            status = error;
            unsafe {
                unlock();
            }
        }
    }
    unsafe {
        cleanup(thread_info.as_mut_ptr());
    }
    if status < 0 {
        return Err(status);
    }
    let Some(info) = context_info else {
        return Err(STATUS_NOT_FOUND_CALLBACK);
    };
    let (module_base, module_path) = module_identity(snapshot, info.function);
    let record = DisabledCallback {
        active: true,
        kind: kernel_control_kind::REGISTRY_NOTIFY,
        slot_index: 0,
        block: info.ctx,
        routine: info.function,
        cookie,
        prev: info.prev,
        next: info.next,
        module_base,
        module_path,
    };
    if !cache_insert(record) {
        // A free slot was checked before unlinking; restore best effort.
        if let Ok((init, cleanup, lock, unlock)) = resolve_registry_lock_fns(nt_base) {
            let mut ti = [0u64; 3];
            unsafe {
                init(ti.as_mut_ptr());
                lock();
                let already = matches!(registry_lookup(&layout, cookie), Ok(Some(_)));
                if !already {
                    let inserted = registry_try_insert_between(
                        &layout,
                        info.ctx,
                        info.prev,
                        info.next,
                    )
                    .unwrap_or(false);
                    if !inserted {
                        let _ = registry_insert_sorted(&layout, info.ctx);
                    }
                }
                unlock();
                cleanup(ti.as_mut_ptr());
            }
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(1)
}

fn discard_registry(
    nt_base: u64,
    layout: &RegistryLayout,
    record: &DisabledCallback,
) -> Result<(), NTSTATUS> {
    let ctx = record.block;
    if ctx < KERNEL_POINTER_MIN || ctx & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (init, cleanup, _lock, _unlock) = resolve_registry_lock_fns(nt_base)?;
    let (ctx_lock, ctx_unlock) = resolve_context_list_lock_fns(nt_base)?;
    let mut thread_info = [0u64; 3];
    unsafe {
        init(thread_info.as_mut_ptr());
        ctx_lock();
    }
    let list_head = ctx + layout.object_context_list_offset;
    let mut clean = true;
    let mut guard = 0u32;
    loop {
        let Some(flink) = list_head
            .checked_add(layout.flink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            clean = false;
            break;
        };
        if flink == list_head {
            break;
        }
        if guard >= 1024 || flink < KERNEL_POINTER_MIN || flink & 7 != 0 {
            clean = false;
            break;
        }
        guard += 1;
        let Some(key_ctx) = flink.checked_sub(layout.key_callback_link_offset) else {
            clean = false;
            break;
        };
        if key_ctx < KERNEL_POINTER_MIN || key_ctx & 7 != 0 {
            clean = false;
            break;
        }
        let callback = key_ctx
            .checked_add(layout.key_callback_offset)
            .and_then(read_kernel_u64_checked);
        if callback != Some(ctx) {
            clean = false;
            break;
        }
        let Some(prev) = flink
            .checked_add(layout.blink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            clean = false;
            break;
        };
        let Some(next) = flink
            .checked_add(layout.flink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            clean = false;
            break;
        };
        if prev < KERNEL_POINTER_MIN
            || next < KERNEL_POINTER_MIN
            || read_kernel_u64_checked(prev + layout.flink_offset) != Some(flink)
            || read_kernel_u64_checked(next + layout.blink_offset) != Some(flink)
        {
            clean = false;
            break;
        }
        if write_kernel_ptr(prev + layout.flink_offset, next).is_err()
            || write_kernel_ptr(next + layout.blink_offset, prev).is_err()
        {
            clean = false;
            break;
        }
        let key_entry = key_ctx + layout.key_link_offset;
        let prev_key = key_entry
            .checked_add(layout.blink_offset)
            .and_then(read_kernel_u64_checked);
        let next_key = key_entry
            .checked_add(layout.flink_offset)
            .and_then(read_kernel_u64_checked);
        if let (Some(prev_key), Some(next_key)) = (prev_key, next_key) {
            if prev_key >= KERNEL_POINTER_MIN
                && next_key >= KERNEL_POINTER_MIN
                && read_kernel_u64_checked(prev_key + layout.flink_offset) == Some(key_entry)
                && read_kernel_u64_checked(next_key + layout.blink_offset) == Some(key_entry)
            {
                let _ = write_kernel_ptr(prev_key + layout.flink_offset, next_key);
                let _ = write_kernel_ptr(next_key + layout.blink_offset, prev_key);
            }
        }
        unsafe {
            ExFreePoolWithTag(key_ctx as *mut c_void, 0);
        }
    }
    let drained = read_kernel_u64_checked(list_head + layout.flink_offset) == Some(list_head);
    unsafe {
        ctx_unlock();
        cleanup(thread_info.as_mut_ptr());
    }
    if !clean || !drained {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let altitude_buffer = ctx
        .checked_add(layout.altitude_buffer_offset)
        .and_then(read_kernel_u64_checked)
        .unwrap_or(0);
    if altitude_buffer >= KERNEL_POINTER_MIN {
        unsafe {
            ExFreePoolWithTag(altitude_buffer as *mut c_void, 0);
        }
    }
    unsafe {
        ExFreePoolWithTag(ctx as *mut c_void, 0);
    }
    Ok(())
}

fn try_restore_registry(
    nt_base: u64,
    snapshot: &ModuleSnapshot,
    record: &DisabledCallback,
) -> Result<EnableOutcome, NTSTATUS> {
    let layout = registry_layout(nt_base)?;
    if !module_still_loaded(
        snapshot,
        record.routine,
        record.module_base,
        &record.module_path,
    ) {
        discard_registry(nt_base, &layout, record)?;
        return Ok(EnableOutcome::DiscardedHostGone);
    }
    let ctx = record.block;
    if ctx < KERNEL_POINTER_MIN || ctx & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (init, cleanup, lock, unlock) = resolve_registry_lock_fns(nt_base)?;
    let mut thread_info = [0u64; 3];
    unsafe {
        init(thread_info.as_mut_ptr());
        lock();
    }
    let insert_result = (|| -> Result<(), NTSTATUS> {
        if registry_lookup(&layout, record.cookie)?.is_some() {
            return Err(STATUS_INVALID_DEVICE_STATE);
        }
        let Some(cookie) = ctx
            .checked_add(layout.cookie_offset)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let Some(function) = ctx
            .checked_add(layout.function_offset)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if cookie != record.cookie || function != record.routine {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let Some(refcount) = ctx
            .checked_add(layout.refcount_offset)
            .and_then(read_kernel_u32_checked)
        else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if refcount != 0 {
            return Err(STATUS_INVALID_DEVICE_STATE);
        }
        let mut inserted = false;
        if record.prev >= KERNEL_POINTER_MIN && record.next >= KERNEL_POINTER_MIN {
            inserted = registry_try_insert_between(&layout, ctx, record.prev, record.next)?;
        }
        if !inserted {
            registry_insert_sorted(&layout, ctx)?;
        }
        Ok(())
    })();
    unsafe {
        unlock();
        cleanup(thread_info.as_mut_ptr());
    }
    insert_result?;
    Ok(EnableOutcome::Restored)
}

fn enable_registry(
    nt_base: u64,
    snapshot: &ModuleSnapshot,
    cookie: u64,
) -> Result<u32, NTSTATUS> {
    let Some(index) = cache_find_registry(cookie) else {
        return Err(STATUS_NOT_FOUND_CALLBACK);
    };
    let record = cache_copy(index);
    match try_restore_registry(nt_base, snapshot, &record)? {
        EnableOutcome::Restored => {
            cache_remove(index);
            Ok(1)
        }
        EnableOutcome::DiscardedHostGone => {
            cache_remove(index);
            Ok(2)
        }
    }
}

fn discard_record(nt_base: Option<u64>, record: &DisabledCallback) {
    match record.kind {
        kernel_control_kind::PROCESS_NOTIFY
        | kernel_control_kind::THREAD_NOTIFY
        | kernel_control_kind::LOAD_IMAGE_NOTIFY => discard_notify_block(record.block),
        kernel_control_kind::REGISTRY_NOTIFY => {
            if let Some(nt_base) = nt_base {
                if let Ok(layout) = registry_layout(nt_base) {
                    let _ = discard_registry(nt_base, &layout, record);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn set_notify_callback_enabled(
    kind: u32,
    target: u64,
    auxiliary: u64,
    enable: bool,
) -> Result<u32, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    match kind {
        kernel_control_kind::PROCESS_NOTIFY
        | kernel_control_kind::THREAD_NOTIFY
        | kernel_control_kind::LOAD_IMAGE_NOTIFY => {
            if auxiliary != 0 || target < KERNEL_POINTER_MIN {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if enable {
                enable_notify(nt_base, &snapshot, kind, target)
            } else {
                disable_notify(nt_base, &snapshot, kind, target)
            }
        }
        kernel_control_kind::REGISTRY_NOTIFY => {
            if target != 0 || auxiliary == 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if enable {
                enable_registry(nt_base, &snapshot, auxiliary)
            } else {
                disable_registry(nt_base, &snapshot, auxiliary)
            }
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub(crate) fn restore_disabled_callbacks() {
    for _ in 0..(MAX_DISABLED_CALLBACKS * 3) {
        let mut next_index = None;
        for index in 0..MAX_DISABLED_CALLBACKS {
            if unsafe { (*disabled_cache_slots())[index].active } {
                next_index = Some(index);
                break;
            }
        }
        let Some(index) = next_index else {
            return;
        };
        let record = cache_copy(index);
        let snapshot = ModuleSnapshot::capture();
        let nt_base = snapshot.as_ref().ok().and_then(|snapshot| {
            snapshot
                .find_base_by_stem("ntoskrnl")
                .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
                .map(|(base, _)| base)
        });
        let mut done = false;
        if let (Ok(snapshot), Some(nt_base)) = (snapshot, nt_base) {
            let outcome = match record.kind {
                kernel_control_kind::PROCESS_NOTIFY
                | kernel_control_kind::THREAD_NOTIFY
                | kernel_control_kind::LOAD_IMAGE_NOTIFY => {
                    try_restore_notify(nt_base, &snapshot, &record).is_ok()
                }
                kernel_control_kind::REGISTRY_NOTIFY => {
                    try_restore_registry(nt_base, &snapshot, &record).is_ok()
                }
                _ => true,
            };
            if outcome {
                cache_remove(index);
                done = true;
            }
        }
        if !done {
            discard_record(nt_base, &record);
            cache_remove(index);
        }
    }
}

// ---------------------------------------------------------------------------
// Legacy filter driver removal
// ---------------------------------------------------------------------------

const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034_u32 as i32;
const IO_TYPE_DRIVER: u16 = 4;
const LEGACY_FILTER_LIST_MAX_DEPTH: u32 = 512;
const SERVICES_KEY_PREFIX: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";

#[repr(C)]
struct RawUnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

const _: () = assert!(core::mem::size_of::<RawUnicodeString>() == 16);

type IopUnloadDriverFn = unsafe extern "system" fn(*const RawUnicodeString, u8) -> NTSTATUS;

fn read_kernel_u16_checked(address: u64) -> Option<u16> {
    let mut bytes = [0u8; 2];
    read_kernel(address, &mut bytes).then(|| u16::from_le_bytes(bytes))
}

fn sanitize_service_component(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let component = trimmed
        .rsplit('\\')
        .next()
        .unwrap_or(trimmed)
        .trim();
    if component.is_empty() || component.len() > 120 {
        return None;
    }
    if !component
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(String::from(component))
}

fn driver_name_service_candidate(driver_object: u64) -> Option<String> {
    let field = driver_object.checked_add(core::mem::offset_of!(DRIVER_OBJECT, DriverName) as u64)?;
    let mut raw = [0u8; 16];
    if !read_kernel(field, &mut raw) {
        return None;
    }
    let length = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let buffer = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    if !(2..=240).contains(&length) || length & 1 != 0 || buffer < KERNEL_POINTER_MIN {
        return None;
    }
    sanitize_service_component(&read_kernel_utf16_string(buffer, length)?)
}

fn module_path_service_candidate(driver_object: u64, snapshot: &ModuleSnapshot) -> Option<String> {
    let start = read_kernel_u64_checked(
        driver_object + (core::mem::offset_of!(DRIVER_OBJECT, DriverStart) as u64),
    )?;
    let (_base, _size, path) = snapshot.find_by_address(start)?;
    let end = path.iter().position(|unit| *unit == 0).unwrap_or(path.len());
    if end == 0 {
        return None;
    }
    let mut name_start = 0usize;
    for (index, unit) in path.iter().enumerate().take(end) {
        if *unit == b'\\' as u16 || *unit == b'/' as u16 {
            name_start = index + 1;
        }
    }
    let mut name_end = end;
    for (index, unit) in path.iter().enumerate().take(end).skip(name_start) {
        if *unit == b'.' as u16 {
            name_end = index;
            break;
        }
    }
    if name_end <= name_start || name_end - name_start > 120 {
        return None;
    }
    let mut name = String::new();
    for unit in &path[name_start..name_end] {
        if *unit > 0x7F {
            return None;
        }
        let ch = *unit as u8 as char;
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')) {
            return None;
        }
        name.push(ch);
    }
    Some(name)
}

fn build_service_key(name: &str) -> Option<([u16; 512], usize)> {
    let prefix = SERVICES_KEY_PREFIX.as_bytes();
    let name_bytes = name.as_bytes();
    let total = prefix.len() + name_bytes.len();
    if total == 0 || total > 500 || name_bytes.is_empty() {
        return None;
    }
    let mut buffer = [0u16; 512];
    for (index, byte) in prefix.iter().chain(name_bytes.iter()).enumerate() {
        buffer[index] = *byte as u16;
    }
    Some((buffer, total * 2))
}

fn call_iop_unload_driver(nt_base: u64, service_name: &str) -> Result<NTSTATUS, NTSTATUS> {
    use crate::offset_manifest as m;
    let Some((mut buffer, byte_length)) = build_service_key(service_name) else {
        return Ok(STATUS_INVALID_PARAMETER);
    };
    let unload_address = bound_code_symbol(nt_base, m::IOP_UNLOAD_DRIVER_SLOT, 16)?;
    let unload: IopUnloadDriverFn =
        unsafe { core::mem::transmute::<u64, IopUnloadDriverFn>(unload_address) };
    let string = RawUnicodeString {
        length: byte_length as u16,
        maximum_length: byte_length as u16,
        buffer: buffer.as_mut_ptr(),
    };
    let status = unsafe { unload(&string, 1) };
    Ok(status)
}

fn count_filter_registrations(nt_base: u64, driver_object: u64) -> Result<u32, NTSTATUS> {
    use crate::offset_manifest as m;
    let head = bound_data_symbol(nt_base, m::IOP_FS_NOTIFY_CHANGE_QUEUE_HEAD_SLOT, 8)?;
    let resource = bound_data_symbol(nt_base, m::IOP_DATABASE_RESOURCE_SLOT, 8)?;
    if head < KERNEL_POINTER_MIN || resource < KERNEL_POINTER_MIN {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (flink_offset, flink_width) = bound_field(m::LIST_ENTRY_FLINK_SLOT)?;
    let (_blink_offset, blink_width) = bound_field(m::LIST_ENTRY_BLINK_SLOT)?;
    if flink_width != 8 || blink_width != 8 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    unsafe {
        KeEnterCriticalRegion();
    }
    let acquired = unsafe {
        ExAcquireResourceExclusiveLite(resource as *mut wdk_sys::ERESOURCE, 1) != 0
    };
    let mut count = 0u32;
    if acquired {
        if let Some(mut node) = head.checked_add(flink_offset).and_then(read_kernel_u64_checked) {
            let mut guard = 0u32;
            while node != head {
                if guard >= LEGACY_FILTER_LIST_MAX_DEPTH
                    || node < KERNEL_POINTER_MIN
                    || node & 7 != 0
                {
                    count = 0;
                    break;
                }
                guard += 1;
                let Some(owner) = node
                    .checked_add(0x10)
                    .and_then(read_kernel_u64_checked)
                else {
                    count = 0;
                    break;
                };
                if owner == driver_object {
                    count = count.saturating_add(1);
                }
                let Some(next) = node
                    .checked_add(flink_offset)
                    .and_then(read_kernel_u64_checked)
                else {
                    count = 0;
                    break;
                };
                if next == node {
                    count = 0;
                    break;
                }
                node = next;
            }
        }
        unsafe {
            ExReleaseResourceLite(resource as *mut wdk_sys::ERESOURCE);
        }
    }
    unsafe {
        KeLeaveCriticalRegion();
    }
    if !acquired {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(count)
}

fn unlink_filter_registrations(
    nt_base: u64,
    driver_object: u64,
) -> Result<u32, NTSTATUS> {
    use crate::offset_manifest as m;
    let head = bound_data_symbol(nt_base, m::IOP_FS_NOTIFY_CHANGE_QUEUE_HEAD_SLOT, 8)?;
    let resource = bound_data_symbol(nt_base, m::IOP_DATABASE_RESOURCE_SLOT, 8)?;
    if head < KERNEL_POINTER_MIN || resource < KERNEL_POINTER_MIN {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (flink_offset, flink_width) = bound_field(m::LIST_ENTRY_FLINK_SLOT)?;
    let (blink_offset, blink_width) = bound_field(m::LIST_ENTRY_BLINK_SLOT)?;
    if flink_width != 8 || blink_width != 8 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let mut removed = 0u32;
    unsafe {
        KeEnterCriticalRegion();
    }
    let acquired = unsafe {
        ExAcquireResourceExclusiveLite(resource as *mut wdk_sys::ERESOURCE, 1) != 0
    };
    if acquired {
        if let Some(mut node) = head.checked_add(flink_offset).and_then(read_kernel_u64_checked) {
            let mut guard = 0u32;
            while node != head {
                if guard >= LEGACY_FILTER_LIST_MAX_DEPTH
                    || node < KERNEL_POINTER_MIN
                    || node & 7 != 0
                {
                    break;
                }
                guard += 1;
                let Some(next) = node
                    .checked_add(flink_offset)
                    .and_then(read_kernel_u64_checked)
                else {
                    break;
                };
                let owner = node
                    .checked_add(0x10)
                    .and_then(read_kernel_u64_checked);
                if owner == Some(driver_object) && next != node {
                    let prev = node
                        .checked_add(blink_offset)
                        .and_then(read_kernel_u64_checked);
                    if let Some(prev) = prev {
                        if prev >= KERNEL_POINTER_MIN
                            && next >= KERNEL_POINTER_MIN
                            && read_kernel_u64_checked(prev + flink_offset) == Some(node)
                            && read_kernel_u64_checked(next + blink_offset) == Some(node)
                        {
                            let _ = write_kernel_ptr(prev + flink_offset, next);
                            let _ = write_kernel_ptr(next + blink_offset, prev);
                            let _ = write_kernel_ptr(node + flink_offset, 0);
                            let _ = write_kernel_ptr(node + blink_offset, 0);
                            unsafe {
                                ExFreePoolWithTag(node as *mut c_void, 0);
                            }
                            removed = removed.saturating_add(1);
                            node = next;
                            continue;
                        }
                    }
                    break;
                }
                if next == node {
                    break;
                }
                node = next;
            }
        }
        unsafe {
            ExReleaseResourceLite(resource as *mut wdk_sys::ERESOURCE);
        }
    }
    unsafe {
        KeLeaveCriticalRegion();
    }
    if !acquired {
        return Err(STATUS_UNSUCCESSFUL);
    }
    if removed == 0 {
        return Err(STATUS_NOT_FOUND_CALLBACK);
    }
    Ok(removed)
}

fn detach_and_delete_driver_devices(driver_object: u64) -> Result<u32, NTSTATUS> {
    let mut removed = 0u32;
    for _ in 0..256u32 {
        let Some(device) = read_kernel_u64_checked(
            driver_object + (core::mem::offset_of!(DRIVER_OBJECT, DeviceObject) as u64),
        ) else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        if device == 0 {
            return Ok(removed);
        }
        if device < KERNEL_POINTER_MIN || device & 7 != 0 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let Some(owner) = device
            .checked_add(core::mem::offset_of!(DEVICE_OBJECT, DriverObject) as u64)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        if owner != driver_object {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let attached = device
            .checked_add(core::mem::offset_of!(DEVICE_OBJECT, AttachedDevice) as u64)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        if attached >= KERNEL_POINTER_MIN && attached & 7 == 0 {
            unsafe {
                IoDetachDevice(device as PDEVICE_OBJECT);
            }
        }
        unsafe {
            IoDeleteDevice(device as PDEVICE_OBJECT);
        }
        removed = removed.saturating_add(1);
    }
    Err(STATUS_UNSUCCESSFUL)
}

pub(crate) fn delete_legacy_filter(driver_object: u64) -> Result<u32, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if driver_object < KERNEL_POINTER_MIN || driver_object & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let nt_base = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    if read_kernel_u16_checked(driver_object) != Some(IO_TYPE_DRIVER) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let driver_start = read_kernel_u64_checked(
        driver_object + (core::mem::offset_of!(DRIVER_OBJECT, DriverStart) as u64),
    )
    .ok_or(STATUS_INVALID_PARAMETER)?;
    if snapshot.find_by_address(driver_start).is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if count_filter_registrations(nt_base, driver_object)? == 0 {
        return Err(STATUS_NOT_FOUND_CALLBACK);
    }
    unsafe {
        ObfReferenceObject(driver_object as *mut c_void);
    }
    let result = (|| -> Result<u32, NTSTATUS> {
        let unload_routine = read_kernel_u64_checked(
            driver_object + (core::mem::offset_of!(DRIVER_OBJECT, DriverUnload) as u64),
        )
        .unwrap_or(0);
        if unload_routine >= KERNEL_POINTER_MIN {
            let mut candidates: [Option<String>; 2] = [None, None];
            candidates[0] = driver_name_service_candidate(driver_object);
            candidates[1] = module_path_service_candidate(driver_object, &snapshot);
            let mut last_status = STATUS_OBJECT_NAME_NOT_FOUND;
            for candidate in candidates.into_iter().flatten() {
                let status = call_iop_unload_driver(nt_base, &candidate)?;
                if status >= 0 {
                    return Ok(1);
                }
                last_status = status;
                if status != STATUS_OBJECT_NAME_NOT_FOUND {
                    break;
                }
            }
            if last_status == STATUS_INVALID_PARAMETER {
                return Err(STATUS_INVALID_PARAMETER);
            }
            return Err(last_status);
        }
        // Driver has no unload routine: unlink its filesystem registrations and
        // detach/delete only the devices owned by this DRIVER_OBJECT. IoDeleteDevice
        // defers freeing while in-flight IRPs still hold device references.
        let removed = unlink_filter_registrations(nt_base, driver_object)?;
        for _ in 0..removed {
            unsafe {
                ObfDereferenceObject(driver_object as *mut c_void);
            }
        }
        detach_and_delete_driver_devices(driver_object)?;
        Ok(1)
    })();
    unsafe {
        ObfDereferenceObject(driver_object as *mut c_void);
    }
    result
}
