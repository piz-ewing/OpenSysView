use super::*;

pub(super) fn driver_name_to_unicode(prefix: &str) -> Option<WideBuf<64>> {
    WideBuf::<64>::from_str(prefix)
}

pub(super) struct DriverRef(PDRIVER_OBJECT);

impl DriverRef {
    fn as_ptr(&self) -> PDRIVER_OBJECT {
        self.0
    }
}

impl Drop for DriverRef {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ObfDereferenceObject(self.0.cast());
            }
        }
    }
}

pub(super) fn resolve_driver_object(name: &str) -> Result<(DriverRef, WideBuf<64>), NTSTATUS> {
    let trimmed = name.trim();
    let driver_path = if trimmed.starts_with("\\Driver\\") {
        try_string_from(trimmed)?
    } else {
        let basename = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
        let stem = [".sys", ".exe", ".dll"]
            .iter()
            .find_map(|suffix| {
                basename
                    .len()
                    .checked_sub(suffix.len())
                    .filter(|&index| basename[index..].eq_ignore_ascii_case(suffix))
                    .map(|index| &basename[..index])
            })
            .unwrap_or(basename);
        if stem.is_empty() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        format_to_string(format_args!("\\Driver\\{}", stem))?
    };
    let Some(buffer) = driver_name_to_unicode(&driver_path) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let mut unicode = buffer.as_unicode();
    let object_type = exports::driver_object_type();
    if object_type.is_null() {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let object = unsafe {
        exports::ob_reference_object_by_name(
            &mut unicode,
            object_type,
            0,
            OBJ_CASE_INSENSITIVE,
        )?
    };
    Ok((DriverRef(object.cast::<DRIVER_OBJECT>()), buffer))
}

pub(super) fn major_function_name(index: usize) -> &'static str {
    match index {
        0x00 => "IRP_MJ_CREATE",
        0x01 => "IRP_MJ_CREATE_NAMED_PIPE",
        0x02 => "IRP_MJ_CLOSE",
        0x03 => "IRP_MJ_READ",
        0x04 => "IRP_MJ_WRITE",
        0x05 => "IRP_MJ_QUERY_INFORMATION",
        0x06 => "IRP_MJ_SET_INFORMATION",
        0x07 => "IRP_MJ_QUERY_EA",
        0x08 => "IRP_MJ_SET_EA",
        0x09 => "IRP_MJ_FLUSH_BUFFERS",
        0x0A => "IRP_MJ_QUERY_VOLUME_INFORMATION",
        0x0B => "IRP_MJ_SET_VOLUME_INFORMATION",
        0x0C => "IRP_MJ_DIRECTORY_CONTROL",
        0x0D => "IRP_MJ_FILE_SYSTEM_CONTROL",
        0x0E => "IRP_MJ_DEVICE_CONTROL",
        0x0F => "IRP_MJ_INTERNAL_DEVICE_CONTROL",
        0x10 => "IRP_MJ_SHUTDOWN",
        0x11 => "IRP_MJ_LOCK_CONTROL",
        0x12 => "IRP_MJ_CLEANUP",
        0x13 => "IRP_MJ_CREATE_MAILSLOT",
        0x14 => "IRP_MJ_QUERY_SECURITY",
        0x15 => "IRP_MJ_SET_SECURITY",
        0x16 => "IRP_MJ_POWER",
        0x17 => "IRP_MJ_SYSTEM_CONTROL",
        0x18 => "IRP_MJ_DEVICE_CHANGE",
        0x19 => "IRP_MJ_QUERY_QUOTA",
        0x1A => "IRP_MJ_SET_QUOTA",
        0x1B => "IRP_MJ_PNP",
        _ => "IRP_MJ_UNKNOWN",
    }
}

pub(super) const FAST_IO_NAMES: [&str; 27] = [
    "FastIoCheckIfPossible",
    "FastIoRead",
    "FastIoWrite",
    "FastIoQueryBasicInfo",
    "FastIoQueryStandardInfo",
    "FastIoLock",
    "FastIoUnlockSingle",
    "FastIoUnlockAll",
    "FastIoUnlockAllByKey",
    "FastIoDeviceControl",
    "AcquireFileForNtCreateSection",
    "ReleaseFileForNtCreateSection",
    "FastIoDetachDevice",
    "FastIoQueryNetworkOpenInfo",
    "AcquireForModWrite",
    "MdlRead",
    "MdlReadComplete",
    "PrepareMdlWrite",
    "MdlWriteComplete",
    "FastIoReadCompressed",
    "FastIoWriteCompressed",
    "MdlReadCompleteCompressed",
    "MdlWriteCompleteCompressed",
    "FastIoQueryOpen",
    "ReleaseForModWrite",
    "AcquireForCcFlush",
    "ReleaseForCcFlush",
];

pub(super) struct DispatchTableRow {
    function: alloc::string::String,
    pointer: u64,
    reference: u64,
    anomaly: bool,
}

pub(super) fn module_text_range(module_base: u64, module_size: u64) -> Option<(u64, u64)> {
    if module_base == 0 || module_size < 0x1000 {
        return None;
    }
    let mut dos = [0u8; 0x40];
    if !read_kernel(module_base, &mut dos) || &dos[0..2] != b"MZ" {
        return None;
    }
    let pe_offset = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    if pe_offset.saturating_add(24) > module_size {
        return None;
    }
    let mut header = [0u8; 24];
    if !read_kernel(module_base.saturating_add(pe_offset), &mut header)
        || &header[0..4] != b"PE\0\0"
    {
        return None;
    }
    let section_count = u16::from_le_bytes([header[6], header[7]]) as u64;
    let optional_size = u16::from_le_bytes([header[20], header[21]]) as u64;
    if section_count == 0 || section_count > 96 {
        return None;
    }
    let table_offset = pe_offset
        .saturating_add(24)
        .saturating_add(optional_size);
    if table_offset.saturating_add(section_count * 40) > module_size {
        return None;
    }
    for index in 0..section_count {
        let mut section = [0u8; 40];
        let address = module_base
            .saturating_add(table_offset)
            .saturating_add(index * 40);
        if !read_kernel(address, &mut section) {
            return None;
        }
        if !section[0..5].eq_ignore_ascii_case(b".text") {
            continue;
        }
        let virtual_size =
            u32::from_le_bytes([section[8], section[9], section[10], section[11]]) as u64;
        let virtual_address =
            u32::from_le_bytes([section[12], section[13], section[14], section[15]]) as u64;
        let raw_size =
            u32::from_le_bytes([section[16], section[17], section[18], section[19]]) as u64;
        let size = virtual_size.max(raw_size);
        if size == 0 || virtual_address >= module_size {
            continue;
        }
        let start = module_base.saturating_add(virtual_address);
        let end = start.saturating_add(size.min(module_size - virtual_address));
        if end > start {
            return Some((start, end));
        }
    }
    None
}

pub(super) fn driver_text_range(driver_start: u64) -> Option<(u64, u64)> {
    if driver_start < 0xFFFF_8000_0000_0000 {
        return None;
    }
    let snapshot = ModuleSnapshot::capture().ok()?;
    let (base, size, _) = snapshot.find_by_address(driver_start)?;
    module_text_range(base, size)
}

pub(super) fn append_fast_io_rows(
    driver_object: PDRIVER_OBJECT,
    text: Option<(u64, u64)>,
    rows: &mut Vec<DispatchTableRow>,
) -> Result<(), NTSTATUS> {
    let Some(fast_io_field) = (driver_object as usize as u64)
        .checked_add(core::mem::offset_of!(DRIVER_OBJECT, FastIoDispatch) as u64)
    else {
        return Ok(());
    };
    let fast_io = read_kernel_u64_checked(fast_io_field).unwrap_or(0);
    if fast_io == 0 {
        return Ok(());
    }
    let mut size_bytes = [0u8; 4];
    if !read_kernel(fast_io, &mut size_bytes) {
        return Ok(());
    }
    let declared = u32::from_le_bytes(size_bytes) as usize;
    if !(8..=224).contains(&declared) {
        return Ok(());
    }
    let read_len = declared & !7;
    let mut bytes = [0u8; 224];
    if !read_kernel(fast_io, &mut bytes[..read_len]) {
        return Ok(());
    }
    for (index, name) in FAST_IO_NAMES.iter().enumerate() {
        let offset = 8 + index * 8;
        if offset + 8 > read_len {
            break;
        }
        let pointer = u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        if pointer == 0 {
            continue;
        }
        if rows.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        rows.push(DispatchTableRow {
            function: format_to_string(format_args!("FastIo::{}", name))?,
            pointer,
            reference: fast_io.saturating_add(offset as u64),
            anomaly: !text.is_some_and(|(start, end)| pointer >= start && pointer < end),
        });
    }
    Ok(())
}

pub(super) fn driver_major_functions(driver_object: PDRIVER_OBJECT) -> Result<([u64; IRP_MJ_MAXIMUM_FUNCTION + 1], u64), NTSTATUS> {
    let array_base = (driver_object as usize as u64)
        .checked_add(core::mem::offset_of!(DRIVER_OBJECT, MajorFunction) as u64)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let byte_len = (IRP_MJ_MAXIMUM_FUNCTION + 1) * core::mem::size_of::<u64>();
    let mut bytes = [0u8; (IRP_MJ_MAXIMUM_FUNCTION + 1) * core::mem::size_of::<u64>()];
    if !read_kernel(array_base, &mut bytes[..byte_len]) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let mut functions = [0u64; IRP_MJ_MAXIMUM_FUNCTION + 1];
    for (index, slot) in bytes[..byte_len].as_chunks::<8>().0.iter().enumerate() {
        functions[index] = u64::from_le_bytes(*slot);
    }
    Ok((functions, array_base))
}

pub(super) fn driver_start_address(driver_object: PDRIVER_OBJECT) -> u64 {
    let Some(field) = (driver_object as usize as u64)
        .checked_add(core::mem::offset_of!(DRIVER_OBJECT, DriverStart) as u64)
    else {
        return 0;
    };
    read_kernel_u64_checked(field).unwrap_or(0)
}

pub(super) struct NetworkDispatchSnapshot {
    driver_path: alloc::string::String,
    rows: Vec<DispatchTableRow>,
}

pub(super) fn collect_network_dispatch_snapshot(table: u32) -> Result<Vec<NetworkDispatchSnapshot>, NTSTATUS> {
    let driver = match table {
        table_id::AFD => "\\Driver\\afd",
        table_id::TDX => "\\Driver\\tdx",
        table_id::NSI_PROXY => "\\Driver\\nsiproxy",
        table_id::TCPIP => "\\Driver\\tcpip",
        _ => return Err(STATUS_NOT_SUPPORTED),
    };
    let (driver_ref, _) = resolve_driver_object(driver)?;
    let driver_object = driver_ref.as_ptr();
    let driver_start = driver_start_address(driver_object);
    let driver_path = kernel_module_for_address(driver_start)
        .map(|(_, _, path)| path)
        .unwrap_or([0u16; 260]);
    let driver_path_text = {
        let len = driver_path
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(driver_path.len());
        core::char::decode_utf16(driver_path[..len].iter().copied())
            .collect::<Result<alloc::string::String, _>>()
            .unwrap_or_default()
    };
    let text = driver_text_range(driver_start);
    let (major_functions, major_base) = driver_major_functions(driver_object)?;
    let mut rows: Vec<DispatchTableRow> = Vec::new();
    for (index, function) in major_functions.iter().copied().enumerate() {
        if function != 0 {
            rows.try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            rows.push(DispatchTableRow {
                function: alloc::string::String::from(major_function_name(index)),
                pointer: function,
                reference: major_base.saturating_add((index * 8) as u64),
                anomaly: !text.is_some_and(|(start, end)| function >= start && function < end),
            });
        }
    }
    append_fast_io_rows(driver_object, text, &mut rows)?;
    let mut snapshots: Vec<NetworkDispatchSnapshot> = Vec::new();
    snapshots
        .try_reserve(1)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    snapshots.push(NetworkDispatchSnapshot {
        driver_path: driver_path_text,
        rows,
    });
    Ok(snapshots)
}

pub(super) fn render_network_dispatch_page(
    table: u32,
    snapshot: &NetworkDispatchSnapshot,
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let rows = &snapshot.rows;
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
    for (row_index, row) in rows.iter().enumerate() {
        if row_index < cursor as usize || row_index >= end as usize {
            continue;
        }
        out.begin_table_row(7);
        out.push_table_cell(&row.function);
        out.push_cell_fmt(format_args!("0x{:016X}", row.pointer));
        out.push_table_cell(if snapshot.driver_path.is_empty() {
            "-"
        } else {
            &snapshot.driver_path
        });
        out.push_cell_fmt(format_args!("0x{:016X}", row.reference));
        out.push_table_cell("-");
        out.push_table_cell(if row.anomaly {
            "! outside module .text"
        } else {
            "-"
        });
        out.push_table_cell("");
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

pub(super) fn build_network_dispatch_page(
    table: u32,
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    NETWORK_DISPATCH_SNAPSHOT.with_snapshot(
        (table, 0),
        cursor == 0,
        || collect_network_dispatch_snapshot(table),
        |snapshots| {
            let snapshot = snapshots.first().ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            render_network_dispatch_page(table, snapshot, cursor, limit)
        },
    )
}


pub(super) fn object_name_text(object: *mut c_void) -> alloc::string::String {
    if object.is_null() {
        return alloc::string::String::new();
    }
    let mut buffer = [0u8; 1024];
    let mut returned = 0u32;
    let status = unsafe {
        ObQueryNameString(
            object,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut returned,
        )
    };
    if status < 0 || returned < 16 {
        return alloc::string::String::new();
    }
    let name_len = (u16::from_le_bytes([buffer[0], buffer[1]]) as usize).min(2048);
    let name_ptr = u64::from_le_bytes([
        buffer[8], buffer[9], buffer[10], buffer[11], buffer[12], buffer[13], buffer[14], buffer[15],
    ]);
    if name_ptr == 0 || name_len == 0 {
        return alloc::string::String::new();
    }
    let mut name_bytes = [0u8; 2048];
    if !read_kernel(name_ptr, &mut name_bytes[..name_len]) {
        return alloc::string::String::new();
    }
    let mut units = Vec::new();
    if units.try_reserve_exact(name_len / 2).is_err() {
        return alloc::string::String::new();
    }
    let (pairs, _) = name_bytes[..name_len].as_chunks::<2>();
    for pair in pairs {
        units.push(u16::from_le_bytes(*pair));
    }
    core::char::decode_utf16(units)
        .collect::<Result<alloc::string::String, _>>()
        .unwrap_or_default()
}

pub(super) struct DeviceRefList(Vec<PDEVICE_OBJECT>);

impl Drop for DeviceRefList {
    fn drop(&mut self) {
        for device in self.0.iter().copied() {
            if !device.is_null() {
                unsafe {
                    ObfDereferenceObject(device.cast());
                }
            }
        }
    }
}

pub(super) fn enumerate_driver_devices(driver_object: PDRIVER_OBJECT) -> Result<DeviceRefList, NTSTATUS> {
    let mut needed = 0u32;
    let status = unsafe {
        IoEnumerateDeviceObjectList(driver_object, null_mut(), 0, &mut needed)
    };
    if status < 0 && status != STATUS_BUFFER_TOO_SMALL {
        return Err(status);
    }
    if needed == 0 {
        return Ok(DeviceRefList(Vec::new()));
    }
    if needed as usize > 4096 {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let mut devices = DeviceRefList(Vec::new());
    devices
        .0
        .try_reserve_exact(needed as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    devices.0.resize(needed as usize, null_mut());
    let mut returned = 0u32;
    let status = unsafe {
        IoEnumerateDeviceObjectList(
            driver_object,
            devices.0.as_mut_ptr(),
            (needed as usize * core::mem::size_of::<PDEVICE_OBJECT>()) as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return Err(status);
    }
    devices.0.truncate((returned as usize).min(needed as usize));
    Ok(devices)
}

pub(super) fn device_u32_field(device: PDEVICE_OBJECT, field_offset: usize) -> u32 {
    (device as usize as u64)
        .checked_add(field_offset as u64)
        .and_then(read_kernel_u32_checked)
        .unwrap_or(0)
}

pub(super) fn device_pointer_field(device: PDEVICE_OBJECT, field_offset: usize) -> u64 {
    (device as usize as u64)
        .checked_add(field_offset as u64)
        .and_then(read_kernel_u64_checked)
        .unwrap_or(0)
}

pub fn handle_driver_devices(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = DriverInfoRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != DriverInfoRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let len = request.name.iter().position(|unit| *unit == 0).unwrap_or(request.name.len());
    let name = core::char::decode_utf16(request.name[..len].iter().copied())
        .collect::<Result<alloc::string::String, _>>()
        .unwrap_or_default();
    let (driver_ref, _) = resolve_driver_object(&name)?;
    let devices = enumerate_driver_devices(driver_ref.as_ptr())?;
    let total = devices.0.len() as u32;
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(0, total, 0, total))?;
    for raw_device in devices.0.iter().copied() {
        let name = object_name_text(raw_device.cast());
        out.begin_table_row(7);
        out.push_cell_fmt(format_args!("0x{:016X}", raw_device as usize as u64));
        out.push_table_cell(if name.is_empty() { "-" } else { &name });
        out.push_cell_fmt(format_args!(
            "0x{:X}",
            device_u32_field(raw_device, core::mem::offset_of!(DEVICE_OBJECT, Flags))
        ));
        out.push_cell_fmt(format_args!(
            "{}",
            device_u32_field(raw_device, core::mem::offset_of!(DEVICE_OBJECT, ReferenceCount))
                as i32
        ));
        out.push_cell_fmt(format_args!(
            "0x{:X}",
            device_u32_field(raw_device, core::mem::offset_of!(DEVICE_OBJECT, DeviceType))
        ));
        out.push_cell_fmt(format_args!(
            "0x{:016X}",
            device_pointer_field(raw_device, core::mem::offset_of!(DEVICE_OBJECT, NextDevice))
        ));
        out.push_cell_fmt(format_args!(
            "0x{:016X}",
            device_pointer_field(raw_device, core::mem::offset_of!(DEVICE_OBJECT, AttachedDevice))
        ));
    }
    let header = table_header(0, total, 0, total);
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}

pub fn handle_driver_dispatch(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = DriverInfoRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != DriverInfoRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let len = request.name.iter().position(|unit| *unit == 0).unwrap_or(request.name.len());
    let name = core::char::decode_utf16(request.name[..len].iter().copied())
        .collect::<Result<alloc::string::String, _>>()
        .unwrap_or_default();
    let (driver_ref, _) = resolve_driver_object(&name)?;
    let driver_object = driver_ref.as_ptr();
    let mut out = PayloadBuf::new(60 * 1024)?;
    let (major_functions, major_base) = driver_major_functions(driver_object)?;
    let rows: Vec<usize> = (0..=IRP_MJ_MAXIMUM_FUNCTION)
        .filter(|index| major_functions[*index] != 0)
        .collect();
    let total = rows.len() as u32;
    let header_offset = out.len();
    out.push_struct(&table_header(0, total, 0, total))?;
    let driver_path = kernel_module_for_address(driver_start_address(driver_object));
    let path_text = {
        let path = driver_path.map(|(_, _, p)| p).unwrap_or([0u16; 260]);
        let len = path.iter().position(|unit| *unit == 0).unwrap_or(path.len());
        core::char::decode_utf16(path[..len].iter().copied())
            .collect::<Result<alloc::string::String, _>>()
            .unwrap_or_default()
    };
    for index in rows {
        let pointer = major_functions[index];
        let slot = major_base.saturating_add((index * 8) as u64);
        out.begin_table_row(6);
        out.push_table_cell(major_function_name(index));
        out.push_cell_fmt(format_args!("0x{:016X}", pointer));
        out.push_table_cell(if path_text.is_empty() { "-" } else { &path_text });
        out.push_cell_fmt(format_args!("0x{:016X}", slot));
        out.push_table_cell("-");
        out.push_table_cell("-");
    }
    let header = table_header(0, total, 0, total);
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}
