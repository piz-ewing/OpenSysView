use super::*;

pub(super) struct MmUnloadedLayout {
    entry_size: u64,
    name_length: u64,
    name_buffer: u64,
    base: u64,
    end: u64,
    timestamp: u64,
}

pub(super) fn load_mm_unloaded_layout() -> Result<MmUnloadedLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let entry_size = bound_struct_size_for(
        offset_module::NTOSKRNL,
        m::MM_UNLOADED_DRIVER_ENTRY_SIZE_SLOT,
    )? as u64;
    if !(0x10..=0x100).contains(&entry_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (name_length, name_length_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::MM_UNLOADED_DRIVER_ENTRY_NAME_LENGTH_SLOT,
    )?;
    let (name_buffer, name_buffer_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::MM_UNLOADED_DRIVER_ENTRY_NAME_BUFFER_SLOT,
    )?;
    let (base, base_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::MM_UNLOADED_DRIVER_ENTRY_BASE_SLOT,
    )?;
    let (end, end_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::MM_UNLOADED_DRIVER_ENTRY_END_SLOT,
    )?;
    let (timestamp, timestamp_width) = bound_field_for(
        offset_module::NTOSKRNL,
        m::MM_UNLOADED_DRIVER_ENTRY_TIMESTAMP_SLOT,
    )?;
    if name_length_width != 2
        || !range_fits(name_length, 2, entry_size)
        || name_buffer_width != 8
        || !range_fits(name_buffer, 8, entry_size)
        || base_width != 8
        || !range_fits(base, 8, entry_size)
        || end_width != 8
        || !range_fits(end, 8, entry_size)
        || timestamp_width != 8
        || !range_fits(timestamp, 8, entry_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(MmUnloadedLayout {
        entry_size,
        name_length,
        name_buffer,
        base,
        end,
        timestamp,
    })
}

pub(super) struct PiDdbLayout {
    list_offset: u64,
    name_length: u64,
    name_buffer: u64,
    timestamp: u64,
    status: u64,
}

pub(super) fn load_pi_ddb_layout() -> Result<PiDdbLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let entry_size =
        bound_struct_size_for(offset_module::NTOSKRNL, m::PI_DDB_CACHE_ENTRY_SIZE_SLOT)? as u64;
    if !(0x20..=0x200).contains(&entry_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (list_offset, list_width) =
        bound_field_for(offset_module::NTOSKRNL, m::PI_DDB_CACHE_ENTRY_LIST_SLOT)?;
    let (name_length, name_length_width) =
        bound_field_for(offset_module::NTOSKRNL, m::PI_DDB_CACHE_ENTRY_NAME_LENGTH_SLOT)?;
    let (name_buffer, name_buffer_width) =
        bound_field_for(offset_module::NTOSKRNL, m::PI_DDB_CACHE_ENTRY_NAME_BUFFER_SLOT)?;
    let (timestamp, timestamp_width) =
        bound_field_for(offset_module::NTOSKRNL, m::PI_DDB_CACHE_ENTRY_TIMESTAMP_SLOT)?;
    let (status, status_width) =
        bound_field_for(offset_module::NTOSKRNL, m::PI_DDB_CACHE_ENTRY_STATUS_SLOT)?;
    if list_width != 16
        || !range_fits(list_offset, 16, entry_size)
        || name_length_width != 2
        || !range_fits(name_length, 2, entry_size)
        || name_buffer_width != 8
        || !range_fits(name_buffer, 8, entry_size)
        || timestamp_width != 4
        || !range_fits(timestamp, 4, entry_size)
        || status_width != 4
        || !range_fits(status, 4, entry_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(PiDdbLayout {
        list_offset,
        name_length,
        name_buffer,
        timestamp,
        status,
    })
}

pub(super) struct HashBucketEntryLayout {
    next: u64,
    name_length: u64,
    name_buffer: u64,
    cert_hash: u64,
    flags: u64,
}

pub(super) fn load_hash_bucket_entry_layout() -> Result<HashBucketEntryLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let entry_size = bound_struct_size_for(
        offset_module::CI,
        m::CI_HASH_BUCKET_ENTRY_SIZE_SLOT,
    )? as u64;
    if !(0x30..=0x100).contains(&entry_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (next, next_width) =
        bound_field_for(offset_module::CI, m::CI_HASH_BUCKET_ENTRY_NEXT_SLOT)?;
    let (name_length, name_length_width) = bound_field_for(
        offset_module::CI,
        m::CI_HASH_BUCKET_ENTRY_NAME_LENGTH_SLOT,
    )?;
    let (name_buffer, name_buffer_width) = bound_field_for(
        offset_module::CI,
        m::CI_HASH_BUCKET_ENTRY_NAME_BUFFER_SLOT,
    )?;
    let (cert_hash, cert_hash_width) =
        bound_field_for(offset_module::CI, m::CI_HASH_BUCKET_ENTRY_CERT_HASH_SLOT)?;
    let (flags, flags_width) =
        bound_field_for(offset_module::CI, m::CI_HASH_BUCKET_ENTRY_FLAGS_SLOT)?;
    if next_width != 8
        || !range_fits(next, 8, entry_size)
        || name_length_width != 2
        || !range_fits(name_length, 2, entry_size)
        || name_buffer_width != 8
        || !range_fits(name_buffer, 8, entry_size)
        || cert_hash_width != 20
        || !range_fits(cert_hash, 20, entry_size)
        || flags_width != 4
        || !range_fits(flags, 4, entry_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(HashBucketEntryLayout {
        next,
        name_length,
        name_buffer,
        cert_hash,
        flags,
    })
}

pub(super) struct PeProcessHashBucketLayout {
    bucket_size: u64,
    next: u64,
    process_id: u64,
    entry_list: u64,
    entry_count: u64,
}

pub(super) fn load_pe_process_hash_bucket_layout() -> Result<PeProcessHashBucketLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let bucket_size = bound_struct_size_for(
        offset_module::CI,
        m::CI_PE_PROCESS_HASH_BUCKET_SIZE_SLOT,
    )? as u64;
    if !(0x28..=0x100).contains(&bucket_size) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (next, next_width) =
        bound_field_for(offset_module::CI, m::CI_PE_PROCESS_HASH_BUCKET_NEXT_SLOT)?;
    let (process_id, process_id_width) = bound_field_for(
        offset_module::CI,
        m::CI_PE_PROCESS_HASH_BUCKET_PROCESS_ID_SLOT,
    )?;
    let (entry_list, entry_list_width) = bound_field_for(
        offset_module::CI,
        m::CI_PE_PROCESS_HASH_BUCKET_ENTRY_LIST_SLOT,
    )?;
    let (entry_count, entry_count_width) = bound_field_for(
        offset_module::CI,
        m::CI_PE_PROCESS_HASH_BUCKET_ENTRY_COUNT_SLOT,
    )?;
    if next_width != 8
        || !range_fits(next, 8, bucket_size)
        || process_id_width != 8
        || !range_fits(process_id, 8, bucket_size)
        || entry_list_width != 8
        || !range_fits(entry_list, 8, bucket_size)
        || entry_count_width != 4
        || !range_fits(entry_count, 4, bucket_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(PeProcessHashBucketLayout {
        bucket_size,
        next,
        process_id,
        entry_list,
        entry_count,
    })
}

pub(super) enum UnloadedDriverRow {
    MmUnloadedDriver {
        name: String,
        base: u64,
        size: u64,
        timestamp: u64,
    },
    PiDdbCache {
        name: String,
        timestamp: u32,
        status: u32,
    },
    HashBucket {
        name: String,
        entry: u64,
        cert_hash: [u8; 20],
        flags: u32,
        process_id: Option<u32>,
    },
}

pub(super) fn collect_mm_unloaded_rows(nt_base: u64) -> Result<Vec<UnloadedDriverRow>, NTSTATUS> {
    use crate::offset_manifest as m;
    let layout = load_mm_unloaded_layout()?;
    let array_symbol = bound_data_symbol(nt_base, m::MM_UNLOADED_DRIVERS_SLOT, 8)?;
    let Some(array) = read_kernel_u64_checked(array_symbol) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    if array == 0 {
        return Ok(Vec::new());
    }
    if array < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let mut rows = Vec::new();
    for index in 0..MM_UNLOADED_DRIVER_CAPACITY {
        let Some(offset) = index.checked_mul(layout.entry_size) else {
            break;
        };
        let Some(entry) = array.checked_add(offset) else {
            break;
        };
        let Some(name) =
            read_kernel_unicode_field(entry, layout.name_length, layout.name_buffer)
        else {
            continue;
        };
        let base = entry
            .checked_add(layout.base)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        let end = entry
            .checked_add(layout.end)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        let timestamp = entry
            .checked_add(layout.timestamp)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        if base < KERNEL_POINTER_MIN || end <= base {
            continue;
        }
        if rows.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        rows.push(UnloadedDriverRow::MmUnloadedDriver {
            name,
            base,
            size: end - base,
            timestamp,
        });
    }
    Ok(rows)
}

pub(super) fn collect_pi_ddb_rows(nt_base: u64) -> Result<Vec<UnloadedDriverRow>, NTSTATUS> {
    use crate::offset_manifest as m;
    let layout = load_pi_ddb_layout()?;
    let (flink_offset, flink_width) = bound_field(m::LIST_ENTRY_FLINK_SLOT)?;
    let (blink_offset, blink_width) = bound_field(m::LIST_ENTRY_BLINK_SLOT)?;
    if flink_width != 8 || blink_width != 8 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let head = bound_data_symbol(nt_base, m::PI_DDB_CACHE_LIST_SLOT, 8)?;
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
        let Some(entry) = current_list.checked_sub(layout.list_offset) else {
            break;
        };
        if entry < KERNEL_POINTER_MIN {
            break;
        }
        let name = read_kernel_unicode_field(entry, layout.name_length, layout.name_buffer)
            .unwrap_or_else(|| String::from("-"));
        let timestamp = entry
            .checked_add(layout.timestamp)
            .and_then(read_kernel_u32_checked)
            .unwrap_or(0);
        let status = entry
            .checked_add(layout.status)
            .and_then(read_kernel_u32_checked)
            .unwrap_or(0);
        if rows.try_reserve(1).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        rows.push(UnloadedDriverRow::PiDdbCache {
            name,
            timestamp,
            status,
        });
        if flink == current_list || flink == previous_list {
            break;
        }
        previous_list = current_list;
        current_list = flink;
    }
    Ok(rows)
}

pub(super) fn collect_hash_bucket_chain(
    head: u64,
    layout: &HashBucketEntryLayout,
    process_id: Option<u32>,
    rows: &mut Vec<UnloadedDriverRow>,
) -> Result<(), NTSTATUS> {
    let mut current = head;
    let mut seen: Vec<u64> = Vec::new();
    while current != 0 {
        if current < KERNEL_POINTER_MIN
            || current & 7 != 0
            || seen.len() >= MAX_UNLOADED_DRIVER_ROWS
            || rows.len() >= MAX_UNLOADED_DRIVER_ROWS
        {
            break;
        }
        if seen.contains(&current) {
            break;
        }
        seen.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        seen.push(current);
        let Some(next) = current
            .checked_add(layout.next)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        let name = read_kernel_unicode_field(current, layout.name_length, layout.name_buffer)
            .unwrap_or_else(|| String::from("-"));
        let mut cert_hash = [0u8; 20];
        if let Some(address) = current.checked_add(layout.cert_hash) {
            let _ = read_kernel(address, &mut cert_hash);
        }
        let flags = current
            .checked_add(layout.flags)
            .and_then(read_kernel_u32_checked)
            .unwrap_or(0);
        rows.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rows.push(UnloadedDriverRow::HashBucket {
            name,
            entry: current,
            cert_hash,
            flags,
            process_id,
        });
        if next == current {
            break;
        }
        current = next;
    }
    Ok(())
}

pub(super) fn collect_kernel_hash_bucket_rows(ci_base: u64) -> Result<Vec<UnloadedDriverRow>, NTSTATUS> {
    use crate::offset_manifest as m;
    let layout = load_hash_bucket_entry_layout()?;
    let symbol = bound_data_symbol_for(
        offset_module::CI,
        ci_base,
        m::CI_KERNEL_HASH_BUCKET_LIST_SLOT,
        8,
    )?;
    let Some(head) = read_kernel_u64_checked(symbol) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    let mut rows = Vec::new();
    collect_hash_bucket_chain(head, &layout, None, &mut rows)?;
    Ok(rows)
}

pub(super) fn collect_pe_process_hash_bucket_rows(
    ci_base: u64,
) -> Result<Vec<UnloadedDriverRow>, NTSTATUS> {
    use crate::offset_manifest as m;
    let entry_layout = load_hash_bucket_entry_layout()?;
    let bucket_layout = load_pe_process_hash_bucket_layout()?;
    let symbol = bound_data_symbol_for(
        offset_module::CI,
        ci_base,
        m::CI_PE_PROCESS_HASH_BUCKET_LIST_SLOT,
        8,
    )?;
    let Some(mut bucket) = read_kernel_u64_checked(symbol) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    let mut rows = Vec::new();
    let mut seen: Vec<u64> = Vec::new();
    while bucket != 0 {
        if bucket < KERNEL_POINTER_MIN
            || bucket & 7 != 0
            || seen.len() >= MAX_UNLOADED_DRIVER_ROWS
            || rows.len() >= MAX_UNLOADED_DRIVER_ROWS
        {
            break;
        }
        if seen.contains(&bucket) {
            break;
        }
        seen.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        seen.push(bucket);
        let Some(next_bucket) = bucket
            .checked_add(bucket_layout.next)
            .and_then(read_kernel_u64_checked)
        else {
            break;
        };
        let process_id = bucket
            .checked_add(bucket_layout.process_id)
            .and_then(read_kernel_u64_checked)
            .map(|value| value as u32);
        let entry_head = bucket
            .checked_add(bucket_layout.entry_list)
            .and_then(read_kernel_u64_checked)
            .unwrap_or(0);
        if process_id.is_some() {
            collect_hash_bucket_chain(entry_head, &entry_layout, process_id, &mut rows)?;
        }
        if next_bucket == bucket {
            break;
        }
        bucket = next_bucket;
    }
    Ok(rows)
}

pub(super) fn format_cert_hash(hash: &[u8; 20]) -> Result<String, NTSTATUS> {
    use core::fmt::Write as _;
    let mut out = String::new();
    out.try_reserve_exact(40)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for byte in hash {
        let _ = write!(out, "{byte:02X}");
    }
    Ok(out)
}

pub(super) fn find_module_base(
    snapshot: &ModuleSnapshot,
    stems: &[&str],
) -> Result<u64, NTSTATUS> {
    stems
        .iter()
        .find_map(|stem| snapshot.find_base_by_stem(stem))
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)
}

pub(super) fn collect_unloaded_driver_snapshot(source: u32) -> Result<Vec<UnloadedDriverRow>, NTSTATUS> {

    let snapshot = ModuleSnapshot::capture()?;
    let rows = match source {
        unloaded_source::MM_UNLOADED_DRIVERS => {
            collect_mm_unloaded_rows(find_module_base(&snapshot, &["ntoskrnl", "ntkrnlmp"])?)?
        }
        unloaded_source::PI_DDB_CACHE_TABLE => {
            collect_pi_ddb_rows(find_module_base(&snapshot, &["ntoskrnl", "ntkrnlmp"])?)?
        }
        unloaded_source::KERNEL_HASH_BUCKET_LIST => {
            collect_kernel_hash_bucket_rows(find_module_base(&snapshot, &["ci"])?)?
        }
        unloaded_source::PE_PROCESS_HASH_BUCKET_LIST => {
            collect_pe_process_hash_bucket_rows(find_module_base(&snapshot, &["ci"])?)?
        }
        _ => return Err(STATUS_NOT_SUPPORTED),
    };
    Ok(rows)
}

pub(super) fn render_unloaded_drivers_page(
    source: u32,
    rows: &[UnloadedDriverRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        source,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(6);
        match row {
            UnloadedDriverRow::MmUnloadedDriver {
                name,
                base,
                size,
                timestamp,
            } => {
                out.push_table_cell(name);
                out.push_cell_fmt(format_args!("0x{:016X}", base));
                out.push_cell_fmt(format_args!("0x{:X}", size));
                out.push_cell_fmt(format_args!("0x{:016X}", timestamp));
                out.push_table_cell("Unloaded");
                out.push_table_cell("-");
            }
            UnloadedDriverRow::PiDdbCache {
                name,
                timestamp,
                status,
            } => {
                out.push_table_cell(name);
                out.push_table_cell("-");
                out.push_table_cell("-");
                out.push_cell_fmt(format_args!("0x{:08X}", timestamp));
                out.push_cell_fmt(format_args!("0x{:08X}", status));
                out.push_table_cell("-");
            }
            UnloadedDriverRow::HashBucket {
                name,
                entry,
                cert_hash,
                flags,
                process_id,
            } => {
                out.push_table_cell(name);
                out.push_cell_fmt(format_args!("0x{:016X}", entry));
                out.push_table_cell("-");
                let hash = format_cert_hash(cert_hash)?;
                out.push_table_cell(&hash);
                out.push_cell_fmt(format_args!("0x{:08X}", flags));
                match process_id {
                    Some(pid) => {
                        out.push_cell_fmt(format_args!("PID {}", pid));
                    }
                    None => {
                        out.push_table_cell("-");
                    }
                }
            }
        }
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        source,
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

pub(super) fn build_unloaded_drivers_page(source: u32, cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let generation = UNLOADED_DRIVER_GENERATION.load(Ordering::Acquire);
    UNLOADED_DRIVER_SNAPSHOT.with_snapshot(
        (source, generation),
        cursor == 0,
        || collect_unloaded_driver_snapshot(source),
        |rows| render_unloaded_drivers_page(source, rows, cursor, limit),
    )
}

pub(super) fn clear_mm_unloaded_drivers(nt_base: u64) -> Result<(), NTSTATUS> {
    use crate::offset_manifest as m;
    let layout = load_mm_unloaded_layout()?;
    let array_symbol = bound_data_symbol(nt_base, m::MM_UNLOADED_DRIVERS_SLOT, 8)?;
    let Some(array) = read_kernel_u64_checked(array_symbol) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    if array == 0 {
        return Ok(());
    }
    if array < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let total = MM_UNLOADED_DRIVER_CAPACITY
        .checked_mul(layout.entry_size)
        .and_then(|value| usize::try_from(value).ok())
        .ok_or(STATUS_NOT_SUPPORTED)?;
    if total == 0 || total > MAX_UNLOADED_CLEAR_BYTES {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let zeros = [0u8; MAX_UNLOADED_CLEAR_BYTES];
    let written = unsafe { crate::memory::write_virtual(0, array, &zeros[..total])? };
    if written != total {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let last_symbol = bound_data_symbol(nt_base, m::MM_LAST_UNLOADED_DRIVER_SLOT, 4)?;
    let zero_index = [0u8; 4];
    let written = unsafe { crate::memory::write_virtual(0, last_symbol, &zero_index)? };
    if written != zero_index.len() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(())
}

pub(super) type ExEnterCriticalRegionAndAcquireResourceExclusiveFn =
    unsafe extern "system" fn(*mut c_void) -> *mut c_void;
pub(super) type ExReleaseResourceAndLeaveCriticalRegionFn = unsafe extern "system" fn(*mut c_void);
pub(super) type RtlDeleteElementGenericTableAvlFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u8;
pub(super) type ExFreePoolFn = unsafe extern "system" fn(*mut c_void);

pub(super) struct ResourceGuard {
    resource: *mut c_void,
    release: ExReleaseResourceAndLeaveCriticalRegionFn,
}

impl Drop for ResourceGuard {
    fn drop(&mut self) {
        unsafe {
            (self.release)(self.resource);
        }
    }
}

pub(super) fn clear_pi_ddb_cache(nt_base: u64) -> Result<(), NTSTATUS> {
    use crate::offset_manifest as m;
    let layout = load_pi_ddb_layout()?;
    let (flink_offset, flink_width) = bound_field(m::LIST_ENTRY_FLINK_SLOT)?;
    let (blink_offset, blink_width) = bound_field(m::LIST_ENTRY_BLINK_SLOT)?;
    if flink_width != 8 || blink_width != 8 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let list_head = bound_data_symbol(nt_base, m::PI_DDB_CACHE_LIST_SLOT, 8)?;
    let table = bound_data_symbol(nt_base, m::PI_DDB_CACHE_TABLE_SLOT, 8)?;
    let lock = bound_data_symbol(nt_base, m::PI_DDB_LOCK_SLOT, 8)?;
    if list_head & 7 != 0 || table & 7 != 0 || lock & 7 != 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let acquire =
        exports::resolve_fn::<ExEnterCriticalRegionAndAcquireResourceExclusiveFn>(
            "ExEnterCriticalRegionAndAcquireResourceExclusive",
        )
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let release = exports::resolve_fn::<ExReleaseResourceAndLeaveCriticalRegionFn>(
        "ExReleaseResourceAndLeaveCriticalRegion",
    )
    .ok_or(STATUS_NOT_SUPPORTED)?;
    let delete = exports::resolve_fn::<RtlDeleteElementGenericTableAvlFn>(
        "RtlDeleteElementGenericTableAvl",
    )
    .ok_or(STATUS_NOT_SUPPORTED)?;
    unsafe {
        acquire(lock as *mut c_void);
    }
    let _guard = ResourceGuard {
        resource: lock as *mut c_void,
        release,
    };
    if list_head_matches(list_head, flink_offset, blink_offset) != Some(true) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let Some(mut current_list) = list_head
        .checked_add(flink_offset)
        .and_then(read_kernel_u64_checked)
    else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    let mut previous_list = list_head;
    let mut guard = 0u32;
    while current_list != list_head {
        if current_list < KERNEL_POINTER_MIN
            || current_list & 7 != 0
            || guard >= MAX_UNLOADED_DRIVER_ROWS as u32
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        guard += 1;
        let Some(flink) = current_list
            .checked_add(flink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        let Some(blink) = current_list
            .checked_add(blink_offset)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        if blink != previous_list {
            return Err(STATUS_UNSUCCESSFUL);
        }
        if flink != list_head && (flink < KERNEL_POINTER_MIN || flink & 7 != 0) {
            return Err(STATUS_UNSUCCESSFUL);
        }
        if flink == current_list {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let Some(entry) = current_list.checked_sub(layout.list_offset) else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        if entry < KERNEL_POINTER_MIN {
            return Err(STATUS_UNSUCCESSFUL);
        }
        // Flink/blink were captured while the entry was alive. RtlDeleteElementGenericTableAvl
        // invokes the AVL table's FreeRoutine, so do not read or free the element afterwards.
        if unsafe { delete(table as *mut c_void, entry as *mut c_void) } == 0 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        // Only neighbor list links (or the list head) are touched after deletion.
        write_kernel_u64(blink + flink_offset, flink)?;
        write_kernel_u64(flink + blink_offset, blink)?;
        previous_list = blink;
        current_list = flink;
    }
    Ok(())
}

pub(super) fn acquire_ci_hash_cache_lock(ci_base: u64) -> Result<ResourceGuard, NTSTATUS> {
    use crate::offset_manifest as m;
    let acquire =
        exports::resolve_fn::<ExEnterCriticalRegionAndAcquireResourceExclusiveFn>(
            "ExEnterCriticalRegionAndAcquireResourceExclusive",
        )
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let release = exports::resolve_fn::<ExReleaseResourceAndLeaveCriticalRegionFn>(
        "ExReleaseResourceAndLeaveCriticalRegion",
    )
    .ok_or(STATUS_NOT_SUPPORTED)?;
    let lock = bound_data_symbol_for(
        offset_module::CI,
        ci_base,
        m::CI_HASH_CACHE_LOCK_SLOT,
        8,
    )?;
    unsafe {
        acquire(lock as *mut c_void);
    }
    Ok(ResourceGuard {
        resource: lock as *mut c_void,
        release,
    })
}

pub(super) fn read_singly_linked_entries(
    head: u64,
    next_offset: u64,
) -> Result<Vec<u64>, NTSTATUS> {
    let mut entries = Vec::new();
    let mut current = head;
    while current != 0 {
        if current < KERNEL_POINTER_MIN
            || current & 7 != 0
            || entries.len() >= MAX_UNLOADED_DRIVER_ROWS
            || entries.contains(&current)
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let Some(next) = current
            .checked_add(next_offset)
            .and_then(read_kernel_u64_checked)
        else {
            return Err(STATUS_UNSUCCESSFUL);
        };
        entries
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        entries.push(current);
        if next == current {
            return Err(STATUS_UNSUCCESSFUL);
        }
        current = next;
    }
    Ok(entries)
}

pub(super) fn clear_kernel_hash_bucket_list(ci_base: u64) -> Result<(), NTSTATUS> {
    use crate::offset_manifest as m;
    let layout = load_hash_bucket_entry_layout()?;
    let list_symbol = bound_data_symbol_for(
        offset_module::CI,
        ci_base,
        m::CI_KERNEL_HASH_BUCKET_LIST_SLOT,
        8,
    )?;
    let free = exports::resolve_fn::<ExFreePoolFn>("ExFreePool")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let _guard = acquire_ci_hash_cache_lock(ci_base)?;
    let Some(head) = read_kernel_u64_checked(list_symbol) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    if head == 0 {
        return Ok(());
    }
    let entries = read_singly_linked_entries(head, layout.next)?;
    if entries.is_empty() {
        return Ok(());
    }
    write_kernel_u64(list_symbol, 0)?;
    for entry in entries {
        unsafe {
            free(entry as *mut c_void);
        }
    }
    Ok(())
}

pub(super) fn clear_pe_process_hash_bucket_list(ci_base: u64) -> Result<(), NTSTATUS> {
    use crate::offset_manifest as m;
    let entry_layout = load_hash_bucket_entry_layout()?;
    let bucket_layout = load_pe_process_hash_bucket_layout()?;
    let list_symbol = bound_data_symbol_for(
        offset_module::CI,
        ci_base,
        m::CI_PE_PROCESS_HASH_BUCKET_LIST_SLOT,
        8,
    )?;
    let free = exports::resolve_fn::<ExFreePoolFn>("ExFreePool")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let _guard = acquire_ci_hash_cache_lock(ci_base)?;
    let Some(head) = read_kernel_u64_checked(list_symbol) else {
        return Err(STATUS_UNSUCCESSFUL);
    };
    if head == 0 {
        return Ok(());
    }
    let buckets = read_singly_linked_entries(head, bucket_layout.next)?;
    if buckets.is_empty() {
        return Ok(());
    }
    // Validate every bucket chain before modifying any kernel list state.
    let mut plan: Vec<(u64, Vec<u64>)> = Vec::new();
    plan.try_reserve_exact(buckets.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for bucket in buckets {
        let entry_head = bucket
            .checked_add(bucket_layout.entry_list)
            .and_then(read_kernel_u64_checked)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        let entries = if entry_head == 0 {
            Vec::new()
        } else {
            read_singly_linked_entries(entry_head, entry_layout.next)?
        };
        plan.push((bucket, entries));
    }
    write_kernel_u64(list_symbol, 0)?;
    for (bucket, entries) in plan {
        if let Some(address) = bucket.checked_add(bucket_layout.entry_list) {
            write_kernel_u64(address, 0)?;
        }
        if let Some(address) = bucket.checked_add(bucket_layout.entry_count) {
            write_kernel_u32(address, 0)?;
        }
        // The bucket allocation embeds its first _HASH_BUCKET_ENTRY right
        // after the bucket header; only separately allocated entries are freed.
        let embedded_entry = bucket.checked_add(bucket_layout.bucket_size);
        for entry in entries {
            if Some(entry) != embedded_entry {
                unsafe {
                    free(entry as *mut c_void);
                }
            }
        }
        unsafe {
            free(bucket as *mut c_void);
        }
    }
    Ok(())
}

pub fn handle_get_unloaded_drivers(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = UnloadedDriversRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != UnloadedDriversRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = request.limit.clamp(1, MAX_TABLE_PAGE_ROWS);
    build_unloaded_drivers_page(request.source, request.cursor, limit)
}

pub fn handle_clear_unloaded_driver_cache(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = UnloadedDriversClearRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != UnloadedDriversClearRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    match request.source {
        unloaded_source::MM_UNLOADED_DRIVERS => {
            clear_mm_unloaded_drivers(find_module_base(&snapshot, &["ntoskrnl", "ntkrnlmp"])?)?
        }
        unloaded_source::PI_DDB_CACHE_TABLE => {
            clear_pi_ddb_cache(find_module_base(&snapshot, &["ntoskrnl", "ntkrnlmp"])?)?
        }
        unloaded_source::KERNEL_HASH_BUCKET_LIST => {
            clear_kernel_hash_bucket_list(find_module_base(&snapshot, &["ci"])?)?
        }
        unloaded_source::PE_PROCESS_HASH_BUCKET_LIST => {
            clear_pe_process_hash_bucket_list(find_module_base(&snapshot, &["ci"])?)?
        }
        _ => return Err(STATUS_NOT_SUPPORTED),
    }
    UNLOADED_DRIVER_GENERATION.fetch_add(1, Ordering::AcqRel);
    Ok(Vec::new())
}

