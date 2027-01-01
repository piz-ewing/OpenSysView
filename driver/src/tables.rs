use crate::exports;
use crate::modules::ModuleSnapshot;
use crate::flt::PFLT_FILTER;
use crate::memory::read_virtual;
use crate::payload::{format_to_string, try_string_from, PayloadBuf};
use crate::util::WideBuf;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null_mut, NonNull};
use core::sync::atomic::{AtomicU64, Ordering};
use opensysview_proto::{
    ndis_block_kind, offset_module, offset_slot_kind, table_id, unloaded_source, DriverInfoRequest,
    NdisBlockRequest, QueryTableRequest, TablePageHeader, UnloadedDriversClearRequest,
    UnloadedDriversRequest, MAX_TABLE_PAGE_ROWS,
};
use wdk_sys::ntddk::{
    IoEnumerateRegisteredFiltersList, KeGetProcessorNumberFromIndex, KeQueryActiveProcessorCountEx,
    KeSetSystemGroupAffinityThread, KeRevertToUserGroupAffinityThread, ObfDereferenceObject,
    ObQueryNameString, PsCreateSystemThread, PsGetThreadProcessId, PsLookupThreadByThreadId,
    PsTerminateSystemThread, ZwClose,
};
use wdk_sys::{
    DEVICE_OBJECT, DRIVER_OBJECT, GROUP_AFFINITY, HANDLE, NTSTATUS, PDEVICE_OBJECT,
    PDRIVER_OBJECT, PEPROCESS, PETHREAD, PROCESSOR_NUMBER, PVOID,
};


mod drivers;
mod gui;
mod network;
mod notify;
mod objects;
mod timers;
mod unloaded;

use drivers::{NetworkDispatchSnapshot, *};
use gui::*;
use network::*;
use notify::*;
use objects::*;
use timers::*;
use unloaded::*;

pub use drivers::{handle_driver_devices, handle_driver_dispatch};
pub use network::{handle_ndis_properties, remove_wfp_callout, set_wfp_callout_enabled};
pub(crate) use network::{restore_all_ndis_bypass, set_ndis_filter_bypassed};
pub use notify::remove_debug_callback_by_routine;
pub(crate) use gui::remove_gui_object;
pub(crate) use notify::{
    delete_legacy_filter, restore_disabled_callbacks, set_notify_callback_enabled,
};
pub use objects::{handle_object_type_methods, remove_object_callback, set_object_callback_enabled};
pub use timers::stop_io_timer;
pub use unloaded::{handle_clear_unloaded_driver_cache, handle_get_unloaded_drivers};

const STATUS_SUCCESS: NTSTATUS = 0;
const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001_u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023_u32 as i32;
const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0222_u32 as i32;
const STATUS_REVISION_MISMATCH: NTSTATUS = 0xC000_0059_u32 as i32;

static TIMER_SNAPSHOT: crate::snapshot_cache::SnapshotCache<TimerRow> =
    crate::snapshot_cache::SnapshotCache::new();
static NOTIFY_CALLBACK_SNAPSHOT: crate::snapshot_cache::SnapshotCache<NotifyCallbackRow> =
    crate::snapshot_cache::SnapshotCache::new();
static WORKER_SNAPSHOT: crate::snapshot_cache::SnapshotCache<WorkerRow> =
    crate::snapshot_cache::SnapshotCache::new();
static HOTKEY_SNAPSHOT: crate::snapshot_cache::SnapshotCache<HotkeyRow> =
    crate::snapshot_cache::SnapshotCache::new();
static WFP_CALLOUT_SNAPSHOT: crate::snapshot_cache::SnapshotCache<WfpCalloutRow> =
    crate::snapshot_cache::SnapshotCache::new();
static OBJECT_CALLBACK_SNAPSHOT: crate::snapshot_cache::SnapshotCache<ObjectCallbackRow> =
    crate::snapshot_cache::SnapshotCache::new();
static NDIS_SNAPSHOT: crate::snapshot_cache::SnapshotCache<NdisRow> =
    crate::snapshot_cache::SnapshotCache::new();
static NOTIFY_FILTER_SNAPSHOT: crate::snapshot_cache::SnapshotCache<NotifyFilterRow> =
    crate::snapshot_cache::SnapshotCache::new();
static DEBUG_CALLBACK_SNAPSHOT: crate::snapshot_cache::SnapshotCache<DebugCallbackRow> =
    crate::snapshot_cache::SnapshotCache::new();
static IDT_SNAPSHOT: crate::snapshot_cache::SnapshotCache<IdtRow> =
    crate::snapshot_cache::SnapshotCache::new();
static GDT_SNAPSHOT: crate::snapshot_cache::SnapshotCache<GdtRow> =
    crate::snapshot_cache::SnapshotCache::new();
static SSDT_SNAPSHOT: crate::snapshot_cache::SnapshotCache<SsdtRow> =
    crate::snapshot_cache::SnapshotCache::new();
static GUI_MESSAGE_HOOK_SNAPSHOT: crate::snapshot_cache::SnapshotCache<GuiMessageHookRow> =
    crate::snapshot_cache::SnapshotCache::new();
static GUI_EVENT_HOOK_SNAPSHOT: crate::snapshot_cache::SnapshotCache<GuiEventHookRow> =
    crate::snapshot_cache::SnapshotCache::new();
static GUI_WINDOW_TIMER_SNAPSHOT: crate::snapshot_cache::SnapshotCache<GuiWindowTimerRow> =
    crate::snapshot_cache::SnapshotCache::new();
static GUI_HANDLE_SNAPSHOT: crate::snapshot_cache::SnapshotCache<GuiHandleRow> =
    crate::snapshot_cache::SnapshotCache::new();
static MINIFILTER_OPERATION_SNAPSHOT: crate::snapshot_cache::SnapshotCache<MinifilterOperationRow> =
    crate::snapshot_cache::SnapshotCache::new();
static MINIFILTER_SNAPSHOT: crate::snapshot_cache::SnapshotCache<MinifilterRow> =
    crate::snapshot_cache::SnapshotCache::new();
static UNLOADED_DRIVER_SNAPSHOT: crate::snapshot_cache::SnapshotCache<UnloadedDriverRow> =
    crate::snapshot_cache::SnapshotCache::new();
static NETWORK_DISPATCH_SNAPSHOT: crate::snapshot_cache::SnapshotCache<NetworkDispatchSnapshot> =
    crate::snapshot_cache::SnapshotCache::new();
static UNLOADED_DRIVER_GENERATION: AtomicU64 = AtomicU64::new(1);

pub fn init_table_caches() -> bool {
    if !TIMER_SNAPSHOT.init()
        || !NOTIFY_CALLBACK_SNAPSHOT.init()
        || !WORKER_SNAPSHOT.init()
        || !HOTKEY_SNAPSHOT.init()
        || !WFP_CALLOUT_SNAPSHOT.init()
        || !OBJECT_CALLBACK_SNAPSHOT.init()
        || !NDIS_SNAPSHOT.init()
        || !NOTIFY_FILTER_SNAPSHOT.init()
        || !DEBUG_CALLBACK_SNAPSHOT.init()
        || !IDT_SNAPSHOT.init()
        || !GDT_SNAPSHOT.init()
        || !SSDT_SNAPSHOT.init()
        || !GUI_MESSAGE_HOOK_SNAPSHOT.init()
        || !GUI_EVENT_HOOK_SNAPSHOT.init()
        || !GUI_WINDOW_TIMER_SNAPSHOT.init()
        || !GUI_HANDLE_SNAPSHOT.init()
        || !MINIFILTER_OPERATION_SNAPSHOT.init()
        || !MINIFILTER_SNAPSHOT.init()
        || !UNLOADED_DRIVER_SNAPSHOT.init()
        || !NETWORK_DISPATCH_SNAPSHOT.init()
    {
        shutdown_table_caches();
        return false;
    }
    true
}

pub fn shutdown_table_caches() {
    TIMER_SNAPSHOT.shutdown();
    NOTIFY_CALLBACK_SNAPSHOT.shutdown();
    WORKER_SNAPSHOT.shutdown();
    HOTKEY_SNAPSHOT.shutdown();
    WFP_CALLOUT_SNAPSHOT.shutdown();
    OBJECT_CALLBACK_SNAPSHOT.shutdown();
    NDIS_SNAPSHOT.shutdown();
    NOTIFY_FILTER_SNAPSHOT.shutdown();
    DEBUG_CALLBACK_SNAPSHOT.shutdown();
    IDT_SNAPSHOT.shutdown();
    GDT_SNAPSHOT.shutdown();
    SSDT_SNAPSHOT.shutdown();
    GUI_MESSAGE_HOOK_SNAPSHOT.shutdown();
    GUI_EVENT_HOOK_SNAPSHOT.shutdown();
    GUI_WINDOW_TIMER_SNAPSHOT.shutdown();
    GUI_HANDLE_SNAPSHOT.shutdown();
    MINIFILTER_OPERATION_SNAPSHOT.shutdown();
    MINIFILTER_SNAPSHOT.shutdown();
    UNLOADED_DRIVER_SNAPSHOT.shutdown();
    NETWORK_DISPATCH_SNAPSHOT.shutdown();
}

const ALL_PROCESSOR_GROUPS: u16 = 0xFFFF;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const IRP_MJ_MAXIMUM_FUNCTION: usize = 27;
const KERNEL_POINTER_MIN: u64 = 0xFFFF_8000_0000_0000;
const MAX_TIMER_CPUS: u32 = 256;
const MAX_TIMER_ENTRIES: u32 = 4096;
const MAX_TIMERS_PER_LIST: u32 = 1024;
const MAX_IO_TIMERS: u32 = 4096;
const MAX_DPCS_PER_LIST: u32 = 1024;
const MAX_TIMERS_TOTAL: usize = 32_768;
const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004_u32 as i32;
const MAX_SYSTEM_PROCESS_INFO_BYTES: usize = 64 * 1024 * 1024;
const SYSTEM_PROCESS_HEADER_SIZE: usize = 0x100;
const SYSTEM_THREAD_ENTRY_SIZE: usize = 0x50;
const MAX_SYSTEM_PROCESS_ENTRIES: usize = 65_536;
const MAX_WORKER_THREADS: usize = 8192;
const CODE_SYMBOL_WIDTH: u32 = 16;
const MAX_DEBUG_CALLBACKS_PER_LIST: u32 = 1024;
const MAX_DEBUG_CALLBACKS_TOTAL: usize = 4096;
const MAX_NDIS_BLOCKS_PER_LIST: u32 = 4096;
const MAX_NDIS_ROWS: usize = 8192;
const MAX_NDIS_STRING_UNITS: usize = 128;
const MAX_MINIFILTER_OPERATIONS: usize = 8192;
const MAX_MINIFILTER_REGISTRATIONS: usize = 128;
const MM_UNLOADED_DRIVER_CAPACITY: u64 = 50;
const MAX_UNLOADED_DRIVER_ROWS: usize = 4096;
const MAX_UNLOADED_STRING_UNITS: usize = 260;
const MAX_UNLOADED_CLEAR_BYTES: usize = 0x800;
const MAX_WFP_CALLOUTS: u32 = 0x4000;
const WFP_CALLOUT_RECORD_MAX: usize = 0x100;

extern "system" {
    fn ZwQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
    fn IoEnumerateDeviceObjectList(
        driver_object: PDRIVER_OBJECT,
        device_object_list: *mut PDEVICE_OBJECT,
        device_object_list_size: u32,
        actual_number_device_objects: *mut u32,
    ) -> NTSTATUS;
    fn IoGetLowerDeviceObject(device_object: PDEVICE_OBJECT) -> PDEVICE_OBJECT;
}

struct TablesPagedBuf {
    ptr: NonNull<u8>,
    len: usize,
}

impl TablesPagedBuf {
    fn new(len: usize) -> Result<Self, NTSTATUS> {
        let ptr = crate::pool::alloc_paged(len).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self { ptr, len })
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    fn truncate(&mut self, len: usize) {
        if len <= self.len {
            self.len = len;
        }
    }
}

impl Drop for TablesPagedBuf {
    fn drop(&mut self) {
        unsafe {
            crate::pool::free_pool(self.ptr);
        }
    }
}

extern "system" {
    fn FltEnumerateFilters(
        filter_list: *mut PFLT_FILTER,
        filter_list_size: u32,
        number_filters_returned: *mut u32,
    ) -> NTSTATUS;
    fn FltGetFilterInformation(
        filter: PFLT_FILTER,
        information_class: u32,
        buffer: PVOID,
        buffer_size: u32,
        bytes_returned: *mut u32,
    ) -> NTSTATUS;
    fn FltObjectDereference(filter: PFLT_FILTER);
}

struct AffinityGuard {
    previous: GROUP_AFFINITY,
}

impl Drop for AffinityGuard {
    fn drop(&mut self) {
        unsafe {
            KeRevertToUserGroupAffinityThread(&mut self.previous);
        }
    }
}

fn active_cpu_count() -> u32 {
    let count = unsafe { KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS) };
    if count == 0 { 1 } else { count }
}

fn for_each_cpu(mut callback: impl FnMut(u32) -> bool) {
    let count = active_cpu_count();
    for index in 0..count {
        let mut number: PROCESSOR_NUMBER = unsafe { core::mem::zeroed() };
        let status = unsafe { KeGetProcessorNumberFromIndex(index, &mut number) };
        if status < 0 {
            continue;
        }
        let mut affinity: GROUP_AFFINITY = unsafe { core::mem::zeroed() };
        affinity.Group = number.Group;
        affinity.Mask = 1u64 << number.Number;
        let mut previous: GROUP_AFFINITY = unsafe { core::mem::zeroed() };
        unsafe {
            KeSetSystemGroupAffinityThread(&mut affinity, &mut previous);
        }
        let _guard = AffinityGuard { previous };
        if !callback(index) {
            break;
        }
    }
}

fn read_idtr(limit: &mut u16, base: &mut u64) -> bool {
    let mut bytes = [0u8; 10];
    unsafe {
        core::arch::asm!("sidt [{}]", in(reg) bytes.as_mut_ptr(), options(nostack, preserves_flags));
    }
    *limit = u16::from_le_bytes([bytes[0], bytes[1]]);
    *base = u64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    *base != 0
}

fn read_gdtr(limit: &mut u16, base: &mut u64) -> bool {
    let mut bytes = [0u8; 10];
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) bytes.as_mut_ptr(), options(nostack, preserves_flags));
    }
    *limit = u16::from_le_bytes([bytes[0], bytes[1]]);
    *base = u64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    *base != 0
}

fn read_kernel(address: u64, buffer: &mut [u8]) -> bool {
    if address < KERNEL_POINTER_MIN {
        return false;
    }
    unsafe { read_virtual(0, address, buffer).is_ok() }
}

fn read_kernel_u64_checked(address: u64) -> Option<u64> {
    if address < KERNEL_POINTER_MIN {
        return None;
    }
    let mut bytes = [0u8; 8];
    read_kernel(address, &mut bytes).then(|| u64::from_le_bytes(bytes))
}

fn read_kernel_u32_checked(address: u64) -> Option<u32> {
    if address < KERNEL_POINTER_MIN {
        return None;
    }
    let mut bytes = [0u8; 4];
    read_kernel(address, &mut bytes).then(|| u32::from_le_bytes(bytes))
}

fn write_kernel_u64(address: u64, value: u64) -> Result<(), NTSTATUS> {
    if address < KERNEL_POINTER_MIN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let bytes = value.to_le_bytes();
    let written = unsafe { crate::memory::write_virtual(0, address, &bytes)? };
    if written != bytes.len() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(())
}

fn write_kernel_u32(address: u64, value: u32) -> Result<(), NTSTATUS> {
    if address < KERNEL_POINTER_MIN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let bytes = value.to_le_bytes();
    let written = unsafe { crate::memory::write_virtual(0, address, &bytes)? };
    if written != bytes.len() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(())
}

fn read_kernel_utf16_string(address: u64, byte_length: usize) -> Option<String> {
    if address < KERNEL_POINTER_MIN || byte_length < 2 {
        return None;
    }
    let units = (byte_length / 2).min(MAX_UNLOADED_STRING_UNITS);
    if units == 0 {
        return None;
    }
    let mut bytes = [0u8; MAX_UNLOADED_STRING_UNITS * 2];
    if !read_kernel(address, &mut bytes[..units * 2]) {
        return None;
    }
    let mut units_buf = [0u16; MAX_UNLOADED_STRING_UNITS];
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

fn read_kernel_unicode_field(
    entry: u64,
    length_offset: u64,
    buffer_offset: u64,
) -> Option<String> {
    if entry < KERNEL_POINTER_MIN {
        return None;
    }
    let length_address = entry.checked_add(length_offset)?;
    let mut length_bytes = [0u8; 2];
    if !read_kernel(length_address, &mut length_bytes) {
        return None;
    }
    let byte_length = u16::from_le_bytes(length_bytes) as usize;
    let buffer = entry
        .checked_add(buffer_offset)
        .and_then(read_kernel_u64_checked)?;
    read_kernel_utf16_string(buffer, byte_length)
}

fn le_u8_at(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset).copied()
}

fn le_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset.checked_add(8)?)?
        .try_into()
        .ok()
        .map(u64::from_le_bytes)
}

fn le_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset.checked_add(4)?)?
        .try_into()
        .ok()
        .map(u32::from_le_bytes)
}

fn le_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset.checked_add(2)?)?
        .try_into()
        .ok()
        .map(u16::from_le_bytes)
}

fn bound_struct_size_for(module_id: u32, slot_id: u32) -> Result<u32, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(module_id, slot_id)?;
    if slot.kind != offset_slot_kind::STRUCT_SIZE || slot.width != 0 || slot.value == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(slot.value)
}

fn bound_field_for(module_id: u32, slot_id: u32) -> Result<(u64, u32), NTSTATUS> {
    let slot = crate::offsets::lookup_slot(module_id, slot_id)?;
    if slot.kind != offset_slot_kind::FIELD_OFFSET || slot.width == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok((slot.value as u64, slot.width))
}

fn bound_struct_size(slot_id: u32) -> Result<u32, NTSTATUS> {
    bound_struct_size_for(offset_module::NTOSKRNL, slot_id)
}

fn bound_field(slot_id: u32) -> Result<(u64, u32), NTSTATUS> {
    bound_field_for(offset_module::NTOSKRNL, slot_id)
}

fn bound_data_symbol_for(
    module_id: u32,
    module_base: u64,
    slot_id: u32,
    expected_width: u32,
) -> Result<u64, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(module_id, slot_id)?;
    if slot.kind != offset_slot_kind::DATA_RVA || slot.width != expected_width {
        return Err(STATUS_NOT_SUPPORTED);
    }
    module_base
        .checked_add(slot.value as u64)
        .ok_or(STATUS_INVALID_PARAMETER)
}

fn bound_data_symbol(nt_base: u64, slot_id: u32, expected_width: u32) -> Result<u64, NTSTATUS> {
    bound_data_symbol_for(offset_module::NTOSKRNL, nt_base, slot_id, expected_width)
}

fn bound_code_symbol_for(
    module_id: u32,
    module_base: u64,
    slot_id: u32,
    expected_width: u32,
) -> Result<u64, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(module_id, slot_id)?;
    if slot.kind != offset_slot_kind::CODE_RVA || slot.width != expected_width {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let address = module_base
        .checked_add(slot.value as u64)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if address < KERNEL_POINTER_MIN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(address)
}

fn bound_code_symbol(nt_base: u64, slot_id: u32, expected_width: u32) -> Result<u64, NTSTATUS> {
    bound_code_symbol_for(offset_module::NTOSKRNL, nt_base, slot_id, expected_width)
}

fn range_fits(offset: u64, width: u64, size: u64) -> bool {
    offset
        .checked_add(width)
        .is_some_and(|end| end <= size)
}

fn decode_timer_pointer(pointer: u64, salt: u64, wait_never: u64, wait_always: u64) -> u64 {
    let rotated = (pointer ^ wait_never).rotate_left((wait_never & 0x3F) as u32);
    (rotated ^ salt).swap_bytes() ^ wait_always
}

fn timer_type_name(timer_type: u16) -> &'static str {
    match timer_type {
        0 => "Notification",
        1 => "Synchronization",
        _ => "Timer",
    }
}

fn kernel_module_for_address_with(
    snapshot: Option<&ModuleSnapshot>,
    address: u64,
) -> Option<(u64, u64, [u16; 260])> {
    if address < 0xFFFF_8000_0000_0000 {
        return None;
    }
    snapshot?.find_by_address(address)
}

fn kernel_module_for_address(address: u64) -> Option<(u64, u64, [u16; 260])> {
    let snapshot = ModuleSnapshot::capture().ok()?;
    kernel_module_for_address_with(Some(&snapshot), address)
}

fn kernel_module_path_for_filter_with(
    snapshot: Option<&ModuleSnapshot>,
    filter_name: &str,
) -> Option<[u16; 260]> {
    snapshot?.find_path_by_stem(filter_name)
}

fn write_module_path_row_cell(
    out: &mut PayloadBuf,
    module: Option<(u64, u64, [u16; 260])>,
) {
    match module {
        Some((_, _, path)) => {
            let len = path.iter().position(|unit| *unit == 0).unwrap_or(path.len());
            let text = core::char::decode_utf16(path[..len].iter().copied())
                .collect::<Result<alloc::string::String, _>>()
                .unwrap_or_default();
            out.push_table_cell(&text);
        }
        None => out.push_table_cell("-"),
    }
}

fn table_header(
    table: u32,
    total: u32,
    next_cursor: u32,
    row_count: u32,
) -> TablePageHeader {
    TablePageHeader {
        table_id: table,
        flags: 0,
        total_rows: total,
        next_cursor,
        row_count,
        reserved: 0,
    }
}

fn gate_name(descriptor_type: u8) -> &'static str {
    match descriptor_type & 0x1F {
        0xE => "Interrupt Gate",
        0xF => "Trap Gate",
        0x5 => "Task Gate",
        _ => "Unknown",
    }
}

struct IdtRow {
    cpu: u32,
    vector: u32,
    available: bool,
    gate: &'static str,
    selector: u16,
    dpl: u8,
    handler: u64,
    module_path: Option<[u16; 260]>,
}

fn collect_idt_snapshot() -> Result<Vec<IdtRow>, NTSTATUS> {
    let snapshot = ModuleSnapshot::capture().ok();
    let mut rows: Vec<IdtRow> = Vec::new();
    let mut allocation_failed = false;
    for_each_cpu(|cpu| {
        let mut idt_limit = 0u16;
        let mut idt_base = 0u64;
        if !read_idtr(&mut idt_limit, &mut idt_base) {
            return true;
        }
        for vector in 0..256u32 {
            if rows.try_reserve(1).is_err() {
                allocation_failed = true;
                return false;
            }
            let mut descriptor = [0u8; 16];
            let address = idt_base.saturating_add(vector as u64 * 16);
            if read_kernel(address, &mut descriptor) {
                let offset_low = u16::from_le_bytes([descriptor[0], descriptor[1]]) as u64;
                let selector = u16::from_le_bytes([descriptor[2], descriptor[3]]);
                let type_attr = descriptor[5];
                let offset_mid = u16::from_le_bytes([descriptor[6], descriptor[7]]) as u64;
                let offset_high =
                    u32::from_le_bytes([descriptor[8], descriptor[9], descriptor[10], descriptor[11]])
                        as u64;
                let handler = offset_low | (offset_mid << 16) | (offset_high << 32);
                rows.push(IdtRow {
                    cpu,
                    vector,
                    available: true,
                    gate: gate_name(type_attr),
                    selector,
                    dpl: (type_attr >> 5) & 3,
                    handler,
                    module_path: kernel_module_for_address_with(snapshot.as_ref(), handler)
                        .map(|(_, _, path)| path),
                });
            } else {
                rows.push(IdtRow {
                    cpu,
                    vector,
                    available: false,
                    gate: "Unavailable",
                    selector: 0,
                    dpl: 0,
                    handler: 0,
                    module_path: None,
                });
            }
        }
        true
    });
    if allocation_failed {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(rows)
}

fn render_idt_page(rows: &[IdtRow], cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::IDT,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(9);
        if row.available {
            out.push_cell_fmt(format_args!("{}", row.cpu));
            out.push_cell_fmt(format_args!("{}", row.vector));
            out.push_table_cell(row.gate);
            out.push_cell_fmt(format_args!("0x{:04X}", row.selector));
            out.push_cell_fmt(format_args!("{}", row.dpl));
            out.push_cell_fmt(format_args!("0x{:016X}", row.handler));
            write_module_path_row_cell(&mut out, row.module_path.map(|path| (0, 0, path)));
            out.push_table_cell("-");
            out.push_table_cell("-");
        } else {
            out.push_cell_fmt(format_args!("{}", row.cpu));
            out.push_cell_fmt(format_args!("{}", row.vector));
            out.push_table_cell("Unavailable");
            out.push_table_cell("-");
            out.push_table_cell("-");
            out.push_table_cell("-");
            out.push_table_cell("-");
            out.push_table_cell("-");
            out.push_table_cell("-");
        }
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::IDT,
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

fn build_idt_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    IDT_SNAPSHOT.with_snapshot(
        (table_id::IDT, 0),
        cursor == 0,
        collect_idt_snapshot,
        |rows| render_idt_page(rows, cursor, limit),
    )
}

fn parse_gdt_descriptor(bytes: &[u8]) -> (u64, u32, u8, bool, bool, bool, bool) {
    let mut limit = u16::from_le_bytes([bytes[0], bytes[1]]) as u64;
    limit |= ((bytes[6] & 0x0F) as u64) << 16;
    let mut base = u16::from_le_bytes([bytes[2], bytes[3]]) as u64;
    base |= (bytes[4] as u64) << 16;
    base |= (bytes[7] as u64) << 24;
    let access = bytes[5];
    let flags = bytes[6];
    let present = access & 0x80 != 0;
    let dpl = (access >> 5) & 3;
    let system = access & 0x10 == 0;
    let granularity = flags & 0x80 != 0;
    let long_mode = flags & 0x20 != 0;
    (base, limit as u32, dpl, present, system, granularity, long_mode)
}

struct GdtRow {
    cpu: u32,
    gdt_base: u64,
    gdt_limit: u16,
    selector: u16,
    base: u64,
    desc_limit: u32,
    dpl: u8,
    present: bool,
    granularity: bool,
    system: bool,
    long_mode: bool,
    is_16: bool,
    descriptor_type: u8,
}

fn collect_gdt_snapshot() -> Result<Vec<GdtRow>, NTSTATUS> {
    let mut rows: Vec<GdtRow> = Vec::new();
    let mut allocation_failed = false;
    for_each_cpu(|cpu| {
        let mut gdt_limit = 0u16;
        let mut gdt_base = 0u64;
        if !read_gdtr(&mut gdt_limit, &mut gdt_base) {
            return true;
        }
        let total_bytes = gdt_limit as u64 + 1;
        let mut offset = 0u64;
        while offset + 8 <= total_bytes {
            let mut bytes = [0u8; 16];
            if !read_kernel(gdt_base.saturating_add(offset), &mut bytes[..8]) {
                break;
            }
            let access_byte = bytes[5];
            let system = access_byte & 0x10 == 0;
            let descriptor_type = access_byte & 0x0F;
            let is_16 = system && matches!(descriptor_type, 0x9 | 0xB | 0xC);
            let descriptor_size = if is_16 { 16 } else { 8 };
            if is_16 {
                let _ = read_kernel(gdt_base.saturating_add(offset + 8), &mut bytes[8..16]);
            }
            let (base, desc_limit, dpl, present, system, granularity, long_mode) =
                parse_gdt_descriptor(&bytes[..descriptor_size]);
            let selector = (offset & 0xFFFF) as u16;
            if rows.try_reserve(1).is_err() {
                allocation_failed = true;
                return false;
            }
            rows.push(GdtRow {
                cpu,
                gdt_base,
                gdt_limit,
                selector,
                base,
                desc_limit,
                dpl,
                present,
                granularity,
                system,
                long_mode,
                is_16,
                descriptor_type,
            });
            offset += descriptor_size as u64;
        }
        true
    });
    if allocation_failed {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    Ok(rows)
}

fn render_gdt_page(rows: &[GdtRow], cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::GDT,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(10);
        out.push_cell_fmt(format_args!("{}", row.cpu));
        out.push_cell_fmt(format_args!("0x{:016X}", row.gdt_base));
        out.push_cell_fmt(format_args!("0x{:X}", row.gdt_limit));
        out.push_cell_fmt(format_args!("0x{:04X}", row.selector));
        out.push_cell_fmt(format_args!("0x{:016X}", row.base));
        out.push_cell_fmt(format_args!("0x{:X}", row.desc_limit));
        out.push_cell_fmt(format_args!("{}", row.dpl));
        out.push_cell_fmt(format_args!("{}", if row.present { 1 } else { 0 }));
        out.push_cell_fmt(format_args!("{}", if row.granularity { 1 } else { 0 }));
        out.push_cell_fmt(format_args!(
            "{}{}{} type=0x{:X}",
            if row.system { "S" } else { "C/D" },
            if row.long_mode { " L" } else { "" },
            if row.is_16 { " 16" } else { " 8" },
            row.descriptor_type
        ));
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::GDT,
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

fn build_gdt_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    GDT_SNAPSHOT.with_snapshot(
        (table_id::GDT, 0),
        cursor == 0,
        collect_gdt_snapshot,
        |rows| render_gdt_page(rows, cursor, limit),
    )
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    if offset + 2 > bytes.len() {
        return 0;
    }
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    if offset + 4 > bytes.len() {
        return 0;
    }
    u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

fn decode_utf16_units(bytes: &[u8], offset: usize, byte_length: usize) -> alloc::string::String {
    if offset.saturating_add(byte_length) > bytes.len() || !byte_length.is_multiple_of(2) {
        return alloc::string::String::new();
    }
    let mut units = Vec::new();
    if units.try_reserve_exact(byte_length / 2).is_err() {
        return alloc::string::String::new();
    }
    let (pairs, _) = bytes[offset..offset + byte_length].as_chunks::<2>();
    for pair in pairs {
        units.push(u16::from_le_bytes(*pair));
    }
    core::char::decode_utf16(units)
        .collect::<Result<alloc::string::String, _>>()
        .unwrap_or_default()
}

struct MinifilterOperationsLayout {
    operations_offset: u64,
    entry_size: usize,
    major_offset: usize,
    pre_offset: usize,
    post_offset: usize,
}

fn minifilter_operations_layout() -> Option<MinifilterOperationsLayout> {
    use crate::offset_manifest::{
        FLT_FILTER_OPERATIONS_SLOT, FLT_FILTER_SIZE_SLOT, FLT_OP_MAJOR_FUNCTION_SLOT,
        FLT_OP_POST_OPERATION_SLOT, FLT_OP_PRE_OPERATION_SLOT, FLT_OP_REGISTRATION_SIZE_SLOT,
    };
    let module = offset_module::FLTMGR;
    let filter_size = crate::offsets::lookup_slot(module, FLT_FILTER_SIZE_SLOT).ok()?;
    if filter_size.kind != offset_slot_kind::STRUCT_SIZE || filter_size.value == 0 {
        return None;
    }
    let operations = crate::offsets::lookup_slot(module, FLT_FILTER_OPERATIONS_SLOT).ok()?;
    if operations.kind != offset_slot_kind::FIELD_OFFSET
        || operations.width != 8
        || !range_fits(operations.value as u64, 8, filter_size.value as u64)
    {
        return None;
    }
    let entry_size = crate::offsets::lookup_slot(module, FLT_OP_REGISTRATION_SIZE_SLOT).ok()?;
    if entry_size.kind != offset_slot_kind::STRUCT_SIZE
        || entry_size.value == 0
        || entry_size.value > 128
    {
        return None;
    }
    let entry_size = entry_size.value as usize;
    let major = crate::offsets::lookup_slot(module, FLT_OP_MAJOR_FUNCTION_SLOT).ok()?;
    let pre = crate::offsets::lookup_slot(module, FLT_OP_PRE_OPERATION_SLOT).ok()?;
    let post = crate::offsets::lookup_slot(module, FLT_OP_POST_OPERATION_SLOT).ok()?;
    if major.kind != offset_slot_kind::FIELD_OFFSET
        || major.width != 1
        || !range_fits(major.value as u64, 1, entry_size as u64)
        || pre.kind != offset_slot_kind::FIELD_OFFSET
        || pre.width != 8
        || !range_fits(pre.value as u64, 8, entry_size as u64)
        || post.kind != offset_slot_kind::FIELD_OFFSET
        || post.width != 8
        || !range_fits(post.value as u64, 8, entry_size as u64)
    {
        return None;
    }
    Some(MinifilterOperationsLayout {
        operations_offset: operations.value as u64,
        entry_size,
        major_offset: major.value as usize,
        pre_offset: pre.value as usize,
        post_offset: post.value as usize,
    })
}

fn minifilter_callback_entry(filter_object: u64) -> Option<u64> {
    let layout = minifilter_operations_layout()?;
    let mut pointer_bytes = [0u8; 8];
    crate::offset_context::read_kernel_bytes(
        filter_object.checked_add(layout.operations_offset)?,
        &mut pointer_bytes,
    )
    .ok()?;
    let operations = u64::from_le_bytes(pointer_bytes);
    if operations < KERNEL_POINTER_MIN {
        return None;
    }
    let mut entry = [0u8; 128];
    for index in 0..64u64 {
        let address =
            operations.checked_add(index.checked_mul(layout.entry_size as u64)?)?;
        crate::offset_context::read_kernel_bytes(address, &mut entry[..layout.entry_size])
            .ok()?;
        let major = entry[layout.major_offset];
        if major == 0x80 || major > 0x7F {
            break;
        }
        let pre =
            u64::from_le_bytes(entry[layout.pre_offset..layout.pre_offset + 8].try_into().ok()?);
        if pre != 0 {
            return Some(pre);
        }
        let post =
            u64::from_le_bytes(entry[layout.post_offset..layout.post_offset + 8].try_into().ok()?);
        if post != 0 {
            return Some(post);
        }
    }
    None
}

struct MinifilterOperationRow {
    filter_name: String,
    major: u8,
    pre: u64,
    post: u64,
    module_path: Option<[u16; 260]>,
    filter_object: u64,
}

struct FilterList(Vec<PFLT_FILTER>);

impl Drop for FilterList {
    fn drop(&mut self) {
        for filter in &self.0 {
            if !filter.is_null() {
                unsafe {
                    FltObjectDereference(*filter);
                }
            }
        }
    }
}

fn collect_minifilter_operation_snapshot() -> Result<Vec<MinifilterOperationRow>, NTSTATUS> {

    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(layout) = minifilter_operations_layout() else {
        return Err(STATUS_NOT_SUPPORTED);
    };
    let mut count = 0u32;
    let status = unsafe { FltEnumerateFilters(null_mut(), 0, &mut count) };
    if status < 0 && status != STATUS_BUFFER_TOO_SMALL {
        return Err(status);
    }
    let mut filters = FilterList(Vec::new());
    if count > 0 {
        filters
            .0
            .try_reserve_exact(count as usize)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        filters.0.resize(count as usize, null_mut());
        let mut returned = 0u32;
        let status = unsafe {
            FltEnumerateFilters(
                filters.0.as_mut_ptr(),
                filters.0.len() as u32,
                &mut returned,
            )
        };
        if status < 0 {
            return Err(status);
        }
        filters.0.truncate((returned as usize).min(count as usize));
    }
    let snapshot = ModuleSnapshot::capture().ok();
    let mut rows: Vec<MinifilterOperationRow> = Vec::new();
    let mut failure: NTSTATUS = 0;
    for filter in filters.0.iter() {
        let filter_object = *filter as usize as u64;
        let info = unsafe { get_filter_info(*filter) };
        if let Some((name_text, _altitude, _instances)) = info {
            if rows.len() < MAX_MINIFILTER_OPERATIONS {
                let module_path =
                    kernel_module_path_for_filter_with(snapshot.as_ref(), &name_text);
                let operations = read_kernel_u64_checked(
                    filter_object.saturating_add(layout.operations_offset),
                )
                .unwrap_or(0);
                if operations >= KERNEL_POINTER_MIN {
                    let mut entry = [0u8; 128];
                    for op_index in 0..MAX_MINIFILTER_REGISTRATIONS {
                        let Some(address) = operations
                            .checked_add((op_index * layout.entry_size) as u64)
                        else {
                            break;
                        };
                        if !read_kernel(address, &mut entry[..layout.entry_size]) {
                            break;
                        }
                        let slice = &entry[..layout.entry_size];
                        let major = slice[layout.major_offset];
                        if major == 0x80 || major > 0x7F {
                            break;
                        }
                        let pre = le_u64_at(slice, layout.pre_offset).unwrap_or(0);
                        let post = le_u64_at(slice, layout.post_offset).unwrap_or(0);
                        if pre == 0 && post == 0 {
                            continue;
                        }
                        if rows.try_reserve(1).is_err() {
                            failure = STATUS_INSUFFICIENT_RESOURCES;
                            break;
                        }
                        rows.push(MinifilterOperationRow {
                            filter_name: name_text.clone(),
                            major,
                            pre,
                            post,
                            module_path,
                            filter_object,
                        });
                        if rows.len() >= MAX_MINIFILTER_OPERATIONS {
                            break;
                        }
                    }
                }
            }
        }
        if failure < 0 {
            return Err(failure);
        }
    }
    rows.sort_unstable_by_key(|row| {
        (
            row.filter_name.to_ascii_lowercase(),
            row.major,
            row.pre,
            row.post,
            row.filter_object,
        )
    });
    Ok(rows)
}

fn render_minifilter_operations_page(
    rows: &[MinifilterOperationRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::MINIFILTER_OPERATIONS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(8);
        out.push_table_cell(&row.filter_name);
        out.push_table_cell(major_function_name(row.major as usize));
        if row.pre != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.pre));
        } else {
            out.push_table_cell("-");
        }
        if row.post != 0 {
            out.push_cell_fmt(format_args!("0x{:016X}", row.post));
        } else {
            out.push_table_cell("-");
        }
        write_module_path_row_cell(&mut out, row.module_path.map(|path| (0, 0, path)));
        out.push_table_cell("-");
        out.push_table_cell("-");
        out.push_cell_fmt(format_args!("0x{:016X}", row.filter_object));
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::MINIFILTER_OPERATIONS,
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

fn build_minifilter_operations_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    MINIFILTER_OPERATION_SNAPSHOT.with_snapshot(
        (table_id::MINIFILTER_OPERATIONS, 0),
        cursor == 0,
        collect_minifilter_operation_snapshot,
        |rows| render_minifilter_operations_page(rows, cursor, limit),
    )
}

unsafe extern "C" fn unregister_external_filter_thread(context: PVOID) {
    let filter = context as PFLT_FILTER;
    if !filter.is_null() {
        struct ExternalFilterRef(PFLT_FILTER);
        impl Drop for ExternalFilterRef {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        FltObjectDereference(self.0);
                    }
                }
            }
        }
        let _filter_ref = ExternalFilterRef(filter);
        unsafe {
            crate::flt::unregister_filter(filter);
        }
    }
    unsafe {
        let _ = PsTerminateSystemThread(STATUS_SUCCESS);
    }
}

pub fn unregister_minifilter(filter_object: u64) -> Result<(), NTSTATUS> {
    if filter_object < KERNEL_POINTER_MIN || filter_object & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut count = 0u32;
    let status = unsafe { FltEnumerateFilters(null_mut(), 0, &mut count) };
    if status < 0 && status != STATUS_BUFFER_TOO_SMALL {
        return Err(status);
    }
    if count == 0 || count > 1024 {
        return Err(STATUS_NOT_FOUND);
    }
    let mut filters = FilterList(Vec::new());
    filters
        .0
        .try_reserve_exact(count as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    filters.0.resize(count as usize, null_mut());
    let mut returned = 0u32;
    let status = unsafe {
        FltEnumerateFilters(
            filters.0.as_mut_ptr(),
            filters.0.len() as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return Err(status);
    }
    filters.0.truncate((returned as usize).min(count as usize));
    let mut target: Option<PFLT_FILTER> = None;
    for slot in filters.0.iter_mut() {
        let pointer = *slot as usize as u64;
        if pointer == filter_object {
            target = Some(*slot);
            *slot = null_mut();
            break;
        }
    }
    let Some(filter) = target else {
        return Err(STATUS_NOT_FOUND);
    };
    let mut thread_handle: HANDLE = null_mut();
    let status = unsafe {
        PsCreateSystemThread(
            &mut thread_handle,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            Some(unregister_external_filter_thread),
            filter as PVOID,
        )
    };
    if status < 0 {
        unsafe {
            FltObjectDereference(filter);
        }
        return Err(status);
    }
    unsafe {
        let _ = ZwClose(thread_handle);
    }
    Ok(())
}

struct MinifilterRow {
    name: String,
    callback_entry: Option<u64>,
    module_path: Option<[u16; 260]>,
    instances: u32,
    filter_object: u64,
    altitude: String,
}

fn collect_minifilter_snapshot() -> Result<Vec<MinifilterRow>, NTSTATUS> {

    let mut count = 0u32;
    let status = unsafe { FltEnumerateFilters(null_mut(), 0, &mut count) };
    if status < 0 && status != STATUS_BUFFER_TOO_SMALL {
        return Err(status);
    }
    let mut filters = FilterList(Vec::new());
    if count > 0 {
        filters
            .0
            .try_reserve_exact(count as usize)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        filters.0.resize(count as usize, null_mut());
        let mut returned = 0u32;
        let status = unsafe {
            FltEnumerateFilters(
                filters.0.as_mut_ptr(),
                filters.0.len() as u32,
                &mut returned,
            )
        };
        if status < 0 {
            return Err(status);
        }
        filters.0.truncate((returned as usize).min(count as usize));
    }
    let snapshot = ModuleSnapshot::capture().ok();
    let mut rows: Vec<MinifilterRow> = Vec::new();
    rows.try_reserve(filters.0.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for filter in filters.0.iter().copied() {
        let Some((name_text, altitude, instances)) = (unsafe { get_filter_info(filter) }) else {
            continue;
        };
        let filter_object = filter as usize as u64;
        let module_path = kernel_module_path_for_filter_with(snapshot.as_ref(), &name_text);
        let callback_entry = minifilter_callback_entry(filter_object);
        rows.push(MinifilterRow {
            name: name_text,
            callback_entry,
            module_path,
            instances,
            filter_object,
            altitude,
        });
    }
    Ok(rows)
}

fn render_minifilter_page(
    rows: &[MinifilterRow],
    cursor: u32,
    limit: u32,
) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::NOTIFY_MINIFILTERS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(7);
        out.push_table_cell(&row.name);
        match row.callback_entry {
            Some(address) => {
                out.push_cell_fmt(format_args!("0x{address:016X}"));
            }
            None => {
                out.push_table_cell("-");
            }
        }
        write_module_path_row_cell(
            &mut out,
            row.module_path.map(|path| (0u64, 0u64, path)),
        );
        out.push_table_cell("-");
        out.push_cell_fmt(format_args!("instances={}", row.instances));
        out.push_cell_fmt(format_args!("0x{:016X}", row.filter_object));
        out.push_table_cell(&row.altitude);
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::NOTIFY_MINIFILTERS,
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

fn build_minifilter_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    MINIFILTER_SNAPSHOT.with_snapshot(
        (table_id::NOTIFY_MINIFILTERS, 0),
        cursor == 0,
        collect_minifilter_snapshot,
        |rows| render_minifilter_page(rows, cursor, limit),
    )
}

unsafe fn get_filter_info(
    filter: PFLT_FILTER,
) -> Option<(alloc::string::String, alloc::string::String, u32)> {
    let mut buffer = [0u8; 1024];
    let mut returned = 0u32;
    let status = unsafe {
        FltGetFilterInformation(
            filter,
            2,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut returned,
        )
    };
    if status < 0 || returned < 28 {
        return None;
    }
    let length = (returned as usize).min(buffer.len());
    let bytes = &buffer[..length];
    let flags = u32_at(bytes, 4);
    if flags & 1 == 0 {
        return None;
    }
    let instances = u32_at(bytes, 16);
    let name_len = u16_at(bytes, 20) as usize;
    let name_off = u16_at(bytes, 22) as usize;
    let altitude_len = u16_at(bytes, 24) as usize;
    let altitude_off = u16_at(bytes, 26) as usize;
    Some((
        decode_utf16_units(bytes, name_off, name_len),
        decode_utf16_units(bytes, altitude_off, altitude_len),
        instances,
    ))
}

fn module_stem_lower(path: &[u16; 260]) -> Option<alloc::string::String> {
    let len = path.iter().position(|unit| *unit == 0).unwrap_or(path.len());
    if len == 0 {
        return None;
    }
    let text = core::char::decode_utf16(path[..len].iter().copied())
        .collect::<Result<alloc::string::String, _>>()
        .ok()?;
    let name = text.rsplit(['\\', '/']).next()?;
    let stem = [".sys", ".exe", ".dll"]
        .iter()
        .find_map(|suffix| {
            name.len()
                .checked_sub(suffix.len())
                .filter(|&index| name[index..].eq_ignore_ascii_case(suffix))
                .map(|index| &name[..index])
        })
        .unwrap_or(name);
    Some(stem.to_ascii_lowercase())
}

fn module_path_matches_expected(path: &[u16; 260], shadow: bool) -> bool {
    let Some(stem) = module_stem_lower(path) else {
        return false;
    };
    if shadow {
        stem.starts_with("win32k")
    } else {
        stem == "ntoskrnl" || stem == "ntkrnlmp"
    }
}

fn decode_service_table_entry(entry: i32, table_base: u64) -> u64 {
    table_base.wrapping_add(((entry as i64) >> 4) as u64)
}

struct SsdtRow {
    index: u32,
    target: u64,
    module_path: Option<[u16; 260]>,
    anomaly: bool,
}

fn collect_ssdt_snapshot(table: u32) -> Result<Vec<SsdtRow>, NTSTATUS> {
    const MAX_SERVICE_ENTRIES: u32 = 0x2000;
    let shadow = table == table_id::SHADOW_SSDT;
    let slot_id = if shadow {
        crate::offset_manifest::NTOSKRNL_SHADOW_TABLE_SLOT
    } else {
        crate::offset_manifest::NTOSKRNL_SERVICE_TABLE_SLOT
    };
    let slot = crate::offsets::lookup_slot(opensysview_proto::offset_module::NTOSKRNL, slot_id)
        .map_err(|_| STATUS_NOT_SUPPORTED)?;
    let snapshot = ModuleSnapshot::capture().map_err(|_| STATUS_NOT_SUPPORTED)?;
    let (nt_base, _) = snapshot
        .find_base_by_stem("ntoskrnl")
        .or_else(|| snapshot.find_base_by_stem("ntkrnlmp"))
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let descriptor_va = nt_base
        .checked_add(slot.value as u64)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let read_len = if shadow { 64 } else { 32 };
    let mut bytes = [0u8; 64];
    if !read_kernel(descriptor_va, &mut bytes[..read_len]) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let base_offset = if shadow { 32 } else { 0 };
    let table_base = u64::from_le_bytes([
        bytes[base_offset],
        bytes[base_offset + 1],
        bytes[base_offset + 2],
        bytes[base_offset + 3],
        bytes[base_offset + 4],
        bytes[base_offset + 5],
        bytes[base_offset + 6],
        bytes[base_offset + 7],
    ]);
    let count = u32::from_le_bytes([
        bytes[base_offset + 16],
        bytes[base_offset + 17],
        bytes[base_offset + 18],
        bytes[base_offset + 19],
    ]);
    if table_base < 0xFFFF_8000_0000_0000 || count == 0 || count > MAX_SERVICE_ENTRIES {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let mut rows: Vec<SsdtRow> = Vec::new();
    rows.try_reserve_exact(count as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for index in 0..count {
        let entry_va = table_base
            .checked_add((index as u64).saturating_mul(4))
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let mut entry_bytes = [0u8; 4];
        if !read_kernel(entry_va, &mut entry_bytes) {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let entry = i32::from_le_bytes(entry_bytes);
        let target = decode_service_table_entry(entry, table_base);
        let module = snapshot.find_by_address(target);
        let anomaly = match &module {
            Some((_, _, path)) => !module_path_matches_expected(path, shadow),
            None => true,
        };
        rows.push(SsdtRow {
            index,
            target,
            module_path: module.map(|(_, _, path)| path),
            anomaly,
        });
    }
    Ok(rows)
}

fn render_ssdt_page(
    table: u32,
    rows: &[SsdtRow],
    cursor: u32,
    limit: u32,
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
        out.begin_table_row(7);
        out.push_cell_fmt(format_args!("{}", row.index));
        out.push_cell_fmt(format_args!("0x{:X}", row.index));
        out.push_table_cell("-");
        out.push_cell_fmt(format_args!("0x{:016X}", row.target));
        match row.module_path {
            Some(path) => write_module_path_row_cell(&mut out, Some((0, 0, path))),
            None => out.push_table_cell("-"),
        }
        out.push_table_cell("-");
        out.push_table_cell(if row.anomaly {
            "! outside expected module"
        } else {
            "-"
        });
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

fn build_ssdt_page(table: u32, cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if table != table_id::SSDT && table != table_id::SHADOW_SSDT {
        return Err(STATUS_NOT_SUPPORTED);
    }
    SSDT_SNAPSHOT.with_snapshot(
        (table, 0),
        cursor == 0,
        || collect_ssdt_snapshot(table),
        |rows| render_ssdt_page(table, rows, cursor, limit),
    )
}

const HOTKEY_BUCKET_COUNT: usize = 0x80;
const MAX_HOTKEYS: usize = 4096;
const MAX_HOTKEY_CHAIN_PER_BUCKET: usize = 2048;
const MAX_HOTKEY_RECORD_SIZE: usize = 0x100;
const MAX_HOTKEY_OWNERS: usize = 4096;
const HOTKEY_PLACEHOLDER_FLAG: u16 = 0x0100;
const HOTKEY_NOREPEAT_FLAG: u16 = 0x4000;

struct HotkeyLayout {
    buckets_offset: u64,
    entry_size: usize,
    owner_offset: usize,
    hwnd_offset: usize,
    modifiers_offset: usize,
    flags_offset: usize,
    vk_offset: usize,
    id_offset: usize,
    next_offset: usize,
}

fn required_slot_field(
    module_id: u32,
    slot_id: u32,
    expected_width: u32,
    struct_size: u64,
) -> Result<u64, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(module_id, slot_id)?;
    if slot.kind != offset_slot_kind::FIELD_OFFSET
        || slot.width != expected_width
        || slot.struct_size as u64 != struct_size
        || !range_fits(slot.value as u64, expected_width as u64, struct_size)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(slot.value as u64)
}

#[derive(Clone, Copy)]
struct Win32kSessionAccess {
    session_size: u64,
}

fn load_session_state_access() -> Result<Win32kSessionAccess, NTSTATUS> {
    use crate::offset_manifest as m;
    let module = offset_module::WIN32KFULL;
    let state_size_slot =
        crate::offsets::lookup_slot(module, m::WIN32KFULL_USER_SESSION_STATE_SIZE_SLOT)?;
    if state_size_slot.kind != offset_slot_kind::STRUCT_SIZE
        || state_size_slot.width != 0
        || state_size_slot.value < 0x4000
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(Win32kSessionAccess {
        session_size: state_size_slot.value as u64,
    })
}

static USER_SESSION_STATE_BASE: AtomicU64 = AtomicU64::new(0);
static USER_SESSION_STATE_FN: AtomicU64 = AtomicU64::new(0);
const EXPORT_CACHE_FAILED: u64 = u64::MAX;

fn call_user_session_state(session_fn_ptr: u64) -> Result<u64, NTSTATUS> {
    if session_fn_ptr < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let session_fn: unsafe extern "system" fn() -> *mut c_void =
        unsafe { core::mem::transmute_copy(&session_fn_ptr) };
    let session_state = unsafe { session_fn() } as usize as u64;
    if session_state < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(session_state)
}

fn resolve_user_session_state(
    win32kfull_base: u64,
    snapshot: &ModuleSnapshot,
) -> Result<u64, NTSTATUS> {
    if snapshot
        .find_base_by_stem("win32kfull")
        .is_none_or(|(base, _)| base != win32kfull_base)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    if USER_SESSION_STATE_BASE.load(Ordering::Acquire) == win32kfull_base {
        let cached = USER_SESSION_STATE_FN.load(Ordering::Acquire);
        if cached == EXPORT_CACHE_FAILED {
            return Err(STATUS_NOT_SUPPORTED);
        }
        if cached != 0 {
            return call_user_session_state(cached);
        }
    }
    // Resolve the fixed OS export from the loaded win32k module export
    // directories. Never execute a function pointer taken from an offset
    // binding.
    let session_fn_ptr = crate::offset_context::resolve_export_address(
        offset_module::WIN32KBASE,
        snapshot,
        b"W32GetUserSessionState",
    )
    .or_else(|| {
        crate::offset_context::resolve_export_address(
            offset_module::WIN32KFULL,
            snapshot,
            b"W32GetUserSessionState",
        )
    })
    .or_else(|| {
        crate::offset_context::resolve_win32k_export_address(
            "win32k.sys",
            snapshot,
            b"W32GetUserSessionState",
        )
    });
    let Some(session_fn_ptr) = session_fn_ptr else {
        USER_SESSION_STATE_BASE.store(win32kfull_base, Ordering::Release);
        USER_SESSION_STATE_FN.store(EXPORT_CACHE_FAILED, Ordering::Release);
        return Err(STATUS_NOT_SUPPORTED);
    };
    if session_fn_ptr < KERNEL_POINTER_MIN {
        return Err(STATUS_UNSUCCESSFUL);
    }
    USER_SESSION_STATE_BASE.store(win32kfull_base, Ordering::Release);
    USER_SESSION_STATE_FN.store(session_fn_ptr, Ordering::Release);
    call_user_session_state(session_fn_ptr)
}

fn load_hotkey_layout() -> Result<HotkeyLayout, NTSTATUS> {
    use crate::offset_manifest as m;
    let module = offset_module::WIN32KFULL;
    let access = load_session_state_access()?;
    let session_size = access.session_size;
    let buckets_offset = required_slot_field(
        module,
        m::WIN32KFULL_USER_SESSION_HOTKEY_BUCKETS_SLOT,
        8,
        session_size,
    )?;
    if !range_fits(
        buckets_offset,
        (HOTKEY_BUCKET_COUNT * 8) as u64,
        session_size,
    ) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let hotkey_size_slot = crate::offsets::lookup_slot(module, m::WIN32KFULL_HOTKEY_SIZE_SLOT)?;
    if hotkey_size_slot.kind != offset_slot_kind::STRUCT_SIZE
        || hotkey_size_slot.width != 0
        || !(0x40..=MAX_HOTKEY_RECORD_SIZE as u32).contains(&hotkey_size_slot.value)
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let struct_size = hotkey_size_slot.value as u64;
    let owner_offset = required_slot_field(
        module,
        m::WIN32KFULL_HOTKEY_OWNER_THREAD_SLOT,
        8,
        struct_size,
    )? as usize;
    let hwnd_offset =
        required_slot_field(module, m::WIN32KFULL_HOTKEY_HWND_SLOT, 8, struct_size)? as usize;
    let modifiers_offset =
        required_slot_field(module, m::WIN32KFULL_HOTKEY_MODIFIERS_SLOT, 2, struct_size)?
            as usize;
    let flags_offset =
        required_slot_field(module, m::WIN32KFULL_HOTKEY_FLAGS_SLOT, 2, struct_size)? as usize;
    let vk_offset =
        required_slot_field(module, m::WIN32KFULL_HOTKEY_VK_SLOT, 4, struct_size)? as usize;
    let id_offset =
        required_slot_field(module, m::WIN32KFULL_HOTKEY_ID_SLOT, 4, struct_size)? as usize;
    let next_offset =
        required_slot_field(module, m::WIN32KFULL_HOTKEY_NEXT_SLOT, 8, struct_size)? as usize;
    Ok(HotkeyLayout {
        buckets_offset,
        entry_size: hotkey_size_slot.value as usize,
        owner_offset,
        hwnd_offset,
        modifiers_offset,
        flags_offset,
        vk_offset,
        id_offset,
        next_offset,
    })
}

pub fn remove_hotkey_by_object(object: u64) -> Result<(), NTSTATUS> {
    if object < KERNEL_POINTER_MIN || object & 7 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture()?;
    let win32kfull_base = snapshot
        .find_base_by_stem("win32kfull")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_hotkey_layout()?;
    let session_state = resolve_user_session_state(win32kfull_base, &snapshot)?;
    let bucket_base = session_state
        .checked_add(layout.buckets_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    for bucket in 0..HOTKEY_BUCKET_COUNT {
        let Some(head_address) = bucket_base.checked_add((bucket * 8) as u64) else {
            break;
        };
        let Some(mut node) = read_kernel_u64_checked(head_address) else {
            continue;
        };
        let mut previous_node = 0u64;
        let mut steps = 0usize;
        while node != 0 && steps < MAX_HOTKEY_CHAIN_PER_BUCKET {
            steps += 1;
            if node < KERNEL_POINTER_MIN {
                break;
            }
            let Some(next) = node
                .checked_add(layout.next_offset as u64)
                .and_then(read_kernel_u64_checked)
            else {
                break;
            };
            if node == object {
                if previous_node == 0 {
                    write_kernel_u64(head_address, next)?;
                } else {
                    let previous_next = previous_node
                        .checked_add(layout.next_offset as u64)
                        .ok_or(STATUS_UNSUCCESSFUL)?;
                    write_kernel_u64(previous_next, next)?;
                }
                return Ok(());
            }
            if next == node {
                break;
            }
            previous_node = node;
            node = next;
        }
    }
    Err(STATUS_NOT_FOUND)
}

struct RawHotkey {
    node: u64,
    owner: u64,
    hwnd: u64,
    modifiers: u16,
    flags: u16,
    vk: u32,
    id: u32,
}

fn collect_hotkeys(
    win32kfull_base: u64,
    layout: &HotkeyLayout,
    snapshot: &ModuleSnapshot,
) -> Result<Vec<RawHotkey>, NTSTATUS> {
    let session_state = resolve_user_session_state(win32kfull_base, snapshot)?;
    let bucket_base = session_state
        .checked_add(layout.buckets_offset)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let mut hotkeys: Vec<RawHotkey> = Vec::new();
    for bucket in 0..HOTKEY_BUCKET_COUNT {
        let Some(head_address) = bucket_base.checked_add((bucket * 8) as u64) else {
            break;
        };
        let Some(mut node) = read_kernel_u64_checked(head_address) else {
            continue;
        };
        let mut steps = 0usize;
        while node != 0 && steps < MAX_HOTKEY_CHAIN_PER_BUCKET && hotkeys.len() < MAX_HOTKEYS {
            steps += 1;
            if node < KERNEL_POINTER_MIN || layout.entry_size > MAX_HOTKEY_RECORD_SIZE {
                break;
            }
            let mut record = [0u8; MAX_HOTKEY_RECORD_SIZE];
            if !read_kernel(node, &mut record[..layout.entry_size]) {
                break;
            }
            let bytes = &record[..layout.entry_size];
            let owner = le_u64_at(bytes, layout.owner_offset).unwrap_or(0);
            let hwnd = le_u64_at(bytes, layout.hwnd_offset).unwrap_or(0);
            let modifiers = le_u16_at(bytes, layout.modifiers_offset).unwrap_or(0);
            let flags = le_u16_at(bytes, layout.flags_offset).unwrap_or(0);
            let vk = le_u32_at(bytes, layout.vk_offset).unwrap_or(0);
            let id = le_u32_at(bytes, layout.id_offset).unwrap_or(0);
            let next = le_u64_at(bytes, layout.next_offset).unwrap_or(0);
            if flags & HOTKEY_PLACEHOLDER_FLAG == 0 && (owner >= KERNEL_POINTER_MIN || id != 0) {
                hotkeys
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                hotkeys.push(RawHotkey {
                    node,
                    owner,
                    hwnd,
                    modifiers,
                    flags,
                    vk,
                    id,
                });
            }
            if next == 0 || next == node {
                break;
            }
            node = next;
        }
        if hotkeys.len() >= MAX_HOTKEYS {
            break;
        }
    }
    Ok(hotkeys)
}

#[derive(Clone, Copy)]
struct PtiThread {
    pti: u64,
    pid: u32,
    tid: u32,
}

fn resolve_hotkey_owners(hotkeys: &[RawHotkey]) -> Result<Vec<PtiThread>, NTSTATUS> {
    let mut targets: Vec<u64> = Vec::new();
    for hotkey in hotkeys {
        if hotkey.owner >= KERNEL_POINTER_MIN
            && !targets.contains(&hotkey.owner)
            && targets.len() < MAX_HOTKEY_OWNERS
        {
            targets
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            targets.push(hotkey.owner);
        }
    }
    map_ptis_to_threads(&targets)
}

fn map_ptis_to_threads(targets: &[u64]) -> Result<Vec<PtiThread>, NTSTATUS> {
    let mut owners: Vec<PtiThread> = Vec::new();
    if targets.is_empty() {
        return Ok(owners);
    }
    let Some(get_thread_win32) =
        crate::exports::resolve_fn::<unsafe extern "system" fn(PETHREAD) -> PVOID>(
            "PsGetThreadWin32Thread",
        )
    else {
        return Ok(owners);
    };
    let info = query_system_process_information()?;
    let bytes = info.as_slice();
    let mut offset = 0usize;
    let mut guard = 0usize;
    'processes: while offset.saturating_add(SYSTEM_PROCESS_HEADER_SIZE) <= bytes.len()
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
            let available =
                entry_end.saturating_sub(threads_start) / SYSTEM_THREAD_ENTRY_SIZE;
            let count = (thread_count as usize).min(available);
            for index in 0..count {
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
                let win32_thread = unsafe { get_thread_win32(thread) };
                if !win32_thread.is_null() {
                    let win32_address = win32_thread as usize as u64;
                    if win32_address >= KERNEL_POINTER_MIN {
                        if let Some(pti) = read_kernel_u64_checked(win32_address) {
                            if targets.contains(&pti)
                                && !owners.iter().any(|owner| owner.pti == pti)
                            {
                                owners
                                    .try_reserve(1)
                                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                                owners.push(PtiThread { pti, pid, tid });
                            }
                        }
                    }
                }
                unsafe {
                    ObfDereferenceObject(thread.cast());
                }
                if owners.len() >= targets.len() {
                    break 'processes;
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
    Ok(owners)
}

fn cached_process_identity(
    pid: u32,
    cache: &mut Vec<(u32, String, String)>,
) -> Result<(String, String), NTSTATUS> {
    if pid == 0 {
        return Ok((String::new(), String::new()));
    }
    if let Some(found) = cache.iter().find(|(cached, _, _)| *cached == pid) {
        return Ok((found.1.clone(), found.2.clone()));
    }
    let (name, path) = process_identity(pid);
    cache
        .try_reserve(1)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    cache.push((pid, name.clone(), path.clone()));
    Ok((name, path))
}

fn utf16_fixed_to_string(units: &[u16]) -> String {
    let len = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
    let mut text = String::new();
    if text.try_reserve(len).is_err() {
        return text;
    }
    for character in core::char::decode_utf16(units[..len].iter().copied()) {
        text.push(character.unwrap_or(core::char::REPLACEMENT_CHARACTER));
    }
    text
}

fn process_identity(pid: u32) -> (String, String) {
    if pid == 0 {
        return (String::new(), String::new());
    }
    let Ok(summary) = (unsafe { crate::process::query_summary(pid) }) else {
        return (String::new(), String::new());
    };
    let mut name = utf16_fixed_to_string(&summary.name);
    let path = utf16_fixed_to_string(&summary.path);
    if name.is_empty() && !path.is_empty() {
        name = String::from(path.rsplit(['\\', '/']).next().unwrap_or(""));
    }
    (name, path)
}

fn hotkey_virtual_key_name(vk: u32) -> Result<String, NTSTATUS> {
    if (0x30..=0x39).contains(&vk) || (0x41..=0x5A).contains(&vk) {
        let ch = char::from_u32(vk).unwrap_or('?');
        let mut buffer = [0u8; 4];
        return try_string_from(ch.encode_utf8(&mut buffer));
    }
    if (0x70..=0x87).contains(&vk) {
        return format_to_string(format_args!("F{}", vk - 0x70 + 1));
    }
    let name = match vk {
        0x08 => "Backspace",
        0x09 => "Tab",
        0x0C => "Clear",
        0x0D => "Enter",
        0x13 => "Pause",
        0x14 => "CapsLock",
        0x1B => "Esc",
        0x20 => "Space",
        0x21 => "PageUp",
        0x22 => "PageDown",
        0x23 => "End",
        0x24 => "Home",
        0x25 => "Left",
        0x26 => "Up",
        0x27 => "Right",
        0x28 => "Down",
        0x2C => "PrintScreen",
        0x2D => "Insert",
        0x2E => "Delete",
        0x5B => "LWin",
        0x5C => "RWin",
        0x5D => "Menu",
        0x6A => "Num*",
        0x6B => "Num+",
        0x6D => "Num-",
        0x6E => "Num.",
        0x6F => "Num/",
        0x90 => "NumLock",
        0x91 => "ScrollLock",
        _ => "",
    };
    if !name.is_empty() {
        return try_string_from(name);
    }
    format_to_string(format_args!("VK_0x{:02X}", vk))
}

fn hotkey_text(modifiers: u16, flags: u16, vk: u32) -> Result<String, NTSTATUS> {
    let mut text = String::new();
    text.try_reserve(64)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut push_modifier = |name: &str| {
        if !text.is_empty() {
            text.push('+');
        }
        text.push_str(name);
    };
    if modifiers & 0x0002 != 0 {
        push_modifier("Ctrl");
    }
    if modifiers & 0x0001 != 0 {
        push_modifier("Alt");
    }
    if modifiers & 0x0004 != 0 {
        push_modifier("Shift");
    }
    if modifiers & 0x0008 != 0 {
        push_modifier("Win");
    }
    if !text.is_empty() {
        text.push('+');
    }
    text.push_str(&hotkey_virtual_key_name(vk)?);
    if flags & HOTKEY_NOREPEAT_FLAG != 0 {
        text.push_str(" (NoRepeat)");
    }
    Ok(text)
}

fn truncate_utf16_units(text: &str, max_units: usize) -> String {
    let mut units = 0usize;
    let mut end = 0usize;
    for (index, character) in text.char_indices() {
        let width = character.len_utf16();
        if units + width > max_units {
            break;
        }
        units += width;
        end = index + character.len_utf8();
    }
    String::from(&text[..end])
}

struct HotkeyRow {
    name: String,
    pid: u32,
    tid: u32,
    hotkey: String,
    path: String,
    object: u64,
    id: u32,
    hwnd: u64,
}

fn collect_hotkey_rows() -> Result<Vec<HotkeyRow>, NTSTATUS> {

    let snapshot = ModuleSnapshot::capture()?;
    let win32kfull_base = snapshot
        .find_base_by_stem("win32kfull")
        .map(|(base, _)| base)
        .ok_or(STATUS_NOT_SUPPORTED)?;
    let layout = load_hotkey_layout()?;
    let raw = collect_hotkeys(win32kfull_base, &layout, &snapshot)?;
    let owners = resolve_hotkey_owners(&raw)?;
    let mut identities: Vec<(u32, String, String)> = Vec::new();
    let mut rows: Vec<HotkeyRow> = Vec::new();
    rows.try_reserve(raw.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for hotkey in raw {
        let owner = owners
            .iter()
            .find(|owner| hotkey.owner != 0 && owner.pti == hotkey.owner)
            .copied();
        let (pid, tid) = owner.map(|owner| (owner.pid, owner.tid)).unwrap_or((0, 0));
        let (name, path) = if pid != 0 {
            if let Some(found) = identities.iter().find(|(cached, _, _)| *cached == pid) {
                (found.1.clone(), found.2.clone())
            } else {
                let (name, path) = process_identity(pid);
                identities
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                identities.push((pid, name.clone(), path.clone()));
                (name, path)
            }
        } else {
            (String::new(), String::new())
        };
        rows.push(HotkeyRow {
            name,
            pid,
            tid,
            hotkey: hotkey_text(hotkey.modifiers, hotkey.flags, hotkey.vk)?,
            path,
            object: hotkey.node,
            id: hotkey.id,
            hwnd: hotkey.hwnd,
        });
    }
    rows.sort_unstable_by(|left, right| {
        (left.pid, left.tid, left.id, left.object).cmp(&(
            right.pid,
            right.tid,
            right.id,
            right.object,
        ))
    });
    Ok(rows)
}

fn render_hotkey_page(rows: &[HotkeyRow], cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    let total = rows.len() as u32;
    let end = cursor.saturating_add(limit).min(total);
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&table_header(
        table_id::HOTKEYS,
        total,
        if end < total { end } else { 0 },
        end.saturating_sub(cursor),
    ))?;
    let mut written = 0u32;
    for row in rows.iter().skip(cursor as usize).take(limit as usize) {
        out.begin_table_row(11);
        let name = truncate_utf16_units(&row.name, 64);
        out.push_table_cell(if name.is_empty() { "-" } else { &name });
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
        let hotkey = truncate_utf16_units(&row.hotkey, 64);
        out.push_table_cell(&hotkey);
        let path = truncate_utf16_units(&row.path, 220);
        out.push_table_cell(if path.is_empty() { "-" } else { &path });
        out.push_table_cell("-");
        out.push_cell_fmt(format_args!("0x{:016X}", row.object));
        out.push_cell_fmt(format_args!("{}", row.id));
        if row.hwnd != 0 {
            out.push_cell_fmt(format_args!("0x{:X}", row.hwnd));
        } else {
            out.push_table_cell("-");
        }
        out.push_table_cell("-");
        out.push_table_cell("-");
        written += 1;
        if written >= limit {
            break;
        }
    }
    let header = table_header(
        table_id::HOTKEYS,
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

fn build_hotkeys_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::offset_context::session_context_allowed(offset_module::WIN32KFULL) {
        return Err(STATUS_NOT_SUPPORTED);
    }
    HOTKEY_SNAPSHOT.with_snapshot(
        (table_id::HOTKEYS, 0),
        cursor == 0,
        collect_hotkey_rows,
        |rows| render_hotkey_page(rows, cursor, limit),
    )
}

pub fn handle_query_table(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = QueryTableRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != QueryTableRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = request.limit.clamp(1, MAX_TABLE_PAGE_ROWS);
    match request.table_id {
        table_id::IDT => build_idt_page(request.cursor, limit),
        table_id::GDT => build_gdt_page(request.cursor, limit),
        table_id::SSDT | table_id::SHADOW_SSDT => {
            build_ssdt_page(request.table_id, request.cursor, limit)
        }
        table_id::NOTIFY_CALLBACKS => build_notify_callback_page(request.cursor, limit),
        table_id::OBJECT_CALLBACKS => build_object_callbacks_page(request.cursor, limit),
        table_id::NOTIFY_FILTERS => build_notify_filters_page(request.cursor, limit),
        table_id::WFP_CALLOUTS => build_wfp_callouts_page(request.cursor, limit),
        table_id::NOTIFY_TIMERS => build_timer_page(request.cursor, limit),
        table_id::NOTIFY_WORKERS => build_worker_page(request.cursor, limit),
        table_id::HOTKEYS => build_hotkeys_page(request.cursor, limit),
        table_id::GUI_MESSAGE_HOOKS => build_gui_message_hooks_page(request.cursor, limit),
        table_id::GUI_EVENT_HOOKS => build_gui_event_hooks_page(request.cursor, limit),
        table_id::GUI_WINDOW_TIMERS => build_gui_window_timers_page(request.cursor, limit),
        table_id::GUI_HANDLES => build_gui_handles_page(request.cursor, limit),
        table_id::DEBUG_CALLBACKS | table_id::DEBUG_EXCEPTIONS => {
            build_debug_callback_page(request.table_id, request.cursor, limit)
        }
        table_id::NDIS => build_ndis_page(request.cursor, limit),
        table_id::SYSTEM_HANDLES => crate::system_handles::handle_table_page(request.cursor, limit),
        table_id::NOTIFY_MINIFILTERS => build_minifilter_page(request.cursor, limit),
        table_id::MINIFILTER_OPERATIONS => {
            build_minifilter_operations_page(request.cursor, limit)
        }
        table_id::AFD | table_id::TDX | table_id::NSI_PROXY | table_id::TCPIP => {
            build_network_dispatch_page(request.table_id, request.cursor, limit)
        }
        _ => Err(STATUS_NOT_SUPPORTED),
    }
}

