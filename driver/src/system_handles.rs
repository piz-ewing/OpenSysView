use crate::payload::PayloadBuf;
use alloc::vec::Vec;
use crate::process::{
    query_system_handle_snapshot, read_system_handle_entry, write_system_handle_entry,
    SystemHandleTableEntryInfoEx, SYSTEM_HANDLE_ENTRY_SIZE, SYSTEM_HANDLE_HEADER_SIZE,
};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use opensysview_proto::{
    system_handle_flags, table_id, ProcessHandlesEntry, SystemHandlesEntry, SystemHandlesHeader,
    SystemHandlesRequest, TablePageHeader, MAX_PROCESS_HANDLES_PAGE, MAX_SYSTEM_HANDLES_PAGE,
    MAX_TABLE_PAGE_ROWS,
};
use wdk_sys::ntddk::{
    ExAcquireResourceExclusiveLite, ExAcquireResourceSharedLite, ExDeleteResourceLite,
    ExInitializeResourceLite, ExReleaseResourceLite,
};
use wdk_sys::{ERESOURCE, NTSTATUS};

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INVALID_DEVICE_STATE: NTSTATUS = 0xC000_0184_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;

extern "system" {
    fn KeDelayExecutionThread(wait_mode: i8, alertable: u8, interval: *const i64) -> NTSTATUS;
}

struct CacheResource(UnsafeCell<MaybeUninit<ERESOURCE>>);
unsafe impl Sync for CacheResource {}

static RESOURCE: CacheResource = CacheResource(UnsafeCell::new(MaybeUninit::uninit()));
static RESOURCE_READY: AtomicBool = AtomicBool::new(false);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(true);
static ACTIVE: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct CacheState {
    base: *mut u8,
    length: usize,
    count: usize,
}

impl CacheState {
    const EMPTY: Self = Self {
        base: core::ptr::null_mut(),
        length: 0,
        count: 0,
    };
}

struct CacheCell(UnsafeCell<CacheState>);
unsafe impl Sync for CacheCell {}

static CACHE: CacheCell = CacheCell(UnsafeCell::new(CacheState::EMPTY));

fn resource_ptr() -> *mut ERESOURCE {
    unsafe { (*RESOURCE.0.get()).as_mut_ptr() }
}

struct ResourceGuard;

impl ResourceGuard {
    fn shared() -> Self {
        unsafe {
            ExAcquireResourceSharedLite(resource_ptr(), 1);
        }
        Self
    }

    fn exclusive() -> Self {
        unsafe {
            ExAcquireResourceExclusiveLite(resource_ptr(), 1);
        }
        Self
    }
}

impl Drop for ResourceGuard {
    fn drop(&mut self) {
        unsafe {
            ExReleaseResourceLite(resource_ptr());
        }
    }
}

struct ActiveGuard;

impl ActiveGuard {
    fn enter() -> Option<Self> {
        if !RESOURCE_READY.load(Ordering::Acquire) || SHUTTING_DOWN.load(Ordering::Acquire) {
            return None;
        }
        ACTIVE.fetch_add(1, Ordering::AcqRel);
        if SHUTTING_DOWN.load(Ordering::Acquire) || !RESOURCE_READY.load(Ordering::Acquire) {
            ACTIVE.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn init() -> bool {
    if RESOURCE_READY.load(Ordering::Acquire) {
        return true;
    }
    let status = unsafe { ExInitializeResourceLite(resource_ptr()) };
    if !crate::util::nt_success(status) {
        return false;
    }
    unsafe {
        *CACHE.0.get() = CacheState::EMPTY;
    }
    ACTIVE.store(0, Ordering::Release);
    SHUTTING_DOWN.store(false, Ordering::Release);
    RESOURCE_READY.store(true, Ordering::Release);
    true
}

pub fn shutdown() {
    if !RESOURCE_READY.swap(false, Ordering::AcqRel) {
        return;
    }
    SHUTTING_DOWN.store(true, Ordering::Release);
    let interval: i64 = -10_000;
    while ACTIVE.load(Ordering::Acquire) != 0 {
        unsafe {
            KeDelayExecutionThread(0, 0, &interval);
        }
    }
    let old = {
        let _guard = ResourceGuard::exclusive();
        let state = unsafe { &mut *CACHE.0.get() };
        core::mem::replace(state, CacheState::EMPTY)
    };
    if !old.base.is_null() {
        unsafe {
            crate::pool::free_pool(NonNull::new_unchecked(old.base));
        }
    }
    unsafe {
        let _ = ExDeleteResourceLite(resource_ptr());
    }
}

fn entry_key(entries: &[u8], index: usize) -> (usize, usize, usize, u32, u16) {
    match read_system_handle_entry(entries, index) {
        Some(entry) => (
            entry.unique_process_id,
            entry.handle_value,
            entry.object,
            entry.granted_access,
            entry.object_type_index,
        ),
        None => (usize::MAX, usize::MAX, usize::MAX, u32::MAX, u16::MAX),
    }
}

fn swap_entries(entries: &mut [u8], a: usize, b: usize) {
    if a == b {
        return;
    }
    let first = read_system_handle_entry(entries, a);
    let second = read_system_handle_entry(entries, b);
    let (Some(first), Some(second)) = (first, second) else {
        return;
    };
    let _ = write_system_handle_entry(entries, a, second);
    let _ = write_system_handle_entry(entries, b, first);
}

fn sift_down(entries: &mut [u8], root: usize, end: usize) {
    let mut root = root;
    loop {
        let left = root * 2 + 1;
        if left >= end {
            break;
        }
        let mut largest = root;
        if entry_key(entries, largest) < entry_key(entries, left) {
            largest = left;
        }
        let right = left + 1;
        if right < end && entry_key(entries, largest) < entry_key(entries, right) {
            largest = right;
        }
        if largest == root {
            break;
        }
        swap_entries(entries, root, largest);
        root = largest;
    }
}

fn sort_entries(entries: &mut [u8], count: usize) {
    if count < 2 {
        return;
    }
    let mut start = count / 2;
    while start > 0 {
        start -= 1;
        sift_down(entries, start, count);
    }
    let mut end = count;
    while end > 1 {
        end -= 1;
        swap_entries(entries, 0, end);
        sift_down(entries, 0, end);
    }
}

fn rebuild_snapshot() -> Result<(), NTSTATUS> {
    let mut snapshot = query_system_handle_snapshot()?;
    let count = snapshot.count();
    if count > 0 {
        let entries = snapshot.entries_mut();
        sort_entries(entries, count);
    }
    let (base, length, count) = snapshot.into_raw_parts();
    let old = {
        let _guard = ResourceGuard::exclusive();
        let state = unsafe { &mut *CACHE.0.get() };
        core::mem::replace(
            state,
            CacheState {
                base: base.as_ptr(),
                length,
                count,
            },
        )
    };
    if !old.base.is_null() {
        unsafe {
            crate::pool::free_pool(NonNull::new_unchecked(old.base));
        }
    }
    Ok(())
}

fn ensure_cache(force_refresh: bool, cursor: u32) -> Result<(), NTSTATUS> {
    let empty = {
        let _guard = ResourceGuard::shared();
        let state = unsafe { &*CACHE.0.get() };
        state.base.is_null()
    };
    if force_refresh || cursor == 0 || empty {
        rebuild_snapshot()?;
    }
    Ok(())
}

unsafe fn cached_entries<'a>(state: &CacheState) -> Option<&'a [u8]> {
    if state.base.is_null() {
        return None;
    }
    let length = state
        .count
        .checked_mul(SYSTEM_HANDLE_ENTRY_SIZE)?
        .checked_add(SYSTEM_HANDLE_HEADER_SIZE)?;
    if length != state.length {
        return None;
    }
    Some(unsafe {
        core::slice::from_raw_parts(
            state.base.add(SYSTEM_HANDLE_HEADER_SIZE),
            state.count * SYSTEM_HANDLE_ENTRY_SIZE,
        )
    })
}

fn to_proto_entry(entry: SystemHandleTableEntryInfoEx) -> SystemHandlesEntry {
    SystemHandlesEntry {
        pid: entry.unique_process_id as u32,
        type_index: entry.object_type_index,
        reserved0: 0,
        handle: entry.handle_value as u64,
        access: entry.granted_access,
        attributes: entry.handle_attributes,
        object: entry.object as u64,
    }
}

pub fn handle_query_system_handles(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = SystemHandlesRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != SystemHandlesRequest::SIZE
        || request.flags & !system_handle_flags::REFRESH != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(_active) = ActiveGuard::enter() else {
        return Err(STATUS_INVALID_DEVICE_STATE);
    };
    let limit = request.limit.clamp(1, MAX_SYSTEM_HANDLES_PAGE) as usize;
    ensure_cache(request.flags & system_handle_flags::REFRESH != 0, request.cursor)?;
    let mut out = PayloadBuf::new(
        SystemHandlesHeader::SIZE + limit * SystemHandlesEntry::SIZE,
    )?;
    let header_offset = out.len();
    out.push_struct(&SystemHandlesHeader {
        total: 0,
        next_cursor: 0,
        count: 0,
        flags: 0,
    })?;
    let (total, written, next_cursor) = {
        let _guard = ResourceGuard::shared();
        let state = unsafe { &*CACHE.0.get() };
        let Some(entries) = (unsafe { cached_entries(state) }) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let start = request.cursor as usize;
        let mut written = 0usize;
        let total;
        if request.pid == 0 {
            total = state.count;
            let begin = start.min(total);
            let end = begin.saturating_add(limit).min(total);
            for index in begin..end {
                let Some(entry) = read_system_handle_entry(entries, index) else {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                };
                out.push_struct(&to_proto_entry(entry))?;
                written += 1;
            }
        } else {
            let wanted = request.pid as usize;
            let mut matched = 0usize;
            for index in 0..state.count {
                let Some(entry) = read_system_handle_entry(entries, index) else {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                };
                if entry.unique_process_id != wanted {
                    continue;
                }
                if matched >= start && written < limit {
                    out.push_struct(&to_proto_entry(entry))?;
                    written += 1;
                }
                matched += 1;
            }
            total = matched;
        }
        let next = if start.saturating_add(written) < total {
            start.saturating_add(written) as u32
        } else {
            0
        };
        (total, written, next)
    };
    let header = SystemHandlesHeader {
        total: total as u32,
        next_cursor,
        count: written as u32,
        flags: 0,
    };
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}

/// Reuse the refreshed system-handle snapshot across process-handle pages.
/// Page zero refreshes the snapshot; later cursors reuse it instead of querying
/// the full handle table again for every page.
pub(crate) fn process_handle_entries(
    pid: u32,
    cursor: u32,
    limit: usize,
) -> Result<(u32, Vec<ProcessHandlesEntry>), NTSTATUS> {
    if pid == 0 || pid == u32::MAX || !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = limit.clamp(1, MAX_PROCESS_HANDLES_PAGE as usize);
    let Some(_active) = ActiveGuard::enter() else {
        return Err(STATUS_INVALID_DEVICE_STATE);
    };
    ensure_cache(false, cursor)?;
    let mut page: Vec<ProcessHandlesEntry> = Vec::new();
    page.try_reserve_exact(limit)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let _guard = ResourceGuard::shared();
    let state = unsafe { &*CACHE.0.get() };
    let Some(entries) = (unsafe { cached_entries(state) }) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let wanted = pid as usize;
    let start = cursor as usize;
    let mut matched = 0usize;
    for index in 0..state.count {
        let Some(entry) = read_system_handle_entry(entries, index) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        if entry.unique_process_id != wanted {
            continue;
        }
        if matched >= start && page.len() < limit {
            page.push(ProcessHandlesEntry {
                handle: entry.handle_value as u64,
                object: entry.object as u64,
                access: entry.granted_access,
                attributes: entry.handle_attributes,
                type_index: entry.object_type_index,
                reserved: 0,
                reserved2: 0,
            });
        }
        matched = matched
            .checked_add(1)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        if matched > crate::process::MAX_PROCESS_HANDLES_TOTAL {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
    }
    Ok((matched as u32, page))
}

pub fn handle_table_page(cursor: u32, limit: u32) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(_active) = ActiveGuard::enter() else {
        return Err(STATUS_INVALID_DEVICE_STATE);
    };
    let limit = limit.clamp(1, MAX_TABLE_PAGE_ROWS) as usize;
    ensure_cache(false, cursor)?;
    let mut out = PayloadBuf::new(60 * 1024)?;
    let header_offset = out.len();
    out.push_struct(&TablePageHeader {
        table_id: table_id::SYSTEM_HANDLES,
        flags: 0,
        total_rows: 0,
        next_cursor: 0,
        row_count: 0,
        reserved: 0,
    })?;
    let (total, written);
    {
        let _guard = ResourceGuard::shared();
        let state = unsafe { &*CACHE.0.get() };
        let Some(entries) = (unsafe { cached_entries(state) }) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let start = (cursor as usize).min(state.count);
        let end = start.saturating_add(limit).min(state.count);
        for index in start..end {
            let Some(entry) = read_system_handle_entry(entries, index) else {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            };
            out.begin_table_row(7);
            out.push_cell_fmt(format_args!("{}", entry.unique_process_id as u32));
            out.push_table_cell("-");
            out.push_cell_fmt(format_args!("0x{:X}", entry.handle_value as u64));
            out.push_cell_fmt(format_args!("Type #{}", entry.object_type_index));
            out.push_cell_fmt(format_args!("0x{:X}", entry.granted_access));
            out.push_cell_fmt(format_args!("0x{:X}", entry.handle_attributes));
            out.push_cell_fmt(format_args!("0x{:016X}", entry.object as u64));
        }
        total = state.count;
        written = end - start;
    }
    let next_cursor = if cursor as usize + written < total {
        (cursor as usize + written) as u32
    } else {
        0
    };
    let header = TablePageHeader {
        table_id: table_id::SYSTEM_HANDLES,
        flags: 0,
        total_rows: total as u32,
        next_cursor,
        row_count: written as u32,
        reserved: 0,
    };
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}
