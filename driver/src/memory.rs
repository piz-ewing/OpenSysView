use crate::exports;
use crate::payload::PayloadBuf;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;
use opensysview_proto::{
    classify_translate_state, offset_module, offset_slot_kind, translate_cr3,
    translate_cr3_flags, translate_state, MemoryReadResponse, MemoryRequest,
    MemoryWriteResponse, TranslateLevel, TranslateRequest, TranslateResponse, MAX_MEMORY_CHUNK,
    MAX_MEMORY_WRITE_CHUNK,
};
use wdk_sys::ntddk::{
    ExFreePool, MmCopyMemory, MmGetPhysicalMemoryRangesEx2, MmMapIoSpaceEx, MmUnmapIoSpace,
    ObfDereferenceObject, PsLookupProcessByProcessId,
};
use wdk_sys::{
    NTSTATUS, PEPROCESS, PHYSICAL_ADDRESS, PVOID, _MM_COPY_ADDRESS,
    _MM_COPY_ADDRESS__bindgen_ty_1,
};

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as i32;
const STATUS_INVALID_LEVEL: NTSTATUS = 0xC000_0148_u32 as i32;
const STATUS_GUARD_PAGE_VIOLATION: NTSTATUS = 0x8000_0001_u32 as i32;
const STATUS_PARTIAL_COPY: NTSTATUS = 0x8000_000D_u32 as i32;
const MM_COPY_MEMORY_PHYSICAL: u32 = 0x1;
const MM_COPY_MEMORY_VIRTUAL: u32 = 0x2;
const ADDRESS_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const PAGE_SIZE: u64 = 0x1000;
const PAGE_READWRITE: u32 = 0x04;

extern "C" {
    fn OsvKernelWriteCopy(destination: PVOID, source: *const c_void, length: u32) -> NTSTATUS;
}

struct ProcessRef {
    process: PEPROCESS,
}

impl Drop for ProcessRef {
    fn drop(&mut self) {
        if !self.process.is_null() {
            unsafe {
                ObfDereferenceObject(self.process.cast());
            }
        }
    }
}

unsafe fn lookup_process(pid: u32) -> Result<ProcessRef, NTSTATUS> {
    let mut process: PEPROCESS = null_mut();
    let status = unsafe { PsLookupProcessByProcessId(pid as usize as *mut c_void, &mut process) };
    if status < 0 {
        return Err(status);
    }
    Ok(ProcessRef { process })
}

fn zeroed_vec(len: usize) -> Result<Vec<u8>, NTSTATUS> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

pub unsafe fn read_virtual(pid: u32, address: u64, buffer: &mut [u8]) -> Result<usize, NTSTATUS> {
    if buffer.is_empty() {
        return Ok(0);
    }
    if buffer.len() > MAX_MEMORY_CHUNK as usize {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if pid == 0 {
        if address < 0xFFFF_8000_0000_0000 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        return unsafe { read_kernel_virtual(address, buffer) };
    }

    let process = unsafe { lookup_process(pid)? };
    let current = unsafe { wdk_sys::ntddk::IoGetCurrentProcess() };
    let result = unsafe {
        exports::mm_copy_virtual_memory(
            process.process,
            address as PVOID,
            current,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    match result {
        Ok(copied) => Ok(copied),
        Err(status)
            if status == STATUS_PARTIAL_COPY || status == STATUS_GUARD_PAGE_VIOLATION =>
        {
            // MmCopyVirtualMemory refuses PAGE_GUARD pages. Read the backing
            // page directly from the process page tables without consuming the
            // guard bit.
            unsafe { read_virtual_via_page_tables(pid, address, buffer) }
        }
        Err(status) => Err(status),
    }
}

unsafe fn read_kernel_virtual(address: u64, buffer: &mut [u8]) -> Result<usize, NTSTATUS> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let copy_address = _MM_COPY_ADDRESS {
        __bindgen_anon_1: _MM_COPY_ADDRESS__bindgen_ty_1 {
            VirtualAddress: address as PVOID,
        },
    };
    let mut transferred: u64 = 0;
    let status = unsafe {
        MmCopyMemory(
            buffer.as_mut_ptr().cast(),
            copy_address,
            buffer.len() as u64,
            MM_COPY_MEMORY_VIRTUAL,
            &mut transferred,
        )
    };
    if status < 0 {
        return Err(status);
    }
    if transferred != buffer.len() as u64 {
        return Err(STATUS_PARTIAL_COPY);
    }
    Ok(buffer.len())
}

#[derive(Clone, Copy)]
struct LeafPage {
    physical_address: u64,
    page_size: u32,
    state: u32,
    entry: u64,
}

unsafe fn walk_leaf_page(
    cr3: u64,
    virtual_address: u64,
    la57: bool,
) -> Result<LeafPage, NTSTATUS> {
    let root_levels: usize = if la57 { 5 } else { 4 };
    let shifts = if la57 {
        [48u32, 39, 30, 21, 12]
    } else {
        [39u32, 30, 21, 12, 0]
    };
    let mut table_phys = cr3;
    for &shift in shifts.iter().take(root_levels) {
        let is_leaf = shift == 12;
        let index = (virtual_address >> shift) & 0x1FF;
        let entry = unsafe { read_page_entry(table_phys, index)? };
        let present = entry & 1 != 0;
        let large_page = present
            && !is_leaf
            && matches!(shift, 30 | 21)
            && entry & (1 << 7) != 0;
        if large_page {
            let mask = (1u64 << shift) - 1;
            let page_size = 1u32
                .checked_shl(shift)
                .ok_or(STATUS_UNSUCCESSFUL)?;
            return Ok(LeafPage {
                physical_address: (entry & ADDRESS_MASK) & !mask,
                page_size,
                state: translate_state::MAPPED,
                entry,
            });
        }
        if is_leaf {
            return Ok(LeafPage {
                physical_address: entry & ADDRESS_MASK,
                page_size: 4096,
                state: classify_translate_state(entry, present, true),
                entry,
            });
        }
        if !present {
            return Err(STATUS_PARTIAL_COPY);
        }
        table_phys = entry & ADDRESS_MASK;
    }
    Err(STATUS_PARTIAL_COPY)
}

unsafe fn read_virtual_via_page_tables(
    pid: u32,
    address: u64,
    buffer: &mut [u8],
) -> Result<usize, NTSTATUS> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let la57 = (read_cr4() & (1u64 << 12)) != 0;
    let cr3 = unsafe { process_cr3(pid, address, la57)? };
    let mut offset = 0usize;
    while offset < buffer.len() {
        let current = address
            .checked_add(offset as u64)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let page = unsafe { walk_leaf_page(cr3.value, current, la57)? };
        let page_size = page.page_size as u64;
        let page_offset = current & (page_size - 1);
        let chunk = ((page_size - page_offset) as usize).min(buffer.len() - offset);
        match page.state {
            translate_state::MAPPED | translate_state::TRANSITION => {
                let physical = page
                    .physical_address
                    .checked_add(page_offset)
                    .ok_or(STATUS_UNSUCCESSFUL)?;
                let copied = unsafe {
                    copy_physical(physical, &mut buffer[offset..offset + chunk], false)?
                };
                if copied != chunk {
                    return Err(STATUS_PARTIAL_COPY);
                }
            }
            translate_state::DEMAND_ZERO if page.entry != 0 => {
                buffer[offset..offset + chunk].fill(0);
            }
            _ => return Err(STATUS_PARTIAL_COPY),
        }
        offset += chunk;
    }
    Ok(buffer.len())
}

pub unsafe fn write_virtual(pid: u32, address: u64, data: &[u8]) -> Result<usize, NTSTATUS> {
    if data.is_empty() {
        return Ok(0);
    }
    if data.len() > MAX_MEMORY_CHUNK as usize {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if pid == 0 {
        if address < 0xFFFF_8000_0000_0000 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let status = unsafe {
            OsvKernelWriteCopy(
                address as PVOID,
                data.as_ptr().cast(),
                data.len() as u32,
            )
        };
        if status < 0 {
            return Err(status);
        }
        return Ok(data.len());
    }

    let process = unsafe { lookup_process(pid)? };
    let current = unsafe { wdk_sys::ntddk::IoGetCurrentProcess() };
    let copied = unsafe {
        exports::mm_copy_virtual_memory(
            current,
            data.as_ptr() as *mut c_void,
            process.process,
            address as PVOID,
            data.len(),
        )?
    };
    Ok(copied)
}

fn physical_address_in_ram(address: u64, size: u64) -> Result<(), NTSTATUS> {
    let Some(request_end) = address.checked_add(size) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if size == 0 || address == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let ranges = unsafe { MmGetPhysicalMemoryRangesEx2(null_mut(), 0) };
    if ranges.is_null() {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let mut cursor = address;
    let mut matched = false;
    for index in 0..1024usize {
        let range = unsafe { &*ranges.add(index) };
        let base = unsafe { range.BaseAddress.QuadPart } as u64;
        let length = unsafe { range.NumberOfBytes.QuadPart } as u64;
        if length == 0 {
            break;
        }
        let end = base.saturating_add(length);
        if cursor >= base && cursor < end {
            matched = true;
            if request_end <= end {
                cursor = request_end;
                break;
            }
            cursor = end;
        } else if matched && cursor < base {
            break;
        }
    }
    unsafe {
        ExFreePool(ranges.cast());
    }
    if matched && cursor == request_end {
        Ok(())
    } else {
        Err(STATUS_INVALID_PARAMETER)
    }
}

unsafe fn copy_physical(
    address: u64,
    buffer: &mut [u8],
    check_range: bool,
) -> Result<usize, NTSTATUS> {
    if buffer.is_empty() {
        return Ok(0);
    }
    if check_range {
        physical_address_in_ram(address, buffer.len() as u64)?;
    }
    let copy_address = _MM_COPY_ADDRESS {
        __bindgen_anon_1: _MM_COPY_ADDRESS__bindgen_ty_1 {
            PhysicalAddress: PHYSICAL_ADDRESS {
                QuadPart: address as i64,
            },
        },
    };
    let mut transferred: u64 = 0;
    let status = unsafe {
        MmCopyMemory(
            buffer.as_mut_ptr().cast(),
            copy_address,
            buffer.len() as u64,
            MM_COPY_MEMORY_PHYSICAL,
            &mut transferred,
        )
    };
    if status < 0 {
        return Err(status);
    }
    Ok(transferred as usize)
}

pub unsafe fn read_physical(address: u64, buffer: &mut [u8]) -> Result<usize, NTSTATUS> {
    if buffer.len() > MAX_MEMORY_CHUNK as usize {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe { copy_physical(address, buffer, true) }
}

pub unsafe fn write_physical(address: u64, data: &[u8]) -> Result<usize, NTSTATUS> {
    if data.is_empty() || data.len() > MAX_MEMORY_WRITE_CHUNK as usize {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_LEVEL);
    }
    physical_address_in_ram(address, data.len() as u64)?;
    let mut offset = 0usize;
    while offset < data.len() {
        let current = address
            .checked_add(offset as u64)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let page_offset = (current & (PAGE_SIZE - 1)) as usize;
        let chunk = (data.len() - offset).min(PAGE_SIZE as usize - page_offset);
        let mapped = unsafe {
            MmMapIoSpaceEx(
                PHYSICAL_ADDRESS {
                    QuadPart: current as i64,
                },
                chunk as u64,
                PAGE_READWRITE,
            )
        };
        if mapped.is_null() {
            return Err(STATUS_ACCESS_DENIED);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr().add(offset),
                mapped.cast::<u8>(),
                chunk,
            );
            MmUnmapIoSpace(mapped, chunk as u64);
        }
        offset += chunk;
    }
    Ok(data.len())
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) value, options(nostack, preserves_flags));
    }
    value
}

fn read_cr4() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) value, options(nostack, preserves_flags));
    }
    value
}

fn is_kernel_virtual_address(address: u64, la57: bool) -> bool {
    let sign_bit = if la57 { 1u64 << 56 } else { 1u64 << 47 };
    address & sign_bit != 0
}

unsafe fn read_process_u64_slot(process: PEPROCESS, slot_id: u32) -> Option<u64> {
    let slot = crate::offsets::lookup_slot(offset_module::NTOSKRNL, slot_id).ok()?;
    if slot.kind != offset_slot_kind::FIELD_OFFSET || slot.width != 8 {
        return None;
    }
    let end = slot.value.checked_add(8)?;
    if end > slot.struct_size || slot.struct_size > 0x1200 {
        return None;
    }
    let address = (process as usize as u64).checked_add(slot.value as u64)?;
    let mut bytes = [0u8; 8];
    crate::offset_context::read_kernel_bytes(address, &mut bytes).ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[derive(Clone, Copy)]
struct TranslationCr3 {
    value: u64,
    directory_table_base: u64,
    user_directory_table_base: u64,
    kind: u32,
    flags: u32,
}

impl TranslationCr3 {
    fn attached(cr3: u64) -> Self {
        Self {
            value: cr3 & ADDRESS_MASK,
            directory_table_base: 0,
            user_directory_table_base: 0,
            kind: translate_cr3::ATTACHED,
            flags: 0,
        }
    }
}

unsafe fn process_cr3(
    pid: u32,
    virtual_address: u64,
    la57: bool,
) -> Result<TranslationCr3, NTSTATUS> {
    if pid == 0 {
        return Ok(TranslationCr3::attached(read_cr3()));
    }
    let process = unsafe { lookup_process(pid)? };
    let directory_table_base = unsafe {
        read_process_u64_slot(
            process.process,
            crate::offset_manifest::EPROCESS_DIRECTORY_TABLE_BASE_SLOT,
        )
    }
    .map(|value| value & ADDRESS_MASK);
    let user_directory_table_base = unsafe {
        read_process_u64_slot(
            process.process,
            crate::offset_manifest::EPROCESS_USER_DIRECTORY_TABLE_BASE_SLOT,
        )
    }
    .map(|value| value & ADDRESS_MASK);
    if let (Some(directory_table_base), Some(user_directory_table_base)) =
        (directory_table_base, user_directory_table_base)
    {
        if directory_table_base != 0 {
            let kva_shadow = user_directory_table_base != 0
                && user_directory_table_base != directory_table_base;
            let (value, kind) = if is_kernel_virtual_address(virtual_address, la57) {
                (directory_table_base, translate_cr3::DIRECTORY_TABLE_BASE)
            } else if user_directory_table_base != 0 {
                (
                    user_directory_table_base,
                    translate_cr3::USER_DIRECTORY_TABLE_BASE,
                )
            } else {
                (directory_table_base, translate_cr3::DIRECTORY_TABLE_BASE)
            };
            return Ok(TranslationCr3 {
                value,
                directory_table_base,
                user_directory_table_base,
                kind,
                flags: if kva_shadow {
                    translate_cr3_flags::KVA_SHADOW
                } else {
                    0
                },
            });
        }
    }
    let mut apc_state: wdk_sys::KAPC_STATE = unsafe { core::mem::zeroed() };
    unsafe {
        wdk_sys::ntddk::KeStackAttachProcess(process.process.cast(), &mut apc_state);
    }
    let cr3 = read_cr3();
    unsafe {
        wdk_sys::ntddk::KeUnstackDetachProcess(&mut apc_state);
    }
    Ok(TranslationCr3::attached(cr3))
}

unsafe fn read_page_entry(table_phys: u64, index: u64) -> Result<u64, NTSTATUS> {
    let mut bytes = [0u8; 8];
    let copied = unsafe {
        copy_physical(table_phys.saturating_add(index * 8), &mut bytes, false)?
    };
    if copied != 8 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(u64::from_le_bytes(bytes))
}

pub unsafe fn translate(
    pid: u32,
    virtual_address: u64,
) -> Result<(TranslateResponse, [TranslateLevel; 5]), NTSTATUS> {
    let la57 = (read_cr4() & (1u64 << 12)) != 0;
    let cr3 = unsafe { process_cr3(pid, virtual_address, la57)? };
    let root_levels: usize = if la57 { 5 } else { 4 };
    let mut shifts = [39u32, 30, 21, 12, 0];
    if la57 {
        shifts = [48, 39, 30, 21, 12];
    }

    let make_response = |physical_address: u64, page_size: u32, flags: u32, state: u32| {
        TranslateResponse {
            virtual_address,
            physical_address,
            page_size,
            level_count: root_levels as u32,
            flags,
            state,
            cr3: cr3.value,
            directory_table_base: cr3.directory_table_base,
            user_directory_table_base: cr3.user_directory_table_base,
            cr3_kind: cr3.kind,
            cr3_flags: cr3.flags,
        }
    };

    let mut levels = [TranslateLevel::default(); 5];
    let mut table_phys = cr3.value;
    let mut physical = 0u64;
    let mut page_size = 0u32;
    let mut flags = 0u32;

    for (depth, &shift) in shifts.iter().take(root_levels).enumerate() {
        let is_leaf = shift == 12;
        let index = (virtual_address >> shift) & 0x1FF;
        let entry_phys = table_phys.saturating_add(index * 8);
        let entry = unsafe { read_page_entry(table_phys, index)? };
        let present = entry & 1 != 0;
        let large_page = present
            && !is_leaf
            && matches!(shift, 30 | 21)
            && entry & (1 << 7) != 0;
        let state = classify_translate_state(entry, present, is_leaf || large_page);
        levels[depth] = TranslateLevel {
            index: index as u32,
            state,
            entry_physical: entry_phys,
            entry_value: entry,
        };
        if !present {
            return Ok((make_response(0, 0, entry as u32, state), levels));
        }
        let base = entry & ADDRESS_MASK;
        if is_leaf {
            physical = base | (virtual_address & 0xFFF);
            page_size = 4096;
            flags = entry as u32;
            return Ok((make_response(physical, page_size, flags, state), levels));
        }
        if large_page {
            let mask = (1u64 << shift) - 1;
            physical = (base & !mask) | (virtual_address & mask);
            page_size = 1u32
                .checked_shl(shift)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            flags = entry as u32;
            return Ok((make_response(physical, page_size, flags, state), levels));
        }
        table_phys = base;
    }

    Ok((
        make_response(physical, page_size, flags, translate_state::UNMAPPED),
        levels,
    ))
}

pub fn handle_read_memory(request: &MemoryRequest, tail: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !tail.is_empty()
        || request.flags != 0
        || request.reserved != 0
        || request.size == 0
        || request.size > MAX_MEMORY_CHUNK
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut data = zeroed_vec(request.size as usize)?;
    let bytes = unsafe { read_virtual(request.pid, request.address, &mut data)? };
    let mut out = PayloadBuf::new(MemoryReadResponse::SIZE + bytes)?;
    out.push_struct(&MemoryReadResponse {
        address: request.address,
        bytes: bytes as u32,
        reserved: 0,
    })?;
    out.push_bytes(&data[..bytes])?;
    out.finish()
}

pub fn handle_write_memory(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() <= MemoryRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = MemoryRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let data = &payload[MemoryRequest::SIZE..];
    if request.flags != 0
        || request.reserved != 0
        || request.pid == u32::MAX
        || request.size == 0
        || request.size > MAX_MEMORY_WRITE_CHUNK
        || request.size as usize != data.len()
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let written = unsafe { write_virtual(request.pid, request.address, data)? };
    let mut out = PayloadBuf::new(MemoryWriteResponse::SIZE)?;
    out.push_struct(&MemoryWriteResponse {
        bytes: written as u32,
        reserved: 0,
    })?;
    out.finish()
}

pub fn handle_read_physical(request: &MemoryRequest, tail: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !tail.is_empty()
        || request.flags != 0
        || request.reserved != 0
        || request.size == 0
        || request.size > MAX_MEMORY_CHUNK
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut data = zeroed_vec(request.size as usize)?;
    let bytes = unsafe { read_physical(request.address, &mut data)? };
    let mut out = PayloadBuf::new(MemoryReadResponse::SIZE + bytes)?;
    out.push_struct(&MemoryReadResponse {
        address: request.address,
        bytes: bytes as u32,
        reserved: 0,
    })?;
    out.push_bytes(&data[..bytes])?;
    out.finish()
}

pub fn handle_write_physical(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_LEVEL);
    }
    if payload.len() <= MemoryRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = MemoryRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let data = &payload[MemoryRequest::SIZE..];
    if request.pid != 0
        || request.flags != 0
        || request.reserved != 0
        || request.size == 0
        || request.size > MAX_MEMORY_WRITE_CHUNK
        || request.size as usize != data.len()
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let written = unsafe { write_physical(request.address, data)? };
    let mut out = PayloadBuf::new(MemoryWriteResponse::SIZE)?;
    out.push_struct(&MemoryWriteResponse {
        bytes: written as u32,
        reserved: 0,
    })?;
    out.finish()
}

pub fn handle_translate(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = TranslateRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != TranslateRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (response, levels) = unsafe { translate(request.pid, request.address)? };
    let mut out = PayloadBuf::new(TranslateResponse::SIZE + TranslateLevel::SIZE * 5)?;
    out.push_struct(&response)?;
    for level in levels.iter().take(response.level_count as usize) {
        out.push_struct(level)?;
    }
    out.finish()
}
