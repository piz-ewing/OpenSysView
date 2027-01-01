use crate::exports;
use crate::payload::PayloadBuf;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null_mut, read_unaligned, NonNull};
use core::sync::atomic::{AtomicU32, Ordering};
use opensysview_proto::{
    thread_flags, token_claim_scope, token_flags, vad_flags, vad_kind, ProcessClaimEntry,
    ProcessHandlesEntry, ProcessHandlesHeader, ProcessHandlesRequest, ProcessMemoryMapEntry,
    ProcessMemoryMapHeader, ProcessMemoryMapRequest, ProcessModuleEntry, ProcessModulesHeader,
    ProcessModulesRequest, ProcessPrivilegeEntry, ProcessProtectionRequest,
    ProcessProtectionResponse, ProcessSidEntry, ProcessSummaryRequest, ProcessSummaryResponse,
    SetProcessProtectionRequest, SetProcessProtectionResponse,
    ProcessTokenHeader, ProcessTokenRequest, ProcessVadEntry, ProcessVadHeader, ProcessVadRequest,
    ThreadDetailsRequest, ThreadContextResponse, ThreadDetailsResponse, ThreadUnwindResponse,
    MAX_MODULES_PER_PAGE, MAX_UNWIND_FRAMES,
    MAX_PROCESS_HANDLES_PAGE, MAX_PROCESS_MEMORY_MAP_PAGE, MAX_PROCESS_NAME_UNITS,
    MAX_PROCESS_PATH_UNITS, MAX_PROCESS_VAD_PAGE, MAX_TOKEN_CAPABILITIES,
    MAX_TOKEN_CLAIM_NAME_UNITS, MAX_TOKEN_CLAIM_PAYLOAD_BYTES, MAX_TOKEN_CLAIM_STRING_UNITS,
    MAX_TOKEN_CLAIM_VALUE_BYTES, MAX_TOKEN_CLAIM_VALUES, MAX_TOKEN_CLAIMS, MAX_TOKEN_GROUPS,
    MAX_TOKEN_PRIVILEGES, SID_MAX_SIZE,
};
use wdk_sys::ntddk::{
    ExFreePool, KeInitializeEvent, KeQueryPriorityThread, KeSetEvent, KeWaitForSingleObject,
    ObfDereferenceObject, PsDereferencePrimaryToken, RtlWalkFrameChain,
    PsGetProcessCreateTimeQuadPart, PsGetProcessId, PsGetProcessStartKey,
    PsGetThreadCreateTime, PsGetThreadExitStatus, PsGetThreadId, PsGetThreadProcess,
    PsGetThreadProcessId, PsIsSystemThread, PsIsThreadTerminating, PsLookupProcessByProcessId,
    PsLookupThreadByThreadId, PsReferencePrimaryToken, SeLocateProcessImageName,
    SeQueryInformationToken,
};
use wdk_sys::{
    HANDLE, KAPC, KEVENT, LARGE_INTEGER, NTSTATUS, PEPROCESS, PETHREAD, PVOID, UNICODE_STRING,
    _TOKEN_INFORMATION_CLASS::{
        TokenAppContainerSid, TokenCapabilities, TokenDeviceClaimAttributes, TokenElevation,
        TokenElevationType, TokenGroups, TokenIntegrityLevel, TokenPrivileges, TokenUser,
        TokenUserClaimAttributes,
    },
};

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001_u32 as i32;
const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0225_u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004_u32 as i32;
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const MAX_SYSTEM_HANDLE_QUERY_BYTES: usize = 64 * 1024 * 1024;
const SYSTEM_HANDLE_QUERY_ATTEMPTS: usize = 3;
const SYSTEM_HANDLE_QUERY_MARGIN: usize = 4096;
pub(crate) const MAX_PROCESS_HANDLES_TOTAL: usize = 262_144;

static VAD_CACHE: crate::snapshot_cache::SnapshotCache<ProcessVadEntry> =
    crate::snapshot_cache::SnapshotCache::new();
static MODULE_CACHE: crate::snapshot_cache::SnapshotCache<ProcessModuleEntry> =
    crate::snapshot_cache::SnapshotCache::new();

pub fn init_process_caches() -> bool {
    if !VAD_CACHE.init() {
        return false;
    }
    if !MODULE_CACHE.init() {
        VAD_CACHE.shutdown();
        return false;
    }
    true
}

pub fn shutdown_process_caches() {
    VAD_CACHE.shutdown();
    MODULE_CACHE.shutdown();
}

const PEB_LDR_OFFSET: u64 = 0x18;
const LDR_IN_LOAD_ORDER_HEAD_OFFSET: u64 = 0x10;
const LDR_ENTRY_DLL_BASE: u64 = 0x30;
const LDR_ENTRY_SIZE_OF_IMAGE: u64 = 0x40;
const LDR_ENTRY_FULL_NAME: u64 = 0x48;
const LDR_ENTRY_BASE_NAME: u64 = 0x58;
const LDR_ENTRY_LOAD_TIME: u64 = 0x100;

const WOW64_PEB_LDR_OFFSET: u32 = 0x0C;
const WOW64_LDR_IN_LOAD_ORDER_HEAD_OFFSET: u32 = 0x0C;
const WOW64_LDR_ENTRY_DLL_BASE: u32 = 0x18;
const WOW64_LDR_ENTRY_SIZE_OF_IMAGE: u32 = 0x20;
const WOW64_LDR_ENTRY_FULL_NAME: u32 = 0x24;
const WOW64_LDR_ENTRY_BASE_NAME: u32 = 0x2C;

extern "C" {
    fn OsvKernelReadCopy(destination: PVOID, source: *const c_void, length: u32) -> NTSTATUS;
    fn OsvKernelWriteCopy(destination: PVOID, source: *const c_void, length: u32) -> NTSTATUS;
}

const OBJ_KERNEL_HANDLE: u32 = 0x200;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const MEMORY_BASIC_INFORMATION_CLASS: u32 = 0;
const USER_ADDRESS_LIMIT: u64 = 0x0000_8000_0000_0000;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const THREAD_GET_CONTEXT: u32 = 0x0008;
const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
const THREAD_SUSPEND_COUNT: u32 = 35;

extern "system" {
    fn ObOpenObjectByPointer(
        object: PVOID,
        handle_attributes: u32,
        passed_access_state: *mut c_void,
        desired_access: u32,
        object_type: PVOID,
        access_mode: i8,
        handle: *mut HANDLE,
    ) -> NTSTATUS;
    fn ZwQueryInformationThread(
        thread_handle: HANDLE,
        thread_information_class: u32,
        thread_information: PVOID,
        thread_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
    fn ZwClose(handle: HANDLE) -> NTSTATUS;
    fn ZwQueryVirtualMemory(
        process_handle: HANDLE,
        base_address: PVOID,
        memory_information_class: u32,
        memory_information: PVOID,
        memory_information_length: usize,
        return_length: *mut usize,
    ) -> NTSTATUS;
    fn ZwSuspendThread(thread_handle: HANDLE, previous_suspend_count: *mut u32) -> NTSTATUS;
    fn ZwResumeThread(thread_handle: HANDLE, previous_suspend_count: *mut u32) -> NTSTATUS;
    fn PsGetContextThread(thread: PETHREAD, context: *mut c_void, previous_mode: u32) -> NTSTATUS;
    fn KeInitializeApc(
        apc: *mut KAPC,
        thread: *mut c_void,
        environment: i32,
        kernel_routine: unsafe extern "system" fn(
            *mut KAPC,
            *mut *mut c_void,
            *mut *mut c_void,
            *mut *mut c_void,
            *mut *mut c_void,
        ),
        rundown_routine: Option<unsafe extern "system" fn(*mut KAPC)>,
        normal_routine: *mut c_void,
        mode: i8,
        normal_context: *mut c_void,
    );
    fn KeInsertQueueApc(
        apc: *mut KAPC,
        system_argument1: *mut c_void,
        system_argument2: *mut c_void,
        increment: i32,
    ) -> u8;
    fn KeRemoveQueueApc(apc: *mut KAPC) -> u8;
    fn ZwQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
    static mut PsThreadType: *mut PVOID;
    static mut PsProcessType: *mut PVOID;
}

unsafe fn thread_object_type() -> PVOID {
    if PsThreadType.is_null() {
        null_mut()
    } else {
        unsafe { *PsThreadType }
    }
}

unsafe fn process_object_type() -> PVOID {
    if PsProcessType.is_null() {
        null_mut()
    } else {
        unsafe { *PsProcessType }
    }
}

struct KernelHandle(HANDLE);

impl Drop for KernelHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ZwClose(self.0);
            }
        }
    }
}

struct PagedBuf {
    ptr: NonNull<u8>,
    len: usize,
}

impl PagedBuf {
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

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    fn into_raw(self) -> NonNull<u8> {
        let ptr = self.ptr;
        core::mem::forget(self);
        ptr
    }
}

impl Drop for PagedBuf {
    fn drop(&mut self) {
        unsafe {
            crate::pool::free_pool(self.ptr);
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SystemHandleTableEntryInfoEx {
    pub(crate) object: usize,
    pub(crate) unique_process_id: usize,
    pub(crate) handle_value: usize,
    pub(crate) granted_access: u32,
    pub(crate) creator_back_trace_index: u16,
    pub(crate) object_type_index: u16,
    pub(crate) handle_attributes: u32,
    pub(crate) reserved: u32,
}

pub(crate) const SYSTEM_HANDLE_ENTRY_SIZE: usize = size_of::<SystemHandleTableEntryInfoEx>();
pub(crate) const SYSTEM_HANDLE_HEADER_SIZE: usize = 2 * size_of::<usize>();
const _: () = assert!(size_of::<SystemHandleTableEntryInfoEx>() == 40);

#[repr(C)]
#[derive(Clone, Copy)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: u32,
    partition_id: u16,
    reserved0: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
    reserved1: u32,
}

impl Default for MemoryBasicInformation {
    fn default() -> Self {
        Self {
            base_address: null_mut(),
            allocation_base: null_mut(),
            allocation_protect: 0,
            partition_id: 0,
            reserved0: 0,
            region_size: 0,
            state: 0,
            protect: 0,
            kind: 0,
            reserved1: 0,
        }
    }
}

const _: () = assert!(core::mem::size_of::<MemoryBasicInformation>() == 48);

pub struct ProcessRef {
    pub process: PEPROCESS,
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

pub unsafe fn lookup_process(pid: u32) -> Result<ProcessRef, NTSTATUS> {
    let mut process: PEPROCESS = null_mut();
    let status = unsafe { PsLookupProcessByProcessId(pid as usize as HANDLE, &mut process) };
    if status < 0 {
        return Err(status);
    }
    Ok(ProcessRef { process })
}

unsafe fn process_read(process: PEPROCESS, address: u64, buffer: &mut [u8]) -> Result<usize, NTSTATUS> {
    let current = unsafe { wdk_sys::ntddk::IoGetCurrentProcess() };
    unsafe {
        exports::mm_copy_virtual_memory(
            process,
            address as PVOID,
            current,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    }
}

unsafe fn read_process_u64(process: PEPROCESS, address: u64) -> Option<u64> {
    let mut bytes = [0u8; 8];
    let copied = unsafe { process_read(process, address, &mut bytes).ok()? };
    (copied == 8).then(|| u64::from_le_bytes(bytes))
}

unsafe fn read_process_u32(process: PEPROCESS, address: u64) -> Option<u32> {
    let mut bytes = [0u8; 4];
    let copied = unsafe { process_read(process, address, &mut bytes).ok()? };
    (copied == 4).then(|| u32::from_le_bytes(bytes))
}

unsafe fn read_process_unicode(
    process: PEPROCESS,
    address: u64,
) -> Option<Vec<u16>> {
    let mut header = [0u8; 16];
    let copied = unsafe { process_read(process, address, &mut header).ok()? };
    if copied < 16 {
        return None;
    }
    let length = u16::from_le_bytes([header[0], header[1]]) as usize;
    let unit_count = length / 2;
    if unit_count == 0 || unit_count > 1024 {
        return None;
    }
    let buffer_address = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14], header[15],
    ]);
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).ok()?;
    bytes.resize(length, 0);
    let copied = unsafe { process_read(process, buffer_address, &mut bytes).ok()? };
    if copied < length {
        return None;
    }
    let mut units = Vec::new();
    units.try_reserve_exact(unit_count).ok()?;
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        units.push(u16::from_le_bytes(*pair));
    }
    Some(units)
}

unsafe fn read_process_unicode32(process: PEPROCESS, address: u64) -> Option<Vec<u16>> {
    let mut header = [0u8; 8];
    let copied = unsafe { process_read(process, address, &mut header).ok()? };
    if copied < 8 {
        return None;
    }
    let length = u16::from_le_bytes([header[0], header[1]]) as usize;
    let unit_count = length / 2;
    if unit_count == 0 || unit_count > 1024 {
        return None;
    }
    let buffer_address = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as u64;
    if buffer_address == 0 {
        return None;
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).ok()?;
    bytes.resize(length, 0);
    let copied = unsafe { process_read(process, buffer_address, &mut bytes).ok()? };
    if copied < length {
        return None;
    }
    let mut units = Vec::new();
    units.try_reserve_exact(unit_count).ok()?;
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        units.push(u16::from_le_bytes(*pair));
    }
    Some(units)
}

fn copy_path_from_unicode(unicode: &UNICODE_STRING, destination: &mut [u16]) {
    if unicode.Buffer.is_null() {
        return;
    }
    let count = (unicode.Length as usize / 2).min(destination.len());
    let source = unsafe { core::slice::from_raw_parts(unicode.Buffer, count) };
    destination[..count].copy_from_slice(source);
}

pub unsafe fn query_summary(pid: u32) -> Result<ProcessSummaryResponse, NTSTATUS> {
    let reference = unsafe { lookup_process(pid)? };
    let process = reference.process;
    let mut response = ProcessSummaryResponse {
        pid: unsafe { PsGetProcessId(process) as usize as u32 },
        ppid: unsafe { exports::ps_get_process_inherited_from_unique_process_id(process)? },
        create_time: unsafe { PsGetProcessCreateTimeQuadPart(process) } as u64,
        start_key: unsafe { PsGetProcessStartKey(process) },
        image_base: unsafe { exports::ps_get_process_section_base_address(process)? as usize as u64 },
        session_id: unsafe { exports::ps_get_process_session_id(process)? },
        image_bits: if unsafe { exports::ps_get_process_wow64_process(process)? }.is_null() {
            64
        } else {
            32
        },
        name: [0u16; MAX_PROCESS_NAME_UNITS],
        path: [0u16; MAX_PROCESS_PATH_UNITS],
        ..Default::default()
    };
    let protection = unsafe { exports::ps_get_process_protection(process)? };
    response.protection_raw = protection as u32;
    response.protection_type = (protection & 0x7) as u32;
    response.protection_audit = ((protection >> 3) & 1) as u32;
    response.protection_signer = ((protection >> 4) & 0xF) as u32;

    let image_name = unsafe { exports::ps_get_process_image_file_name(process)? };
    if !image_name.is_null() {
        let mut length = 0usize;
        while length < 15 {
            let byte = unsafe { *image_name.add(length) };
            if byte == 0 {
                break;
            }
            response.name[length] = byte as u16;
            length += 1;
        }
    }

    let mut unicode_ptr: *mut UNICODE_STRING = null_mut();
    let status = unsafe { SeLocateProcessImageName(process, &mut unicode_ptr) };
    if status >= 0 && !unicode_ptr.is_null() {
        unsafe {
            copy_path_from_unicode(&*unicode_ptr, &mut response.path);
            ExFreePool(unicode_ptr.cast());
        }
    }
    if response.name[0] == 0 && response.path[0] != 0 {
        let mut end = response.path.len();
        while end > 0 && response.path[end - 1] == 0 {
            end -= 1;
        }
        if let Some(slash) = response.path[..end].iter().rposition(|unit| *unit == b'\\' as u16) {
            let start = slash + 1;
            let count = (end - start).min(response.name.len());
            response.name[..count].copy_from_slice(&response.path[start..start + count]);
        }
    }
    Ok(response)
}

fn copy_sid(sid: PVOID, destination: &mut [u8; SID_MAX_SIZE]) -> u32 {
    if sid.is_null() {
        return 0;
    }
    let Some(header) = (unsafe { read_kernel_value::<[u8; 8]>(sid.cast()) }) else {
        return 0;
    };
    if header[0] != 1 {
        return 0;
    }
    let sub_authority_count = header[1] as usize;
    let Some(length) = sub_authority_count
        .checked_mul(4)
        .and_then(|bytes| 8usize.checked_add(bytes))
    else {
        return 0;
    };
    if length > SID_MAX_SIZE {
        return 0;
    }
    destination[..8].copy_from_slice(&header);
    if length > 8 {
        let status = unsafe {
            OsvKernelReadCopy(
                destination[8..length].as_mut_ptr().cast(),
                (sid as *const u8).add(8).cast(),
                (length - 8) as u32,
            )
        };
        if status < 0 {
            return 0;
        }
    }
    length as u32
}

fn copy_integrity_sid(rid: u32, destination: &mut [u8; SID_MAX_SIZE]) -> u32 {
    destination[0] = 1;
    destination[1] = 1;
    destination[2..8].copy_from_slice(&[0, 0, 0, 0, 0, 16]);
    destination[8..12].copy_from_slice(&rid.to_le_bytes());
    12
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ClaimSecurityAttributesInformation {
    version: u16,
    reserved: u16,
    attribute_count: u32,
    attribute_v1: *const ClaimSecurityAttributeV1,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ClaimSecurityAttributeV1 {
    name: *const u16,
    value_type: u16,
    reserved: u16,
    flags: u32,
    value_count: u32,
    values: *const c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ClaimSecurityAttributeFqbnValue {
    version: u64,
    name: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ClaimSecurityAttributeOctetStringValue {
    value: *const c_void,
    value_length: u32,
}

struct SerializedClaim {
    entry: ProcessClaimEntry,
    payload: Vec<u8>,
}

unsafe fn read_kernel_value<T: Copy>(pointer: *const T) -> Option<T> {
    if pointer.is_null() {
        return None;
    }
    let mut value = core::mem::MaybeUninit::<T>::uninit();
    let status = unsafe {
        OsvKernelReadCopy(
            value.as_mut_ptr().cast(),
            pointer.cast(),
            size_of::<T>() as u32,
        )
    };
    if status >= 0 {
        Some(unsafe { value.assume_init() })
    } else {
        None
    }
}

fn extend_checked(out: &mut Vec<u8>, bytes: &[u8], truncated: &mut bool) -> bool {
    if out.try_reserve(bytes.len()).is_err() {
        *truncated = true;
        return false;
    }
    out.extend_from_slice(bytes);
    true
}

fn push_utf16_checked(out: &mut Vec<u8>, units: &[u16], truncated: &mut bool) -> bool {
    let Some(byte_len) = units.len().checked_mul(2) else {
        *truncated = true;
        return false;
    };
    if out.try_reserve(byte_len).is_err() {
        *truncated = true;
        return false;
    }
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    true
}

unsafe fn copy_claim_utf16(
    pointer: *const u16,
    max_units: usize,
    truncated: &mut bool,
) -> Vec<u16> {
    let mut units = Vec::new();
    if pointer.is_null() {
        return units;
    }
    if units.try_reserve_exact(max_units).is_err() {
        *truncated = true;
        return units;
    }
    let mut chunk = [0u8; 64];
    let mut index = 0usize;
    while index < max_units {
        let chunk_units = (max_units - index).min(32);
        let byte_len = chunk_units * 2;
        let status = unsafe {
            OsvKernelReadCopy(
                chunk.as_mut_ptr().cast(),
                pointer.add(index).cast(),
                byte_len as u32,
            )
        };
        if status < 0 {
            *truncated = true;
            break;
        }
        let mut terminated = false;
        for offset in 0..chunk_units {
            let unit = u16::from_le_bytes([chunk[offset * 2], chunk[offset * 2 + 1]]);
            if unit == 0 {
                terminated = true;
                break;
            }
            units.push(unit);
        }
        if terminated {
            break;
        }
        index += chunk_units;
        if index >= max_units {
            *truncated = true;
            break;
        }
    }
    units
}

unsafe fn read_claim_bytes(pointer: *const c_void, buffer: &mut [u8]) -> bool {
    if buffer.is_empty() {
        return true;
    }
    if pointer.is_null() {
        return false;
    }
    let status = unsafe {
        OsvKernelReadCopy(buffer.as_mut_ptr().cast(), pointer, buffer.len() as u32)
    };
    status >= 0
}

unsafe fn append_claim_value(
    value_type: u32,
    values: *const c_void,
    index: usize,
    out: &mut Vec<u8>,
    truncated: &mut bool,
) -> bool {
    if values.is_null() {
        return false;
    }
    match value_type {
        1 => {
            let pointer = unsafe { (values as *const i64).add(index) };
            let Some(value) = (unsafe { read_kernel_value(pointer) }) else {
                return false;
            };
            extend_checked(out, &value.to_le_bytes(), truncated)
        }
        2 | 6 => {
            let pointer = unsafe { (values as *const u64).add(index) };
            let Some(value) = (unsafe { read_kernel_value(pointer) }) else {
                return false;
            };
            extend_checked(out, &value.to_le_bytes(), truncated)
        }
        3 => {
            let pointer = unsafe { (values as *const *const u16).add(index) };
            let Some(string_pointer) = (unsafe { read_kernel_value(pointer) }) else {
                return false;
            };
            let units = unsafe {
                copy_claim_utf16(
                    string_pointer,
                    MAX_TOKEN_CLAIM_STRING_UNITS,
                    truncated,
                )
            };
            let byte_len = (units.len() * 2) as u32;
            extend_checked(out, &byte_len.to_le_bytes(), truncated)
                && push_utf16_checked(out, &units, truncated)
        }
        4 => {
            let pointer = unsafe {
                (values as *const ClaimSecurityAttributeFqbnValue).add(index)
            };
            let Some(fqbn) = (unsafe { read_kernel_value(pointer) }) else {
                return false;
            };
            let units = unsafe {
                copy_claim_utf16(
                    fqbn.name,
                    MAX_TOKEN_CLAIM_STRING_UNITS,
                    truncated,
                )
            };
            let byte_len = (units.len() * 2) as u32;
            extend_checked(out, &fqbn.version.to_le_bytes(), truncated)
                && extend_checked(out, &byte_len.to_le_bytes(), truncated)
                && push_utf16_checked(out, &units, truncated)
        }
        5 | 16 => {
            let pointer = unsafe {
                (values as *const ClaimSecurityAttributeOctetStringValue).add(index)
            };
            let Some(octet) = (unsafe { read_kernel_value(pointer) }) else {
                return false;
            };
            let declared = octet.value_length as usize;
            let length = declared.min(MAX_TOKEN_CLAIM_VALUE_BYTES);
            if declared > length {
                *truncated = true;
            }
            let mut bytes = Vec::new();
            if bytes.try_reserve_exact(length).is_err() {
                *truncated = true;
                return false;
            }
            bytes.resize(length, 0);
            if length > 0 && !unsafe { read_claim_bytes(octet.value, &mut bytes) } {
                return false;
            }
            extend_checked(out, &(length as u32).to_le_bytes(), truncated)
                && extend_checked(out, &bytes, truncated)
        }
        _ => false,
    }
}

unsafe fn serialize_claim_attribute(
    attribute: &ClaimSecurityAttributeV1,
    scope: u32,
    truncated: &mut bool,
) -> Option<SerializedClaim> {
    let name_units = unsafe {
        copy_claim_utf16(
            attribute.name,
            MAX_TOKEN_CLAIM_NAME_UNITS,
            truncated,
        )
    };
    let mut payload = Vec::new();
    if payload
        .try_reserve_exact(MAX_TOKEN_CLAIM_NAME_UNITS * 2)
        .is_err()
    {
        *truncated = true;
        return None;
    }
    if !push_utf16_checked(&mut payload, &name_units, truncated) {
        return None;
    }
    let mut values = Vec::new();
    if values.try_reserve_exact(128).is_err() {
        *truncated = true;
        return None;
    }
    let value_type = attribute.value_type as u32;
    let declared_values = attribute.value_count as usize;
    let limit = declared_values.min(MAX_TOKEN_CLAIM_VALUES as usize);
    if declared_values > limit {
        *truncated = true;
    }
    let known_type = matches!(value_type, 1 | 2 | 3 | 4 | 5 | 6 | 16);
    let mut value_count = 0usize;
    if known_type {
        for index in 0..limit {
            if !unsafe {
                append_claim_value(
                    value_type,
                    attribute.values,
                    index,
                    &mut values,
                    truncated,
                )
            } {
                *truncated = true;
                break;
            }
            value_count += 1;
        }
    } else if declared_values > 0 {
        *truncated = true;
    }
    if !extend_checked(&mut payload, &values, truncated) {
        return None;
    }
    Some(SerializedClaim {
        entry: ProcessClaimEntry {
            scope,
            value_type,
            flags: attribute.flags,
            value_count: value_count as u32,
            name_len: name_units.len() as u32,
            values_bytes_len: values.len() as u32,
        },
        payload,
    })
}

fn collect_token_claims(
    token: PVOID,
    class: wdk_sys::_TOKEN_INFORMATION_CLASS::Type,
    scope: u32,
    claims: &mut Vec<SerializedClaim>,
    budget: &mut usize,
    truncated: &mut bool,
) {
    let mut info: PVOID = null_mut();
    let status = unsafe { SeQueryInformationToken(token, class, &mut info) };
    if status < 0 || info.is_null() {
        return;
    }
    let Some(info_value) = (unsafe {
        read_kernel_value(info.cast::<ClaimSecurityAttributesInformation>())
    }) else {
        *truncated = true;
        unsafe {
            ExFreePool(info);
        }
        return;
    };
    let remaining = (MAX_TOKEN_CLAIMS as usize).saturating_sub(claims.len());
    let declared = info_value.attribute_count as usize;
    let limit = declared.min(remaining);
    if declared > limit {
        *truncated = true;
    }
    if limit > 0 && !info_value.attribute_v1.is_null() {
        for index in 0..limit {
            let attribute_pointer = unsafe { info_value.attribute_v1.add(index) };
            let Some(attribute) = (unsafe { read_kernel_value(attribute_pointer) }) else {
                *truncated = true;
                break;
            };
            let Some(claim) = (unsafe {
                serialize_claim_attribute(&attribute, scope, truncated)
            }) else {
                *truncated = true;
                continue;
            };
            let size = ProcessClaimEntry::SIZE + claim.payload.len();
            if size > *budget {
                *truncated = true;
                break;
            }
            *budget -= size;
            if claims.try_reserve(1).is_err() {
                *truncated = true;
                break;
            }
            claims.push(claim);
        }
    } else if limit > 0 {
        *truncated = true;
    }
    unsafe {
        ExFreePool(info);
    }
}

fn query_token_sid(
    token: PVOID,
    class: wdk_sys::_TOKEN_INFORMATION_CLASS::Type,
    destination: &mut [u8; SID_MAX_SIZE],
) -> u32 {
    let mut info: PVOID = null_mut();
    let status = unsafe { SeQueryInformationToken(token, class, &mut info) };
    if status < 0 || info.is_null() {
        return 0;
    }
    let sid = unsafe { read_kernel_value::<PVOID>(info.cast()) }.unwrap_or(null_mut());
    let length = copy_sid(sid, destination);
    unsafe {
        ExFreePool(info);
    }
    length
}

fn query_token_integrity_rid(token: PVOID) -> Option<u32> {
    // Unlike TokenUser/TokenGroups/etc., SeQueryInformationToken(TokenIntegrityLevel)
    // writes the integrity RID value directly into the output parameter; it does not
    // allocate a pool buffer and must never be passed to ExFreePool.
    let mut info: PVOID = null_mut();
    let status = unsafe { SeQueryInformationToken(token, TokenIntegrityLevel, &mut info) };
    if status < 0 {
        return None;
    }
    Some((info as usize) as u32)
}

fn query_token_u32_allocated(
    token: PVOID,
    class: wdk_sys::_TOKEN_INFORMATION_CLASS::Type,
) -> Option<u32> {
    let mut info: PVOID = null_mut();
    let status = unsafe { SeQueryInformationToken(token, class, &mut info) };
    if status < 0 || info.is_null() {
        return None;
    }
    let value = unsafe { read_kernel_value::<u32>(info.cast()) };
    unsafe {
        ExFreePool(info);
    }
    value
}

fn collect_token_groups(
    token: PVOID,
    class: wdk_sys::_TOKEN_INFORMATION_CLASS::Type,
    max_count: u32,
    out: &mut Vec<ProcessSidEntry>,
) {
    let mut info: PVOID = null_mut();
    let status = unsafe { SeQueryInformationToken(token, class, &mut info) };
    if status < 0 || info.is_null() {
        return;
    }
    let count = unsafe { read_kernel_value::<u32>(info.cast()) }.unwrap_or(0) as usize;
    let limit = count.min(max_count as usize);
    if out.try_reserve_exact(limit).is_ok() {
        for index in 0..limit {
            let entry = unsafe { info.cast::<u8>().add(8 + index * 16) };
            let sid = unsafe { read_kernel_value::<PVOID>(entry.cast()) }.unwrap_or(null_mut());
            let attributes =
                unsafe { read_kernel_value::<u32>(entry.add(8).cast()) }.unwrap_or(0);
            let mut sid_bytes = [0u8; SID_MAX_SIZE];
            let sid_len = copy_sid(sid, &mut sid_bytes);
            out.push(ProcessSidEntry {
                attributes,
                sid_len,
                sid: sid_bytes,
            });
        }
    }
    unsafe {
        ExFreePool(info);
    }
}

pub unsafe fn query_token(pid: u32, summary_only: bool) -> Result<Vec<u8>, NTSTATUS> {
    let reference = unsafe { lookup_process(pid)? };
    let token = unsafe { PsReferencePrimaryToken(reference.process) };
    if token.is_null() {
        return Err(STATUS_NOT_FOUND);
    }
    let mut header = ProcessTokenHeader {
        session_id: unsafe { exports::ps_get_process_session_id(reference.process)? },
        ..Default::default()
    };
    let mut user_sid = [0u8; SID_MAX_SIZE];
    let mut integrity_sid = [0u8; SID_MAX_SIZE];
    let mut app_container_sid = [0u8; SID_MAX_SIZE];
    let mut linked_user_sid = [0u8; SID_MAX_SIZE];
    let mut linked_integrity_sid = [0u8; SID_MAX_SIZE];
    let mut groups: Vec<ProcessSidEntry> = Vec::new();
    let mut capabilities: Vec<ProcessSidEntry> = Vec::new();
    let mut privileges: Vec<ProcessPrivilegeEntry> = Vec::new();
    let mut claims: Vec<SerializedClaim> = Vec::new();
    let mut claims_truncated = false;

    header.user_sid_len = query_token_sid(token, TokenUser, &mut user_sid);
    if let Some(rid) = query_token_integrity_rid(token) {
        header.integrity_sid_len = copy_integrity_sid(rid, &mut integrity_sid);
    }
    if !summary_only {
        header.app_container_sid_len =
            query_token_sid(token, TokenAppContainerSid, &mut app_container_sid);
        if header.app_container_sid_len > 0 {
            header.flags |= token_flags::APP_CONTAINER;
        }
        header.elevation_type =
            query_token_u32_allocated(token, TokenElevationType).unwrap_or(0);
        if query_token_u32_allocated(token, TokenElevation).unwrap_or(0) != 0 {
            header.flags |= token_flags::ELEVATED;
        }
        if matches!(header.elevation_type, 2 | 3) {
            if let Some(linked) = unsafe {
                exports::se_get_linked_token(header.elevation_type, token.cast())
            } {
                header.flags |= token_flags::LINKED_TOKEN;
                header.linked_user_sid_len =
                    query_token_sid(linked, TokenUser, &mut linked_user_sid);
                if let Some(rid) = query_token_integrity_rid(linked) {
                    header.linked_integrity_sid_len =
                        copy_integrity_sid(rid, &mut linked_integrity_sid);
                }
                header.linked_elevation_type =
                    query_token_u32_allocated(linked, TokenElevationType).unwrap_or(0);
                if query_token_u32_allocated(linked, TokenElevation).unwrap_or(0) != 0 {
                    header.flags |= token_flags::LINKED_TOKEN_ELEVATED;
                }
                unsafe {
                    PsDereferencePrimaryToken(linked);
                }
            }
        }

        collect_token_groups(token, TokenGroups, MAX_TOKEN_GROUPS, &mut groups);
        collect_token_groups(
            token,
            TokenCapabilities,
            MAX_TOKEN_CAPABILITIES,
            &mut capabilities,
        );

        let mut info: PVOID = null_mut();
        let status = unsafe { SeQueryInformationToken(token, TokenPrivileges, &mut info) };
        if status >= 0 && !info.is_null() {
            let count = unsafe { read_kernel_value::<u32>(info.cast()) }.unwrap_or(0) as usize;
            let limit = count.min(MAX_TOKEN_PRIVILEGES as usize);
            if privileges.try_reserve_exact(limit).is_ok() {
                for index in 0..limit {
                    let entry = unsafe { info.cast::<u8>().add(4 + index * 12) };
                    let luid_low =
                        unsafe { read_kernel_value::<u32>(entry.cast()) }.unwrap_or(0);
                    let luid_high =
                        unsafe { read_kernel_value::<u32>(entry.add(4).cast()) }.unwrap_or(0);
                    let attributes =
                        unsafe { read_kernel_value::<u32>(entry.add(8).cast()) }.unwrap_or(0);
                    privileges.push(ProcessPrivilegeEntry {
                        luid_low,
                        luid_high,
                        attributes,
                        reserved: 0,
                    });
                }
            }
            unsafe {
                ExFreePool(info);
            }
        }

        if claims.try_reserve_exact(MAX_TOKEN_CLAIMS as usize).is_err() {
            claims_truncated = true;
        } else {
            let mut claim_budget = MAX_TOKEN_CLAIM_PAYLOAD_BYTES;
            collect_token_claims(
                token,
                TokenUserClaimAttributes,
                token_claim_scope::USER,
                &mut claims,
                &mut claim_budget,
                &mut claims_truncated,
            );
            collect_token_claims(
                token,
                TokenDeviceClaimAttributes,
                token_claim_scope::DEVICE,
                &mut claims,
                &mut claim_budget,
                &mut claims_truncated,
            );
        }
        if claims_truncated {
            header.flags |= token_flags::CLAIMS_TRUNCATED;
        }
    }

    unsafe {
        PsDereferencePrimaryToken(token);
    }

    header.group_count = groups.len() as u32;
    header.privilege_count = privileges.len() as u32;
    header.capability_count = capabilities.len() as u32;
    header.claim_count = claims.len() as u32;
    let claim_payload_size: usize = claims
        .iter()
        .map(|claim| ProcessClaimEntry::SIZE + claim.payload.len())
        .sum();
    let size = ProcessTokenHeader::SIZE
        + header.user_sid_len as usize
        + header.integrity_sid_len as usize
        + header.app_container_sid_len as usize
        + header.linked_user_sid_len as usize
        + header.linked_integrity_sid_len as usize
        + groups.len() * ProcessSidEntry::SIZE
        + privileges.len() * ProcessPrivilegeEntry::SIZE
        + capabilities.len() * ProcessSidEntry::SIZE
        + claim_payload_size;
    let mut out = PayloadBuf::new(size)?;
    out.push_struct(&header)?;
    out.push_bytes(&user_sid[..header.user_sid_len as usize])?;
    out.push_bytes(&integrity_sid[..header.integrity_sid_len as usize])?;
    out.push_bytes(&app_container_sid[..header.app_container_sid_len as usize])?;
    out.push_bytes(&linked_user_sid[..header.linked_user_sid_len as usize])?;
    out.push_bytes(&linked_integrity_sid[..header.linked_integrity_sid_len as usize])?;
    for group in &groups {
        out.push_struct(group)?;
    }
    for privilege in &privileges {
        out.push_struct(privilege)?;
    }
    for capability in &capabilities {
        out.push_struct(capability)?;
    }
    for claim in &claims {
        out.push_struct(&claim.entry)?;
        out.push_bytes(&claim.payload)?;
    }
    out.finish()
}

pub fn handle_summary(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = ProcessSummaryRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ProcessSummaryRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let response = unsafe { query_summary(request.pid)? };
    let mut out = PayloadBuf::new(ProcessSummaryResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}

pub fn handle_token(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    use opensysview_proto::token_request_flags;
    let Some(request) = ProcessTokenRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ProcessTokenRequest::SIZE
        || request.flags & !token_request_flags::SUMMARY_ONLY != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let summary_only = request.flags & token_request_flags::SUMMARY_ONLY != 0;
    unsafe { query_token(request.pid, summary_only) }
}

fn push_module_entry(
    entries: &mut Vec<ProcessModuleEntry>,
    entry: ProcessModuleEntry,
) -> Result<(), NTSTATUS> {
    if entries.len() == entries.capacity() {
        entries
            .try_reserve(entries.capacity().max(16))
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    }
    entries.push(entry);
    Ok(())
}

unsafe fn collect_modules64(process: PEPROCESS) -> Result<Vec<ProcessModuleEntry>, NTSTATUS> {
    let peb = unsafe { exports::ps_get_process_peb(process)? } as u64;
    if peb == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let ldr = unsafe { read_process_u64(process, peb + PEB_LDR_OFFSET) }.unwrap_or(0);
    if ldr == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let head = ldr + LDR_IN_LOAD_ORDER_HEAD_OFFSET;
    let mut link = unsafe { read_process_u64(process, head) }.unwrap_or(0);
    let mut entries: Vec<ProcessModuleEntry> = Vec::new();
    for _ in 0..4096 {
        if link == 0 || link == head {
            break;
        }
        let mut entry = ProcessModuleEntry {
            base: unsafe { read_process_u64(process, link + LDR_ENTRY_DLL_BASE) }.unwrap_or(0),
            size: unsafe { read_process_u32(process, link + LDR_ENTRY_SIZE_OF_IMAGE) }
                .unwrap_or(0) as u64,
            load_time: unsafe { read_process_u64(process, link + LDR_ENTRY_LOAD_TIME) }
                .unwrap_or(0),
            bits: 64,
            ..Default::default()
        };
        if let Some(name) = unsafe { read_process_unicode(process, link + LDR_ENTRY_BASE_NAME) } {
            let count = name.len().min(entry.name.len());
            entry.name[..count].copy_from_slice(&name[..count]);
            entry.name_len = count as u32;
        }
        if let Some(path) = unsafe { read_process_unicode(process, link + LDR_ENTRY_FULL_NAME) } {
            let count = path.len().min(entry.path.len());
            entry.path[..count].copy_from_slice(&path[..count]);
            entry.path_len = count as u32;
        }
        push_module_entry(&mut entries, entry)?;
        let next = unsafe { read_process_u64(process, link) }.unwrap_or(0);
        if next == link {
            break;
        }
        link = next;
    }
    Ok(entries)
}

unsafe fn collect_modules32(process: PEPROCESS) -> Result<Vec<ProcessModuleEntry>, NTSTATUS> {
    let peb32 = unsafe { exports::ps_get_process_wow64_process(process)? } as u64;
    if peb32 == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let ldr = unsafe { read_process_u32(process, peb32 + WOW64_PEB_LDR_OFFSET as u64) }
        .unwrap_or(0) as u64;
    if ldr == 0 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let head = ldr + WOW64_LDR_IN_LOAD_ORDER_HEAD_OFFSET as u64;
    let mut link = unsafe { read_process_u32(process, head) }.unwrap_or(0) as u64;
    let mut entries: Vec<ProcessModuleEntry> = Vec::new();
    for _ in 0..4096 {
        if link == 0 || link == head {
            break;
        }
        let mut entry = ProcessModuleEntry {
            base: unsafe { read_process_u32(process, link + WOW64_LDR_ENTRY_DLL_BASE as u64) }
                .unwrap_or(0) as u64,
            size: unsafe {
                read_process_u32(process, link + WOW64_LDR_ENTRY_SIZE_OF_IMAGE as u64)
            }
            .unwrap_or(0) as u64,
            load_time: 0,
            bits: 32,
            ..Default::default()
        };
        if let Some(name) = unsafe {
            read_process_unicode32(process, link + WOW64_LDR_ENTRY_BASE_NAME as u64)
        } {
            let count = name.len().min(entry.name.len());
            entry.name[..count].copy_from_slice(&name[..count]);
            entry.name_len = count as u32;
        }
        if let Some(path) = unsafe {
            read_process_unicode32(process, link + WOW64_LDR_ENTRY_FULL_NAME as u64)
        } {
            let count = path.len().min(entry.path.len());
            entry.path[..count].copy_from_slice(&path[..count]);
            entry.path_len = count as u32;
        }
        push_module_entry(&mut entries, entry)?;
        let next = unsafe { read_process_u32(process, link) }.unwrap_or(0) as u64;
        if next == link {
            break;
        }
        link = next;
    }
    Ok(entries)
}

pub fn handle_modules(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = ProcessModulesRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ProcessModulesRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = request.limit.clamp(1, MAX_MODULES_PER_PAGE) as usize;
    let cursor = request.cursor as usize;
    let reference = unsafe { lookup_process(request.pid)? };
    let process = reference.process;
    let start_key = unsafe { PsGetProcessStartKey(process) } as u64;
    let is_wow64 = !unsafe { exports::ps_get_process_wow64_process(process)? }.is_null();
    MODULE_CACHE.with_snapshot(
        (request.pid, start_key),
        request.cursor == 0,
        || unsafe {
            if is_wow64 {
                collect_modules32(process)
            } else {
                collect_modules64(process)
            }
        },
        |entries| {
            let total = entries.len();
            let begin = cursor.min(total);
            let end = begin.saturating_add(limit).min(total);
            let page_entries = &entries[begin..end];
            let next_cursor = if end < total { end as u32 } else { 0 };
            let header = ProcessModulesHeader {
                total: total as u32,
                next_cursor,
                count: page_entries.len() as u32,
                reserved: 0,
            };
            let mut out = PayloadBuf::new(
                ProcessModulesHeader::SIZE + page_entries.len() * ProcessModuleEntry::SIZE,
            )?;
            out.push_struct(&header)?;
            for entry in page_entries {
                out.push_struct(entry)?;
            }
            out.finish()
        },
    )
}

struct MemoryMapPage {
    entries: Vec<ProcessMemoryMapEntry>,
    next_address: u64,
}

unsafe fn collect_memory_map(
    process: PEPROCESS,
    start_address: u64,
    limit: usize,
) -> Result<MemoryMapPage, NTSTATUS> {
    let object_type = unsafe { process_object_type() };
    if object_type.is_null() {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let mut handle: HANDLE = null_mut();
    let status = unsafe {
        ObOpenObjectByPointer(
            process.cast(),
            OBJ_KERNEL_HANDLE,
            null_mut(),
            PROCESS_QUERY_INFORMATION,
            object_type,
            0,
            &mut handle,
        )
    };
    if status < 0 || handle.is_null() {
        return Err(if status < 0 { status } else { STATUS_NOT_FOUND });
    }
    let _handle = KernelHandle(handle);
    let mut address = start_address;
    if address >= USER_ADDRESS_LIMIT {
        return Ok(MemoryMapPage {
            entries: Vec::new(),
            next_address: 0,
        });
    }
    let mut entries: Vec<ProcessMemoryMapEntry> = Vec::new();
    entries
        .try_reserve_exact(limit)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut next_address = 0u64;
    for _ in 0..262_144usize {
        if address >= USER_ADDRESS_LIMIT {
            break;
        }
        if entries.len() >= limit {
            next_address = address;
            break;
        }
        let mut mbi = MemoryBasicInformation::default();
        let mut returned = 0usize;
        let status = unsafe {
            ZwQueryVirtualMemory(
                _handle.0,
                address as PVOID,
                MEMORY_BASIC_INFORMATION_CLASS,
                (&mut mbi as *mut MemoryBasicInformation).cast(),
                core::mem::size_of::<MemoryBasicInformation>(),
                &mut returned,
            )
        };
        if status < 0 {
            if entries.is_empty() {
                return Err(status);
            }
            break;
        }
        if returned < core::mem::size_of::<MemoryBasicInformation>() {
            break;
        }
        let base = mbi.base_address as usize as u64;
        let size = mbi.region_size as u64;
        if size == 0 {
            break;
        }
        let Some(end) = base.checked_add(size) else {
            break;
        };
        if end <= address {
            break;
        }
        entries.push(ProcessMemoryMapEntry {
            base_address: base,
            allocation_base: mbi.allocation_base as usize as u64,
            region_size: size,
            allocation_protect: mbi.allocation_protect,
            state: mbi.state,
            protect: mbi.protect,
            kind: mbi.kind,
        });
        address = end;
    }
    Ok(MemoryMapPage {
        entries,
        next_address,
    })
}

pub fn handle_memory_map(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = ProcessMemoryMapRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ProcessMemoryMapRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = request.limit.clamp(1, MAX_PROCESS_MEMORY_MAP_PAGE) as usize;
    let reference = unsafe { lookup_process(request.pid)? };
    let page = unsafe { collect_memory_map(reference.process, request.start_address, limit)? };
    let header = ProcessMemoryMapHeader {
        next_address: page.next_address,
        count: page.entries.len() as u32,
        flags: 0,
        reserved: 0,
    };
    let mut out = PayloadBuf::new(
        ProcessMemoryMapHeader::SIZE + page.entries.len() * ProcessMemoryMapEntry::SIZE,
    )?;
    out.push_struct(&header)?;
    for entry in &page.entries {
        out.push_struct(entry)?;
    }
    out.finish()
}

pub(crate) struct SystemHandleSnapshot {
    buffer: PagedBuf,
    length: usize,
    count: usize,
}

impl SystemHandleSnapshot {
    pub(crate) fn count(&self) -> usize {
        self.count
    }

    pub(crate) fn entries_mut(&mut self) -> &mut [u8] {
        let start = SYSTEM_HANDLE_HEADER_SIZE;
        let end = start + self.count * SYSTEM_HANDLE_ENTRY_SIZE;
        &mut self.buffer.as_mut_slice()[start..end]
    }

    pub(crate) fn into_raw_parts(self) -> (NonNull<u8>, usize, usize) {
        let Self {
            buffer,
            length,
            count,
        } = self;
        (buffer.into_raw(), length, count)
    }
}

pub(crate) fn query_system_handle_snapshot() -> Result<SystemHandleSnapshot, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut required = 0u32;
    let status = unsafe {
        ZwQuerySystemInformation(
            SYSTEM_EXTENDED_HANDLE_INFORMATION,
            null_mut(),
            0,
            &mut required,
        )
    };
    if status < 0 && status != STATUS_INFO_LENGTH_MISMATCH {
        return Err(status);
    }
    let mut capacity = if required == 0 {
        64 * 1024
    } else {
        (required as usize).saturating_add(SYSTEM_HANDLE_QUERY_MARGIN)
    };
    let mut snapshot: Option<(PagedBuf, usize)> = None;
    let mut last_status = status;
    for _ in 0..SYSTEM_HANDLE_QUERY_ATTEMPTS {
        if capacity == 0 || capacity > MAX_SYSTEM_HANDLE_QUERY_BYTES {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let mut buffer = PagedBuf::new(capacity)?;
        let mut returned = 0u32;
        let call_status = unsafe {
            ZwQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                capacity as u32,
                &mut returned,
            )
        };
        if call_status >= 0 {
            let returned_len = (returned as usize).min(capacity);
            if returned_len < SYSTEM_HANDLE_HEADER_SIZE {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            snapshot = Some((buffer, returned_len));
            break;
        }
        last_status = call_status;
        if call_status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(call_status);
        }
        let needed = (returned as usize).max(capacity);
        capacity = needed.saturating_add(SYSTEM_HANDLE_QUERY_MARGIN);
    }
    let Some((buffer, length)) = snapshot else {
        return Err(last_status);
    };
    let bytes = &buffer.as_slice()[..length];
    let handle_count = unsafe { read_unaligned(bytes.as_ptr().cast::<usize>()) };
    let max_entries = (length - SYSTEM_HANDLE_HEADER_SIZE) / SYSTEM_HANDLE_ENTRY_SIZE;
    if handle_count > max_entries {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    let exact_length = SYSTEM_HANDLE_HEADER_SIZE + handle_count * SYSTEM_HANDLE_ENTRY_SIZE;
    Ok(SystemHandleSnapshot {
        buffer,
        length: exact_length,
        count: handle_count,
    })
}

pub(crate) fn read_system_handle_entry(
    entries: &[u8],
    index: usize,
) -> Option<SystemHandleTableEntryInfoEx> {
    let offset = index.checked_mul(SYSTEM_HANDLE_ENTRY_SIZE)?;
    let end = offset.checked_add(SYSTEM_HANDLE_ENTRY_SIZE)?;
    if end > entries.len() {
        return None;
    }
    Some(unsafe {
        read_unaligned(
            entries
                .as_ptr()
                .add(offset)
                .cast::<SystemHandleTableEntryInfoEx>(),
        )
    })
}

pub(crate) fn write_system_handle_entry(
    entries: &mut [u8],
    index: usize,
    entry: SystemHandleTableEntryInfoEx,
) -> bool {
    let Some(offset) = index.checked_mul(SYSTEM_HANDLE_ENTRY_SIZE) else {
        return false;
    };
    let Some(end) = offset.checked_add(SYSTEM_HANDLE_ENTRY_SIZE) else {
        return false;
    };
    if end > entries.len() {
        return false;
    }
    unsafe {
        core::ptr::write_unaligned(
            entries
                .as_mut_ptr()
                .add(offset)
                .cast::<SystemHandleTableEntryInfoEx>(),
            entry,
        );
    }
    true
}

pub fn handle_process_handles(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = ProcessHandlesRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ProcessHandlesRequest::SIZE
        || request.flags != 0
        || request.pid == 0
        || request.pid == u32::MAX
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = request.limit.clamp(1, MAX_PROCESS_HANDLES_PAGE) as usize;
    let _reference = unsafe { lookup_process(request.pid)? };
    let (total, entries) =
        crate::system_handles::process_handle_entries(request.pid, request.cursor, limit)?;
    let count = entries.len() as u32;
    let next_cursor = if request.cursor.saturating_add(count) < total {
        request.cursor.saturating_add(count)
    } else {
        0
    };
    let header = ProcessHandlesHeader {
        total,
        next_cursor,
        count,
        flags: 0,
    };
    let mut out = PayloadBuf::new(ProcessHandlesHeader::SIZE + entries.len() * ProcessHandlesEntry::SIZE)?;
    out.push_struct(&header)?;
    for entry in &entries {
        out.push_struct(entry)?;
    }
    out.finish()
}

struct VadOffsets {
    vad_root: u64,
    avl_root: u64,
    node_left: u64,
    node_right: u64,
    vad_node: u64,
    start_vpn: u64,
    end_vpn: u64,
    start_vpn_high: u64,
    end_vpn_high: u64,
    flags: u64,
}

fn lookup_offset(slot_id: u32, expected_width: u32) -> Result<u64, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(opensysview_proto::offset_module::NTOSKRNL, slot_id)
        .map_err(|_| STATUS_NOT_SUPPORTED)?;
    if slot.width != expected_width {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(slot.value as u64)
}

fn lookup_size_slot(slot_id: u32) -> Result<u32, NTSTATUS> {
    let slot = crate::offsets::lookup_slot(opensysview_proto::offset_module::NTOSKRNL, slot_id)
        .map_err(|_| STATUS_NOT_SUPPORTED)?;
    if slot.width != 0 || slot.value == 0 || slot.value > 0x4000 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(slot.value)
}

fn load_vad_offsets() -> Result<VadOffsets, NTSTATUS> {
    let _eprocess_size =
        lookup_size_slot(crate::offset_manifest::EPROCESS_SIZE_SLOT)?;
    let _tree_size = lookup_size_slot(crate::offset_manifest::RTL_AVL_TREE_SIZE_SLOT)?;
    let _node_size =
        lookup_size_slot(crate::offset_manifest::RTL_BALANCED_NODE_SIZE_SLOT)?;
    let vad_short_size = lookup_size_slot(crate::offset_manifest::MMVAD_SHORT_SIZE_SLOT)?;
    let offsets = VadOffsets {
        vad_root: lookup_offset(crate::offset_manifest::EPROCESS_VAD_ROOT_SLOT, 8)?,
        avl_root: lookup_offset(crate::offset_manifest::RTL_AVL_TREE_ROOT_SLOT, 8)?,
        node_left: lookup_offset(crate::offset_manifest::RTL_BALANCED_NODE_LEFT_SLOT, 8)?,
        node_right: lookup_offset(crate::offset_manifest::RTL_BALANCED_NODE_RIGHT_SLOT, 8)?,
        vad_node: lookup_offset(crate::offset_manifest::MMVAD_SHORT_VAD_NODE_SLOT, 24)?,
        start_vpn: lookup_offset(crate::offset_manifest::MMVAD_SHORT_STARTING_VPN_SLOT, 4)?,
        end_vpn: lookup_offset(crate::offset_manifest::MMVAD_SHORT_ENDING_VPN_SLOT, 4)?,
        start_vpn_high: lookup_offset(
            crate::offset_manifest::MMVAD_SHORT_STARTING_VPN_HIGH_SLOT,
            1,
        )?,
        end_vpn_high: lookup_offset(
            crate::offset_manifest::MMVAD_SHORT_ENDING_VPN_HIGH_SLOT,
            1,
        )?,
        flags: lookup_offset(crate::offset_manifest::MMVAD_SHORT_FLAGS_SLOT, 4)?,
    };
    if offsets.vad_node + 24 > vad_short_size as u64
        || offsets.start_vpn + 4 > vad_short_size as u64
        || offsets.end_vpn + 4 > vad_short_size as u64
        || offsets.start_vpn_high >= vad_short_size as u64
        || offsets.end_vpn_high >= vad_short_size as u64
        || offsets.flags + 4 > vad_short_size as u64
    {
        return Err(STATUS_NOT_SUPPORTED);
    }
    Ok(offsets)
}

fn read_kernel_bytes(address: u64, buffer: &mut [u8]) -> Result<(), NTSTATUS> {
    crate::offset_context::read_kernel_bytes(address, buffer)
}

fn read_kernel_u64(address: u64) -> Result<u64, NTSTATUS> {
    let mut bytes = [0u8; 8];
    read_kernel_bytes(address, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_kernel_u32(address: u64) -> Result<u32, NTSTATUS> {
    let mut bytes = [0u8; 4];
    read_kernel_bytes(address, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_kernel_u8(address: u64) -> Result<u8, NTSTATUS> {
    let mut byte = [0u8; 1];
    read_kernel_bytes(address, &mut byte)?;
    Ok(byte[0])
}

fn translate_mm_protection(raw: u32) -> u32 {
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_WRITECOPY: u32 = 0x08;
    const PAGE_EXECUTE: u32 = 0x10;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
    const PAGE_GUARD: u32 = 0x100;
    const PAGE_NOCACHE: u32 = 0x200;
    let mut protect = match raw & 0x7 {
        0 => PAGE_NOACCESS,
        1 => PAGE_READONLY,
        2 => PAGE_EXECUTE,
        3 => PAGE_EXECUTE_READ,
        4 => PAGE_READWRITE,
        5 => PAGE_WRITECOPY,
        6 => PAGE_EXECUTE_READWRITE,
        7 => PAGE_EXECUTE_WRITECOPY,
        _ => PAGE_NOACCESS,
    };
    if raw & 0x8 != 0 {
        protect |= PAGE_NOCACHE;
    }
    if raw & 0x10 != 0 {
        protect |= PAGE_GUARD;
    }
    protect
}

fn decode_vad_entry(
    vad_address: u64,
    offsets: &VadOffsets,
) -> Result<ProcessVadEntry, NTSTATUS> {
    let start_high = read_kernel_u8(vad_address.saturating_add(offsets.start_vpn_high))? as u64;
    let end_high = read_kernel_u8(vad_address.saturating_add(offsets.end_vpn_high))? as u64;
    let start_vpn = read_kernel_u32(vad_address.saturating_add(offsets.start_vpn))? as u64;
    let end_vpn = read_kernel_u32(vad_address.saturating_add(offsets.end_vpn))? as u64;
    let raw_flags = read_kernel_u32(vad_address.saturating_add(offsets.flags))?;
    let start_page = (start_high << 32) | start_vpn;
    let end_page = (end_high << 32) | end_vpn;
    if end_page < start_page {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let start_address = start_page.checked_shl(12).ok_or(STATUS_UNSUCCESSFUL)?;
    let page_count = end_page
        .checked_sub(start_page)
        .and_then(|pages| pages.checked_add(1))
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let size = page_count
        .checked_mul(0x1000)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let vad_type = (raw_flags >> 4) & 0x7;
    let protection_raw = (raw_flags >> 7) & 0x1F;
    let page_size_bits = (raw_flags >> 19) & 0x3;
    let private_memory = (raw_flags >> 21) & 1 != 0;
    let delete_in_progress = (raw_flags >> 2) & 1 != 0;
    let kind = match vad_type {
        1 => vad_kind::DEVICE,
        2 => vad_kind::IMAGE,
        3 => vad_kind::AWE,
        _ if private_memory => vad_kind::PRIVATE,
        _ => vad_kind::MAPPED,
    };
    let mut flags = 0u32;
    if private_memory {
        flags |= vad_flags::PRIVATE_MEMORY;
    }
    if page_size_bits != 0 {
        flags |= vad_flags::LARGE_PAGE;
    }
    if delete_in_progress {
        flags |= vad_flags::DELETE_IN_PROGRESS;
    }
    Ok(ProcessVadEntry {
        start_address,
        size,
        protection: translate_mm_protection(protection_raw),
        kind,
        flags,
        reserved: 0,
    })
}

const MAX_VAD_TREE_DEPTH: usize = 64;
const MAX_VAD_TREE_ENTRIES: u32 = 65_536;

fn collect_vad_snapshot(process: PEPROCESS) -> Result<Vec<ProcessVadEntry>, NTSTATUS> {
    let offsets = load_vad_offsets()?;
    let process_address = process as usize as u64;
    let tree_address = process_address
        .checked_add(offsets.vad_root)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let root_address = tree_address
        .checked_add(offsets.avl_root)
        .ok_or(STATUS_UNSUCCESSFUL)?;
    let root = read_kernel_u64(root_address)?;
    let mut stack: Vec<u64> = Vec::new();
    stack
        .try_reserve_exact(MAX_VAD_TREE_DEPTH)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut entries: Vec<ProcessVadEntry> = Vec::new();
    let mut current = root;
    let mut total = 0u32;
    while current != 0 || !stack.is_empty() {
        while current != 0 {
            if stack.len() >= MAX_VAD_TREE_DEPTH {
                return Err(STATUS_UNSUCCESSFUL);
            }
            stack.push(current);
            current = read_kernel_u64(current.saturating_add(offsets.node_left))?;
        }
        let node = stack.pop().ok_or(STATUS_UNSUCCESSFUL)?;
        let vad_address = node
            .checked_sub(offsets.vad_node)
            .ok_or(STATUS_UNSUCCESSFUL)?;
        if entries.len() == entries.capacity() {
            entries
                .try_reserve(entries.capacity().max(64))
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        }
        entries.push(decode_vad_entry(vad_address, &offsets)?);
        total = total.checked_add(1).ok_or(STATUS_UNSUCCESSFUL)?;
        if total > MAX_VAD_TREE_ENTRIES {
            return Err(STATUS_UNSUCCESSFUL);
        }
        current = read_kernel_u64(node.saturating_add(offsets.node_right))?;
    }
    Ok(entries)
}

pub fn handle_vad(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = ProcessVadRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ProcessVadRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = request.limit.clamp(1, MAX_PROCESS_VAD_PAGE) as usize;
    let cursor = request.cursor as usize;
    let reference = unsafe { lookup_process(request.pid)? };
    let start_key = unsafe { PsGetProcessStartKey(reference.process) } as u64;
    VAD_CACHE.with_snapshot(
        (request.pid, start_key),
        request.cursor == 0,
        || collect_vad_snapshot(reference.process),
        |entries| {
            let total = entries.len();
            let begin = cursor.min(total);
            let end = begin.saturating_add(limit).min(total);
            let page_entries = &entries[begin..end];
            let next_cursor = if end < total { end as u32 } else { 0 };
            let header = ProcessVadHeader {
                total: total as u32,
                next_cursor,
                count: page_entries.len() as u32,
                flags: 0,
            };
            let mut out = PayloadBuf::new(
                ProcessVadHeader::SIZE + page_entries.len() * ProcessVadEntry::SIZE,
            )?;
            out.push_struct(&header)?;
            for entry in page_entries {
                out.push_struct(entry)?;
            }
            out.finish()
        },
    )
}

pub fn handle_protection(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let Some(request) = ProcessProtectionRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ProcessProtectionRequest::SIZE || request.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let reference = unsafe { lookup_process(request.pid)? };
    let raw = unsafe { exports::ps_get_process_protection(reference.process)? };
    let response = ProcessProtectionResponse {
        pid: request.pid,
        raw: raw as u32,
        protection_type: (raw & 0x7) as u32,
        signer: ((raw >> 4) & 0xF) as u32,
        audit: ((raw >> 3) & 1) as u32,
        reserved: 0,
    };
    let mut out = PayloadBuf::new(ProcessProtectionResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}

pub fn handle_set_protection(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = SetProcessProtectionRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != SetProcessProtectionRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
        || request.raw > 0xFF
        || ((request.raw >> 4) & 0xF) > 0x8
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let slot = crate::offsets::lookup_slot(
        opensysview_proto::offset_module::NTOSKRNL,
        crate::offset_manifest::EPROCESS_PROTECTION_SLOT,
    )?;
    if slot.width != 1 {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let reference = unsafe { lookup_process(request.pid)? };
    let address = (reference.process as usize as u64)
        .checked_add(slot.value as u64)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let mut previous = [0u8; 1];
    read_kernel_bytes(address, &mut previous)?;
    let desired = [request.raw as u8];
    if previous[0] != desired[0] {
        let status = unsafe {
            OsvKernelWriteCopy(
                address as PVOID,
                desired.as_ptr().cast::<c_void>(),
                desired.len() as u32,
            )
        };
        if status < 0 {
            return Err(status);
        }
        let mut verify = [0u8; 1];
        read_kernel_bytes(address, &mut verify)?;
        if verify[0] != desired[0] {
            return Err(STATUS_UNSUCCESSFUL);
        }
    }
    let response = SetProcessProtectionResponse {
        pid: request.pid,
        previous: previous[0] as u32,
        current: desired[0] as u32,
        reserved: 0,
    };
    let mut out = PayloadBuf::new(SetProcessProtectionResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}

fn read_dynamic_thread_slot(thread_address: u64, slot_id: u32, buffer: &mut [u8]) -> bool {
    let Ok(slot) = crate::offsets::lookup_slot(opensysview_proto::offset_module::NTOSKRNL, slot_id)
    else {
        return false;
    };
    if slot.width as usize != buffer.len() {
        return false;
    }
    crate::offset_context::read_kernel_bytes(
        thread_address.saturating_add(slot.value as u64),
        buffer,
    )
    .is_ok()
}

fn dynamic_thread_offset(slot_id: u32, expected_width: u32) -> Option<u64> {
    let slot = crate::offsets::lookup_slot(opensysview_proto::offset_module::NTOSKRNL, slot_id)
        .ok()?;
    (slot.width == expected_width).then_some(slot.value as u64)
}

fn read_thread_slot_u64(thread_address: u64, slot_id: u32) -> Option<u64> {
    let mut bytes = [0u8; 8];
    if read_dynamic_thread_slot(thread_address, slot_id, &mut bytes) {
        Some(u64::from_le_bytes(bytes))
    } else {
        None
    }
}

const MAX_ETHREAD_IRP_LIST: u32 = 4096;
const MAX_THREAD_IRP_ENTRIES: usize = 16;

fn query_thread_irp_list(thread_address: u64) -> Option<(u32, bool, [u64; 16], u32)> {
    if lookup_size_slot(crate::offset_manifest::LIST_ENTRY_SIZE_SLOT).ok()? != 16 {
        return None;
    }
    let irp_list_offset =
        dynamic_thread_offset(crate::offset_manifest::ETHREAD_IRP_LIST_SLOT, 16)?;
    let flink_offset = dynamic_thread_offset(crate::offset_manifest::LIST_ENTRY_FLINK_SLOT, 8)?;
    let irp_entry_slot =
        crate::offsets::lookup_slot(opensysview_proto::offset_module::NTOSKRNL, crate::offset_manifest::IRP_THREAD_LIST_ENTRY_SLOT)
            .ok()?;
    if irp_entry_slot.width != 16 || irp_entry_slot.value == 0 {
        return None;
    }
    let irp_entry_offset = irp_entry_slot.value as u64;
    let head = thread_address.checked_add(irp_list_offset)?;
    let mut current = read_kernel_u64(head.checked_add(flink_offset)?).ok()?;
    let mut count = 0u32;
    let mut truncated = false;
    let mut entries = [0u64; MAX_THREAD_IRP_ENTRIES];
    let mut stored = 0u32;
    while current != head {
        if current < 0xFFFF_8000_0000_0000 {
            return None;
        }
        if count >= MAX_ETHREAD_IRP_LIST {
            truncated = true;
            break;
        }
        count = count.checked_add(1)?;
        if (stored as usize) < entries.len() {
            if let Some(irp) = current.checked_sub(irp_entry_offset) {
                entries[stored as usize] = irp;
                stored += 1;
            }
        }
        current = read_kernel_u64(current.checked_add(flink_offset)?).ok()?;
    }
    Some((count, truncated, entries, stored))
}

const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTEXT_CONTROL: u32 = 0x0000_0001;
const CONTEXT_INTEGER: u32 = 0x0000_0002;
const CONTEXT_BUFFER_SIZE: usize = 0x4D0;
const CONTEXT_FLAGS_OFFSET: usize = 0x30;
const CONTEXT_EFLAGS_OFFSET: usize = 0x44;
const CONTEXT_RSP_OFFSET: usize = 0x98;
const CONTEXT_RBP_OFFSET: usize = 0xA0;
const CONTEXT_RIP_OFFSET: usize = 0xF8;

pub fn handle_thread_context(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = ThreadDetailsRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ThreadDetailsRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut thread: PETHREAD = null_mut();
    let status = unsafe {
        PsLookupThreadByThreadId(request.tid as usize as HANDLE, &mut thread)
    };
    if status < 0 {
        return Err(status);
    }
    if unsafe { PsIsThreadTerminating(thread) } != 0 {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(STATUS_NOT_FOUND);
    }
    if request.pid != 0
        && unsafe { PsGetThreadProcessId(thread) as usize as u32 } != request.pid
    {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(STATUS_NOT_FOUND);
    }
    let thread_type = unsafe { thread_object_type() };
    if thread_type.is_null() {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut handle: HANDLE = null_mut();
    let open_status = unsafe {
        ObOpenObjectByPointer(
            thread.cast(),
            OBJ_KERNEL_HANDLE,
            null_mut(),
            THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
            thread_type,
            0,
            &mut handle,
        )
    };
    if open_status < 0 || handle.is_null() {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(if open_status < 0 { open_status } else { STATUS_INVALID_PARAMETER });
    }
    let mut previous_suspend: u32 = 0;
    let suspend_status = unsafe { ZwSuspendThread(handle, &mut previous_suspend) };
    #[repr(C, align(16))]
    struct AlignedContext([u8; CONTEXT_BUFFER_SIZE]);
    let mut raw = AlignedContext([0u8; CONTEXT_BUFFER_SIZE]);
    raw.0[CONTEXT_FLAGS_OFFSET..CONTEXT_FLAGS_OFFSET + 4]
        .copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER).to_le_bytes());
    let context_status = if suspend_status >= 0 {
        unsafe { PsGetContextThread(thread, raw.0.as_mut_ptr().cast::<c_void>(), 0) }
    } else {
        suspend_status
    };
    if suspend_status >= 0 {
        let mut previous_resume: u32 = 0;
        let _ = unsafe { ZwResumeThread(handle, &mut previous_resume) };
    }
    unsafe {
        ZwClose(handle);
        ObfDereferenceObject(thread.cast());
    }
    if context_status < 0 {
        return Err(context_status);
    }
    let read_u64 = |offset: usize| -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&raw.0[offset..offset + 8]);
        u64::from_le_bytes(bytes)
    };
    let mut eflags = [0u8; 4];
    eflags.copy_from_slice(&raw.0[CONTEXT_EFLAGS_OFFSET..CONTEXT_EFLAGS_OFFSET + 4]);
    let response = ThreadContextResponse {
        rip: read_u64(CONTEXT_RIP_OFFSET),
        rsp: read_u64(CONTEXT_RSP_OFFSET),
        rbp: read_u64(CONTEXT_RBP_OFFSET),
        eflags: u32::from_le_bytes(eflags),
        reserved: 0,
    };
    let mut out = PayloadBuf::new(ThreadContextResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}

#[repr(C)]
struct RuntimeFunction {
    begin_address: u32,
    end_address: u32,
    unwind_info_address: u32,
}

type RtlLookupFunctionEntryFn = unsafe extern "system" fn(
    control_pc: u64,
    image_base: *mut u64,
    history_table: *mut c_void,
) -> *mut RuntimeFunction;
type RtlVirtualUnwindFn = unsafe extern "system" fn(
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    function_entry: *mut RuntimeFunction,
    context_record: *mut c_void,
    handler_data: *mut *mut c_void,
    establisher_frame: *mut u64,
    context_pointers: *mut c_void,
) -> *mut c_void;

#[repr(C, align(16))]
struct AlignedContext([u8; CONTEXT_BUFFER_SIZE]);

#[repr(C, align(16))]
struct ThreadUnwindApcRequest {
    apc: KAPC,
    event: KEVENT,
    refs: AtomicU32,
    frames: [u64; MAX_UNWIND_FRAMES],
    frame_count: u32,
}

const APC_WAIT_MS: i64 = 500;
const APC_CANCEL_WAIT_MS: i64 = 1000;

unsafe fn release_unwind_apc_request(request: *mut ThreadUnwindApcRequest) {
    if request.is_null() {
        return;
    }
    let refs = unsafe { &(*request).refs };
    if refs.fetch_sub(1, Ordering::AcqRel) == 1 {
        if let Some(pointer) = NonNull::new(request.cast::<u8>()) {
            unsafe {
                crate::pool::free_pool(pointer);
            }
        }
    }
}

unsafe extern "system" fn thread_unwind_apc_kernel(
    apc: *mut KAPC,
    _normal_routine: *mut *mut c_void,
    _normal_context: *mut *mut c_void,
    system_argument1: *mut *mut c_void,
    _system_argument2: *mut *mut c_void,
) {
    let request = if !system_argument1.is_null() {
        unsafe { *system_argument1 as *mut ThreadUnwindApcRequest }
    } else if !apc.is_null() {
        unsafe { (*apc).SystemArgument1 as *mut ThreadUnwindApcRequest }
    } else {
        null_mut()
    };
    if request.is_null() {
        return;
    }
    let mut callers = [null_mut::<c_void>(); MAX_UNWIND_FRAMES];
    let skip_frames = 1u32 << 8;
    let count = unsafe {
        RtlWalkFrameChain(
            callers.as_mut_ptr(),
            MAX_UNWIND_FRAMES as u32,
            skip_frames,
        )
    } as usize;
    let count = count.min(MAX_UNWIND_FRAMES);
    unsafe {
        let request = &mut *request;
        for (index, caller) in callers[..count].iter().enumerate() {
            request.frames[index] = *caller as usize as u64;
        }
        request.frame_count = count as u32;
        KeSetEvent(&mut request.event, 0, 0);
        release_unwind_apc_request(request);
    }
}

unsafe extern "system" fn thread_unwind_apc_rundown(apc: *mut KAPC) {
    if apc.is_null() {
        return;
    }
    let request = unsafe { (*apc).SystemArgument1 as *mut ThreadUnwindApcRequest };
    if request.is_null() {
        return;
    }
    unsafe {
        let request = &mut *request;
        request.frame_count = 0;
        KeSetEvent(&mut request.event, 0, 0);
        release_unwind_apc_request(request);
    }
}

fn capture_thread_unwind_apc(
    thread: PETHREAD,
) -> Result<([u64; MAX_UNWIND_FRAMES], usize), NTSTATUS> {
    let Some(allocation) = crate::pool::alloc_nonpaged(size_of::<ThreadUnwindApcRequest>()) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let request = allocation.as_ptr().cast::<ThreadUnwindApcRequest>();
    unsafe {
        core::ptr::write_bytes(
            request.cast::<u8>(),
            0,
            size_of::<ThreadUnwindApcRequest>(),
        );
        (*request).refs.store(2, Ordering::Release);
        KeInitializeEvent(&mut (*request).event, 0, 0);
        KeInitializeApc(
            &mut (*request).apc,
            thread.cast::<c_void>(),
            0,
            thread_unwind_apc_kernel,
            Some(thread_unwind_apc_rundown),
            null_mut(),
            0,
            request.cast::<c_void>(),
        );
        if KeInsertQueueApc(
            &mut (*request).apc,
            request.cast::<c_void>(),
            null_mut(),
            0,
        ) == 0 {
            release_unwind_apc_request(request);
            release_unwind_apc_request(request);
            return Err(STATUS_UNSUCCESSFUL);
        }
        let mut timeout = LARGE_INTEGER {
            QuadPart: -APC_WAIT_MS * 10_000,
        };
        let status = KeWaitForSingleObject(
            &mut (*request).event as *mut KEVENT as *mut c_void,
            0,
            0,
            0,
            &mut timeout,
        );
        if status != 0 {
            if KeRemoveQueueApc(&mut (*request).apc) != 0 {
                release_unwind_apc_request(request);
                release_unwind_apc_request(request);
                return Err(STATUS_UNSUCCESSFUL);
            }
            let mut cancel_timeout = LARGE_INTEGER {
                QuadPart: -APC_CANCEL_WAIT_MS * 10_000,
            };
            let wait_status = KeWaitForSingleObject(
                &mut (*request).event as *mut KEVENT as *mut c_void,
                0,
                0,
                0,
                &mut cancel_timeout,
            );
            if wait_status != 0 {
                // The APC still owns its reference; leaking is safer than freeing in-flight state.
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        let count = ((*request).frame_count as usize).min(MAX_UNWIND_FRAMES);
        let mut frames = [0u64; MAX_UNWIND_FRAMES];
        if count > 0 {
            core::ptr::copy_nonoverlapping(
                (*request).frames.as_ptr(),
                frames.as_mut_ptr(),
                count,
            );
        }
        release_unwind_apc_request(request);
        if count == 0 {
            Err(STATUS_UNSUCCESSFUL)
        } else {
            Ok((frames, count))
        }
    }
}

pub fn set_thread_suspend_state(tid: u32, suspend: bool) -> Result<u32, NTSTATUS> {
    if !crate::util::at_passive() || tid == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if unsafe { wdk_sys::ntddk::PsGetCurrentThreadId() } as usize as u32 == tid {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut thread: PETHREAD = null_mut();
    let status = unsafe { PsLookupThreadByThreadId(tid as usize as HANDLE, &mut thread) };
    if status < 0 {
        return Err(status);
    }
    if thread.is_null() {
        return Err(STATUS_NOT_FOUND);
    }
    if unsafe { PsIsThreadTerminating(thread) } != 0 {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(STATUS_NOT_FOUND);
    }
    let thread_type = unsafe { thread_object_type() };
    if thread_type.is_null() {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(STATUS_NOT_SUPPORTED);
    }
    let mut handle: HANDLE = null_mut();
    let open_status = unsafe {
        ObOpenObjectByPointer(
            thread.cast(),
            OBJ_KERNEL_HANDLE,
            null_mut(),
            THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
            thread_type,
            0,
            &mut handle,
        )
    };
    if open_status < 0 || handle.is_null() {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(if open_status < 0 {
            open_status
        } else {
            STATUS_INVALID_PARAMETER
        });
    }
    let mut previous: u32 = 0;
    let status = unsafe {
        if suspend {
            ZwSuspendThread(handle, &mut previous)
        } else {
            ZwResumeThread(handle, &mut previous)
        }
    };
    unsafe {
        ZwClose(handle);
        ObfDereferenceObject(thread.cast());
    }
    if status < 0 {
        return Err(status);
    }
    Ok(previous.saturating_add(1))
}

pub fn handle_thread_unwind(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = ThreadDetailsRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ThreadDetailsRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut thread: PETHREAD = null_mut();
    let status = unsafe {
        PsLookupThreadByThreadId(request.tid as usize as HANDLE, &mut thread)
    };
    if status < 0 {
        return Err(status);
    }
    if request.pid != 0
        && unsafe { PsGetThreadProcessId(thread) as usize as u32 } != request.pid
    {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(STATUS_NOT_FOUND);
    }
    let thread_type = unsafe { thread_object_type() };
    if thread_type.is_null() {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut handle: HANDLE = null_mut();
    let open_status = unsafe {
        ObOpenObjectByPointer(
            thread.cast(),
            OBJ_KERNEL_HANDLE,
            null_mut(),
            THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
            thread_type,
            0,
            &mut handle,
        )
    };
    if open_status < 0 || handle.is_null() {
        unsafe { ObfDereferenceObject(thread.cast()); }
        return Err(if open_status < 0 { open_status } else { STATUS_INVALID_PARAMETER });
    }
    let lookup = crate::exports::resolve_fn::<RtlLookupFunctionEntryFn>("RtlLookupFunctionEntry")
        .ok_or(STATUS_NOT_SUPPORTED);
    let virtual_unwind =
        crate::exports::resolve_fn::<RtlVirtualUnwindFn>("RtlVirtualUnwind")
            .ok_or(STATUS_NOT_SUPPORTED);
    if let (Err(status), _) = (lookup, virtual_unwind) {
        unsafe {
            ZwClose(handle);
            ObfDereferenceObject(thread.cast());
        }
        return Err(status);
    }
    let lookup = lookup.unwrap();
    let virtual_unwind = virtual_unwind.unwrap();
    let mut frames = [0u64; MAX_UNWIND_FRAMES];
    let mut count = 0usize;
    let mut previous_suspend: u32 = 0;
    let suspend_status = unsafe { ZwSuspendThread(handle, &mut previous_suspend) };
    let mut raw = AlignedContext([0u8; CONTEXT_BUFFER_SIZE]);
    raw.0[CONTEXT_FLAGS_OFFSET..CONTEXT_FLAGS_OFFSET + 4]
        .copy_from_slice(&(CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER).to_le_bytes());
    let context_status = if suspend_status >= 0 {
        unsafe { PsGetContextThread(thread, raw.0.as_mut_ptr().cast::<c_void>(), 0) }
    } else {
        suspend_status
    };
    if suspend_status >= 0 {
        let mut previous_resume: u32 = 0;
        let _ = unsafe { ZwResumeThread(handle, &mut previous_resume) };
    }
    if context_status >= 0 {
        let context_u64 = |ctx: &AlignedContext, offset: usize| -> u64 {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&ctx.0[offset..offset + 8]);
            u64::from_le_bytes(bytes)
        };
        let set_context_u64 = |ctx: &mut AlignedContext, offset: usize, value: u64| {
            ctx.0[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        };
        let mut control_pc = context_u64(&raw, CONTEXT_RIP_OFFSET);
        for _ in 0..MAX_UNWIND_FRAMES {
            if !(0xFFFF_8000_0000_0000..0xFFFF_FFFF_FFFF_F000).contains(&control_pc) {
                break;
            }
            frames[count] = control_pc;
            count += 1;
            let mut image_base = 0u64;
            let entry = unsafe { lookup(control_pc, &mut image_base, null_mut()) };
            if entry.is_null() {
                let rsp = context_u64(&raw, CONTEXT_RSP_OFFSET);
                if rsp < 0xFFFF_8000_0000_0000 {
                    break;
                }
                let mut return_bytes = [0u8; 8];
                if crate::offset_context::read_kernel_bytes(rsp, &mut return_bytes).is_err() {
                    break;
                }
                let return_address = u64::from_le_bytes(return_bytes);
                set_context_u64(&mut raw, CONTEXT_RSP_OFFSET, rsp.wrapping_add(8));
                set_context_u64(&mut raw, CONTEXT_RIP_OFFSET, return_address);
                control_pc = return_address;
            } else {
                let mut handler_data: *mut c_void = null_mut();
                let mut establisher_frame = 0u64;
                unsafe {
                    virtual_unwind(
                        0,
                        image_base,
                        control_pc,
                        entry,
                        raw.0.as_mut_ptr().cast::<c_void>(),
                        &mut handler_data,
                        &mut establisher_frame,
                        null_mut(),
                    );
                }
                let next = context_u64(&raw, CONTEXT_RIP_OFFSET);
                if next == control_pc {
                    break;
                }
                control_pc = next;
            }
        }
    }
    let mut used_apc = false;
    if count == 0 && unsafe { PsIsThreadTerminating(thread) } == 0 {
        if let Ok((apc_frames, apc_count)) = capture_thread_unwind_apc(thread) {
            frames = apc_frames;
            count = apc_count;
            used_apc = true;
        }
    }
    unsafe {
        ZwClose(handle);
        ObfDereferenceObject(thread.cast());
    }
    let response = ThreadUnwindResponse {
        frame_count: count as u32,
        flags: if used_apc {
            opensysview_proto::thread_unwind_flags::APC_CAPTURE
        } else {
            0
        },
        frames,
    };
    let mut out = PayloadBuf::new(ThreadUnwindResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}

pub fn handle_thread_details(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = ThreadDetailsRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != ThreadDetailsRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut thread: PETHREAD = null_mut();
    let status = unsafe {
        PsLookupThreadByThreadId(request.tid as usize as HANDLE, &mut thread)
    };
    if status < 0 {
        return Err(status);
    }
    let process = unsafe { PsGetThreadProcess(thread) };
    if request.pid != 0 && unsafe { PsGetThreadProcessId(thread) as usize as u32 } != request.pid {
        unsafe {
            ObfDereferenceObject(thread.cast());
        }
        return Err(STATUS_NOT_FOUND);
    }
    let mut win32_start_address = 0u64;
    let mut suspend_count = 0u32;
    let thread_type = unsafe { thread_object_type() };
    if !thread_type.is_null() {
        let mut handle: HANDLE = null_mut();
        let open_status = unsafe {
            ObOpenObjectByPointer(
                thread.cast(),
                OBJ_KERNEL_HANDLE,
                null_mut(),
                THREAD_QUERY_INFORMATION,
                thread_type,
                0,
                &mut handle,
            )
        };
        if open_status >= 0 && !handle.is_null() {
            let mut address = 0u64;
            let mut returned = 0u32;
            let status = unsafe {
                ZwQueryInformationThread(
                    handle,
                    THREAD_QUERY_SET_WIN32_START_ADDRESS,
                    (&mut address as *mut u64).cast(),
                    8,
                    &mut returned,
                )
            };
            if status >= 0 && returned >= 8 {
                win32_start_address = address;
            }
            let mut count = 0u32;
            let mut returned = 0u32;
            let status = unsafe {
                ZwQueryInformationThread(
                    handle,
                    THREAD_SUSPEND_COUNT,
                    (&mut count as *mut u32).cast(),
                    4,
                    &mut returned,
                )
            };
            if status >= 0 && returned >= 4 {
                suspend_count = count;
            }
            unsafe {
                ZwClose(handle);
            }
        }
    }
    let thread_address = thread as usize as u64;
    let mut start_address_bytes = [0u8; 8];
    let start_ok = read_dynamic_thread_slot(thread_address, 2, &mut start_address_bytes);
    let start_address = if start_ok {
        u64::from_le_bytes(start_address_bytes)
    } else {
        0
    };
    let mut state = [0u8; 1];
    let state_ok = read_dynamic_thread_slot(thread_address, 3, &mut state);
    let mut wait_reason = [0u8; 1];
    let wait_ok = read_dynamic_thread_slot(thread_address, 4, &mut wait_reason);
    let mut cross_thread_flags_bytes = [0u8; 4];
    let flags_ok = read_dynamic_thread_slot(thread_address, 5, &mut cross_thread_flags_bytes);
    let cross_thread_flags = if flags_ok {
        u32::from_le_bytes(cross_thread_flags_bytes)
    } else {
        0
    };
    let read_u32_slot = |slot_id: u32| -> u32 {
        let mut bytes = [0u8; 4];
        if read_dynamic_thread_slot(thread_address, slot_id, &mut bytes) {
            u32::from_le_bytes(bytes)
        } else {
            0
        }
    };
    let context_switches = read_u32_slot(12);
    let kernel_time = read_u32_slot(13);
    let user_time = read_u32_slot(14);
    let mut detail_flags = 0u32;
    let mut irp_list_count = 0u32;
    let mut irp_list_entries = 0u32;
    let mut irp_list = [0u64; MAX_THREAD_IRP_ENTRIES];
    if let Some((count, truncated, entries, stored)) = query_thread_irp_list(thread_address) {
        irp_list_count = count;
        irp_list_entries = stored;
        irp_list = entries;
        detail_flags |= thread_flags::IRP_LIST;
        if truncated {
            detail_flags |= thread_flags::IRP_LIST_TRUNCATED;
        }
    }
    let top_level_irp = read_thread_slot_u64(
        thread_address,
        crate::offset_manifest::ETHREAD_TOP_LEVEL_IRP_SLOT,
    );
    if top_level_irp.is_some() {
        detail_flags |= thread_flags::TOP_LEVEL_IRP;
    }
    let impersonation_data = read_thread_slot_u64(
        thread_address,
        crate::offset_manifest::ETHREAD_IMPERSONATION_DATA_SLOT,
    );
    if impersonation_data.is_some() {
        detail_flags |= thread_flags::IMPERSONATION_DATA;
    }
    let read_extended_u64 = |slot_id: u32| -> Option<u64> {
        let mut bytes = [0u8; 8];
        read_dynamic_thread_slot(thread_address, slot_id, &mut bytes)
            .then(|| u64::from_le_bytes(bytes))
    };
    let read_extended_u32 = |slot_id: u32| -> Option<u32> {
        let mut bytes = [0u8; 4];
        read_dynamic_thread_slot(thread_address, slot_id, &mut bytes)
            .then(|| u32::from_le_bytes(bytes))
    };
    let read_extended_u8 = |slot_id: u32| -> Option<u8> {
        let mut byte = [0u8; 1];
        read_dynamic_thread_slot(thread_address, slot_id, &mut byte).then_some(byte[0])
    };
    let stack_base = read_extended_u64(crate::offset_manifest::ETHREAD_STACK_BASE_SLOT);
    let stack_limit = read_extended_u64(crate::offset_manifest::ETHREAD_STACK_LIMIT_SLOT);
    let kernel_stack = read_extended_u64(crate::offset_manifest::ETHREAD_KERNEL_STACK_SLOT);
    let trap_frame = read_extended_u64(crate::offset_manifest::ETHREAD_TRAP_FRAME_SLOT);
    let win32_thread = read_extended_u64(crate::offset_manifest::ETHREAD_WIN32_THREAD_SLOT);
    let user_fs_base = read_extended_u64(crate::offset_manifest::ETHREAD_USER_FS_BASE_SLOT);
    let user_gs_base = read_extended_u64(crate::offset_manifest::ETHREAD_USER_GS_BASE_SLOT);
    let device_to_verify =
        read_extended_u64(crate::offset_manifest::ETHREAD_DEVICE_TO_VERIFY_SLOT);
    let wait_time = read_extended_u32(crate::offset_manifest::ETHREAD_WAIT_TIME_SLOT);
    let previous_mode = read_extended_u8(crate::offset_manifest::ETHREAD_PREVIOUS_MODE_SLOT);
    let base_priority = read_extended_u8(crate::offset_manifest::ETHREAD_BASE_PRIORITY_SLOT);
    let wait_irql = read_extended_u8(crate::offset_manifest::ETHREAD_WAIT_IRQL_SLOT);
    let wait_mode = read_extended_u8(crate::offset_manifest::ETHREAD_WAIT_MODE_SLOT);
    let apc_state_index = read_extended_u8(crate::offset_manifest::ETHREAD_APC_STATE_INDEX_SLOT);
    let wait_block_count = read_extended_u8(crate::offset_manifest::ETHREAD_WAIT_BLOCK_COUNT_SLOT);
    let ideal_processor = read_extended_u32(crate::offset_manifest::ETHREAD_IDEAL_PROCESSOR_SLOT);
    let queue_priority = read_extended_u32(crate::offset_manifest::ETHREAD_QUEUE_PRIORITY_SLOT);
    let system_call_number =
        read_extended_u32(crate::offset_manifest::ETHREAD_SYSTEM_CALL_NUMBER_SLOT);
    let ready_time = read_extended_u32(crate::offset_manifest::ETHREAD_READY_TIME_SLOT);
    let same_thread_passive_flags = read_extended_u32(
        crate::offset_manifest::ETHREAD_SAME_THREAD_PASSIVE_FLAGS_SLOT,
    );
    let same_thread_apc_flags =
        read_extended_u32(crate::offset_manifest::ETHREAD_SAME_THREAD_APC_FLAGS_SLOT);
    let mut thread_name = [0u16; 32];
    let mut thread_name_len = 0u32;
    if let Some(name_unicode_ptr) =
        read_extended_u64(crate::offset_manifest::ETHREAD_THREAD_NAME_SLOT)
    {
        if name_unicode_ptr >= 0xFFFF_8000_0000_0000 {
            let mut unicode = [0u8; 16];
            if read_kernel_bytes(name_unicode_ptr, &mut unicode).is_ok() {
                let byte_len = u16::from_le_bytes([unicode[0], unicode[1]]) as usize;
                let mut buffer = [0u8; 8];
                buffer.copy_from_slice(&unicode[8..16]);
                let name_ptr = u64::from_le_bytes(buffer);
                let units = (byte_len / 2).min(32);
                if units > 0 && name_ptr >= 0xFFFF_8000_0000_0000 {
                    let mut raw = [0u8; 64];
                    if read_kernel_bytes(name_ptr, &mut raw[..units * 2]).is_ok() {
                        for index in 0..units {
                            thread_name[index] =
                                u16::from_le_bytes([raw[index * 2], raw[index * 2 + 1]]);
                        }
                        thread_name_len = units as u32;
                    }
                }
            }
        }
    }
    let extended_available = stack_base.is_some()
        || stack_limit.is_some()
        || kernel_stack.is_some()
        || trap_frame.is_some()
        || win32_thread.is_some()
        || user_fs_base.is_some()
        || user_gs_base.is_some()
        || device_to_verify.is_some()
        || wait_time.is_some()
        || previous_mode.is_some()
        || base_priority.is_some()
        || wait_irql.is_some()
        || wait_mode.is_some()
        || apc_state_index.is_some()
        || wait_block_count.is_some()
        || ideal_processor.is_some()
        || queue_priority.is_some()
        || system_call_number.is_some()
        || ready_time.is_some()
        || same_thread_passive_flags.is_some()
        || same_thread_apc_flags.is_some()
        || thread_name_len != 0;
    if extended_available {
        detail_flags |= thread_flags::EXTENDED_FIELDS;
    }
    let response = ThreadDetailsResponse {
        create_time: unsafe { PsGetThreadCreateTime(thread) } as u64,
        teb: unsafe { exports::ps_get_thread_teb(thread)? as usize as u64 },
        thread_object: thread as usize as u64,
        process_object: process as usize as u64,
        start_address,
        win32_start_address,
        pid: unsafe { PsGetThreadProcessId(thread) as usize as u32 },
        tid: unsafe { PsGetThreadId(thread) as usize as u32 },
        state: if state_ok { state[0] as u32 } else { 0 },
        wait_reason: if wait_ok { wait_reason[0] as u32 } else { 0 },
        priority: unsafe { KeQueryPriorityThread(thread.cast()) } as u32,
        freeze_count: unsafe { exports::ps_get_thread_freeze_count(thread)? },
        suspend_count,
        system_thread: unsafe { PsIsSystemThread(thread) } as u32,
        terminating: unsafe { PsIsThreadTerminating(thread) } as u32,
        exit_status: unsafe { PsGetThreadExitStatus(thread) },
        flags: if flags_ok { cross_thread_flags } else { 0 },
        irp_list_count,
        context_switches,
        kernel_time,
        user_time,
        detail_flags,
        top_level_irp: top_level_irp.unwrap_or(0),
        impersonation_data: impersonation_data.unwrap_or(0),
        stack_base: stack_base.unwrap_or(0),
        stack_limit: stack_limit.unwrap_or(0),
        kernel_stack: kernel_stack.unwrap_or(0),
        trap_frame: trap_frame.unwrap_or(0),
        win32_thread: win32_thread.unwrap_or(0),
        user_fs_base: user_fs_base.unwrap_or(0),
        user_gs_base: user_gs_base.unwrap_or(0),
        device_to_verify: device_to_verify.unwrap_or(0),
        wait_time: wait_time.unwrap_or(0),
        previous_mode: previous_mode.map(u32::from).unwrap_or(0),
        base_priority: base_priority.map(u32::from).unwrap_or(0),
        wait_irql: wait_irql.map(u32::from).unwrap_or(0),
        wait_mode: wait_mode.map(u32::from).unwrap_or(0),
        apc_state_index: apc_state_index.map(u32::from).unwrap_or(0),
        wait_block_count: wait_block_count.map(u32::from).unwrap_or(0),
        ideal_processor: ideal_processor.unwrap_or(0),
        queue_priority: queue_priority.unwrap_or(0),
        system_call_number: system_call_number.unwrap_or(0),
        ready_time: ready_time.unwrap_or(0),
        same_thread_passive_flags: same_thread_passive_flags.unwrap_or(0),
        same_thread_apc_flags: same_thread_apc_flags.unwrap_or(0),
        thread_name_len,
        thread_name,
        irp_list_entries,
        irp_list_reserved: 0,
        irp_list,
    };
    unsafe {
        ObfDereferenceObject(thread.cast());
    }
    let mut out = PayloadBuf::new(ThreadDetailsResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}
