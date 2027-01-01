use core::ffi::{c_char, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};
use wdk_sys::ntddk::MmGetSystemRoutineAddress;
use wdk_sys::{HANDLE as PS_HANDLE, NTSTATUS, PEPROCESS, PETHREAD, PVOID};

use crate::util::WideBuf;

const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;

const EXPORT_NAMES: &[&str] = &[
    "PsGetProcessImageFileName",
    "PsGetProcessInheritedFromUniqueProcessId",
    "PsGetProcessPeb",
    "PsGetProcessProtection",
    "PsGetProcessSectionBaseAddress",
    "PsGetProcessWow64Process",
    "PsGetProcessSessionId",
    "PsGetThreadTeb",
    "PsGetThreadFreezeCount",
    "SeGetLinkedToken",
    "MmCopyVirtualMemory",
    "ObReferenceObjectByName",
    "PsGetThreadProcess",
    "PsGetThreadWin32Thread",
    "PsGetCurrentThreadWin32Thread",
    "IoThreadToProcess",
    "RtlLookupFunctionEntry",
    "RtlVirtualUnwind",
    "ExEnterCriticalRegionAndAcquireResourceExclusive",
    "ExReleaseResourceAndLeaveCriticalRegion",
    "RtlDeleteElementGenericTableAvl",
    "ExFreePool",
    "IoStopTimer",
];
const EXPORT_UNRESOLVED: usize = 0;
const EXPORT_FAILED: usize = 1;
static EXPORT_CACHE: [AtomicUsize; EXPORT_NAMES.len()] =
    [const { AtomicUsize::new(EXPORT_UNRESOLVED) }; EXPORT_NAMES.len()];

fn resolve_uncached(name: &str) -> *mut c_void {
    let Some(buffer) = WideBuf::<64>::from_str(name) else {
        return null_mut();
    };
    let mut unicode = buffer.as_unicode();
    unsafe { MmGetSystemRoutineAddress(&mut unicode) }
}

fn cached_export(name: &str) -> Option<*mut c_void> {
    let index = EXPORT_NAMES.iter().position(|candidate| *candidate == name)?;
    match EXPORT_CACHE[index].load(Ordering::Acquire) {
        EXPORT_UNRESOLVED => {
            let pointer = resolve_uncached(name);
            let stored = if pointer.is_null() {
                EXPORT_FAILED
            } else {
                pointer as usize
            };
            EXPORT_CACHE[index].store(stored, Ordering::Release);
            if pointer.is_null() {
                None
            } else {
                Some(pointer)
            }
        }
        EXPORT_FAILED => None,
        value => Some(value as *mut c_void),
    }
}

pub fn resolve(name: &'static str) -> *mut c_void {
    cached_export(name).unwrap_or_else(null_mut)
}

pub(crate) fn resolve_fn<F: Copy>(name: &'static str) -> Option<F> {
    let pointer = cached_export(name)?;
    Some(unsafe { core::mem::transmute_copy(&pointer) })
}

type PsGetProcessImageFileNameFn = unsafe extern "system" fn(PEPROCESS) -> *const c_char;
type PsGetProcessInheritedFromUniqueProcessIdFn = unsafe extern "system" fn(PEPROCESS) -> PS_HANDLE;
type PsGetProcessPebFn = unsafe extern "system" fn(PEPROCESS) -> PVOID;
type PsGetProcessProtectionFn = unsafe extern "system" fn(PEPROCESS) -> u8;
type PsGetProcessSectionBaseAddressFn = unsafe extern "system" fn(PEPROCESS) -> PVOID;
type PsGetProcessWow64ProcessFn = unsafe extern "system" fn(PEPROCESS) -> PVOID;
type PsGetProcessSessionIdFn = unsafe extern "system" fn(PEPROCESS) -> u32;
type PsGetThreadTebFn = unsafe extern "system" fn(PETHREAD) -> PVOID;
type PsGetThreadFreezeCountFn = unsafe extern "system" fn(PETHREAD) -> u32;
type SeGetLinkedTokenFn = unsafe extern "system" fn(u32, PVOID, *mut PVOID) -> NTSTATUS;
type MmCopyVirtualMemoryFn = unsafe extern "system" fn(
    PEPROCESS,
    PVOID,
    PEPROCESS,
    PVOID,
    usize,
    u8,
    *mut usize,
) -> NTSTATUS;

type ObReferenceObjectByNameFn = unsafe extern "system" fn(
    *mut wdk_sys::UNICODE_STRING,
    u32,
    *mut c_void,
    u32,
    *mut c_void,
    i8,
    *mut c_void,
    *mut PVOID,
) -> NTSTATUS;

pub unsafe fn ps_get_process_image_file_name(
    process: PEPROCESS,
) -> Result<*const c_char, NTSTATUS> {
    let function = resolve_fn::<PsGetProcessImageFileNameFn>("PsGetProcessImageFileName")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(process) })
}

pub unsafe fn ps_get_process_inherited_from_unique_process_id(
    process: PEPROCESS,
) -> Result<u32, NTSTATUS> {
    let function =
        resolve_fn::<PsGetProcessInheritedFromUniqueProcessIdFn>(
            "PsGetProcessInheritedFromUniqueProcessId",
        )
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(process) as usize as u32 })
}

pub unsafe fn ps_get_process_peb(process: PEPROCESS) -> Result<PVOID, NTSTATUS> {
    let function = resolve_fn::<PsGetProcessPebFn>("PsGetProcessPeb")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(process) })
}

pub unsafe fn ps_get_process_protection(process: PEPROCESS) -> Result<u8, NTSTATUS> {
    let function = resolve_fn::<PsGetProcessProtectionFn>("PsGetProcessProtection")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(process) })
}

pub unsafe fn ps_get_process_section_base_address(
    process: PEPROCESS,
) -> Result<PVOID, NTSTATUS> {
    let function = resolve_fn::<PsGetProcessSectionBaseAddressFn>(
        "PsGetProcessSectionBaseAddress",
    )
    .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(process) })
}

pub unsafe fn ps_get_process_wow64_process(process: PEPROCESS) -> Result<PVOID, NTSTATUS> {
    let function = resolve_fn::<PsGetProcessWow64ProcessFn>("PsGetProcessWow64Process")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(process) })
}

pub unsafe fn ps_get_process_session_id(process: PEPROCESS) -> Result<u32, NTSTATUS> {
    let function = resolve_fn::<PsGetProcessSessionIdFn>("PsGetProcessSessionId")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(process) })
}

pub unsafe fn ps_get_thread_teb(thread: PETHREAD) -> Result<PVOID, NTSTATUS> {
    let function = resolve_fn::<PsGetThreadTebFn>("PsGetThreadTeb")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(thread) })
}

pub unsafe fn ps_get_thread_freeze_count(thread: PETHREAD) -> Result<u32, NTSTATUS> {
    let function = resolve_fn::<PsGetThreadFreezeCountFn>("PsGetThreadFreezeCount")
        .ok_or(STATUS_NOT_SUPPORTED)?;
    Ok(unsafe { function(thread) })
}

pub unsafe fn se_get_linked_token(elevation_type: u32, token: PVOID) -> Option<PVOID> {
    let function = resolve_fn::<SeGetLinkedTokenFn>("SeGetLinkedToken")?;
    let mut linked: PVOID = null_mut();
    let status = unsafe { function(elevation_type, token, &mut linked) };
    (status >= 0 && !linked.is_null()).then_some(linked)
}

pub unsafe fn mm_copy_virtual_memory(
    source_process: PEPROCESS,
    source_address: PVOID,
    target_process: PEPROCESS,
    target_address: PVOID,
    size: usize,
) -> Result<usize, NTSTATUS> {
    let Some(function) =
        resolve_fn::<MmCopyVirtualMemoryFn>("MmCopyVirtualMemory")
    else {
        return Err(-1073741822i32);
    };
    let mut copied = 0usize;
    let status = unsafe {
        function(
            source_process,
            source_address,
            target_process,
            target_address,
            size,
            0,
            &mut copied,
        )
    };
    if status < 0 {
        Err(status)
    } else {
        Ok(copied)
    }
}

pub unsafe fn ob_reference_object_by_name(
    name: *mut wdk_sys::UNICODE_STRING,
    object_type: PVOID,
    desired_access: u32,
    attributes: u32,
) -> Result<PVOID, NTSTATUS> {
    let Some(function) =
        resolve_fn::<ObReferenceObjectByNameFn>("ObReferenceObjectByName")
    else {
        return Err(-1073741822i32);
    };
    let mut object: PVOID = null_mut();
    let status = unsafe {
        function(
            name,
            attributes,
            null_mut(),
            desired_access,
            object_type,
            0,
            null_mut(),
            &mut object,
        )
    };
    if status < 0 {
        Err(status)
    } else {
        Ok(object)
    }
}

extern "system" {
    static mut IoDriverObjectType: *mut *mut c_void;
}

pub fn driver_object_type() -> PVOID {
    unsafe {
        let slot = IoDriverObjectType;
        if slot.is_null() {
            null_mut()
        } else {
            *slot
        }
    }
}
