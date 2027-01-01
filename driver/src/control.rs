use crate::payload::PayloadBuf;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use opensysview_proto::{
    kernel_control_action, kernel_control_kind, minifilter_action, KernelControlRequest,
    KernelControlResponse, MinifilterControlRequest, MinifilterControlResponse,
};
use wdk_sys::{LARGE_INTEGER, NTSTATUS, UNICODE_STRING};

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: NTSTATUS = 0xC000_0010_u32 as i32;
const STATUS_REVISION_MISMATCH: NTSTATUS = 0xC000_0059_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001_u32 as i32;
const KERNEL_POINTER_MIN: u64 = 0xFFFF_8000_0000_0000;
const MAX_SAVED_DISPATCH: usize = 64;

extern "system" {
    fn PsSetCreateProcessNotifyRoutineEx(notify_routine: *const c_void, remove: u8) -> NTSTATUS;
    fn PsRemoveCreateThreadNotifyRoutine(notify_routine: *const c_void) -> NTSTATUS;
    fn PsRemoveLoadImageNotifyRoutine(notify_routine: *const c_void) -> NTSTATUS;
    fn CmUnRegisterCallback(cookie: LARGE_INTEGER) -> NTSTATUS;
    fn KeCancelTimer(timer: *mut c_void) -> u8;
    fn KeRemoveQueueDpc(dpc: *mut c_void) -> u8;
    fn IofCompleteRequest(irp: *mut c_void, priority_boost: i8);
}

extern "C" {
    fn OsvKernelWriteCopy(destination: *mut c_void, source: *const c_void, length: u32) -> NTSTATUS;
}

static DISPATCH_LOCK: AtomicBool = AtomicBool::new(false);
static SAVED_DISPATCH_SLOT: [AtomicU64; MAX_SAVED_DISPATCH] =
    [const { AtomicU64::new(0) }; MAX_SAVED_DISPATCH];
static SAVED_DISPATCH_ORIGINAL: [AtomicU64; MAX_SAVED_DISPATCH] =
    [const { AtomicU64::new(0) }; MAX_SAVED_DISPATCH];

struct DispatchLockGuard;

impl DispatchLockGuard {
    fn acquire() -> Self {
        while DISPATCH_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for DispatchLockGuard {
    fn drop(&mut self) {
        DISPATCH_LOCK.store(false, Ordering::Release);
    }
}

unsafe extern "system" fn disabled_dispatch(
    _device_object: *mut c_void,
    irp: *mut c_void,
) -> NTSTATUS {
    if !irp.is_null() {
        unsafe {
            (irp.cast::<u8>().add(48) as *mut i32).write_unaligned(STATUS_INVALID_DEVICE_REQUEST);
            (irp.cast::<u8>().add(56) as *mut u64).write_unaligned(0);
            IofCompleteRequest(irp, 0);
        }
    }
    STATUS_INVALID_DEVICE_REQUEST
}

fn write_kernel_u64_at(address: u64, value: u64) -> Result<(), NTSTATUS> {
    let bytes = value.to_le_bytes();
    let status = unsafe {
        OsvKernelWriteCopy(
            address as *mut c_void,
            bytes.as_ptr().cast::<c_void>(),
            bytes.len() as u32,
        )
    };
    if status < 0 {
        return Err(status);
    }
    Ok(())
}

fn read_kernel_u64_at(address: u64) -> Result<u64, NTSTATUS> {
    let mut bytes = [0u8; 8];
    crate::offset_context::read_kernel_bytes(address, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn disable_dispatch(request: &KernelControlRequest) -> Result<u32, NTSTATUS> {
    if !valid_kernel_pointer(request.target, 8) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let _guard = DispatchLockGuard::acquire();
    let current = read_kernel_u64_at(request.target)?;
    if request.auxiliary != 0 && current != request.auxiliary {
        return Err(STATUS_REVISION_MISMATCH);
    }
    let mut free = None;
    for (index, slot) in SAVED_DISPATCH_SLOT.iter().enumerate() {
        let saved = slot.load(Ordering::Acquire);
        if saved == 0 && free.is_none() {
            free = Some(index);
        } else if saved == request.target {
            return Ok(0);
        }
    }
    let Some(index) = free else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let stub = disabled_dispatch as *const () as usize as u64;
    write_kernel_u64_at(request.target, stub)?;
    SAVED_DISPATCH_ORIGINAL[index].store(current, Ordering::Release);
    SAVED_DISPATCH_SLOT[index].store(request.target, Ordering::Release);
    Ok(1)
}

fn enable_dispatch(request: &KernelControlRequest) -> Result<u32, NTSTATUS> {
    if !valid_kernel_pointer(request.target, 8) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let _guard = DispatchLockGuard::acquire();
    for (index, slot) in SAVED_DISPATCH_SLOT.iter().enumerate() {
        if slot.load(Ordering::Acquire) == request.target {
            let original = SAVED_DISPATCH_ORIGINAL[index].load(Ordering::Acquire);
            if original == 0 {
                return Err(STATUS_UNSUCCESSFUL);
            }
            write_kernel_u64_at(request.target, original)?;
            SAVED_DISPATCH_SLOT[index].store(0, Ordering::Release);
            SAVED_DISPATCH_ORIGINAL[index].store(0, Ordering::Release);
            return Ok(1);
        }
    }
    Ok(0)
}

fn valid_kernel_pointer(value: u64, alignment: u64) -> bool {
    value >= KERNEL_POINTER_MIN && value & (alignment - 1) == 0
}

fn readable_kernel_pointer(address: u64) -> bool {
    if !valid_kernel_pointer(address, 1) {
        return false;
    }
    let mut probe = [0u8; 8];
    crate::offset_context::read_kernel_bytes(address, &mut probe).is_ok()
}

fn remove_notify_callback(request: &KernelControlRequest) -> Result<u32, NTSTATUS> {
    match request.kind {
        kernel_control_kind::PROCESS_NOTIFY => {
            if !valid_kernel_pointer(request.target, 1) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let status = unsafe {
                PsSetCreateProcessNotifyRoutineEx(request.target as *const c_void, 1)
            };
            if status < 0 {
                return Err(status);
            }
            Ok(1)
        }
        kernel_control_kind::THREAD_NOTIFY => {
            if !valid_kernel_pointer(request.target, 1) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let status = unsafe {
                PsRemoveCreateThreadNotifyRoutine(request.target as *const c_void)
            };
            if status < 0 {
                return Err(status);
            }
            Ok(1)
        }
        kernel_control_kind::LOAD_IMAGE_NOTIFY => {
            if !valid_kernel_pointer(request.target, 1) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let status = unsafe {
                PsRemoveLoadImageNotifyRoutine(request.target as *const c_void)
            };
            if status < 0 {
                return Err(status);
            }
            Ok(1)
        }
        kernel_control_kind::REGISTRY_NOTIFY => {
            if request.auxiliary == 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let cookie = LARGE_INTEGER {
                QuadPart: request.auxiliary as i64,
            };
            let status = unsafe { CmUnRegisterCallback(cookie) };
            if status < 0 {
                return Err(status);
            }
            Ok(1)
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

fn remove_kernel_timer(request: &KernelControlRequest) -> Result<u32, NTSTATUS> {
    match request.kind {
        kernel_control_kind::DPC => {
            if !readable_kernel_pointer(request.target) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let removed = unsafe { KeRemoveQueueDpc(request.target as *mut c_void) };
            Ok(removed as u32)
        }
        kernel_control_kind::KTIMER => {
            if !readable_kernel_pointer(request.target) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let was_active = unsafe { KeCancelTimer(request.target as *mut c_void) };
            let dpc_removed = if request.auxiliary != 0 {
                if !readable_kernel_pointer(request.auxiliary) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                unsafe { KeRemoveQueueDpc(request.auxiliary as *mut c_void) }
            } else {
                0
            };
            Ok((was_active != 0 || dpc_removed != 0) as u32)
        }
        kernel_control_kind::IO_TIMER => {
            crate::tables::stop_io_timer(request.target, request.auxiliary)
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

fn remove_debug_callback(request: &KernelControlRequest) -> Result<u32, NTSTATUS> {
    if !valid_kernel_pointer(request.target, 1) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    crate::tables::remove_debug_callback_by_routine(request.kind, request.target)?;
    Ok(1)
}

pub fn handle_minifilter_control(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = MinifilterControlRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != MinifilterControlRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let filter_name = if request.filter_name_len != 0 {
        let len = request.filter_name_len as usize;
        if len >= request.filter_name.len()
            || request.filter_name[len..].iter().any(|unit| *unit != 0)
            || request.filter_name[..len].contains(&0)
            || core::char::decode_utf16(request.filter_name[..len].iter().copied())
                .any(|character| character.is_err())
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Some(UNICODE_STRING {
            Length: (len * 2) as u16,
            MaximumLength: (len * 2) as u16,
            Buffer: request.filter_name.as_ptr() as *mut u16,
        })
    } else {
        None
    };
    let result = match request.action {
        minifilter_action::DISABLE => {
            if let Some(name) = filter_name {
                let status = unsafe { crate::flt::unload_filter(&name) };
                if status >= 0 {
                    return finish_minifilter_control(request.action, 1);
                }
                if request.filter_object != 0 {
                    crate::tables::unregister_minifilter(request.filter_object)?;
                    1
                } else {
                    return Err(status);
                }
            } else {
                crate::tables::unregister_minifilter(request.filter_object)?;
                1
            }
        }
        minifilter_action::ENABLE => {
            let name = filter_name.ok_or(STATUS_INVALID_PARAMETER)?;
            let status = unsafe { crate::flt::load_filter(&name) };
            if status < 0 {
                return Err(status);
            }
            1
        }
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    finish_minifilter_control(request.action, result)
}

fn finish_minifilter_control(action: u32, result: u32) -> Result<Vec<u8>, NTSTATUS> {
    let response = MinifilterControlResponse {
        action,
        result,
        reserved: 0,
    };
    let mut out = PayloadBuf::new(MinifilterControlResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}

pub fn handle_kernel_control(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let Some(request) = KernelControlRequest::decode(payload) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if payload.len() != KernelControlRequest::SIZE
        || request.flags != 0
        || request.reserved != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let detail = match request.action {
        kernel_control_action::REMOVE_NOTIFY_CALLBACK => remove_notify_callback(&request)?,
        kernel_control_action::REMOVE_KERNEL_TIMER => remove_kernel_timer(&request)?,
        kernel_control_action::REMOVE_DEBUG_CALLBACK => remove_debug_callback(&request)?,
        kernel_control_action::DISABLE_DISPATCH => disable_dispatch(&request)?,
        kernel_control_action::ENABLE_DISPATCH => enable_dispatch(&request)?,
        kernel_control_action::REMOVE_HOTKEY => {
            crate::tables::remove_hotkey_by_object(request.target)?;
            1
        }
        kernel_control_action::REMOVE_WFP_CALLOUT => {
            let id = u32::try_from(request.target).map_err(|_| STATUS_INVALID_PARAMETER)?;
            crate::tables::remove_wfp_callout(id, request.auxiliary)?
        }
        kernel_control_action::SET_DEFENDER_BLOCK_RULES => {
            if request.kind != 0 || request.auxiliary != 0 || request.target > 1 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            crate::intercept::set_defender_block_rules(request.target != 0);
            1
        }
        kernel_control_action::SET_OBJECT_CALLBACK_ENABLED => {
            if request.kind != 0 || request.auxiliary > 1 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            crate::tables::set_object_callback_enabled(request.target, request.auxiliary != 0)?
        }
        kernel_control_action::REMOVE_OBJECT_CALLBACK => {
            if request.kind != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            crate::tables::remove_object_callback(request.target, request.auxiliary)?
        }
        kernel_control_action::SUSPEND_THREAD => {
            if request.kind != 0 || request.auxiliary != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let tid = u32::try_from(request.target).map_err(|_| STATUS_INVALID_PARAMETER)?;
            crate::process::set_thread_suspend_state(tid, true)?
        }
        kernel_control_action::RESUME_THREAD => {
            if request.kind != 0 || request.auxiliary != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let tid = u32::try_from(request.target).map_err(|_| STATUS_INVALID_PARAMETER)?;
            crate::process::set_thread_suspend_state(tid, false)?
        }
        kernel_control_action::DISABLE_NOTIFY_CALLBACK => {
            crate::tables::set_notify_callback_enabled(
                request.kind,
                request.target,
                request.auxiliary,
                false,
            )?
        }
        kernel_control_action::ENABLE_NOTIFY_CALLBACK => {
            crate::tables::set_notify_callback_enabled(
                request.kind,
                request.target,
                request.auxiliary,
                true,
            )?
        }
        kernel_control_action::DELETE_LEGACY_FILTER => {
            if request.kind != 0 || request.auxiliary != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            crate::tables::delete_legacy_filter(request.target)?
        }
        kernel_control_action::REMOVE_GUI_HOOK => {
            crate::tables::remove_gui_object(request.kind, request.target, request.auxiliary)?
        }
        kernel_control_action::SET_WFP_CALLOUT_ENABLED => {
            if request.kind > 1 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let callout_id =
                u32::try_from(request.target).map_err(|_| STATUS_INVALID_PARAMETER)?;
            crate::tables::set_wfp_callout_enabled(
                callout_id,
                request.auxiliary,
                request.kind != 0,
            )?
        }
        kernel_control_action::SET_NDIS_FILTER_BYPASS => {
            if request.kind > 1 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            crate::tables::set_ndis_filter_bypassed(
                request.target,
                request.auxiliary,
                request.kind != 0,
            )?
        }
        _ => return Err(STATUS_NOT_SUPPORTED),
    };
    let response = KernelControlResponse {
        action: request.action,
        kind: request.kind,
        detail,
        reserved: 0,
    };
    let mut out = PayloadBuf::new(KernelControlResponse::SIZE)?;
    out.push_struct(&response)?;
    out.finish()
}
