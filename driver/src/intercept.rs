use crate::util::WideBuf;
use crate::{exports, monitor, rules};
use core::ffi::{c_char, c_void};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicPtr, Ordering};
use opensysview_proto::{capability, file_set_info_op, rule_domain};
use wdk_sys::ntddk::{
    CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx, CmRegisterCallbackEx,
    CmUnRegisterCallback, ExFreePool, IoGetCurrentProcess, ObRegisterCallbacks, ObUnRegisterCallbacks,
    ObfDereferenceObject, PsGetProcessId, PsGetProcessStartKey, PsGetThreadProcessId,
    PsLookupProcessByProcessId, PsRemoveLoadImageNotifyRoutine, PsSetCreateProcessNotifyRoutineEx,
    PsSetLoadImageNotifyRoutine, SeLocateProcessImageName,
};
use wdk_sys::{
    HANDLE, LARGE_INTEGER, NTSTATUS, PCUNICODE_STRING, PEPROCESS, PIMAGE_INFO, POBJECT_TYPE,
    POB_PRE_OPERATION_INFORMATION, PPS_CREATE_NOTIFY_INFO, PUNICODE_STRING,
    REG_DELETE_KEY_INFORMATION, REG_DELETE_VALUE_KEY_INFORMATION,
    REG_SET_INFORMATION_KEY_INFORMATION, REG_SET_VALUE_KEY_INFORMATION, UNICODE_STRING,
    OB_CALLBACK_REGISTRATION, OB_OPERATION_REGISTRATION,
};

const STATUS_SUCCESS: NTSTATUS = 0;
const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as i32;

const FILE_PATH_UNITS: usize = 260;
const IMAGE_NAME_BYTES: usize = 15;
const OB_OPERATION_HANDLE_CREATE: u32 = 0x1;
const OB_OPERATION_HANDLE_DUPLICATE: u32 = 0x2;
const OB_REGISTRATION_VERSION: u16 = 0x0100;
const FLT_FILE_NAME_NORMALIZED_QUERY_DEFAULT: u32 = 0x0000_0101;
const FLT_PREOP_SUCCESS_NO_CALLBACK: i32 = 1;
const FLT_PREOP_COMPLETE: i32 = 4;
const IRP_PAGING_IO: u32 = 0x2;
const IRP_SYNCHRONOUS_PAGING_IO: u32 = 0x40;
const FILE_INFORMATION_CLASS_BASIC: i32 = 4;
const FILE_INFORMATION_CLASS_RENAME: i32 = 10;
const FILE_INFORMATION_CLASS_DISPOSITION: i32 = 13;
const FILE_INFORMATION_CLASS_ALLOCATION: i32 = 19;
const FILE_INFORMATION_CLASS_END_OF_FILE: i32 = 20;
const FILE_INFORMATION_CLASS_VALID_DATA_LENGTH: i32 = 39;
const FILE_INFORMATION_CLASS_RENAME_BYPASS: i32 = 56;
const FILE_INFORMATION_CLASS_DISPOSITION_EX: i32 = 64;
const FILE_INFORMATION_CLASS_RENAME_EX: i32 = 65;
const FILE_INFORMATION_CLASS_RENAME_EX_BYPASS: i32 = 66;
const FILE_INFORMATION_CLASS_LINK: i32 = 11;
const FILE_INFORMATION_CLASS_LINK_EX: i32 = 72;
const FILE_INFORMATION_CLASS_LINK_EX_BYPASS: i32 = 73;
const FILE_ATTRIBUTE_HIDDEN_VALUE: u32 = 0x2;
const FILE_DELETE_ON_CLOSE_OPTION: u32 = 0x1000;
const FILE_DISPOSITION_DELETE_FLAG: u32 = 0x1;
const SECTION_SYNC_TYPE_CREATE_SECTION: i32 = 1;
const PAGE_EXECUTE_PROTECTIONS: u32 = 0x10 | 0x20 | 0x40 | 0x80;

static PROCESS_NOTIFY: AtomicBool = AtomicBool::new(false);
static IMAGE_NOTIFY: AtomicBool = AtomicBool::new(false);
static HANDLE_CALLBACKS: AtomicBool = AtomicBool::new(false);
static REGISTRY_CALLBACK: AtomicBool = AtomicBool::new(false);
static FILE_OPS_READY: AtomicBool = AtomicBool::new(false);
static DEFENDER_BLOCK_RULES: AtomicBool = AtomicBool::new(false);
static PROCESS_IMAGE_NAME_FN: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static THREAD_PROCESS_FN: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static OB_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static CM_COOKIE: AtomicI64 = AtomicI64::new(0);

type PsGetProcessImageFileNameFn = unsafe extern "system" fn(PEPROCESS) -> *const c_char;
type PsGetThreadProcessFn = unsafe extern "system" fn(*mut c_void) -> PEPROCESS;

extern "C" {
    fn OsvKernelReadCopy(destination: *mut c_void, source: *const c_void, length: u32) -> NTSTATUS;
    fn OsvProbeReadCopy(destination: *mut c_void, source: *const c_void, length: u32) -> NTSTATUS;
}

extern "system" {
    static mut PsProcessType: *mut POBJECT_TYPE;
    static mut PsThreadType: *mut POBJECT_TYPE;

    fn FltGetRequestorProcess(callback_data: *mut c_void) -> PEPROCESS;
    fn FltGetFileNameInformation(
        callback_data: *mut c_void,
        options: u32,
        file_name_information: *mut *mut FltFileNameInformation,
    ) -> NTSTATUS;
    fn FltReleaseFileNameInformation(file_name_information: *mut FltFileNameInformation);
}

#[repr(C)]
struct FltCallbackData {
    flags: u32,
    _pad: u32,
    thread: *mut c_void,
    iopb: *mut c_void,
    io_status: [usize; 2],
    tag_data: *mut c_void,
    filter_context: [*mut c_void; 4],
    requestor_mode: i32,
    _pad2: i32,
}

#[repr(C)]
struct FltFileNameInformation {
    size: u16,
    names_parsed: u16,
    format: u32,
    name: UNICODE_STRING,
    volume: UNICODE_STRING,
    share: UNICODE_STRING,
    extension: UNICODE_STRING,
    stream: UNICODE_STRING,
    final_component: UNICODE_STRING,
    parent_dir: UNICODE_STRING,
}

const _: () = assert!(core::mem::size_of::<FltCallbackData>() == 88);
const _: () = assert!(core::mem::size_of::<FltFileNameInformation>() == 120);

#[repr(C)]
struct FltSetFileInformationParams {
    length: u32,
    _pad0: u32,
    file_information_class: i32,
    _pad1: u32,
    _parent_of_target: *mut c_void,
    _anonymous: u64,
    info_buffer: *mut c_void,
}

#[repr(C)]
struct FltAcquireSectionParams {
    sync_type: i32,
    page_protection: u32,
    _output_information: *mut c_void,
    _flags: u32,
    _allocation_attributes: u32,
}

const _: () = assert!(core::mem::size_of::<FltSetFileInformationParams>() == 40);
const _: () = assert!(core::mem::size_of::<FltAcquireSectionParams>() == 24);

pub fn capabilities() -> u32 {
    let mut flags = 0u32;
    if FILE_OPS_READY.load(Ordering::Acquire) {
        flags |= capability::FILE_INTERCEPT;
    }
    if PROCESS_NOTIFY.load(Ordering::Acquire) {
        flags |= capability::PROCESS_INTERCEPT;
    }
    if IMAGE_NOTIFY.load(Ordering::Acquire) {
        flags |= capability::IMAGE_INTERCEPT;
    }
    if HANDLE_CALLBACKS.load(Ordering::Acquire) {
        flags |= capability::HANDLE_INTERCEPT;
    }
    if REGISTRY_CALLBACK.load(Ordering::Acquire) {
        flags |= capability::REGISTRY_INTERCEPT;
    }
    flags
}

fn current_process_identity() -> (PEPROCESS, u32, u64) {
    let process = unsafe { IoGetCurrentProcess() };
    let pid = unsafe { PsGetProcessId(process) as usize as u32 };
    let start_key = unsafe { PsGetProcessStartKey(process) };
    (process, pid, start_key)
}

fn process_image_name(process: PEPROCESS) -> [u8; 15] {
    let mut name = [0u8; 15];
    if process.is_null() {
        return name;
    }
    let pointer = PROCESS_IMAGE_NAME_FN.load(Ordering::Acquire);
    if pointer.is_null() {
        return name;
    }
    let function: PsGetProcessImageFileNameFn = unsafe { core::mem::transmute(pointer) };
    let source = unsafe { function(process) };
    if source.is_null() {
        return name;
    }
    let status = unsafe {
        OsvKernelReadCopy(
            name.as_mut_ptr().cast(),
            source.cast(),
            name.len() as u32,
        )
    };
    if status < 0 {
        name = [0u8; 15];
    }
    name
}

fn process_image_utf16(process: PEPROCESS, out: &mut [u16; FILE_PATH_UNITS]) -> usize {
    let name = process_image_name(process);
    let len = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len())
        .min(IMAGE_NAME_BYTES);
    for (index, byte) in name[..len].iter().enumerate() {
        out[index] = *byte as u16;
    }
    len
}

fn process_image_full_utf16(process: PEPROCESS, out: &mut [u16; FILE_PATH_UNITS]) -> usize {
    if process.is_null() || !crate::util::at_passive() {
        return 0;
    }
    let mut unicode_ptr: *mut UNICODE_STRING = null_mut();
    let status = unsafe { SeLocateProcessImageName(process, &mut unicode_ptr) };
    if status < 0 || unicode_ptr.is_null() {
        if !unicode_ptr.is_null() {
            unsafe {
                ExFreePool(unicode_ptr.cast());
            }
        }
        return 0;
    }
    let units = copy_unicode(unicode_ptr, out);
    unsafe {
        ExFreePool(unicode_ptr.cast());
    }
    units
}

fn process_image_path_utf16(process: PEPROCESS, out: &mut [u16; FILE_PATH_UNITS]) -> usize {
    let full = process_image_full_utf16(process, out);
    if full > 0 {
        full
    } else {
        process_image_utf16(process, out)
    }
}

pub(crate) fn lookup_process_identity(
    pid: u32,
    out: &mut [u16; FILE_PATH_UNITS],
) -> (u64, usize) {
    if pid == 0 || !crate::util::at_passive() {
        return (0, 0);
    }
    let mut process: PEPROCESS = null_mut();
    let status = unsafe {
        PsLookupProcessByProcessId(pid as usize as HANDLE, &mut process)
    };
    if status < 0 || process.is_null() {
        return (0, 0);
    }
    let start_key = unsafe { PsGetProcessStartKey(process) };
    let units = process_image_path_utf16(process, out);
    unsafe {
        ObfDereferenceObject(process.cast());
    }
    (start_key, units)
}

fn protected_image_name(name: &[u8]) -> bool {
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(name.len());
    let name = &name[..end];
    const PROTECTED: &[&[u8]] = &[
        b"System",
        b"smss.exe",
        b"csrss.exe",
        b"wininit.exe",
        b"services.exe",
        b"lsass.exe",
        b"winlogon.exe",
    ];
    PROTECTED
        .iter()
        .any(|candidate| candidate.len() == name.len() && candidate.eq_ignore_ascii_case(name))
}

fn is_protected_process(process: PEPROCESS, pid: u32, start_key: u64) -> bool {
    if pid <= 4 || crate::comm_port::is_active_client_identity(pid, start_key) {
        return true;
    }
    protected_image_name(&process_image_name(process))
}

fn copy_unicode(value: *const UNICODE_STRING, out: &mut [u16]) -> usize {
    if value.is_null() || out.is_empty() {
        return 0;
    }
    let (length, buffer) = unsafe { ((*value).Length as usize, (*value).Buffer) };
    if buffer.is_null() || length < 2 || !length.is_multiple_of(2) {
        return 0;
    }
    let units = (length / 2).min(out.len());
    let status = unsafe {
        OsvKernelReadCopy(
            out.as_mut_ptr().cast(),
            buffer.cast(),
            (units * 2) as u32,
        )
    };
    if status < 0 {
        0
    } else {
        units
    }
}

fn lookup_process_protection(pid: u32) -> (u64, bool) {
    let mut process: PEPROCESS = null_mut();
    let status = unsafe {
        PsLookupProcessByProcessId(pid as usize as HANDLE, &mut process)
    };
    if status < 0 || process.is_null() {
        return (0, pid <= 4);
    }
    let start_key = unsafe { PsGetProcessStartKey(process) };
    let protected = is_protected_process(process, pid, start_key);
    unsafe {
        ObfDereferenceObject(process.cast());
    }
    (start_key, protected)
}

fn file_path_from_callback_data(data: *mut FltCallbackData) -> ([u16; FILE_PATH_UNITS], usize) {
    let mut path = [0u16; FILE_PATH_UNITS];
    let mut info: *mut FltFileNameInformation = null_mut();
    let status = unsafe {
        FltGetFileNameInformation(
            data.cast(),
            FLT_FILE_NAME_NORMALIZED_QUERY_DEFAULT,
            &mut info,
        )
    };
    if status < 0 || info.is_null() {
        return (path, 0);
    }
    let units = copy_unicode(
        unsafe { core::ptr::addr_of!((*info).name) },
        &mut path,
    );
    unsafe {
        FltReleaseFileNameInformation(info);
    }
    (path, units)
}

fn set_file_block_status(data: *mut FltCallbackData) {
    unsafe {
        (*data).io_status[0] = STATUS_ACCESS_DENIED as u32 as usize;
        (*data).io_status[1] = 0;
    }
}

fn read_kernel_small(address: *mut c_void, out: &mut [u8]) -> bool {
    if address.is_null() || out.is_empty() {
        return false;
    }
    let kernel = address as usize >= 0xFFFF_8000_0000_0000;
    let status = unsafe {
        if kernel {
            OsvKernelReadCopy(out.as_mut_ptr().cast(), address.cast(), out.len() as u32)
        } else {
            OsvProbeReadCopy(out.as_mut_ptr().cast(), address.cast(), out.len() as u32)
        }
    };
    status >= 0
}

fn file_set_info_access(data: *mut FltCallbackData) -> u32 {
    let iopb = unsafe { (*data).iopb };
    if iopb.is_null() {
        return file_set_info_op::WRITE;
    }
    let params = unsafe {
        &*(iopb.cast::<u8>().add(24).cast::<FltSetFileInformationParams>())
    };
    match params.file_information_class {
        FILE_INFORMATION_CLASS_BASIC => {
            let mut attr = [0u8; 4];
            if params.length >= 36
                && !params.info_buffer.is_null()
                && read_kernel_small(
                    unsafe { params.info_buffer.cast::<u8>().add(32).cast() },
                    &mut attr,
                )
                && u32::from_le_bytes(attr) & FILE_ATTRIBUTE_HIDDEN_VALUE != 0
            {
                return file_set_info_op::HIDE;
            }
            file_set_info_op::WRITE
        }
        FILE_INFORMATION_CLASS_RENAME
        | FILE_INFORMATION_CLASS_RENAME_BYPASS
        | FILE_INFORMATION_CLASS_RENAME_EX
        | FILE_INFORMATION_CLASS_RENAME_EX_BYPASS => file_set_info_op::RENAME,
        FILE_INFORMATION_CLASS_DISPOSITION => {
            let mut value = [0u8; 1];
            if params.length >= 1
                && read_kernel_small(params.info_buffer, &mut value)
                && value[0] != 0
            {
                file_set_info_op::DELETE
            } else {
                file_set_info_op::WRITE
            }
        }
        FILE_INFORMATION_CLASS_DISPOSITION_EX => {
            let mut flags = [0u8; 4];
            if params.length >= 4
                && read_kernel_small(params.info_buffer, &mut flags)
                && u32::from_le_bytes(flags) & FILE_DISPOSITION_DELETE_FLAG != 0
            {
                file_set_info_op::DELETE
            } else {
                file_set_info_op::WRITE
            }
        }
        FILE_INFORMATION_CLASS_ALLOCATION
        | FILE_INFORMATION_CLASS_END_OF_FILE
        | FILE_INFORMATION_CLASS_VALID_DATA_LENGTH
        | FILE_INFORMATION_CLASS_LINK
        | FILE_INFORMATION_CLASS_LINK_EX
        | FILE_INFORMATION_CLASS_LINK_EX_BYPASS => file_set_info_op::WRITE,
        _ => file_set_info_op::WRITE,
    }
}

fn file_pre_operation(data: *mut c_void, domain: u32, access: u32) -> i32 {
    if data.is_null() || !crate::util::at_or_below_apc() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let data = data.cast::<FltCallbackData>();
    let requester = unsafe { FltGetRequestorProcess(data.cast()) };
    let (process, pid, start_key) = if requester.is_null() {
        current_process_identity()
    } else {
        (
            requester,
            unsafe { PsGetProcessId(requester) as usize as u32 },
            unsafe { PsGetProcessStartKey(requester) },
        )
    };
    if is_protected_process(process, pid, start_key) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let (path, path_units) = file_path_from_callback_data(data);
    let decision = rules::evaluate(
        domain,
        pid,
        start_key,
        &[],
        0,
        &path[..path_units],
        access,
    );
    monitor::record(
        domain,
        decision.action,
        decision.decision,
        pid,
        crate::util::current_tid() as u32,
        decision.rule_id,
        access,
        &path[..path_units],
        &[],
    );
    if decision.should_block() {
        set_file_block_status(data);
        return FLT_PREOP_COMPLETE;
    }
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

pub unsafe extern "system" fn pre_create(
    data: *mut c_void,
    _flt_objects: *mut c_void,
    _completion_context: *mut *mut c_void,
) -> i32 {
    let result = file_pre_operation(data, rule_domain::FILE_CREATE, 0);
    if result == FLT_PREOP_COMPLETE || data.is_null() {
        return result;
    }
    let callback = data.cast::<FltCallbackData>();
    let iopb = unsafe { (*callback).iopb };
    if !iopb.is_null() {
        let options = unsafe { *(iopb.cast::<u8>().add(32).cast::<u32>()) };
        if options & FILE_DELETE_ON_CLOSE_OPTION != 0 {
            return file_pre_operation(
                data,
                rule_domain::FILE_SET_INFO,
                file_set_info_op::DELETE,
            );
        }
    }
    result
}

pub unsafe extern "system" fn pre_read(
    data: *mut c_void,
    _flt_objects: *mut c_void,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() || !crate::util::at_or_below_apc() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let callback = data.cast::<FltCallbackData>();
    let iopb = unsafe { (*callback).iopb };
    if iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let irp_flags = unsafe { *(iopb.cast::<u32>()) };
    if irp_flags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO) != 0 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    file_pre_operation(data, rule_domain::FILE_READ, 0)
}

pub unsafe extern "system" fn pre_set_information(
    data: *mut c_void,
    _flt_objects: *mut c_void,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let access = file_set_info_access(data.cast::<FltCallbackData>());
    file_pre_operation(data, rule_domain::FILE_SET_INFO, access)
}

pub unsafe extern "system" fn pre_acquire_for_section(
    data: *mut c_void,
    _flt_objects: *mut c_void,
    _completion_context: *mut *mut c_void,
) -> i32 {
    if data.is_null() || !crate::util::at_or_below_apc() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let callback = data.cast::<FltCallbackData>();
    let iopb = unsafe { (*callback).iopb };
    if iopb.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let params = unsafe {
        &*(iopb.cast::<u8>().add(24).cast::<FltAcquireSectionParams>())
    };
    if params.sync_type != SECTION_SYNC_TYPE_CREATE_SECTION
        || params.page_protection & PAGE_EXECUTE_PROTECTIONS == 0
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let requester = unsafe { FltGetRequestorProcess(callback.cast()) };
    let (process, pid, start_key) = if requester.is_null() {
        current_process_identity()
    } else {
        (
            requester,
            unsafe { PsGetProcessId(requester) as usize as u32 },
            unsafe { PsGetProcessStartKey(requester) },
        )
    };
    if is_protected_process(process, pid, start_key) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let (path, path_units) = file_path_from_callback_data(callback);
    let decision = rules::evaluate(
        rule_domain::IMAGE_LOAD,
        pid,
        start_key,
        &[],
        pid,
        &path[..path_units],
        0,
    );
    if decision.should_block() {
        monitor::record(
            rule_domain::IMAGE_LOAD,
            decision.action,
            decision.decision,
            pid,
            crate::util::current_tid() as u32,
            decision.rule_id,
            0,
            &path[..path_units],
            &[],
        );
        set_file_block_status(callback);
        return FLT_PREOP_COMPLETE;
    }
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

pub fn set_defender_block_rules(enabled: bool) {
    DEFENDER_BLOCK_RULES.store(enabled, Ordering::Release);
    klog_warn!("intercept: defender block rules enabled={}", enabled);
}

fn path_basename_equals_ascii(path: &[u16], name: &[u8]) -> bool {
    let end = path.iter().rposition(|unit| *unit == 0).unwrap_or(path.len());
    let path = &path[..end];
    let Some(last_sep) = path
        .iter()
        .rposition(|unit| *unit == b'\\' as u16 || *unit == b'/' as u16)
    else {
        return path.len() == name.len()
            && path.iter().zip(name).all(|(unit, expected)| {
                *unit < 128 && (*unit as u8).eq_ignore_ascii_case(expected)
            });
    };
    let base = &path[last_sep + 1..];
    base.len() == name.len()
        && base.iter().zip(name).all(|(unit, expected)| {
            *unit < 128 && (*unit as u8).eq_ignore_ascii_case(expected)
        })
}

fn defender_blocked_image(path: &[u16]) -> bool {
    [
        b"MsMpEng.exe".as_slice(),
        b"NisSrv.exe".as_slice(),
        b"MpDefenderCoreService.exe".as_slice(),
    ]
    .iter()
    .any(|name| path_basename_equals_ascii(path, name))
}

unsafe extern "C" fn process_notify(
    _process: PEPROCESS,
    process_id: HANDLE,
    create_info: PPS_CREATE_NOTIFY_INFO,
) {
    if !crate::util::at_or_below_apc() {
        return;
    }
    let Some(info) = (unsafe { create_info.as_ref() }) else {
        return;
    };
    let mut path = [0u16; FILE_PATH_UNITS];
    let path_units = copy_unicode(
        info.ImageFileName,
        &mut path,
    );
    if path_units == 0 {
        return;
    }
    let parent_pid = info.ParentProcessId as usize as u32;
    if DEFENDER_BLOCK_RULES.load(Ordering::Acquire)
        && defender_blocked_image(&path[..path_units])
    {
        unsafe {
            (*create_info).CreationStatus = STATUS_ACCESS_DENIED;
        }
        return;
    }
    let (parent_start_key, parent_protected) = lookup_process_protection(parent_pid);
    if parent_protected {
        return;
    }
    let child_pid = process_id as usize as u32;
    let decision = rules::evaluate(
        rule_domain::PROCESS_CREATE,
        parent_pid,
        parent_start_key,
        &[],
        child_pid,
        &path[..path_units],
        0,
    );
    monitor::record(
        rule_domain::PROCESS_CREATE,
        decision.action,
        decision.decision,
        parent_pid,
        info.CreatingThreadId.UniqueThread as usize as u32,
        decision.rule_id,
        0,
        &path[..path_units],
        &[],
    );
    if decision.should_block() {
        unsafe {
            (*create_info).CreationStatus = STATUS_ACCESS_DENIED;
        }
    }
}

unsafe extern "C" fn load_image_notify(
    full_image_name: PUNICODE_STRING,
    process_id: HANDLE,
    _image_info: PIMAGE_INFO,
) {
    if !crate::util::at_or_below_apc() {
        return;
    }
    let pid = process_id as usize as u32;
    if pid <= 4 {
        return;
    }
    let mut path = [0u16; FILE_PATH_UNITS];
    let path_units = copy_unicode(full_image_name, &mut path);
    if path_units == 0 {
        return;
    }
    let (start_key, protected) = lookup_process_protection(pid);
    if protected {
        return;
    }
    let decision = rules::evaluate(
        rule_domain::IMAGE_LOAD,
        pid,
        start_key,
        &[],
        pid,
        &path[..path_units],
        0,
    );
    monitor::record(
        rule_domain::IMAGE_LOAD,
        decision.action,
        decision.decision,
        pid,
        crate::util::current_tid() as u32,
        decision.rule_id,
        0,
        &path[..path_units],
        &[],
    );
}

unsafe extern "C" fn ob_pre_operation(
    _registration_context: *mut c_void,
    operation_information: POB_PRE_OPERATION_INFORMATION,
) -> i32 {
    if !crate::util::at_or_below_apc() {
        return 0;
    }
    let Some(info) = (unsafe { operation_information.as_ref() }) else {
        return 0;
    };
    let (_, pid, start_key) = current_process_identity();
    if pid <= 4 || crate::comm_port::is_active_client_identity(pid, start_key) {
        return 0;
    }
    let parameters = unsafe { info.Parameters.as_mut() };
    let Some(parameters) = parameters else {
        return 0;
    };
    let desired = match info.Operation {
        OB_OPERATION_HANDLE_CREATE => {
            unsafe { &mut parameters.CreateHandleInformation.DesiredAccess }
        }
        OB_OPERATION_HANDLE_DUPLICATE => {
            unsafe { &mut parameters.DuplicateHandleInformation.DesiredAccess }
        }
        _ => return 0,
    };
    let access = *desired;
    let process_type = unsafe { *PsProcessType };
    let thread_type = unsafe { *PsThreadType };
    let (target_pid, target_process): (u32, PEPROCESS) =
        if info.ObjectType == process_type && !info.Object.is_null() {
            let process: PEPROCESS = info.Object.cast();
            (
                unsafe { PsGetProcessId(process) as usize as u32 },
                process,
            )
        } else if info.ObjectType == thread_type && !info.Object.is_null() {
            let target_pid =
                unsafe { PsGetThreadProcessId(info.Object.cast::<wdk_sys::_KTHREAD>()) as usize as u32 };
            let resolver = THREAD_PROCESS_FN.load(Ordering::Acquire);
            let process = if resolver.is_null() {
                null_mut()
            } else {
                let function: PsGetThreadProcessFn = unsafe { core::mem::transmute(resolver) };
                unsafe { function(info.Object) }
            };
            (target_pid, process)
        } else {
            return 0;
        };
    if target_pid <= 4 {
        return 0;
    }
    let mut target_path = [0u16; FILE_PATH_UNITS];
    let target_path_units = process_image_path_utf16(target_process, &mut target_path);
    let decision = rules::evaluate(
        rule_domain::HANDLE,
        pid,
        start_key,
        &[],
        target_pid,
        &target_path[..target_path_units],
        access,
    );
    monitor::record(
        rule_domain::HANDLE,
        decision.action,
        decision.decision,
        pid,
        crate::util::current_tid() as u32,
        decision.rule_id,
        access,
        &target_path[..target_path_units],
        &[],
    );
    if decision.should_block() {
        *desired = 0;
    } else if decision.should_strip() {
        *desired &= !decision.strip_mask;
    }
    0
}

fn registry_object_path(object: *mut c_void, value_name: *const UNICODE_STRING) -> ([u16; FILE_PATH_UNITS], usize) {
    let mut path = [0u16; FILE_PATH_UNITS];
    let mut units = 0usize;
    if object.is_null() {
        return (path, 0);
    }
    let cookie_part = CM_COOKIE.load(Ordering::Relaxed);
    let mut cookie = LARGE_INTEGER {
        QuadPart: cookie_part,
    };
    let mut object_id = 0u64;
    let mut object_name: PCUNICODE_STRING = core::ptr::null();
    let status = unsafe {
        CmCallbackGetKeyObjectIDEx(
            &mut cookie,
            object,
            &mut object_id,
            &mut object_name,
            0,
        )
    };
    if status >= 0 && !object_name.is_null() {
        units = copy_unicode(object_name, &mut path);
        unsafe {
            CmCallbackReleaseKeyObjectIDEx(object_name);
        }
    }
    if units > 0 && !value_name.is_null() {
        // Append "\\value" when the key path leaves room.
        let mut value = [0u16; 128];
        let value_units = copy_unicode(value_name, &mut value);
        if value_units > 0 && units + 1 + value_units <= path.len() {
            path[units] = b'\\' as u16;
            units += 1;
            path[units..units + value_units].copy_from_slice(&value[..value_units]);
            units += value_units;
        }
    }
    (path, units)
}

#[repr(C)]
struct RegCreateKeyInfoPrefix {
    complete_name: *const UNICODE_STRING,
    root_object: *mut c_void,
}

fn unicode_starts_registry(path: &[u16]) -> bool {
    const PREFIX: &[u8] = b"\\REGISTRY\\";
    path.len() >= PREFIX.len()
        && path
            .iter()
            .zip(PREFIX)
            .all(|(unit, expected)| {
                let unit = *unit;
                unit == *expected as u16 || (unit < 128 && (unit as u8).eq_ignore_ascii_case(expected))
            })
}

fn registry_create_path(argument2: *mut c_void) -> ([u16; FILE_PATH_UNITS], usize) {
    let mut path = [0u16; FILE_PATH_UNITS];
    let mut units = 0usize;
    let complete_name = unsafe { core::ptr::read_unaligned(argument2 as *const *const UNICODE_STRING) };
    let root_object = unsafe {
        core::ptr::read_unaligned(
            (argument2 as *const u8).add(core::mem::offset_of!(RegCreateKeyInfoPrefix, root_object))
                as *const *mut c_void,
        )
    };
    if !complete_name.is_null() {
        units = copy_unicode(complete_name, &mut path);
    }
    if units > 0 && unicode_starts_registry(&path[..units]) {
        return (path, units);
    }
    if !root_object.is_null() {
        let (root_path, root_units) = registry_object_path(root_object, core::ptr::null());
        if root_units > 0 {
            let mut complete_name_buf = [0u16; FILE_PATH_UNITS];
            let complete_units = if complete_name.is_null() {
                0
            } else {
                copy_unicode(complete_name, &mut complete_name_buf)
            };
            if let Some(combined_units) = opensysview_proto::join_registry_key_path(
                &root_path[..root_units],
                &complete_name_buf[..complete_units],
                &mut path,
            ) {
                return (path, combined_units);
            }
        }
    }
    (path, units)
}

unsafe extern "C" fn registry_notify(
    _callback_context: *mut c_void,
    argument1: *mut c_void,
    argument2: *mut c_void,
) -> NTSTATUS {
    if argument2.is_null() || !crate::util::at_or_below_apc() {
        return STATUS_SUCCESS;
    }
    let class = argument1 as usize as i32;
    let (object, value_name, create_path) = match class {
        0 => {
            let info = unsafe { &*(argument2 as *const REG_DELETE_KEY_INFORMATION) };
            (info.Object, core::ptr::null(), None)
        }
        1 => {
            let info = unsafe { &*(argument2 as *const REG_SET_VALUE_KEY_INFORMATION) };
            (info.Object, info.ValueName as *const UNICODE_STRING, None)
        }
        2 => {
            let info = unsafe { &*(argument2 as *const REG_DELETE_VALUE_KEY_INFORMATION) };
            (info.Object, info.ValueName as *const UNICODE_STRING, None)
        }
        3 => {
            let info = unsafe { &*(argument2 as *const REG_SET_INFORMATION_KEY_INFORMATION) };
            (info.Object, core::ptr::null(), None)
        }
        // RegNtPreCreateKey / RegNtPreCreateKeyEx: block creation explicitly too.
        10 | 26 => (
            core::ptr::null_mut(),
            core::ptr::null(),
            Some(registry_create_path(argument2)),
        ),
        _ => return STATUS_SUCCESS,
    };
    let (_, pid, start_key) = current_process_identity();
    if pid <= 4 || crate::comm_port::is_active_client_identity(pid, start_key) {
        return STATUS_SUCCESS;
    }
    let (path, path_units) = match create_path {
        Some(value) => value,
        None => registry_object_path(object, value_name),
    };
    let decision = rules::evaluate(
        rule_domain::REGISTRY,
        pid,
        start_key,
        &[],
        0,
        &path[..path_units],
        0,
    );
    monitor::record(
        rule_domain::REGISTRY,
        decision.action,
        decision.decision,
        pid,
        crate::util::current_tid() as u32,
        decision.rule_id,
        0,
        &path[..path_units],
        &[],
    );
    if decision.should_block() {
        STATUS_ACCESS_DENIED
    } else {
        STATUS_SUCCESS
    }
}

pub unsafe fn register(driver_object: wdk_sys::PDRIVER_OBJECT) {
    if !driver_object.is_null() {
        let image_name_fn = exports::resolve("PsGetProcessImageFileName");
        if !image_name_fn.is_null() {
            PROCESS_IMAGE_NAME_FN.store(image_name_fn, Ordering::Release);
        }
        let thread_process_fn = exports::resolve("PsGetThreadProcess");
        if !thread_process_fn.is_null() {
            THREAD_PROCESS_FN.store(thread_process_fn, Ordering::Release);
        }

        let status = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 0) };
        if status >= 0 {
            PROCESS_NOTIFY.store(true, Ordering::Release);
        } else {
            klog_warn!(
                "intercept: PsSetCreateProcessNotifyRoutineEx failed status=0x{:08X}",
                status as u32
            );
        }

        let status = unsafe { PsSetLoadImageNotifyRoutine(Some(load_image_notify)) };
        if status >= 0 {
            IMAGE_NOTIFY.store(true, Ordering::Release);
        } else {
            klog_warn!(
                "intercept: PsSetLoadImageNotifyRoutine failed status=0x{:08X}",
                status as u32
            );
        }

        let mut operations = [
            OB_OPERATION_REGISTRATION {
                ObjectType: unsafe { PsProcessType },
                Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
                PreOperation: Some(ob_pre_operation),
                PostOperation: None,
            },
            OB_OPERATION_REGISTRATION {
                ObjectType: unsafe { PsThreadType },
                Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
                PreOperation: Some(ob_pre_operation),
                PostOperation: None,
            },
        ];
        let altitude = WideBuf::<16>::from_str("321000");
        if let Some(altitude) = altitude {
            let altitude = altitude.as_unicode();
            let mut registration = OB_CALLBACK_REGISTRATION {
                Version: OB_REGISTRATION_VERSION,
                OperationRegistrationCount: operations.len() as u16,
                Altitude: altitude,
                RegistrationContext: null_mut(),
                OperationRegistration: operations.as_mut_ptr(),
            };
            let mut handle: *mut c_void = null_mut();
            let status = unsafe { ObRegisterCallbacks(&mut registration, &mut handle) };
            if status >= 0 && !handle.is_null() {
                OB_HANDLE.store(handle, Ordering::Release);
                HANDLE_CALLBACKS.store(true, Ordering::Release);
            } else {
                klog_warn!(
                    "intercept: ObRegisterCallbacks failed status=0x{:08X}",
                    status as u32
                );
            }
        }

        let altitude = WideBuf::<16>::from_str("385200");
        if let Some(altitude) = altitude {
            let altitude = altitude.as_unicode();
            let mut cookie = LARGE_INTEGER { QuadPart: 0 };
            let status = unsafe {
                CmRegisterCallbackEx(
                    Some(registry_notify),
                    &altitude,
                    driver_object.cast(),
                    null_mut(),
                    &mut cookie,
                    null_mut(),
                )
            };
            if status >= 0 {
                CM_COOKIE.store(cookie.QuadPart, Ordering::Release);
                REGISTRY_CALLBACK.store(true, Ordering::Release);
            } else {
                klog_warn!(
                    "intercept: CmRegisterCallbackEx failed status=0x{:08X}",
                    status as u32
                );
            }
        }
    }
    FILE_OPS_READY.store(true, Ordering::Release);
    klog_info!(
        "intercept: registered process={} image={} handle={} registry={}",
        PROCESS_NOTIFY.load(Ordering::Acquire),
        IMAGE_NOTIFY.load(Ordering::Acquire),
        HANDLE_CALLBACKS.load(Ordering::Acquire),
        REGISTRY_CALLBACK.load(Ordering::Acquire)
    );
}

pub fn forget_object_callback_handle(handle: u64) {
    let pointer = handle as *mut c_void;
    if OB_HANDLE
        .compare_exchange(pointer, null_mut(), Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        HANDLE_CALLBACKS.store(false, Ordering::Release);
    }
}

pub unsafe fn unregister() {
    FILE_OPS_READY.store(false, Ordering::Release);
    DEFENDER_BLOCK_RULES.store(false, Ordering::Release);
    if PROCESS_NOTIFY.swap(false, Ordering::AcqRel) {
        unsafe {
            let _ = PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 1);
        }
    }
    if IMAGE_NOTIFY.swap(false, Ordering::AcqRel) {
        unsafe {
            let _ = PsRemoveLoadImageNotifyRoutine(Some(load_image_notify));
        }
    }
    if HANDLE_CALLBACKS.swap(false, Ordering::AcqRel) {
        let handle = OB_HANDLE.swap(null_mut(), Ordering::AcqRel);
        if !handle.is_null() {
            unsafe {
                ObUnRegisterCallbacks(handle.cast());
            }
        }
    }
    if REGISTRY_CALLBACK.swap(false, Ordering::AcqRel) {
        let cookie = CM_COOKIE.swap(0, Ordering::AcqRel);
        unsafe {
            let _ = CmUnRegisterCallback(LARGE_INTEGER { QuadPart: cookie });
        }
    }
    PROCESS_IMAGE_NAME_FN.store(null_mut(), Ordering::Release);
    THREAD_PROCESS_FN.store(null_mut(), Ordering::Release);
}
