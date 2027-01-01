use crate::util::object_attributes;
use alloc::vec::Vec;
use opensysview_proto::{ForceDeleteFileRequest, ProtoStruct};
use wdk_sys::ntddk::{ZwClose, ZwSetInformationFile};
use wdk_sys::{
    FILE_DISPOSITION_INFORMATION_EX, IO_STATUS_BLOCK, NTSTATUS, UNICODE_STRING,
};

extern "system" {
    fn IoCreateFileEx(
        file_handle: *mut wdk_sys::HANDLE,
        desired_access: u32,
        object_attributes: *mut core::ffi::c_void,
        io_status_block: *mut IO_STATUS_BLOCK,
        allocation_size: *mut i64,
        file_attributes: u32,
        share_access: u32,
        disposition: u32,
        create_options: u32,
        ea_buffer: *mut core::ffi::c_void,
        ea_length: u32,
        create_file_type: u32,
        internal_parameters: *mut core::ffi::c_void,
        options: u32,
        driver_context: *mut core::ffi::c_void,
    ) -> NTSTATUS;
}

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = 0xC000_00BA_u32 as i32;

const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const DELETE_ACCESS: u32 = 0x0001_0000;
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x0000_0007;
const FILE_OPEN: u32 = 0x0000_0001;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FILE_DISPOSITION_DELETE: u32 = 1;
const FILE_DISPOSITION_POSIX_SEMANTICS: u32 = 2;
const FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE: u32 = 16;
const FILE_DISPOSITION_INFORMATION_EX_CLASS: i32 = 64;
const IO_IGNORE_SHARE_ACCESS_CHECK: u32 = 0x0000_0800;

unsafe fn open_for_delete(
    name: *mut UNICODE_STRING,
    options: u32,
    handle: *mut wdk_sys::HANDLE,
    iosb: &mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    let mut attributes = object_attributes(
        name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        core::ptr::null_mut(),
    );
    unsafe {
        IoCreateFileEx(
            handle,
            DELETE_ACCESS
                | FILE_READ_ATTRIBUTES
                | FILE_WRITE_ATTRIBUTES
                | SYNCHRONIZE_ACCESS,
            &mut attributes as *mut _ as *mut core::ffi::c_void,
            iosb,
            core::ptr::null_mut(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ_WRITE_DELETE,
            FILE_OPEN,
            options,
            core::ptr::null_mut(),
            0,
            0,
            core::ptr::null_mut(),
            IO_IGNORE_SHARE_ACCESS_CHECK,
            core::ptr::null_mut(),
        )
    }
}

pub fn handle_force_delete(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if payload.len() != ForceDeleteFileRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request = ForceDeleteFileRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.flags != 0 || request.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let path_units = request
        .path
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(request.path.len());
    if path_units == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let path_units = path_units.min(u16::MAX as usize / 2);
    if path_units <= 4
        || request.path[0] != b'\\' as u16
        || request.path[1] != b'?' as u16
        || request.path[2] != b'?' as u16
        || request.path[3] != b'\\' as u16
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let is_ascii_letter = |unit: u16| {
        (unit >= b'A' as u16 && unit <= b'Z' as u16)
            || (unit >= b'a' as u16 && unit <= b'z' as u16)
    };
    let is_drive = is_ascii_letter(request.path[4]) && request.path[5] == b':' as u16;
    if is_drive && (path_units == 6 || path_units == 7 && request.path[6] == b'\\' as u16) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if path_units == 8
        && request.path[4..8]
            .iter()
            .map(|unit| (*unit as u8).to_ascii_uppercase())
            .eq(b"UNC\\".iter().copied())
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut unicode = UNICODE_STRING {
        Length: (path_units * 2) as u16,
        MaximumLength: (path_units * 2) as u16,
        Buffer: request.path.as_ptr() as *mut u16,
    };
    let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
    let mut handle = core::ptr::null_mut();
    // Open the link itself rather than following a reparse target.
    let base_options =
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT;
    let status = unsafe {
        open_for_delete(&mut unicode, base_options, &mut handle, &mut iosb)
    };
    let status = if status == STATUS_FILE_IS_A_DIRECTORY {
        unsafe {
            open_for_delete(
                &mut unicode,
                base_options | FILE_DIRECTORY_FILE,
                &mut handle,
                &mut iosb,
            )
        }
    } else {
        status
    };
    if status < 0 || handle.is_null() {
        return Err(if status < 0 { status } else { STATUS_INVALID_PARAMETER });
    }
    let mut disposition = FILE_DISPOSITION_INFORMATION_EX {
        Flags: FILE_DISPOSITION_DELETE
            | FILE_DISPOSITION_POSIX_SEMANTICS
            | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
    };
    let set_status = unsafe {
        ZwSetInformationFile(
            handle,
            &mut iosb,
            (&mut disposition as *mut FILE_DISPOSITION_INFORMATION_EX).cast(),
            core::mem::size_of::<FILE_DISPOSITION_INFORMATION_EX>() as u32,
            FILE_DISPOSITION_INFORMATION_EX_CLASS,
        )
    };
    let close_status = unsafe { ZwClose(handle) };
    if set_status < 0 {
        return Err(set_status);
    }
    if close_status < 0 {
        return Err(close_status);
    }
    Ok(Vec::new())
}
