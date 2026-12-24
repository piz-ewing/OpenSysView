#![allow(non_snake_case)]
//! 共享的 ntdll 调用封装：统一调用约定与 NTSTATUS 常量，底层使用 windows-sys Wdk 导出。

use std::ffi::c_void;
use windows_sys::Win32::Foundation::HANDLE;

pub(crate) unsafe fn NtQuerySystemInformation(
    class: u32,
    info: *mut c_void,
    len: u32,
    returned: *mut u32,
) -> i32 {
    unsafe {
        windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation(
            class as i32,
            info,
            len,
            returned,
        )
    }
}

pub(crate) unsafe fn NtQueryObject(
    handle: HANDLE,
    class: u32,
    info: *mut c_void,
    len: u32,
    returned: *mut u32,
) -> i32 {
    unsafe {
        windows_sys::Wdk::Foundation::NtQueryObject(handle, class as i32, info, len, returned)
    }
}

pub(crate) unsafe fn NtQueryInformationProcess(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32 {
    unsafe {
        windows_sys::Wdk::System::Threading::NtQueryInformationProcess(
            process_handle,
            process_information_class as i32,
            process_information,
            process_information_length,
            return_length,
        )
    }
}

pub(crate) unsafe fn NtQueryInformationThread(
    thread_handle: HANDLE,
    thread_information_class: u32,
    thread_information: *mut c_void,
    thread_information_length: u32,
    return_length: *mut u32,
) -> i32 {
    unsafe {
        windows_sys::Wdk::System::Threading::NtQueryInformationThread(
            thread_handle,
            thread_information_class as i32,
            thread_information,
            thread_information_length,
            return_length,
        )
    }
}

pub(crate) unsafe fn NtDuplicateObject(
    source_process: HANDLE,
    source_handle: HANDLE,
    target_process: HANDLE,
    target_handle: *mut HANDLE,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> i32 {
    unsafe {
        windows_sys::Wdk::Storage::FileSystem::NtDuplicateObject(
            source_process,
            source_handle,
            target_process,
            target_handle,
            desired_access,
            handle_attributes,
            options,
        )
    }
}
