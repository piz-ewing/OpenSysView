//! 用户态设备 IOCTL 调用（IOCTL 测试窗口使用）。

use crate::application::error::BackendError;
use crate::windows::{Handle, wide};
use std::ptr;

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

pub struct IoctlOutput {
    pub bytes_returned: u32,
    pub output: Vec<u8>,
}

fn normalize_device_path(device: &str) -> String {
    let device = device.trim();
    if device.starts_with(r"\Device\") {
        format!(r"\\?\GLOBALROOT{device}")
    } else {
        device.to_owned()
    }
}

pub fn send_ioctl(
    device: &str,
    code: u32,
    input: &[u8],
    output_len: usize,
) -> Result<IoctlOutput, BackendError> {
    let path = normalize_device_path(device);
    let wide_path = wide(&path);
    let raw = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    let handle = Handle::new(raw).map_err(|error| BackendError::io("open device", error))?;
    let mut output = vec![0u8; output_len.min(16 * 1024 * 1024)];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            code,
            if input.is_empty() {
                ptr::null()
            } else {
                input.as_ptr().cast()
            },
            input.len() as u32,
            if output.is_empty() {
                ptr::null_mut()
            } else {
                output.as_mut_ptr().cast()
            },
            output.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(BackendError::last_os("DeviceIoControl"));
    }
    let used = (returned as usize).min(output.len());
    output.truncate(used);
    Ok(IoctlOutput {
        bytes_returned: returned,
        output,
    })
}
