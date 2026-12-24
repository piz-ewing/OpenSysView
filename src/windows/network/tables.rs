//! 共享的类型化 TCP / UDP 端点表读取（GetExtendedTcpTable / GetExtendedUdpTable）。

use std::io;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};

#[derive(Clone, Copy)]
enum ExtendedTableKind {
    Tcp,
    Udp,
}

fn extended_table<T: Copy>(family: u32, kind: ExtendedTableKind) -> io::Result<Vec<T>> {
    let call = |buffer: *mut core::ffi::c_void, size: &mut u32| -> u32 {
        match kind {
            ExtendedTableKind::Tcp => unsafe {
                GetExtendedTcpTable(buffer, size, 1, family, TCP_TABLE_OWNER_PID_ALL, 0)
            },
            ExtendedTableKind::Udp => unsafe {
                GetExtendedUdpTable(buffer, size, 1, family, UDP_TABLE_OWNER_PID, 0)
            },
        }
    };
    let mut bytes = 0u32;
    let status = call(ptr::null_mut(), &mut bytes);
    if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if bytes == 0 {
        return Ok(Vec::new());
    }
    // u64 storage keeps both the table header and row array sufficiently aligned.
    let words = (bytes as usize).div_ceil(size_of::<u64>());
    let mut buffer = vec![0u64; words];
    let mut capacity = (words * size_of::<u64>()) as u32;
    let status = call(buffer.as_mut_ptr().cast(), &mut capacity);
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let count = unsafe { ptr::read_unaligned(buffer.as_ptr().cast::<u32>()) as usize };
    let rows = unsafe {
        std::slice::from_raw_parts(
            buffer
                .as_ptr()
                .cast::<u8>()
                .add(size_of::<u32>())
                .cast::<T>(),
            count,
        )
    };
    Ok(rows.to_vec())
}

pub(crate) fn tcp_table<T: Copy>(family: u32) -> io::Result<Vec<T>> {
    extended_table(family, ExtendedTableKind::Tcp)
}

pub(crate) fn udp_table<T: Copy>(family: u32) -> io::Result<Vec<T>> {
    extended_table(family, ExtendedTableKind::Udp)
}
