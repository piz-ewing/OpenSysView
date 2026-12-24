//! 全局双模式底层操作表。
//!
//! 用户模式与内核模式的差异只存在于 `SysOps` 的实现内部：
//! - 用户模式：`with_memory` 作用域内打开一次进程句柄，闭包返回时自动关闭；
//! - 内核模式：每次读写通过 `driver_control::with_driver` 发一次 IOCTL，
//!   由驱动内部根据 `pid == 0`（内核地址空间）或 `pid != 0`（目标进程）路由。
//!
//! 调用方只传 `pid`、地址和访问权限，不关心当前使用哪套后端实现。

use crate::application::error::{BackendError, KernelError};
use crate::windows::Handle;
use crate::windows::kernel::driver_control;
use arc_swap::ArcSwap;
use std::sync::{Arc, LazyLock};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemAccess {
    Read,
    ReadWrite,
}

impl MemAccess {
    fn writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// 一次内存访问会话内的读写视图。
///
/// 视图只在 `with_memory` 的闭包执行期间有效；底层句柄由 `SysOps` 在作用域结束时释放。
pub(crate) trait MemoryView: Sync {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<usize, KernelError>;
    fn write(&self, address: u64, data: &[u8]) -> Result<usize, KernelError>;
}

/// 存在用户层/内核层两套实现的公共系统操作集合。
pub(crate) trait SysOps: Send + Sync {
    fn with_memory_raw(
        &self,
        pid: u32,
        access: MemAccess,
        f: &mut dyn FnMut(&dyn MemoryView),
    ) -> Result<(), KernelError>;
}

struct UserMemoryView<'a> {
    handle: &'a Handle,
    access: MemAccess,
}

impl MemoryView for UserMemoryView<'_> {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<usize, KernelError> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                self.handle.0,
                address as *const _,
                buffer.as_mut_ptr() as *mut _,
                buffer.len(),
                &mut read,
            )
        };
        if ok == 0 {
            return Err(KernelError::Backend(BackendError::Io {
                operation: "ReadProcessMemory",
                source: std::io::Error::last_os_error(),
            }));
        }
        Ok(read)
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<usize, KernelError> {
        if !self.access.writable() {
            return Err(KernelError::ReadOnly);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        let ok = unsafe {
            WriteProcessMemory(
                self.handle.0,
                address as *const _,
                data.as_ptr() as *const _,
                data.len(),
                &mut written,
            )
        };
        if ok == 0 {
            return Err(KernelError::Backend(BackendError::Io {
                operation: "WriteProcessMemory",
                source: std::io::Error::last_os_error(),
            }));
        }
        Ok(written)
    }
}

/// 用户模式：无状态；每次 `with_memory` 在栈上打开进程句柄，作用域结束自动关闭。
pub(crate) struct UserOps;

impl SysOps for UserOps {
    fn with_memory_raw(
        &self,
        pid: u32,
        access: MemAccess,
        f: &mut dyn FnMut(&dyn MemoryView),
    ) -> Result<(), KernelError> {
        if pid == 0 {
            return Err(KernelError::KernelModeRequired);
        }
        let desired_access = match access {
            MemAccess::Read => PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            MemAccess::ReadWrite => {
                PROCESS_VM_READ
                    | PROCESS_VM_WRITE
                    | PROCESS_VM_OPERATION
                    | PROCESS_QUERY_LIMITED_INFORMATION
            }
        };
        let handle =
            Handle::new(unsafe { OpenProcess(desired_access, 0, pid) }).map_err(|error| {
                KernelError::Backend(BackendError::Win32 {
                    api: "OpenProcess",
                    code: error.raw_os_error().unwrap_or(0) as u32,
                })
            })?;
        let view = UserMemoryView {
            handle: &handle,
            access,
        };
        f(&view);
        Ok(())
    }
}

struct KernelMemoryView {
    pid: u32,
    access: MemAccess,
}

impl MemoryView for KernelMemoryView {
    fn read(&self, address: u64, buffer: &mut [u8]) -> Result<usize, KernelError> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let bytes = driver_control::with_driver(|driver| {
            driver.read_memory(self.pid, address, buffer.len())
        })?;
        let copied = bytes.len().min(buffer.len());
        buffer[..copied].copy_from_slice(&bytes[..copied]);
        Ok(copied)
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<usize, KernelError> {
        if !self.access.writable() {
            return Err(KernelError::ReadOnly);
        }
        if data.is_empty() {
            return Ok(0);
        }
        driver_control::with_driver(|driver| driver.write_memory(self.pid, address, data))?;
        Ok(data.len())
    }
}

/// 内核模式：无状态；每次读写通过 `DriverControl` 发一次 IOCTL。
pub(crate) struct KernelOps;

impl SysOps for KernelOps {
    fn with_memory_raw(
        &self,
        pid: u32,
        access: MemAccess,
        f: &mut dyn FnMut(&dyn MemoryView),
    ) -> Result<(), KernelError> {
        let view = KernelMemoryView { pid, access };
        f(&view);
        Ok(())
    }
}

static SYS_OPS: LazyLock<ArcSwap<Box<dyn SysOps>>> =
    LazyLock::new(|| ArcSwap::from_pointee(Box::new(UserOps) as Box<dyn SysOps>));

pub(crate) fn with_memory<R>(
    pid: u32,
    access: MemAccess,
    f: impl FnOnce(&dyn MemoryView) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    let ops = SYS_OPS.load();
    let mut output: Option<Result<R, KernelError>> = None;
    let mut f = Some(f);
    let mut call = |view: &dyn MemoryView| {
        if let Some(f) = f.take() {
            output = Some(f(view));
        }
    };
    ops.with_memory_raw(pid, access, &mut call)?;
    output.unwrap_or_else(|| Err(KernelError::Protocol("memory scope was not entered".into())))
}

pub(crate) fn read_memory(pid: u32, address: u64, buffer: &mut [u8]) -> Result<usize, KernelError> {
    with_memory(pid, MemAccess::Read, |memory| memory.read(address, buffer))
}

pub(crate) fn write_memory(pid: u32, address: u64, data: &[u8]) -> Result<usize, KernelError> {
    with_memory(pid, MemAccess::ReadWrite, |memory| {
        memory.write(address, data)
    })
}

/// 进入内核模式：先连接驱动，成功后整体替换为内核实现。
#[allow(dead_code)]
pub(crate) fn enter_kernel_mode() -> Result<(), KernelError> {
    driver_control::connect()?;
    SYS_OPS.store(Arc::new(Box::new(KernelOps) as Box<dyn SysOps>));
    Ok(())
}

/// 退出内核模式：先切回用户实现，再在后台等待在途 IOCTL 排空并卸载驱动。
#[allow(dead_code)]
pub(crate) fn exit_kernel_mode() {
    SYS_OPS.store(Arc::new(Box::new(UserOps) as Box<dyn SysOps>));
    driver_control::request_disconnect();
    std::thread::spawn(|| {
        if let Err(error) = driver_control::disconnect_and_unload() {
            log::warn!("DriverControl::disconnect_and_unload 失败：{error}");
        }
    });
}
