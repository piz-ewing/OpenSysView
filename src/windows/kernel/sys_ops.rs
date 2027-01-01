//! 全局双模式底层操作表。
//!
//! 用户模式与内核模式的差异只存在于 `SysOps` 的实现内部：
//! - 用户模式：`with_memory` 作用域内打开一次进程句柄，闭包返回时自动关闭；
//! - 内核模式：每次读写通过 `driver_control::with_driver` 发一次 IOCTL，
//!   由驱动内部根据 `pid == 0`（内核地址空间）或 `pid != 0`（目标进程）路由。
//!
//! 调用方只传 `pid`、地址和访问权限，不关心当前使用哪套后端实现。
//! 这里只放**用户层和内核层都有真实实现**的公共能力（虚拟内存读写、进程内存映射）；
//! 内核专属能力（PTE 翻译、物理内存读写等）留在 `DriverControl`，不要用返回
//! `KernelModeRequired` 的占位实现塞进 `SysOps`。

use crate::application::error::{BackendError, KernelError};
use crate::windows::Handle;
use crate::windows::kernel::driver_control;
use crate::windows::process::process_handles::{
    HandleEntry, list_process_handles, query_object_types,
};
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MemoryMapRegion {
    pub base_address: u64,
    pub allocation_base: u64,
    pub region_size: u64,
    pub allocation_protect: u32,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
    /// NT path returned by `GetMappedFileNameW` when running in user mode.
    pub mapped_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VadRegion {
    pub start_address: u64,
    pub size: u64,
    pub protection: u32,
    pub kind: u32,
    pub flags: u32,
}

/// 存在用户层/内核层两套真实实现的公共系统操作集合。
pub(crate) trait SysOps: Send + Sync {
    fn with_memory_raw(
        &self,
        pid: u32,
        access: MemAccess,
        f: &mut dyn FnMut(&dyn MemoryView),
    ) -> Result<(), KernelError>;

    fn query_memory_map(&self, pid: u32) -> Result<Vec<MemoryMapRegion>, KernelError>;

    fn query_process_vad(&self, pid: u32) -> Result<Vec<VadRegion>, KernelError>;

    fn query_process_handles(&self, pid: u32) -> Result<Vec<HandleEntry>, KernelError>;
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

    fn query_memory_map(&self, pid: u32) -> Result<Vec<MemoryMapRegion>, KernelError> {
        if pid == 0 {
            return Err(KernelError::KernelModeRequired);
        }
        let handle = Handle::new(unsafe {
            OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        })
        .map_err(|error| {
            KernelError::Backend(BackendError::Win32 {
                api: "OpenProcess",
                code: error.raw_os_error().unwrap_or(0) as u32,
            })
        })?;
        let mut regions = Vec::new();
        let mut mapped_cache: HashMap<usize, String> = HashMap::new();
        let mut address = 0usize;
        for _ in 0..100_000usize {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let written = unsafe {
                VirtualQueryEx(
                    handle.0,
                    address as *const std::ffi::c_void,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if written == 0 || mbi.RegionSize == 0 {
                break;
            }
            let base = mbi.BaseAddress as usize as u64;
            let mapped_path = if mbi.Type == windows_sys::Win32::System::Memory::MEM_IMAGE
                || mbi.Type == windows_sys::Win32::System::Memory::MEM_MAPPED
            {
                let allocation = mbi.AllocationBase as usize;
                if let Some(cached) = mapped_cache.get(&allocation) {
                    cached.clone()
                } else {
                    let mut buffer = vec![0u16; 1024];
                    let len = unsafe {
                        GetMappedFileNameW(
                            handle.0,
                            mbi.BaseAddress,
                            buffer.as_mut_ptr(),
                            buffer.len() as u32,
                        )
                    };
                    let path = if len > 0 {
                        String::from_utf16_lossy(&buffer[..(len as usize).min(buffer.len())])
                    } else {
                        String::new()
                    };
                    mapped_cache.insert(allocation, path.clone());
                    path
                }
            } else {
                String::new()
            };
            regions.push(MemoryMapRegion {
                base_address: base,
                allocation_base: mbi.AllocationBase as usize as u64,
                region_size: mbi.RegionSize as u64,
                allocation_protect: mbi.AllocationProtect,
                state: mbi.State,
                protect: mbi.Protect,
                kind: mbi.Type,
                mapped_path,
            });
            address = match (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) {
                Some(next) if next > address => next,
                _ => break,
            };
        }
        if regions.is_empty() {
            return Err(KernelError::Backend(BackendError::Win32 {
                api: "VirtualQueryEx",
                code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32,
            }));
        }
        Ok(regions)
    }

    fn query_process_vad(&self, pid: u32) -> Result<Vec<VadRegion>, KernelError> {
        use opensysview_proto::{vad_flags, vad_kind};
        use windows_sys::Win32::System::Memory::{MEM_FREE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE};
        let map = self.query_memory_map(pid)?;
        let mut regions = Vec::with_capacity(map.len());
        for region in map {
            if region.state == MEM_FREE || region.region_size == 0 {
                continue;
            }
            let kind = if region.kind == MEM_IMAGE {
                vad_kind::IMAGE
            } else if region.kind == MEM_MAPPED {
                vad_kind::MAPPED
            } else if region.kind == MEM_PRIVATE {
                vad_kind::PRIVATE
            } else {
                vad_kind::OTHER
            };
            let flags = if kind == vad_kind::PRIVATE {
                vad_flags::PRIVATE_MEMORY
            } else {
                0
            };
            regions.push(VadRegion {
                start_address: region.base_address,
                size: region.region_size,
                protection: region.protect,
                kind,
                flags,
            });
        }
        Ok(regions)
    }

    fn query_process_handles(&self, pid: u32) -> Result<Vec<HandleEntry>, KernelError> {
        if pid == 0 {
            return Err(KernelError::KernelModeRequired);
        }
        list_process_handles(pid).map_err(|error| {
            KernelError::Backend(BackendError::io("list process handles", error))
        })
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

    fn query_memory_map(&self, pid: u32) -> Result<Vec<MemoryMapRegion>, KernelError> {
        let entries = driver_control::with_driver(|driver| driver.query_process_memory_map(pid))?;
        Ok(entries
            .into_iter()
            .map(|entry| MemoryMapRegion {
                base_address: entry.base_address,
                allocation_base: entry.allocation_base,
                region_size: entry.region_size,
                allocation_protect: entry.allocation_protect,
                state: entry.state,
                protect: entry.protect,
                kind: entry.kind,
                mapped_path: String::new(),
            })
            .collect())
    }

    fn query_process_vad(&self, pid: u32) -> Result<Vec<VadRegion>, KernelError> {
        let entries = driver_control::with_driver(|driver| driver.query_process_vad(pid))?;
        Ok(entries
            .into_iter()
            .map(|entry| VadRegion {
                start_address: entry.start_address,
                size: entry.size,
                protection: entry.protection,
                kind: entry.kind,
                flags: entry.flags,
            })
            .collect())
    }

    fn query_process_handles(&self, pid: u32) -> Result<Vec<HandleEntry>, KernelError> {
        let entries = driver_control::with_driver(|driver| driver.query_process_handles(pid))?;
        let type_names = query_object_types();
        Ok(entries
            .into_iter()
            .map(|entry| {
                let kind = type_names
                    .get(&entry.type_index)
                    .cloned()
                    .unwrap_or_else(|| format!("Type #{}", entry.type_index));
                HandleEntry {
                    kind,
                    name: String::new(),
                    name_known: false,
                    handle: entry.handle,
                    access: entry.access,
                    attributes: entry.attributes,
                    object: entry.object,
                }
            })
            .collect())
    }
}

struct SysOpsSlot {
    current: ArcSwap<Box<dyn SysOps>>,
    #[cfg(test)]
    kernel_ops: std::sync::atomic::AtomicBool,
}

impl SysOpsSlot {
    fn new() -> Self {
        Self {
            current: ArcSwap::from_pointee(Box::new(UserOps) as Box<dyn SysOps>),
            #[cfg(test)]
            kernel_ops: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn install_user(&self) {
        self.current
            .store(Arc::new(Box::new(UserOps) as Box<dyn SysOps>));
        #[cfg(test)]
        self.kernel_ops
            .store(false, std::sync::atomic::Ordering::Release);
    }

    fn install_kernel(&self) {
        self.current
            .store(Arc::new(Box::new(KernelOps) as Box<dyn SysOps>));
        #[cfg(test)]
        self.kernel_ops
            .store(true, std::sync::atomic::Ordering::Release);
    }

    #[cfg(test)]
    fn is_user(&self) -> bool {
        !self.kernel_ops.load(std::sync::atomic::Ordering::Acquire)
    }

    fn with_memory<R>(
        &self,
        pid: u32,
        access: MemAccess,
        f: impl FnOnce(&dyn MemoryView) -> Result<R, KernelError>,
    ) -> Result<R, KernelError> {
        let ops = self.current.load();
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

    fn query_memory_map(&self, pid: u32) -> Result<Vec<MemoryMapRegion>, KernelError> {
        self.current.load().query_memory_map(pid)
    }

    fn query_process_vad(&self, pid: u32) -> Result<Vec<VadRegion>, KernelError> {
        self.current.load().query_process_vad(pid)
    }

    fn query_process_handles(&self, pid: u32) -> Result<Vec<HandleEntry>, KernelError> {
        self.current.load().query_process_handles(pid)
    }
}

static SYS_OPS: LazyLock<SysOpsSlot> = LazyLock::new(SysOpsSlot::new);

pub(crate) fn with_memory<R>(
    pid: u32,
    access: MemAccess,
    f: impl FnOnce(&dyn MemoryView) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    SYS_OPS.with_memory(pid, access, f)
}

pub(crate) fn read_memory(pid: u32, address: u64, buffer: &mut [u8]) -> Result<usize, KernelError> {
    with_memory(pid, MemAccess::Read, |memory| memory.read(address, buffer))
}

pub(crate) const MAX_PROCESS_MEMORY_READ: usize = 512 * 1024 * 1024;

/// 读取目标进程内存。用户态/内核态由 `SysOps` 路由，MCP、扫描器、转储与 UI 共用。
pub(crate) fn read_process_memory(
    pid: u32,
    address: u64,
    size: usize,
) -> Result<Vec<u8>, KernelError> {
    if size == 0 {
        return Ok(Vec::new());
    }
    if size > MAX_PROCESS_MEMORY_READ {
        return Err(KernelError::Backend(BackendError::OutOfRange {
            field: "size",
        }));
    }
    let mut buffer = vec![0u8; size];
    let read = read_memory(pid, address, &mut buffer)?;
    buffer.truncate(read);
    Ok(buffer)
}

pub(crate) fn write_memory(pid: u32, address: u64, data: &[u8]) -> Result<usize, KernelError> {
    with_memory(pid, MemAccess::ReadWrite, |memory| {
        memory.write(address, data)
    })
}

pub(crate) fn query_memory_map(pid: u32) -> Result<Vec<MemoryMapRegion>, KernelError> {
    SYS_OPS.query_memory_map(pid)
}

pub(crate) fn query_process_vad(pid: u32) -> Result<Vec<VadRegion>, KernelError> {
    SYS_OPS.query_process_vad(pid)
}

pub(crate) fn query_process_handles(pid: u32) -> Result<Vec<HandleEntry>, KernelError> {
    SYS_OPS.query_process_handles(pid)
}

fn enter_kernel_mode_with(
    slot: &SysOpsSlot,
    connect: impl FnOnce() -> Result<(), KernelError>,
) -> Result<(), KernelError> {
    connect()?;
    slot.install_kernel();
    Ok(())
}

fn activate_loaded_driver_with(
    slot: &SysOpsSlot,
    connected: bool,
    connect: impl FnOnce() -> Result<(), KernelError>,
) -> bool {
    if connected || connect().is_ok() {
        slot.install_kernel();
        true
    } else {
        false
    }
}

fn leave_kernel_mode_with(slot: &SysOpsSlot, request_disconnect: impl FnOnce()) {
    slot.install_user();
    request_disconnect();
}

/// 进入内核模式：先连接驱动，成功后整体替换为内核实现。
pub(crate) fn enter_kernel_mode() -> Result<(), KernelError> {
    enter_kernel_mode_with(&SYS_OPS, driver_control::connect)
}

/// 检测已加载的驱动并切换到内核实现；驱动不存在时保持用户态且不报错。
pub(crate) fn activate_loaded_driver() -> bool {
    activate_loaded_driver_with(
        &SYS_OPS,
        driver_control::is_connected(),
        driver_control::connect,
    )
}

/// 退出内核模式：先切回用户实现，再同步等待在途 IOCTL 排空并断开用户态端口。
///
/// 命令行卸载模式紧接着会执行 `sc stop`，必须在这里释放用户态连接句柄，
/// 避免驱动在 FilterUnloadCallback 之后仍因客户端端口引用而停留在 draining 状态。
pub(crate) fn exit_kernel_mode() {
    leave_kernel_mode_with(&SYS_OPS, || {
        if let Err(error) = driver_control::disconnect_and_unload() {
            log::warn!("DriverControl::disconnect_and_unload 失败：{error}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_ops_memory_map_enumerates_current_process() {
        let regions = UserOps
            .query_memory_map(std::process::id())
            .expect("current process memory map");
        assert!(!regions.is_empty());
        assert!(regions.iter().any(|region| {
            region.state == windows_sys::Win32::System::Memory::MEM_COMMIT
                && region.region_size > 0
        }));
        assert!(regions.windows(2).all(|pair| {
            pair[0].base_address.saturating_add(pair[0].region_size) <= pair[1].base_address
        }));
        assert!(
            regions
                .iter()
                .any(|region| !region.mapped_path.is_empty())
        );
    }

    #[test]
    fn user_ops_vad_query_returns_allocated_regions() {
        let regions = UserOps
            .query_process_vad(std::process::id())
            .expect("current process VADs");
        assert!(!regions.is_empty());
        assert!(regions.iter().all(|region| region.size > 0));
        assert!(regions.iter().any(|region| {
            matches!(
                region.kind,
                opensysview_proto::vad_kind::IMAGE | opensysview_proto::vad_kind::PRIVATE
            )
        }));
        assert!(regions.windows(2).all(|pair| {
            pair[0].start_address.saturating_add(pair[0].size) <= pair[1].start_address
        }));
    }

    #[test]
    fn user_ops_handle_query_returns_current_process_handles() {
        let entries = UserOps
            .query_process_handles(std::process::id())
            .expect("current process handles");
        assert!(!entries.is_empty());
        assert!(entries.iter().all(|entry| !entry.kind.is_empty()));
        assert!(entries.iter().any(|entry| entry.kind == "File"));
    }

    #[test]
    fn shared_process_memory_read_reads_current_process_and_rejects_oversized() {
        let pid = std::process::id();
        let marker = [0x5Au8, 0xC3, 0x11, 0x7E, 0x42];
        let bytes = read_process_memory(pid, marker.as_ptr() as u64, marker.len())
            .expect("shared process memory read");
        assert_eq!(bytes, marker);
        assert_eq!(
            read_process_memory(pid, marker.as_ptr() as u64, 0).unwrap(),
            Vec::<u8>::new()
        );
        assert!(matches!(
            read_process_memory(pid, marker.as_ptr() as u64, MAX_PROCESS_MEMORY_READ + 1),
            Err(KernelError::Backend(BackendError::OutOfRange {
                field: "size"
            }))
        ));
    }

    #[test]
    fn shared_process_memory_read_and_write_support_unaligned_addresses() {
        let pid = std::process::id();
        let mut marker = [0x10u8, 0x20, 0x30, 0x40, 0x50];
        let unaligned = marker.as_mut_ptr().wrapping_add(1) as u64;
        assert_eq!(
            write_memory(pid, unaligned, &[0xAA, 0xBB, 0xCC]).expect("unaligned write"),
            3
        );
        assert_eq!(
            read_process_memory(pid, unaligned, 3).expect("unaligned read"),
            vec![0xAA, 0xBB, 0xCC]
        );
        assert_eq!(marker, [0x10, 0xAA, 0xBB, 0xCC, 0x50]);
    }

    #[test]
    fn mode_switch_failure_keeps_user_ops_and_exit_restores_user_ops() {
        let slot = SysOpsSlot::new();
        assert!(slot.is_user());
        assert!(matches!(
            enter_kernel_mode_with(&slot, || Err(KernelError::DriverNotConnected)),
            Err(KernelError::DriverNotConnected)
        ));
        assert!(slot.is_user());
        let pid = std::process::id();
        assert!(slot.query_memory_map(pid).is_ok());
        assert!(matches!(
            slot.query_memory_map(0),
            Err(KernelError::KernelModeRequired)
        ));

        enter_kernel_mode_with(&slot, || Ok(())).expect("enter kernel ops");
        assert!(!slot.is_user());
        let disconnected = std::cell::Cell::new(false);
        leave_kernel_mode_with(&slot, || {
            assert!(slot.is_user(), "user ops must be installed before disconnect");
            disconnected.set(true);
        });
        assert!(disconnected.get());
        assert!(slot.is_user());
        assert!(slot.query_memory_map(pid).is_ok());
        assert!(matches!(
            slot.query_memory_map(0),
            Err(KernelError::KernelModeRequired)
        ));

        enter_kernel_mode_with(&slot, || Ok(())).expect("re-enter kernel ops");
        assert!(!slot.is_user());

        let other = SysOpsSlot::new();
        assert!(!activate_loaded_driver_with(&other, false, || {
            Err(KernelError::DriverNotConnected)
        }));
        assert!(other.is_user());
        assert!(!activate_loaded_driver_with(&other, false, || {
            Err(KernelError::VersionMismatch { app: 1, driver: 2 })
        }));
        assert!(other.is_user());
        assert!(activate_loaded_driver_with(&other, false, || Ok(())));
        assert!(!other.is_user());

        let connected = SysOpsSlot::new();
        assert!(activate_loaded_driver_with(&connected, true, || {
            panic!("must not reconnect an already connected driver")
        }));
        assert!(!connected.is_user());
    }
}
