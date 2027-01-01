//! 内存编辑器的目标适配层：系统虚拟内存（进程或内核地址空间）、物理内存、文件与 Section。
//!
//! 系统虚拟内存交给全局 `sys_ops`（应用/内核模式都有实现）；用户/内核模式的差异由
//! `SysOps` 内部处理。物理内存是内核专属能力，走 `DriverControl`；文件与 Section 保持独立实现。

use crate::application::error::{AppError, ValidationError};
use crate::windows::kernel::driver_control::with_driver;
use crate::windows::kernel::sys_ops::{self, MemAccess};
use cpui::t;
use std::sync::Arc;

pub struct MemReadData {
    pub bytes: Vec<u8>,
    pub region: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemoryMode {
    System,
    Physical,
    File,
    Section,
}

#[derive(Default)]
pub(crate) struct BatchWriteOutcome {
    pub applied: Vec<u64>,
    pub error: Option<AppError>,
}

/// 将按字节编辑合并成连续区间，避免逐字节 seek / WriteProcessMemory。
fn coalesce_edit_runs(edits: &[(u64, u8)]) -> Vec<(u64, Vec<u8>, Vec<u64>)> {
    let mut ordered: Vec<(u64, u8)> = edits.to_vec();
    ordered.sort_unstable_by_key(|(address, _)| *address);
    let mut runs: Vec<(u64, Vec<u8>, Vec<u64>)> = Vec::new();
    for (address, value) in ordered {
        let extends_last = runs
            .last()
            .is_some_and(|(start, bytes, _)| address == start.saturating_add(bytes.len() as u64));
        if extends_last {
            if let Some((_, bytes, addresses)) = runs.last_mut() {
                bytes.push(value);
                addresses.push(address);
            }
        } else {
            runs.push((address, vec![value], vec![address]));
        }
    }
    runs
}

fn write_edit_runs(
    edits: &[(u64, u8)],
    mut writer: impl FnMut(u64, &[u8]) -> Result<usize, AppError>,
) -> BatchWriteOutcome {
    let mut outcome = BatchWriteOutcome::default();
    for (start, bytes, addresses) in coalesce_edit_runs(edits) {
        match writer(start, &bytes) {
            Ok(written) if written >= bytes.len() => outcome.applied.extend(addresses),
            Ok(written) => {
                let written = written.min(bytes.len());
                outcome.applied.extend(addresses.into_iter().take(written));
                outcome.error = Some(AppError::backend_other(format!(
                    "written {written}/{} bytes",
                    bytes.len()
                )));
                break;
            }
            Err(error) => {
                outcome.error = Some(error);
                break;
            }
        }
    }
    outcome
}

pub(crate) enum MemoryBackendKind {
    /// 统一进程/内核地址空间：pid != 0 为目标进程，pid == 0 为内核地址空间。
    /// 用户层还是内核层实现由全局 `SysOps` 自动决定。
    System(u32),
    Physical,
    File(String),
    Section(String),
}

pub enum MemWriteOutcome {
    Success { read: Result<MemReadData, AppError> },
    Partial { written: usize },
    Failed { error: AppError, warn: bool },
}

pub trait MemoryBackend: Send + Sync {
    fn mode(&self) -> MemoryMode;
    fn validate(&self) -> Result<(), AppError> {
        Ok(())
    }
    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>, AppError>;
    fn read(&self, address: u64, size: usize) -> Result<MemReadData, AppError> {
        let bytes = self.read_bytes(address, size)?;
        Ok(MemReadData {
            bytes,
            region: String::new(),
        })
    }
    fn write(&self, address: u64, data: &[u8]) -> Result<usize, AppError>;

    fn write_batch(&self, _base: u64, edits: &[(u64, u8)]) -> BatchWriteOutcome {
        write_edit_runs(edits, |address, data| self.write(address, data))
    }

    fn reading_text(&self) -> String {
        match self.mode() {
            MemoryMode::Section => t!("section_reading").to_string(),
            MemoryMode::File => t!("filerw_reading").to_string(),
            _ => t!("memrw_reading").to_string(),
        }
    }

    fn read_failed_text(&self, error: &str) -> String {
        match self.mode() {
            MemoryMode::Section => t!("section_read_failed", error = error).to_string(),
            MemoryMode::File => t!("filerw_read_failed", error = error).to_string(),
            _ => t!("memrw_read_failed", error = error).to_string(),
        }
    }

    fn write_failed_text(&self, error: &str) -> String {
        match self.mode() {
            MemoryMode::Section => t!("section_write_failed", error = error).to_string(),
            MemoryMode::File => t!("filerw_write_failed", error = error).to_string(),
            _ => t!("memrw_write_failed", error = error).to_string(),
        }
    }

    fn write_success_text(&self, address: u64, written: usize) -> String {
        match self.mode() {
            MemoryMode::Section => t!(
                "section_write_success",
                offset = format!("{address:X}"),
                size = format!("{written:X}")
            )
            .to_string(),
            MemoryMode::File => t!(
                "filerw_write_success",
                offset = format!("{address:X}"),
                size = format!("{written:X}")
            )
            .to_string(),
            _ => t!("memrw_write_success", addr = format!("{address:X}")).to_string(),
        }
    }

    fn permission_warn(&self, error: &AppError) -> bool {
        self.mode() == MemoryMode::Section
            && crate::windows::system::objects::is_section_permission_error(error)
    }
}

pub(crate) struct SystemMemoryBackend {
    pid: u32,
}

impl SystemMemoryBackend {
    pub(crate) fn new(pid: u32) -> Self {
        Self { pid }
    }
}

impl MemoryBackend for SystemMemoryBackend {
    fn mode(&self) -> MemoryMode {
        MemoryMode::System
    }

    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>, AppError> {
        let mut buffer = vec![0u8; size];
        let read = sys_ops::read_memory(self.pid, address, &mut buffer)?;
        buffer.truncate(read);
        Ok(buffer)
    }

    fn read(&self, address: u64, size: usize) -> Result<MemReadData, AppError> {
        let bytes = self.read_bytes(address, size)?;
        let region = if self.pid == 0 {
            String::new()
        } else {
            crate::windows::process::process_ops::memory_region_for(self.pid, address)
                .unwrap_or_default()
        };
        Ok(MemReadData { bytes, region })
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<usize, AppError> {
        sys_ops::write_memory(self.pid, address, data)
            .map_err(AppError::from)
            .inspect_err(|error| {
                log::error!("进程内存写入失败：{error}");
            })
    }

    fn write_batch(&self, _base: u64, edits: &[(u64, u8)]) -> BatchWriteOutcome {
        let mut outcome = BatchWriteOutcome::default();
        let result = sys_ops::with_memory(self.pid, MemAccess::ReadWrite, |memory| {
            outcome = write_edit_runs(edits, |address, data| {
                memory.write(address, data).map_err(AppError::from)
            });
            Ok::<(), crate::application::error::KernelError>(())
        });
        if let Err(error) = result
            && outcome.error.is_none()
        {
            outcome.error = Some(AppError::from(error));
        }
        outcome
    }
}

pub(crate) struct PhysicalMemoryBackend;

impl MemoryBackend for PhysicalMemoryBackend {
    fn mode(&self) -> MemoryMode {
        MemoryMode::Physical
    }

    fn validate(&self) -> Result<(), AppError> {
        if !physical_memory_supported() {
            return Err(crate::application::error::KernelError::Unsupported.into());
        }
        Ok(())
    }

    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>, AppError> {
        with_driver(|driver| driver.read_physical_memory(address, size))
            .map_err(AppError::from)
            .inspect_err(|error| {
                log::error!("DriverControl::read_physical_memory failed: {error}");
            })
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<usize, AppError> {
        if !physical_memory_write_supported() {
            return Err(crate::application::error::KernelError::Unsupported.into());
        }
        with_driver(|driver| driver.write_physical_memory(address, data))
            .map_err(AppError::from)
            .inspect_err(|error| {
                log::error!("DriverControl::write_physical_memory failed: {error}");
            })
            .map(|()| data.len())
    }
}

pub(crate) struct FileMemoryBackend {
    path: String,
}

impl FileMemoryBackend {
    fn validate_path(&self) -> Result<(), AppError> {
        if self.path.trim().is_empty() {
            Err(ValidationError::MissingField { field: "path" }.into())
        } else {
            Ok(())
        }
    }
}

impl MemoryBackend for FileMemoryBackend {
    fn mode(&self) -> MemoryMode {
        MemoryMode::File
    }

    fn validate(&self) -> Result<(), AppError> {
        self.validate_path()
    }

    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>, AppError> {
        self.validate_path()?;
        file_read_range(self.path.trim(), address, size)
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<usize, AppError> {
        use std::io::{Seek, SeekFrom, Write};
        self.validate_path()?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.path.trim())
            .map_err(|error| AppError::io("open file memory", error))?;
        file.seek(SeekFrom::Start(address))
            .map_err(|error| AppError::io("seek file memory", error))?;
        file.write_all(data)
            .map_err(|error| AppError::io("write file memory", error))?;
        file.flush()
            .map_err(|error| AppError::io("flush file memory", error))?;
        Ok(data.len())
    }

    fn write_batch(&self, _base: u64, edits: &[(u64, u8)]) -> BatchWriteOutcome {
        use std::io::{Seek, SeekFrom, Write};
        let mut outcome = BatchWriteOutcome::default();
        if let Err(error) = self.validate_path() {
            outcome.error = Some(error);
            return outcome;
        }
        let mut file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.path.trim())
        {
            Ok(file) => file,
            Err(error) => {
                outcome.error = Some(AppError::io("open file memory", error));
                return outcome;
            }
        };
        outcome = write_edit_runs(edits, |address, data| {
            file.seek(SeekFrom::Start(address))
                .map_err(|error| AppError::io("seek file memory", error))?;
            file.write_all(data)
                .map_err(|error| AppError::io("write file memory", error))?;
            Ok(data.len())
        });
        if outcome.error.is_none()
            && let Err(error) = file.flush()
        {
            outcome.error = Some(AppError::io("flush file memory", error));
        }
        outcome
    }
}

pub(crate) struct SectionMemoryBackend {
    path: String,
}

impl SectionMemoryBackend {
    fn validate_path(&self) -> Result<(), AppError> {
        if self.path.trim().is_empty() {
            Err(ValidationError::MissingField {
                field: "section_path",
            }
            .into())
        } else {
            Ok(())
        }
    }
}

impl MemoryBackend for SectionMemoryBackend {
    fn mode(&self) -> MemoryMode {
        MemoryMode::Section
    }

    fn validate(&self) -> Result<(), AppError> {
        self.validate_path()
    }

    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>, AppError> {
        self.validate_path()?;
        crate::windows::system::objects::section_read(self.path.trim(), address, size)
            .map_err(AppError::from)
    }

    fn write(&self, address: u64, data: &[u8]) -> Result<usize, AppError> {
        self.validate_path()?;
        crate::windows::system::objects::section_write(self.path.trim(), address, data)
            .map_err(AppError::from)
    }

    fn write_batch(&self, _base: u64, edits: &[(u64, u8)]) -> BatchWriteOutcome {
        let mut outcome = BatchWriteOutcome::default();
        if let Err(error) = self.validate_path() {
            outcome.error = Some(error);
            return outcome;
        }
        let path = self.path.trim();
        write_edit_runs(edits, |start, bytes| {
            crate::windows::system::objects::section_write(path, start, bytes)
                .map_err(AppError::from)
        })
    }
}

pub(crate) fn physical_memory_supported() -> bool {
    crate::windows::kernel::driver_control::physical_memory_supported()
}

pub(crate) fn physical_memory_write_supported() -> bool {
    crate::windows::kernel::driver_control::physical_memory_write_supported()
}

pub(crate) fn create_memory_backend(kind: MemoryBackendKind) -> Arc<dyn MemoryBackend> {
    match kind {
        MemoryBackendKind::System(pid) => Arc::new(SystemMemoryBackend::new(pid)),
        MemoryBackendKind::Physical => Arc::new(PhysicalMemoryBackend),
        MemoryBackendKind::File(path) => Arc::new(FileMemoryBackend { path }),
        MemoryBackendKind::Section(path) => Arc::new(SectionMemoryBackend { path }),
    }
}

pub(crate) fn file_read_range(path: &str, offset: u64, length: usize) -> Result<Vec<u8>, AppError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file =
        std::fs::File::open(path).map_err(|error| AppError::io("open file memory", error))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| AppError::io("seek file memory", error))?;
    let mut buffer = vec![0u8; length];
    let read = file
        .read(&mut buffer)
        .map_err(|error| AppError::io("read file memory", error))?;
    buffer.truncate(read);
    Ok(buffer)
}
