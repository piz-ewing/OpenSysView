use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null_mut, read_unaligned};
use wdk_sys::NTSTATUS;

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const SYSTEM_MODULE_INFORMATION_CLASS: u32 = 11;
const HEADER_OFFSET: usize = 8;
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ATTEMPTS: usize = 3;
const EXTRA_MARGIN: u32 = 4096;
const MAX_MODULES: usize = 4096;

extern "system" {
    fn ZwQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtlProcessModuleInformation {
    section: u64,
    mapped_base: u64,
    image_base: u64,
    image_size: u32,
    flags: u32,
    load_order_index: u16,
    init_order_index: u16,
    load_count: u16,
    offset_to_file_name: u16,
    full_path_name: [u8; 256],
}

const _: () = assert!(size_of::<RtlProcessModuleInformation>() == 296);

#[derive(Clone, Copy, Debug)]
pub struct ModuleLocation {
    pub image_base: u64,
    pub image_size: u32,
}

pub struct ModuleSnapshot {
    bytes: Vec<u8>,
    count: usize,
}

impl ModuleSnapshot {
    pub fn capture() -> Result<Self, NTSTATUS> {
        if !crate::util::at_passive() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut required = 0u32;
        let status = unsafe {
            ZwQuerySystemInformation(
                SYSTEM_MODULE_INFORMATION_CLASS,
                null_mut(),
                0,
                &mut required,
            )
        };
        if status < 0 && status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(status);
        }
        let mut capacity = if required == 0 {
            64 * 1024
        } else {
            required.saturating_add(EXTRA_MARGIN)
        };
        for _ in 0..MAX_ATTEMPTS {
            if capacity as usize > MAX_SNAPSHOT_BYTES {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            let mut buffer = Vec::new();
            buffer
                .try_reserve_exact(capacity as usize)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            buffer.resize(capacity as usize, 0);
            let mut returned = 0u32;
            let status = unsafe {
                ZwQuerySystemInformation(
                    SYSTEM_MODULE_INFORMATION_CLASS,
                    buffer.as_mut_ptr().cast(),
                    capacity,
                    &mut returned,
                )
            };
            if status >= 0 {
                let returned_len = (returned as usize).min(buffer.len());
                if returned_len < HEADER_OFFSET {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                buffer.truncate(returned_len);
                let module_count = u32::from_le_bytes([
                    buffer[0], buffer[1], buffer[2], buffer[3],
                ]) as usize;
                let available = (buffer.len().saturating_sub(HEADER_OFFSET))
                    / size_of::<RtlProcessModuleInformation>();
                let count = module_count.min(available).min(MAX_MODULES);
                return Ok(Self { bytes: buffer, count });
            }
            if status != STATUS_INFO_LENGTH_MISMATCH {
                return Err(status);
            }
            let next = returned.max(returned.saturating_add(EXTRA_MARGIN));
            capacity = next;
        }
        Err(STATUS_INFO_LENGTH_MISMATCH)
    }

    fn module_at(&self, index: usize) -> Option<RtlProcessModuleInformation> {
        let offset = HEADER_OFFSET + index * size_of::<RtlProcessModuleInformation>();
        if offset + size_of::<RtlProcessModuleInformation>() > self.bytes.len() {
            return None;
        }
        Some(unsafe {
            read_unaligned(
                self.bytes
                    .as_ptr()
                    .add(offset)
                    .cast::<RtlProcessModuleInformation>(),
            )
        })
    }

    fn module_path_units(module: &RtlProcessModuleInformation) -> [u16; 260] {
        let mut path = [0u16; 260];
        let end = module
            .full_path_name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(module.full_path_name.len());
        let count = end.min(259);
        for (index, byte) in module.full_path_name[..count].iter().enumerate() {
            path[index] = *byte as u16;
        }
        path
    }

    pub fn find_by_address(&self, address: u64) -> Option<(u64, u64, [u16; 260])> {
        for index in 0..self.count {
            let Some(module) = self.module_at(index) else {
                break;
            };
            let base = module.image_base;
            let size = module.image_size as u64;
            if base != 0 && address >= base && address < base.saturating_add(size) {
                return Some((base, size, Self::module_path_units(&module)));
            }
        }
        None
    }

    fn module_stem(basename: &[u8]) -> &[u8] {
        for suffix in [&b".sys"[..], &b".exe"[..], &b".dll"[..]] {
            if basename.len() >= suffix.len()
                && basename[basename.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
            {
                return &basename[..basename.len() - suffix.len()];
            }
        }
        basename
    }

    pub fn find_path_by_stem(&self, wanted: &str) -> Option<[u16; 260]> {
        let wanted = wanted.trim();
        if wanted.is_empty() || wanted == "-" {
            return None;
        }
        for index in 0..self.count {
            let Some(module) = self.module_at(index) else {
                break;
            };
            let end = module
                .full_path_name
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(module.full_path_name.len());
            let start = (module.offset_to_file_name as usize).min(end);
            let name = &module.full_path_name[start..end];
            let basename_start = name
                .iter()
                .rposition(|byte| *byte == b'\\' || *byte == b'/')
                .map(|position| position + 1)
                .unwrap_or(0);
            let basename = &name[basename_start..];
            if Self::module_stem(basename).eq_ignore_ascii_case(wanted.as_bytes()) {
                return Some(Self::module_path_units(&module));
            }
        }
        None
    }

    pub fn find_base_by_stem(&self, wanted: &str) -> Option<(u64, u64)> {
        let wanted = wanted.trim();
        if wanted.is_empty() || wanted == "-" {
            return None;
        }
        for index in 0..self.count {
            let Some(module) = self.module_at(index) else {
                break;
            };
            let end = module
                .full_path_name
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(module.full_path_name.len());
            let start = (module.offset_to_file_name as usize).min(end);
            let name = &module.full_path_name[start..end];
            let basename_start = name
                .iter()
                .rposition(|byte| *byte == b'\\' || *byte == b'/')
                .map(|position| position + 1)
                .unwrap_or(0);
            let basename = &name[basename_start..];
            if Self::module_stem(basename).eq_ignore_ascii_case(wanted.as_bytes()) {
                return Some((module.image_base, module.image_size as u64));
            }
        }
        None
    }

    pub fn find_basename(&self, wanted: &str) -> Option<ModuleLocation> {
        let wanted_bytes = wanted.as_bytes();
        for index in 0..self.count {
            let offset = HEADER_OFFSET + index * size_of::<RtlProcessModuleInformation>();
            if offset + size_of::<RtlProcessModuleInformation>() > self.bytes.len() {
                break;
            }
            let module = unsafe {
                read_unaligned(
                    self.bytes
                        .as_ptr()
                        .add(offset)
                        .cast::<RtlProcessModuleInformation>(),
                )
            };
            let end = module
                .full_path_name
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(module.full_path_name.len());
            let start = (module.offset_to_file_name as usize).min(end);
            let name = &module.full_path_name[start..end];
            if !name.eq_ignore_ascii_case(wanted_bytes) {
                continue;
            }
            return Some(ModuleLocation {
                image_base: module.image_base,
                image_size: module.image_size,
            });
        }
        None
    }
}
