use crate::memory;
use crate::modules::ModuleSnapshot;
use crate::registry;
use alloc::vec::Vec;
use opensysview_proto::{
    module_offset_status, offset_module, ModuleFingerprint, OffsetContextHeader,
    OffsetModuleContext, ProtoStruct, QueryOffsetContextRequest, OFFSET_SCHEMA_VERSION,
};
use wdk_sys::NTSTATUS;

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const KERNEL_POINTER_MIN: u64 = 0xFFFF_8000_0000_0000;

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
const MAX_SECTIONS: usize = 96;
const MAX_OPTIONAL_HEADER: usize = 0x1000;
const MAX_DEBUG_DIRECTORIES: usize = 16;
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
const SECTION_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SECTION_SCN_MEM_READ: u32 = 0x4000_0000;
const SECTION_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;

extern "system" {
    fn PsGetCurrentProcessSessionId() -> u32;
}

#[derive(Clone, Copy)]
pub struct SectionInfo {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub characteristics: u32,
}

impl SectionInfo {
    pub fn effective_size(&self) -> u32 {
        if self.virtual_size != 0 {
            self.virtual_size
        } else {
            self.size_of_raw_data
        }
    }

    pub fn end_in_image(&self, size_of_image: u32) -> u64 {
        let end = self.virtual_address as u64 + self.effective_size() as u64;
        end.min(size_of_image as u64)
    }

    pub fn is_readable(&self) -> bool {
        self.characteristics & SECTION_SCN_MEM_READ != 0
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & SECTION_SCN_MEM_EXECUTE != 0
    }

    pub fn is_discardable(&self) -> bool {
        self.characteristics & SECTION_SCN_MEM_DISCARDABLE != 0
    }

    pub fn is_data_section(&self) -> bool {
        self.is_readable() && !self.is_executable() && !self.is_discardable()
    }

    pub fn is_pageable_name(&self) -> bool {
        let end = self
            .name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.name.len());
        self.name[..end].eq_ignore_ascii_case(b"PAGE")
            || self.name[..end].starts_with(b"PAGE")
    }
}

pub struct ModuleImage {
    pub module_id: u32,
    pub fingerprint: ModuleFingerprint,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub sections: Vec<SectionInfo>,
    pub export_directory: Option<(u32, u32)>,
}

pub enum ModuleAnalysis {
    Loaded(ModuleImage),
    NotLoaded,
    RsdsUnavailable,
    SessionUnavailable,
    Unsupported,
}

impl ModuleAnalysis {
    pub fn status(&self) -> u32 {
        match self {
            Self::Loaded(_) => module_offset_status::LOADED,
            Self::NotLoaded => module_offset_status::NOT_LOADED,
            Self::RsdsUnavailable => module_offset_status::RSDS_UNAVAILABLE,
            Self::SessionUnavailable => module_offset_status::SESSION_UNAVAILABLE,
            Self::Unsupported => module_offset_status::UNSUPPORTED,
        }
    }

}

pub fn module_basename(module_id: u32) -> Option<&'static str> {
    crate::offset_manifest::module_basename(module_id)
}

pub fn is_win32k_module(module_id: u32) -> bool {
    module_basename(module_id).is_some_and(|name| name.starts_with("win32k"))
}

pub fn current_session_id() -> u32 {
    unsafe { PsGetCurrentProcessSessionId() }
}

fn session_context_available() -> bool {
    let sid = current_session_id();
    sid != 0 && sid != u32::MAX
}

pub fn session_context_allowed(module_id: u32) -> bool {
    !is_win32k_module(module_id) || session_context_available()
}

pub fn read_kernel_bytes(address: u64, buffer: &mut [u8]) -> Result<(), NTSTATUS> {
    if !crate::util::at_passive() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if buffer.is_empty() {
        return Ok(());
    }
    if address < 0xFFFF_8000_0000_0000 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut offset = 0usize;
    while offset < buffer.len() {
        let take = (buffer.len() - offset).min(32 * 1024);
        unsafe {
            memory::read_virtual(
                0,
                address.saturating_add(offset as u64),
                &mut buffer[offset..offset + take],
            )?;
        }
        offset += take;
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    if end > bytes.len() {
        return None;
    }
    Some(u16::from_le_bytes([bytes[offset], bytes[offset + 1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    if end > bytes.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]))
}

fn valid_pdb_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 63 {
        return false;
    }
    if name.windows(2).any(|pair| pair == b"..") {
        return false;
    }
    name.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-'))
}

fn parse_rsds(data: &[u8]) -> Option<ModuleFingerprint> {
    if data.len() < 25 || &data[..4] != b"RSDS" {
        return None;
    }
    let mut fingerprint = ModuleFingerprint {
        ..Default::default()
    };
    fingerprint.pdb_guid.copy_from_slice(&data[4..20]);
    fingerprint.pdb_age = read_u32(data, 20)?;
    let name_field = &data[24..data.len().min(24 + 64)];
    let nul = name_field.iter().position(|byte| *byte == 0)?;
    let name = &name_field[..nul];
    if !valid_pdb_name(name) {
        return None;
    }
    fingerprint.pdb_name_len = name.len() as u16;
    fingerprint.pdb_name[..name.len()].copy_from_slice(name);
    Some(fingerprint)
}

fn parse_module_image(
    module_id: u32,
    location: crate::modules::ModuleLocation,
) -> Result<ModuleImage, NTSTATUS> {
    if location.image_base == 0 || location.image_size == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let base = location.image_base;
    let mut dos = [0u8; 64];
    read_kernel_bytes(base, &mut dos)?;
    if &dos[..2] != b"MZ" {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let nt_rva = read_u32(&dos, 0x3C).ok_or(STATUS_INVALID_PARAMETER)? as u64;
    if !(0x40..=0x0010_0000).contains(&nt_rva) || nt_rva + 24 > location.image_size as u64 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut nt_prefix = [0u8; 24];
    read_kernel_bytes(base + nt_rva, &mut nt_prefix)?;
    if &nt_prefix[..4] != b"PE\0\0" {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let machine = read_u16(&nt_prefix, 4).ok_or(STATUS_INVALID_PARAMETER)?;
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let number_of_sections = read_u16(&nt_prefix, 6).ok_or(STATUS_INVALID_PARAMETER)? as usize;
    if number_of_sections == 0 || number_of_sections > MAX_SECTIONS {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let size_of_optional_header = read_u16(&nt_prefix, 20).ok_or(STATUS_INVALID_PARAMETER)? as usize;
    if !(240..=MAX_OPTIONAL_HEADER).contains(&size_of_optional_header) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut optional = Vec::new();
    optional
        .try_reserve_exact(size_of_optional_header)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    optional.resize(size_of_optional_header, 0);
    read_kernel_bytes(base + nt_rva + 24, &mut optional)?;
    if read_u16(&optional, 0) != Some(IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let size_of_image = read_u32(&optional, 56).ok_or(STATUS_INVALID_PARAMETER)?;
    let size_of_headers = read_u32(&optional, 60).ok_or(STATUS_INVALID_PARAMETER)?;
    let check_sum = read_u32(&optional, 64).ok_or(STATUS_INVALID_PARAMETER)?;
    let number_of_rva_and_sizes = read_u32(&optional, 108).ok_or(STATUS_INVALID_PARAMETER)? as usize;
    if size_of_image == 0
        || size_of_image != location.image_size
        || size_of_headers == 0
        || size_of_headers as usize > MAX_OPTIONAL_HEADER
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let time_date_stamp = read_u32(&nt_prefix, 8).ok_or(STATUS_INVALID_PARAMETER)?;
    let section_table_rva = nt_rva + 24 + size_of_optional_header as u64;
    let section_table_bytes = number_of_sections * 40;
    if section_table_rva + section_table_bytes as u64 > size_of_headers as u64
        || section_table_rva + section_table_bytes as u64 > location.image_size as u64
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut section_raw = Vec::new();
    section_raw
        .try_reserve_exact(section_table_bytes)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    section_raw.resize(section_table_bytes, 0);
    read_kernel_bytes(base + section_table_rva, &mut section_raw)?;
    let mut sections = Vec::new();
    sections
        .try_reserve_exact(number_of_sections)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for index in 0..number_of_sections {
        let record = &section_raw[index * 40..index * 40 + 40];
        let mut name = [0u8; 8];
        name.copy_from_slice(&record[..8]);
        let virtual_size = read_u32(record, 8).ok_or(STATUS_INVALID_PARAMETER)?;
        let virtual_address = read_u32(record, 12).ok_or(STATUS_INVALID_PARAMETER)?;
        let size_of_raw_data = read_u32(record, 16).ok_or(STATUS_INVALID_PARAMETER)?;
        let characteristics = read_u32(record, 36).ok_or(STATUS_INVALID_PARAMETER)?;
        if virtual_address >= size_of_image {
            return Err(STATUS_INVALID_PARAMETER);
        }
        sections.push(SectionInfo {
            name,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            characteristics,
        });
    }
    let optional_dir_count = number_of_rva_and_sizes.min(16);
    let read_dir = |index: usize| -> Option<(u32, u32)> {
        if index >= optional_dir_count {
            return None;
        }
        let offset = 112 + index * 8;
        Some((read_u32(&optional, offset)?, read_u32(&optional, offset + 4)?))
    };
    let export_directory = read_dir(IMAGE_DIRECTORY_ENTRY_EXPORT)
        .filter(|(rva, size)| *rva != 0 && *size != 0);
    let (debug_rva, debug_size) = read_dir(IMAGE_DIRECTORY_ENTRY_DEBUG)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if debug_rva == 0
        || debug_size < 28
        || debug_rva as u64 + debug_size as u64 > size_of_image as u64
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let debug_count = ((debug_size / 28) as usize).min(MAX_DEBUG_DIRECTORIES);
    let mut debug_raw = Vec::new();
    debug_raw
        .try_reserve_exact(debug_count * 28)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    debug_raw.resize(debug_count * 28, 0);
    read_kernel_bytes(base + debug_rva as u64, &mut debug_raw)?;
    let mut fingerprint: Option<ModuleFingerprint> = None;
    for index in 0..debug_count {
        let record = &debug_raw[index * 28..index * 28 + 28];
        let debug_type = read_u32(record, 12).ok_or(STATUS_INVALID_PARAMETER)?;
        if debug_type != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let size_of_data = read_u32(record, 16).ok_or(STATUS_INVALID_PARAMETER)?;
        let address_of_raw_data = read_u32(record, 20).ok_or(STATUS_INVALID_PARAMETER)?;
        if address_of_raw_data == 0
            || size_of_data < 24
            || address_of_raw_data as u64 + size_of_data as u64 > size_of_image as u64
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let read_len = (size_of_data as usize).min(24 + 64);
        let mut rsds = Vec::new();
        rsds.try_reserve_exact(read_len)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rsds.resize(read_len, 0);
        read_kernel_bytes(base + address_of_raw_data as u64, &mut rsds)?;
        let parsed = parse_rsds(&rsds).ok_or(STATUS_INVALID_PARAMETER)?;
        fingerprint = Some(parsed);
        break;
    }
    let mut fingerprint = fingerprint.ok_or(STATUS_INVALID_PARAMETER)?;
    fingerprint.size_of_image = size_of_image;
    fingerprint.time_date_stamp = time_date_stamp;
    fingerprint.check_sum = check_sum;
    fingerprint.reserved = 0;
    Ok(ModuleImage {
        module_id,
        fingerprint,
        image_base: base,
        size_of_image,
        size_of_headers,
        sections,
        export_directory,
    })
}

pub fn analyze_module(module_id: u32) -> ModuleAnalysis {
    let snapshot = match ModuleSnapshot::capture() {
        Ok(snapshot) => snapshot,
        Err(_) => return ModuleAnalysis::RsdsUnavailable,
    };
    analyze_module_with_snapshot(module_id, &snapshot)
}

fn analyze_image_by_basename(
    module_id: u32,
    basename: &str,
    session_bound: bool,
    snapshot: &ModuleSnapshot,
) -> ModuleAnalysis {
    if session_bound && !session_context_available() {
        return ModuleAnalysis::SessionUnavailable;
    }
    let Some(location) = snapshot.find_basename(basename) else {
        return ModuleAnalysis::NotLoaded;
    };
    if session_bound {
        if location.image_base < 0xFFFF_8000_0000_0000 {
            return ModuleAnalysis::SessionUnavailable;
        }
        let mut dos = [0u8; 64];
        if read_kernel_bytes(location.image_base, &mut dos).is_err() {
            return ModuleAnalysis::SessionUnavailable;
        }
    }
    match parse_module_image(module_id, location) {
        Ok(image) => ModuleAnalysis::Loaded(image),
        Err(_) => ModuleAnalysis::RsdsUnavailable,
    }
}

pub fn analyze_module_with_snapshot(
    module_id: u32,
    snapshot: &ModuleSnapshot,
) -> ModuleAnalysis {
    let Some(basename) = module_basename(module_id) else {
        return ModuleAnalysis::Unsupported;
    };
    analyze_image_by_basename(module_id, basename, is_win32k_module(module_id), snapshot)
}

/// Resolve an export by exact name from a module image captured in `snapshot`.
/// Used for fixed OS exports instead of trusting a client-supplied IAT pointer.
pub fn resolve_export_address(
    module_id: u32,
    snapshot: &ModuleSnapshot,
    wanted: &[u8],
) -> Option<u64> {
    let image = match analyze_module_with_snapshot(module_id, snapshot) {
        ModuleAnalysis::Loaded(image) => image,
        _ => return None,
    };
    resolve_export_in_image(&image, wanted)
}

/// Resolve and validate a fixed export into a typed function pointer.
pub fn resolve_export_fn<T: Copy>(
    module_id: u32,
    snapshot: &ModuleSnapshot,
    wanted: &[u8],
) -> Option<T> {
    let address = resolve_export_address(module_id, snapshot, wanted)?;
    if address < KERNEL_POINTER_MIN {
        return None;
    }
    Some(unsafe { core::mem::transmute_copy(&address) })
}

/// Resolve an export from a session-space win32k image that has no manifest
/// module id, such as win32k.sys (which exports W32GetUserSessionState and is
/// imported by both win32kbase.sys and win32kfull.sys).
pub fn resolve_win32k_export_address(
    basename: &str,
    snapshot: &ModuleSnapshot,
    wanted: &[u8],
) -> Option<u64> {
    let image = match analyze_image_by_basename(0, basename, true, snapshot) {
        ModuleAnalysis::Loaded(image) => image,
        _ => return None,
    };
    // win32k session exports such as W32GetUserSessionState live in the
    // session-space win32k.sys image rather than a pageable user/page section.
    resolve_export_in_image_impl(&image, wanted, false)
}

fn resolve_export_in_image(image: &ModuleImage, wanted: &[u8]) -> Option<u64> {
    resolve_export_in_image_impl(image, wanted, true)
}

/// Resolve an executable export that may live in a non-pageable code section.
pub fn resolve_executable_export_address(
    module_id: u32,
    snapshot: &ModuleSnapshot,
    wanted: &[u8],
) -> Option<u64> {
    let image = match analyze_module_with_snapshot(module_id, snapshot) {
        ModuleAnalysis::Loaded(image) => image,
        _ => return None,
    };
    resolve_export_in_image_impl(&image, wanted, false)
}

fn resolve_export_in_image_impl(
    image: &ModuleImage,
    wanted: &[u8],
    pageable_only: bool,
) -> Option<u64> {
    if wanted.is_empty() || wanted.len() > 128 {
        return None;
    }
    let (directory_rva, directory_size) = image.export_directory?;
    let directory_end = (directory_rva as u64).checked_add(directory_size as u64)?;
    if directory_end > image.size_of_image as u64 {
        return None;
    }
    let mut directory = [0u8; 40];
    read_kernel_bytes(image.image_base + directory_rva as u64, &mut directory).ok()?;
    let function_count = read_u32(&directory, 20)?;
    let name_count = read_u32(&directory, 24)?;
    let functions_rva = read_u32(&directory, 28)?;
    let names_rva = read_u32(&directory, 32)?;
    let ordinals_rva = read_u32(&directory, 36)?;
    if name_count == 0
        || name_count > 65_536
        || function_count == 0
        || function_count > 65_536
    {
        return None;
    }
    let table_end = |rva: u32, entries: u32, stride: u64| -> Option<u64> {
        (rva as u64).checked_add((entries as u64).checked_mul(stride)?)
    };
    if table_end(names_rva, name_count, 4)? > image.size_of_image as u64
        || table_end(ordinals_rva, name_count, 2)? > image.size_of_image as u64
        || table_end(functions_rva, function_count, 4)? > image.size_of_image as u64
    {
        return None;
    }
    let read_export_name = |rva: u32| -> Option<alloc::vec::Vec<u8>> {
        let mut name = alloc::vec::Vec::new();
        name.try_reserve_exact(256).ok()?;
        for offset in 0..4u64 {
            let current = (rva as u64).checked_add(offset * 64)?;
            if current >= image.size_of_image as u64 {
                return None;
            }
            let remaining = (image.size_of_image as u64 - current).min(64) as usize;
            let mut chunk = [0u8; 64];
            read_kernel_bytes(image.image_base + current, &mut chunk[..remaining]).ok()?;
            if let Some(end) = chunk[..remaining].iter().position(|byte| *byte == 0) {
                name.extend_from_slice(&chunk[..end]);
                return Some(name);
            }
            name.extend_from_slice(&chunk[..remaining]);
            if name.len() > 256 {
                return None;
            }
        }
        None
    };
    let mut low = 0u32;
    let mut high = name_count;
    while low < high {
        let mid = low + (high - low) / 2;
        let name_entry_rva = (names_rva as u64).checked_add(mid as u64 * 4)?;
        let mut name_rva_bytes = [0u8; 4];
        read_kernel_bytes(image.image_base + name_entry_rva, &mut name_rva_bytes).ok()?;
        let name_rva = u32::from_le_bytes(name_rva_bytes);
        let name = read_export_name(name_rva)?;
        match name.as_slice().cmp(wanted) {
            core::cmp::Ordering::Less => low = mid + 1,
            core::cmp::Ordering::Greater => high = mid,
            core::cmp::Ordering::Equal => {
                let ordinal_entry_rva = (ordinals_rva as u64).checked_add(mid as u64 * 2)?;
                let mut ordinal_bytes = [0u8; 2];
                read_kernel_bytes(image.image_base + ordinal_entry_rva, &mut ordinal_bytes).ok()?;
                let ordinal = u16::from_le_bytes(ordinal_bytes) as u32;
                if ordinal >= function_count {
                    return None;
                }
                let function_entry_rva =
                    (functions_rva as u64).checked_add(ordinal as u64 * 4)?;
                let mut function_bytes = [0u8; 4];
                read_kernel_bytes(image.image_base + function_entry_rva, &mut function_bytes)
                    .ok()?;
                let function_rva = u32::from_le_bytes(function_bytes);
                if function_rva == 0 {
                    return None;
                }
                if (function_rva as u64) >= directory_rva as u64
                    && (function_rva as u64) < directory_end
                {
                    // Forwarded export: not a local code RVA.
                    return None;
                }
                let pageable = image.validate_code_rva(function_rva, 1).ok()?;
                if pageable_only && !pageable {
                    return None;
                }
                return image
                    .image_base
                    .checked_add(function_rva as u64);
            }
        }
    }
    None
}

impl ModuleImage {
    pub fn section_for_rva(&self, rva: u32, width: u32) -> Option<&SectionInfo> {
        if width == 0 {
            return None;
        }
        let start = rva as u64;
        let end = start.checked_add(width as u64)?;
        if start < self.size_of_headers as u64 || end > self.size_of_image as u64 {
            return None;
        }
        for section in &self.sections {
            let sec_start = section.virtual_address as u64;
            let sec_end = section.end_in_image(self.size_of_image);
            if start >= sec_start && end <= sec_end {
                return Some(section);
            }
        }
        None
    }

    pub fn validate_data_rva(&self, rva: u32, width: u32) -> Result<bool, NTSTATUS> {
        let section = self
            .section_for_rva(rva, width)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if !section.is_data_section() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(section.is_pageable_name())
    }

    pub fn validate_code_rva(&self, rva: u32, width: u32) -> Result<bool, NTSTATUS> {
        let section = self
            .section_for_rva(rva, width)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if !section.is_executable() || section.is_discardable() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(section.is_pageable_name())
    }
}


pub fn handle_query_context(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() != QueryOffsetContextRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request = QueryOffsetContextRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.flags != 0 || request.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let valid_mask = ((1u32 << (offset_module::MAX + 1)) - 1) & !1;
    if request.module_mask & !valid_mask != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let snapshot = ModuleSnapshot::capture().ok();
    let mut contexts: Vec<OffsetModuleContext> = Vec::new();
    contexts
        .try_reserve_exact(offset_module::MAX as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for module_id in 1..=offset_module::MAX {
        if request.module_mask & (1 << module_id) == 0 {
            continue;
        }
        let analysis = match snapshot.as_ref() {
            Some(snapshot) => analyze_module_with_snapshot(module_id, snapshot),
            None => ModuleAnalysis::RsdsUnavailable,
        };
        let status = analysis.status();
        let fingerprint = match &analysis {
            ModuleAnalysis::Loaded(image) => image.fingerprint,
            _ => ModuleFingerprint::default(),
        };
        let binding = match &analysis {
            ModuleAnalysis::Loaded(image) => {
                crate::offsets::binding_status_for_module(module_id, Some(&image.fingerprint))
            }
            ModuleAnalysis::NotLoaded => {
                crate::offsets::binding_status_for_module(module_id, None)
            }
            ModuleAnalysis::RsdsUnavailable
            | ModuleAnalysis::SessionUnavailable
            | ModuleAnalysis::Unsupported => {
                crate::offsets::binding_status_for_module_readonly(module_id)
            }
        };
        contexts.push(OffsetModuleContext {
            module_id,
            status,
            schema_version: OFFSET_SCHEMA_VERSION,
            binding_state: if binding.bound { 1 } else { 0 },
            binding_generation: binding.generation,
            bound_entry_count: binding.entry_count,
            binding_digest: binding.digest,
            fingerprint,
        });
    }
    let header = OffsetContextHeader {
        context_count: contexts.len() as u32,
        schema_version: OFFSET_SCHEMA_VERSION,
        os_build: registry::os_version().2,
        reserved: 0,
    };
    let mut out = Vec::new();
    out.try_reserve_exact(OffsetContextHeader::SIZE + contexts.len() * OffsetModuleContext::SIZE)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut header_bytes = [0u8; OffsetContextHeader::SIZE];
    header.encode_to(&mut header_bytes);
    out.extend_from_slice(&header_bytes);
    for context in &contexts {
        let mut bytes = [0u8; OffsetModuleContext::SIZE];
        context.encode_to(&mut bytes);
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}
