use goblin::{
    Object,
    mach::{Mach, MachO, SingleArch},
};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::fmt::UpperHex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::domain::common::{encode_hex_lower, encode_hex_upper, format_size};
use crate::windows::process::process_ops::{dump_module_pe_with_options, process_path};
use crate::windows::{format_filetime, format_local_filetime_dash};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const MAX_PARSE: usize = 256 * 1024 * 1024;
pub const MAX_ROWS: usize = 100_000;
const MAX_CELL_BYTES: usize = 16 * 1024;
const MAX_TABLE_BYTES: usize = 32 * 1024 * 1024;

mod pe;
pub mod security;
use pe::{
    build_data_directory_table, build_debug_table, build_delay_import_table, build_dotnet_tables,
    build_import_tables, build_load_config_table, build_pe_header_tree, build_relocation_tables,
    build_resources_tree,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceNodeId {
    Id(u16),
    Name(String),
}

#[derive(Clone, Debug)]
pub struct ResourceNodeMeta {
    pub id: ResourceNodeId,
    pub language: Option<u16>,
    pub rva: Option<u32>,
    pub size: Option<u32>,
}

#[derive(Clone)]
pub struct ScanNode {
    pub cells: Vec<String>,
    pub children: Vec<ScanNode>,
    pub row_class: Option<String>,
    pub resource: Option<ResourceNodeMeta>,
}

pub struct ScanTable {
    pub rows: Vec<Vec<String>>,
    pub row_classes: Vec<Option<String>>,
    pub nodes: Option<Vec<ScanNode>>,
    bytes: usize,
    pub truncated: bool,
}

impl ScanTable {
    fn new(_headers: &[&str]) -> Self {
        Self {
            rows: Vec::new(),
            row_classes: Vec::new(),
            nodes: None,
            bytes: 0,
            truncated: false,
        }
    }

    fn push(&mut self, values: Vec<String>) {
        let mut values = values;
        for value in &mut values {
            if value.len() > MAX_CELL_BYTES {
                let mut end = MAX_CELL_BYTES;
                while !value.is_char_boundary(end) {
                    end -= 1;
                }
                value.truncate(end);
                value.shrink_to_fit();
                self.truncated = true;
            }
        }
        let bytes: usize = values.iter().map(String::len).sum();
        if self.rows.len() < MAX_ROWS && self.bytes + bytes <= MAX_TABLE_BYTES {
            self.bytes += bytes;
            self.rows.push(values);
            self.row_classes.push(None);
        } else {
            self.truncated = true;
        }
    }

    fn set_last_class(&mut self, class: Option<&str>) {
        if let Some(slot) = self.row_classes.last_mut() {
            *slot = class.map(str::to_owned);
        }
    }
}

#[derive(Clone)]
pub struct ImportFunctionGroup {
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug)]
pub struct ScanSection {
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_pointer: u64,
    pub raw_size: u64,
}

pub struct Report {
    pub general: Vec<(String, String)>,
    pub format: usize,
    pub tables: Vec<(String, ScanTable)>,
    pub strings: ScanTable,
    pub summary_up: Option<ScanTable>,
    pub summary_down: Option<ScanTable>,
    pub warning: Option<String>,
    pub image_base: u64,
    pub size_of_headers: u64,
    pub sections: Vec<ScanSection>,
    pub import_groups: Vec<ImportFunctionGroup>,
    pub reloc_groups: Vec<ImportFunctionGroup>,
}

fn key_values() -> ScanTable {
    ScanTable::new(&["名称", "值"])
}

fn kv(table: &mut ScanTable, key: &str, value: impl ToString) {
    table.push(vec![key.to_owned(), value.to_string()]);
}

fn hex(value: impl UpperHex) -> String {
    format!("0x{value:X}")
}

fn entropy_bytes(data: &[u8]) -> String {
    if data.is_empty() {
        return "0.00000".into();
    }
    let mut histogram = [0u64; 256];
    for byte in data {
        histogram[*byte as usize] += 1;
    }
    let length = data.len() as f64;
    let entropy: f64 = histogram
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = *count as f64 / length;
            -p * p.log2()
        })
        .sum();
    format!("{entropy:.5}")
}

fn elf_symbol_type(t: u8) -> &'static str {
    match t {
        0 => "NOTYPE",
        1 => "OBJECT",
        2 => "FUNC",
        3 => "SECTION",
        4 => "FILE",
        5 => "COMMON",
        6 => "TLS",
        _ => "UNKNOWN",
    }
}

fn elf_symbol_bind(b: u8) -> &'static str {
    match b {
        0 => "LOCAL",
        1 => "GLOBAL",
        2 => "WEAK",
        _ => "UNKNOWN",
    }
}

fn elf_symbol_vis(v: u8) -> &'static str {
    match v {
        0 => "DEFAULT",
        1 => "INTERNAL",
        2 => "HIDDEN",
        3 => "PROTECTED",
        _ => "UNKNOWN",
    }
}

fn elf_section_flags(flags: u64) -> String {
    let mut out = String::new();
    if flags & 0x1 != 0 {
        out.push('W');
    }
    if flags & 0x2 != 0 {
        out.push('A');
    }
    if flags & 0x4 != 0 {
        out.push('X');
    }
    out
}

fn elf_program_flags(flags: u32) -> String {
    let mut parts = Vec::new();
    if flags & 4 != 0 {
        parts.push("R");
    }
    if flags & 2 != 0 {
        parts.push("W");
    }
    if flags & 1 != 0 {
        parts.push("E");
    }
    parts.join(" ")
}

pub(crate) fn parse_mem_target(target: &str) -> Option<(u32, u64, usize)> {
    let rest = target.strip_prefix("mem://")?;
    let mut parts = rest.split(':');
    let pid = parts.next()?.trim().parse::<u32>().ok()?;
    let parse_hex = |text: &str| {
        let text = text.trim();
        let digits = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        u64::from_str_radix(digits, 16).ok()
    };
    let base = parse_hex(parts.next()?)?;
    let size = parse_hex(parts.next()?)? as usize;
    if base == 0 || size == 0 || (pid == 0 && base < 0xFFFF_8000_0000_0000) {
        return None;
    }
    Some((pid, base, size))
}

fn compiler_name(major: u8, minor: u8) -> String {
    match major {
        14 if minor >= 30 => "vc143 (2022)".into(),
        14 if minor >= 20 => "vc142 (2019)".into(),
        14 if minor >= 10 => "vc141 (2017)".into(),
        14 => "vc140 (2015)".into(),
        12 => "vc120 (2013)".into(),
        11 => "vc110 (2012)".into(),
        10 => "vc100 (2010)".into(),
        9 => "vc90 (2008)".into(),
        8 => "vc80 (2005)".into(),
        7 => "vc70 (2002)".into(),
        6 => "vc60 (1998)".into(),
        _ => format!("Linker {major}.{minor}"),
    }
}

fn pe_build_time(time_date_stamp: u32) -> String {
    if time_date_stamp == 0 {
        return "-".into();
    }
    let ticks = crate::domain::time::unix_secs_to_filetime_ticks(u64::from(time_date_stamp));
    format_local_filetime_dash(ticks)
}

fn pe_pdb_filename(pe: &goblin::pe::PE<'_>) -> String {
    if let Some(debug) = &pe.debug_data {
        let filename = debug
            .codeview_pdb70_debug_info
            .as_ref()
            .map(|info| info.filename)
            .or_else(|| {
                debug
                    .codeview_pdb20_debug_info
                    .as_ref()
                    .map(|info| info.filename)
            });
        if let Some(raw) = filename {
            let text = String::from_utf8_lossy(raw);
            let trimmed = text.trim_matches('\0').trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "-".into()
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

fn cstr_at(bytes: &[u8], offset: usize) -> String {
    let Some(rest) = bytes.get(offset..) else {
        return String::new();
    };
    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

fn rva_to_offset(pe: &goblin::pe::PE<'_>, rva: u32) -> Option<usize> {
    if rva == 0 {
        return None;
    }
    for section in &pe.sections {
        let start = section.virtual_address;
        let span = section.virtual_size.max(section.size_of_raw_data);
        if rva >= start && rva < start.saturating_add(span) {
            let delta = rva - start;
            if delta < section.size_of_raw_data {
                return Some(section.pointer_to_raw_data as usize + delta as usize);
            }
        }
    }
    if let Some(optional) = &pe.header.optional_header
        && rva < optional.windows_fields.size_of_headers
    {
        return Some(rva as usize);
    }
    None
}

fn section_for_rva(pe: &goblin::pe::PE<'_>, rva: u32) -> String {
    pe.sections
        .iter()
        .find(|section| {
            let span = section.virtual_size.max(section.size_of_raw_data);
            rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span)
        })
        .and_then(|section| section.name().ok())
        .unwrap_or("-")
        .to_owned()
}

fn header_field(offset: usize, name: &str, value: impl Into<String>) -> ScanNode {
    ScanNode {
        cells: vec![
            format!("0x{offset:X}"),
            name.to_owned(),
            value.into(),
            String::new(),
        ],
        children: Vec::new(),
        row_class: None,
        resource: None,
    }
}

fn header_group(offset: usize, name: &str, extra: &str, children: Vec<ScanNode>) -> ScanNode {
    ScanNode {
        cells: vec![
            format!("0x{offset:X}"),
            name.to_owned(),
            String::new(),
            extra.to_owned(),
        ],
        children,
        row_class: None,
        resource: None,
    }
}

fn machine_display(machine: u16) -> String {
    match machine {
        0x0000 => "UNKNOWN".into(),
        0x014c => "I386".into(),
        0x0166 => "R4000".into(),
        0x01c0 => "ARM".into(),
        0x01c2 => "THUMB".into(),
        0x01c4 => "ARMNT".into(),
        0x01f0 => "POWERPC".into(),
        0x0200 => "IA64".into(),
        0x0266 => "MIPS16".into(),
        0x0284 => "ALPHA64".into(),
        0x0366 => "MIPSFPU".into(),
        0x0466 => "MIPSFPU16".into(),
        0x0ebc => "EBC".into(),
        0x5032 => "RISCV32".into(),
        0x5064 => "RISCV64".into(),
        0x5128 => "RISCV128".into(),
        0x6232 => "LOONGARCH32".into(),
        0x6264 => "LOONGARCH64".into(),
        0x8664 => "AMD64".into(),
        0xaa64 => "ARM64".into(),
        _ => goblin::pe::header::machine_to_str(machine).to_owned(),
    }
}

fn characteristics_text(value: u16) -> String {
    let mut flags = Vec::new();
    for (mask, name) in [
        (0x0001u16, "RelocsStripped"),
        (0x0002, "Executable"),
        (0x0004, "LineNumsStripped"),
        (0x0008, "LocalSymsStripped"),
        (0x0010, "AggressiveWsTrim"),
        (0x0020, "LargeAddressAware"),
        (0x0040, "Reserved"),
        (0x0080, "BytesReversedLo"),
        (0x0100, "32BitMachine"),
        (0x0200, "DebugStripped"),
        (0x0400, "RemovableRunFromSwap"),
        (0x0800, "NetRunFromSwap"),
        (0x1000, "System"),
        (0x2000, "DLL"),
        (0x4000, "UpSystemOnly"),
        (0x8000, "BytesReversedHi"),
    ] {
        if value & mask != 0 {
            flags.push(name);
        }
    }
    flags.join(" | ")
}

fn section_characteristics_text(value: u32) -> String {
    let mut flags = Vec::new();
    for (mask, name) in [
        (0x8000_0000u32, "Write"),
        (0x0000_0020, "Code"),
        (0x2000_0000, "Execute"),
        (0x0000_0040, "Initialized"),
        (0x0000_0080, "Uninitialized"),
        (0x0200_0000, "Discard"),
        (0x1000_0000, "Shared"),
        (0x0800_0000, "NotPaged"),
        (0x0400_0000, "NotCached"),
        (0x0004_0000, "Locked"),
        (0x0008_0000, "Preload"),
        (0x0002_0000, "Purgeable"),
        (0x0000_0200, "Info"),
        (0x0000_0800, "Remove"),
        (0x0000_1000, "COMDAT"),
        (0x0000_8000, "GPREL"),
        (0x0100_0000, "ExtendedRelocations"),
        (0x0000_0001, "DSECT"),
        (0x0000_0002, "NoLoad"),
        (0x0000_0004, "Group"),
        (0x0000_0008, "NoPad"),
        (0x0000_0100, "LinkerOther"),
        (0x4000_0000, "Read"),
    ] {
        if value & mask != 0 {
            flags.push(name);
        }
    }
    let alignment = match value & 0x00F0_0000 {
        0x0010_0000 => Some("Align 1"),
        0x0020_0000 => Some("Align 2"),
        0x0030_0000 => Some("Align 4"),
        0x0040_0000 => Some("Align 8"),
        0x0050_0000 => Some("Align 16"),
        0x0060_0000 => Some("Align 32"),
        0x0070_0000 => Some("Align 64"),
        0x0080_0000 => Some("Align 128"),
        0x0090_0000 => Some("Align 256"),
        0x00A0_0000 => Some("Align 512"),
        0x00B0_0000 => Some("Align 1024"),
        0x00C0_0000 => Some("Align 2048"),
        0x00D0_0000 => Some("Align 4096"),
        0x00E0_0000 => Some("Align 8192"),
        _ => None,
    };
    if let Some(alignment) = alignment {
        flags.push(alignment);
    }
    flags.join(" | ")
}

fn subsystem_text(value: u16) -> String {
    match value {
        0 => "Unknown",
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows CUI",
        5 => "OS/2 CUI",
        7 => "POSIX CUI",
        8 => "Native Windows",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        11 => "EFI Boot Service Driver",
        12 => "EFI Runtime Driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows Boot Application",
        _ => return format!("0x{value:X}"),
    }
    .into()
}

fn dll_characteristics_text(value: u16) -> String {
    let mut flags = Vec::new();
    for (mask, name) in [
        (0x0020u16, "HIGH_ENTROPY_VA"),
        (0x0040, "DYNAMIC_BASE"),
        (0x0080, "FORCE_INTEGRITY"),
        (0x0100, "NX_COMPAT"),
        (0x0200, "NO_ISOLATION"),
        (0x0400, "NO_SEH"),
        (0x0800, "NO_BIND"),
        (0x1000, "APPCONTAINER"),
        (0x2000, "WDM_DRIVER"),
        (0x4000, "GUARD_CF"),
        (0x8000, "TERMINAL_SERVER_AWARE"),
    ] {
        if value & mask != 0 {
            flags.push(name);
        }
    }
    flags.join(" | ")
}

fn header_info(name: &str, value: impl Into<String>, extra: &str) -> ScanNode {
    ScanNode {
        cells: vec![
            String::new(),
            name.to_owned(),
            value.into(),
            extra.to_owned(),
        ],
        children: Vec::new(),
        row_class: None,
        resource: None,
    }
}

fn elf_osabi_name(value: u8) -> &'static str {
    use goblin::elf::header::*;
    match value {
        ELFOSABI_SYSV => "ELFOSABI_SYSV",
        ELFOSABI_HPUX => "ELFOSABI_HPUX",
        ELFOSABI_NETBSD => "ELFOSABI_NETBSD",
        ELFOSABI_GNU => "ELFOSABI_GNU",
        ELFOSABI_SOLARIS => "ELFOSABI_SOLARIS",
        ELFOSABI_AIX => "ELFOSABI_AIX",
        ELFOSABI_IRIX => "ELFOSABI_IRIX",
        ELFOSABI_FREEBSD => "ELFOSABI_FREEBSD",
        ELFOSABI_TRU64 => "ELFOSABI_TRU64",
        ELFOSABI_MODESTO => "ELFOSABI_MODESTO",
        ELFOSABI_OPENBSD => "ELFOSABI_OPENBSD",
        ELFOSABI_ARM_AEABI => "ELFOSABI_ARM_AEABI",
        ELFOSABI_ARM => "ELFOSABI_ARM",
        ELFOSABI_STANDALONE => "ELFOSABI_STANDALONE",
        _ => "ELFOSABI_UNKNOWN",
    }
}

fn build_elf_header_tree(elf: &goblin::elf::Elf<'_>) -> Vec<ScanNode> {
    use goblin::elf::header::{class_to_str, et_to_str, machine_to_str};

    let header = &elf.header;
    let ident = header.e_ident;
    let mut ident_children = Vec::new();
    for (offset, name, description) in [
        (0usize, "EI_MAG0", "ELF magic"),
        (1, "EI_MAG1", "ELF magic"),
        (2, "EI_MAG2", "ELF magic"),
        (3, "EI_MAG3", "ELF magic"),
    ] {
        let value = ident[offset];
        let extra = if offset == 0 {
            description.to_owned()
        } else {
            format!("'{value}'")
        };
        let mut node = header_field(offset, name, format!("0x{}", encode_hex_upper(&[value])));
        node.cells[3] = extra;
        ident_children.push(node);
    }
    let mut node = header_field(
        0x04,
        "EI_CLASS",
        format!("0x{}", encode_hex_upper(&[ident[4]])),
    );
    node.cells[3] = class_to_str(ident[4]).to_owned();
    ident_children.push(node);
    let mut node = header_field(
        0x05,
        "EI_DATA",
        format!("0x{}", encode_hex_upper(&[ident[5]])),
    );
    node.cells[3] = match ident[5] {
        1 => "ELFDATA2LSB (little endian)",
        2 => "ELFDATA2MSB (big endian)",
        _ => "ELFDATAUNKNOWN",
    }
    .to_owned();
    ident_children.push(node);
    let mut node = header_field(
        0x06,
        "EI_VERSION",
        format!("0x{}", encode_hex_upper(&[ident[6]])),
    );
    node.cells[3] = if ident[6] == 1 { "EV_CURRENT" } else { "" }.to_owned();
    ident_children.push(node);
    let mut node = header_field(
        0x07,
        "EI_OSABI",
        format!("0x{}", encode_hex_upper(&[ident[7]])),
    );
    node.cells[3] = elf_osabi_name(ident[7]).to_owned();
    ident_children.push(node);
    ident_children.push(header_field(
        0x08,
        "EI_ABIVERSION",
        format!("0x{}", encode_hex_upper(&[ident[8]])),
    ));
    let pad: Vec<String> = ident[9..16]
        .iter()
        .map(|byte| encode_hex_upper(std::slice::from_ref(byte)))
        .collect();
    let mut node = header_field(0x09, "EI_PAD", pad.join(" "));
    node.cells[3] = format!("{} bytes", ident.len().saturating_sub(9));
    ident_children.push(node);

    let mut children = vec![header_group(0, "e_ident", "16 bytes", ident_children)];
    let mut node = header_field(0x10, "e_type", format!("0x{:04X}", header.e_type));
    node.cells[3] = et_to_str(header.e_type).to_owned();
    children.push(node);
    let mut node = header_field(0x12, "e_machine", format!("0x{:04X}", header.e_machine));
    node.cells[3] = machine_to_str(header.e_machine).to_owned();
    children.push(node);
    let mut node = header_field(0x14, "e_version", format!("0x{:08X}", header.e_version));
    node.cells[3] = if header.e_version == 1 {
        "EV_CURRENT"
    } else {
        ""
    }
    .to_owned();
    children.push(node);
    if elf.is_64 {
        children.push(header_field(
            0x18,
            "e_entry",
            format!("0x{:X}", header.e_entry),
        ));
        children.push(header_field(
            0x20,
            "e_phoff",
            format!("0x{:X}", header.e_phoff),
        ));
        children.push(header_field(
            0x28,
            "e_shoff",
            format!("0x{:X}", header.e_shoff),
        ));
        children.push(header_field(
            0x30,
            "e_flags",
            format!("0x{:08X}", header.e_flags),
        ));
        children.push(header_field(
            0x34,
            "e_ehsize",
            format!("0x{:04X}", header.e_ehsize),
        ));
        children.push(header_field(
            0x36,
            "e_phentsize",
            format!("0x{:04X}", header.e_phentsize),
        ));
        children.push(header_field(
            0x38,
            "e_phnum",
            format!("0x{:04X}", header.e_phnum),
        ));
        children.push(header_field(
            0x3A,
            "e_shentsize",
            format!("0x{:04X}", header.e_shentsize),
        ));
        children.push(header_field(
            0x3C,
            "e_shnum",
            format!("0x{:04X}", header.e_shnum),
        ));
        children.push(header_field(
            0x3E,
            "e_shstrndx",
            format!("0x{:04X}", header.e_shstrndx),
        ));
    } else {
        children.push(header_field(
            0x18,
            "e_entry",
            format!("0x{:08X}", header.e_entry),
        ));
        children.push(header_field(
            0x1C,
            "e_phoff",
            format!("0x{:08X}", header.e_phoff),
        ));
        children.push(header_field(
            0x20,
            "e_shoff",
            format!("0x{:08X}", header.e_shoff),
        ));
        children.push(header_field(
            0x24,
            "e_flags",
            format!("0x{:08X}", header.e_flags),
        ));
        children.push(header_field(
            0x28,
            "e_ehsize",
            format!("0x{:04X}", header.e_ehsize),
        ));
        children.push(header_field(
            0x2A,
            "e_phentsize",
            format!("0x{:04X}", header.e_phentsize),
        ));
        children.push(header_field(
            0x2C,
            "e_phnum",
            format!("0x{:04X}", header.e_phnum),
        ));
        children.push(header_field(
            0x2E,
            "e_shentsize",
            format!("0x{:04X}", header.e_shentsize),
        ));
        children.push(header_field(
            0x30,
            "e_shnum",
            format!("0x{:04X}", header.e_shnum),
        ));
        children.push(header_field(
            0x32,
            "e_shstrndx",
            format!("0x{:04X}", header.e_shstrndx),
        ));
    }
    if let Some(interpreter) = elf.interpreter {
        children.push(header_info("Interpreter", interpreter, "PT_INTERP"));
    }
    let endian = if elf.little_endian {
        "little-endian"
    } else {
        "big-endian"
    };
    let root_name = if elf.is_64 {
        "Elf64_Ehdr"
    } else {
        "Elf32_Ehdr"
    };
    let root_extra = format!("ELF{} {endian}", if elf.is_64 { 64 } else { 32 });
    vec![header_group(0, root_name, &root_extra, children)]
}

fn mach_cpu_type_name(cputype: u32) -> &'static str {
    match cputype {
        0xFFFF_FFFF => "CPU_TYPE_ANY",
        1 => "CPU_TYPE_VAX",
        6 => "CPU_TYPE_MC680X0",
        7 => "CPU_TYPE_X86",
        8 => "CPU_TYPE_MIPS",
        10 => "CPU_TYPE_MC98000",
        11 => "CPU_TYPE_HPPA",
        12 => "CPU_TYPE_ARM",
        13 => "CPU_TYPE_MC88000",
        14 => "CPU_TYPE_SPARC",
        15 => "CPU_TYPE_I860",
        16 => "CPU_TYPE_ALPHA",
        18 => "CPU_TYPE_POWERPC",
        0x0100_0007 => "CPU_TYPE_X86_64",
        0x0100_000C => "CPU_TYPE_ARM64",
        0x0200_000C => "CPU_TYPE_ARM64_32",
        0x0100_0012 => "CPU_TYPE_POWERPC64",
        _ => "CPU_TYPE_UNKNOWN",
    }
}

fn mach_flags_text(mut flags: u32) -> String {
    use goblin::mach::header::*;
    let mut names = Vec::new();
    for (mask, name) in [
        (MH_NOUNDEFS, "MH_NOUNDEFS"),
        (MH_INCRLINK, "MH_INCRLINK"),
        (MH_DYLDLINK, "MH_DYLDLINK"),
        (MH_BINDATLOAD, "MH_BINDATLOAD"),
        (MH_PREBOUND, "MH_PREBOUND"),
        (MH_SPLIT_SEGS, "MH_SPLIT_SEGS"),
        (MH_LAZY_INIT, "MH_LAZY_INIT"),
        (MH_TWOLEVEL, "MH_TWOLEVEL"),
        (MH_FORCE_FLAT, "MH_FORCE_FLAT"),
        (MH_NOMULTIDEFS, "MH_NOMULTIDEFS"),
        (MH_NOFIXPREBINDING, "MH_NOFIXPREBINDING"),
        (MH_PREBINDABLE, "MH_PREBINDABLE"),
        (MH_ALLMODSBOUND, "MH_ALLMODSBOUND"),
        (MH_SUBSECTIONS_VIA_SYMBOLS, "MH_SUBSECTIONS_VIA_SYMBOLS"),
        (MH_CANONICAL, "MH_CANONICAL"),
        (MH_WEAK_DEFINES, "MH_WEAK_DEFINES"),
        (MH_BINDS_TO_WEAK, "MH_BINDS_TO_WEAK"),
        (MH_ALLOW_STACK_EXECUTION, "MH_ALLOW_STACK_EXECUTION"),
        (MH_ROOT_SAFE, "MH_ROOT_SAFE"),
        (MH_SETUID_SAFE, "MH_SETUID_SAFE"),
        (MH_NO_REEXPORTED_DYLIBS, "MH_NO_REEXPORTED_DYLIBS"),
        (MH_PIE, "MH_PIE"),
        (MH_DEAD_STRIPPABLE_DYLIB, "MH_DEAD_STRIPPABLE_DYLIB"),
        (MH_HAS_TLV_DESCRIPTORS, "MH_HAS_TLV_DESCRIPTORS"),
        (MH_NO_HEAP_EXECUTION, "MH_NO_HEAP_EXECUTION"),
        (MH_APP_EXTENSION_SAFE, "MH_APP_EXTENSION_SAFE"),
        (0x0400_0000, "MH_NLIST_OUTOFSYNC_WITH_DYLDINFO"),
        (0x0800_0000, "MH_SIM_SUPPORT"),
        (0x8000_0000, "MH_DYLIB_IN_CACHE"),
    ] {
        if flags & mask != 0 {
            flags &= !mask;
            names.push(name);
        }
    }
    if flags != 0 {
        names.push("UNKNOWN");
    }
    names.join(" | ")
}

fn build_mach_header_nodes(
    mach: &MachO<'_>,
    base: usize,
    architecture_index: Option<usize>,
) -> Vec<ScanNode> {
    use goblin::mach::header::filetype_to_str;

    let header = &mach.header;
    let mut fields = Vec::new();
    let mut node = header_field(base, "magic", format!("0x{:08X}", header.magic));
    node.cells[3] = match (mach.is_64, mach.little_endian) {
        (true, true) => "MH_MAGIC_64",
        (true, false) => "MH_CIGAM_64",
        (false, true) => "MH_MAGIC",
        (false, false) => "MH_CIGAM",
    }
    .to_owned();
    fields.push(node);
    let mut node = header_field(base + 4, "cputype", format!("0x{:08X}", header.cputype));
    node.cells[3] = mach_cpu_type_name(header.cputype).to_owned();
    fields.push(node);
    fields.push(header_field(
        base + 8,
        "cpusubtype",
        format!("0x{:08X}", header.cpusubtype),
    ));
    let mut node = header_field(
        base + 0x0C,
        "filetype",
        format!("0x{:08X}", header.filetype),
    );
    node.cells[3] = filetype_to_str(header.filetype).to_owned();
    fields.push(node);
    fields.push(header_field(
        base + 0x10,
        "ncmds",
        format!("0x{:X}", header.ncmds),
    ));
    fields.push(header_field(
        base + 0x14,
        "sizeofcmds",
        format!("0x{:08X}", header.sizeofcmds),
    ));
    let mut node = header_field(base + 0x18, "flags", format!("0x{:08X}", header.flags));
    node.cells[3] = mach_flags_text(header.flags);
    fields.push(node);
    if mach.is_64 {
        fields.push(header_field(
            base + 0x1C,
            "reserved",
            format!("0x{:08X}", header.reserved),
        ));
    }
    fields.push(header_info(
        "Entry",
        hex(mach.entry),
        if mach.old_style_entry {
            "LC_UNIXTHREAD"
        } else {
            "LC_MAIN"
        },
    ));
    let struct_name = if mach.is_64 {
        "mach_header_64"
    } else {
        "mach_header"
    };
    let name = match architecture_index {
        Some(index) => format!("Architecture {index}: {struct_name}"),
        None => struct_name.to_owned(),
    };
    let extra = format!(
        "{} {} endian",
        mach_cpu_type_name(header.cputype),
        if mach.little_endian { "little" } else { "big" }
    );
    vec![header_group(base, &name, &extra, fields)]
}

pub fn collect_strings(
    target: &str,
    generation: u64,
    current: &Arc<AtomicU64>,
) -> Result<ScanTable, String> {
    collect_strings_cancellable(target, generation, current, &|| false)
}

pub fn collect_strings_cancellable(
    target: &str,
    generation: u64,
    current: &Arc<AtomicU64>,
    cancelled: &dyn Fn() -> bool,
) -> Result<ScanTable, String> {
    let is_cancelled = || current.load(Ordering::Relaxed) != generation || cancelled();
    if let Some((pid, base, _)) = parse_mem_target(target) {
        if is_cancelled() {
            return Err("字符串收集已被新的请求取代".into());
        }
        let mut raw = dump_module_pe_with_options(pid, base, 0, false, false)
            .map_err(|error| format!("读取模块内存失败: {error}"))?;
        if raw.len() > MAX_PARSE {
            raw.truncate(MAX_PARSE);
        }
        if is_cancelled() {
            return Err("字符串收集已被新的请求取代".into());
        }
        Ok(strings(&raw))
    } else {
        let mut file = File::open(target).map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        let mut buffer = vec![0u8; 1024 * 1024];
        while bytes.len() < MAX_PARSE {
            if is_cancelled() {
                return Err("字符串收集已被新的请求取代".into());
            }
            let want = (MAX_PARSE - bytes.len()).min(buffer.len());
            let count = file
                .read(&mut buffer[..want])
                .map_err(|error| error.to_string())?;
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
        if is_cancelled() {
            return Err("字符串收集已被新的请求取代".into());
        }
        Ok(strings(&bytes))
    }
}

/// 只读取文件头判断界面应直接进入的扫描类型：0 通用、1 PE、2 ELF、3 Mach-O。
pub fn detect_file_format(path: &Path) -> usize {
    let Ok(mut file) = File::open(path) else {
        return 0;
    };
    let mut head = [0u8; 16];
    if file.read_exact(&mut head).is_err() {
        return 0;
    }
    match goblin::peek_bytes(&head) {
        Ok(goblin::Hint::PE) => 1,
        Ok(goblin::Hint::Elf(_)) => 2,
        Ok(goblin::Hint::Mach(_) | goblin::Hint::MachFat(_)) => 3,
        _ => 0,
    }
}

pub fn scan(target: &str, generation: u64, current: &Arc<AtomicU64>) -> Result<Report, String> {
    scan_cancellable(target, generation, current, &|| false)
}

pub fn scan_cancellable(
    target: &str,
    generation: u64,
    current: &Arc<AtomicU64>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Report, String> {
    let is_cancelled = || current.load(Ordering::Relaxed) != generation || cancelled();
    let memory_target = parse_mem_target(target);
    let mut memory_summary: Option<(String, u32, u64, usize, String, String)> = None;
    let (bytes, general, length) = if let Some((pid, base, size)) = memory_target {
        if is_cancelled() {
            return Err("扫描已被新的请求取代".into());
        }
        let raw = dump_module_pe_with_options(pid, base, 0, false, false)
            .map_err(|error| format!("读取模块内存失败: {error}"))?;
        let length = raw.len();
        let canonical = format!("mem://{pid}:0x{base:X}:0x{size:X}");
        let process_path = process_path(pid).unwrap_or_default();
        let process_name = Path::new(&process_path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| format!("PID {pid}"));
        let entropy = if raw.is_empty() {
            "0.00000".to_owned()
        } else {
            entropy_bytes(&raw)
        };
        let general = vec![
            ("文件路径".to_owned(), canonical.clone()),
            ("文件类型".to_owned(), "PE".to_owned()),
            (
                "文件大小".to_owned(),
                format!("{} ({})", size, format_size(size as u64)),
            ),
            ("架构".to_owned(), "-".to_owned()),
            ("创建时间".to_owned(), "-".to_owned()),
            ("修改时间".to_owned(), "-".to_owned()),
            ("访问时间".to_owned(), "-".to_owned()),
            ("CRC32".to_owned(), format!("{:08X}", crc32fast::hash(&raw))),
            ("MD5".to_owned(), encode_hex_lower(&md5::Md5::digest(&raw))),
            (
                "SHA1".to_owned(),
                encode_hex_lower(&sha1::Sha1::digest(&raw)),
            ),
            (
                "SHA256".to_owned(),
                encode_hex_lower(&sha2::Sha256::digest(&raw)),
            ),
            ("熵值".to_owned(), entropy),
        ];
        memory_summary = Some((canonical, pid, base, size, process_name, process_path));
        let bytes = raw[..raw.len().min(MAX_PARSE)].to_vec();
        (bytes, general, length as u64)
    } else {
        let path = Path::new(target);
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        if !metadata.is_file() {
            return Err("不是普通文件".into());
        }
        let (mut md5, mut sha1, mut sha256, mut crc) = (
            Md5::new(),
            Sha1::new(),
            Sha256::new(),
            crc32fast::Hasher::new(),
        );
        let mut histogram = [0u64; 256];
        let mut bytes = Vec::with_capacity(metadata.len().min(MAX_PARSE as u64) as usize);
        let mut buffer = vec![0u8; 1024 * 1024];
        let mut length = 0u64;
        loop {
            if is_cancelled() {
                return Err("扫描已被新的请求取代".into());
            }
            let count = file.read(&mut buffer).map_err(|e| e.to_string())?;
            if count == 0 {
                break;
            }
            let block = &buffer[..count];
            md5.update(block);
            sha1.update(block);
            sha256.update(block);
            crc.update(block);
            for byte in block {
                histogram[*byte as usize] += 1;
            }
            length += count as u64;
            let keep = (MAX_PARSE - bytes.len()).min(count);
            bytes.extend_from_slice(&block[..keep]);
        }
        let after = file.metadata().map_err(|e| e.to_string())?;
        if length != metadata.len()
            || after.len() != metadata.len()
            || after.modified().ok() != metadata.modified().ok()
        {
            return Err("文件在扫描过程中发生变化，请重新打开".into());
        }
        let entropy: f64 = histogram
            .iter()
            .filter(|count| **count > 0)
            .map(|count| {
                let p = *count as f64 / length as f64;
                -p * p.log2()
            })
            .sum();
        let general = vec![
            ("文件路径".to_owned(), path.display().to_string()),
            ("文件类型".to_owned(), "Data".to_owned()),
            (
                "文件大小".to_owned(),
                format!("{length} B ({})", format_size(length)),
            ),
            ("架构".to_owned(), "-".to_owned()),
            ("创建时间".to_owned(), timestamp(metadata.created())),
            ("修改时间".to_owned(), timestamp(metadata.modified())),
            ("访问时间".to_owned(), timestamp(metadata.accessed())),
            ("CRC32".to_owned(), format!("{:08X}", crc.finalize())),
            ("MD5".to_owned(), encode_hex_lower(&md5.finalize())),
            ("SHA1".to_owned(), encode_hex_lower(&sha1.finalize())),
            ("SHA256".to_owned(), encode_hex_lower(&sha256.finalize())),
            (
                "熵值".to_owned(),
                if entropy == 0.0 {
                    "0.00000".into()
                } else {
                    format!("{entropy:.5}")
                },
            ),
        ];
        (bytes, general, length)
    };
    let mut result = Report {
        general,
        format: 0,
        tables: Vec::new(),
        strings: ScanTable::new(&["序号", "偏移", "值"]),
        summary_up: None,
        summary_down: None,
        warning: None,
        image_base: 0,
        size_of_headers: 0,
        sections: Vec::new(),
        import_groups: Vec::new(),
        reloc_groups: Vec::new(),
    };
    if length > MAX_PARSE as u64 {
        result.warning = Some("结构化解析限制为 256 MB，哈希值覆盖完整文件".into());
        return Ok(result);
    }
    let parsed = Object::parse(&bytes).or_else(|first_error| {
        let mut options = goblin::pe::options::ParseOptions::default();
        options.parse_attribute_certificates = false;
        options.parse_resources = false;
        options.parse_tls_data = false;
        options.parse_imports = false;
        options.parse_mode = goblin::pe::options::ParseMode::Permissive;
        goblin::pe::PE::parse_with_opts(&bytes, &options)
            .map(Object::PE)
            .map_err(|_| first_error)
    });
    match parsed {
        Ok(Object::PE(pe)) => {
            result.format = 1;
            result.image_base = pe.image_base;
            result.size_of_headers = pe
                .header
                .optional_header
                .as_ref()
                .map(|optional| optional.windows_fields.size_of_headers as u64)
                .unwrap_or(0);
            result.sections = pe
                .sections
                .iter()
                .map(|section| ScanSection {
                    virtual_address: section.virtual_address as u64,
                    virtual_size: section.virtual_size as u64,
                    raw_pointer: section.pointer_to_raw_data as u64,
                    raw_size: section.size_of_raw_data as u64,
                })
                .collect();
            result.general[1].1 = if pe.is_64 {
                "PE32+ (64-bit)"
            } else {
                "PE32 (32-bit)"
            }
            .into();
            result.general[3].1 =
                goblin::pe::header::machine_to_str(pe.header.coff_header.machine).into();
            let mut headers_table = key_values();
            headers_table.nodes = Some(build_pe_header_tree(&bytes, &pe));
            let mut sections = ScanTable::new(&[
                "名称",
                "VirtualSize",
                "VirtualAddress",
                "SizeOfRawData",
                "PointerToRawData",
                "PointerToRelocations",
                "PointerToLinenumbers",
                "NumberOfRelocations",
                "NumberOfLinenumbers",
                "熵值",
                "Characteristics",
            ]);
            for section in &pe.sections {
                let start = section.pointer_to_raw_data as usize;
                let end = start
                    .saturating_add(section.size_of_raw_data as usize)
                    .min(bytes.len());
                let section_entropy = if start < end {
                    entropy_bytes(&bytes[start..end])
                } else {
                    "-".into()
                };
                sections.push(vec![
                    section.name().unwrap_or("<invalid name>").to_owned(),
                    hex(section.virtual_size),
                    hex(section.virtual_address),
                    hex(section.size_of_raw_data),
                    hex(section.pointer_to_raw_data),
                    "0".into(),
                    "0".into(),
                    "0".into(),
                    "0".into(),
                    section_entropy,
                    {
                        let decoded = section_characteristics_text(section.characteristics);
                        if decoded.is_empty() {
                            hex(section.characteristics)
                        } else {
                            format!("{}  ({decoded})", hex(section.characteristics))
                        }
                    },
                ]);
            }
            let (import_table, import_funcs, import_groups) = build_import_tables(&bytes, &pe);
            result.import_groups = import_groups;
            let mut export_table = ScanTable::new(&["名称", "值"]);
            let mut export_funcs =
                ScanTable::new(&["序号", "Ordinal Hex", "FunctionAddress", "名称"]);
            if let Some(data) = &pe.export_data {
                let dir = &data.export_directory_table;
                for (name, value) in [
                    ("Characteristics", dir.export_flags),
                    ("TimeDateStamp", dir.time_date_stamp),
                    ("MajorVersion", dir.major_version as u32),
                    ("MinorVersion", dir.minor_version as u32),
                    ("Name", dir.name_rva),
                    ("Base", dir.ordinal_base),
                    ("NumberOfFunctions", dir.address_table_entries),
                    ("NumberOfNames", dir.number_of_name_pointers),
                    ("AddressOfFunctions", dir.export_address_table_rva),
                    ("AddressOfNames", dir.name_pointer_rva),
                    ("AddressOfNameOrdinals", dir.ordinal_table_rva),
                ] {
                    export_table.push(vec![name.to_owned(), format!("0x{value:X}")]);
                }
                for (index, name_rva) in data
                    .export_name_pointer_table
                    .iter()
                    .take(MAX_ROWS)
                    .enumerate()
                {
                    let name = rva_to_offset(&pe, *name_rva)
                        .map(|offset| cstr_at(&bytes, offset))
                        .unwrap_or_default();
                    let ordinal_index = data
                        .export_ordinal_table
                        .get(index)
                        .copied()
                        .unwrap_or(index as u16) as usize;
                    let ordinal = dir.ordinal_base.wrapping_add(ordinal_index as u32);
                    let function_rva = match data.export_address_table.get(ordinal_index) {
                        Some(goblin::pe::export::ExportAddressTableEntry::ExportRVA(rva))
                        | Some(goblin::pe::export::ExportAddressTableEntry::ForwarderRVA(rva)) => {
                            *rva
                        }
                        None => 0,
                    };
                    export_funcs.push(vec![
                        ordinal.to_string(),
                        format!("0x{ordinal:X}"),
                        format!("0x{function_rva:X}"),
                        name,
                    ]);
                }
            }
            if let Some((target, pid, base, size, process_name, process_path)) = &memory_summary {
                let mut up = key_values();
                kv(&mut up, "文件路径", target);
                kv(&mut up, "PID", pid);
                kv(&mut up, "进程名", process_name);
                kv(&mut up, "进程路径", process_path);
                kv(&mut up, "内存基址", format!("0x{base:X}"));
                kv(&mut up, "内存大小", format!("0x{size:X}"));
                result.summary_up = Some(up);
            }
            let mut down = key_values();
            let image_size = pe
                .header
                .optional_header
                .as_ref()
                .map(|optional| optional.windows_fields.size_of_image)
                .unwrap_or(0);
            let (linker_major, linker_minor) = pe
                .header
                .optional_header
                .as_ref()
                .map(|optional| {
                    (
                        optional.standard_fields.major_linker_version,
                        optional.standard_fields.minor_linker_version,
                    )
                })
                .unwrap_or((0, 0));
            kv(&mut down, "镜像基址", format!("0x{:016X}", pe.image_base));
            kv(&mut down, "镜像大小", format!("0x{:08X}", image_size));
            kv(&mut down, "程序入口", format!("0x{:08X}", pe.entry));
            kv(
                &mut down,
                "编译器",
                compiler_name(linker_major, linker_minor),
            );
            kv(
                &mut down,
                "编译时间",
                pe_build_time(pe.header.coff_header.time_date_stamp),
            );
            kv(&mut down, "符号文件", pe_pdb_filename(&pe));
            result.summary_down = Some(down);
            let data_dir_table = build_data_directory_table(&bytes, &pe);
            let delay_import_table = build_delay_import_table(&bytes, &pe);
            let mut resources_table = key_values();
            resources_table.nodes = Some(build_resources_tree(&bytes, &pe));
            let load_config_table = build_load_config_table(&pe);
            let (dotnet_fields, dotnet_streams) = build_dotnet_tables(&bytes, &pe);
            let (reloc_table, reloc_items, reloc_groups) = build_relocation_tables(&bytes, &pe);
            result.reloc_groups = reloc_groups;
            let debug_table = build_debug_table(&bytes, &pe);
            result.tables = vec![
                ("headers".into(), headers_table),
                ("sections".into(), sections),
                ("importTable".into(), import_table),
                ("importFuncs".into(), import_funcs),
                ("exportTable".into(), export_table),
                ("exportFuncs".into(), export_funcs),
                ("scanPeDataDir".into(), data_dir_table),
                ("scanDelayImport".into(), delay_import_table),
                ("resources".into(), resources_table),
                ("scanLoadConfig".into(), load_config_table),
                ("scanDotNetFields".into(), dotnet_fields),
                ("scanDotNetStreams".into(), dotnet_streams),
                ("reloc".into(), reloc_table),
                ("relocItems".into(), reloc_items),
                ("debug".into(), debug_table),
            ];
        }
        Ok(Object::Elf(elf)) => {
            result.format = 2;
            result.general[1].1 = if elf.is_64 { "ELF64" } else { "ELF32" }.into();
            result.general[3].1 = goblin::elf::header::machine_to_str(elf.header.e_machine).into();
            let mut header = key_values();
            header.nodes = Some(build_elf_header_tree(&elf));
            let mut programs = ScanTable::new(&[
                "序号",
                "类型",
                "偏移",
                "虚拟地址",
                "物理地址",
                "文件大小",
                "内存大小",
                "标志",
                "对齐",
            ]);
            for (index, h) in elf.program_headers.iter().enumerate() {
                programs.push(vec![
                    index.to_string(),
                    goblin::elf::program_header::pt_to_str(h.p_type).into(),
                    hex(h.p_offset),
                    hex(h.p_vaddr),
                    hex(h.p_paddr),
                    hex(h.p_filesz),
                    hex(h.p_memsz),
                    elf_program_flags(h.p_flags),
                    hex(h.p_align),
                ]);
            }
            let mut sections = ScanTable::new(&[
                "序号",
                "名称",
                "类型",
                "标志",
                "地址",
                "偏移",
                "大小",
                "链接",
                "信息",
                "对齐",
                "项大小",
            ]);
            for (index, h) in elf.section_headers.iter().enumerate() {
                sections.push(vec![
                    index.to_string(),
                    elf.shdr_strtab.get_at(h.sh_name).unwrap_or("").into(),
                    goblin::elf::section_header::sht_to_str(h.sh_type).into(),
                    elf_section_flags(h.sh_flags),
                    hex(h.sh_addr),
                    hex(h.sh_offset),
                    hex(h.sh_size),
                    h.sh_link.to_string(),
                    h.sh_info.to_string(),
                    hex(h.sh_addralign),
                    hex(h.sh_entsize),
                ]);
            }
            let mut symbols = ScanTable::new(&[
                "序号",
                "名称",
                "值",
                "大小",
                "类型",
                "绑定",
                "可见性",
                "索引",
                "节",
            ]);
            let mut symbol_index = 0usize;
            for sym in elf.syms.iter().take(MAX_ROWS) {
                let section = elf
                    .section_headers
                    .get(sym.st_shndx)
                    .and_then(|h| elf.shdr_strtab.get_at(h.sh_name))
                    .unwrap_or("")
                    .to_owned();
                symbols.push(vec![
                    symbol_index.to_string(),
                    elf.strtab.get_at(sym.st_name).unwrap_or("").into(),
                    hex(sym.st_value),
                    sym.st_size.to_string(),
                    elf_symbol_type(sym.st_type()).into(),
                    elf_symbol_bind(sym.st_bind()).into(),
                    elf_symbol_vis(sym.st_visibility()).into(),
                    sym.st_shndx.to_string(),
                    section,
                ]);
                symbol_index += 1;
            }
            for sym in elf
                .dynsyms
                .iter()
                .take(MAX_ROWS.saturating_sub(symbols.rows.len()))
            {
                let section = elf
                    .section_headers
                    .get(sym.st_shndx)
                    .and_then(|h| elf.shdr_strtab.get_at(h.sh_name))
                    .unwrap_or("")
                    .to_owned();
                symbols.push(vec![
                    symbol_index.to_string(),
                    elf.dynstrtab.get_at(sym.st_name).unwrap_or("").into(),
                    hex(sym.st_value),
                    sym.st_size.to_string(),
                    elf_symbol_type(sym.st_type()).into(),
                    elf_symbol_bind(sym.st_bind()).into(),
                    elf_symbol_vis(sym.st_visibility()).into(),
                    sym.st_shndx.to_string(),
                    section,
                ]);
                symbol_index += 1;
            }
            let mut dynamic = ScanTable::new(&["标签", "类型", "值", "附加信息"]);
            if let Some(entries) = &elf.dynamic {
                for d in entries.dyns.iter().take(MAX_ROWS) {
                    dynamic.push(vec![
                        format!("0x{:X}", d.d_tag),
                        String::new(),
                        format!("0x{:X}", d.d_val),
                        String::new(),
                    ]);
                }
            }
            result.sections = elf
                .section_headers
                .iter()
                .filter(|h| h.sh_size > 0 && h.sh_addr != 0)
                .map(|h| ScanSection {
                    virtual_address: h.sh_addr,
                    virtual_size: h.sh_size,
                    raw_pointer: h.sh_offset,
                    raw_size: if h.sh_type == goblin::elf::section_header::SHT_NOBITS {
                        0
                    } else {
                        h.sh_size
                    },
                })
                .collect();
            let mut libraries = ScanTable::new(&["库"]);
            for lib in elf.libraries {
                libraries.push(vec![lib.to_owned()]);
            }
            result.tables = vec![
                ("scanElfHeader".into(), header),
                ("scanElfPrograms".into(), programs),
                ("scanElfSections".into(), sections),
                ("scanElfSymbols".into(), symbols),
                ("scanElfDynamic".into(), dynamic),
                ("libraries".into(), libraries),
            ];
        }
        Ok(Object::Mach(mach)) => {
            result.format = 3;
            result.general[1].1 = "Mach-O".into();
            let mut header_nodes: Vec<ScanNode> = Vec::new();
            let mut segments = ScanTable::new(&[
                "序号",
                "名称",
                "虚拟地址",
                "虚拟大小",
                "文件偏移",
                "文件大小",
                "最大保护",
                "初始保护",
                "段数",
            ]);
            let mut sections = ScanTable::new(&[
                "序号",
                "名称",
                "段名",
                "地址",
                "大小",
                "偏移",
                "对齐",
                "重定位偏移",
                "标志",
            ]);
            let mut symbols = ScanTable::new(&["序号", "类型", "Section", "Desc", "值", "名称"]);
            let mut libraries = ScanTable::new(&["库"]);
            let mut section_index = 0usize;
            let mut symbol_index = 0usize;
            let parsed = (|| -> Result<(), String> {
                match mach {
                    Mach::Binary(mach) => {
                        result.general[3].1 = format!("CPU 0x{:X}", mach.header.cputype);
                        mach_tables(
                            &mach,
                            0,
                            None,
                            &mut header_nodes,
                            &mut segments,
                            &mut sections,
                            &mut symbols,
                            &mut libraries,
                            &mut result.sections,
                            &mut section_index,
                            &mut symbol_index,
                        )?;
                    }
                    Mach::Fat(fat) => {
                        result.general[1].1 = "Mach-O Universal".into();
                        result.general[3].1 = format!("{} architectures", fat.narches);
                        let arches = fat.arches().map_err(|e| e.to_string())?;
                        let mut fat_children = Vec::new();
                        if let Some(raw) = bytes.get(0..4) {
                            let magic = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                            let mut node = header_field(0, "magic", format!("0x{magic:08X}"));
                            node.cells[3] = "FAT_MAGIC".into();
                            fat_children.push(node);
                        }
                        fat_children.push(header_field(
                            4,
                            "nfat_arch",
                            format!("0x{:X}", fat.narches),
                        ));
                        let mut arch_headers = Vec::new();
                        for index in 0..fat.narches.min(64) {
                            let base = arches
                                .get(index)
                                .map(|arch| arch.offset as usize)
                                .unwrap_or(0);
                            match fat.get(index).map_err(|e| e.to_string())? {
                                SingleArch::MachO(mach) => mach_tables(
                                    &mach,
                                    base,
                                    Some(index),
                                    &mut arch_headers,
                                    &mut segments,
                                    &mut sections,
                                    &mut symbols,
                                    &mut libraries,
                                    &mut result.sections,
                                    &mut section_index,
                                    &mut symbol_index,
                                )?,
                                SingleArch::Archive(_) => {
                                    arch_headers.push(header_info(
                                        &format!("Archive architecture {index}"),
                                        index.to_string(),
                                        "archive",
                                    ));
                                }
                            }
                        }
                        fat_children.extend(arch_headers);
                        header_nodes.push(header_group(
                            0,
                            "fat_header",
                            &format!("{} architectures", fat.narches),
                            fat_children,
                        ));
                    }
                }
                Ok(())
            })();
            if let Err(error) = parsed {
                result.warning = Some(format!("Malformed binary: {error}"));
            }
            let mut header = key_values();
            header.nodes = Some(header_nodes);
            result.tables = vec![
                ("scanMachOHeader".into(), header),
                ("scanMachOSegments".into(), segments),
                ("scanMachOSections".into(), sections),
                ("scanMachOSymbols".into(), symbols),
                ("libraries".into(), libraries),
            ];
        }
        Ok(_) => {
            result.general[1].1 = "Data / other container".into();
        }
        Err(error) => {
            if bytes.starts_with(b"MZ")
                || bytes.starts_with(b"\x7FELF")
                || matches!(
                    bytes.get(..4),
                    Some(
                        [0xcf, 0xfa, 0xed, 0xfe]
                            | [0xfe, 0xed, 0xfa, 0xcf]
                            | [0xce, 0xfa, 0xed, 0xfe]
                            | [0xfe, 0xed, 0xfa, 0xce]
                            | [0xca, 0xfe, 0xba, 0xbe]
                    )
                )
            {
                result.warning = Some(format!("Malformed binary: {error}"));
                result.general[1].1 = "Malformed binary".into();
            }
        }
    }
    if result.strings.truncated || result.tables.iter().any(|(_, table)| table.truncated) {
        let warning = "显示数据已截断：每表最多 100,000 行 / 32 MB，每单元格最多 16 KB";
        if let Some(existing) = &mut result.warning {
            existing.push_str("; ");
            existing.push_str(warning);
        } else {
            result.warning = Some(warning.into());
        }
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn mach_tables(
    mach: &MachO<'_>,
    base_offset: usize,
    architecture_index: Option<usize>,
    header_nodes: &mut Vec<ScanNode>,
    segments: &mut ScanTable,
    sections: &mut ScanTable,
    symbols: &mut ScanTable,
    libraries: &mut ScanTable,
    scan_sections: &mut Vec<ScanSection>,
    section_index: &mut usize,
    symbol_index: &mut usize,
) -> Result<(), String> {
    // Load commands 直接挂在对应架构的 Mach header 节点之后。
    header_nodes.extend(build_mach_header_nodes(
        mach,
        base_offset,
        architecture_index,
    ));
    for (segment_index, segment) in mach.segments.iter().enumerate() {
        segments.push(vec![
            segment_index.to_string(),
            segment.name().unwrap_or("").to_owned(),
            hex(segment.vmaddr),
            hex(segment.vmsize),
            hex(segment.fileoff),
            hex(segment.filesize),
            format!("{:X}", segment.maxprot),
            format!("{:X}", segment.initprot),
            segment.nsects.to_string(),
        ]);
        for (section, _) in segment.sections().map_err(|e| e.to_string())? {
            if section.size > 0 {
                let zerofill = matches!(section.flags & 0xFF, 1 | 0xc | 0x12);
                scan_sections.push(ScanSection {
                    virtual_address: section.addr,
                    virtual_size: section.size,
                    raw_pointer: u64::from(section.offset),
                    raw_size: if zerofill { 0 } else { section.size },
                });
            }
            sections.push(vec![
                section_index.to_string(),
                section.name().unwrap_or("").to_owned(),
                section.segname().unwrap_or("").to_owned(),
                hex(section.addr),
                hex(section.size),
                hex(section.offset),
                hex(section.align),
                hex(section.reloff),
                hex(section.flags),
            ]);
            *section_index += 1;
        }
    }
    if let Some(syms) = &mach.symbols {
        for symbol in syms.iter().take(MAX_ROWS) {
            let (name, symbol) = symbol.map_err(|e| e.to_string())?;
            symbols.push(vec![
                symbol_index.to_string(),
                goblin::mach::symbols::n_type_to_str(symbol.n_type).to_owned(),
                symbol.n_sect.to_string(),
                symbol.n_desc.to_string(),
                hex(symbol.n_value),
                name.to_owned(),
            ]);
            *symbol_index += 1;
        }
    }
    for lib in &mach.libs {
        libraries.push(vec![(*lib).to_owned()]);
    }
    Ok(())
}

fn strings(bytes: &[u8]) -> ScanTable {
    let mut output = ScanTable::new(&["序号", "偏移", "值"]);
    let mut index = 0usize;
    let mut start = 0;
    for end in 0..=bytes.len() {
        if end < bytes.len() && (bytes[end].is_ascii_graphic() || bytes[end] == b' ') {
            continue;
        }
        if end - start >= 4 {
            index += 1;
            output.push(vec![
                index.to_string(),
                hex(start),
                String::from_utf8_lossy(&bytes[start..end.min(start + 2048)]).into_owned(),
            ]);
        }
        start = end + 1;
        if output.rows.len() >= MAX_ROWS {
            break;
        }
    }
    for alignment in 0..2 {
        let mut pos = alignment;
        while pos + 1 < bytes.len() && output.rows.len() < MAX_ROWS {
            let start = pos;
            let mut units = Vec::new();
            while pos + 1 < bytes.len() {
                let unit = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
                if unit < 0x20
                    || unit == 0x7f
                    || (0xd800..=0xdfff).contains(&unit)
                    || unit == 0xffff
                {
                    break;
                }
                if units.len() < 4 && unit > 0x7e {
                    break;
                }
                if units.len() < 2048 {
                    units.push(unit);
                }
                pos += 2;
            }
            if units.len() >= 4 {
                index += 1;
                output.push(vec![
                    index.to_string(),
                    hex(start),
                    String::from_utf16_lossy(&units),
                ]);
            }
            pos += 2;
        }
    }
    output
        .rows
        .sort_by_key(|row| u64::from_str_radix(row[1].trim_start_matches("0x"), 16).unwrap_or(0));
    output
}

fn timestamp(time: io::Result<SystemTime>) -> String {
    time.ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|time| {
            format_filetime(crate::domain::time::unix_secs_to_filetime_ticks(
                time.as_secs(),
            ))
        })
        .unwrap_or_else(|| "-".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::process;

    #[test]
    fn format_detection_matches_scanner_formats() {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let write = |bytes: &[u8]| {
            let path = env::temp_dir().join(format!(
                "opensysview-format-{}-{}.bin",
                process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::write(&path, bytes).unwrap();
            path
        };
        let mut pe = vec![0u8; 16];
        pe[..2].copy_from_slice(b"MZ");
        let mut elf = vec![0u8; 16];
        elf[..4].copy_from_slice(b"\x7fELF");
        let mut mach = vec![0u8; 16];
        mach[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        let text = b"hello world 12345".to_vec();
        for (bytes, expected) in [(pe, 1), (elf, 2), (mach, 3), (text, 0)] {
            let path = write(&bytes);
            assert_eq!(detect_file_format(&path), expected);
            fs::remove_file(path).unwrap();
        }
    }

    fn scan_bytes(bytes: &[u8]) -> Report {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let path = env::temp_dir().join(format!(
            "opensysview-parse-{}-{}.bin",
            process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, bytes).unwrap();
        let result = scan(&path.to_string_lossy(), 1, &Arc::new(AtomicU64::new(1))).unwrap();
        fs::remove_file(path).unwrap();
        result
    }

    #[test]
    fn memory_target_parsing_and_module_image_scan_produce_summary_tables() {
        assert_eq!(
            parse_mem_target("mem://1234:0x140000000:0x1000"),
            Some((1234, 0x140000000, 0x1000))
        );
        assert_eq!(parse_mem_target("mem://0:0x140000000:0x1000"), None);
        assert_eq!(
            parse_mem_target("mem://0:0xFFFFF80000000000:0x1000"),
            Some((0, 0xFFFF_F800_0000_0000, 0x1000))
        );
        assert_eq!(parse_mem_target("C:\\Windows\\notepad.exe"), None);
        let base = unsafe {
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null())
        } as usize as u64;
        assert_ne!(base, 0);
        let target = format!("mem://{}:0x{base:X}:0x1000000", process::id());
        let report = scan(&target, 1, &Arc::new(AtomicU64::new(1))).unwrap();
        assert_eq!(report.format, 1);
        let up = report.summary_up.as_ref().unwrap();
        assert_eq!(up.rows.len(), 6);
        assert_eq!(up.rows[0][0], "文件路径");
        assert_eq!(up.rows[0][1], target);
        assert!(up.rows[2][1].to_lowercase().contains("opensysview"));
        let down = report.summary_down.as_ref().unwrap();
        assert_eq!(down.rows.len(), 6);
        assert_eq!(down.rows[0][0], "镜像基址");
        assert!(down.rows[0][1].starts_with("0x"));
        let table = |key: &str| {
            &report
                .tables
                .iter()
                .find(|(name, _)| name == key)
                .unwrap()
                .1
        };
        assert!(!table("sections").rows.is_empty());
        assert!(table("sections").rows.iter().any(|row| {
            let value = row.last().map(String::as_str).unwrap_or("");
            value.contains("Read") && (value.contains("Code") || value.contains("Initialized"))
        }));
        assert!(
            table("scanPeDataDir")
                .row_classes
                .iter()
                .any(|class| class.as_deref() == Some("row-muted"))
        );
        fn has_green(nodes: &[ScanNode]) -> bool {
            nodes.iter().any(|node| {
                (node.cells.get(1).map(String::as_str) == Some("AddressOfEntryPoint")
                    && node.row_class.as_deref() == Some("row-green"))
                    || (node.cells.get(1).map(String::as_str) == Some("ImageBase")
                        && node.row_class.as_deref() == Some("row-green"))
                    || (node.cells.get(1).map(String::as_str) == Some("SizeOfImage")
                        && node.row_class.as_deref() == Some("row-green"))
                    || has_green(&node.children)
            })
        }
        assert!(has_green(table("headers").nodes.as_deref().unwrap_or(&[])));
        assert!(!table("importTable").rows.is_empty());
        assert!(!table("importFuncs").rows.is_empty());
        assert!(!report.import_groups.is_empty());
        let grouped: usize = report
            .import_groups
            .iter()
            .map(|group| group.end.saturating_sub(group.start))
            .sum();
        assert_eq!(grouped, table("importFuncs").rows.len());
        assert_eq!(table("scanPeDataDir").rows.len(), 16);
        assert!(
            table("headers")
                .nodes
                .as_ref()
                .is_some_and(|nodes| !nodes.is_empty())
        );
        assert!(!table("reloc").rows.is_empty());
        assert!(!table("relocItems").rows.is_empty());
        let reloc_grouped: usize = report
            .reloc_groups
            .iter()
            .map(|group| group.end.saturating_sub(group.start))
            .sum();
        assert_eq!(reloc_grouped, table("relocItems").rows.len());
        assert!(!table("scanLoadConfig").rows.is_empty());
        let load_config = table("scanLoadConfig");
        assert_eq!(load_config.rows[0][0], "Size");
        assert!(load_config.rows[0][1].starts_with("0x"));
        assert_eq!(load_config.rows[1][3], "创建时间戳");
        assert!(load_config.rows.iter().all(|row| row.len() == 4));
        assert!(!table("debug").rows.is_empty());
    }

    #[test]
    fn hashes_and_empty_file_entropy_use_real_file_bytes() {
        let report = scan_bytes(b"abc");
        let value = |name: &str| {
            report
                .general
                .iter()
                .find(|(label, _)| label == name)
                .unwrap()
                .1
                .clone()
        };
        assert_eq!(value("MD5"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(value("SHA1"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            value("SHA256"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(value("CRC32"), "352441C2");
        assert_eq!(scan_bytes(b"").general[11].1, "0.00000");
    }

    #[test]
    fn pe_elf_and_mach_headers_are_parsed_from_the_same_document_model() {
        let mut pe = vec![0; 1024];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0xb0..0xb8].copy_from_slice(&0x140000000u64.to_le_bytes());
        pe[0xb8..0xbc].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0xbc..0xc0].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x188..0x190].copy_from_slice(b".text\0\0\0");
        pe[0x190..0x194].copy_from_slice(&1u32.to_le_bytes());
        pe[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0x198..0x19c].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x19c..0x1a0].copy_from_slice(&0x200u32.to_le_bytes());
        let report = scan_bytes(&pe);
        assert_eq!(report.format, 1);
        let sections = report
            .tables
            .iter()
            .find(|(key, _)| key == "sections")
            .unwrap();
        assert_eq!(sections.1.rows[0][0], ".text");
        let mut elf = vec![0; 64];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        let elf_report = scan_bytes(&elf);
        assert_eq!(elf_report.format, 2);
        let elf_header = elf_report
            .tables
            .iter()
            .find(|(key, _)| key == "scanElfHeader")
            .unwrap();
        assert!(elf_header.1.rows.is_empty());
        let elf_nodes = elf_header.1.nodes.as_deref().unwrap();
        assert_eq!(elf_nodes[0].cells[1], "Elf64_Ehdr");
        let elf_group_names: Vec<&str> = elf_nodes[0]
            .children
            .iter()
            .map(|node| node.cells[1].as_str())
            .collect();
        assert!(elf_group_names.contains(&"e_ident"));
        assert!(elf_group_names.contains(&"e_entry"));
        assert_eq!(elf_nodes[0].children[0].cells[1], "e_ident");
        assert!(elf_nodes[0].children[0].children.len() >= 9);
        let mut mach = vec![0; 32];
        mach[..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
        mach[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
        mach[8..12].copy_from_slice(&3u32.to_le_bytes());
        mach[12..16].copy_from_slice(&2u32.to_le_bytes());
        let mach_report = scan_bytes(&mach);
        assert_eq!(mach_report.format, 3);
        let mach_header = mach_report
            .tables
            .iter()
            .find(|(key, _)| key == "scanMachOHeader")
            .unwrap();
        assert!(mach_header.1.rows.is_empty());
        let mach_nodes = mach_header.1.nodes.as_deref().unwrap();
        assert_eq!(mach_nodes[0].cells[1], "mach_header_64");
        let mach_fields: Vec<&str> = mach_nodes[0]
            .children
            .iter()
            .map(|node| node.cells[1].as_str())
            .collect();
        assert!(mach_fields.contains(&"magic"));
        assert!(mach_fields.contains(&"cputype"));
        assert!(mach_fields.contains(&"flags"));
        assert!(mach_fields.contains(&"reserved"));
    }

    #[test]
    fn malformed_binaries_are_reported_and_ascii_and_utf16_strings_have_offsets() {
        assert!(
            scan_bytes(b"MZbroken")
                .warning
                .as_deref()
                .unwrap()
                .contains("Malformed")
        );
        let mut fat = vec![0; 28];
        fat[..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&7u32.to_be_bytes());
        fat[16..20].copy_from_slice(&4096u32.to_be_bytes());
        fat[20..24].copy_from_slice(&32u32.to_be_bytes());
        let broken_arch = scan_bytes(&fat);
        assert!(
            broken_arch
                .warning
                .as_deref()
                .unwrap()
                .contains("Malformed")
        );
        assert_eq!(broken_arch.general.len(), 12);
        let mut bytes = b"\0hello world\0\0\0".to_vec();
        bytes.extend("abcd中文".encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend([0, 0]);
        let report = scan_bytes(&bytes);
        assert!(report.strings.rows.is_empty());
        let string_table = strings(&bytes);
        assert!(
            string_table
                .rows
                .iter()
                .any(|row| row[1] == "0x1" && row[2] == "hello world")
        );
        assert!(string_table.rows.iter().any(|row| row[2] == "abcd中文"));
    }

    #[test]
    fn oversized_cells_have_a_bounded_display_budget() {
        let mut table = ScanTable::new(&["名称"]);
        let symbol = "中文".repeat(MAX_CELL_BYTES);
        for _ in 0..(MAX_TABLE_BYTES / MAX_CELL_BYTES + 2) {
            table.push(vec![symbol.clone()]);
        }
        assert!(table.truncated);
        assert!(table.bytes <= MAX_TABLE_BYTES);
        assert!(table.rows.len() < MAX_ROWS);
        assert!(table.rows.iter().all(|row| {
            row[0].len() <= MAX_CELL_BYTES && row[0].chars().all(|c| c == '中' || c == '文')
        }));
    }
}
