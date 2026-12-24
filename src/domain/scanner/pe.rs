//! PE 头部、数据目录、导入导出、资源、.NET 与重定位表构建。

use super::*;

pub(super) fn build_pe_header_tree(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> Vec<ScanNode> {
    let pe_offset = pe.header.dos_header.pe_pointer as usize;
    let mut dos = Vec::new();
    if let Some(v) = u16_at(bytes, 0) {
        let mut node = header_field(0, "e_magic", format!("0x{v:04X}"));
        node.cells[3] = if v == 0x5A4D {
            "MZ".into()
        } else {
            String::new()
        };
        dos.push(node);
    }
    for (offset, name) in [
        (2, "e_cblp"),
        (4, "e_cp"),
        (6, "e_crlc"),
        (8, "e_cparhdr"),
        (10, "e_minalloc"),
        (12, "e_maxalloc"),
        (14, "e_ss"),
        (16, "e_sp"),
        (18, "e_csum"),
        (20, "e_ip"),
        (22, "e_cs"),
        (24, "e_lfarlc"),
        (26, "e_ovno"),
    ] {
        if let Some(v) = u16_at(bytes, offset) {
            dos.push(header_field(offset, name, format!("0x{v:04X}")));
        }
    }
    if let Some(v) = u32_at(bytes, 0x3C) {
        dos.push(header_field(0x3C, "e_lfanew", format!("0x{v:X}")));
    }
    let mut roots = vec![header_group(0, "IMAGE_DOS_HEADER", "", dos)];

    let mut file_header = Vec::new();
    let coff = pe_offset + 4;
    if let Some(machine) = u16_at(bytes, coff) {
        let mut node = header_field(coff, "Machine", format!("0x{machine:04X}"));
        node.cells[3] = machine_display(machine);
        file_header.push(node);
    }
    if let Some(v) = u16_at(bytes, coff + 2) {
        file_header.push(header_field(
            coff + 2,
            "NumberOfSections",
            format!("0x{v:04X}"),
        ));
    }
    if let Some(v) = u32_at(bytes, coff + 4) {
        file_header.push(header_field(
            coff + 4,
            "TimeDateStamp",
            format!("0x{v:08X}"),
        ));
    }
    if let Some(v) = u32_at(bytes, coff + 8) {
        file_header.push(header_field(
            coff + 8,
            "PointerToSymbolTable",
            format!("0x{v:08X}"),
        ));
    }
    if let Some(v) = u32_at(bytes, coff + 12) {
        file_header.push(header_field(
            coff + 12,
            "NumberOfSymbols",
            format!("0x{v:08X}"),
        ));
    }
    if let Some(v) = u16_at(bytes, coff + 16) {
        file_header.push(header_field(
            coff + 16,
            "SizeOfOptionalHeader",
            format!("0x{v:04X}"),
        ));
    }
    if let Some(v) = u16_at(bytes, coff + 18) {
        let mut node = header_field(coff + 18, "Characteristics", format!("0x{v:04X}"));
        node.cells[3] = characteristics_text(v);
        file_header.push(node);
    }

    let mut optional = Vec::new();
    let opt = pe_offset + 24;
    let is_64 = pe.is_64;
    if let Some(v) = u16_at(bytes, opt) {
        let mut node = header_field(opt, "Magic", format!("0x{v:04X}"));
        node.cells[3] = match v {
            0x10B => "PE32".into(),
            0x20B => "PE32+".into(),
            0x107 => "ROM".into(),
            _ => String::new(),
        };
        optional.push(node);
    }
    if let Some(v) = bytes.get(opt + 2).copied() {
        optional.push(header_field(opt + 2, "MajorLinkerVersion", format!("{v}")));
    }
    if let Some(v) = bytes.get(opt + 3).copied() {
        optional.push(header_field(opt + 3, "MinorLinkerVersion", format!("{v}")));
    }
    if let Some(v) = u32_at(bytes, opt + 4) {
        optional.push(header_field(opt + 4, "SizeOfCode", format!("0x{v:X}")));
    }
    if let Some(v) = u32_at(bytes, opt + 8) {
        optional.push(header_field(
            opt + 8,
            "SizeOfInitializedData",
            format!("0x{v:X}"),
        ));
    }
    if let Some(v) = u32_at(bytes, opt + 12) {
        optional.push(header_field(
            opt + 12,
            "SizeOfUninitializedData",
            format!("0x{v:X}"),
        ));
    }
    if let Some(v) = u32_at(bytes, opt + 16) {
        let mut node = header_field(opt + 16, "AddressOfEntryPoint", format!("0x{v:X}"));
        let section = section_for_rva(pe, v);
        if section != "-" {
            node.cells[3] = section;
        }
        optional.push(node);
    }
    if let Some(v) = u32_at(bytes, opt + 20) {
        optional.push(header_field(opt + 20, "BaseOfCode", format!("0x{v:X}")));
    }
    if !is_64 && let Some(v) = u32_at(bytes, opt + 24) {
        optional.push(header_field(opt + 24, "BaseOfData", format!("0x{v:X}")));
    }
    if is_64 {
        if let Some(v) = u64_at(bytes, opt + 24) {
            optional.push(header_field(opt + 24, "ImageBase", format!("0x{v:X}")));
        }
    } else if let Some(v) = u32_at(bytes, opt + 28) {
        optional.push(header_field(opt + 28, "ImageBase", format!("0x{v:X}")));
    }
    if let Some(v) = u32_at(bytes, opt + 32) {
        optional.push(header_field(
            opt + 32,
            "SectionAlignment",
            format!("0x{v:X}"),
        ));
    }
    if let Some(v) = u32_at(bytes, opt + 36) {
        optional.push(header_field(opt + 36, "FileAlignment", format!("0x{v:X}")));
    }
    if let Some(v) = u32_at(bytes, opt + 56) {
        optional.push(header_field(opt + 56, "SizeOfImage", format!("0x{v:X}")));
    }
    if let Some(v) = u32_at(bytes, opt + 60) {
        optional.push(header_field(opt + 60, "SizeOfHeaders", format!("0x{v:X}")));
    }
    if let Some(v) = u32_at(bytes, opt + 64) {
        optional.push(header_field(opt + 64, "CheckSum", format!("0x{v:08X}")));
    }
    if let Some(v) = u16_at(bytes, opt + 68) {
        let mut node = header_field(opt + 68, "Subsystem", format!("0x{v:04X}"));
        node.cells[3] = subsystem_text(v);
        optional.push(node);
    }
    if let Some(v) = u16_at(bytes, opt + 70) {
        let mut node = header_field(opt + 70, "DllCharacteristics", format!("0x{v:04X}"));
        node.cells[3] = dll_characteristics_text(v);
        optional.push(node);
    }
    let data_dir_rel = if is_64 { 112usize } else { 96usize };
    if let Some(v) = u32_at(bytes, opt + data_dir_rel - 4) {
        optional.push(header_field(
            opt + data_dir_rel - 4,
            "NumberOfRvaAndSizes",
            format!("{v}"),
        ));
    }

    let nt_name = if is_64 {
        "IMAGE_NT_HEADERS64"
    } else {
        "IMAGE_NT_HEADERS32"
    };
    let nt_children = vec![
        ScanNode {
            cells: vec![
                format!("0x{pe_offset:X}"),
                "Signature".into(),
                format!("0x{:08X}", u32_at(bytes, pe_offset).unwrap_or(0)),
                "PE\\0\\0".into(),
            ],
            children: Vec::new(),
            row_class: None,
            resource: None,
        },
        header_group(coff, "IMAGE_FILE_HEADER", "", file_header),
        header_group(opt, "IMAGE_OPTIONAL_HEADER", "", optional),
    ];
    roots.push(header_group(pe_offset, nt_name, "", nt_children));
    fn mark_key_fields(nodes: &mut [ScanNode]) {
        for node in nodes {
            if matches!(
                node.cells.get(1).map(String::as_str),
                Some("AddressOfEntryPoint" | "ImageBase" | "SizeOfImage")
            ) {
                node.row_class = Some("row-green".into());
            }
            mark_key_fields(&mut node.children);
        }
    }
    mark_key_fields(&mut roots);
    roots
}

pub(super) fn build_data_directory_table(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> ScanTable {
    let mut table = ScanTable::new(&["偏移", "类型", "RVA", "大小", "附加信息"]);
    let names = [
        "Export",
        "Import",
        "Resource",
        "Exception",
        "Security",
        "BaseReloc",
        "Debug",
        "Architecture",
        "GlobalPtr",
        "TLS",
        "Config",
        "BoundImport",
        "IAT",
        "DelayImport",
        "COM",
        "Reserved",
    ];
    let count = pe
        .header
        .optional_header
        .as_ref()
        .map(|optional| optional.windows_fields.number_of_rva_and_sizes.min(16) as usize)
        .unwrap_or(0);
    let dir_base = pe.header.dos_header.pe_pointer as usize + 24 + if pe.is_64 { 112 } else { 96 };
    for (index, name) in names.iter().enumerate() {
        let offset = dir_base + index * 8;
        let Some(rva) = u32_at(bytes, offset) else {
            break;
        };
        let size = u32_at(bytes, offset + 4).unwrap_or(0);
        if index >= count || (rva == 0 && size == 0) {
            table.push(vec![
                format!("0x{offset:X}"),
                (*name).into(),
                "-".into(),
                "-".into(),
                "-".into(),
            ]);
            table.set_last_class(Some("row-muted"));
        } else {
            let extra = if index == 4 {
                "-".into()
            } else {
                section_for_rva(pe, rva)
            };
            table.push(vec![
                format!("0x{offset:X}"),
                (*name).into(),
                format!("0x{rva:X}"),
                format!("0x{size:X}"),
                extra,
            ]);
        }
    }
    table
}

pub(super) fn build_import_tables(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
) -> (ScanTable, ScanTable, Vec<ImportFunctionGroup>) {
    if let Some(import_data) = &pe.import_data {
        return build_import_tables_goblin(pe, import_data);
    }
    build_import_tables_manual(bytes, pe)
}

fn build_import_tables_goblin(
    pe: &goblin::pe::PE<'_>,
    import_data: &goblin::pe::import::ImportData<'_>,
) -> (ScanTable, ScanTable, Vec<ImportFunctionGroup>) {
    use goblin::pe::import::SyntheticImportLookupTableEntry;
    let mut imports = ScanTable::new(&[
        "名称",
        "OriginalFirstThunk",
        "TimeDateStamp",
        "ForwarderChain",
        "FirstThunk",
    ]);
    let mut functions = ScanTable::new(&[
        "偏移",
        "ForwarderString",
        "函数地址",
        "序号",
        "AddressOfData",
        "Hint",
        "名称",
    ]);
    let mut groups = Vec::new();
    let width = if pe.is_64 { 8usize } else { 4usize };
    for directory in &import_data.import_data {
        let header = &directory.import_directory_entry;
        imports.push(vec![
            directory.name.to_owned(),
            format!("0x{:08X}", header.import_lookup_table_rva),
            format!("0x{:08X}", header.time_date_stamp),
            format!("0x{:08X}", header.forwarder_chain),
            format!("0x{:08X}", header.import_address_table_rva),
        ]);
        let group_start = functions.rows.len();
        if let Some(lookup_table) = &directory.import_lookup_table {
            for (index, entry) in lookup_table.iter().take(MAX_ROWS).enumerate() {
                let iat_offset = header
                    .import_address_table_rva
                    .checked_add((index * width) as u32)
                    .and_then(|rva| rva_to_offset(pe, rva))
                    .unwrap_or(0);
                match entry {
                    SyntheticImportLookupTableEntry::OrdinalNumber(ordinal) => {
                        functions.push(vec![
                            format!("0x{iat_offset:X}"),
                            "-".into(),
                            "-".into(),
                            ordinal.to_string(),
                            "-".into(),
                            "-".into(),
                            "-".into(),
                        ]);
                    }
                    SyntheticImportLookupTableEntry::HintNameTableRVA((rva, hint_entry)) => {
                        functions.push(vec![
                            format!("0x{iat_offset:X}"),
                            format!("0x{rva:X}"),
                            format!("0x{rva:X}"),
                            "N/A".into(),
                            format!("0x{rva:X}"),
                            format!("{:04X}", hint_entry.hint),
                            hint_entry.name.to_owned(),
                        ]);
                    }
                }
            }
        }
        let group_end = functions.rows.len();
        groups.push(ImportFunctionGroup {
            start: group_start,
            end: group_end,
        });
    }
    (imports, functions, groups)
}

fn build_import_tables_manual(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
) -> (ScanTable, ScanTable, Vec<ImportFunctionGroup>) {
    let mut imports = ScanTable::new(&[
        "名称",
        "OriginalFirstThunk",
        "TimeDateStamp",
        "ForwarderChain",
        "FirstThunk",
    ]);
    let mut groups = Vec::new();
    let mut functions = ScanTable::new(&[
        "偏移",
        "ForwarderString",
        "函数地址",
        "序号",
        "AddressOfData",
        "Hint",
        "名称",
    ]);
    let Some(optional) = &pe.header.optional_header else {
        return (imports, functions, groups);
    };
    let Some(dd) = optional.data_directories.get_import_table() else {
        return (imports, functions, groups);
    };
    let Some(mut offset) = rva_to_offset(pe, dd.virtual_address) else {
        return (imports, functions, groups);
    };
    let width = if pe.is_64 { 8usize } else { 4usize };
    let ordinal_flag = if pe.is_64 {
        0x8000_0000_0000_0000u64
    } else {
        0x8000_0000u64
    };
    for _ in 0..4096 {
        let Some(raw) = bytes.get(offset..offset + 20) else {
            break;
        };
        let values: Vec<u32> = (0..5)
            .map(|i| {
                u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]])
            })
            .collect();
        if values.iter().all(|value| *value == 0) {
            break;
        }
        let name = rva_to_offset(pe, values[3])
            .map(|offset| cstr_at(bytes, offset))
            .unwrap_or_default();
        imports.push(vec![
            name,
            format!("0x{:08X}", values[0]),
            format!("0x{:08X}", values[1]),
            format!("0x{:08X}", values[2]),
            format!("0x{:08X}", values[4]),
        ]);
        let thunk_rva = if values[0] != 0 { values[0] } else { values[4] };
        let group_start = functions.rows.len();
        for index in 0..MAX_ROWS {
            let Some(entry_rva) = thunk_rva.checked_add((index * width) as u32) else {
                break;
            };
            let Some(entry_offset) = rva_to_offset(pe, entry_rva) else {
                break;
            };
            let entry = if pe.is_64 {
                match u64_at(bytes, entry_offset) {
                    Some(value) => value,
                    None => break,
                }
            } else {
                match u32_at(bytes, entry_offset) {
                    Some(value) => value as u64,
                    None => break,
                }
            };
            if entry == 0 {
                break;
            }
            let iat_offset = values[4]
                .checked_add((index * width) as u32)
                .and_then(|rva| rva_to_offset(pe, rva))
                .unwrap_or(entry_offset);
            if entry & ordinal_flag != 0 {
                let ordinal = entry & 0xFFFF;
                functions.push(vec![
                    format!("0x{iat_offset:X}"),
                    "-".into(),
                    "-".into(),
                    ordinal.to_string(),
                    "-".into(),
                    "-".into(),
                    "-".into(),
                ]);
            } else {
                let data_rva = (entry & 0x7FFF_FFFF) as u32;
                let (hint, func_name) = if let Some(data_offset) = rva_to_offset(pe, data_rva) {
                    (
                        u16_at(bytes, data_offset).unwrap_or(0),
                        cstr_at(bytes, data_offset + 2),
                    )
                } else {
                    (0, String::new())
                };
                functions.push(vec![
                    format!("0x{iat_offset:X}"),
                    format!("0x{data_rva:X}"),
                    format!("0x{data_rva:X}"),
                    "N/A".into(),
                    format!("0x{data_rva:X}"),
                    format!("{hint:04X}"),
                    func_name,
                ]);
            }
        }
        let group_end = functions.rows.len();
        groups.push(ImportFunctionGroup {
            start: group_start,
            end: group_end,
        });
        offset += 20;
    }
    (imports, functions, groups)
}

pub(super) fn build_delay_import_table(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> ScanTable {
    let mut table = ScanTable::new(&[
        "名称",
        "属性 / Hint",
        "名称RVA / 序号",
        "INT RVA",
        "IAT RVA",
        "IAT值",
        "详细信息",
    ]);
    let mut nodes = Vec::new();
    let Some(optional) = &pe.header.optional_header else {
        table.nodes = Some(nodes);
        return table;
    };
    let Some(dd) = optional.data_directories.get_delay_import_descriptor() else {
        table.nodes = Some(nodes);
        return table;
    };
    let Some(mut offset) = rva_to_offset(pe, dd.virtual_address) else {
        table.nodes = Some(nodes);
        return table;
    };
    let width = if pe.is_64 { 8usize } else { 4usize };
    let ordinal_flag = if pe.is_64 {
        0x8000_0000_0000_0000u64
    } else {
        0x8000_0000u64
    };
    for _ in 0..4096 {
        let Some(raw) = bytes.get(offset..offset + 32) else {
            break;
        };
        let values: Vec<u32> = (0..8)
            .map(|i| {
                u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]])
            })
            .collect();
        if values.iter().all(|value| *value == 0) {
            break;
        }
        let name = rva_to_offset(pe, values[1])
            .map(|offset| cstr_at(bytes, offset))
            .unwrap_or_default();
        let bound = if values[5] == 0 {
            "-".into()
        } else {
            format!("0x{:X}", values[5])
        };
        let unload = if values[6] == 0 {
            "-".into()
        } else {
            format!("0x{:X}", values[6])
        };
        let detail = format!(
            "模块句柄: 0x{:X}, 绑定IAT: {bound}, 卸载IAT: {unload}, 时间戳: 0x{:X}",
            values[2], values[7]
        );
        let mut children = Vec::new();
        let thunk_rva = if values[4] != 0 { values[4] } else { values[3] };
        for index in 0..MAX_ROWS {
            let Some(entry_rva) = thunk_rva.checked_add((index * width) as u32) else {
                break;
            };
            let Some(entry_offset) = rva_to_offset(pe, entry_rva) else {
                break;
            };
            let entry = if pe.is_64 {
                match u64_at(bytes, entry_offset) {
                    Some(value) => value,
                    None => break,
                }
            } else {
                match u32_at(bytes, entry_offset) {
                    Some(value) => value as u64,
                    None => break,
                }
            };
            if entry == 0 {
                break;
            }
            let Some(iat_rva) = values[3].checked_add((index * width) as u32) else {
                break;
            };
            let iat_value = rva_to_offset(pe, iat_rva)
                .and_then(|offset| {
                    if pe.is_64 {
                        u64_at(bytes, offset)
                    } else {
                        u32_at(bytes, offset).map(u64::from)
                    }
                })
                .map(|value| {
                    if value == 0 {
                        "-".into()
                    } else {
                        format!("0x{value:X}")
                    }
                })
                .unwrap_or_else(|| "-".into());
            if entry & ordinal_flag != 0 {
                let ordinal = entry & 0xFFFF;
                children.push(ScanNode {
                    cells: vec![
                        format!("Ordinal: {ordinal:08X}"),
                        "-".into(),
                        format!("0x{ordinal:X}"),
                        format!("0x{entry_rva:X}"),
                        format!("0x{iat_rva:X}"),
                        iat_value,
                        String::new(),
                    ],
                    children: Vec::new(),
                    row_class: None,
                    resource: None,
                });
            } else {
                let data_rva = (entry & 0x7FFF_FFFF) as u32;
                let (hint, func_name) = if let Some(data_offset) = rva_to_offset(pe, data_rva) {
                    (
                        u16_at(bytes, data_offset).unwrap_or(0),
                        cstr_at(bytes, data_offset + 2),
                    )
                } else {
                    (0, String::new())
                };
                children.push(ScanNode {
                    cells: vec![
                        func_name,
                        format!("0x{hint:X}"),
                        format!("0x{data_rva:X}"),
                        format!("0x{entry_rva:X}"),
                        format!("0x{iat_rva:X}"),
                        iat_value,
                        String::new(),
                    ],
                    children: Vec::new(),
                    row_class: None,
                    resource: None,
                });
            }
        }
        nodes.push(ScanNode {
            cells: vec![
                name,
                format!("0x{:X}", values[0]),
                format!("0x{:X}", values[1]),
                format!("0x{:X}", values[4]),
                format!("0x{:X}", values[3]),
                "-".into(),
                detail,
            ],
            children,
            row_class: None,
            resource: None,
        });
        offset += 32;
    }
    table.nodes = Some(nodes);
    table
}

pub(super) fn resource_type_name(id: u32) -> String {
    let name = match id {
        1 => "Cursor",
        2 => "Bitmap",
        3 => "Icon",
        4 => "Menu",
        5 => "Dialog",
        6 => "String Table",
        7 => "Font Directory",
        8 => "Font",
        9 => "Accelerator",
        10 => "RCDATA",
        11 => "Message Table",
        12 => "Group Cursor",
        14 => "Group Icon",
        16 => "Version",
        17 => "Dialog Include",
        19 => "Plug and Play",
        20 => "VXD",
        21 => "AniCursor",
        22 => "AniIcon",
        23 => "HTML",
        24 => "Manifest",
        _ => return format!("Type #{id}"),
    };
    name.to_owned()
}

pub(super) fn resource_name_string(bytes: &[u8], base: usize, value: u32) -> Option<String> {
    if value & 0x8000_0000 == 0 {
        return None;
    }
    let offset = base + (value & 0x7FFF_FFFF) as usize;
    let length = u16_at(bytes, offset)? as usize;
    let mut raw = Vec::with_capacity(length);
    for index in 0..length {
        raw.push(u16_at(bytes, offset + 2 + index * 2)?);
    }
    Some(String::from_utf16_lossy(&raw))
}

pub(super) fn build_resources_tree(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> Vec<ScanNode> {
    fn walk(
        bytes: &[u8],
        res_base: usize,
        rel: u32,
        depth: usize,
        visited: &mut Vec<u32>,
        out: &mut Vec<ScanNode>,
    ) {
        if depth > 8 || visited.contains(&rel) {
            return;
        }
        let offset = match res_base.checked_add(rel as usize) {
            Some(value) => value,
            None => return,
        };
        let (Some(named), Some(ids)) = (u16_at(bytes, offset + 12), u16_at(bytes, offset + 14))
        else {
            return;
        };
        let count = (named as usize).saturating_add(ids as usize).min(4096);
        visited.push(rel);
        for index in 0..count {
            let entry_offset = offset + 16 + index * 8;
            let (Some(name_value), Some(data_value)) =
                (u32_at(bytes, entry_offset), u32_at(bytes, entry_offset + 4))
            else {
                break;
            };
            let string_name = resource_name_string(bytes, res_base, name_value);
            let id_value = name_value & 0x7FFF_FFFF;
            let entry_id = match &string_name {
                Some(name) => ResourceNodeId::Name(name.clone()),
                None => ResourceNodeId::Id(id_value as u16),
            };
            let (display, id_text) = if let Some(name) = string_name.clone() {
                (name, "命名项".to_owned())
            } else {
                match depth {
                    0 => (
                        resource_type_name(id_value),
                        format!("{id_value} (0x{id_value:X})"),
                    ),
                    1 => (
                        format!("ID #{id_value}"),
                        format!("{id_value} (0x{id_value:X})"),
                    ),
                    _ => (
                        format!("语言 #{id_value}"),
                        format!("{id_value} (0x{id_value:X})"),
                    ),
                }
            };
            let mut cells = vec![
                display,
                id_text,
                String::new(),
                String::new(),
                String::new(),
            ];
            if data_value & 0x8000_0000 != 0 {
                let sub_rel = data_value & 0x7FFF_FFFF;
                let mut children = Vec::new();
                walk(bytes, res_base, sub_rel, depth + 1, visited, &mut children);
                out.push(ScanNode {
                    cells,
                    children,
                    row_class: None,
                    resource: Some(ResourceNodeMeta {
                        id: entry_id,
                        language: None,
                        rva: None,
                        size: None,
                    }),
                });
            } else {
                let data_offset = res_base + (data_value & 0x7FFF_FFFF) as usize;
                let rva = u32_at(bytes, data_offset).unwrap_or(0);
                let size = u32_at(bytes, data_offset + 4).unwrap_or(0);
                cells[2] = format!("0x{rva:X}");
                cells[3] = format!("0x{size:X}");
                cells[4] = u32_at(bytes, data_offset + 8).unwrap_or(0).to_string();
                let language = match &entry_id {
                    ResourceNodeId::Id(value) => Some(*value),
                    ResourceNodeId::Name(_) => None,
                };
                out.push(ScanNode {
                    cells,
                    children: Vec::new(),
                    row_class: None,
                    resource: Some(ResourceNodeMeta {
                        id: entry_id,
                        language,
                        rva: Some(rva),
                        size: Some(size),
                    }),
                });
            }
        }
        visited.pop();
    }
    let mut out = Vec::new();
    let Some(optional) = &pe.header.optional_header else {
        return out;
    };
    let Some(dd) = optional.data_directories.get_resource_table() else {
        return out;
    };
    let Some(base) = rva_to_offset(pe, dd.virtual_address) else {
        return out;
    };
    walk(bytes, base, 0, 0, &mut Vec::new(), &mut out);
    out
}

pub(super) fn build_load_config_table(pe: &goblin::pe::PE<'_>) -> ScanTable {
    let mut table = ScanTable::new(&["字段", "偏移", "值", "描述"]);
    let Some(data) = &pe.load_config_data else {
        return table;
    };
    let dir = &data.directory;
    let base_offset = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|optional| optional.data_directories.get_load_config_table())
        .and_then(|directory| rva_to_offset(pe, directory.virtual_address));
    let mut cursor = 0usize;
    let offset_cell = |cursor: &mut usize, width: usize| -> String {
        let offset = base_offset
            .map(|base| format!("0x{:X}", base + *cursor))
            .unwrap_or_else(|| "-".into());
        *cursor += width;
        offset
    };
    let pointer_width = if pe.is_64 { 8usize } else { 4usize };

    macro_rules! push_field {
        ($name:literal, $value:expr, $width:expr, $desc:literal) => {{
            let offset = offset_cell(&mut cursor, $width);
            if let Some(value) = $value {
                table.push(vec![
                    $name.into(),
                    offset,
                    format!("0x{value:X}"),
                    $desc.into(),
                ]);
            }
        }};
    }

    push_field!("Size", Some(dir.size), 4, "结构大小");
    push_field!("TimeDateStamp", dir.time_stamp, 4, "创建时间戳");
    push_field!("MajorVersion", dir.major_version, 2, "主版本号");
    push_field!("MinorVersion", dir.minor_version, 2, "次版本号");
    push_field!(
        "GlobalFlagsClear",
        dir.global_flags_clear,
        4,
        "全局清除标志"
    );
    push_field!("GlobalFlagsSet", dir.global_flags_set, 4, "全局设置标志");
    push_field!(
        "CriticalSectionDefaultTimeout",
        dir.critical_section_default_timeout,
        4,
        "临界区默认超时"
    );
    push_field!(
        "DeCommitFreeBlockThreshold",
        dir.de_commit_free_block_threshold,
        pointer_width,
        "释放空闲块阈值"
    );
    push_field!(
        "DeCommitTotalFreeThreshold",
        dir.de_commit_total_free_threshold,
        pointer_width,
        "释放总空闲阈值"
    );
    push_field!(
        "LockPrefixTable",
        dir.lock_prefix_table,
        pointer_width,
        "虚拟地址"
    );
    push_field!(
        "MaximumAllocationSize",
        dir.maximum_allocation_size,
        pointer_width,
        "最大分配大小"
    );
    push_field!(
        "VirtualMemoryThreshold",
        dir.virtual_memory_threshold,
        pointer_width,
        "虚拟内存阈值"
    );
    push_field!(
        "ProcessAffinityMask",
        dir.process_affinity_mask,
        pointer_width,
        "进程亲和性掩码"
    );
    push_field!("ProcessHeapFlags", dir.process_heap_flags, 4, "进程堆标志");
    push_field!("CSDVersion", dir.csd_version, 2, "服务包版本");
    push_field!(
        "DependentLoadFlags",
        dir.dependent_load_flags,
        2,
        "依赖加载标志"
    );
    push_field!("EditList", dir.edit_list, pointer_width, "虚拟地址");
    push_field!(
        "SecurityCookie",
        dir.security_cookie,
        pointer_width,
        "虚拟地址"
    );
    push_field!(
        "SEHandlerTable",
        dir.se_handler_table,
        pointer_width,
        "虚拟地址"
    );
    push_field!(
        "SEHandlerCount",
        dir.se_handler_count,
        pointer_width,
        "SEH 处理程序数量"
    );
    push_field!(
        "GuardCFCheckFunctionPointer",
        dir.guard_cf_check_function_pointer,
        pointer_width,
        "控制流保护检查函数"
    );
    push_field!(
        "GuardCFDispatchFunctionPointer",
        dir.guard_cf_dispatch_function_pointer,
        pointer_width,
        "控制流保护分派函数"
    );
    push_field!(
        "GuardCFFunctionTable",
        dir.guard_cf_function_table,
        pointer_width,
        "控制流保护函数表"
    );
    push_field!(
        "GuardCFFunctionCount",
        dir.guard_cf_function_count,
        pointer_width,
        "控制流保护函数数量"
    );
    push_field!("GuardFlags", dir.guard_flags, 4, "控制流保护标志");
    {
        let offset = offset_cell(&mut cursor, 12);
        if let Some(ci) = &dir.code_integrity {
            table.push(vec![
                "CodeIntegrity".into(),
                offset,
                format!("0x{:X}", ci.flags as u64 | ((ci.catalog as u64) << 16)),
                "代码完整性信息".into(),
            ]);
        }
    }
    push_field!(
        "GuardAddressTakenIatEntryTable",
        dir.guard_address_taken_iat_entry_table,
        pointer_width,
        "控制流保护取地址 IAT 表"
    );
    push_field!(
        "GuardAddressTakenIatEntryCount",
        dir.guard_address_taken_iat_entry_count,
        pointer_width,
        "控制流保护取地址 IAT 数量"
    );
    push_field!(
        "GuardLongJumpTargetTable",
        dir.guard_long_jump_target_table,
        pointer_width,
        "控制流保护长跳转目标表"
    );
    push_field!(
        "GuardLongJumpTargetCount",
        dir.guard_long_jump_target_count,
        pointer_width,
        "控制流保护长跳转目标数量"
    );
    push_field!(
        "DynamicValueRelocTable",
        dir.dynamic_value_reloc_table,
        pointer_width,
        "动态值重定位表"
    );
    push_field!(
        "CHPEMetadataPointer",
        dir.chpe_metadata_pointer,
        pointer_width,
        "CHPE 元数据指针"
    );
    push_field!(
        "GuardRFFailureRoutine",
        dir.guard_rf_failure_routine,
        pointer_width,
        "控制流保护 RF 失败例程"
    );
    push_field!(
        "GuardRFFailureRoutineFunctionPointer",
        dir.guard_rf_failure_routine_function_pointer,
        pointer_width,
        "控制流保护 RF 失败例程函数指针"
    );
    push_field!(
        "DynamicValueRelocTableOffset",
        dir.dynamic_value_reloc_table_offset,
        4,
        "动态值重定位表偏移"
    );
    push_field!(
        "DynamicValueRelocTableSection",
        dir.dynamic_value_reloc_table_section,
        2,
        "动态值重定位表节"
    );
    cursor += 2;
    push_field!(
        "GuardRFVerifyStackPointerFunctionPointer",
        dir.guard_rf_verify_stack_pointer_function_pointer,
        pointer_width,
        "控制流保护 RF 验证栈指针函数指针"
    );
    push_field!(
        "HotPatchTableOffset",
        dir.hot_patch_table_offset,
        4,
        "热补丁表偏移"
    );
    cursor += 4;
    push_field!(
        "EnclaveConfigurationPointer",
        dir.enclave_configuration_pointer,
        pointer_width,
        "安全区配置指针"
    );
    push_field!(
        "VolatileMetadataPointer",
        dir.volatile_metadata_pointer,
        pointer_width,
        "易失元数据指针"
    );
    push_field!(
        "GuardEHContinuationTable",
        dir.guard_eh_continuation_table,
        pointer_width,
        "控制流保护 EH 继续表"
    );
    push_field!(
        "GuardEHContinuationCount",
        dir.guard_eh_continuation_count,
        pointer_width,
        "控制流保护 EH 继续数量"
    );
    push_field!(
        "GuardXFGCheckFunctionPointer",
        dir.guard_xfg_check_function_pointer,
        pointer_width,
        "XFG 检查函数指针"
    );
    push_field!(
        "GuardXFGDispatchFunctionPointer",
        dir.guard_xfg_dispatch_function_pointer,
        pointer_width,
        "XFG 分派函数指针"
    );
    push_field!(
        "GuardXFGTableDispatchFunctionPointer",
        dir.guard_xfg_table_dispatch_function_pointer,
        pointer_width,
        "XFG 表分派函数指针"
    );
    push_field!(
        "CastGuardOsDeterminedFailureMode",
        dir.cast_guard_os_determined_failure_mode,
        pointer_width,
        "CastGuard 系统确定失败模式"
    );
    push_field!(
        "GuardMemcpyFunctionPointer",
        dir.guard_memcpy_function_pointer,
        pointer_width,
        "保护 memcpy 函数指针"
    );
    table
}

pub(super) fn build_dotnet_tables(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> (ScanTable, ScanTable) {
    let mut fields = ScanTable::new(&["字段", "值", "描述"]);
    let mut streams_table = ScanTable::new(&["流 / 表", "偏移", "RVA", "大小 / 行数", "详细信息"]);
    let (metadata_rva, metadata_size, flags, entry_point, resources_rva, strong_name_rva, version) =
        if let Some(clr) = &pe.clr_data {
            (
                clr.cor20_header.metadata.virtual_address,
                clr.cor20_header.metadata.size,
                clr.cor20_header.flags,
                clr.cor20_header.entry_point_token_or_rva,
                clr.cor20_header.resources.virtual_address,
                clr.cor20_header.strong_name_signature.virtual_address,
                clr.metadata_header
                    .version
                    .trim_matches('\0')
                    .trim()
                    .to_owned(),
            )
        } else {
            let Some(optional) = &pe.header.optional_header else {
                return (fields, streams_table);
            };
            let Some(dd) = optional.data_directories.get_clr_runtime_header() else {
                return (fields, streams_table);
            };
            let Some(cor_offset) = rva_to_offset(pe, dd.virtual_address) else {
                return (fields, streams_table);
            };
            let Some(metadata_rva) = u32_at(bytes, cor_offset + 8) else {
                return (fields, streams_table);
            };
            let metadata_size = u32_at(bytes, cor_offset + 12).unwrap_or(0);
            let flags = u32_at(bytes, cor_offset + 16).unwrap_or(0);
            let entry_point = u32_at(bytes, cor_offset + 20).unwrap_or(0);
            let resources_rva = u32_at(bytes, cor_offset + 24).unwrap_or(0);
            let strong_name_rva = u32_at(bytes, cor_offset + 32).unwrap_or(0);
            let Some(root_offset) = rva_to_offset(pe, metadata_rva) else {
                return (fields, streams_table);
            };
            let version_length = u32_at(bytes, root_offset + 12).unwrap_or(0) as usize;
            let version_raw = bytes
                .get(root_offset + 16..root_offset + 16 + version_length)
                .unwrap_or(&[]);
            let version = String::from_utf8_lossy(version_raw)
                .trim_matches('\0')
                .trim()
                .to_owned();
            (
                metadata_rva,
                metadata_size,
                flags,
                entry_point,
                resources_rva,
                strong_name_rva,
                version,
            )
        };
    let Some(root_offset) = rva_to_offset(pe, metadata_rva) else {
        return (fields, streams_table);
    };
    let version_length = u32_at(bytes, root_offset + 12).unwrap_or(0) as usize;
    let mut flag_names = Vec::new();
    for (mask, name) in [
        (0x0000_0001u32, "ILONLY"),
        (0x0000_0002, "32BITREQUIRED"),
        (0x0000_0004, "IL_LIBRARY"),
        (0x0000_0008, "STRONGNAMESIGNED"),
        (0x0000_0010, "NATIVE_ENTRYPOINT"),
        (0x0000_1000, "TRACKDEBUGDATA"),
        (0x0002_0000, "32BITPREFERRED"),
    ] {
        if flags & mask != 0 {
            flag_names.push(name);
        }
    }
    let runtime = if version.starts_with("v4.0") {
        ".NET Framework 4.x / CLR 4"
    } else if version.starts_with("v2.0") {
        ".NET Framework 2.0-3.5 / CLR 2"
    } else if version.starts_with("v1.") {
        ".NET Framework 1.x / CLR 1"
    } else {
        "-"
    };
    fields.push(vec![
        "Metadata版本".into(),
        version.clone(),
        "CLR 元数据版本".into(),
    ]);
    fields.push(vec!["运行时版本".into(), runtime.into(), String::new()]);
    fields.push(vec![
        "入口点".into(),
        format!("0x{entry_point:08X}"),
        if entry_point >> 24 == 0x06 {
            "MethodDef 令牌".into()
        } else {
            "RVA".into()
        },
    ]);
    fields.push(vec![
        "标志".into(),
        if flag_names.is_empty() {
            "-".into()
        } else {
            flag_names.join(" | ")
        },
        format!("0x{flags:08X}"),
    ]);
    fields.push(vec![
        "元数据 RVA".into(),
        format!("0x{metadata_rva:X}"),
        String::new(),
    ]);
    fields.push(vec![
        "元数据大小".into(),
        format!("0x{metadata_size:X}"),
        String::new(),
    ]);
    fields.push(vec![
        "资源 RVA".into(),
        format!("0x{resources_rva:X}"),
        String::new(),
    ]);
    fields.push(vec![
        "强名称签名 RVA".into(),
        format!("0x{strong_name_rva:X}"),
        String::new(),
    ]);

    let streams_offset = root_offset
        .saturating_add(16)
        .saturating_add(version_length)
        .saturating_add(2);
    let stream_count = u16_at(bytes, streams_offset).unwrap_or(0) as usize;
    let mut cursor = streams_offset.saturating_add(2);
    for _ in 0..stream_count.min(64) {
        let Some(stream_offset) = u32_at(bytes, cursor) else {
            break;
        };
        let size = u32_at(bytes, cursor + 4).unwrap_or(0);
        cursor += 8;
        let Some(rest) = bytes.get(cursor..) else {
            break;
        };
        let Some(name_end) = rest.iter().position(|b| *b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&rest[..name_end]).into_owned();
        let field_length = (name_end + 1 + 3) & !3;
        cursor += field_length;
        let file_offset = root_offset.saturating_add(stream_offset as usize);
        let rva = metadata_rva.saturating_add(stream_offset);
        let mut size_text = format!("0x{size:X}");
        let mut detail = String::new();
        if name == "#~" || name == "#-" {
            if let Some(data) = bytes.get(file_offset..file_offset.saturating_add(size as usize))
                && data.len() >= 24
            {
                let heap_sizes = data[6];
                let valid = u64::from_le_bytes([
                    data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
                ]);
                let mut p = 24usize;
                let mut rows = 0u64;
                for bit in 0..64u64 {
                    if valid & (1u64 << bit) != 0 {
                        if let Some(count) = u32_at(data, p) {
                            rows += count as u64;
                            p += 4;
                        } else {
                            break;
                        }
                    }
                }
                size_text = format!("0x{size:X} / {rows}");
                detail = format!(
                    "Tables stream; heap sizes: {heap_sizes}; valid mask: 0x{valid:016X}; rows: {rows}"
                );
            }
        }
        streams_table.push(vec![
            name,
            format!("0x{file_offset:X}"),
            format!("0x{rva:X}"),
            size_text,
            detail,
        ]);
    }
    (fields, streams_table)
}

pub(super) fn build_relocation_tables(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
) -> (ScanTable, ScanTable, Vec<ImportFunctionGroup>) {
    if let Some(relocation_data) = &pe.relocation_data {
        return build_relocation_tables_goblin(pe, relocation_data);
    }
    build_relocation_tables_manual(bytes, pe)
}

fn build_relocation_tables_goblin(
    pe: &goblin::pe::PE<'_>,
    relocation_data: &goblin::pe::relocation::RelocationData<'_>,
) -> (ScanTable, ScanTable, Vec<ImportFunctionGroup>) {
    let mut blocks = ScanTable::new(&["VirtualAddress", "SizeOfBlock", "ItemCount"]);
    let mut items = ScanTable::new(&["偏移", "地址", "类型"]);
    let mut groups = Vec::new();
    let mut block_count = 0usize;
    for block in relocation_data.blocks().flatten() {
        if block_count >= 4096 {
            break;
        }
        block_count += 1;
        let count = (block.bytes.len() / 2).min(MAX_ROWS);
        blocks.push(vec![
            format!("0x{:08X}", block.rva),
            format!("0x{:08X}", block.size),
            format!("0x{count:08X}"),
        ]);
        let group_start = items.rows.len();
        for word in block.words().take(count) {
            let Ok(word) = word else {
                break;
            };
            let kind = word.reloc_type();
            let rva = block.rva.wrapping_add(word.offset() as u32);
            let type_name = match kind {
                0 => "IMAGE_REL_BASED_ABSOLUTE",
                1 => "IMAGE_REL_BASED_HIGH",
                2 => "IMAGE_REL_BASED_LOW",
                3 => "IMAGE_REL_BASED_HIGHLOW",
                4 => "IMAGE_REL_BASED_HIGHADJ",
                5 => "IMAGE_REL_BASED_MIPS_JMPADDR",
                6 => "IMAGE_REL_BASED_RESERVED",
                7 => "IMAGE_REL_BASED_THUMB_MOV32",
                8 => "IMAGE_REL_BASED_RISCV_LOW12I",
                9 => "IMAGE_REL_BASED_RISCV_LOW12S",
                10 => "IMAGE_REL_BASED_DIR64",
                _ => "IMAGE_REL_BASED_UNKNOWN",
            };
            items.push(vec![
                format!("0x{rva:X}"),
                format!("0x{:016X}", pe.image_base.wrapping_add(rva as u64)),
                type_name.into(),
            ]);
        }
        let group_end = items.rows.len();
        groups.push(ImportFunctionGroup {
            start: group_start,
            end: group_end,
        });
    }
    (blocks, items, groups)
}

fn build_relocation_tables_manual(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
) -> (ScanTable, ScanTable, Vec<ImportFunctionGroup>) {
    let mut blocks = ScanTable::new(&["VirtualAddress", "SizeOfBlock", "ItemCount"]);
    let mut items = ScanTable::new(&["偏移", "地址", "类型"]);
    let mut groups = Vec::new();
    let Some(optional) = &pe.header.optional_header else {
        return (blocks, items, groups);
    };
    let Some(dd) = optional.data_directories.get_base_relocation_table() else {
        return (blocks, items, groups);
    };
    let Some(base) = rva_to_offset(pe, dd.virtual_address) else {
        return (blocks, items, groups);
    };
    let mut offset = 0usize;
    while offset + 8 <= dd.size as usize {
        let start = base.saturating_add(offset);
        let Some(page_rva) = u32_at(bytes, start) else {
            break;
        };
        let block_size = u32_at(bytes, start + 4).unwrap_or(0);
        if block_size < 8 || offset + block_size as usize > dd.size as usize {
            break;
        }
        let count = ((block_size - 8) / 2) as usize;
        let group_start = items.rows.len();
        blocks.push(vec![
            format!("0x{page_rva:08X}"),
            format!("0x{block_size:08X}"),
            format!("0x{count:08X}"),
        ]);
        for index in 0..count {
            let Some(entry) = u16_at(bytes, start + 8 + index * 2) else {
                break;
            };
            let kind = (entry >> 12) as u8;
            let rva = page_rva.wrapping_add((entry & 0x0FFF) as u32);
            let type_name = match kind {
                0 => "IMAGE_REL_BASED_ABSOLUTE",
                1 => "IMAGE_REL_BASED_HIGH",
                2 => "IMAGE_REL_BASED_LOW",
                3 => "IMAGE_REL_BASED_HIGHLOW",
                4 => "IMAGE_REL_BASED_HIGHADJ",
                5 => "IMAGE_REL_BASED_MIPS_JMPADDR",
                6 => "IMAGE_REL_BASED_RESERVED",
                7 => "IMAGE_REL_BASED_THUMB_MOV32",
                8 => "IMAGE_REL_BASED_RISCV_LOW12I",
                9 => "IMAGE_REL_BASED_RISCV_LOW12S",
                10 => "IMAGE_REL_BASED_DIR64",
                _ => "IMAGE_REL_BASED_UNKNOWN",
            };
            items.push(vec![
                format!("0x{rva:X}"),
                format!("0x{:016X}", pe.image_base.wrapping_add(rva as u64)),
                type_name.into(),
            ]);
        }
        let group_end = items.rows.len();
        groups.push(ImportFunctionGroup {
            start: group_start,
            end: group_end,
        });
        offset += block_size as usize;
    }
    (blocks, items, groups)
}

pub(super) fn format_guid(raw: &[u8; 16]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u16::from_le_bytes([raw[4], raw[5]]),
        u16::from_le_bytes([raw[6], raw[7]]),
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

pub(super) fn build_debug_table(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> ScanTable {
    let mut table = key_values();
    let Some(debug) = &pe.debug_data else {
        return table;
    };
    let entries: Vec<_> = debug.entries().flatten().collect();
    let Some(entry) = entries
        .iter()
        .find(|entry| {
            entry.data_type == 2 && entry.address_of_raw_data != 0 && entry.size_of_data != 0
        })
        .or_else(|| entries.iter().find(|entry| entry.data_type == 2))
    else {
        return table;
    };
    let kv = |table: &mut ScanTable, name: &str, value: String| {
        table.push(vec![name.to_owned(), value]);
    };
    kv(
        &mut table,
        "Characteristics",
        format!("0x{:X}", entry.characteristics),
    );
    kv(
        &mut table,
        "TimeDateStamp",
        format!("0x{:X}", entry.time_date_stamp),
    );
    kv(
        &mut table,
        "主版本号",
        format!("0x{:X}", entry.major_version),
    );
    kv(
        &mut table,
        "MinorVersion",
        format!("0x{:X}", entry.minor_version),
    );
    kv(&mut table, "类型", format!("0x{:X}", entry.data_type));
    kv(
        &mut table,
        "SizeOfData",
        format!("0x{:X}", entry.size_of_data),
    );
    kv(
        &mut table,
        "AddressOfRawData",
        format!("0x{:X}", entry.address_of_raw_data),
    );
    kv(
        &mut table,
        "PointerToRawData",
        format!("0x{:X}", entry.pointer_to_raw_data),
    );

    let signature: &str;
    let mut age = 0u32;
    let mut guid = String::new();
    let mut symbol_id = String::new();
    let mut pdb = String::new();
    if let Some(info) = &debug.codeview_pdb70_debug_info {
        signature = "RSDS";
        age = info.age;
        guid = format!("{{{}}}", format_guid(&info.signature));
        let raw_guid = info.signature;
        symbol_id = format!(
            "{:08X}{:04X}{:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:X}",
            u32::from_le_bytes([raw_guid[0], raw_guid[1], raw_guid[2], raw_guid[3]]),
            u16::from_le_bytes([raw_guid[4], raw_guid[5]]),
            u16::from_le_bytes([raw_guid[6], raw_guid[7]]),
            raw_guid[8],
            raw_guid[9],
            raw_guid[10],
            raw_guid[11],
            raw_guid[12],
            raw_guid[13],
            raw_guid[14],
            raw_guid[15],
            age
        );
        pdb = String::from_utf8_lossy(info.filename)
            .trim_end_matches('\0')
            .to_owned();
    } else if let Some(info) = &debug.codeview_pdb20_debug_info {
        signature = "NB10";
        age = info.age;
        pdb = String::from_utf8_lossy(info.filename)
            .trim_end_matches('\0')
            .to_owned();
    } else {
        let raw_offset = rva_to_offset(pe, entry.address_of_raw_data)
            .or_else(|| {
                let pointer = entry.pointer_to_raw_data as usize;
                (pointer < bytes.len()).then_some(pointer)
            })
            .unwrap_or(entry.pointer_to_raw_data as usize);
        let signature_bytes = bytes
            .get(raw_offset..raw_offset.saturating_add(4))
            .unwrap_or(&[]);
        signature = match signature_bytes {
            b"RSDS" => "RSDS",
            b"NB10" => "NB10",
            _ => "",
        };
        if signature == "RSDS" {
            if let Some(raw) = bytes.get(raw_offset..raw_offset.saturating_add(24)) {
                let mut raw_guid = [0u8; 16];
                raw_guid.copy_from_slice(&raw[4..20]);
                age = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
                guid = format!("{{{}}}", format_guid(&raw_guid));
                symbol_id = format!(
                    "{:08X}{:04X}{:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:X}",
                    u32::from_le_bytes([raw_guid[0], raw_guid[1], raw_guid[2], raw_guid[3]]),
                    u16::from_le_bytes([raw_guid[4], raw_guid[5]]),
                    u16::from_le_bytes([raw_guid[6], raw_guid[7]]),
                    raw_guid[8],
                    raw_guid[9],
                    raw_guid[10],
                    raw_guid[11],
                    raw_guid[12],
                    raw_guid[13],
                    raw_guid[14],
                    raw_guid[15],
                    age
                );
            }
            pdb = cstr_at(bytes, raw_offset.saturating_add(24));
        } else if signature == "NB10" {
            if let Some(raw) = bytes.get(raw_offset..raw_offset.saturating_add(16)) {
                age = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            }
            pdb = cstr_at(bytes, raw_offset.saturating_add(16));
        }
    }
    let timestamp = pe.header.coff_header.time_date_stamp;
    let image_size = pe
        .header
        .optional_header
        .as_ref()
        .map(|optional| optional.windows_fields.size_of_image)
        .unwrap_or(0);
    let image_id = format!("{timestamp:X}{image_size:x}");

    kv(&mut table, "签名信息", signature.to_owned());
    kv(&mut table, "Age", format!("0x{age:X}"));
    kv(&mut table, "GUID", guid);
    kv(&mut table, "镜像ID", image_id);
    kv(&mut table, "符号ID", symbol_id);
    kv(&mut table, "符号文件", pdb);
    table
}
