use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

#[derive(Clone)]
struct ModuleDef {
    token: String,
    label: String,
    file_name: String,
    relative_path: String,
    auto_resolve: bool,
}

struct SlotDef {
    name: Option<String>,
    id: u32,
    module: String,
    kind: String,
    width: String,
    parent_token: String,
    parent_id: u32,
    flags: String,
    type_name: String,
    symbol_name: String,
    min_bound: String,
    max_bound: String,
}

struct GroupDef {
    module: String,
    name: String,
    slots: Vec<(u32, String)>,
}

struct ManifestDef {
    modules: Vec<ModuleDef>,
    slots: Vec<SlotDef>,
    groups: Vec<GroupDef>,
}

fn parse_number(text: &str) -> Result<u32, String> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex number: {text}"))
    } else {
        text.parse::<u32>()
            .map_err(|_| format!("invalid number: {text}"))
    }
}

fn is_ident(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
        && !text.chars().next().is_some_and(|ch| ch.is_ascii_digit())
}

fn valid_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 63
        && !text.contains("..")
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn valid_symbol(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 63
        && !text.contains("..")
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'.' | b'-' | b'?' | b'@' | b'$')
        })
}

fn valid_label(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

fn parse_flags(text: &str) -> Result<String, String> {
    if text == "none" {
        return Ok("0".into());
    }
    let mut optional = false;
    for part in text.split('|') {
        match part {
            "optional" => {
                if optional {
                    return Err("duplicate optional flag".into());
                }
                optional = true;
            }
            other => return Err(format!("unknown slot flag: {other}")),
        }
    }
    if !optional {
        return Err("empty slot flags".into());
    }
    Ok("offset_slot_flags::OPTIONAL".into())
}

fn parse_manifest(source: &str) -> Result<ManifestDef, String> {
    let mut modules = Vec::new();
    let mut raw_slots: Vec<[String; 11]> = Vec::new();
    let mut groups = Vec::new();
    for (line_index, raw_line) in source.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_number = line_index + 1;
        let columns: Vec<&str> = line.split('\t').collect();
        let error = |message: &str| format!("slots.def:{line_number}: {message}");
        match columns.first().copied() {
            Some("module") => {
                if columns.len() != 6 {
                    return Err(error("module line must have 6 columns"));
                }
                if !is_ident(columns[1]) {
                    return Err(error("invalid module token"));
                }
                if !valid_label(columns[2]) || !valid_label(columns[3]) {
                    return Err(error("invalid module label/file name"));
                }
                if columns[4].is_empty()
                    || columns[4].contains('"')
                    || columns[4].chars().any(char::is_control)
                {
                    return Err(error("invalid module relative path"));
                }
                let auto_resolve = match columns[5] {
                    "true" => true,
                    "false" => false,
                    _ => return Err(error("auto_resolve must be true or false")),
                };
                if modules
                    .iter()
                    .any(|module: &ModuleDef| module.token == columns[1])
                {
                    return Err(error("duplicate module token"));
                }
                modules.push(ModuleDef {
                    token: columns[1].into(),
                    label: columns[2].into(),
                    file_name: columns[3].into(),
                    relative_path: columns[4].into(),
                    auto_resolve,
                });
            }
            Some("slot") => {
                if columns.len() != 12 {
                    return Err(error("slot line must have 12 columns"));
                }
                let mut row: [String; 11] = core::array::from_fn(|_| String::new());
                for (index, column) in columns[1..].iter().enumerate() {
                    row[index] = (*column).into();
                }
                raw_slots.push(row);
            }
            Some("group") => {
                if columns.len() != 4 {
                    return Err(error("group line must have 4 columns"));
                }
                let mut slots = Vec::new();
                for item in columns[3].split(',') {
                    let (id, kind) = item
                        .split_once(':')
                        .ok_or_else(|| error("group slot must be slot_id:kind"))?;
                    slots.push((parse_number(id)?, kind.to_string()));
                }
                groups.push(GroupDef {
                    module: columns[1].into(),
                    name: columns[2].into(),
                    slots,
                });
            }
            _ => return Err(error("unknown line kind")),
        }
    }
    if modules.is_empty() {
        return Err("slots.def defines no modules".into());
    }
    let module_tokens: HashSet<&str> = modules.iter().map(|module| module.token.as_str()).collect();
    let mut names = HashMap::new();
    let mut ids = HashSet::new();
    for row in &raw_slots {
        if row[0] != "-" {
            if !is_ident(&row[0]) {
                return Err(format!("invalid slot constant name: {}", row[0]));
            }
            let id = parse_number(&row[1])?;
            if names.insert(row[0].clone(), id).is_some() {
                return Err(format!("duplicate slot constant name: {}", row[0]));
            }
        }
        let id = parse_number(&row[1])?;
        if id == 0 || !ids.insert(id) {
            return Err(format!("duplicate or zero slot id: {id}"));
        }
        if !module_tokens.contains(row[2].as_str()) {
            return Err(format!("slot {id} uses unknown module {}", row[2]));
        }
    }
    let mut slots = Vec::new();
    let mut kinds = HashMap::new();
    for row in raw_slots {
        let id = parse_number(&row[1])?;
        let module = row[2].clone();
        let kind = row[3].clone();
        let width = parse_number(&row[4])?;
        let parent_id = if row[5] == "0" || row[5] == "-" {
            0
        } else if let Ok(value) = parse_number(&row[5]) {
            value
        } else {
            *names
                .get(&row[5])
                .ok_or_else(|| format!("slot {id} has unknown parent {}", row[5]))?
        };
        let flags = parse_flags(&row[6])?;
        let type_name = if row[7] == "-" { String::new() } else { row[7].clone() };
        let symbol_name = if row[8] == "-" { String::new() } else { row[8].clone() };
        let (min_bound, max_bound) = match kind.as_str() {
            "struct_size" => {
                if row[9] == "-" || row[10] == "-" {
                    return Err(format!("slot {id} struct_size requires bounds"));
                }
                parse_number(&row[9])?;
                parse_number(&row[10])?;
                (row[9].clone(), row[10].clone())
            }
            "field_offset" => {
                if row[9] != "-" || row[10] != "-" {
                    return Err(format!("slot {id} field_offset must not declare bounds"));
                }
                (String::new(), String::new())
            }
            "data_rva" | "code_rva" => {
                if row[9] != "-" || row[10] != "-" {
                    return Err(format!("slot {id} RVA must not declare bounds"));
                }
                (String::new(), String::new())
            }
            other => return Err(format!("slot {id} has unknown kind {other}")),
        };
        if !type_name.is_empty() && !valid_name(&type_name) {
            return Err(format!("slot {id} has invalid type name"));
        }
        if !symbol_name.is_empty() && !valid_symbol(&symbol_name) {
            return Err(format!("slot {id} has invalid symbol name"));
        }
        match kind.as_str() {
            "struct_size" => {
                if width != 0
                    || parent_id != 0
                    || !symbol_name.is_empty()
                    || type_name.is_empty()
                {
                    return Err(format!("slot {id} has invalid struct_size fields"));
                }
            }
            "field_offset" => {
                if width == 0
                    || parent_id == 0
                    || type_name.is_empty()
                    || symbol_name.is_empty()
                {
                    return Err(format!("slot {id} has invalid field_offset fields"));
                }
            }
            "data_rva" | "code_rva"
                if width == 0
                    || parent_id != 0
                    || !type_name.is_empty()
                    || symbol_name.is_empty() =>
            {
                return Err(format!("slot {id} has invalid RVA fields"));
            }
            _ => {}
        }
        kinds.insert(id, (kind.clone(), parent_id, type_name.clone(), symbol_name.clone()));
        slots.push(SlotDef {
            name: if row[0] == "-" { None } else { Some(row[0].clone()) },
            id,
            module,
            kind,
            width: row[4].clone(),
            parent_token: row[5].clone(),
            parent_id,
            flags,
            type_name,
            symbol_name,
            min_bound,
            max_bound,
        });
    }
    for slot in &slots {
        if slot.kind != "field_offset" {
            continue;
        }
        let Some((parent_kind, _parent_of_parent, parent_type, parent_symbol)) =
            kinds.get(&slot.parent_id)
        else {
            return Err(format!(
                "slot {} field_offset parent {} is missing",
                slot.id, slot.parent_id
            ));
        };
        if parent_kind != "struct_size"
            || !parent_symbol.is_empty()
            || parent_type != &slot.type_name
        {
            return Err(format!(
                "slot {} field_offset parent {} is not matching struct_size",
                slot.id, slot.parent_id
            ));
        }
    }
    for group in &groups {
        if !module_tokens.contains(group.module.as_str()) {
            return Err(format!("group {} uses unknown module {}", group.name, group.module));
        }
        if group.name.is_empty() || !valid_label(&group.name) {
            return Err(format!("invalid group name: {}", group.name));
        }
        for (slot_id, kind) in &group.slots {
            let Some((slot_kind, _, _, _)) = kinds.get(slot_id) else {
                return Err(format!("group {} references unknown slot {slot_id}", group.name));
            };
            if slot_kind != kind {
                return Err(format!(
                    "group {} expects slot {slot_id} kind {kind}, found {slot_kind}",
                    group.name
                ));
            }
        }
    }
    Ok(ManifestDef {
        modules,
        slots,
        groups,
    })
}

fn rust_kind(kind: &str) -> Result<&'static str, String> {
    match kind {
        "struct_size" => Ok("offset_slot_kind::STRUCT_SIZE"),
        "field_offset" => Ok("offset_slot_kind::FIELD_OFFSET"),
        "data_rva" => Ok("offset_slot_kind::DATA_RVA"),
        "code_rva" => Ok("offset_slot_kind::CODE_RVA"),
        other => Err(format!("unknown slot kind: {other}")),
    }
}

#[allow(dead_code)]
pub fn render_driver_manifest(source: &str) -> Result<String, String> {
    let def = parse_manifest(source)?;
    let mut out = String::new();
    out.push_str("// @generated from assets/data/kernel-offsets/slots.def by build.rs; do not edit.\n");
    for slot in &def.slots {
        if let Some(name) = &slot.name {
            writeln!(out, "pub const {name}: u32 = {};", slot.id).unwrap();
        }
    }
    writeln!(out).unwrap();
    writeln!(out, "#[allow(clippy::large_const_arrays)]").unwrap();
    writeln!(
        out,
        "pub const MANIFEST: [OffsetSlotDescriptor; {}] = [",
        def.slots.len()
    )
    .unwrap();
    for slot in &def.slots {
        let kind = rust_kind(&slot.kind)?;
        writeln!(out, "    descriptor(").unwrap();
        if let Some(name) = &slot.name {
            writeln!(out, "        {name},").unwrap();
        } else {
            writeln!(out, "        {},", slot.id).unwrap();
        }
        writeln!(out, "        offset_module::{},", slot.module).unwrap();
        writeln!(out, "        {kind},").unwrap();
        writeln!(out, "        {},", slot.width).unwrap();
        if slot.parent_id == 0 {
            writeln!(out, "        0,").unwrap();
        } else {
            writeln!(out, "        {},", slot.parent_id).unwrap();
        }
        writeln!(out, "        {},", slot.flags).unwrap();
        if slot.type_name.is_empty() {
            writeln!(out, "        b\"\",").unwrap();
        } else {
            writeln!(out, "        b\"{}\",", slot.type_name).unwrap();
        }
        if slot.symbol_name.is_empty() {
            writeln!(out, "        b\"\",").unwrap();
        } else {
            writeln!(out, "        b\"{}\",", slot.symbol_name).unwrap();
        }
        writeln!(out, "    ),").unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "pub fn struct_size_bounds(slot_id: u32) -> (u32, u32) {{").unwrap();
    writeln!(out, "    match slot_id {{").unwrap();
    for slot in &def.slots {
        if slot.kind != "struct_size" {
            continue;
        }
        writeln!(
            out,
            "        {} => ({}, {}),",
            slot.id, slot.min_bound, slot.max_bound
        )
        .unwrap();
    }
    writeln!(out, "        _ => (1, 0x4000),").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "pub fn module_basename(module_id: u32) -> Option<&'static str> {{"
    )
    .unwrap();
    writeln!(out, "    match module_id {{").unwrap();
    for module in &def.modules {
        writeln!(
            out,
            "        offset_module::{} => Some(\"{}\"),",
            module.token, module.file_name
        )
        .unwrap();
    }
    writeln!(out, "        _ => None,").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "pub fn required_groups(module_id: u32) -> &'static [&'static [u32]] {{"
    )
    .unwrap();
    writeln!(out, "    match module_id {{").unwrap();
    for module in &def.modules {
        let groups: Vec<&GroupDef> = def
            .groups
            .iter()
            .filter(|group| group.module == module.token)
            .collect();
        if groups.is_empty() {
            continue;
        }
        writeln!(out, "        offset_module::{} => &[", module.token).unwrap();
        for group in groups {
            write!(out, "            &[").unwrap();
            for (index, (slot_id, _)) in group.slots.iter().enumerate() {
                if index > 0 {
                    write!(out, ", ").unwrap();
                }
                write!(out, "{slot_id}").unwrap();
            }
            writeln!(out, "],").unwrap();
        }
        writeln!(out, "        ],").unwrap();
    }
    writeln!(out, "        _ => &[],").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    Ok(out)
}

#[allow(dead_code)]
pub fn render_r3_manifest(source: &str) -> Result<String, String> {
    let def = parse_manifest(source)?;
    let mut out = String::new();
    out.push_str("// @generated from assets/data/kernel-offsets/slots.def by build.rs; do not edit.\n");
    for slot in &def.slots {
        if let Some(name) = &slot.name {
            writeln!(out, "#[allow(dead_code)]").unwrap();
            writeln!(out, "pub(crate) const {name}: u32 = {};", slot.id).unwrap();
        }
    }
    writeln!(out).unwrap();
    writeln!(
        out,
        "pub(crate) const KERNEL_MODULES: &[KernelModuleSpec] = &["
    )
    .unwrap();
    for module in &def.modules {
        writeln!(out, "    KernelModuleSpec {{").unwrap();
        writeln!(out, "        module_id: offset_module::{},", module.token).unwrap();
        writeln!(out, "        label: \"{}\",", module.label).unwrap();
        writeln!(out, "        file_name: \"{}\",", module.file_name).unwrap();
        writeln!(out, "        relative_path: r\"{}\",", module.relative_path).unwrap();
        writeln!(
            out,
            "        auto_resolve: {},",
            if module.auto_resolve { "true" } else { "false" }
        )
        .unwrap();
        writeln!(out, "    }},").unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();
    let mut modules_with_groups = Vec::new();
    for module in &def.modules {
        let groups: Vec<&GroupDef> = def
            .groups
            .iter()
            .filter(|group| group.module == module.token)
            .collect();
        if groups.is_empty() {
            continue;
        }
        modules_with_groups.push(module.token.clone());
        writeln!(
            out,
            "const {}_REQUIRED_GROUPS: &[RequiredSlotGroup] = &[",
            module.token
        )
        .unwrap();
        for group in groups {
            writeln!(out, "    RequiredSlotGroup {{").unwrap();
            writeln!(out, "        name: \"{}\",", group.name).unwrap();
            writeln!(out, "        slots: &[").unwrap();
            for (slot_id, kind) in &group.slots {
                writeln!(out, "            ({slot_id}, {}),", rust_kind(kind)?).unwrap();
            }
            writeln!(out, "        ],").unwrap();
            writeln!(out, "    }},").unwrap();
        }
        writeln!(out, "];").unwrap();
        writeln!(out).unwrap();
    }
    writeln!(
        out,
        "pub(crate) fn required_slot_groups(module_id: u32) -> &'static [RequiredSlotGroup] {{"
    )
    .unwrap();
    writeln!(out, "    match module_id {{").unwrap();
    for token in modules_with_groups {
        writeln!(
            out,
            "        offset_module::{token} => {token}_REQUIRED_GROUPS,"
        )
        .unwrap();
    }
    writeln!(out, "        _ => &[],").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "#[allow(dead_code)]\npub(crate) fn manifest_slot_kind(module_id: u32, slot_id: u32) -> Option<u32> {{"
    )
    .unwrap();
    writeln!(out, "    match (module_id, slot_id) {{").unwrap();
    for slot in &def.slots {
        writeln!(
            out,
            "        (offset_module::{}, {}) => Some({}),",
            slot.module,
            slot.id,
            rust_kind(&slot.kind)?
        )
        .unwrap();
    }
    writeln!(out, "        _ => None,").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "pub(crate) const MANIFEST_DESCRIPTORS: &[OffsetSlotDescriptor] = &["
    )
    .unwrap();
    for slot in &def.slots {
        let kind = rust_kind(&slot.kind)?;
        writeln!(out, "    descriptor(").unwrap();
        writeln!(out, "        {},", slot.id).unwrap();
        writeln!(out, "        offset_module::{},", slot.module).unwrap();
        writeln!(out, "        {kind},").unwrap();
        writeln!(out, "        {},", slot.width).unwrap();
        writeln!(out, "        {},", slot.parent_id).unwrap();
        writeln!(out, "        {},", slot.flags).unwrap();
        if slot.type_name.is_empty() {
            writeln!(out, "        b\"\",").unwrap();
        } else {
            writeln!(out, "        b\"{}\",", slot.type_name).unwrap();
        }
        if slot.symbol_name.is_empty() {
            writeln!(out, "        b\"\",").unwrap();
        } else {
            writeln!(out, "        b\"{}\",", slot.symbol_name).unwrap();
        }
        writeln!(out, "    ),").unwrap();
    }
    writeln!(out, "];").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "pub(crate) fn manifest_header() -> OffsetManifestHeader {{"
    )
    .unwrap();
    writeln!(out, "    OffsetManifestHeader {{").unwrap();
    writeln!(out, "        manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,").unwrap();
    writeln!(out, "        manifest_version: 1,").unwrap();
    writeln!(out, "        schema_version: OFFSET_SCHEMA_VERSION,").unwrap();
    writeln!(out, "        descriptor_count: MANIFEST_DESCRIPTORS.len() as u32,").unwrap();
    writeln!(out, "        descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,").unwrap();
    writeln!(out, "        reserved: 0,").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}").unwrap();
    Ok(out)
}
