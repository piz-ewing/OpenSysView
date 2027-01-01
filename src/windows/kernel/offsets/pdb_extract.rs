use std::collections::HashMap;
use std::fs::File;

use crate::windows::process::process_details::valid_pdb_name;
use opensysview_proto::{
    offset_slot_kind, BindOffsetEntry, ModuleFingerprint, OffsetSlotDescriptor,
};
use pdb::{FallibleIterator, SymbolData, TypeData, TypeIndex};

use super::manifest::OffsetManifest;

#[derive(Clone, Debug)]
pub(crate) struct PdbSlotValue {
    pub slot_id: u32,
    pub kind: u32,
    pub value: u32,
    pub width: u32,
    pub struct_size: u32,
}

impl PdbSlotValue {
    pub(crate) fn to_entry(&self) -> BindOffsetEntry {
        BindOffsetEntry {
            slot_id: self.slot_id,
            kind: self.kind,
            value: self.value,
            width: self.width,
            struct_size: self.struct_size,
            reserved: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PdbState {
    Loaded,
    Unavailable(String),
    Invalid(String),
}

#[derive(Clone, Debug)]
pub(crate) enum PdbOutcome {
    Value(PdbSlotValue),
    MissingSymbol { symbol: String },
    MissingType { type_name: String },
    MissingField { type_name: String, path: String },
    WidthMismatch { expected: u32, actual: u64 },
    InvalidValue { detail: String },
}

#[derive(Clone, Debug)]
pub(crate) struct PdbResolution {
    pub pdb_state: PdbState,
    pub slots: Vec<(u32, PdbOutcome)>,
}

impl PdbResolution {
    fn from_state(pdb_state: PdbState) -> Self {
        Self {
            pdb_state,
            slots: Vec::new(),
        }
    }

    pub(crate) fn is_loaded(&self) -> bool {
        matches!(self.pdb_state, PdbState::Loaded)
    }

    pub(crate) fn outcome(&self, slot_id: u32) -> Option<&PdbOutcome> {
        self.slots
            .iter()
            .find(|(id, _)| *id == slot_id)
            .map(|(_, outcome)| outcome)
    }

    #[cfg(test)]
    pub(crate) fn resolved_values(&self) -> Vec<PdbSlotValue> {
        self.slots
            .iter()
            .filter_map(|(_, outcome)| match outcome {
                PdbOutcome::Value(value) => Some(value.clone()),
                _ => None,
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FieldPathError {
    Missing(String),
    UnknownSize(String),
    Other(String),
}

impl std::fmt::Display for FieldPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(path) => write!(f, "PDB field path not found: {path}"),
            Self::UnknownSize(path) => write!(f, "PDB field has unknown size: {path}"),
            Self::Other(detail) => f.write_str(detail),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AggregateRootError {
    Ambiguous {
        type_name: String,
        candidates: usize,
    },
}

impl std::fmt::Display for AggregateRootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ambiguous {
                type_name,
                candidates,
            } => write!(
                f,
                "ambiguous PDB aggregate type {type_name}: {candidates} candidates"
            ),
        }
    }
}

pub(crate) fn pdb_key(fingerprint: &ModuleFingerprint) -> String {
    crate::pdb::pdb_key(&fingerprint.pdb_guid, fingerprint.pdb_age)
}

fn guid_matches(fingerprint: &ModuleFingerprint, guid: &uuid::Uuid) -> bool {
    let (data1, data2, data3, tail) = guid.as_fields();
    let raw = &fingerprint.pdb_guid;
    data1 == u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        && data2 == u16::from_le_bytes([raw[4], raw[5]])
        && data3 == u16::from_le_bytes([raw[6], raw[7]])
        && tail == &raw[8..16]
}

fn validate_pdb_identity(
    fingerprint: &ModuleFingerprint,
    guid: &uuid::Uuid,
    info_age: u32,
    original_age: Option<u32>,
) -> Result<(), String> {
    if !guid_matches(fingerprint, guid) {
        return Err("PDB GUID does not match image fingerprint".into());
    }
    // PDBInformation::age is bumped whenever a tool rewrites the PDB (public
    // symbol stripping does this), while the DBI header keeps the linker's
    // original age that must match the image's RSDS age. Older PDBs without
    // a DBI age are checked against PDBInformation::age directly.
    let age_matches = match original_age {
        Some(original) => {
            original == fingerprint.pdb_age && info_age >= fingerprint.pdb_age
        }
        None => info_age == fingerprint.pdb_age,
    };
    if !age_matches {
        return Err(format!(
            "PDB age does not match image fingerprint: fingerprint={} pdb={} original={:?}",
            fingerprint.pdb_age, info_age, original_age
        ));
    }
    Ok(())
}

fn pdb_identity_matches(
    pdb: &mut pdb::PDB<'_, std::fs::File>,
    fingerprint: &ModuleFingerprint,
) -> Result<(), String> {
    let (guid, info_age) = {
        let info = pdb
            .pdb_information()
            .map_err(|error| format!("PDB info: {error}"))?;
        (info.guid, info.age)
    };
    let original_age = pdb
        .debug_information()
        .ok()
        .and_then(|dbi| dbi.age());
    validate_pdb_identity(fingerprint, &guid, info_age, original_age)
}

fn primitive_kind_size(kind: pdb::PrimitiveKind) -> Option<u64> {
    use pdb::PrimitiveKind::*;
    Some(match kind {
        NoType | Void => return None,
        Char | UChar | RChar | I8 | U8 | Bool8 => 1,
        WChar | RChar16 | Short | UShort | I16 | U16 | Bool16 => 2,
        Long | ULong | I32 | U32 | RChar32 | F32 | F32PP | HRESULT | Bool32 => 4,
        Quad | UQuad | I64 | U64 | F64 | F16 | Bool64 => 8,
        F48 => 6,
        F80 | Complex64 | Complex80 => 10,
        Octa | UOcta | I128 | U128 | F128 | Complex32 | Complex128 => 16,
        _ => return None,
    })
}

fn type_size<'t>(
    finder: &pdb::TypeFinder<'t>,
    type_names: &HashMap<String, Vec<TypeIndex>>,
    index: TypeIndex,
    depth: u32,
) -> Result<Option<u64>, String> {
    if depth > 16 {
        return Err("PDB type recursion too deep".into());
    }
    let item = finder
        .find(index)
        .map_err(|error| format!("PDB type {index} lookup: {error}"))?;
    let data = item
        .parse()
        .map_err(|error| format!("PDB type {index} parse: {error}"))?;
    match data {
        TypeData::Primitive(primitive) => {
            if primitive.indirection.is_some() {
                Ok(Some(8))
            } else {
                Ok(primitive_kind_size(primitive.kind))
            }
        }
        TypeData::Pointer(_) => Ok(Some(8)),
        TypeData::Class(class) => {
            if class.size > 0 {
                Ok(Some(class.size))
            } else {
                let canonical = canonical_aggregate(finder, type_names, index, depth + 1)?;
                if canonical == index {
                    Ok(None)
                } else {
                    type_size(finder, type_names, canonical, depth + 1)
                }
            }
        }
        TypeData::Union(union) => {
            if union.size > 0 {
                Ok(Some(union.size))
            } else {
                let canonical = canonical_aggregate(finder, type_names, index, depth + 1)?;
                if canonical == index {
                    Ok(None)
                } else {
                    type_size(finder, type_names, canonical, depth + 1)
                }
            }
        }
        TypeData::Modifier(modifier) => {
            type_size(finder, type_names, modifier.underlying_type, depth + 1)
        }
        TypeData::Enumeration(enumeration) => {
            type_size(finder, type_names, enumeration.underlying_type, depth + 1)
        }
        TypeData::Bitfield(bitfield) => {
            type_size(finder, type_names, bitfield.underlying_type, depth + 1)
        }
        TypeData::Array(array) => Ok(array.dimensions.last().copied().map(|value| value as u64)),
        _ => Ok(None),
    }
}

#[derive(Clone)]
struct MemberInfo {
    name: String,
    offset: u64,
    field_type: TypeIndex,
}

fn collect_field_list<'t>(
    finder: &pdb::TypeFinder<'t>,
    index: TypeIndex,
    out: &mut Vec<MemberInfo>,
    depth: u32,
) -> Result<(), String> {
    if depth > 32 || out.len() > 16_384 {
        return Err("PDB field list too deep/large".into());
    }
    let item = finder
        .find(index)
        .map_err(|error| format!("PDB field list {index} lookup: {error}"))?;
    let data = item
        .parse()
        .map_err(|error| format!("PDB field list {index} parse: {error}"))?;
    let TypeData::FieldList(list) = data else {
        return Err(format!("PDB type {index} is not a FieldList"));
    };
    for field in list.fields {
        if let TypeData::Member(member) = field {
            out.push(MemberInfo {
                name: member.name.to_string().into_owned(),
                offset: member.offset,
                field_type: member.field_type,
            });
        }
    }
    if let Some(continuation) = list.continuation {
        collect_field_list(finder, continuation, out, depth + 1)?;
    }
    Ok(())
}

fn aggregate_fields<'t>(
    finder: &pdb::TypeFinder<'t>,
    index: TypeIndex,
    depth: u32,
) -> Result<(u64, Option<TypeIndex>), String> {
    if depth > 16 {
        return Err("PDB aggregate recursion too deep".into());
    }
    let item = finder
        .find(index)
        .map_err(|error| format!("PDB aggregate {index} lookup: {error}"))?;
    let data = item
        .parse()
        .map_err(|error| format!("PDB aggregate {index} parse: {error}"))?;
    match data {
        TypeData::Class(class) => Ok((class.size, class.fields)),
        TypeData::Union(union) => Ok((union.size, Some(union.fields))),
        TypeData::Modifier(modifier) => {
            aggregate_fields(finder, modifier.underlying_type, depth + 1)
        }
        TypeData::Enumeration(enumeration) => {
            aggregate_fields(finder, enumeration.underlying_type, depth + 1)
        }
        _ => Err(format!("PDB type {index} is not a struct/union")),
    }
}

fn find_member<'t>(
    finder: &pdb::TypeFinder<'t>,
    type_names: &HashMap<String, Vec<TypeIndex>>,
    aggregate: TypeIndex,
    segment: &str,
    depth: u32,
) -> Result<Option<(u64, TypeIndex)>, String> {
    if depth > 8 {
        return Ok(None);
    }
    let aggregate = canonical_aggregate(finder, type_names, aggregate, 0)?;
    let (_, fields) = aggregate_fields(finder, aggregate, 0)?;
    let Some(fields_index) = fields else {
        return Ok(None);
    };
    let mut members = Vec::new();
    collect_field_list(finder, fields_index, &mut members, 0)?;
    for member in &members {
        if member.name == segment {
            return Ok(Some((member.offset, member.field_type)));
        }
    }
    // MSVC stores anonymous union/struct fields with an empty name. Recurse into
    // them and add the anonymous aggregate's base offset.
    let mut anonymous = Vec::new();
    for member in &members {
        if member.name.is_empty() || member.name.starts_with('$') {
            anonymous.push(member.clone());
        }
    }
    for member in anonymous {
        let canonical = canonical_aggregate(finder, type_names, member.field_type, 0)?;
        let found = if aggregate_fields(finder, canonical, 0).is_ok() {
            find_member(finder, type_names, canonical, segment, depth + 1)?
        } else {
            None
        };
        if let Some((offset, field_type)) = found {
            return Ok(Some((member.offset + offset, field_type)));
        }
    }
    Ok(None)
}

fn resolve_field_path<'t>(
    finder: &pdb::TypeFinder<'t>,
    type_names: &HashMap<String, Vec<TypeIndex>>,
    root: TypeIndex,
    path: &str,
) -> Result<(u64, u64), FieldPathError> {
    let segments: Vec<&str> = path.split('.').collect();
    if segments.is_empty() || segments.iter().any(|segment| segment.is_empty()) {
        return Err(FieldPathError::Other(format!("invalid field path: {path}")));
    }
    let mut current = root;
    let mut total = 0u64;
    for (index, segment) in segments.iter().enumerate() {
        let Some((offset, field_type)) =
            find_member(finder, type_names, current, segment, 0)
                .map_err(FieldPathError::Other)?
        else {
            return Err(FieldPathError::Missing(path.to_owned()));
        };
        total = total.checked_add(offset).ok_or_else(|| {
            FieldPathError::Other(format!("PDB field offset overflow: {path}"))
        })?;
        if index + 1 == segments.len() {
            let width = type_size(finder, type_names, field_type, 0)
                .map_err(FieldPathError::Other)?
                .ok_or_else(|| FieldPathError::UnknownSize(path.to_owned()))?;
            return Ok((total, width));
        }
        current = canonical_aggregate(finder, type_names, field_type, 0)
            .map_err(FieldPathError::Other)?;
    }
    Err(FieldPathError::Other(format!(
        "PDB field path not resolved: {path}"
    )))
}

fn field_path_error_outcome(
    error: FieldPathError,
    type_name: &str,
    path: &str,
) -> PdbOutcome {
    match error {
        FieldPathError::Missing(_) | FieldPathError::UnknownSize(_) => PdbOutcome::MissingField {
            type_name: type_name.to_owned(),
            path: path.to_owned(),
        },
        FieldPathError::Other(detail) => PdbOutcome::InvalidValue { detail },
    }
}

fn collect_type_names(
    type_info: &pdb::TypeInformation<'_>,
) -> Result<HashMap<String, Vec<TypeIndex>>, String> {
    let mut names: HashMap<String, Vec<TypeIndex>> = HashMap::new();
    let mut iter = type_info.iter();
    while let Some(item) = iter.next().map_err(|error| format!("TPI iteration: {error}"))? {
        let Ok(data) = item.parse() else {
            continue;
        };
        match data {
            TypeData::Class(class) => {
                let name = class.name.to_string().into_owned().to_ascii_lowercase();
                names.entry(name).or_default().push(item.index());
            }
            TypeData::Union(union) => {
                let name = union.name.to_string().into_owned().to_ascii_lowercase();
                names.entry(name).or_default().push(item.index());
            }
            _ => {}
        }
    }
    Ok(names)
}

fn symbol_name_candidates(name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut push = |candidate: &str| {
        let cleaned = candidate.trim().trim_start_matches('_').to_ascii_lowercase();
        if !cleaned.is_empty() && !values.contains(&cleaned) {
            values.push(cleaned);
        }
    };
    push(name);
    if let Some(rest) = name.strip_prefix('?') {
        let end = rest.find("@@").or_else(|| rest.find('@')).unwrap_or(rest.len());
        push(&rest[..end]);
    }
    values
}

fn collect_symbol_map(
    pdb: &mut pdb::PDB<'_, File>,
    code_symbols: bool,
) -> Result<HashMap<String, Vec<u32>>, String> {
    let address_map = pdb
        .address_map()
        .map_err(|error| format!("PDB address map: {error}"))?;
    let symbols = pdb
        .global_symbols()
        .map_err(|error| format!("PDB global symbols: {error}"))?;
    let mut iter = symbols.iter();
    let mut map: HashMap<String, Vec<u32>> = HashMap::new();
    while let Some(symbol) = iter
        .next()
        .map_err(|error| format!("PDB symbol iteration: {error}"))?
    {
        let Ok(data) = symbol.parse() else {
            continue;
        };
        let (name, offset, accepted) = match data {
            SymbolData::Data(data) => (data.name, data.offset, !code_symbols),
            SymbolData::Public(public) => {
                let is_code = public.code || public.function;
                (
                    public.name,
                    public.offset,
                    if code_symbols { is_code } else { !is_code },
                )
            }
            _ => continue,
        };
        if !accepted {
            continue;
        }
        let Some(rva) = offset.to_rva(&address_map) else {
            continue;
        };
        let name = name.to_string().into_owned();
        for candidate in symbol_name_candidates(&name) {
            let values = map.entry(candidate).or_default();
            if !values.contains(&rva.0) {
                values.push(rva.0);
            }
        }
    }
    Ok(map)
}

fn lookup_symbol(map: &HashMap<String, Vec<u32>>, name: &str) -> Result<Option<u32>, String> {
    let mut values = Vec::new();
    for candidate in symbol_name_candidates(name) {
        if let Some(found) = map.get(&candidate) {
            for rva in found {
                if !values.contains(rva) {
                    values.push(*rva);
                }
            }
        }
    }
    match values.len() {
        0 => Ok(None),
        1 => Ok(Some(values[0])),
        _ => Err(format!(
            "ambiguous PDB symbol {name}: resolved to multiple RVAs {values:#X?}"
        )),
    }
}

fn normalize_type_candidates(name: &str) -> Vec<String> {
    let mut values = vec![name.to_ascii_lowercase()];
    let lower = name.to_ascii_lowercase();
    for prefix in ["struct ", "union ", "class "] {
        if let Some(stripped) = lower.strip_prefix(prefix)
            && !values.iter().any(|value| value == stripped)
        {
            values.push(stripped.to_owned());
        }
    }
    values
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AggregateMemberLayout {
    name: String,
    offset: u64,
    width: Option<u64>,
}

#[derive(Clone, Debug)]
struct AggregateLayout {
    index: TypeIndex,
    size: u64,
    members: Vec<AggregateMemberLayout>,
}

fn layout_covers(big: &AggregateLayout, small: &AggregateLayout) -> bool {
    if big.size < small.size || small.members.len() > big.members.len() {
        return false;
    }
    let mut used = vec![false; big.members.len()];
    for member in &small.members {
        let Some(position) = big
            .members
            .iter()
            .enumerate()
            .find(|(index, candidate)| !used[*index] && *candidate == member)
            .map(|(index, _)| index)
        else {
            return false;
        };
        used[position] = true;
    }
    true
}

fn select_unique_aggregate(
    layouts: &[AggregateLayout],
    type_name: &str,
    candidate_count: usize,
) -> Result<Option<TypeIndex>, AggregateRootError> {
    if layouts.len() <= 1 {
        return Ok(layouts.first().map(|layout| layout.index));
    }
    // Public PDBs can contain both a reduced and a complete definition of the
    // same aggregate (for example `_KPRCB` has a 0x700-byte prefix variant and
    // the full 0xCF00-byte kernel definition). Reject only layouts that are
    // structurally unrelated or conflicting; a unique strict superset that
    // reproduces every member of the smaller layout at the same offset/width
    // is the authoritative definition.
    let maximal: Vec<&AggregateLayout> = layouts
        .iter()
        .enumerate()
        .filter(|(index, candidate)| {
            !layouts.iter().enumerate().any(|(other_index, other)| {
                *index != other_index
                    && layout_covers(other, candidate)
                    && !layout_covers(candidate, other)
            })
        })
        .map(|(_, layout)| layout)
        .collect();
    match maximal.as_slice() {
        [only] => Ok(Some(only.index)),
        _ => Err(AggregateRootError::Ambiguous {
            type_name: type_name.to_owned(),
            candidates: candidate_count,
        }),
    }
}

fn resolve_aggregate_root(
    type_names: &HashMap<String, Vec<TypeIndex>>,
    finder: &pdb::TypeFinder<'_>,
    type_name: &str,
    depth: u32,
) -> Result<Option<TypeIndex>, AggregateRootError> {
    for candidate in normalize_type_candidates(type_name) {
        let Some(indexes) = type_names.get(&candidate) else {
            continue;
        };
        let mut valid = Vec::new();
        for index in indexes {
            let Ok((size, fields)) = aggregate_fields(finder, *index, 0) else {
                continue;
            };
            let Some(fields) = fields else {
                continue;
            };
            if size == 0 {
                continue;
            }
            valid.push((*index, size, fields));
        }
        if valid.is_empty() {
            continue;
        }
        if valid.len() == 1 {
            return Ok(Some(valid[0].0));
        }
        let mut layouts = Vec::with_capacity(valid.len());
        for (index, size, fields_index) in &valid {
            let mut members = Vec::new();
            collect_field_list(finder, *fields_index, &mut members, 0).map_err(|_| {
                AggregateRootError::Ambiguous {
                    type_name: type_name.to_owned(),
                    candidates: valid.len(),
                }
            })?;
            let members = members
                .into_iter()
                .map(|member| AggregateMemberLayout {
                    name: member.name,
                    offset: member.offset,
                    width: type_size(finder, type_names, member.field_type, depth + 1)
                        .ok()
                        .flatten(),
                })
                .collect();
            layouts.push(AggregateLayout {
                index: *index,
                size: *size,
                members,
            });
        }
        if let Some(selected) = select_unique_aggregate(&layouts, type_name, valid.len())? {
            return Ok(Some(selected));
        }
    }
    Ok(None)
}

fn canonical_aggregate(
    finder: &pdb::TypeFinder<'_>,
    type_names: &HashMap<String, Vec<TypeIndex>>,
    index: TypeIndex,
    depth: u32,
) -> Result<TypeIndex, String> {
    if depth > 8 {
        return Err("PDB forward type recursion too deep".into());
    }
    let item = finder
        .find(index)
        .map_err(|error| format!("PDB type {index} lookup: {error}"))?;
    let data = item
        .parse()
        .map_err(|error| format!("PDB type {index} parse: {error}"))?;
    match data {
        TypeData::Class(class) if class.fields.is_none() || class.size == 0 => {
            let name = class.name.to_string().into_owned();
            if let Some(candidate) =
                resolve_aggregate_root(type_names, finder, &name, depth + 1)
                    .map_err(|error| error.to_string())?
            {
                return Ok(candidate);
            }
            Ok(index)
        }
        TypeData::Union(union) if union.size == 0 => {
            let name = union.name.to_string().into_owned();
            if let Some(candidate) =
                resolve_aggregate_root(type_names, finder, &name, depth + 1)
                    .map_err(|error| error.to_string())?
            {
                return Ok(candidate);
            }
            Ok(index)
        }
        TypeData::Modifier(modifier) => {
            canonical_aggregate(finder, type_names, modifier.underlying_type, depth + 1)
        }
        _ => Ok(index),
    }
}

/// Resolve all manifest descriptors from the PDB identified by the driver-supplied
/// fingerprint. One missing type/field/symbol only marks that slot Unresolved; it never
/// aborts the whole module or silently drops missing symbols.
pub(crate) fn resolve_manifest_with_pdb(
    manifest: &OffsetManifest,
    module_id: u32,
    fingerprint: &ModuleFingerprint,
    cache_dir: &str,
    symbol_repo: usize,
) -> PdbResolution {
    let name = match decode_pdb_name(fingerprint) {
        Ok(name) => name,
        Err(error) => return PdbResolution::from_state(PdbState::Invalid(error)),
    };
    let key = pdb_key(fingerprint);
    match crate::windows::process::process_details::ensure_pdb_by_identity(
        &name,
        &key,
        cache_dir,
        symbol_repo,
    ) {
        Ok(pdb_path) => {
            resolve_manifest_from_pdb_file(manifest, module_id, fingerprint, &pdb_path)
        }
        Err(error) => PdbResolution::from_state(PdbState::Unavailable(format!(
            "PDB download/cache failed: {error}"
        ))),
    }
}

pub(crate) fn pdb_file_matches_fingerprint(
    path: &std::path::Path,
    fingerprint: &ModuleFingerprint,
) -> Result<(), String> {
    let file = File::open(path).map_err(|error| format!("open PDB: {error}"))?;
    let mut pdb = pdb::PDB::open(file).map_err(|error| format!("parse PDB: {error}"))?;
    pdb_identity_matches(&mut pdb, fingerprint)
}

pub(crate) fn resolve_manifest_from_pdb_file(
    manifest: &OffsetManifest,
    module_id: u32,
    fingerprint: &ModuleFingerprint,
    pdb_path: &std::path::Path,
) -> PdbResolution {
    let file = match File::open(pdb_path) {
        Ok(file) => file,
        Err(error) => {
            return PdbResolution::from_state(PdbState::Unavailable(format!(
                "open PDB: {error}"
            )));
        }
    };
    let mut pdb = match pdb::PDB::open(file) {
        Ok(pdb) => pdb,
        Err(error) => {
            return PdbResolution::from_state(PdbState::Invalid(format!("parse PDB: {error}")));
        }
    };
    if let Err(reason) = pdb_identity_matches(&mut pdb, fingerprint) {
        return PdbResolution::from_state(PdbState::Invalid(reason));
    }
    let type_names = {
        let type_info = match pdb.type_information() {
            Ok(type_info) => type_info,
            Err(error) => {
                return PdbResolution::from_state(PdbState::Invalid(format!("PDB TPI: {error}")));
            }
        };
        match collect_type_names(&type_info) {
            Ok(names) => names,
            Err(error) => {
                return PdbResolution::from_state(PdbState::Invalid(error));
            }
        }
    };
    let descriptors: Vec<OffsetSlotDescriptor> = manifest
        .module_descriptors(module_id)
        .copied()
        .collect();
    let need_data = descriptors
        .iter()
        .any(|descriptor| descriptor.kind == offset_slot_kind::DATA_RVA);
    let need_code = descriptors
        .iter()
        .any(|descriptor| descriptor.kind == offset_slot_kind::CODE_RVA);
    let data_symbols = if need_data {
        match collect_symbol_map(&mut pdb, false) {
            Ok(map) => Some(map),
            Err(error) => {
                return PdbResolution::from_state(PdbState::Invalid(error));
            }
        }
    } else {
        None
    };
    let code_symbols = if need_code {
        match collect_symbol_map(&mut pdb, true) {
            Ok(map) => Some(map),
            Err(error) => {
                return PdbResolution::from_state(PdbState::Invalid(error));
            }
        }
    } else {
        None
    };
    let type_info = match pdb.type_information() {
        Ok(type_info) => type_info,
        Err(error) => {
            return PdbResolution::from_state(PdbState::Invalid(format!(
                "PDB TPI reopen: {error}"
            )));
        }
    };
    let mut finder = type_info.finder();
    {
        let mut iter = type_info.iter();
        loop {
            match iter.next() {
                Ok(Some(_)) => finder.update(&iter),
                Ok(None) => break,
                Err(error) => {
                    return PdbResolution::from_state(PdbState::Invalid(format!(
                        "TPI finder build: {error}"
                    )));
                }
            }
        }
    }
    let mut outcomes: HashMap<u32, PdbOutcome> = HashMap::new();
    let mut struct_sizes: HashMap<u32, u32> = HashMap::new();
    for descriptor in &descriptors {
        if descriptor.kind != offset_slot_kind::STRUCT_SIZE {
            continue;
        }
        let type_name = decode_fixed_name(&descriptor.type_name);
        let outcome = match resolve_aggregate_root(&type_names, &finder, &type_name, 0) {
            Ok(Some(index)) => match aggregate_fields(&finder, index, 0) {
                Ok((size, _)) if size > 0 && size <= u32::MAX as u64 => {
                    PdbOutcome::Value(PdbSlotValue {
                        slot_id: descriptor.slot_id,
                        kind: descriptor.kind,
                        value: size as u32,
                        width: 0,
                        struct_size: 0,
                    })
                }
                Ok((size, _)) => PdbOutcome::InvalidValue {
                    detail: format!("invalid struct size for {type_name}: {size}"),
                },
                Err(detail) => PdbOutcome::InvalidValue { detail },
            },
            Ok(None) => PdbOutcome::MissingType {
                type_name: type_name.clone(),
            },
            Err(detail) => PdbOutcome::InvalidValue {
                detail: detail.to_string(),
            },
        };
        if let PdbOutcome::Value(value) = &outcome {
            struct_sizes.insert(descriptor.slot_id, value.value);
        }
        outcomes.insert(descriptor.slot_id, outcome);
    }
    for descriptor in &descriptors {
        if descriptor.kind == offset_slot_kind::STRUCT_SIZE {
            continue;
        }
        let outcome = match descriptor.kind {
            offset_slot_kind::FIELD_OFFSET => {
                let type_name = decode_fixed_name(&descriptor.type_name);
                let field_name = decode_fixed_name(&descriptor.symbol_name);
                let Some(struct_size) = struct_sizes.get(&descriptor.parent_slot_id).copied() else {
                    outcomes.insert(
                        descriptor.slot_id,
                        PdbOutcome::MissingType {
                            type_name: type_name.clone(),
                        },
                    );
                    continue;
                };
                match resolve_aggregate_root(&type_names, &finder, &type_name, 0) {
                    Ok(Some(root)) => {
                        match resolve_field_path(&finder, &type_names, root, &field_name) {
                            Ok((_, width)) if width != descriptor.expected_width as u64 => {
                                PdbOutcome::WidthMismatch {
                                    expected: descriptor.expected_width,
                                    actual: width,
                                }
                            }
                            Ok((offset, _)) if offset > u32::MAX as u64 => {
                                PdbOutcome::InvalidValue {
                                    detail: format!(
                                        "field offset too large for {type_name}.{field_name}"
                                    ),
                                }
                            }
                            Ok((offset, _)) => PdbOutcome::Value(PdbSlotValue {
                                slot_id: descriptor.slot_id,
                                kind: descriptor.kind,
                                value: offset as u32,
                                width: descriptor.expected_width,
                                struct_size,
                            }),
                            Err(error) => {
                                field_path_error_outcome(error, &type_name, &field_name)
                            }
                        }
                    }
                    Ok(None) => PdbOutcome::MissingType {
                        type_name: type_name.clone(),
                    },
                    Err(detail) => PdbOutcome::InvalidValue {
                        detail: detail.to_string(),
                    },
                }
            }
            offset_slot_kind::DATA_RVA | offset_slot_kind::CODE_RVA => {
                let symbol_name = decode_fixed_name(&descriptor.symbol_name);
                let symbols = if descriptor.kind == offset_slot_kind::CODE_RVA {
                    code_symbols.as_ref()
                } else {
                    data_symbols.as_ref()
                };
                match symbols {
                    Some(map) => match lookup_symbol(map, &symbol_name) {
                        Ok(Some(rva)) => PdbOutcome::Value(PdbSlotValue {
                            slot_id: descriptor.slot_id,
                            kind: descriptor.kind,
                            value: rva,
                            width: descriptor.expected_width,
                            struct_size: 0,
                        }),
                        Ok(None) => PdbOutcome::MissingSymbol {
                            symbol: symbol_name,
                        },
                        Err(detail) => PdbOutcome::InvalidValue { detail },
                    },
                    None => PdbOutcome::InvalidValue {
                        detail: "PDB symbol map unavailable".into(),
                    },
                }
            }
            _ => PdbOutcome::InvalidValue {
                detail: format!("unknown slot kind {}", descriptor.kind),
            },
        };
        outcomes.insert(descriptor.slot_id, outcome);
    }
    let slots = descriptors
        .iter()
        .map(|descriptor| {
            let outcome = outcomes
                .remove(&descriptor.slot_id)
                .unwrap_or(PdbOutcome::InvalidValue {
                    detail: "missing PDB slot outcome".into(),
                });
            (descriptor.slot_id, outcome)
        })
        .collect();
    PdbResolution {
        pdb_state: PdbState::Loaded,
        slots,
    }
}

fn decode_fixed_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub(crate) fn decode_pdb_name(fingerprint: &ModuleFingerprint) -> Result<String, String> {
    let len = fingerprint.pdb_name_len as usize;
    if len == 0 || len > 63 || len > fingerprint.pdb_name.len() {
        return Err("invalid fingerprint pdb_name_len".into());
    }
    let name = &fingerprint.pdb_name[..len];
    if fingerprint.pdb_name[len..].iter().any(|byte| *byte != 0) {
        return Err("fingerprint pdb_name padding non-zero".into());
    }
    let name = String::from_utf8(name.to_vec())
        .map_err(|_| "fingerprint pdb_name not ASCII".to_owned())?;
    if !valid_pdb_name(&name) {
        return Err("fingerprint pdb_name contains invalid characters".into());
    }
    Ok(name)
}


#[cfg(test)]
mod tests {
    use super::*;
    use opensysview_proto::{
        offset_module, offset_slot_kind, OffsetManifestHeader, OffsetSlotDescriptor,
        OFFSET_MANIFEST_FORMAT_VERSION, OFFSET_SCHEMA_VERSION, OFFSET_SLOT_DESCRIPTOR_SIZE,
    };
    use std::path::PathBuf;

    fn fixed_name<const N: usize>(value: &str) -> [u8; N] {
        let mut out = [0u8; N];
        out[..value.len()].copy_from_slice(value.as_bytes());
        out
    }

    fn descriptor(
        slot_id: u32,
        module_id: u32,
        kind: u32,
        width: u32,
        parent: u32,
        type_name: &str,
        symbol_name: &str,
    ) -> OffsetSlotDescriptor {
        OffsetSlotDescriptor {
            slot_id,
            module_id,
            kind,
            expected_width: width,
            parent_slot_id: parent,
            flags: 0,
            type_name: fixed_name(type_name),
            symbol_name: fixed_name(symbol_name),
        }
    }

    fn manifest_for(descriptors: Vec<OffsetSlotDescriptor>) -> OffsetManifest {
        OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest")
    }

    fn fingerprint_for_pdb(
        pdb_name: &str,
        guid: [u8; 16],
        age: u32,
    ) -> ModuleFingerprint {
        let mut fingerprint = ModuleFingerprint {
            pdb_age: age,
            pdb_name_len: pdb_name.len() as u16,
            pdb_guid: guid,
            ..Default::default()
        };
        fingerprint.pdb_name[..pdb_name.len()].copy_from_slice(pdb_name.as_bytes());
        fingerprint
    }

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn minimal_msf_pdb(guid: [u8; 16], age: u32) -> Vec<u8> {
        const PAGE: usize = 4096;
        let mut bytes = vec![0u8; PAGE * 4];
        let magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
        assert_eq!(magic.len(), 32);
        bytes[..32].copy_from_slice(magic);
        write_u32(&mut bytes, 32, PAGE as u32);
        write_u32(&mut bytes, 40, 4); // pages_used
        write_u32(&mut bytes, 44, 16); // stream table directory_size
        write_u32(&mut bytes, 52, 2); // stream table lives on page 2
        let stream_table = PAGE * 2;
        write_u32(&mut bytes, stream_table, 2); // stream 0 (unused) + stream 1 (PDB info)
        write_u32(&mut bytes, stream_table + 4, u32::MAX);
        write_u32(&mut bytes, stream_table + 8, 32); // PDB info stream size
        write_u32(&mut bytes, stream_table + 12, 3); // PDB info stream lives on page 3
        let info = PAGE * 3;
        write_u32(&mut bytes, info, 20_091_201); // PDB 7.0 / V110
        write_u32(&mut bytes, info + 4, 0); // signature
        write_u32(&mut bytes, info + 8, age);
        bytes[info + 12..info + 28].copy_from_slice(&guid);
        write_u32(&mut bytes, info + 28, 0); // named stream bytes
        bytes
    }

    #[test]
    fn pdb_fingerprint_rejects_age_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("minimal.pdb");
        let guid = [0x11u8; 16];
        let age = 7;
        let uuid = uuid::Uuid::from_fields(
            u32::from_le_bytes(guid[0..4].try_into().unwrap()),
            u16::from_le_bytes(guid[4..6].try_into().unwrap()),
            u16::from_le_bytes(guid[6..8].try_into().unwrap()),
            guid[8..16].try_into().unwrap(),
        );
        let bumped = fingerprint_for_pdb("minimal.pdb", guid, 1);
        validate_pdb_identity(&bumped, &uuid, 6, Some(1))
            .expect("bumped public PDB age with matching original age");
        assert!(
            validate_pdb_identity(&bumped, &uuid, 6, Some(2))
                .expect_err("original age mismatch must be rejected")
                .contains("age")
        );
        assert!(
            validate_pdb_identity(&bumped, &uuid, 0, Some(1))
                .expect_err("info age older than fingerprint must be rejected")
                .contains("age")
        );
        std::fs::write(&path, minimal_msf_pdb(guid, age)).expect("write pdb");
        let matching = fingerprint_for_pdb("minimal.pdb", guid, age);
        pdb_file_matches_fingerprint(&path, &matching).expect("matching identity");
        let wrong_age = fingerprint_for_pdb("minimal.pdb", guid, age + 1);
        let error = pdb_file_matches_fingerprint(&path, &wrong_age)
            .expect_err("age mismatch must be rejected");
        assert!(error.contains("age"), "unexpected error: {error}");
        let manifest = manifest_for(vec![descriptor(
            1,
            offset_module::NTOSKRNL,
            offset_slot_kind::STRUCT_SIZE,
            0,
            0,
            "_ETHREAD",
            "",
        )]);
        let resolution = resolve_manifest_from_pdb_file(
            &manifest,
            offset_module::NTOSKRNL,
            &wrong_age,
            &path,
        );
        assert!(
            matches!(&resolution.pdb_state, PdbState::Invalid(reason) if reason.contains("age")),
            "unexpected pdb state: {:?}",
            resolution.pdb_state
        );
        let mut wrong_guid = guid;
        wrong_guid[0] ^= 0xFF;
        let wrong_guid_fp = fingerprint_for_pdb("minimal.pdb", wrong_guid, age);
        assert!(
            pdb_file_matches_fingerprint(&path, &wrong_guid_fp)
                .expect_err("GUID mismatch must be rejected")
                .contains("GUID")
        );
    }

    fn layout(index: u32, size: u64, members: &[(&str, u64, Option<u64>)]) -> AggregateLayout {
        AggregateLayout {
            index: TypeIndex(index),
            size,
            members: members
                .iter()
                .map(|(name, offset, width)| AggregateMemberLayout {
                    name: (*name).to_owned(),
                    offset: *offset,
                    width: *width,
                })
                .collect(),
        }
    }

    #[test]
    fn duplicate_aggregate_type_candidates_are_ambiguous() {
        let first = layout(1, 0x100, &[("A", 0, Some(4))]);
        let second = layout(2, 0x100, &[("B", 0, Some(4))]);
        let error = select_unique_aggregate(&[first.clone(), second], "_DUP", 2)
            .expect_err("conflicting aggregate candidates must be rejected");
        assert!(matches!(
            error,
            AggregateRootError::Ambiguous {
                candidates: 2,
                ..
            }
        ));
        let identical = layout(3, 0x100, &[("A", 0, Some(4))]);
        assert!(matches!(
            select_unique_aggregate(&[first.clone(), identical], "_DUP", 2),
            Err(AggregateRootError::Ambiguous { .. })
        ));
        assert_eq!(select_unique_aggregate(&[], "_NONE", 0).unwrap(), None);
        assert_eq!(
            select_unique_aggregate(&[layout(9, 0x100, &[])], "_UNIQUE", 1).unwrap(),
            Some(TypeIndex(9))
        );
    }

    #[test]
    fn prefix_aggregate_candidate_selects_unique_superset() {
        let reduced = layout(
            0x12de,
            0x700,
            &[("MxCsr", 0, Some(4)), ("CurrentThread", 0x8, Some(8))],
        );
        let full = layout(
            0x1ae0,
            0xcf00,
            &[
                ("MxCsr", 0, Some(4)),
                ("CurrentThread", 0x8, Some(8)),
                ("TimerTable", 0x4100, Some(0x4218)),
            ],
        );
        assert_eq!(
            select_unique_aggregate(&[reduced, full], "_KPRCB", 2).unwrap(),
            Some(TypeIndex(0x1ae0))
        );
        let conflicting = layout(
            0x2000,
            0xcf00,
            &[("MxCsr", 0, Some(4)), ("CurrentThread", 0x8, Some(4))],
        );
        let reduced2 = layout(
            0x2001,
            0x700,
            &[("MxCsr", 0, Some(4)), ("CurrentThread", 0x8, Some(8))],
        );
        assert!(matches!(
            select_unique_aggregate(&[reduced2, conflicting], "_KPRCB", 2),
            Err(AggregateRootError::Ambiguous { .. })
        ));
    }

    #[test]
    fn field_path_errors_are_classified_structurally() {
        assert!(matches!(
            field_path_error_outcome(FieldPathError::Missing("A.B".into()), "_A", "B"),
            PdbOutcome::MissingField { .. }
        ));
        assert!(matches!(
            field_path_error_outcome(FieldPathError::UnknownSize("A.B".into()), "_A", "B"),
            PdbOutcome::MissingField { .. }
        ));
        assert!(matches!(
            field_path_error_outcome(
                FieldPathError::Other("unexpected not found unknown size detail".into()),
                "_A",
                "B"
            ),
            PdbOutcome::InvalidValue { .. }
        ));
    }

    #[test]
    fn decode_pdb_name_rejects_reserved_and_malformed_names() {
        assert_eq!(
            decode_pdb_name(&fingerprint_for_pdb("ntkrnlmp.pdb", [0; 16], 1)).unwrap(),
            "ntkrnlmp.pdb"
        );
        for name in ["CON.pdb", "LPT1.pdb", "a/b.pdb", "..", "", "bad:name.pdb"] {
            let fingerprint = fingerprint_for_pdb(name, [0; 16], 1);
            assert!(
                decode_pdb_name(&fingerprint).is_err(),
                "expected invalid PDB name: {name:?}"
            );
        }
    }

    #[test]
    #[ignore = "requires OSV_TEST_FLTMGR_PDB pointing to a matching fltMgr.pdb"]
    fn resolve_fltmgr_slots_from_real_pdb() {
        let Some(path) = std::env::var_os("OSV_TEST_FLTMGR_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let pdb_name = b"fltMgr.pdb";
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: pdb_name.len() as u16,
            ..Default::default()
        };
        fingerprint.pdb_name[..pdb_name.len()].copy_from_slice(pdb_name);
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let descriptors = vec![
            descriptor(6, offset_module::FLTMGR, offset_slot_kind::STRUCT_SIZE, 0, 0, "_FLT_FILTER", ""),
            descriptor(7, offset_module::FLTMGR, offset_slot_kind::FIELD_OFFSET, 8, 6, "_FLT_FILTER", "Operations"),
            descriptor(8, offset_module::FLTMGR, offset_slot_kind::STRUCT_SIZE, 0, 0, "_FLT_OPERATION_REGISTRATION", ""),
            descriptor(9, offset_module::FLTMGR, offset_slot_kind::FIELD_OFFSET, 1, 8, "_FLT_OPERATION_REGISTRATION", "MajorFunction"),
            descriptor(10, offset_module::FLTMGR, offset_slot_kind::FIELD_OFFSET, 8, 8, "_FLT_OPERATION_REGISTRATION", "PreOperation"),
            descriptor(11, offset_module::FLTMGR, offset_slot_kind::FIELD_OFFSET, 8, 8, "_FLT_OPERATION_REGISTRATION", "PostOperation"),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution = resolve_manifest_from_pdb_file(
            &manifest,
            offset_module::FLTMGR,
            &fingerprint,
            &path,
        );
        assert!(
            matches!(resolution.pdb_state, PdbState::Loaded),
            "pdb state: {:?}",
            resolution.pdb_state
        );
        let values = resolution.resolved_values();
        eprintln!("fltmgr resolved: {values:#?}");
        assert_eq!(values.len(), 6);
        let operations = values.iter().find(|value| value.slot_id == 7).unwrap();
        assert_eq!(operations.value, 0x1b0);
        let entry_size = values.iter().find(|value| value.slot_id == 8).unwrap();
        assert_eq!(entry_size.value, 32);
    }

    #[test]
    #[ignore = "requires OSV_TEST_KERNEL_PDB pointing to a matching ntkrnlmp.pdb"]
    fn resolve_etheread_slots_from_real_pdb() {
        let Some(path) = std::env::var_os("OSV_TEST_KERNEL_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: 12,
            ..Default::default()
        };
        fingerprint.pdb_name[..12].copy_from_slice(b"ntkrnlmp.pdb");
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let descriptors = vec![
            descriptor(1, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_ETHREAD", ""),
            descriptor(2, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 1, "_ETHREAD", "StartAddress"),
            descriptor(3, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 1, 1, "_ETHREAD", "Tcb.State"),
            descriptor(4, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 1, 1, "_ETHREAD", "Tcb.WaitReason"),
            descriptor(5, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 1, "_ETHREAD", "CrossThreadFlags"),
            descriptor(12, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 1, "_ETHREAD", "Tcb.ContextSwitches"),
            descriptor(13, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 1, "_ETHREAD", "Tcb.KernelTime"),
            descriptor(14, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 1, "_ETHREAD", "Tcb.UserTime"),
            descriptor(15, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 0x20, 0, "", "KeServiceDescriptorTable"),
            descriptor(16, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 0x40, 0, "", "KeServiceDescriptorTableShadow"),
            descriptor(17, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_EPROCESS", ""),
            descriptor(18, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 17, "_EPROCESS", "VadRoot"),
            descriptor(19, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_RTL_AVL_TREE", ""),
            descriptor(20, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 19, "_RTL_AVL_TREE", "Root"),
            descriptor(21, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_RTL_BALANCED_NODE", ""),
            descriptor(22, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 21, "_RTL_BALANCED_NODE", "Left"),
            descriptor(23, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 21, "_RTL_BALANCED_NODE", "Right"),
            descriptor(24, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_MMVAD_SHORT", ""),
            descriptor(25, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 24, 24, "_MMVAD_SHORT", "VadNode"),
            descriptor(26, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 24, "_MMVAD_SHORT", "StartingVpn"),
            descriptor(27, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 24, "_MMVAD_SHORT", "EndingVpn"),
            descriptor(28, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 1, 24, "_MMVAD_SHORT", "StartingVpnHigh"),
            descriptor(29, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 1, 24, "_MMVAD_SHORT", "EndingVpnHigh"),
            descriptor(30, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 24, "_MMVAD_SHORT", "u.VadFlags.EntireField"),
            descriptor(31, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_LIST_ENTRY", ""),
            descriptor(32, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 31, "_LIST_ENTRY", "Flink"),
            descriptor(33, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 16, 1, "_ETHREAD", "IrpList"),
            descriptor(34, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 1, "_ETHREAD", "TopLevelIrp"),
            descriptor(35, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 1, "_ETHREAD", "ClientSecurity.ImpersonationData"),
            descriptor(36, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KTIMER_TABLE", ""),
            descriptor(37, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 0x4000, 36, "_KTIMER_TABLE", "TimerEntries"),
            descriptor(38, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KTIMER_TABLE_ENTRY", ""),
            descriptor(39, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 16, 38, "_KTIMER_TABLE_ENTRY", "Entry"),
            descriptor(40, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KTIMER", ""),
            descriptor(41, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 16, 40, "_KTIMER", "TimerListEntry"),
            descriptor(42, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 40, "_KTIMER", "Dpc"),
            descriptor(43, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 4, 40, "_KTIMER", "Period"),
            descriptor(44, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 2, 40, "_KTIMER", "TimerType"),
            descriptor(45, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KDPC", ""),
            descriptor(46, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 45, "_KDPC", "DeferredRoutine"),
            descriptor(47, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KPRCB", ""),
            descriptor(48, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 0x4218, 47, "_KPRCB", "TimerTable"),
            descriptor(49, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 8, 0, "", "KiProcessorBlock"),
            descriptor(50, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 8, 0, "", "KiWaitNever"),
            descriptor(51, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 8, 0, "", "KiWaitAlways"),
            descriptor(52, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 31, "_LIST_ENTRY", "Blink"),
            descriptor(53, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_IO_TIMER", ""),
            descriptor(54, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 16, 53, "_IO_TIMER", "TimerList"),
            descriptor(55, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 53, "_IO_TIMER", "TimerRoutine"),
            descriptor(56, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 53, "_IO_TIMER", "DeviceObject"),
            descriptor(57, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 2, 53, "_IO_TIMER", "TimerFlag"),
            descriptor(58, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 8, 0, "", "IopTimerQueueHead"),
            descriptor(59, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 0x60, 47, "_KPRCB", "DpcData"),
            descriptor(60, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KDPC_DATA", ""),
            descriptor(61, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 16, 60, "_KDPC_DATA", "DpcList"),
            descriptor(62, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KDPC_LIST", ""),
            descriptor(63, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 62, "_KDPC_LIST", "ListHead.Next"),
            descriptor(64, offset_module::NTOSKRNL, offset_slot_kind::STRUCT_SIZE, 0, 0, "_SINGLE_LIST_ENTRY", ""),
            descriptor(65, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 64, "_SINGLE_LIST_ENTRY", "Next"),
            descriptor(66, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 45, "_KDPC", "DpcListEntry"),
            descriptor(67, offset_module::NTOSKRNL, offset_slot_kind::CODE_RVA, 16, 0, "", "ExpWorkerThread"),
            descriptor(81, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 8, 0, "", "KeBugCheckCallbackListHead"),
            descriptor(82, offset_module::NTOSKRNL, offset_slot_kind::DATA_RVA, 8, 0, "", "KeBugCheckReasonCallbackListHead"),
            descriptor(121, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 17, "_EPROCESS", "Pcb.DirectoryTableBase"),
            descriptor(122, offset_module::NTOSKRNL, offset_slot_kind::FIELD_OFFSET, 8, 17, "_EPROCESS", "Pcb.UserDirectoryTableBase"),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution = resolve_manifest_from_pdb_file(
            &manifest,
            offset_module::NTOSKRNL,
            &fingerprint,
            &path,
        );
        assert!(
            matches!(resolution.pdb_state, PdbState::Loaded),
            "pdb state: {:?}",
            resolution.pdb_state
        );
        let values = resolution.resolved_values();
        eprintln!("resolved: {values:#?}");
        // Current public ntkrnlmp.pdb builds contain multiple `_KPRCB`
        // aggregate candidates (or omit the type), so the optional timer/DPC
        // slots (47, 48, 59) may stay unresolved by the ambiguity rule. Valid
        // PDBs must still resolve every required slot and must never fabricate
        // a value for the optional `_KPRCB` slots in that case.
        let kprcb_resolved = values.iter().any(|value| value.slot_id == 47);
        if kprcb_resolved {
            assert_eq!(values.len(), 65);
        } else {
            assert_eq!(values.len(), 62);
            for slot_id in [47u32, 48, 59] {
                assert!(
                    matches!(
                        resolution.outcome(slot_id),
                        Some(
                            PdbOutcome::MissingType { .. }
                                | PdbOutcome::InvalidValue { .. }
                                | PdbOutcome::MissingField { .. }
                        )
                    ),
                    "optional KPRCB slot {slot_id} should be unresolved without a value, got {:?}",
                    resolution.outcome(slot_id)
                );
            }
        }
        let size = values.iter().find(|v| v.slot_id == 1).unwrap().value;
        assert!(size >= 0x400 && size <= 0x2000);
        let flags = values.iter().find(|v| v.slot_id == 5).unwrap();
        assert_eq!(flags.width, 4);
        for slot_id in [12, 13, 14] {
            let slot = values.iter().find(|v| v.slot_id == slot_id).unwrap();
            assert_eq!(slot.width, 4);
            assert_eq!(slot.struct_size, size);
        }
        for slot_id in [15, 16] {
            let slot = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .expect("service descriptor symbol");
            assert!(slot.value > 0);
            assert_eq!(slot.kind, offset_slot_kind::DATA_RVA);
        }
        for slot_id in 17..=30 {
            let slot = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing VAD slot {slot_id}"));
            if matches!(slot_id, 17 | 19 | 21 | 24) {
                assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                assert!(slot.value > 0);
            } else {
                assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
            }
        }
        for slot_id in 31..=35 {
            let slot = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing ETHREAD extension slot {slot_id}"));
            if slot_id == 31 {
                assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                assert_eq!(slot.value, 16);
            } else {
                assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                assert!(slot.struct_size >= 16);
            }
        }
        let irp_list = values.iter().find(|value| value.slot_id == 33).unwrap();
        assert_eq!(irp_list.width, 16);
        let impersonation = values.iter().find(|value| value.slot_id == 35).unwrap();
        assert_eq!(impersonation.width, 8);
        for slot_id in (36..=51).filter(|slot_id| !matches!(slot_id, 47 | 48)) {
            let slot = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing timer slot {slot_id}"));
            match slot_id {
                36 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 0x4218);
                }
                37 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x200);
                    assert_eq!(slot.width, 0x4000);
                }
                38 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 0x20);
                }
                39 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 8);
                    assert_eq!(slot.width, 16);
                }
                40 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 0x40);
                }
                41 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x20);
                    assert_eq!(slot.width, 16);
                }
                42 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x30);
                    assert_eq!(slot.width, 8);
                }
                43 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x3c);
                    assert_eq!(slot.width, 4);
                }
                44 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x3a);
                    assert_eq!(slot.width, 2);
                }
                45 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 0x40);
                }
                46 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x18);
                    assert_eq!(slot.width, 8);
                }
                49..=51 => {
                    assert_eq!(slot.kind, offset_slot_kind::DATA_RVA);
                    assert!(slot.value > 0);
                }
                _ => unreachable!("unexpected timer slot {slot_id}"),
            }
        }
        if kprcb_resolved {
            let kprcb = values.iter().find(|value| value.slot_id == 47).unwrap();
            assert_eq!(kprcb.kind, offset_slot_kind::STRUCT_SIZE);
            assert!(kprcb.value > 0x4000);
            let timer_table = values.iter().find(|value| value.slot_id == 48).unwrap();
            assert_eq!(timer_table.kind, offset_slot_kind::FIELD_OFFSET);
            assert_eq!(timer_table.value, 0x4100);
        }
        for slot_id in 52..=58 {
            let slot = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing IO timer slot {slot_id}"));
            match slot_id {
                52 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 8);
                    assert_eq!(slot.width, 8);
                }
                53 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 0x30);
                }
                54 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 8);
                    assert_eq!(slot.width, 16);
                }
                55 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x18);
                    assert_eq!(slot.width, 8);
                }
                56 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0x28);
                    assert_eq!(slot.width, 8);
                }
                57 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 2);
                    assert_eq!(slot.width, 2);
                }
                58 => {
                    assert_eq!(slot.kind, offset_slot_kind::DATA_RVA);
                    assert!(slot.value > 0);
                }
                _ => unreachable!(),
            }
        }
        for slot_id in (59..=66).filter(|slot_id| *slot_id != 59) {
            let slot = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing DPC slot {slot_id}"));
            match slot_id {
                60 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 0x30);
                }
                61 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0);
                    assert_eq!(slot.width, 16);
                }
                62 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 0x10);
                }
                63 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0);
                    assert_eq!(slot.width, 8);
                }
                64 => {
                    assert_eq!(slot.kind, offset_slot_kind::STRUCT_SIZE);
                    assert_eq!(slot.value, 8);
                }
                65 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 0);
                    assert_eq!(slot.width, 8);
                }
                66 => {
                    assert_eq!(slot.kind, offset_slot_kind::FIELD_OFFSET);
                    assert_eq!(slot.value, 8);
                    assert_eq!(slot.width, 8);
                }
                _ => unreachable!(),
            }
        }
        if kprcb_resolved {
            let dpc_data = values.iter().find(|value| value.slot_id == 59).unwrap();
            assert_eq!(dpc_data.kind, offset_slot_kind::FIELD_OFFSET);
            assert_eq!(dpc_data.value, 0x3840);
            assert_eq!(dpc_data.width, 0x60);
        }
        let worker = values
            .iter()
            .find(|value| value.slot_id == 67)
            .expect("ExpWorkerThread code symbol");
        assert_eq!(worker.kind, offset_slot_kind::CODE_RVA);
        assert_eq!(worker.width, 16);
        assert!(worker.value > 0);
        for slot_id in [81, 82] {
            let slot = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing bugcheck list head slot {slot_id}"));
            assert_eq!(slot.kind, offset_slot_kind::DATA_RVA);
            assert!(slot.value > 0);
        }
        let process_size = values
            .iter()
            .find(|value| value.slot_id == 17)
            .expect("EPROCESS size")
            .value;
        let dtb = values
            .iter()
            .find(|value| value.slot_id == 121)
            .expect("DirectoryTableBase slot");
        assert_eq!(dtb.kind, offset_slot_kind::FIELD_OFFSET);
        assert_eq!(dtb.value, 0x28);
        assert_eq!(dtb.width, 8);
        assert_eq!(dtb.struct_size, process_size);
        let udtb = values
            .iter()
            .find(|value| value.slot_id == 122)
            .expect("UserDirectoryTableBase slot");
        assert_eq!(udtb.kind, offset_slot_kind::FIELD_OFFSET);
        assert_eq!(udtb.value, 0x158);
        assert_eq!(udtb.width, 8);
        assert_eq!(udtb.struct_size, process_size);
    }

    #[test]
    #[ignore = "requires OSV_TEST_NDIS_PDB pointing to a matching ndis.pdb"]
    fn resolve_ndis_bugcheck_records_from_real_pdb() {
        let Some(path) = std::env::var_os("OSV_TEST_NDIS_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: 8,
            ..Default::default()
        };
        fingerprint.pdb_name[..8].copy_from_slice(b"ndis.pdb");
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let descriptors = vec![
            descriptor(68, offset_module::NDIS, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KBUGCHECK_CALLBACK_RECORD", ""),
            descriptor(69, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 16, 68, "_KBUGCHECK_CALLBACK_RECORD", "Entry"),
            descriptor(70, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 8, 68, "_KBUGCHECK_CALLBACK_RECORD", "CallbackRoutine"),
            descriptor(71, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 8, 68, "_KBUGCHECK_CALLBACK_RECORD", "Component"),
            descriptor(72, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 1, 68, "_KBUGCHECK_CALLBACK_RECORD", "State"),
            descriptor(73, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 8, 68, "_KBUGCHECK_CALLBACK_RECORD", "Buffer"),
            descriptor(74, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 4, 68, "_KBUGCHECK_CALLBACK_RECORD", "Length"),
            descriptor(75, offset_module::NDIS, offset_slot_kind::STRUCT_SIZE, 0, 0, "_KBUGCHECK_REASON_CALLBACK_RECORD", ""),
            descriptor(76, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 16, 75, "_KBUGCHECK_REASON_CALLBACK_RECORD", "Entry"),
            descriptor(77, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 8, 75, "_KBUGCHECK_REASON_CALLBACK_RECORD", "CallbackRoutine"),
            descriptor(78, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 8, 75, "_KBUGCHECK_REASON_CALLBACK_RECORD", "Component"),
            descriptor(79, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 4, 75, "_KBUGCHECK_REASON_CALLBACK_RECORD", "Reason"),
            descriptor(80, offset_module::NDIS, offset_slot_kind::FIELD_OFFSET, 1, 75, "_KBUGCHECK_REASON_CALLBACK_RECORD", "State"),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution = resolve_manifest_from_pdb_file(
            &manifest,
            offset_module::NDIS,
            &fingerprint,
            &path,
        );
        assert!(
            matches!(resolution.pdb_state, PdbState::Loaded),
            "pdb state: {:?}",
            resolution.pdb_state
        );
        let values = resolution.resolved_values();
        eprintln!("ndis resolved: {values:#?}");
        assert_eq!(values.len(), 13);
        let callback_entry = values.iter().find(|value| value.slot_id == 69).unwrap();
        assert_eq!(callback_entry.value, 0);
        let callback_routine = values.iter().find(|value| value.slot_id == 70).unwrap();
        assert_eq!(callback_routine.value, 0x10);
        let reason = values.iter().find(|value| value.slot_id == 79).unwrap();
        assert_eq!(reason.value, 0x28);
        assert_eq!(reason.width, 4);
    }

    #[test]
    #[ignore = "requires OSV_TEST_NDIS_PDB pointing to a matching ndis.pdb"]
    fn resolve_ndis_block_slots_from_real_pdb() {
        let Some(path) = std::env::var_os("OSV_TEST_NDIS_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: 8,
            ..Default::default()
        };
        fingerprint.pdb_name[..8].copy_from_slice(b"ndis.pdb");
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let module_id = offset_module::NDIS;
        let descriptors = vec![
            descriptor(83, module_id, offset_slot_kind::STRUCT_SIZE, 0, 0, "_UNICODE_STRING", ""),
            descriptor(84, module_id, offset_slot_kind::FIELD_OFFSET, 2, 83, "_UNICODE_STRING", "Length"),
            descriptor(85, module_id, offset_slot_kind::FIELD_OFFSET, 8, 83, "_UNICODE_STRING", "Buffer"),
            descriptor(86, module_id, offset_slot_kind::STRUCT_SIZE, 0, 0, "_NDIS_FILTER_BLOCK", ""),
            descriptor(87, module_id, offset_slot_kind::FIELD_OFFSET, 8, 86, "_NDIS_FILTER_BLOCK", "NextGlobalFilter"),
            descriptor(88, module_id, offset_slot_kind::FIELD_OFFSET, 8, 86, "_NDIS_FILTER_BLOCK", "Miniport"),
            descriptor(89, module_id, offset_slot_kind::FIELD_OFFSET, 8, 86, "_NDIS_FILTER_BLOCK", "FilterDriver"),
            descriptor(90, module_id, offset_slot_kind::FIELD_OFFSET, 8, 86, "_NDIS_FILTER_BLOCK", "FilterFriendlyName"),
            descriptor(91, module_id, offset_slot_kind::FIELD_OFFSET, 1, 86, "_NDIS_FILTER_BLOCK", "State"),
            descriptor(92, module_id, offset_slot_kind::FIELD_OFFSET, 4, 86, "_NDIS_FILTER_BLOCK", "IfIndex"),
            descriptor(93, module_id, offset_slot_kind::STRUCT_SIZE, 0, 0, "_NDIS_FILTER_DRIVER_BLOCK", ""),
            descriptor(94, module_id, offset_slot_kind::FIELD_OFFSET, 16, 93, "_NDIS_FILTER_DRIVER_BLOCK", "ImageName"),
            descriptor(95, module_id, offset_slot_kind::STRUCT_SIZE, 0, 0, "_NDIS_MINIPORT_BLOCK", ""),
            descriptor(96, module_id, offset_slot_kind::FIELD_OFFSET, 8, 95, "_NDIS_MINIPORT_BLOCK", "NextGlobalMiniport"),
            descriptor(97, module_id, offset_slot_kind::FIELD_OFFSET, 16, 95, "_NDIS_MINIPORT_BLOCK", "MiniportName"),
            descriptor(98, module_id, offset_slot_kind::FIELD_OFFSET, 8, 95, "_NDIS_MINIPORT_BLOCK", "pAdapterInstanceName"),
            descriptor(99, module_id, offset_slot_kind::FIELD_OFFSET, 8, 95, "_NDIS_MINIPORT_BLOCK", "DriverHandle"),
            descriptor(100, module_id, offset_slot_kind::FIELD_OFFSET, 4, 95, "_NDIS_MINIPORT_BLOCK", "State"),
            descriptor(101, module_id, offset_slot_kind::FIELD_OFFSET, 4, 95, "_NDIS_MINIPORT_BLOCK", "IfIndex"),
            descriptor(102, module_id, offset_slot_kind::STRUCT_SIZE, 0, 0, "_NDIS_M_DRIVER_BLOCK", ""),
            descriptor(103, module_id, offset_slot_kind::FIELD_OFFSET, 16, 102, "_NDIS_M_DRIVER_BLOCK", "ImageName"),
            descriptor(104, module_id, offset_slot_kind::FIELD_OFFSET, 16, 102, "_NDIS_M_DRIVER_BLOCK", "ServiceName"),
            descriptor(105, module_id, offset_slot_kind::STRUCT_SIZE, 0, 0, "_NDIS_PROTOCOL_BLOCK", ""),
            descriptor(106, module_id, offset_slot_kind::FIELD_OFFSET, 8, 105, "_NDIS_PROTOCOL_BLOCK", "NextProtocol"),
            descriptor(107, module_id, offset_slot_kind::FIELD_OFFSET, 16, 105, "_NDIS_PROTOCOL_BLOCK", "Name"),
            descriptor(108, module_id, offset_slot_kind::FIELD_OFFSET, 16, 105, "_NDIS_PROTOCOL_BLOCK", "ImageName"),
            descriptor(109, module_id, offset_slot_kind::FIELD_OFFSET, 8, 105, "_NDIS_PROTOCOL_BLOCK", "AssociatedMiniDriver"),
            descriptor(110, module_id, offset_slot_kind::DATA_RVA, 8, 0, "", "?ndisGlobalFilterList@@3PEAU_NDIS_FILTER_BLOCK@@EA"),
            descriptor(111, module_id, offset_slot_kind::DATA_RVA, 8, 0, "", "?ndisMiniportList@@3PEAU_NDIS_MINIPORT_BLOCK@@EA"),
            descriptor(112, module_id, offset_slot_kind::DATA_RVA, 8, 0, "", "?ndisProtocolList@@3PEAU_NDIS_PROTOCOL_BLOCK@@EA"),
            descriptor(113, module_id, offset_slot_kind::FIELD_OFFSET, 8, 86, "_NDIS_FILTER_BLOCK", "FilterModuleContext"),
            descriptor(114, module_id, offset_slot_kind::FIELD_OFFSET, 8, 86, "_NDIS_FILTER_BLOCK", "FilterSendNetBufferListsHandler"),
            descriptor(115, module_id, offset_slot_kind::FIELD_OFFSET, 8, 86, "_NDIS_FILTER_BLOCK", "FilterIndicateReceiveNetBufferListsHandler"),
            descriptor(116, module_id, offset_slot_kind::FIELD_OFFSET, 8, 93, "_NDIS_FILTER_DRIVER_BLOCK", "DriverObject"),
            descriptor(117, module_id, offset_slot_kind::FIELD_OFFSET, 8, 95, "_NDIS_MINIPORT_BLOCK", "MiniportAdapterContext"),
            descriptor(118, module_id, offset_slot_kind::FIELD_OFFSET, 8, 102, "_NDIS_M_DRIVER_BLOCK", "DriverObject"),
            descriptor(119, module_id, offset_slot_kind::FIELD_OFFSET, 8, 105, "_NDIS_PROTOCOL_BLOCK", "ProtocolDriverContext"),
            descriptor(120, module_id, offset_slot_kind::FIELD_OFFSET, 4, 105, "_NDIS_PROTOCOL_BLOCK", "Flags"),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution = resolve_manifest_from_pdb_file(
            &manifest,
            module_id,
            &fingerprint,
            &path,
        );
        assert!(
            matches!(resolution.pdb_state, PdbState::Loaded),
            "pdb state: {:?}",
            resolution.pdb_state
        );
        let values = resolution.resolved_values();
        assert_eq!(values.len(), 38);
        let by_id = |slot_id: u32| {
            values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing NDIS slot {slot_id}"))
        };
        let expect_field = |slot_id: u32, offset: u32, width: u32, struct_size: u32| {
            let value = by_id(slot_id);
            assert_eq!(value.kind, offset_slot_kind::FIELD_OFFSET);
            assert_eq!(value.value, offset);
            assert_eq!(value.width, width);
            assert_eq!(value.struct_size, struct_size);
        };
        assert_eq!(by_id(83).value, 0x10);
        expect_field(84, 0, 2, 0x10);
        expect_field(85, 8, 8, 0x10);
        assert_eq!(by_id(86).value, 0x590);
        expect_field(87, 0x68, 8, 0x590);
        expect_field(88, 0x20, 8, 0x590);
        expect_field(89, 0x10, 8, 0x590);
        expect_field(90, 0x30, 8, 0x590);
        expect_field(91, 0x40, 1, 0x590);
        expect_field(92, 0x2a8, 4, 0x590);
        assert_eq!(by_id(93).value, 0x170);
        expect_field(94, 0x158, 16, 0x170);
        assert_eq!(by_id(95).value, 0x17f0);
        expect_field(96, 0xf08, 8, 0x17f0);
        expect_field(97, 0xee0, 16, 0x17f0);
        expect_field(98, 0xf10, 8, 0x17f0);
        expect_field(99, 0xeb0, 8, 0x17f0);
        expect_field(100, 0x8c8, 4, 0x17f0);
        expect_field(101, 0xfd8, 4, 0x17f0);
        assert_eq!(by_id(102).value, 0x4a8);
        expect_field(103, 0x368, 16, 0x4a8);
        expect_field(104, 0x1e8, 16, 0x4a8);
        assert_eq!(by_id(105).value, 0x380);
        expect_field(106, 0x10, 8, 0x380);
        expect_field(107, 0x48, 16, 0x380);
        expect_field(108, 0x328, 16, 0x380);
        expect_field(109, 0x1c0, 8, 0x380);
        for slot_id in [110, 111, 112] {
            let value = by_id(slot_id);
            assert_eq!(value.kind, offset_slot_kind::DATA_RVA);
            assert_eq!(value.width, 8);
            assert!(value.value > 0);
        }
        expect_field(113, 0x18, 8, 0x590);
        expect_field(114, 0x270, 8, 0x590);
        expect_field(115, 0x278, 8, 0x590);
        expect_field(116, 0x10, 8, 0x170);
        expect_field(117, 0x18, 8, 0x17f0);
        expect_field(118, 0x28, 8, 0x4a8);
        expect_field(119, 0x8, 8, 0x380);
        expect_field(120, 0x40, 4, 0x380);
    }

    #[test]
    #[ignore = "requires OSV_TEST_KERNEL_PDB pointing to a matching ntkrnlmp.pdb"]
    fn resolve_unloaded_and_registry_symbols_from_real_pdb() {
        let Some(path) = std::env::var_os("OSV_TEST_KERNEL_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: 12,
            ..Default::default()
        };
        fingerprint.pdb_name[..12].copy_from_slice(b"ntkrnlmp.pdb");
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let descriptors = vec![
            descriptor(
                128,
                offset_module::NTOSKRNL,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "MmUnloadedDrivers",
            ),
            descriptor(
                129,
                offset_module::NTOSKRNL,
                offset_slot_kind::DATA_RVA,
                4,
                0,
                "",
                "MmLastUnloadedDriver",
            ),
            descriptor(
                130,
                offset_module::NTOSKRNL,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_MM_UNLOADED_DRIVER_ENTRY",
                "",
            ),
            descriptor(
                136,
                offset_module::NTOSKRNL,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "PiDDBCacheTable",
            ),
            descriptor(
                137,
                offset_module::NTOSKRNL,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "PiDDBCacheList",
            ),
            descriptor(
                138,
                offset_module::NTOSKRNL,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_PI_DDB_CACHE_ENTRY",
                "",
            ),
            descriptor(
                143,
                offset_module::NTOSKRNL,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "PiDDBLock",
            ),
            descriptor(
                144,
                offset_module::NTOSKRNL,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "CallbackListHead",
            ),
            descriptor(
                145,
                offset_module::NTOSKRNL,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_CM_CALLBACK_CONTEXT",
                "",
            ),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution =
            resolve_manifest_from_pdb_file(&manifest, offset_module::NTOSKRNL, &fingerprint, &path);
        assert!(matches!(resolution.pdb_state, PdbState::Loaded));
        let values = resolution.resolved_values();
        let expected = [
            (128u32, 0x00EF_5690u32),
            (129, 0x00EF_5688),
            (136, 0x00FD_B490),
            (137, 0x00FD_B088),
            (143, 0x00F8_C5E0),
            (144, 0x00EF_7E20),
        ];
        assert_eq!(values.len(), expected.len());
        for (slot_id, rva) in expected {
            let value = values
                .iter()
                .find(|value| value.slot_id == slot_id)
                .unwrap_or_else(|| panic!("missing slot {slot_id}"));
            assert_eq!(value.kind, offset_slot_kind::DATA_RVA);
            assert_eq!(value.value, rva);
        }
        for slot_id in [130u32, 138, 145] {
            assert!(matches!(
                resolution.outcome(slot_id),
                Some(PdbOutcome::MissingType { .. })
            ));
        }
    }

    #[test]
    #[ignore = "requires OSV_TEST_NETIO_PDB pointing to a matching netio.pdb"]
    fn resolve_wfp_global_from_real_netio_pdb() {
        let Some(path) = std::env::var_os("OSV_TEST_NETIO_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: 9,
            ..Default::default()
        };
        fingerprint.pdb_name[..9].copy_from_slice(b"netio.pdb");
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let descriptors = vec![
            descriptor(
                153,
                offset_module::NETIO,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "gWfpGlobal",
            ),
            descriptor(
                154,
                offset_module::NETIO,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_WFP_GLOBAL",
                "",
            ),
            descriptor(
                157,
                offset_module::NETIO,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_WFP_CALLOUT_ENTRY",
                "",
            ),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution =
            resolve_manifest_from_pdb_file(&manifest, offset_module::NETIO, &fingerprint, &path);
        assert!(matches!(resolution.pdb_state, PdbState::Loaded));
        let values = resolution.resolved_values();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].slot_id, 153);
        assert_eq!(values[0].kind, offset_slot_kind::DATA_RVA);
        assert_eq!(values[0].value, 0x0009_3B10);
        for slot_id in [154u32, 157] {
            assert!(matches!(
                resolution.outcome(slot_id),
                Some(PdbOutcome::MissingType { .. })
            ));
        }
    }

    #[test]
    #[ignore = "requires OSV_TEST_WIN32KFULL_PDB pointing to a matching win32kfull.pdb"]
    fn resolve_hotkey_session_state_import_from_real_win32kfull_pdb() {
        let Some(path) = std::env::var_os("OSV_TEST_WIN32KFULL_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: 14,
            ..Default::default()
        };
        fingerprint.pdb_name[..14].copy_from_slice(b"win32kfull.pdb");
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let descriptors = vec![
            descriptor(
                166,
                offset_module::WIN32KFULL,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "__imp_W32GetUserSessionState",
            ),
            descriptor(
                167,
                offset_module::WIN32KFULL,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_W32K_USER_SESSION_STATE",
                "",
            ),
            descriptor(
                168,
                offset_module::WIN32KFULL,
                offset_slot_kind::FIELD_OFFSET,
                8,
                167,
                "_W32K_USER_SESSION_STATE",
                "HotKeyBuckets",
            ),
            descriptor(
                169,
                offset_module::WIN32KFULL,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "tagHOTKEY",
                "",
            ),
            descriptor(
                170,
                offset_module::WIN32KFULL,
                offset_slot_kind::FIELD_OFFSET,
                8,
                169,
                "tagHOTKEY",
                "OwnerThread",
            ),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution = resolve_manifest_from_pdb_file(
            &manifest,
            offset_module::WIN32KFULL,
            &fingerprint,
            &path,
        );
        assert!(matches!(resolution.pdb_state, PdbState::Loaded));
        let values = resolution.resolved_values();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].slot_id, 166);
        assert_eq!(values[0].kind, offset_slot_kind::DATA_RVA);
        assert_eq!(values[0].value, 0x003E_1070);
        for slot_id in [167u32, 169] {
            assert!(matches!(
                resolution.outcome(slot_id),
                Some(PdbOutcome::MissingType { .. })
            ));
        }
    }

    #[test]
    #[ignore = "requires OSV_TEST_KERNEL_PDB pointing to a matching ntkrnlmp.pdb"]
    fn missing_types_and_symbols_are_per_slot_outcomes() {
        let Some(path) = std::env::var_os("OSV_TEST_KERNEL_PDB") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut probe = pdb::PDB::open(File::open(&path).expect("open")).expect("pdb");
        let info = probe.pdb_information().expect("pdb info");
        let (d1, d2, d3, tail) = info.guid.as_fields();
        let mut fingerprint = ModuleFingerprint {
            pdb_age: probe
                .debug_information()
                .ok()
                .and_then(|dbi| dbi.age())
                .unwrap_or(info.age),
            pdb_name_len: 12,
            ..Default::default()
        };
        fingerprint.pdb_name[..12].copy_from_slice(b"ntkrnlmp.pdb");
        fingerprint.pdb_guid[0..4].copy_from_slice(&d1.to_le_bytes());
        fingerprint.pdb_guid[4..6].copy_from_slice(&d2.to_le_bytes());
        fingerprint.pdb_guid[6..8].copy_from_slice(&d3.to_le_bytes());
        fingerprint.pdb_guid[8..16].copy_from_slice(tail);
        let descriptors = vec![
            descriptor(
                1,
                offset_module::NTOSKRNL,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_ETHREAD",
                "",
            ),
            descriptor(
                2,
                offset_module::NTOSKRNL,
                offset_slot_kind::FIELD_OFFSET,
                8,
                1,
                "_ETHREAD",
                "StartAddress",
            ),
            descriptor(
                3,
                offset_module::NTOSKRNL,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                "_OSV_MISSING_TYPE",
                "",
            ),
            descriptor(
                4,
                offset_module::NTOSKRNL,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                "",
                "OsVMissingSymbol",
            ),
        ];
        let manifest = OffsetManifest::from_parts(
            OffsetManifestHeader {
                manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
                manifest_version: 1,
                schema_version: OFFSET_SCHEMA_VERSION,
                descriptor_count: descriptors.len() as u32,
                descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
                reserved: 0,
            },
            descriptors,
        )
        .expect("manifest");
        let resolution = resolve_manifest_from_pdb_file(
            &manifest,
            offset_module::NTOSKRNL,
            &fingerprint,
            &path,
        );
        assert!(matches!(resolution.pdb_state, PdbState::Loaded));
        assert!(matches!(
            resolution.outcome(1),
            Some(PdbOutcome::Value(_))
        ));
        assert!(matches!(
            resolution.outcome(2),
            Some(PdbOutcome::Value(_))
        ));
        assert!(matches!(
            resolution.outcome(3),
            Some(PdbOutcome::MissingType { .. })
        ));
        assert!(matches!(
            resolution.outcome(4),
            Some(PdbOutcome::MissingSymbol { .. })
        ));
        assert_eq!(resolution.resolved_values().len(), 2);
    }

    #[test]
    fn symbol_normalization_matches_decorated_and_plain_names() {
        assert_eq!(
            symbol_name_candidates("_KeServiceDescriptorTable"),
            vec!["keservicedescriptortable".to_owned()]
        );
        let mangled = "?ndisGlobalFilterList@@3PEAU_NDIS_FILTER_BLOCK@@EA";
        let candidates = symbol_name_candidates(mangled);
        assert!(candidates.contains(&mangled.to_ascii_lowercase()));
        assert!(candidates.contains(&"ndisglobalfilterlist".to_owned()));
        let mut map = HashMap::new();
        map.insert("expworkerthread".into(), vec![0x1234]);
        assert_eq!(lookup_symbol(&map, "ExpWorkerThread").unwrap(), Some(0x1234));
        assert_eq!(lookup_symbol(&map, "_ExpWorkerThread").unwrap(), Some(0x1234));
        map.insert("expworkerthread".into(), vec![0x1234, 0x5678]);
        assert!(lookup_symbol(&map, "ExpWorkerThread").is_err());
    }
}
