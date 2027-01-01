#![allow(dead_code)]
use opensysview_proto::{
    offset_slot_flags, offset_slot_kind, ModuleFingerprint, OffsetSlotDescriptor,
    OFFSET_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

mod windows {
    pub mod process {
        pub mod process_details {
            pub fn valid_pdb_name(name: &str) -> bool {
                if name.is_empty() || name.len() > 63 {
                    return false;
                }
                if name == "." || name.ends_with('.') || name.contains("..") {
                    return false;
                }
                if !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
                {
                    return false;
                }
                let stem = name.split('.').next().unwrap_or(name);
                let upper = stem.to_ascii_uppercase();
                if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
                    return false;
                }
                let bytes = upper.as_bytes();
                !(bytes.len() == 4
                    && (bytes.starts_with(b"COM") || bytes.starts_with(b"LPT"))
                    && (b'1'..=b'9').contains(&bytes[3]))
            }

            pub fn ensure_pdb_by_identity(
                _name: &str,
                _key: &str,
                _cache_dir: &str,
                _symbol_repo: usize,
            ) -> Result<std::path::PathBuf, String> {
                Err("use explicit PDB path in kernel-offsets-tool".into())
            }
        }
    }
}

#[path = "../../../src/domain/pdb.rs"]
mod pdb;
#[path = "../../../src/windows/kernel/offsets/manifest.rs"]
mod manifest;
#[path = "../../../src/windows/kernel/offsets/pdb_extract.rs"]
mod pdb_extract;

use manifest::{manifest_header, required_slot_groups, OffsetManifest, MANIFEST_DESCRIPTORS};
use pdb_extract::{
    pdb_key, resolve_manifest_from_pdb_file, PdbOutcome, PdbResolution, PdbState,
};

const SOURCE_PDB: &str = "pdb";
const SOURCE_PRIVATE: &str = "private";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FingerprintJson {
    size_of_image: u32,
    time_date_stamp: u32,
    check_sum: u32,
    pdb_guid: String,
    pdb_age: u32,
    pdb_name: String,
}

impl FingerprintJson {
    fn to_proto(&self) -> Result<ModuleFingerprint, String> {
        if self.pdb_guid.len() != 32 {
            return Err(format!("invalid pdb_guid length: {}", self.pdb_guid));
        }
        let bytes = hex::decode(&self.pdb_guid)
            .map_err(|_| format!("invalid pdb_guid: {}", self.pdb_guid))?;
        let guid: [u8; 16] = bytes
            .try_into()
            .map_err(|_| format!("invalid pdb_guid: {}", self.pdb_guid))?;
        let name = self.pdb_name.as_bytes();
        if name.is_empty() || name.len() > 63 {
            return Err("invalid pdb_name".into());
        }
        let mut pdb_name = [0u8; 64];
        pdb_name[..name.len()].copy_from_slice(name);
        Ok(ModuleFingerprint {
            size_of_image: self.size_of_image,
            time_date_stamp: self.time_date_stamp,
            check_sum: self.check_sum,
            pdb_guid: guid,
            pdb_age: self.pdb_age,
            pdb_name_len: name.len() as u16,
            reserved: 0,
            pdb_name,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EntryOut {
    slot_id: u32,
    kind: String,
    value: u32,
    width: u32,
    struct_size: u32,
    #[serde(default)]
    source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SnapshotOut {
    module_id: u32,
    module: String,
    fingerprint: FingerprintJson,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    optional_missing: Vec<u32>,
    entries: Vec<EntryOut>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BuildOut {
    schema_version: u32,
    os_build: u32,
    name: String,
    snapshots: Vec<SnapshotOut>,
}

#[derive(Clone, Debug)]
struct ModuleInput {
    module_id: u32,
    module: String,
    fingerprint: FingerprintJson,
}

#[derive(Clone, Debug)]
struct BuildInput {
    os_build: u32,
    name: String,
    modules: Vec<ModuleInput>,
}

#[derive(Clone, Debug, Serialize)]
struct UnresolvedSlot {
    module_id: u32,
    module: String,
    slot_id: u32,
    name: String,
    kind: String,
    width: u32,
    parent_slot_id: u32,
    flags: u32,
    optional: bool,
    required_group: bool,
    reason: String,
}

#[derive(Clone, Debug, Serialize)]
struct UnresolvedReport {
    os_build: u32,
    name: String,
    unresolved: Vec<UnresolvedSlot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OptionalDecision {
    module_id: u32,
    slot_id: u32,
    reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DecisionsFile {
    #[serde(default)]
    optional: Vec<OptionalDecision>,
}

fn kind_name(kind: u32) -> &'static str {
    match kind {
        offset_slot_kind::STRUCT_SIZE => "struct_size",
        offset_slot_kind::FIELD_OFFSET => "field_offset",
        offset_slot_kind::DATA_RVA => "data_rva",
        offset_slot_kind::CODE_RVA => "code_rva",
        _ => "unknown",
    }
}

fn parse_kind(name: &str) -> Result<u32, String> {
    match name {
        "struct_size" => Ok(offset_slot_kind::STRUCT_SIZE),
        "field_offset" => Ok(offset_slot_kind::FIELD_OFFSET),
        "data_rva" => Ok(offset_slot_kind::DATA_RVA),
        "code_rva" => Ok(offset_slot_kind::CODE_RVA),
        other => Err(format!("unknown slot kind: {other}")),
    }
}

fn read_fingerprint(value: &serde_json::Value) -> Result<FingerprintJson, String> {
    serde_json::from_value(value.clone()).map_err(|error| format!("fingerprint: {error}"))
}

fn parse_build_input(path: &Path) -> Result<BuildInput, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("parse {}: {error}", path.display()))?;
    if let Some(snapshots) = value.get("snapshots").and_then(|v| v.as_array()) {
        let os_build = value
            .get("os_build")
            .and_then(|v| v.as_u64())
            .ok_or("missing os_build")? as u32;
        let name = value
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let mut modules = Vec::new();
        for snapshot in snapshots {
            modules.push(ModuleInput {
                module_id: snapshot
                    .get("module_id")
                    .and_then(|v| v.as_u64())
                    .ok_or("snapshot missing module_id")? as u32,
                module: snapshot
                    .get("module")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                fingerprint: read_fingerprint(
                    snapshot.get("fingerprint").ok_or("snapshot missing fingerprint")?,
                )?,
            });
        }
        return Ok(BuildInput {
            os_build,
            name: if name.is_empty() {
                format!("Windows 11 {os_build} x64")
            } else {
                name
            },
            modules,
        });
    }
    if let Some(modules) = value.get("modules").and_then(|v| v.as_array()) {
        let os_build = value
            .get("os_build")
            .and_then(|v| v.as_u64())
            .ok_or("missing os_build")? as u32;
        let mut out = Vec::new();
        for module in modules {
            out.push(ModuleInput {
                module_id: module
                    .get("module_id")
                    .and_then(|v| v.as_u64())
                    .ok_or("module missing module_id")? as u32,
                module: module
                    .get("module")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                fingerprint: read_fingerprint(
                    module.get("fingerprint").ok_or("module missing fingerprint")?,
                )?,
            });
        }
        return Ok(BuildInput {
            os_build,
            name: format!("Windows 11 {os_build} x64"),
            modules: out,
        });
    }
    if let Some(binaries) = value.get("binaries").and_then(|v| v.as_array()) {
        let os_build = value
            .pointer("/os/build")
            .and_then(|v| v.as_u64())
            .ok_or("baseline missing os.build")? as u32;
        let mut out = Vec::new();
        for binary in binaries {
            let Some(module_id) = binary.get("module_id").and_then(|v| v.as_u64()) else {
                continue;
            };
            out.push(ModuleInput {
                module_id: module_id as u32,
                module: binary
                    .get("module")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                fingerprint: read_fingerprint(
                    binary.get("fingerprint").ok_or("binary missing fingerprint")?,
                )?,
            });
        }
        return Ok(BuildInput {
            os_build,
            name: format!("Windows 11 {os_build} x64"),
            modules: out,
        });
    }
    Err("unsupported input JSON (expected build JSON, offline.json or baseline manifest)".into())
}

fn parse_entries_from_json(path: &Path) -> Result<HashMap<(u32, u32), EntryOut>, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("parse {}: {error}", path.display()))?;
    let mut map = HashMap::new();
    let snapshots = value
        .get("snapshots")
        .and_then(|v| v.as_array())
        .ok_or("override input has no snapshots")?;
    for snapshot in snapshots {
        let module_id = snapshot
            .get("module_id")
            .and_then(|v| v.as_u64())
            .ok_or("snapshot missing module_id")? as u32;
        let entries = snapshot
            .get("entries")
            .and_then(|v| v.as_array())
            .ok_or("snapshot missing entries")?;
        for entry in entries {
            let entry: EntryOut = serde_json::from_value(entry.clone())
                .map_err(|error| format!("override entry: {error}"))?;
            map.insert((module_id, entry.slot_id), entry);
        }
    }
    Ok(map)
}

fn parse_decisions(path: Option<&Path>) -> Result<HashMap<(u32, u32), OptionalDecision>, String> {
    let Some(path) = path else {
        return Ok(HashMap::new());
    };
    let text =
        fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let file: DecisionsFile =
        serde_json::from_str(&text).map_err(|error| format!("parse decisions: {error}"))?;
    let mut map = HashMap::new();
    for decision in file.optional {
        if decision.reason.trim().is_empty() {
            return Err(format!(
                "optional decision module={} slot={} has empty reason",
                decision.module_id, decision.slot_id
            ));
        }
        map.insert((decision.module_id, decision.slot_id), decision);
    }
    Ok(map)
}

fn slot_required_group(module_id: u32, slot_id: u32) -> bool {
    required_slot_groups(module_id)
        .iter()
        .any(|group| group.slots.iter().any(|(id, _)| *id == slot_id))
}

fn validate_entry_for(
    module_id: u32,
    entry: &EntryOut,
    descriptors: &HashMap<(u32, u32), &OffsetSlotDescriptor>,
) -> Result<(), String> {
    let descriptor = descriptors
        .get(&(module_id, entry.slot_id))
        .ok_or_else(|| format!("slot {} not declared in manifest", entry.slot_id))?;
    let kind = parse_kind(&entry.kind)?;
    if kind != descriptor.kind {
        return Err(format!("slot {} kind mismatch", entry.slot_id));
    }
    if entry.width != descriptor.expected_width {
        return Err(format!(
            "slot {} width mismatch: expected {}, got {}",
            entry.slot_id, descriptor.expected_width, entry.width
        ));
    }
    match descriptor.kind {
        offset_slot_kind::STRUCT_SIZE => {
            if entry.width != 0 || entry.struct_size != 0 {
                return Err(format!("slot {} StructSize has width/struct_size", entry.slot_id));
            }
        }
        offset_slot_kind::FIELD_OFFSET => {
            if descriptor.parent_slot_id == 0 || entry.width == 0 || entry.struct_size == 0 {
                return Err(format!("slot {} FieldOffset missing parent/width/size", entry.slot_id));
            }
            let end = entry
                .value
                .checked_add(entry.width)
                .ok_or_else(|| format!("slot {} value overflow", entry.slot_id))?;
            if end > entry.struct_size {
                return Err(format!("slot {} FieldOffset out of struct bounds", entry.slot_id));
            }
        }
        offset_slot_kind::DATA_RVA | offset_slot_kind::CODE_RVA => {
            if entry.width == 0 || entry.struct_size != 0 {
                return Err(format!("slot {} RVA invalid width/struct_size", entry.slot_id));
            }
        }
        _ => return Err(format!("slot {} unknown kind", entry.slot_id)),
    }
    if entry.source == SOURCE_PDB {
        if entry.method.is_some() || entry.evidence.is_some() {
            return Err(format!("slot {} pdb source has extra metadata", entry.slot_id));
        }
    } else if entry.source == SOURCE_PRIVATE {
        if entry.method.as_deref().unwrap_or("").trim().is_empty() {
            return Err(format!("slot {} private source missing method", entry.slot_id));
        }
    } else {
        return Err(format!("slot {} unknown source: {}", entry.slot_id, entry.source));
    }
    Ok(())
}

fn entry_from_pdb(
    module_id: u32,
    descriptor: &OffsetSlotDescriptor,
    value: &pdb_extract::PdbSlotValue,
) -> EntryOut {
    let _ = module_id;
    EntryOut {
        slot_id: descriptor.slot_id,
        kind: kind_name(descriptor.kind).to_owned(),
        value: value.value,
        width: value.width,
        struct_size: value.struct_size,
        source: SOURCE_PDB.to_owned(),
        method: None,
        evidence: None,
    }
}

fn outcome_reason(outcome: &PdbOutcome) -> String {
    match outcome {
        PdbOutcome::Value(_) => "value resolved".into(),
        PdbOutcome::MissingSymbol { symbol } => format!("missing symbol {symbol}"),
        PdbOutcome::MissingType { type_name } => format!("missing type {type_name}"),
        PdbOutcome::MissingField { type_name, path } => {
            format!("missing field {type_name}.{path}")
        }
        PdbOutcome::WidthMismatch { expected, actual } => {
            format!("width mismatch expected {expected} actual {actual}")
        }
        PdbOutcome::InvalidValue { detail } => format!("invalid value: {detail}"),
    }
}

fn lookup_pdb(
    symbols_dir: Option<&Path>,
    pdb_name: &str,
    key: &str,
    allow_download: bool,
) -> Result<(PathBuf, bool), String> {
    if let Some(root) = symbols_dir {
        let candidate = root.join(pdb_name).join(key).join(pdb_name);
        if candidate.is_file() {
            return Ok((candidate, false));
        }
        let flat = root.join(pdb_name);
        if flat.is_file() {
            return Ok((flat, false));
        }
    }
    if !allow_download {
        return Err(format!(
            "PDB {pdb_name} ({key}) not found under symbols directory"
        ));
    }
    let temp_dir = std::env::temp_dir().join("osv-kernel-offsets-tool");
    fs::create_dir_all(&temp_dir).map_err(|error| format!("create temp dir: {error}"))?;
    let destination = temp_dir.join(format!("{pdb_name}-{key}.pdb"));
    if destination.is_file() {
        return Ok((destination, false));
    }
    let url = format!(
        "https://msdl.microsoft.com/download/symbols/{pdb_name}/{key}/{pdb_name}"
    );
    eprintln!("downloading {pdb_name} {key} ...");
    let response = reqwest::blocking::get(&url)
        .map_err(|error| format!("download {url}: {error}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("download {url}: HTTP {status}"));
    }
    let mut file =
        fs::File::create(&destination).map_err(|error| format!("create temp PDB: {error}"))?;
    let mut response = response;
    std::io::copy(&mut response, &mut file)
        .map_err(|error| format!("write temp PDB: {error}"))?;
    file.flush().map_err(|error| format!("flush temp PDB: {error}"))?;
    Ok((destination, true))
}

fn build_descriptor_map() -> HashMap<(u32, u32), &'static OffsetSlotDescriptor> {
    MANIFEST_DESCRIPTORS
        .iter()
        .map(|descriptor| ((descriptor.module_id, descriptor.slot_id), descriptor))
        .collect()
}

fn cmd_extract(args: &[String]) -> Result<(), String> {
    let mut input_path: Option<PathBuf> = None;
    let mut symbols_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut allow_download = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                i += 1;
                input_path = Some(PathBuf::from(args.get(i).ok_or("--input needs value")?));
            }
            "--symbols-dir" => {
                i += 1;
                symbols_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--symbols-dir needs value")?,
                ));
            }
            "--out-dir" => {
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("--out-dir needs value")?));
            }
            "--no-download" => allow_download = false,
            other => return Err(format!("unknown extract argument: {other}")),
        }
        i += 1;
    }
    let input_path = input_path.ok_or("extract requires --input")?;
    let out_dir = out_dir.ok_or("extract requires --out-dir")?;
    let input = parse_build_input(&input_path)?;
    let manifest = OffsetManifest::static_manifest().map_err(|error| error.to_string())?;
    let descriptors = build_descriptor_map();
    fs::create_dir_all(&out_dir).map_err(|error| format!("create out dir: {error}"))?;

    let mut snapshots = Vec::new();
    let mut unresolved = Vec::new();
    let mut created_temp: Vec<PathBuf> = Vec::new();
    let mut module_ids: Vec<u32> = input
        .modules
        .iter()
        .map(|module| module.module_id)
        .filter(|module_id| {
            manifest
                .descriptors
                .iter()
                .any(|descriptor| descriptor.module_id == *module_id)
        })
        .collect();
    module_ids.sort_unstable();
    module_ids.dedup();
    for module_id in module_ids {
        let module = input
            .modules
            .iter()
            .find(|module| module.module_id == module_id)
            .ok_or("missing module input")?;
        let fingerprint = module.fingerprint.to_proto()?;
        let pdb_name = module.fingerprint.pdb_name.clone();
        let key = pdb_key(&fingerprint);
        let (pdb_path, downloaded) = lookup_pdb(
            symbols_dir.as_deref(),
            &pdb_name,
            &key,
            allow_download,
        )?;
        if downloaded {
            created_temp.push(pdb_path.clone());
        }
        let resolution: PdbResolution =
            resolve_manifest_from_pdb_file(&manifest, module_id, &fingerprint, &pdb_path);
        let mut descriptors_for_module: Vec<&OffsetSlotDescriptor> = manifest
            .module_descriptors(module_id)
            .collect();
        descriptors_for_module.sort_by_key(|descriptor| descriptor.slot_id);
        let mut entries = Vec::new();
        for descriptor in descriptors_for_module {
            let outcome = resolution.outcome(descriptor.slot_id);
            match outcome {
                Some(PdbOutcome::Value(value)) => {
                    let entry = entry_from_pdb(module_id, descriptor, value);
                    validate_entry_for(module_id, &entry, &descriptors)?;
                    entries.push(entry);
                }
                Some(other) => unresolved.push(UnresolvedSlot {
                    module_id,
                    module: module.module.clone(),
                    slot_id: descriptor.slot_id,
                    name: String::new(),
                    kind: kind_name(descriptor.kind).to_owned(),
                    width: descriptor.expected_width,
                    parent_slot_id: descriptor.parent_slot_id,
                    flags: descriptor.flags,
                    optional: descriptor.flags & offset_slot_flags::OPTIONAL != 0,
                    required_group: slot_required_group(module_id, descriptor.slot_id),
                    reason: outcome_reason(other),
                }),
                None => unresolved.push(UnresolvedSlot {
                    module_id,
                    module: module.module.clone(),
                    slot_id: descriptor.slot_id,
                    name: String::new(),
                    kind: kind_name(descriptor.kind).to_owned(),
                    width: descriptor.expected_width,
                    parent_slot_id: descriptor.parent_slot_id,
                    flags: descriptor.flags,
                    optional: descriptor.flags & offset_slot_flags::OPTIONAL != 0,
                    required_group: slot_required_group(module_id, descriptor.slot_id),
                    reason: format!(
                        "missing PDB outcome (state={:?})",
                        resolution.pdb_state
                    ),
                }),
            }
        }
        if !matches!(resolution.pdb_state, PdbState::Loaded) {
            eprintln!(
                "warning: module {} PDB state {:?}",
                module.module,
                resolution.pdb_state
            );
        }
        snapshots.push(SnapshotOut {
            module_id,
            module: module.module.clone(),
            fingerprint: module.fingerprint.clone(),
            optional_missing: Vec::new(),
            entries,
        });
    }
    for path in created_temp {
        let _ = fs::remove_file(path);
    }

    let extracted = BuildOut {
        schema_version: 2,
        os_build: input.os_build,
        name: input.name.clone(),
        snapshots,
    };
    let report = UnresolvedReport {
        os_build: input.os_build,
        name: input.name.clone(),
        unresolved,
    };
    let extracted_path = out_dir.join(format!("{}.extracted.json", input.os_build));
    let report_path = out_dir.join(format!("{}.unresolved.json", input.os_build));
    fs::write(
        &extracted_path,
        serde_json::to_vec_pretty(&extracted).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("write {}: {error}", extracted_path.display()))?;
    fs::write(
        &report_path,
        serde_json::to_vec_pretty(&report).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("write {}: {error}", report_path.display()))?;
    println!(
        "extracted {} modules to {}; unresolved slots: {} ({})",
        extracted.snapshots.len(),
        extracted_path.display(),
        report.unresolved.len(),
        report_path.display()
    );
    for slot in &report.unresolved {
        println!(
            "  module={} slot={} kind={} optional={} group={} reason={}",
            slot.module,
            slot.slot_id,
            slot.kind,
            slot.optional,
            slot.required_group,
            slot.reason
        );
    }
    Ok(())
}

fn cmd_merge(args: &[String]) -> Result<(), String> {
    let mut extracted_path: Option<PathBuf> = None;
    let mut overrides_path: Option<PathBuf> = None;
    let mut decisions_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--extracted" => {
                i += 1;
                extracted_path = Some(PathBuf::from(args.get(i).ok_or("--extracted needs value")?));
            }
            "--overrides" => {
                i += 1;
                overrides_path = Some(PathBuf::from(args.get(i).ok_or("--overrides needs value")?));
            }
            "--decisions" => {
                i += 1;
                decisions_path = Some(PathBuf::from(args.get(i).ok_or("--decisions needs value")?));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("--out needs value")?));
            }
            other => return Err(format!("unknown merge argument: {other}")),
        }
        i += 1;
    }
    let extracted_path = extracted_path.ok_or("merge requires --extracted")?;
    let out_path = out_path.ok_or("merge requires --out")?;
    let text = fs::read_to_string(&extracted_path)
        .map_err(|error| format!("read {}: {error}", extracted_path.display()))?;
    let mut build: BuildOut =
        serde_json::from_str(&text).map_err(|error| format!("parse extracted: {error}"))?;
    if build.schema_version != 2 {
        return Err(format!("unsupported extracted schema {}", build.schema_version));
    }
    let manifest = OffsetManifest::static_manifest().map_err(|error| error.to_string())?;
    let descriptors = build_descriptor_map();
    let overrides = match overrides_path {
        Some(path) => parse_entries_from_json(&path)?,
        None => HashMap::new(),
    };
    let decisions = parse_decisions(decisions_path.as_deref())?;
    let mut used_decisions = BTreeSet::new();
    let mut unresolved_after: Vec<(u32, u32, String)> = Vec::new();

    for snapshot in &mut build.snapshots {
        let module_id = snapshot.module_id;
        let mut entries_by_slot: BTreeMap<u32, EntryOut> = BTreeMap::new();
        for entry in std::mem::take(&mut snapshot.entries) {
            validate_entry_for(module_id, &entry, &descriptors)?;
            if entries_by_slot.insert(entry.slot_id, entry).is_some() {
                return Err(format!(
                    "module {module_id} duplicate extracted slot in input"
                ));
            }
        }
        let mut declared: Vec<&OffsetSlotDescriptor> = manifest
            .module_descriptors(module_id)
            .collect();
        declared.sort_by_key(|descriptor| descriptor.slot_id);
        let mut optional_missing = Vec::new();
        for descriptor in declared {
            let key = (module_id, descriptor.slot_id);
            if let Some(entry) = entries_by_slot.get_mut(&descriptor.slot_id) {
                if let Some(override_entry) = overrides.get(&key)
                    && override_entry.value != entry.value
                {
                    return Err(format!(
                        "module {module_id} slot {} conflict: extracted={} override={}",
                        descriptor.slot_id, entry.value, override_entry.value
                    ));
                }
                continue;
            }
            if let Some(override_entry) = overrides.get(&key) {
                let mut entry = override_entry.clone();
                if entry.source.trim().is_empty() {
                    entry.source = SOURCE_PRIVATE.to_owned();
                    entry.method = Some("baseline".to_owned());
                }
                validate_entry_for(module_id, &entry, &descriptors)?;
                entries_by_slot.insert(entry.slot_id, entry);
                continue;
            }
            if let Some(_decision) = decisions.get(&key) {
                if descriptor.flags & offset_slot_flags::OPTIONAL == 0 {
                    return Err(format!(
                        "module {module_id} slot {} is not optional and cannot be approved missing",
                        descriptor.slot_id
                    ));
                }
                if slot_required_group(module_id, descriptor.slot_id) {
                    return Err(format!(
                        "module {module_id} slot {} belongs to a required group and cannot be optional",
                        descriptor.slot_id
                    ));
                }
                used_decisions.insert(key);
                optional_missing.push(descriptor.slot_id);
                continue;
            }
            unresolved_after.push((
                module_id,
                descriptor.slot_id,
                format!(
                    "missing value (kind={}, optional={}, group={})",
                    kind_name(descriptor.kind),
                    descriptor.flags & offset_slot_flags::OPTIONAL != 0,
                    slot_required_group(module_id, descriptor.slot_id)
                ),
            ));
        }
        snapshot.entries = entries_by_slot.into_values().collect();
        snapshot.optional_missing = optional_missing;
    }

    // Every module with descriptors must be present in the input.
    for descriptor in MANIFEST_DESCRIPTORS {
        if !build
            .snapshots
            .iter()
            .any(|snapshot| snapshot.module_id == descriptor.module_id)
        {
            unresolved_after.push((
                descriptor.module_id,
                descriptor.slot_id,
                "module snapshot missing from extracted input".into(),
            ));
            break;
        }
    }
    for (key, decision) in &decisions {
        if !used_decisions.contains(key) {
            return Err(format!(
                "decision for module={} slot={} was not needed",
                decision.module_id, decision.slot_id
            ));
        }
    }
    if !unresolved_after.is_empty() {
        eprintln!("cannot merge: {} unresolved slots:", unresolved_after.len());
        for (module_id, slot_id, reason) in &unresolved_after {
            eprintln!("  module={module_id} slot={slot_id}: {reason}");
        }
        return Err("unresolved slots remain; provide overrides or explicit optional decisions".into());
    }
    for snapshot in &build.snapshots {
        let mut seen = BTreeSet::new();
        for entry in &snapshot.entries {
            if !seen.insert(entry.slot_id) {
                return Err(format!(
                    "module {} duplicate slot {}",
                    snapshot.module_id, entry.slot_id
                ));
            }
        }
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|error| format!("create output dir: {error}"))?;
    }
    let bytes = serde_json::to_vec_pretty(&build).map_err(|error| error.to_string())?;
    let temp_path = out_path.with_extension("json.tmp");
    fs::write(&temp_path, &bytes).map_err(|error| format!("write {}: {error}", temp_path.display()))?;
    fs::rename(&temp_path, &out_path)
        .map_err(|error| format!("replace {}: {error}", out_path.display()))?;
    println!(
        "wrote {} ({} modules, {} entries)",
        out_path.display(),
        build.snapshots.len(),
        build
            .snapshots
            .iter()
            .map(|snapshot| snapshot.entries.len())
            .sum::<usize>()
    );
    Ok(())
}

fn verify_build(build: &BuildOut) -> Result<(), String> {
    if build.schema_version != 2 || build.os_build == 0 || build.name.trim().is_empty() {
        return Err("invalid build header".into());
    }
    let manifest = OffsetManifest::static_manifest().map_err(|error| error.to_string())?;
    let descriptors = build_descriptor_map();
    let mut seen_snapshots = BTreeSet::new();
    for snapshot in &build.snapshots {
        if !seen_snapshots.insert(snapshot.module_id) {
            return Err(format!("duplicate snapshot module {}", snapshot.module_id));
        }
        let fingerprint = snapshot.fingerprint.to_proto()?;
        if fingerprint.size_of_image == 0 {
            return Err(format!("module {} zero size_of_image", snapshot.module_id));
        }
        let declared: Vec<&OffsetSlotDescriptor> = manifest
            .module_descriptors(snapshot.module_id)
            .collect();
        if declared.is_empty() {
            return Err(format!(
                "module {} has no declared descriptors",
                snapshot.module_id
            ));
        }
        let mut seen_entries = BTreeSet::new();
        for entry in &snapshot.entries {
            if !seen_entries.insert(entry.slot_id) {
                return Err(format!(
                    "module {} duplicate entry slot {}",
                    snapshot.module_id, entry.slot_id
                ));
            }
            validate_entry_for(snapshot.module_id, entry, &descriptors)?;
        }
        let mut missing = BTreeSet::new();
        for descriptor in &declared {
            if !seen_entries.contains(&descriptor.slot_id) {
                missing.insert(descriptor.slot_id);
            }
        }
        let optional: BTreeSet<u32> = snapshot.optional_missing.iter().copied().collect();
        if optional.len() != snapshot.optional_missing.len() {
            return Err(format!(
                "module {} duplicate optional_missing slot",
                snapshot.module_id
            ));
        }
        for slot_id in &optional {
            if !missing.contains(slot_id) {
                return Err(format!(
                    "module {} optional_missing slot {} has a value",
                    snapshot.module_id, slot_id
                ));
            }
            let descriptor = descriptors
                .get(&(snapshot.module_id, *slot_id))
                .ok_or_else(|| format!("optional_missing slot {slot_id} not declared"))?;
            if descriptor.flags & offset_slot_flags::OPTIONAL == 0 {
                return Err(format!(
                    "module {} optional_missing slot {} is not optional",
                    snapshot.module_id, slot_id
                ));
            }
            if slot_required_group(snapshot.module_id, *slot_id) {
                return Err(format!(
                    "module {} optional_missing slot {} is in a required group",
                    snapshot.module_id, slot_id
                ));
            }
        }
        if missing != optional {
            let mut diff: Vec<u32> = missing.difference(&optional).copied().collect();
            diff.sort_unstable();
            return Err(format!(
                "module {} missing unapproved slots: {:?}",
                snapshot.module_id, diff
            ));
        }
        // All declared slots accounted.
        if seen_entries.len() + optional.len() != declared.len() {
            return Err(format!(
                "module {} slot accounting mismatch",
                snapshot.module_id
            ));
        }
        let _ = fingerprint;
    }
    for descriptor in MANIFEST_DESCRIPTORS {
        if !build
            .snapshots
            .iter()
            .any(|snapshot| snapshot.module_id == descriptor.module_id)
        {
            return Err(format!(
                "missing snapshot for module {} in build {}",
                descriptor.module_id, build.os_build
            ));
        }
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("verify requires at least one file".into());
    }
    let _ = (manifest_header(), OFFSET_SCHEMA_VERSION);
    let mut count = 0usize;
    for arg in args {
        let path = Path::new(arg);
        let text =
            fs::read_to_string(path).map_err(|error| format!("read {}: {error}", arg))?;
        let build: BuildOut =
            serde_json::from_str(&text).map_err(|error| format!("parse {}: {error}", arg))?;
        verify_build(&build).map_err(|error| format!("{}: {error}", arg))?;
        println!(
            "verified {}: build={} modules={} entries={}",
            arg,
            build.os_build,
            build.snapshots.len(),
            build
                .snapshots
                .iter()
                .map(|snapshot| snapshot.entries.len())
                .sum::<usize>()
        );
        count += 1;
    }
    println!("verified {count} snapshot file(s)");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        eprintln!("usage: kernel-offsets-tool <extract|merge|verify> ...");
        std::process::exit(2);
    };
    let rest = &args[1..];
    let result = match command {
        "extract" => cmd_extract(rest),
        "merge" => cmd_merge(rest),
        "verify" => cmd_verify(rest),
        other => Err(format!("unknown command: {other}")),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
