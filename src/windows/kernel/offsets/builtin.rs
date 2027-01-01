//! Fingerprint-locked static slot values (方案 L3).
//!
//! Each snapshot is only used when the live module fingerprint matches exactly.
//! Static profile data lives in `assets/data/kernel-offsets/<build>.json`, one
//! file per Windows build; values are generated/verified from the target
//! baseline binaries and PDBs and validated by the same slot rules as
//! PDB-derived values.

use opensysview_proto::{
    offset_module, offset_slot_flags, offset_slot_kind, BindOffsetEntry, ModuleFingerprint,
};
use serde::Deserialize;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock, RwLock};

struct BuiltinSource {
    name: &'static str,
    text: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/builtin_snapshots.rs"));
const BUILTIN_SCHEMA_VERSION: u32 = 2;
const SNAPSHOT_CACHE_DIR_NAME: &str = "kernel-offsets";
const SNAPSHOT_REMOTE_BASE_URL: &str =
    "https://raw.githubusercontent.com/piz-ewing/OpenSysView/main/assets/data/kernel-offsets";
const MAX_REMOTE_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub(crate) struct SnapshotUpdateProgress {
    pub downloaded: u64,
    pub total: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotUpdateOutcome {
    Downloaded { os_build: u32, bytes: u64 },
    NotFound { os_build: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuiltinEntrySource {
    Pdb,
    Private,
}

#[derive(Clone, Copy, Debug)]
struct BuiltinSlot {
    slot_id: u32,
    kind: u32,
    value: u32,
    width: u32,
    struct_size: u32,
    source: BuiltinEntrySource,
}

#[derive(Clone, Debug)]
struct BuiltinSnapshot {
    module_id: u32,
    fingerprint: ModuleFingerprint,
    optional_missing: Vec<u32>,
    entries: Vec<BuiltinSlot>,
}

#[derive(Debug)]
struct BuiltinBuild {
    os_build: u32,
    name: String,
    snapshots: Vec<BuiltinSnapshot>,
}

struct BuiltinTables {
    builds: Vec<BuiltinBuild>,
}

#[derive(Clone, Debug)]
pub(crate) struct BuiltinSnapshotInfo {
    pub os_build: u32,
    pub name: String,
    pub source_pdb: usize,
    pub source_private: usize,
    pub optional_missing: Vec<u32>,
    pub entry_count: usize,
    pub declared_slots: usize,
    pub cached: bool,
}

#[derive(Deserialize)]
struct BuiltinFileJson {
    schema_version: u32,
    os_build: u32,
    name: String,
    snapshots: Vec<BuiltinSnapshotJson>,
}

#[derive(Deserialize)]
struct BuiltinSnapshotJson {
    module_id: u32,
    module: String,
    fingerprint: BuiltinFingerprintJson,
    #[serde(default)]
    optional_missing: Vec<u32>,
    entries: Vec<BuiltinSlotJson>,
}

#[derive(Deserialize)]
struct BuiltinFingerprintJson {
    size_of_image: u32,
    time_date_stamp: u32,
    check_sum: u32,
    pdb_guid: String,
    pdb_age: u32,
    pdb_name: String,
}

#[derive(Deserialize)]
struct BuiltinSlotJson {
    slot_id: u32,
    kind: String,
    value: u32,
    width: u32,
    struct_size: u32,
    source: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    evidence: Option<String>,
}

fn parse_hex_guid(text: &str) -> Result<[u8; 16], String> {
    if text.len() != 32 {
        return Err(format!("invalid pdb_guid length: {text}"));
    }
    let bytes = hex::decode(text).map_err(|_| format!("invalid pdb_guid: {text}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("invalid pdb_guid: {text}"))
}

fn parse_pdb_name(text: &str) -> Result<([u8; 64], u16), String> {
    if !crate::windows::process::process_details::valid_pdb_name(text) {
        return Err(format!("invalid pdb_name: {text}"));
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 64];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok((out, bytes.len() as u16))
}

fn parse_slot_kind(text: &str) -> Result<u32, String> {
    match text {
        "struct_size" => Ok(offset_slot_kind::STRUCT_SIZE),
        "field_offset" => Ok(offset_slot_kind::FIELD_OFFSET),
        "data_rva" => Ok(offset_slot_kind::DATA_RVA),
        "code_rva" => Ok(offset_slot_kind::CODE_RVA),
        other => Err(format!("unknown slot kind: {other}")),
    }
}

fn parse_source(entry: &BuiltinSlotJson) -> Result<BuiltinEntrySource, String> {
    let source = match entry.source.as_str() {
        "pdb" => BuiltinEntrySource::Pdb,
        "private" => BuiltinEntrySource::Private,
        other => return Err(format!("unknown slot source: {other}")),
    };
    match source {
        BuiltinEntrySource::Pdb => {
            if entry.method.is_some() || entry.evidence.is_some() {
                return Err(format!("slot {} pdb source has extra metadata", entry.slot_id));
            }
        }
        BuiltinEntrySource::Private => {
            if entry.method.as_deref().unwrap_or("").trim().is_empty() {
                return Err(format!("slot {} private source missing method", entry.slot_id));
            }
        }
    }
    Ok(source)
}

fn validate_slot_entry(
    descriptor: &opensysview_proto::OffsetSlotDescriptor,
    entry: &BuiltinSlot,
) -> Result<(), String> {
    if entry.kind != descriptor.kind || entry.width != descriptor.expected_width {
        return Err(format!(
            "slot {} kind/width mismatch (expected kind={} width={})",
            entry.slot_id, descriptor.kind, descriptor.expected_width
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
    Ok(())
}

fn parse_build_file(text: &str) -> Result<BuiltinBuild, String> {
    let raw: BuiltinFileJson =
        serde_json::from_str(text).map_err(|error| format!("kernel-offsets json: {error}"))?;
    if raw.schema_version != BUILTIN_SCHEMA_VERSION {
        return Err(format!(
            "unsupported kernel-offsets schema version: {}",
            raw.schema_version
        ));
    }
    if raw.os_build == 0 {
        return Err("kernel-offsets os_build must be non-zero".into());
    }
    if raw.name.trim().is_empty() {
        return Err("kernel-offsets build name is empty".into());
    }
    if raw.snapshots.is_empty() {
        return Err("kernel-offsets has no snapshots".into());
    }
    let manifest = super::manifest::OffsetManifest::static_manifest()
        .map_err(|error| format!("kernel offset manifest: {error}"))?;
    let os_build = raw.os_build;
    let mut snapshots = Vec::with_capacity(raw.snapshots.len());
    for snapshot in raw.snapshots {
        if snapshot.module.trim().is_empty() {
            return Err("snapshot module is empty".into());
        }
        if snapshot.module_id == offset_module::ALL || snapshot.module_id > offset_module::MAX {
            return Err(format!("invalid module_id: {}", snapshot.module_id));
        }
        let (pdb_name, pdb_name_len) = parse_pdb_name(&snapshot.fingerprint.pdb_name)?;
        let fingerprint = ModuleFingerprint {
            size_of_image: snapshot.fingerprint.size_of_image,
            time_date_stamp: snapshot.fingerprint.time_date_stamp,
            check_sum: snapshot.fingerprint.check_sum,
            pdb_guid: parse_hex_guid(&snapshot.fingerprint.pdb_guid)?,
            pdb_age: snapshot.fingerprint.pdb_age,
            pdb_name_len,
            reserved: 0,
            pdb_name,
        };
        if fingerprint.size_of_image == 0 {
            return Err("snapshot fingerprint size_of_image must be non-zero".into());
        }
        let declared: Vec<_> = manifest.module_descriptors(snapshot.module_id).collect();
        if declared.is_empty() {
            return Err(format!(
                "snapshot module={} has no declared slots in slots.def",
                snapshot.module_id
            ));
        }
        let mut entries = Vec::with_capacity(snapshot.entries.len());
        for entry in snapshot.entries {
            let kind = parse_slot_kind(&entry.kind)?;
            let Some(descriptor) = manifest.descriptor_by_slot(snapshot.module_id, entry.slot_id)
            else {
                return Err(format!(
                    "snapshot module={} slot={} is not declared in slots.def",
                    snapshot.module_id, entry.slot_id
                ));
            };
            if descriptor.kind != kind {
                return Err(format!(
                    "snapshot module={} slot={} kind={} does not match slots.def",
                    snapshot.module_id, entry.slot_id, entry.kind
                ));
            }
            if entries
                .iter()
                .any(|existing: &BuiltinSlot| existing.slot_id == entry.slot_id)
            {
                return Err(format!("duplicate builtin slot_id: {}", entry.slot_id));
            }
            let source = parse_source(&entry)?;
            let builtin = BuiltinSlot {
                slot_id: entry.slot_id,
                kind,
                value: entry.value,
                width: entry.width,
                struct_size: entry.struct_size,
                source,
            };
            validate_slot_entry(descriptor, &builtin)?;
            entries.push(builtin);
        }
        // Validate FieldOffset parent size consistency.
        for entry in &entries {
            let Some(descriptor) = manifest.descriptor_by_slot(snapshot.module_id, entry.slot_id)
            else {
                continue;
            };
            if descriptor.kind != offset_slot_kind::FIELD_OFFSET {
                continue;
            }
            let parent = entries
                .iter()
                .find(|candidate| candidate.slot_id == descriptor.parent_slot_id)
                .ok_or_else(|| {
                    format!(
                        "snapshot module={} slot={} missing parent slot {}",
                        snapshot.module_id, entry.slot_id, descriptor.parent_slot_id
                    )
                })?;
            if parent.kind != offset_slot_kind::STRUCT_SIZE || parent.value != entry.struct_size {
                return Err(format!(
                    "snapshot module={} slot={} parent struct_size mismatch",
                    snapshot.module_id, entry.slot_id
                ));
            }
        }
        let mut optional_missing = snapshot.optional_missing;
        optional_missing.sort_unstable();
        for window in optional_missing.windows(2) {
            if window[0] == window[1] {
                return Err(format!(
                    "snapshot module={} duplicate optional_missing slot {}",
                    snapshot.module_id, window[0]
                ));
            }
        }
        for slot_id in &optional_missing {
            let descriptor = declared
                .iter()
                .find(|descriptor| descriptor.slot_id == *slot_id)
                .ok_or_else(|| {
                    format!(
                        "snapshot module={} optional_missing slot {} not declared",
                        snapshot.module_id, slot_id
                    )
                })?;
            if descriptor.flags & offset_slot_flags::OPTIONAL == 0 {
                return Err(format!(
                    "snapshot module={} optional_missing slot {} is not optional",
                    snapshot.module_id, slot_id
                ));
            }
            if super::manifest::required_slot_groups(snapshot.module_id)
                .iter()
                .any(|group| group.slots.iter().any(|(id, _)| *id == *slot_id))
            {
                return Err(format!(
                    "snapshot module={} optional_missing slot {} is in a required group",
                    snapshot.module_id, slot_id
                ));
            }
            if entries.iter().any(|entry| entry.slot_id == *slot_id) {
                return Err(format!(
                    "snapshot module={} optional_missing slot {} has a value",
                    snapshot.module_id, slot_id
                ));
            }
        }
        if entries.is_empty() {
            return Err(format!(
                "snapshot module={} has no entries",
                snapshot.module_id
            ));
        }
        let accounted = entries.len() + optional_missing.len();
        if accounted != declared.len() {
            return Err(format!(
                "snapshot module={} has {} declared slots but only {} accounted (entries={}, optional_missing={})",
                snapshot.module_id,
                declared.len(),
                accounted,
                entries.len(),
                optional_missing.len()
            ));
        }
        if snapshots.iter().any(|existing: &BuiltinSnapshot| {
            existing.module_id == snapshot.module_id && existing.fingerprint == fingerprint
        }) {
            return Err(format!(
                "duplicate snapshot for module {} in build {}",
                snapshot.module_id, os_build
            ));
        }
        snapshots.push(BuiltinSnapshot {
            module_id: snapshot.module_id,
            fingerprint,
            optional_missing,
            entries,
        });
    }
    Ok(BuiltinBuild {
        os_build,
        name: raw.name,
        snapshots,
    })
}

fn parse_builtin_tables(sources: &[BuiltinSource]) -> Result<BuiltinTables, String> {
    if sources.is_empty() {
        return Err("no embedded kernel-offsets build files".into());
    }
    let mut builds: Vec<BuiltinBuild> = Vec::with_capacity(sources.len());
    for source in sources {
        let build = parse_build_file(source.text)
            .map_err(|error| format!("{}: {error}", source.name))?;
        if let Some(existing) = builds
            .iter()
            .find(|existing| existing.os_build == build.os_build)
        {
            return Err(format!(
                "{}: duplicate build {} (already loaded from another file)",
                source.name, existing.os_build
            ));
        }
        for snapshot in &build.snapshots {
            for existing_build in &builds {
                if existing_build.snapshots.iter().any(|existing| {
                    existing.module_id == snapshot.module_id
                        && existing.fingerprint == snapshot.fingerprint
                }) {
                    return Err(format!(
                        "{}: fingerprint duplicates build {} for module {}",
                        source.name, existing_build.os_build, snapshot.module_id
                    ));
                }
            }
        }
        builds.push(build);
    }
    Ok(BuiltinTables { builds })
}

static BUILTIN_TABLES: LazyLock<BuiltinTables> = LazyLock::new(|| {
    parse_builtin_tables(BUILTIN_SOURCES).expect("embedded kernel-offsets build files must be valid")
});

#[derive(Default)]
struct RuntimeCache {
    builds: Vec<BuiltinBuild>,
}

static RUNTIME_CACHE: LazyLock<RwLock<RuntimeCache>> =
    LazyLock::new(|| RwLock::new(RuntimeCache::default()));
static RUNTIME_CACHE_LOAD: OnceLock<()> = OnceLock::new();

/// Local cache directory for downloaded per-build offset snapshots.
pub(crate) fn cache_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("OpenSysView").join(SNAPSHOT_CACHE_DIR_NAME)
}

fn snapshot_cache_path(cache_dir: &Path, os_build: u32) -> PathBuf {
    cache_dir.join(format!("{os_build}.json"))
}

fn snapshot_url(os_build: u32) -> String {
    format!("{SNAPSHOT_REMOTE_BASE_URL}/{os_build}.json")
}

fn parse_cached_build_file(text: &str, expected_os_build: u32) -> Result<BuiltinBuild, String> {
    let build = parse_build_file(text)?;
    if build.os_build != expected_os_build {
        return Err(format!(
            "snapshot build mismatch: expected {expected_os_build}, got {}",
            build.os_build
        ));
    }
    Ok(build)
}

fn load_cached_builds_from_dir(dir: &Path) -> Vec<BuiltinBuild> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
        })
        .collect();
    paths.sort();
    let mut builds = Vec::new();
    for path in paths {
        let Some(os_build) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| stem.parse::<u32>().ok())
            .filter(|build| *build != 0)
        else {
            continue;
        };
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                log::warn!("无法读取偏移快照缓存元数据 {}: {error}", path.display());
                continue;
            }
        };
        if metadata.len() > MAX_REMOTE_SNAPSHOT_BYTES as u64 {
            log::warn!("忽略过大的偏移快照缓存 {}", path.display());
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                log::warn!("无法读取偏移快照缓存 {}: {error}", path.display());
                continue;
            }
        };
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => {
                log::warn!("忽略非 UTF-8 的偏移快照缓存 {}", path.display());
                continue;
            }
        };
        match parse_cached_build_file(&text, os_build) {
            Ok(build) => builds.push(build),
            Err(error) => {
                log::warn!("忽略无效的偏移快照缓存 {}: {error}", path.display());
            }
        }
    }
    builds
}

fn upsert_runtime_build(builds: &mut Vec<BuiltinBuild>, build: BuiltinBuild) {
    if let Some(existing) = builds
        .iter_mut()
        .find(|existing| existing.os_build == build.os_build)
    {
        *existing = build;
    } else {
        builds.push(build);
        builds.sort_by_key(|build| build.os_build);
    }
}

fn ensure_runtime_cache_loaded() {
    // Unit tests exercise cache parsing explicitly and must stay isolated from
    // the developer machine's real %APPDATA% cache.
    if cfg!(test) {
        return;
    }
    RUNTIME_CACHE_LOAD.get_or_init(|| {
        let dir = cache_dir();
        let builds = load_cached_builds_from_dir(&dir);
        if builds.is_empty() {
            return;
        }
        let count = builds.len();
        let mut cache = RUNTIME_CACHE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for build in builds {
            upsert_runtime_build(&mut cache.builds, build);
        }
        log::info!(
            "Loaded {count} cached kernel offset snapshot build(s) from {}",
            dir.display()
        );
    });
}

#[cfg(test)]
pub(crate) fn baseline_fingerprint(module_id: u32, os_build: u32) -> Option<ModuleFingerprint> {
    let build = BUILTIN_TABLES
        .builds
        .iter()
        .find(|build| build.os_build == os_build)?;
    build
        .snapshots
        .iter()
        .find(|snapshot| snapshot.module_id == module_id)
        .map(|snapshot| snapshot.fingerprint)
}

fn find_snapshot_in<'a>(
    builds: &'a [BuiltinBuild],
    module_id: u32,
    fingerprint: &ModuleFingerprint,
) -> Option<(&'a BuiltinBuild, &'a BuiltinSnapshot)> {
    for build in builds {
        for snapshot in &build.snapshots {
            if snapshot.module_id == module_id && snapshot.fingerprint == *fingerprint {
                return Some((build, snapshot));
            }
        }
    }
    None
}

fn builtin_snapshot(
    module_id: u32,
    fingerprint: &ModuleFingerprint,
) -> Option<(&'static BuiltinBuild, &'static BuiltinSnapshot)> {
    find_snapshot_in(&BUILTIN_TABLES.builds, module_id, fingerprint)
}

fn snapshot_entry(snapshot: &BuiltinSnapshot, slot_id: u32) -> Option<BindOffsetEntry> {
    let slot = snapshot
        .entries
        .iter()
        .find(|entry| entry.slot_id == slot_id)?;
    Some(BindOffsetEntry {
        slot_id: slot.slot_id,
        kind: slot.kind,
        value: slot.value,
        width: slot.width,
        struct_size: slot.struct_size,
        reserved: 0,
    })
}

fn lookup_entry_in_tables(
    cached_builds: &[BuiltinBuild],
    builtin_builds: &[BuiltinBuild],
    module_id: u32,
    fingerprint: &ModuleFingerprint,
    slot_id: u32,
) -> Option<BindOffsetEntry> {
    if let Some((_, snapshot)) = find_snapshot_in(cached_builds, module_id, fingerprint) {
        return snapshot_entry(snapshot, slot_id);
    }
    let (_, snapshot) = find_snapshot_in(builtin_builds, module_id, fingerprint)?;
    snapshot_entry(snapshot, slot_id)
}

pub(crate) fn lookup_entry(
    module_id: u32,
    fingerprint: &ModuleFingerprint,
    slot_id: u32,
) -> Option<BindOffsetEntry> {
    ensure_runtime_cache_loaded();
    let cache = RUNTIME_CACHE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    lookup_entry_in_tables(
        &cache.builds,
        &BUILTIN_TABLES.builds,
        module_id,
        fingerprint,
        slot_id,
    )
}

fn snapshot_info_from(
    os_build: u32,
    name: String,
    snapshot: &BuiltinSnapshot,
    cached: bool,
) -> BuiltinSnapshotInfo {
    let mut source_pdb = 0usize;
    let mut source_private = 0usize;
    for entry in &snapshot.entries {
        match entry.source {
            BuiltinEntrySource::Pdb => source_pdb += 1,
            BuiltinEntrySource::Private => source_private += 1,
        }
    }
    BuiltinSnapshotInfo {
        os_build,
        name,
        source_pdb,
        source_private,
        optional_missing: snapshot.optional_missing.clone(),
        entry_count: snapshot.entries.len(),
        declared_slots: snapshot.entries.len() + snapshot.optional_missing.len(),
        cached,
    }
}

pub(crate) fn snapshot_info(
    module_id: u32,
    fingerprint: &ModuleFingerprint,
) -> Option<BuiltinSnapshotInfo> {
    ensure_runtime_cache_loaded();
    {
        let cache = RUNTIME_CACHE
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((build, snapshot)) =
            find_snapshot_in(&cache.builds, module_id, fingerprint)
        {
            return Some(snapshot_info_from(
                build.os_build,
                build.name.clone(),
                snapshot,
                true,
            ));
        }
    }
    let (build, snapshot) = builtin_snapshot(module_id, fingerprint)?;
    Some(snapshot_info_from(
        build.os_build,
        build.name.clone(),
        snapshot,
        false,
    ))
}

fn fetch_and_cache_build(
    os_build: u32,
    cache_dir: &Path,
    fetch: impl FnOnce(&str) -> Result<Option<String>, String>,
) -> Result<Option<BuiltinBuild>, String> {
    if os_build == 0 {
        return Err("invalid kernel offset snapshot build 0".into());
    }
    let url = snapshot_url(os_build);
    let Some(text) = fetch(&url)? else {
        return Ok(None);
    };
    if text.len() > MAX_REMOTE_SNAPSHOT_BYTES {
        return Err(format!(
            "snapshot response exceeds {MAX_REMOTE_SNAPSHOT_BYTES} bytes"
        ));
    }
    let build = parse_cached_build_file(&text, os_build)?;
    let path = snapshot_cache_path(cache_dir, os_build);
    crate::services::atomic_file::atomic_write(&path, text.as_bytes())
        .map_err(|error| format!("write snapshot cache {}: {error}", path.display()))?;
    Ok(Some(build))
}

fn fetch_remote_snapshot_text(
    url: &str,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<Option<String>, String> {
    let client = crate::http_client::short_client()?;
    let mut response = client
        .get(url)
        .send()
        .map_err(|error| format!("request failed: {error}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    if !matches!(response.url().scheme(), "http" | "https") {
        return Err("snapshot download redirected to a non-HTTP(S) URL".into());
    }
    let total = response.content_length();
    if let Some(length) = total
        && length > MAX_REMOTE_SNAPSHOT_BYTES as u64
    {
        return Err(format!("snapshot response exceeds {MAX_REMOTE_SNAPSHOT_BYTES} bytes"));
    }
    on_progress(0, total);
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = response
            .read(&mut chunk)
            .map_err(|error| format!("read response failed: {error}"))?;
        if read == 0 {
            break;
        }
        if bytes.len().saturating_add(read) > MAX_REMOTE_SNAPSHOT_BYTES {
            return Err(format!(
                "snapshot response exceeds {MAX_REMOTE_SNAPSHOT_BYTES} bytes"
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
        on_progress(bytes.len() as u64, total);
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "snapshot response is not valid UTF-8".to_string())
}

/// Manual "update snapshot" action: always download the current build file from
/// the project repository into `%APPDATA%`, regardless of local cache/builtin
/// state, validate it, then install it ahead of builtin snapshots.
pub(crate) fn update_snapshot_for_build(
    os_build: u32,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<SnapshotUpdateOutcome, String> {
    if os_build == 0 {
        return Err("invalid kernel offset snapshot build 0".into());
    }
    let cache_dir = cache_dir();
    let result = fetch_and_cache_build(os_build, &cache_dir, |url| {
        fetch_remote_snapshot_text(url, on_progress)
    })?;
    let Some(build) = result else {
        return Ok(SnapshotUpdateOutcome::NotFound { os_build });
    };
    let path = snapshot_cache_path(&cache_dir, os_build);
    let bytes = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
    log::info!(
        "Updated kernel offset snapshot cache build={} modules={} bytes={bytes} path={}",
        os_build,
        build.snapshots.len(),
        path.display()
    );
    {
        let mut cache = RUNTIME_CACHE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        upsert_runtime_build(&mut cache.builds, build);
    }
    super::invalidate_snapshot_resolution_cache();
    Ok(SnapshotUpdateOutcome::Downloaded { os_build, bytes })
}

pub(crate) fn known_builds() -> Vec<u32> {
    BUILTIN_TABLES
        .builds
        .iter()
        .map(|build| build.os_build)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_lookup_requires_exact_fingerprint() {
        assert!(BUILTIN_TABLES.builds.len() >= 2);
        let build_26300 = BUILTIN_TABLES
            .builds
            .iter()
            .find(|build| build.os_build == 26300)
            .expect("26300 build");
        assert_eq!(build_26300.snapshots.len(), 7);
        let build_26200 = BUILTIN_TABLES
            .builds
            .iter()
            .find(|build| build.os_build == 26200)
            .expect("26200 build");
        assert_eq!(build_26200.snapshots.len(), 7);
        assert!(baseline_fingerprint(offset_module::NTOSKRNL, 26100).is_none());
        let fingerprint = baseline_fingerprint(offset_module::NTOSKRNL, 26300)
            .expect("baseline ntoskrnl fingerprint");
        let entry = lookup_entry(offset_module::NTOSKRNL, &fingerprint, 124)
            .expect("baseline routine slot");
        assert_eq!(entry.value, 8);
        assert_eq!(entry.width, 8);
        assert_eq!(entry.struct_size, 0x18);
        for (slot_id, kind, value, width, struct_size) in [
            (304, offset_slot_kind::FIELD_OFFSET, 0x10, 8, 0x18),
            (305, offset_slot_kind::CODE_RVA, 0x2D2F50, 16, 0),
            (306, offset_slot_kind::CODE_RVA, 0x44CC50, 16, 0),
            (307, offset_slot_kind::CODE_RVA, 0x41BCA4, 16, 0),
            (308, offset_slot_kind::FIELD_OFFSET, 0x10, 4, 0x50),
            (309, offset_slot_kind::FIELD_OFFSET, 0x40, 16, 0x50),
            (310, offset_slot_kind::CODE_RVA, 0x708DDC, 16, 0),
            (311, offset_slot_kind::CODE_RVA, 0x989460, 16, 0),
            (312, offset_slot_kind::CODE_RVA, 0x400020, 16, 0),
            (313, offset_slot_kind::CODE_RVA, 0x420E40, 16, 0),
            (314, offset_slot_kind::STRUCT_SIZE, 0x40, 0, 0),
            (315, offset_slot_kind::FIELD_OFFSET, 0x0, 16, 0x40),
            (316, offset_slot_kind::FIELD_OFFSET, 0x10, 16, 0x40),
            (317, offset_slot_kind::FIELD_OFFSET, 0x28, 8, 0x40),
            (318, offset_slot_kind::CODE_RVA, 0x8C925C, 16, 0),
            (319, offset_slot_kind::CODE_RVA, 0x8C91F0, 16, 0),
            (320, offset_slot_kind::CODE_RVA, 0xAC7FA8, 16, 0),
            (321, offset_slot_kind::DATA_RVA, 0xF8D7B0, 8, 0),
            (322, offset_slot_kind::DATA_RVA, 0xF8D680, 8, 0),
        ] {
            let slot = lookup_entry(offset_module::NTOSKRNL, &fingerprint, slot_id)
                .expect("26300 callback control slot");
            assert_eq!(
                (slot.kind, slot.value, slot.width, slot.struct_size),
                (kind, value, width, struct_size),
                "26300 slot {slot_id}"
            );
        }

        let mut mismatch = fingerprint;
        mismatch.time_date_stamp ^= 1;
        assert!(lookup_entry(offset_module::NTOSKRNL, &mismatch, 124).is_none());
        assert!(lookup_entry(offset_module::NDIS, &fingerprint, 124).is_none());
        let ddb = lookup_entry(offset_module::NTOSKRNL, &fingerprint, 138)
            .expect("baseline PiDDBCache entry");
        assert_eq!(ddb.value, 0x38);
        let cm = lookup_entry(offset_module::NTOSKRNL, &fingerprint, 149)
            .expect("baseline registry callback routine");
        assert_eq!(cm.value, 0x28);
        assert_eq!(cm.width, 8);
        let fs_callbacks = lookup_entry(offset_module::NTOSKRNL, &fingerprint, 234)
            .expect("baseline FsFilterCallbacks");
        assert_eq!(fs_callbacks.value, 0x30);
        assert_eq!(fs_callbacks.struct_size, 0x58);

        let netio = baseline_fingerprint(offset_module::NETIO, 26300)
            .expect("baseline netio fingerprint");
        let table = lookup_entry(offset_module::NETIO, &netio, 156)
            .expect("baseline WFP callout table");
        assert_eq!(table.value, 0x1A0);
        assert_eq!(table.struct_size, 0x700);
        let classify = lookup_entry(offset_module::NETIO, &netio, 160)
            .expect("baseline WFP classify");
        assert_eq!(classify.value, 0x10);
        assert!(lookup_entry(offset_module::NETIO, &fingerprint, 156).is_none());
        let mut other_netio = netio;
        other_netio.check_sum ^= 1;
        assert!(lookup_entry(offset_module::NETIO, &other_netio, 156).is_none());

        let win32kfull = baseline_fingerprint(offset_module::WIN32KFULL, 26300)
            .expect("baseline win32kfull fingerprint");
        let iat = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 166)
            .expect("baseline hotkey session-state import");
        assert_eq!(iat.kind, offset_slot_kind::DATA_RVA);
        assert_eq!(iat.value, 0x3E1070);
        let buckets = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 168)
            .expect("baseline hotkey bucket table");
        assert_eq!(buckets.value, 0x3690);
        assert_eq!(buckets.struct_size, 0xE900);
        let timer_list = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 180)
            .expect("baseline window timer list");
        assert_eq!(timer_list.value, 0xB000);
        let event_list = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 181)
            .expect("baseline event hook list");
        assert_eq!(event_list.value, 0xE2E0);
        let hook_proc = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 195)
            .expect("baseline hook proc offset");
        assert_eq!(hook_proc.value, 0x38);
        assert_eq!(hook_proc.struct_size, 0x68);
        let timer_proc = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 212)
            .expect("baseline timer proc");
        assert_eq!(timer_proc.value, 0x20);
        assert_eq!(timer_proc.struct_size, 0x90);
        let next = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 178)
            .expect("baseline hotkey chain link");
        assert_eq!(next.value, 0x30);
        assert_eq!(next.struct_size, 0x48);
        assert!(lookup_entry(offset_module::WIN32KFULL, &fingerprint, 168).is_none());
        let mut other_win32kfull = win32kfull;
        other_win32kfull.time_date_stamp ^= 1;
        assert!(lookup_entry(offset_module::WIN32KFULL, &other_win32kfull, 168).is_none());

        let win32kbase = baseline_fingerprint(offset_module::WIN32KBASE, 26300)
            .expect("baseline win32kbase fingerprint");
        let gahti = lookup_entry(offset_module::WIN32KBASE, &win32kbase, 232)
            .expect("baseline gahti");
        assert_eq!(gahti.kind, offset_slot_kind::DATA_RVA);
        assert_eq!(gahti.value, 0x253000);
        let type_flags = lookup_entry(offset_module::WIN32KBASE, &win32kbase, 231)
            .expect("baseline handle type flags");
        assert_eq!(type_flags.value, 0x0C);
        assert_eq!(type_flags.width, 2);
        let handle_type = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 223)
            .expect("baseline handle entry type");
        assert_eq!(handle_type.value, 0x18);
        assert_eq!(handle_type.width, 1);
        let handle_data = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 226)
            .expect("baseline handle data size");
        assert_eq!(handle_data.value, 0x28);
        let mut other_win32kbase = win32kbase;
        other_win32kbase.check_sum ^= 1;
        assert!(lookup_entry(offset_module::WIN32KBASE, &other_win32kbase, 232).is_none());
        assert!(lookup_entry(offset_module::WIN32KBASE, &win32kfull, 232).is_none());

        let ci = baseline_fingerprint(offset_module::CI, 26300)
            .expect("baseline ci fingerprint");
        let ci_entry_size = lookup_entry(offset_module::CI, &ci, 235)
            .expect("ci hash bucket entry size");
        assert_eq!((ci_entry_size.kind, ci_entry_size.value), (offset_slot_kind::STRUCT_SIZE, 0x48));
        let ci_hash = lookup_entry(offset_module::CI, &ci, 239)
            .expect("ci cert hash");
        assert_eq!((ci_hash.kind, ci_hash.value, ci_hash.width), (offset_slot_kind::FIELD_OFFSET, 0x18, 20));
        let ci_bucket_size = lookup_entry(offset_module::CI, &ci, 241)
            .expect("ci pe process bucket size");
        assert_eq!(ci_bucket_size.value, 0x38);
        let ci_kernel_list = lookup_entry(offset_module::CI, &ci, 246)
            .expect("ci kernel hash bucket list");
        assert_eq!((ci_kernel_list.kind, ci_kernel_list.value), (offset_slot_kind::DATA_RVA, 0xEF090));
        let ci_pe_list = lookup_entry(offset_module::CI, &ci, 247)
            .expect("ci pe process hash bucket list");
        assert_eq!((ci_pe_list.kind, ci_pe_list.value), (offset_slot_kind::DATA_RVA, 0xEF078));
        let ci_lock = lookup_entry(offset_module::CI, &ci, 248)
            .expect("ci hash cache lock");
        assert_eq!((ci_lock.kind, ci_lock.value), (offset_slot_kind::DATA_RVA, 0x470A0));
        let mut other_ci = ci;
        other_ci.time_date_stamp ^= 1;
        assert!(lookup_entry(offset_module::CI, &other_ci, 235).is_none());
    }

    #[test]
    fn builtin_26200_profile_matches_verified_layout() {
        let ntoskrnl = baseline_fingerprint(offset_module::NTOSKRNL, 26200)
            .expect("26200 ntoskrnl fingerprint");
        let ethread = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 1)
            .expect("26200 _ETHREAD size");
        assert_eq!((ethread.kind, ethread.value), (offset_slot_kind::STRUCT_SIZE, 0x798));
        let start_address = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 2)
            .expect("26200 ETHREAD StartAddress");
        assert_eq!((start_address.value, start_address.struct_size), (0x4E0, 0x798));
        for (slot_id, value, width) in [
            (3, 0x184, 1),
            (4, 0x283, 1),
            (5, 0x5A0, 4),
            (12, 0x154, 4),
            (13, 0x28C, 4),
            (14, 0x2DC, 4),
        ] {
            let slot = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, slot_id)
                .expect("26200 ETHREAD field");
            assert_eq!(
                (slot.kind, slot.value, slot.width, slot.struct_size),
                (offset_slot_kind::FIELD_OFFSET, value, width, 0x798)
            );
        }
        let size = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 123)
            .expect("26200 callback block size");
        assert_eq!((size.kind, size.value), (offset_slot_kind::STRUCT_SIZE, 0x18));
        let routine = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 124)
            .expect("26200 callback routine");
        assert_eq!((routine.value, routine.struct_size), (0x8, 0x18));
        for (slot_id, kind, value, width, struct_size) in [
            (304, offset_slot_kind::FIELD_OFFSET, 0x10, 8, 0x18),
            (305, offset_slot_kind::CODE_RVA, 0x22E0A0, 16, 0),
            (306, offset_slot_kind::CODE_RVA, 0x440910, 16, 0),
            (307, offset_slot_kind::CODE_RVA, 0x411824, 16, 0),
            (308, offset_slot_kind::FIELD_OFFSET, 0x10, 4, 0x50),
            (309, offset_slot_kind::FIELD_OFFSET, 0x40, 16, 0x50),
            (310, offset_slot_kind::CODE_RVA, 0x6F4D58, 16, 0),
            (311, offset_slot_kind::CODE_RVA, 0x973760, 16, 0),
            (312, offset_slot_kind::CODE_RVA, 0x3EFD30, 16, 0),
            (313, offset_slot_kind::CODE_RVA, 0x4185B0, 16, 0),
            (314, offset_slot_kind::STRUCT_SIZE, 0x40, 0, 0),
            (315, offset_slot_kind::FIELD_OFFSET, 0x0, 16, 0x40),
            (316, offset_slot_kind::FIELD_OFFSET, 0x10, 16, 0x40),
            (317, offset_slot_kind::FIELD_OFFSET, 0x28, 8, 0x40),
            (318, offset_slot_kind::CODE_RVA, 0x97591C, 16, 0),
            (319, offset_slot_kind::CODE_RVA, 0x9758B0, 16, 0),
            (320, offset_slot_kind::CODE_RVA, 0xAA2BF8, 16, 0),
            (321, offset_slot_kind::DATA_RVA, 0xF8C790, 8, 0),
            (322, offset_slot_kind::DATA_RVA, 0xF8C920, 8, 0),
        ] {
            let slot = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, slot_id)
                .expect("26200 callback control slot");
            assert_eq!(
                (slot.kind, slot.value, slot.width, slot.struct_size),
                (kind, value, width, struct_size),
                "26200 slot {slot_id}"
            );
        }
        let unloaded = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 130)
            .expect("26200 unloaded driver entry size");
        assert_eq!(unloaded.value, 0x28);
        let ddb = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 138)
            .expect("26200 PiDDBCache entry size");
        assert_eq!(ddb.value, 0x38);
        let cm = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 145)
            .expect("26200 registry callback context size");
        assert_eq!(cm.value, 0x50);
        let driver_extension = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 233)
            .expect("26200 driver extension size");
        assert_eq!(driver_extension.value, 0x58);
        let fs_callbacks = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 234)
            .expect("26200 FsFilterCallbacks");
        assert_eq!(fs_callbacks.value, 0x30);
        let ssdt = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 15)
            .expect("26200 KeServiceDescriptorTable");
        assert_eq!(
            (ssdt.kind, ssdt.value, ssdt.width),
            (offset_slot_kind::DATA_RVA, 0x12018C0, 0x20)
        );
        let shadow = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 16)
            .expect("26200 KeServiceDescriptorTableShadow");
        assert_eq!(
            (shadow.kind, shadow.value, shadow.width),
            (offset_slot_kind::DATA_RVA, 0xFC72C0, 0x40)
        );

        let list_entry_size = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 31)
            .expect("26200 _LIST_ENTRY size");
        assert_eq!(list_entry_size.value, 16);
        let list_flink = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 32)
            .expect("26200 _LIST_ENTRY.Flink");
        assert_eq!(
            (list_flink.kind, list_flink.value, list_flink.width, list_flink.struct_size),
            (offset_slot_kind::FIELD_OFFSET, 0, 8, 16)
        );
        let list_blink = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 52)
            .expect("26200 _LIST_ENTRY.Blink");
        assert_eq!(
            (list_blink.kind, list_blink.value, list_blink.width, list_blink.struct_size),
            (offset_slot_kind::FIELD_OFFSET, 8, 8, 16)
        );
        let object_type_size = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 274)
            .expect("26200 _OBJECT_TYPE size");
        assert_eq!(object_type_size.value, 224);
        let object_type_lock = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 278)
            .expect("26200 _OBJECT_TYPE.TypeLock");
        assert_eq!((object_type_lock.value, object_type_lock.width), (0xB8, 8));
        let object_type_callbacks = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 279)
            .expect("26200 _OBJECT_TYPE.CallbackList");
        assert_eq!((object_type_callbacks.value, object_type_callbacks.width), (0xC8, 16));
        let type_index_table = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 280)
            .expect("26200 ObTypeIndexTable");
        assert_eq!((type_index_table.kind, type_index_table.value), (offset_slot_kind::DATA_RVA, 0xFC7840));
        let callback_entry_size = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 290)
            .expect("26200 _OB_CALLBACK_ENTRY size");
        assert_eq!(callback_entry_size.value, 64);
        let callback_flags = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 293)
            .expect("26200 _OB_CALLBACK_ENTRY.Flags");
        assert_eq!((callback_flags.value, callback_flags.width), (0x14, 4));
        let registration_block = lookup_entry(offset_module::NTOSKRNL, &ntoskrnl, 299)
            .expect("26200 callback registration block size");
        assert_eq!(registration_block.value, 32);

        let netio = baseline_fingerprint(offset_module::NETIO, 26200)
            .expect("26200 netio fingerprint");
        let global = lookup_entry(offset_module::NETIO, &netio, 153)
            .expect("26200 gWfpGlobal");
        assert_eq!((global.kind, global.value), (offset_slot_kind::DATA_RVA, 0x94AF0));
        let wfp = lookup_entry(offset_module::NETIO, &netio, 154)
            .expect("26200 WFP global size");
        assert_eq!(wfp.value, 0x700);
        let callout_table = lookup_entry(offset_module::NETIO, &netio, 156)
            .expect("26200 WFP callout table");
        assert_eq!((callout_table.value, callout_table.struct_size), (0x1A0, 0x700));
        let fast_classify = lookup_entry(offset_module::NETIO, &netio, 163)
            .expect("26200 WFP fast classify");
        assert_eq!((fast_classify.value, fast_classify.struct_size), (0x28, 0x60));

        let win32kbase = baseline_fingerprint(offset_module::WIN32KBASE, 26200)
            .expect("26200 win32kbase fingerprint");
        let handle_type = lookup_entry(offset_module::WIN32KBASE, &win32kbase, 229)
            .expect("26200 handle type size");
        assert_eq!(handle_type.value, 0x18);
        let type_flags = lookup_entry(offset_module::WIN32KBASE, &win32kbase, 231)
            .expect("26200 handle type flags");
        assert_eq!((type_flags.value, type_flags.width), (0xC, 2));
        let gahti = lookup_entry(offset_module::WIN32KBASE, &win32kbase, 232)
            .expect("26200 gahti");
        assert_eq!((gahti.kind, gahti.value), (offset_slot_kind::DATA_RVA, 0x2444C0));

        let win32kfull = baseline_fingerprint(offset_module::WIN32KFULL, 26200)
            .expect("26200 win32kfull fingerprint");
        let iat = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 166)
            .expect("26200 session-state import");
        assert_eq!((iat.kind, iat.value), (offset_slot_kind::DATA_RVA, 0x3BA070));
        let session_size = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 167)
            .expect("26200 session state size");
        assert_eq!(session_size.value, 0x11B08);
        let hotkey_buckets = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 168)
            .expect("26200 hotkey buckets");
        assert_eq!((hotkey_buckets.value, hotkey_buckets.struct_size), (0x3290, 0x11B08));
        let timer_list = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 180)
            .expect("26200 window timer list");
        assert_eq!(timer_list.value, 0xE150);
        let event_list = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 181)
            .expect("26200 event hook list");
        assert_eq!(event_list.value, 0x114D0);
        let process_info = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 182)
            .expect("26200 process info size");
        assert_eq!(process_info.value, 0x4C0);
        let module_bases = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 183)
            .expect("26200 process module bases");
        assert_eq!((module_bases.value, module_bases.struct_size), (0x1A0, 0x4C0));
        let thread_info = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 184)
            .expect("26200 thread info size");
        assert_eq!(thread_info.value, 0x700);
        let hook_chains = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 187)
            .expect("26200 thread hook chains");
        assert_eq!((hook_chains.value, hook_chains.struct_size), (0x3C0, 0x700));
        let hook_table = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 188)
            .expect("26200 hook table size");
        assert_eq!(hook_table.value, 0xF0);
        let hook_proc = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 195)
            .expect("26200 hook proc offset");
        assert_eq!((hook_proc.value, hook_proc.struct_size), (0x38, 0x68));
        let event_hook = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 199)
            .expect("26200 event hook size");
        assert_eq!(event_hook.value, 0x50);
        let timer_size = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 210)
            .expect("26200 timer size");
        assert_eq!(timer_size.value, 0x90);
        let timer_proc = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 212)
            .expect("26200 timer proc");
        assert_eq!((timer_proc.value, timer_proc.struct_size), (0x20, 0x90));
        let handle_max = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 216)
            .expect("26200 handle max index");
        assert_eq!((handle_max.value, handle_max.struct_size), (0x4DF8, 0x11B08));
        let handle_entry_array = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 219)
            .expect("26200 handle entry array");
        assert_eq!(handle_entry_array.value, 0x4E40);
        let handle_stride = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 220)
            .expect("26200 handle entry stride");
        assert_eq!(handle_stride.value, 0x4E48);
        let handle_entry = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 221)
            .expect("26200 handle entry size");
        assert_eq!(handle_entry.value, 0x20);
        let handle_owner = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 222)
            .expect("26200 handle entry owner");
        assert_eq!((handle_owner.value, handle_owner.struct_size), (0x8, 0x20));
        let handle_data = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 226)
            .expect("26200 handle data size");
        assert_eq!(handle_data.value, 0x28);
        let handle_data_owner = lookup_entry(offset_module::WIN32KFULL, &win32kfull, 228)
            .expect("26200 handle data owner");
        assert_eq!((handle_data_owner.value, handle_data_owner.struct_size), (0x8, 0x28));

        let mut wrong_build_fp = win32kfull;
        wrong_build_fp.time_date_stamp ^= 1;
        assert!(lookup_entry(offset_module::WIN32KFULL, &wrong_build_fp, 167).is_none());

        let ci = baseline_fingerprint(offset_module::CI, 26200)
            .expect("26200 ci fingerprint");
        let ci_entry_size = lookup_entry(offset_module::CI, &ci, 235)
            .expect("26200 ci hash bucket entry size");
        assert_eq!((ci_entry_size.kind, ci_entry_size.value), (offset_slot_kind::STRUCT_SIZE, 0x48));
        let ci_next = lookup_entry(offset_module::CI, &ci, 236)
            .expect("26200 ci hash bucket next");
        assert_eq!((ci_next.value, ci_next.width, ci_next.struct_size), (0, 8, 0x48));
        let ci_name_length = lookup_entry(offset_module::CI, &ci, 237)
            .expect("26200 ci hash bucket name length");
        assert_eq!((ci_name_length.value, ci_name_length.width), (8, 2));
        let ci_name_buffer = lookup_entry(offset_module::CI, &ci, 238)
            .expect("26200 ci hash bucket name buffer");
        assert_eq!((ci_name_buffer.value, ci_name_buffer.width), (0x10, 8));
        let ci_hash = lookup_entry(offset_module::CI, &ci, 239)
            .expect("26200 ci cert hash");
        assert_eq!((ci_hash.value, ci_hash.width), (0x18, 20));
        let ci_flags = lookup_entry(offset_module::CI, &ci, 240)
            .expect("26200 ci hash bucket flags");
        assert_eq!((ci_flags.value, ci_flags.width), (0x40, 4));
        let ci_bucket_size = lookup_entry(offset_module::CI, &ci, 241)
            .expect("26200 ci pe process hash bucket size");
        assert_eq!(ci_bucket_size.value, 0x38);
        let ci_bucket_next = lookup_entry(offset_module::CI, &ci, 242)
            .expect("26200 ci pe process bucket next");
        assert_eq!((ci_bucket_next.value, ci_bucket_next.width), (0, 8));
        let ci_bucket_pid = lookup_entry(offset_module::CI, &ci, 243)
            .expect("26200 ci pe process bucket pid");
        assert_eq!((ci_bucket_pid.value, ci_bucket_pid.width), (8, 8));
        let ci_bucket_entries = lookup_entry(offset_module::CI, &ci, 244)
            .expect("26200 ci pe process bucket entry list");
        assert_eq!((ci_bucket_entries.value, ci_bucket_entries.width), (0x18, 8));
        let ci_bucket_count = lookup_entry(offset_module::CI, &ci, 245)
            .expect("26200 ci pe process bucket entry count");
        assert_eq!((ci_bucket_count.value, ci_bucket_count.width), (0x20, 4));
        let ci_kernel_list = lookup_entry(offset_module::CI, &ci, 246)
            .expect("26200 ci kernel hash bucket list");
        assert_eq!((ci_kernel_list.kind, ci_kernel_list.value), (offset_slot_kind::DATA_RVA, 0xEB090));
        let ci_pe_list = lookup_entry(offset_module::CI, &ci, 247)
            .expect("26200 ci pe process hash bucket list");
        assert_eq!((ci_pe_list.kind, ci_pe_list.value), (offset_slot_kind::DATA_RVA, 0xEB078));
        let ci_lock = lookup_entry(offset_module::CI, &ci, 248)
            .expect("26200 ci hash cache lock");
        assert_eq!((ci_lock.kind, ci_lock.value), (offset_slot_kind::DATA_RVA, 0x46080));
        let mut other_ci = ci;
        other_ci.time_date_stamp ^= 1;
        assert!(lookup_entry(offset_module::CI, &other_ci, 235).is_none());
    }
    #[test]
    fn embedded_snapshots_are_complete_v2_with_provenance() {
        let builds = known_builds();
        assert!(builds.contains(&26200));
        assert!(builds.contains(&26300));
        assert!(
            builds.windows(2).all(|pair| pair[0] < pair[1]),
            "known builds must be sorted and unique: {builds:?}"
        );
        let manifest = super::super::manifest::OffsetManifest::static_manifest()
            .expect("static manifest");
        for source in BUILTIN_SOURCES {
            let build = parse_build_file(source.text)
                .unwrap_or_else(|error| panic!("{}: {error}", source.name));
            assert_eq!(build.snapshots.len(), 7, "{}", source.name);
            for snapshot in &build.snapshots {
                let declared = manifest
                    .module_descriptors(snapshot.module_id)
                    .count();
                assert_eq!(
                    snapshot.entries.len() + snapshot.optional_missing.len(),
                    declared,
                    "module {} complete",
                    snapshot.module_id
                );
                let info = snapshot_info(snapshot.module_id, &snapshot.fingerprint)
                    .expect("snapshot_info");
                assert_eq!(info.entry_count, snapshot.entries.len());
                assert_eq!(
                    info.source_pdb + info.source_private,
                    snapshot.entries.len()
                );
                assert_eq!(info.declared_slots, declared);
            }
        }
    }

    #[test]
    fn schema_v1_snapshot_is_rejected() {
        let source = &BUILTIN_SOURCES[0];
        let text = source
            .text
            .replace("\"schema_version\": 2", "\"schema_version\": 1");
        let error = match parse_build_file(&text) {
            Ok(_) => panic!("schema v1 must be rejected"),
            Err(error) => error,
        };
        assert!(error.contains("unsupported kernel-offsets schema version"));
    }

    fn embedded_26300_text() -> &'static str {
        BUILTIN_SOURCES
            .iter()
            .find(|source| source.name.ends_with("26300.json"))
            .expect("embedded 26300 snapshot")
            .text
    }

    #[test]
    fn remote_snapshot_download_validates_and_writes_cache() {
        let source = embedded_26300_text();
        let dir = tempfile::tempdir().expect("tempdir");
        let build = fetch_and_cache_build(26300, dir.path(), |url| {
            assert_eq!(url, snapshot_url(26300));
            Ok(Some(source.to_owned()))
        })
        .expect("fetch snapshot")
        .expect("snapshot present");
        assert_eq!(build.os_build, 26300);
        assert!(dir.path().join("26300.json").is_file());

        let loaded = load_cached_builds_from_dir(dir.path());
        assert_eq!(loaded.len(), 1);
        let fingerprint = baseline_fingerprint(offset_module::NTOSKRNL, 26300)
            .expect("26300 ntoskrnl fingerprint");
        let (loaded_build, snapshot) =
            find_snapshot_in(&loaded, offset_module::NTOSKRNL, &fingerprint)
                .expect("cached snapshot lookup");
        let info = snapshot_info_from(
            loaded_build.os_build,
            loaded_build.name.clone(),
            snapshot,
            true,
        );
        assert!(info.cached);
        assert!(info.entry_count > 0);
        assert!(!snapshot_info(offset_module::NTOSKRNL, &fingerprint)
            .expect("builtin snapshot info")
            .cached);
    }

    #[test]
    fn remote_snapshot_download_rejects_mismatched_build_and_missing_is_none() {
        let source = embedded_26300_text();
        let dir = tempfile::tempdir().expect("tempdir");
        let error = fetch_and_cache_build(26100, dir.path(), |_| Ok(Some(source.to_owned())))
            .expect_err("mismatched build must be rejected");
        assert!(error.contains("build mismatch"));
        assert!(!dir.path().join("26100.json").exists());

        let missing = fetch_and_cache_build(26100, dir.path(), |_| Ok(None))
            .expect("HTTP 404 is not an error");
        assert!(missing.is_none());
    }

    #[test]
    fn cached_snapshot_loader_skips_invalid_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("99999.json"), b"{not json").unwrap();
        std::fs::write(dir.path().join("notes.txt"), b"ignored").unwrap();
        std::fs::write(dir.path().join("26300.json"), embedded_26300_text()).unwrap();
        let loaded = load_cached_builds_from_dir(dir.path());
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].os_build, 26300);
    }

    #[test]
    fn snapshot_cache_directory_is_under_appdata() {
        assert!(cache_dir().ends_with(Path::new("OpenSysView").join("kernel-offsets")));
    }

    #[test]
    fn cached_snapshot_takes_precedence_over_builtin() {
        let fingerprint = baseline_fingerprint(offset_module::NTOSKRNL, 26300)
            .expect("26300 ntoskrnl fingerprint");
        let mut cached = parse_build_file(embedded_26300_text()).expect("cached build");
        let snapshot = cached
            .snapshots
            .iter_mut()
            .find(|snapshot| {
                snapshot.module_id == offset_module::NTOSKRNL
                    && snapshot.fingerprint == fingerprint
            })
            .expect("cached ntoskrnl snapshot");
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.slot_id == 1)
            .expect("slot 1");
        let cached_value = entry.value ^ 0x10;
        entry.value = cached_value;
        let builtin_value = lookup_entry_in_tables(
            &BUILTIN_TABLES.builds,
            &BUILTIN_TABLES.builds,
            offset_module::NTOSKRNL,
            &fingerprint,
            1,
        )
        .expect("builtin entry")
        .value;
        assert_ne!(cached_value, builtin_value);
        let resolved = lookup_entry_in_tables(
            &[cached],
            &BUILTIN_TABLES.builds,
            offset_module::NTOSKRNL,
            &fingerprint,
            1,
        )
        .expect("cached entry");
        assert_eq!(resolved.value, cached_value);
    }

}
