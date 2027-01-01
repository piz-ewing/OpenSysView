pub(crate) mod baseline;
pub(crate) mod builtin;
pub(crate) mod manifest;
pub(crate) mod report;
pub(crate) mod resolver;
pub(crate) mod status;

use crate::application::error::KernelError;
use opensysview_proto::{
    binding_digest, capability, BindOffsetEntry, HelloResponse, OffsetModuleContext,
};
use report::{ResolutionReport, ResolutionSource, SlotFailure, SlotResolution};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

pub(crate) use manifest::OffsetManifest;

const NEGATIVE_RESOLUTION_TTL: Duration = Duration::from_secs(300);

static MANIFEST_CACHE: LazyLock<Mutex<Option<OffsetManifest>>> = LazyLock::new(|| Mutex::new(None));
static CONTEXT_CACHE: LazyLock<Mutex<Vec<OffsetModuleContext>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static LAST_OS_BUILD: AtomicU32 = AtomicU32::new(0);
static CONNECTION_EPOCH: AtomicU64 = AtomicU64::new(1);
static BOUND_MODULES: LazyLock<Mutex<HashMap<u32, BoundBinding>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static MANIFEST_LOAD_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static CONTEXT_LOAD_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static MODULE_RESOLVE_LOCKS: LazyLock<Mutex<HashMap<u32, Weak<Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static RESOLUTION_CACHE: LazyLock<Mutex<HashMap<ResolutionKey, CachedResolution>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ResolutionKey {
    module_id: u32,
    schema_version: u32,
    manifest_version: u32,
    descriptor_count: u32,
    manifest_signature: u64,
    size_of_image: u32,
    time_date_stamp: u32,
    check_sum: u32,
    pdb_guid: [u8; 16],
    pdb_age: u32,
    pdb_name_len: u16,
    reserved: u16,
    pdb_name: [u8; 64],
}

impl ResolutionKey {
    fn new(module_id: u32, manifest: &OffsetManifest, fingerprint: &opensysview_proto::ModuleFingerprint) -> Self {
        Self {
            module_id,
            schema_version: manifest.header.schema_version,
            manifest_version: manifest.header.manifest_version,
            descriptor_count: manifest.header.descriptor_count,
            manifest_signature: manifest.signature(),
            size_of_image: fingerprint.size_of_image,
            time_date_stamp: fingerprint.time_date_stamp,
            check_sum: fingerprint.check_sum,
            pdb_guid: fingerprint.pdb_guid,
            pdb_age: fingerprint.pdb_age,
            pdb_name_len: fingerprint.pdb_name_len,
            reserved: fingerprint.reserved,
            pdb_name: fingerprint.pdb_name,
        }
    }
}

#[derive(Clone)]
enum CachedFailureKind {
    OffsetUnresolved,
    Protocol,
}

impl CachedFailureKind {
    fn into_error(self, message: String) -> KernelError {
        match self {
            Self::OffsetUnresolved => KernelError::OffsetUnresolved(message),
            Self::Protocol => KernelError::Protocol(message),
        }
    }
}

#[derive(Clone)]
enum CachedResolution {
    Success {
        entries: Vec<BindOffsetEntry>,
        digest: [u8; 32],
    },
    Failure {
        kind: CachedFailureKind,
        message: String,
        expires_at: Instant,
    },
}

fn module_resolve_lock(module_id: u32) -> Arc<Mutex<()>> {
    let mut guard = MODULE_RESOLVE_LOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(lock) = guard.get(&module_id).and_then(Weak::upgrade) {
        return lock;
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let lock = Arc::new(Mutex::new(()));
    guard.insert(module_id, Arc::downgrade(&lock));
    lock
}

fn failure_kind(error: &KernelError) -> Option<CachedFailureKind> {
    match error {
        KernelError::OffsetUnresolved(_) => Some(CachedFailureKind::OffsetUnresolved),
        KernelError::Protocol(_) => Some(CachedFailureKind::Protocol),
        _ => None,
    }
}

fn cache_resolution_failure(key: ResolutionKey, error: &KernelError) {
    let Some(kind) = failure_kind(error) else {
        return;
    };
    let message = error.to_string();
    let expires_at = Instant::now() + NEGATIVE_RESOLUTION_TTL;
    RESOLUTION_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            key,
            CachedResolution::Failure {
                kind,
                message,
                expires_at,
            },
        );
}

fn cache_resolution_success(
    key: ResolutionKey,
    entries: Vec<BindOffsetEntry>,
    digest: [u8; 32],
) {
    RESOLUTION_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key, CachedResolution::Success { entries, digest });
}

fn lookup_resolution_cache(key: &ResolutionKey) -> Option<CachedResolution> {
    let mut cache = RESOLUTION_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match cache.get(key) {
        Some(CachedResolution::Failure { expires_at, .. })
            if Instant::now() >= *expires_at =>
        {
            cache.remove(key);
            None
        }
        Some(cached) => Some(cached.clone()),
        None => None,
    }
}

#[derive(Clone)]
struct BoundBinding {
    epoch: u64,
    generation: u32,
    digest: [u8; 32],
    slots: HashMap<u32, u32>,
}

fn current_connection_epoch() -> u64 {
    CONNECTION_EPOCH.load(Ordering::Acquire)
}

fn context_matches_binding(
    module_id: u32,
    binding: &BoundBinding,
    context: &OffsetModuleContext,
) -> bool {
    context.module_id == module_id
        && context.status == opensysview_proto::module_offset_status::LOADED
        && context.binding_state == 1
        && context.binding_digest == binding.digest
        && context.binding_generation == binding.generation
}

fn update_cached_context_binding(module_id: u32, digest: [u8; 32], generation: u32) {
    let mut contexts = CONTEXT_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(context) = contexts
        .iter_mut()
        .find(|context| context.module_id == module_id)
    {
        context.binding_state = 1;
        context.binding_digest = digest;
        context.binding_generation = generation;
    }
}

fn store_bound_offsets(
    module_id: u32,
    entries: &[BindOffsetEntry],
    digest: [u8; 32],
    generation: u32,
) {
    let slots = entries
        .iter()
        .map(|entry| (entry.slot_id, entry.value))
        .collect();
    let epoch = current_connection_epoch();
    BOUND_MODULES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            module_id,
            BoundBinding {
                epoch,
                generation,
                digest,
                slots,
            },
        );
    update_cached_context_binding(module_id, digest, generation);
}

fn clear_module_bound_offsets(module_id: u32) {
    BOUND_MODULES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&module_id);
}

fn cached_binding_valid(module_id: u32) -> bool {
    let Some((epoch, generation, digest)) = BOUND_MODULES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&module_id)
        .map(|binding| (binding.epoch, binding.generation, binding.digest))
    else {
        return false;
    };
    let valid = epoch == current_connection_epoch()
        && CONTEXT_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .any(|context| {
                context.module_id == module_id
                    && context.status == opensysview_proto::module_offset_status::LOADED
                    && context.binding_state == 1
                    && context.binding_digest == digest
                    && context.binding_generation == generation
            });
    if !valid {
        clear_module_bound_offsets(module_id);
    }
    valid
}

fn reconcile_binding_cache(contexts: &[OffsetModuleContext]) {
    let epoch = current_connection_epoch();
    BOUND_MODULES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|module_id, binding| {
            binding.epoch == epoch
                && contexts.iter().any(|context| {
                    context_matches_binding(*module_id, binding, context)
                })
        });
}

pub(crate) fn validated_bound_slot_offset(module_id: u32, slot_id: u32) -> Option<u32> {
    if !cached_binding_valid(module_id) {
        return None;
    }
    BOUND_MODULES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&module_id)
        .and_then(|binding| binding.slots.get(&slot_id))
        .copied()
}

fn invalidate_connection_caches() {
    CONNECTION_EPOCH.fetch_add(1, Ordering::AcqRel);
    BOUND_MODULES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    CONTEXT_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    RESOLUTION_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|_, cached| matches!(cached, CachedResolution::Success { .. }));
}

pub(crate) fn clear_bound_offsets() {
    invalidate_connection_caches();
}

pub(crate) fn invalidate_snapshot_resolution_cache() {
    RESOLUTION_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
    BOUND_MODULES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

pub(crate) fn record_os_build(os_build: u32) {
    if os_build != 0 {
        LAST_OS_BUILD.store(os_build, Ordering::Release);
    }
}

pub(crate) fn supports_offset_manifest(hello: &HelloResponse) -> bool {
    hello.capabilities & capability::OFFSET_MANIFEST != 0
}

pub(crate) fn refresh_manifest_from_driver() -> Result<OffsetManifest, KernelError> {
    let (header, descriptors) = crate::windows::kernel::driver_control::with_driver(|driver| driver.query_offset_manifest())?;
    let manifest = manifest::OffsetManifest::from_parts(header, descriptors)
        .map_err(|error| KernelError::Protocol(error.to_string()))?;
    *MANIFEST_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(manifest.clone());
    Ok(manifest)
}

pub(crate) fn cached_manifest() -> Option<OffsetManifest> {
    MANIFEST_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

pub(crate) fn refresh_context_from_driver() -> Result<Vec<OffsetModuleContext>, KernelError> {
    let ids: Vec<u32> = manifest::auto_resolve_module_ids().collect();
    let mask = manifest::module_mask_for_ids(&ids);
    let (header, contexts) = crate::windows::kernel::driver_control::with_driver(|driver| driver.query_offset_context(mask))?;
    if header.reserved != 0 {
        return Err(KernelError::Protocol("offset context header reserved != 0".into()));
    }
    LAST_OS_BUILD.store(header.os_build, Ordering::Release);
    if let Some(manifest) = cached_manifest()
        && header.schema_version != manifest.header.schema_version
    {
        return Err(KernelError::Protocol("offset context schema mismatch".into()));
    }
    *CONTEXT_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = contexts.clone();
    reconcile_binding_cache(&contexts);
    Ok(contexts)
}

pub(crate) fn cached_contexts() -> Vec<OffsetModuleContext> {
    CONTEXT_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

pub(crate) fn current_os_build() -> Option<u32> {
    match LAST_OS_BUILD.load(Ordering::Acquire) {
        0 => None,
        value => Some(value),
    }
}

fn ensure_manifest_loaded() -> Result<OffsetManifest, KernelError> {
    if let Some(manifest) = cached_manifest() {
        return Ok(manifest);
    }
    let _guard = MANIFEST_LOAD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(manifest) = cached_manifest() {
        return Ok(manifest);
    }
    refresh_manifest_from_driver()
}

fn context_for_module(module_id: u32) -> Result<OffsetModuleContext, KernelError> {
    let cached = cached_contexts();
    if let Some(context) = cached
        .iter()
        .find(|context| {
            context.module_id == module_id
                && context.status == opensysview_proto::module_offset_status::LOADED
        })
        .cloned()
    {
        return Ok(context);
    }
    let _guard = CONTEXT_LOAD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let contexts = refresh_context_from_driver()?;
    contexts
        .into_iter()
        .find(|context| context.module_id == module_id)
        .ok_or_else(|| {
            KernelError::OffsetUnresolved(format!(
                "{} offset context missing",
                manifest::module_name(module_id)
            ))
        })
}

/// Called after a successful port connection; pulls the manifest/context for diagnostics.
/// Phase A intentionally does not consume any slot for business features.
pub(crate) fn on_driver_connected() {
    clear_bound_offsets();
    let Some(hello) = crate::windows::kernel::driver_control::hello_info() else {
        return;
    };
    if !supports_offset_manifest(&hello)
        || hello.capabilities & capability::OFFSET_BINDING == 0
    {
        log::debug!("driver does not advertise all offset capabilities");
        return;
    }
    match refresh_manifest_from_driver() {
        Ok(manifest) => {
            log::info!(
                "Offset manifest loaded: format={} version={} schema={} descriptors={}",
                manifest.header.manifest_format_version,
                manifest.header.manifest_version,
                manifest.header.schema_version,
                manifest.descriptors.len()
            );
            match refresh_context_from_driver() {
                Ok(contexts) => {
                    for context in contexts {
                        log::info!(
                            "Offset context module={} status={} schema={} bound={} gen={} entries={}",
                            manifest::module_name(context.module_id),
                            context.status,
                            context.schema_version,
                            context.binding_state,
                            context.binding_generation,
                            context.bound_entry_count
                        );
                    }
                }
                Err(error) => log::warn!("offset context query failed: {error}"),
            }
        }
        Err(error) => log::warn!("offset manifest query failed: {error}"),
    }
}

#[derive(Debug)]
pub(crate) enum BindOutcome {
    Bound,
    AlreadyBound,
}

fn resolve_module_slots(
    module_id: u32,
    manifest: &OffsetManifest,
    context: &OffsetModuleContext,
) -> Result<(Vec<BindOffsetEntry>, ResolutionReport), KernelError> {
    let mut descriptors: Vec<_> = manifest.module_descriptors(module_id).copied().collect();
    descriptors.sort_by_key(|descriptor| descriptor.slot_id);
    let mut entries = Vec::new();
    let mut slots = Vec::with_capacity(descriptors.len());
    for descriptor in descriptors {
        let optional =
            descriptor.flags & opensysview_proto::offset_slot_flags::OPTIONAL != 0;
        let mut attempts: Vec<(ResolutionSource, String)> = Vec::new();
        let source;
        let value;
        let failure;
        if let Some(entry) =
            builtin::lookup_entry(module_id, &context.fingerprint, descriptor.slot_id)
        {
            match resolver::validate_local_entry(manifest, module_id, &entry) {
                Ok(()) => {
                    attempts.push((
                        ResolutionSource::BuiltinTable,
                        format!("value=0x{:X}", entry.value),
                    ));
                    source = Some(ResolutionSource::BuiltinTable);
                    value = Some(entry.value);
                    failure = None;
                    entries.push(entry);
                }
                Err(detail) => {
                    attempts.push((
                        ResolutionSource::BuiltinTable,
                        format!("invalid entry: {detail}"),
                    ));
                    source = None;
                    value = None;
                    failure = Some(SlotFailure::InvalidValue(detail));
                }
            }
        } else {
            attempts.push((ResolutionSource::BuiltinTable, "not covered".into()));
            source = None;
            value = None;
            failure = Some(SlotFailure::BuiltinNotCovered);
        }
        slots.push(SlotResolution {
            slot_id: descriptor.slot_id,
            kind: descriptor.kind,
            optional,
            source,
            value,
            failure,
            attempts,
        });
    }
    slots.sort_by_key(|slot| slot.slot_id);
    entries.sort_unstable_by_key(|entry| entry.slot_id);
    for index in 1..entries.len() {
        if entries[index - 1].slot_id >= entries[index].slot_id {
            return Err(KernelError::Protocol("duplicate local offset slot".into()));
        }
    }
    let report = ResolutionReport { module_id, slots };
    Ok((entries, report))
}

fn validate_required_slot_policy(report: &ResolutionReport) -> Result<(), KernelError> {
    let groups = manifest::required_slot_groups(report.module_id);
    if groups.is_empty() {
        if report
            .slots
            .iter()
            .any(|slot| slot.is_resolved() && !slot.optional)
        {
            return Ok(());
        }
        return Err(KernelError::OffsetUnresolved(format!(
            "{}: resolved slots contain no required slot",
            report.summary()
        )));
    }
    let (present, missing_slots, missing_groups) = report.required_policy_status();
    if !present {
        return Err(KernelError::OffsetUnresolved(format!(
            "{}: required functional slot policy is not covered",
            report.summary()
        )));
    }
    if !missing_slots.is_empty() {
        return Err(KernelError::OffsetUnresolved(format!(
            "{}: required functional slots unresolved: {:?} groups={:?}",
            report.summary(),
            missing_slots,
            missing_groups
        )));
    }
    Ok(())
}

fn validate_resolution_report(
    report: &ResolutionReport,
    entry_count: usize,
) -> Result<(), KernelError> {
    let missing_required = report.missing_required_slots();
    if !missing_required.is_empty() {
        return Err(KernelError::OffsetUnresolved(format!(
            "{}: {} required slots unresolved",
            report.summary(),
            missing_required.len()
        )));
    }
    if entry_count == 0 {
        return Err(KernelError::OffsetUnresolved(format!(
            "{}: no slots resolved",
            report.summary()
        )));
    }
    let resolved: Vec<&SlotResolution> = report
        .slots
        .iter()
        .filter(|slot| slot.is_resolved())
        .collect();
    if resolved.len() == 1 && resolved[0].optional {
        return Err(KernelError::OffsetUnresolved(format!(
            "{}: a single optional slot cannot satisfy binding requirements",
            report.summary()
        )));
    }
    validate_required_slot_policy(report)
}

fn bind_resolved_entries(
    module_id: u32,
    manifest: &OffsetManifest,
    context: &OffsetModuleContext,
    entries: &[BindOffsetEntry],
    digest: [u8; 32],
) -> Result<BindOutcome, KernelError> {
    if context.binding_state == 1
        && context.schema_version == manifest.header.schema_version
        && context.binding_digest == digest
    {
        store_bound_offsets(module_id, entries, digest, context.binding_generation);
        return Ok(BindOutcome::AlreadyBound);
    }
    let response = crate::windows::kernel::driver_control::with_driver(|driver| {
        driver.bind_module_offsets(
            module_id,
            manifest.header.schema_version,
            &context.fingerprint,
            entries,
        )
    })?;
    log::info!(
        "Kernel offsets bound: module={} entries={} generation={}",
        manifest::module_name(module_id),
        response.accepted_count,
        response.binding_generation
    );
    store_bound_offsets(
        module_id,
        entries,
        digest,
        response.binding_generation,
    );
    Ok(BindOutcome::Bound)
}

pub(crate) fn resolve_and_bind_module(
    module_id: u32,
    manifest: &OffsetManifest,
    context: &OffsetModuleContext,
) -> Result<BindOutcome, KernelError> {
    if context.status != opensysview_proto::module_offset_status::LOADED {
        return Err(KernelError::OffsetUnresolved(format!(
            "{} offset context unavailable (status={})",
            manifest::module_name(module_id),
            context.status
        )));
    }
    if context.schema_version != manifest.header.schema_version {
        return Err(KernelError::Protocol("offset schema version mismatch".into()));
    }
    let key = ResolutionKey::new(module_id, manifest, &context.fingerprint);
    if let Some(cached) = lookup_resolution_cache(&key) {
        return match cached {
            CachedResolution::Success { entries, digest } => {
                bind_resolved_entries(module_id, manifest, context, &entries, digest)
            }
            CachedResolution::Failure {
                kind, message, ..
            } => Err(kind.into_error(message)),
        };
    }
    let (entries, report) = match resolve_module_slots(module_id, manifest, context) {
        Ok(result) => result,
        Err(error) => {
            log::error!(
                "Offset slot resolution failed for module={}: {error}",
                manifest::module_name(module_id)
            );
            cache_resolution_failure(key, &error);
            return Err(error);
        }
    };
    report.log();
    if let Err(error) = validate_resolution_report(&report, entries.len()) {
        cache_resolution_failure(key, &error);
        return Err(error);
    }
    let digest = binding_digest(
        module_id,
        manifest.header.schema_version,
        &context.fingerprint,
        &entries,
    );
    cache_resolution_success(key, entries.clone(), digest);
    bind_resolved_entries(module_id, manifest, context, &entries, digest)
}

pub(crate) fn ensure_module_offsets(module_id: u32) -> Result<BindOutcome, KernelError> {
    if cached_binding_valid(module_id) {
        return Ok(BindOutcome::AlreadyBound);
    }
    let lock = module_resolve_lock(module_id);
    let _guard = lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if cached_binding_valid(module_id) {
        return Ok(BindOutcome::AlreadyBound);
    }
    let manifest = ensure_manifest_loaded()?;
    let context = context_for_module(module_id)?;
    resolve_and_bind_module(module_id, &manifest, &context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opensysview_proto::{
        offset_module, offset_slot_flags, offset_slot_kind, OffsetManifestHeader,
        OffsetSlotDescriptor, OFFSET_MANIFEST_FORMAT_VERSION, OFFSET_SCHEMA_VERSION,
        OFFSET_SLOT_DESCRIPTOR_SIZE,
    };

    fn name<const N: usize>(value: &str) -> [u8; N] {
        let mut bytes = [0u8; N];
        bytes[..value.len()].copy_from_slice(value.as_bytes());
        bytes
    }

    fn descriptor(
        slot_id: u32,
        module_id: u32,
        kind: u32,
        width: u32,
        parent: u32,
        flags: u32,
        type_name: &str,
        symbol_name: &str,
    ) -> OffsetSlotDescriptor {
        OffsetSlotDescriptor {
            slot_id,
            module_id,
            kind,
            expected_width: width,
            parent_slot_id: parent,
            flags,
            type_name: name(type_name),
            symbol_name: name(symbol_name),
        }
    }

    fn header(count: u32) -> OffsetManifestHeader {
        OffsetManifestHeader {
            manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
            manifest_version: 1,
            schema_version: OFFSET_SCHEMA_VERSION,
            descriptor_count: count,
            descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
            reserved: 0,
        }
    }

    #[test]
    fn manifest_parses_etheread_descriptors_and_lookup() {
        let descriptors = vec![
            descriptor(1, 1, offset_slot_kind::STRUCT_SIZE, 0, 0, 0, "_ETHREAD", ""),
            descriptor(
                2,
                1,
                offset_slot_kind::FIELD_OFFSET,
                8,
                1,
                0,
                "_ETHREAD",
                "StartAddress",
            ),
        ];
        let manifest = OffsetManifest::from_parts(header(2), descriptors).expect("valid manifest");
        assert_eq!(
            manifest.descriptor_by_slot(1, 2).map(|d| d.expected_width),
            Some(8)
        );
        assert_eq!(manifest.descriptor_by_slot(1, 1).map(|d| d.kind), Some(offset_slot_kind::STRUCT_SIZE));
    }

    #[test]
    fn manifest_rejects_bad_parent_and_duplicate_slot() {
        let bad_parent = vec![descriptor(
            2,
            1,
            offset_slot_kind::FIELD_OFFSET,
            8,
            9,
            0,
            "_ETHREAD",
            "StartAddress",
        )];
        assert!(OffsetManifest::from_parts(header(1), bad_parent).is_err());

        let duplicate = vec![
            descriptor(1, 1, offset_slot_kind::STRUCT_SIZE, 0, 0, 0, "_ETHREAD", ""),
            descriptor(1, 1, offset_slot_kind::STRUCT_SIZE, 0, 0, 0, "_KTHREAD", ""),
        ];
        assert!(OffsetManifest::from_parts(header(2), duplicate).is_err());
    }

    #[test]
    fn manifest_accepts_decorated_rva_symbol_names() {
        let descriptors = vec![descriptor(
            1,
            offset_module::NDIS,
            offset_slot_kind::DATA_RVA,
            8,
            0,
            offset_slot_flags::OPTIONAL,
            "",
            "?ndisGlobalFilterList@@3PEAU_NDIS_FILTER_BLOCK@@EA",
        )];
        let manifest =
            OffsetManifest::from_parts(header(1), descriptors).expect("decorated symbol");
        assert!(manifest.descriptor_by_slot(offset_module::NDIS, 1).is_some());
    }

    #[test]
    fn manifest_rejects_unknown_slot_flags() {
        let bad = vec![descriptor(
            1,
            1,
            offset_slot_kind::STRUCT_SIZE,
            0,
            0,
            1 << 1,
            "_ETHREAD",
            "",
        )];
        assert!(OffsetManifest::from_parts(header(1), bad).is_err());
    }

    fn test_context(module_id: u32) -> OffsetModuleContext {
        OffsetModuleContext {
            module_id,
            status: opensysview_proto::module_offset_status::LOADED,
            schema_version: OFFSET_SCHEMA_VERSION,
            ..Default::default()
        }
    }

    #[test]
    fn runtime_resolution_uses_builtin_snapshot_without_pdb() {
        use crate::windows::kernel::offsets::builtin::baseline_fingerprint;
        let manifest = OffsetManifest::static_manifest().expect("static manifest");
        let mut context = test_context(offset_module::NTOSKRNL);
        context.fingerprint = baseline_fingerprint(offset_module::NTOSKRNL, 26300)
            .expect("baseline ntoskrnl fingerprint");
        let (entries, report) =
            resolve_module_slots(offset_module::NTOSKRNL, &manifest, &context)
                .expect("resolve slots");
        assert_eq!(entries.len(), 171);
        assert_eq!(report.resolved_count(), 171);
        assert!(report.missing_optional_slots().is_empty());
        assert!(report.missing_required_slots().is_empty());
        assert!(report.slots.iter().all(|slot| {
            slot.source == Some(ResolutionSource::BuiltinTable)
        }));
        assert!(validate_resolution_report(&report, entries.len()).is_ok());
    }

    #[test]
    fn unmatched_fingerprint_reports_missing_snapshot_and_never_binds() {
        let manifest = OffsetManifest::static_manifest().expect("static manifest");
        let context = test_context(offset_module::NTOSKRNL);
        let (entries, report) =
            resolve_module_slots(offset_module::NTOSKRNL, &manifest, &context)
                .expect("resolve slots");
        assert!(entries.is_empty());
        assert!(!report.missing_required_slots().is_empty());
        assert!(report
            .slots
            .iter()
            .all(|slot| slot.failure == Some(SlotFailure::BuiltinNotCovered)));
        let error = validate_resolution_report(&report, entries.len())
            .expect_err("missing required slots must fail");
        assert!(matches!(error, KernelError::OffsetUnresolved(_)));
    }

    #[test]
    fn optional_only_slot_resolution_never_binds() {
        let descriptors = vec![descriptor(
            232,
            offset_module::WIN32KBASE,
            offset_slot_kind::DATA_RVA,
            8,
            0,
            offset_slot_flags::OPTIONAL,
            "",
            "gahti",
        )];
        let manifest =
            OffsetManifest::from_parts(header(1), descriptors).expect("manifest");
        let mut context = test_context(offset_module::WIN32KBASE);
        context.fingerprint = builtin::baseline_fingerprint(offset_module::WIN32KBASE, 26200)
            .expect("win32kbase fingerprint");
        let (entries, report) =
            resolve_module_slots(offset_module::WIN32KBASE, &manifest, &context)
                .expect("resolve slots");
        assert_eq!(entries.len(), 1);
        let error = validate_resolution_report(&report, entries.len())
            .expect_err("a single optional slot must not bind");
        assert!(matches!(error, KernelError::OffsetUnresolved(_)));
        assert!(error.to_string().contains("single optional"));
        assert!(!report.short_status().contains('['));
        assert!(!report.summary().contains('['));
    }

    #[test]
    fn incomplete_required_policy_groups_never_bind() {
        let descriptors = vec![
            descriptor(
                247,
                offset_module::CI,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                offset_slot_flags::OPTIONAL,
                "",
                "g_PEProcessHashBucketList",
            ),
            descriptor(
                248,
                offset_module::CI,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                offset_slot_flags::OPTIONAL,
                "",
                "g_HashCacheLock",
            ),
        ];
        let manifest =
            OffsetManifest::from_parts(header(2), descriptors).expect("manifest");
        let mut context = test_context(offset_module::CI);
        context.fingerprint = builtin::baseline_fingerprint(offset_module::CI, 26300)
            .expect("ci fingerprint");
        let (entries, report) = resolve_module_slots(offset_module::CI, &manifest, &context)
            .expect("resolve slots");
        assert_eq!(entries.len(), 2);
        let error = validate_resolution_report(&report, entries.len())
            .expect_err("partial functional group must not bind");
        assert!(error.to_string().contains("required functional slots"), "{error}");
    }

    #[test]
    fn resolution_cache_is_keyed_by_module_fingerprint() {
        let manifest = OffsetManifest::from_parts(
            header(1),
            vec![descriptor(
                1,
                1,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                0,
                "_ETHREAD",
                "",
            )],
        )
        .expect("manifest");
        let mut fingerprint = opensysview_proto::ModuleFingerprint::default();
        fingerprint.check_sum = 1;
        let key_a = ResolutionKey::new(1, &manifest, &fingerprint);
        let mut other_fp = fingerprint;
        other_fp.check_sum = 2;
        let key_b = ResolutionKey::new(1, &manifest, &other_fp);
        assert_ne!(key_a, key_b);
        let entry = BindOffsetEntry {
            slot_id: 1,
            kind: offset_slot_kind::STRUCT_SIZE,
            value: 0x500,
            width: 0,
            struct_size: 0,
            reserved: 0,
        };
        cache_resolution_success(key_a.clone(), vec![entry], [7u8; 32]);
        assert!(matches!(
            lookup_resolution_cache(&key_a),
            Some(CachedResolution::Success { .. })
        ));
        assert!(lookup_resolution_cache(&key_b).is_none());
        RESOLUTION_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&key_a);
    }

    #[test]
    fn negative_resolution_cache_expires_and_clears_on_reconnect() {
        let manifest = OffsetManifest::from_parts(
            header(1),
            vec![descriptor(
                1,
                1,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                0,
                "_ETHREAD",
                "",
            )],
        )
        .expect("manifest");
        let fingerprint = opensysview_proto::ModuleFingerprint::default();
        let key = ResolutionKey::new(1, &manifest, &fingerprint);
        RESOLUTION_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                key.clone(),
                CachedResolution::Failure {
                    kind: CachedFailureKind::OffsetUnresolved,
                    message: "expired".into(),
                    expires_at: Instant::now() - Duration::from_secs(1),
                },
            );
        assert!(lookup_resolution_cache(&key).is_none());
        cache_resolution_failure(
            key.clone(),
            &KernelError::OffsetUnresolved("missing snapshot".into()),
        );
        assert!(matches!(
            lookup_resolution_cache(&key),
            Some(CachedResolution::Failure { .. })
        ));
        clear_bound_offsets();
        assert!(lookup_resolution_cache(&key).is_none());
        RESOLUTION_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&key);
    }

}
