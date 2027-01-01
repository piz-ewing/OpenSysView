use crate::offset_context::{self, ModuleAnalysis};
use crate::offset_manifest;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::NonNull;
use opensysview_proto::{
    binding_digest, offset_module, offset_slot_flags, offset_slot_kind, BindModuleOffsetsRequest,
    BindModuleOffsetsResponse, BindOffsetEntry, ClearModuleOffsetsRequest, ModuleFingerprint,
    ProtoStruct, OFFSET_SCHEMA_VERSION, MAX_BIND_ENTRIES, MAX_OFFSET_SLOTS,
};
use wdk_sys::NTSTATUS;

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;
const STATUS_REVISION_MISMATCH: NTSTATUS = 0xC000_0059_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATE_COUNT: usize = offset_module::MAX as usize + 1;
const MAX_SLOT_COUNT: usize = MAX_OFFSET_SLOTS as usize;

#[derive(Clone, Copy)]
pub struct BoundSlot {
    pub slot_id: u32,
    pub kind: u32,
    pub value: u32,
    pub width: u32,
    pub struct_size: u32,
}

const EMPTY_BOUND_SLOT: BoundSlot = BoundSlot {
    slot_id: 0,
    kind: 0,
    value: 0,
    width: 0,
    struct_size: 0,
};

const EMPTY_FINGERPRINT: ModuleFingerprint = ModuleFingerprint {
    size_of_image: 0,
    time_date_stamp: 0,
    check_sum: 0,
    pdb_guid: [0u8; 16],
    pdb_age: 0,
    pdb_name_len: 0,
    reserved: 0,
    pdb_name: [0u8; 64],
};

#[derive(Clone, Copy)]
struct OffsetTable {
    active: bool,
    generation: u32,
    fingerprint: ModuleFingerprint,
    digest: [u8; 32],
    entry_count: u32,
    slots: [BoundSlot; MAX_SLOT_COUNT],
}

fn validate_required_groups(
    module_id: u32,
    entries: &[BindOffsetEntry],
) -> Result<(), NTSTATUS> {
    let groups = offset_manifest::required_groups(module_id);
    if groups.is_empty() {
        return Ok(());
    }
    let mut any_present = false;
    for group in groups {
        let present = group
            .iter()
            .any(|slot_id| entries.iter().any(|entry| entry.slot_id == *slot_id));
        if !present {
            continue;
        }
        any_present = true;
        if group
            .iter()
            .any(|slot_id| !entries.iter().any(|entry| entry.slot_id == *slot_id))
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
    }
    if any_present {
        Ok(())
    } else {
        Err(STATUS_INVALID_PARAMETER)
    }
}

const EMPTY_TABLE: OffsetTable = OffsetTable {
    active: false,
    generation: 0,
    fingerprint: EMPTY_FINGERPRINT,
    digest: [0u8; 32],
    entry_count: 0,
    slots: [EMPTY_BOUND_SLOT; MAX_SLOT_COUNT],
};

#[repr(C, align(8))]
struct ModuleOffsetState {
    // ExAcquireSpinLockExclusive/Shared operate on EX_SPIN_LOCK (volatile LONG, 4 bytes).
    lock: UnsafeCell<i32>,
    _pad: u32,
    table: UnsafeCell<OffsetTable>,
}

/// Nonpaged staging buffer for the slot data written while holding the dispatch-level
/// spin lock; the caller's `Vec`/`image.sections` must stay outside that critical section.
struct NonPagedSlots {
    ptr: NonNull<BoundSlot>,
    len: usize,
}

impl NonPagedSlots {
    fn new(len: usize) -> Result<Self, NTSTATUS> {
        if len == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let bytes = len
            .checked_mul(core::mem::size_of::<BoundSlot>())
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let ptr = crate::pool::alloc_nonpaged(bytes).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }

    fn len(&self) -> usize {
        self.len
    }

    unsafe fn write(&mut self, index: usize, slot: BoundSlot) {
        if index < self.len {
            unsafe {
                self.ptr.as_ptr().add(index).write(slot);
            }
        }
    }

    unsafe fn read(&self, index: usize) -> BoundSlot {
        unsafe { self.ptr.as_ptr().add(index).read() }
    }
}

impl Drop for NonPagedSlots {
    fn drop(&mut self) {
        unsafe {
            crate::pool::free_pool(self.ptr.cast());
        }
    }
}

const _: () = assert!(core::mem::size_of::<usize>() == 8);
const _: () = assert!(core::mem::size_of::<i32>() == 4);
const _: () = assert!(core::mem::align_of::<ModuleOffsetState>() >= core::mem::align_of::<usize>());
const _: () = assert!(core::mem::size_of::<ModuleOffsetState>().is_multiple_of(core::mem::align_of::<usize>()));
const _: () = assert!(core::mem::offset_of!(ModuleOffsetState, lock) % 4 == 0);
const _: () = assert!(core::mem::offset_of!(ModuleOffsetState, lock) == 0);
const _: () = assert!(core::mem::offset_of!(ModuleOffsetState, table) % 8 == 0);

unsafe impl Sync for ModuleOffsetState {}

impl ModuleOffsetState {
    const fn new() -> Self {
        Self {
            lock: UnsafeCell::new(0),
            _pad: 0,
            table: UnsafeCell::new(EMPTY_TABLE),
        }
    }
}

static MODULE_STATES: [ModuleOffsetState; STATE_COUNT] = [
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
    ModuleOffsetState::new(),
];

extern "system" {
    fn ExAcquireSpinLockExclusive(spinlock: *mut i32) -> u8;
    fn ExAcquireSpinLockShared(spinlock: *mut i32) -> u8;
    fn ExReleaseSpinLockExclusive(spinlock: *mut i32, old_irql: u8);
    fn ExReleaseSpinLockShared(spinlock: *mut i32, old_irql: u8);
}

fn state_for(module_id: u32) -> Option<&'static ModuleOffsetState> {
    if module_id == offset_module::ALL || module_id > offset_module::MAX {
        return None;
    }
    MODULE_STATES.get(module_id as usize)
}

unsafe fn acquire_exclusive(state: &ModuleOffsetState) -> u8 {
    unsafe { ExAcquireSpinLockExclusive(state.lock.get()) }
}

unsafe fn release_exclusive(state: &ModuleOffsetState, irql: u8) {
    unsafe {
        ExReleaseSpinLockExclusive(state.lock.get(), irql);
    }
}

unsafe fn acquire_shared(state: &ModuleOffsetState) -> u8 {
    unsafe { ExAcquireSpinLockShared(state.lock.get()) }
}

unsafe fn release_shared(state: &ModuleOffsetState, irql: u8) {
    unsafe {
        ExReleaseSpinLockShared(state.lock.get(), irql);
    }
}

#[derive(Clone, Copy, Default)]
pub struct BindingStatus {
    pub bound: bool,
    pub generation: u32,
    pub entry_count: u32,
    pub digest: [u8; 32],
}

pub fn binding_status_for_module_readonly(module_id: u32) -> BindingStatus {
    let Some(state) = state_for(module_id) else {
        return BindingStatus::default();
    };
    unsafe {
        let irql = acquire_shared(state);
        let table = &*state.table.get();
        let result = BindingStatus {
            bound: table.active,
            generation: table.generation,
            entry_count: table.entry_count,
            digest: table.digest,
        };
        release_shared(state, irql);
        result
    }
}

pub fn binding_status_for_module(
    module_id: u32,
    current_fingerprint: Option<&ModuleFingerprint>,
) -> BindingStatus {
    let Some(state) = state_for(module_id) else {
        return BindingStatus::default();
    };
    unsafe {
        let irql = acquire_exclusive(state);
        let table = &mut *state.table.get();
        if table.active
            && match current_fingerprint {
                Some(fingerprint) => fingerprint != &table.fingerprint,
                None => true,
            }
        {
            table.active = false;
            table.entry_count = 0;
            table.digest = [0u8; 32];
        }
        let result = BindingStatus {
            bound: table.active,
            generation: table.generation,
            entry_count: table.entry_count,
            digest: table.digest,
        };
        release_exclusive(state, irql);
        result
    }
}

fn find_entry(entries: &[BindOffsetEntry], slot_id: u32) -> Option<&BindOffsetEntry> {
    entries.iter().find(|entry| entry.slot_id == slot_id)
}

fn validate_and_sort_entries(
    image: &offset_context::ModuleImage,
    entries: &mut [BindOffsetEntry],
) -> Result<(), NTSTATUS> {
    let module_id = image.module_id;
    let mut seen: Vec<u32> = Vec::new();
    seen.try_reserve_exact(entries.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for entry in entries.iter() {
        if entry.reserved != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let Some(descriptor) = offset_manifest::find_descriptor(module_id, entry.slot_id) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if seen.contains(&entry.slot_id) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        seen.push(entry.slot_id);
        if entry.kind != descriptor.kind || entry.width != descriptor.expected_width {
            return Err(STATUS_INVALID_PARAMETER);
        }
        match descriptor.kind {
            offset_slot_kind::STRUCT_SIZE => {
                if entry.width != 0 || entry.struct_size != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let (min, max) = offset_manifest::struct_size_bounds(descriptor.slot_id);
                if entry.value < min || entry.value > max {
                    return Err(STATUS_INVALID_PARAMETER);
                }
            }
            offset_slot_kind::FIELD_OFFSET => {
                if descriptor.parent_slot_id == 0 || entry.width == 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let Some(parent_descriptor) =
                    offset_manifest::find_descriptor(module_id, descriptor.parent_slot_id)
                else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                if parent_descriptor.kind != offset_slot_kind::STRUCT_SIZE {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let Some(parent_entry) = find_entry(entries, descriptor.parent_slot_id) else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                if entry.struct_size != parent_entry.value {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let Some(end) = entry.value.checked_add(entry.width) else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                if end > entry.struct_size {
                    return Err(STATUS_INVALID_PARAMETER);
                }
            }
            offset_slot_kind::DATA_RVA => {
                if descriptor.parent_slot_id != 0 || entry.width == 0 || entry.struct_size != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                image.validate_data_rva(entry.value, entry.width)?;
            }
            offset_slot_kind::CODE_RVA => {
                if descriptor.parent_slot_id != 0 || entry.width == 0 || entry.struct_size != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                image.validate_code_rva(entry.value, entry.width)?;
            }
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
    }
    for descriptor in offset_manifest::module_descriptors(module_id) {
        if descriptor.flags & offset_slot_flags::OPTIONAL == 0
            && find_entry(entries, descriptor.slot_id).is_none()
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
    }
    entries.sort_unstable_by_key(|entry| entry.slot_id);
    for index in 1..entries.len() {
        if entries[index - 1].slot_id >= entries[index].slot_id {
            return Err(STATUS_INVALID_PARAMETER);
        }
    }
    Ok(())
}

pub fn handle_bind(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() < BindModuleOffsetsRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let header = BindModuleOffsetsRequest::decode_from(&payload[..BindModuleOffsetsRequest::SIZE])
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if header.flags != 0
        || header.module_id == offset_module::ALL
        || header.module_id > offset_module::MAX
        || header.schema_version != OFFSET_SCHEMA_VERSION
        || header.entry_count == 0
        || header.entry_count > MAX_BIND_ENTRIES
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let expected_len = BindModuleOffsetsRequest::SIZE
        .checked_add(header.entry_count as usize * BindOffsetEntry::SIZE)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if payload.len() != expected_len {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(header.entry_count as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for index in 0..header.entry_count as usize {
        let offset = BindModuleOffsetsRequest::SIZE + index * BindOffsetEntry::SIZE;
        let entry = BindOffsetEntry::decode_from(&payload[offset..offset + BindOffsetEntry::SIZE])
            .ok_or(STATUS_INVALID_PARAMETER)?;
        entries.push(entry);
    }
    let analysis = offset_context::analyze_module(header.module_id);
    let image = match analysis {
        ModuleAnalysis::Loaded(image) => image,
        ModuleAnalysis::Unsupported => return Err(STATUS_NOT_SUPPORTED),
        ModuleAnalysis::NotLoaded => return Err(STATUS_INVALID_PARAMETER),
        ModuleAnalysis::RsdsUnavailable => {
            klog_warn!(
                "BIND_MODULE_OFFSETS: module={} RSDS unavailable",
                header.module_id
            );
            return Err(STATUS_REVISION_MISMATCH);
        }
        ModuleAnalysis::SessionUnavailable => {
            klog_warn!(
                "BIND_MODULE_OFFSETS: module={} session unavailable",
                header.module_id
            );
            return Err(STATUS_REVISION_MISMATCH);
        }
    };
    if image.fingerprint != header.fingerprint {
        klog_warn!(
            "BIND_MODULE_OFFSETS: module={} fingerprint mismatch image_size={} header_size={} image_stamp=0x{:08X} header_stamp=0x{:08X} image_sum=0x{:08X} header_sum=0x{:08X} image_age={} header_age={}",
            header.module_id,
            image.fingerprint.size_of_image,
            header.fingerprint.size_of_image,
            image.fingerprint.time_date_stamp,
            header.fingerprint.time_date_stamp,
            image.fingerprint.check_sum,
            header.fingerprint.check_sum,
            image.fingerprint.pdb_age,
            header.fingerprint.pdb_age
        );
        return Err(STATUS_REVISION_MISMATCH);
    }
    validate_and_sort_entries(&image, &mut entries)?;
    validate_required_groups(header.module_id, &entries)?;
    let digest = binding_digest(
        header.module_id,
        header.schema_version,
        &header.fingerprint,
        &entries,
    );
    let state = state_for(header.module_id).ok_or(STATUS_INVALID_PARAMETER)?;
    let mut bound_slots = NonPagedSlots::new(entries.len())?;
    for (index, entry) in entries.iter().enumerate() {
        unsafe {
            bound_slots.write(
                index,
                BoundSlot {
                    slot_id: entry.slot_id,
                    kind: entry.kind,
                    value: entry.value,
                    width: entry.width,
                    struct_size: entry.struct_size,
                },
            );
        }
    }
    let incoming_count = bound_slots.len() as u32;
    let outcome: Result<(u32, u32), (u32, u32)> = unsafe {
        let irql = acquire_exclusive(state);
        let table = &mut *state.table.get();
        let result = if table.active && table.fingerprint == header.fingerprint {
            let existing_generation = table.generation;
            let existing_entries = table.entry_count;
            if table.digest == digest && existing_entries == incoming_count {
                release_exclusive(state, irql);
                klog_info!(
                    "BIND_MODULE_OFFSETS: idempotent bind module={} generation={} entries={}",
                    header.module_id,
                    existing_generation,
                    incoming_count
                );
                return encode_bind_response(
                    header.module_id,
                    incoming_count,
                    existing_generation,
                    digest,
                );
            }
            Err((existing_generation, existing_entries))
        } else {
            table.active = true;
            table.generation = table.generation.saturating_add(1);
            table.fingerprint = header.fingerprint;
            table.digest = digest;
            table.entry_count = incoming_count;
            for slot in table.slots.iter_mut() {
                *slot = EMPTY_BOUND_SLOT;
            }
            // Both the staging array and the static offset table are nonpaged; only
            // IRQL-safe memory is touched while the spin lock raises IRQL to DISPATCH.
            for (index, slot) in table
                .slots
                .iter_mut()
                .take(bound_slots.len())
                .enumerate()
            {
                *slot = bound_slots.read(index);
            }
            Ok((table.generation, incoming_count))
        };
        release_exclusive(state, irql);
        result
    };
    // Log and allocate response after releasing the spin lock (PASSIVE-safe paths).
    let (generation, accepted_count) = match outcome {
        Ok(values) => values,
        Err((existing_generation, existing_entries)) => {
            klog_warn!(
                "BIND_MODULE_OFFSETS: same-fingerprint binding digest mismatch module={} existing_generation={} existing_entries={} incoming_entries={}",
                header.module_id,
                existing_generation,
                existing_entries,
                incoming_count
            );
            return Err(STATUS_REVISION_MISMATCH);
        }
    };
    encode_bind_response(header.module_id, accepted_count, generation, digest)
}

fn encode_bind_response(
    module_id: u32,
    accepted_count: u32,
    generation: u32,
    digest: [u8; 32],
) -> Result<Vec<u8>, NTSTATUS> {
    let response = BindModuleOffsetsResponse {
        module_id,
        accepted_count,
        binding_generation: generation,
        binding_state: 1,
        binding_digest: digest,
        reserved: 0,
    };
    let mut bytes = [0u8; BindModuleOffsetsResponse::SIZE];
    if !response.encode_to(&mut bytes) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.extend_from_slice(&bytes);
    Ok(out)
}

pub fn handle_clear(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() != ClearModuleOffsetsRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request =
        ClearModuleOffsetsRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.flags != 0 || request.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let modules: Vec<u32> = if request.module_id == offset_module::ALL {
        let mut modules = Vec::new();
        modules
            .try_reserve_exact(offset_module::MAX as usize)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        modules.extend(1..=offset_module::MAX);
        modules
    } else if request.module_id <= offset_module::MAX {
        let mut modules = Vec::new();
        modules
            .try_reserve_exact(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        modules.push(request.module_id);
        modules
    } else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    for module_id in modules {
        let Some(state) = state_for(module_id) else {
            continue;
        };
        unsafe {
            let irql = acquire_exclusive(state);
            let table = &mut *state.table.get();
            table.active = false;
            table.generation = table.generation.saturating_add(1);
            table.entry_count = 0;
            table.digest = [0u8; 32];
            table.fingerprint = EMPTY_FINGERPRINT;
            let count = table.slots.len();
            for slot in table.slots.iter_mut().take(count) {
                *slot = EMPTY_BOUND_SLOT;
            }
            release_exclusive(state, irql);
        }
    }
    Ok(Vec::new())
}

pub fn lookup_slot(module_id: u32, slot_id: u32) -> Result<BoundSlot, NTSTATUS> {
    let state = state_for(module_id).ok_or(STATUS_NOT_SUPPORTED)?;
    unsafe {
        let irql = acquire_shared(state);
        let table = &*state.table.get();
        let mut result = Err(STATUS_NOT_SUPPORTED);
        if table.active {
            let count = (table.entry_count as usize).min(table.slots.len());
            for slot in table.slots.iter().take(count) {
                if slot.slot_id == slot_id {
                    result = Ok(*slot);
                    break;
                }
            }
        }
        release_shared(state, irql);
        result
    }
}

pub fn reset_all() {
    for module_id in 1..=offset_module::MAX {
        if let Some(state) = state_for(module_id) {
            unsafe {
                let irql = acquire_exclusive(state);
                let table = &mut *state.table.get();
                table.active = false;
                table.generation = table.generation.saturating_add(1);
                table.entry_count = 0;
                table.digest = [0u8; 32];
                table.fingerprint = EMPTY_FINGERPRINT;
                for slot in table.slots.iter_mut() {
                    *slot = EMPTY_BOUND_SLOT;
                }
                release_exclusive(state, irql);
            }
        }
    }
}
