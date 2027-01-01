use crate::monitor;
use crate::payload::PayloadBuf;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::{null_mut, NonNull};
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use opensysview_proto::{
    event_decision, network_op, rule_action, rule_domain, rule_entry_matches,
    rule_entry_matches_network, rule_flags, ProtoStruct, RuleEntry, RuleSetRequest, RuleSetResponse, RuleStatusRequest,
    RuleStatusResponse, RULE_SCHEMA_VERSION, MAX_RULES, MAX_RULE_POOL_UNITS,
    MAX_RULE_STRING_UNITS,
};
use wdk_sys::ntddk::{
    ExAcquireRundownProtection, ExInitializeRundownProtection, ExReleaseRundownProtection,
    ExWaitForRundownProtectionRelease,
};
use wdk_sys::{EX_RUNDOWN_REF, NTSTATUS};

extern "system" {
    fn ExAcquireSpinLockExclusive(spinlock: *mut i32) -> u8;
    fn ExAcquireSpinLockShared(spinlock: *mut i32) -> u8;
    fn ExReleaseSpinLockExclusive(spinlock: *mut i32, old_irql: u8);
    fn ExReleaseSpinLockShared(spinlock: *mut i32, old_irql: u8);
}

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INVALID_DEVICE_STATE: NTSTATUS = 0xC000_0184_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;

#[repr(C, align(4))]
struct SpinLock(UnsafeCell<i32>);

unsafe impl Sync for SpinLock {}

impl SpinLock {
    const fn new() -> Self {
        Self(UnsafeCell::new(0))
    }
}

static RULE_LOCK: SpinLock = SpinLock::new();
static CURRENT: AtomicPtr<RuleSet> = AtomicPtr::new(null_mut());
static GENERATION: AtomicU64 = AtomicU64::new(0);
static HAS_NETWORK_RULES: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

struct StoredRule {
    order: u32,
    entry: RuleEntry,
}

struct RuleSet {
    rules: *const StoredRule,
    rule_count: usize,
    pool: *const u16,
    pool_units: usize,
    generation: u64,
    rundown: UnsafeCell<MaybeUninit<EX_RUNDOWN_REF>>,
}

unsafe impl Sync for RuleSet {}

#[derive(Clone, Copy)]
pub struct RuleDecision {
    pub action: u32,
    pub decision: u32,
    pub rule_id: u64,
    pub strip_mask: u32,
}

impl RuleDecision {
    pub const ALLOW: Self = Self {
        action: rule_action::AUDIT,
        decision: event_decision::ALLOWED,
        rule_id: 0,
        strip_mask: 0,
    };

    pub fn should_block(self) -> bool {
        self.decision == event_decision::BLOCKED
    }

    pub fn should_strip(self) -> bool {
        self.decision == event_decision::STRIPPED && self.strip_mask != 0
    }
}

fn rundown_ptr(set: *const RuleSet) -> *mut EX_RUNDOWN_REF {
    unsafe { (*set).rundown.get().cast::<EX_RUNDOWN_REF>() }
}

fn free_rule_set(set: *mut RuleSet) {
    if set.is_null() {
        return;
    }
    if let Some(pointer) = NonNull::new(set.cast::<u8>()) {
        unsafe {
            crate::pool::free_pool(pointer);
        }
    }
}

fn acquire_current() -> Option<*const RuleSet> {
    unsafe {
        let irql = ExAcquireSpinLockShared(RULE_LOCK.0.get());
        let pointer = CURRENT.load(Ordering::Acquire);
        let acquired = if pointer.is_null() {
            false
        } else {
            ExAcquireRundownProtection(rundown_ptr(pointer)) != 0
        };
        ExReleaseSpinLockShared(RULE_LOCK.0.get(), irql);
        acquired.then_some(pointer as *const RuleSet)
    }
}

fn release_current(set: *const RuleSet) {
    unsafe {
        ExReleaseRundownProtection(rundown_ptr(set));
    }
}

fn valid_domain(domain: u32) -> bool {
    matches!(
        domain,
        rule_domain::FILE_CREATE
            | rule_domain::FILE_SET_INFO
            | rule_domain::FILE_READ
            | rule_domain::PROCESS_CREATE
            | rule_domain::IMAGE_LOAD
            | rule_domain::REGISTRY
            | rule_domain::HANDLE
            | rule_domain::NETWORK
    )
}

fn valid_action(action: u32) -> bool {
    matches!(
        action,
        rule_action::AUDIT
            | rule_action::BLOCK
            | rule_action::STRIP_ACCESS
    )
}

fn validate_string_bounds(offset: u32, len: u32, pool_units: u32) -> bool {
    if len > MAX_RULE_STRING_UNITS {
        return false;
    }
    if len == 0 {
        return offset == 0;
    }
    offset.checked_add(len).is_some_and(|end| end <= pool_units)
}

fn validate_rule(entry: &RuleEntry, pool_units: u32, pool: &[u16]) -> bool {
    if entry.reserved != 0 || entry.flags & !rule_flags::KNOWN_MASK != 0 {
        return false;
    }
    if !valid_domain(entry.domain) || !valid_action(entry.action) {
        return false;
    }
    if entry.action == rule_action::STRIP_ACCESS {
        if entry.domain != rule_domain::HANDLE || entry.strip_mask == 0 {
            return false;
        }
    } else if entry.strip_mask != 0 {
        return false;
    }
    let network_ip = entry.flags & rule_flags::NETWORK_IP != 0;
    let network_port = entry.flags & rule_flags::NETWORK_PORT != 0;
    if entry.domain == rule_domain::NETWORK {
        if entry.access_mask & !network_op::ALL != 0
            || entry.access_mask == network_op::ALL
            || (network_ip && network_port)
            || (entry.target_path_len != 0 && !network_ip && !network_port)
            || (entry.target_path_len == 0 && (network_ip || network_port))
        {
            return false;
        }
    } else if network_ip || network_port {
        return false;
    }
    if !validate_string_bounds(entry.subject_path_offset, entry.subject_path_len, pool_units)
        || !validate_string_bounds(
            entry.target_path_offset,
            entry.target_path_len,
            pool_units,
        )
    {
        return false;
    }
    for (offset, len) in [
        (entry.subject_path_offset, entry.subject_path_len),
        (entry.target_path_offset, entry.target_path_len),
    ] {
        if len == 0 {
            continue;
        }
        let start = offset as usize;
        let end = start + len as usize;
        if pool.get(start..end).is_none_or(|slice| slice.contains(&0)) {
            return false;
        }
    }
    true
}

fn build_rule_set(payload: &[u8]) -> Result<(Vec<StoredRule>, Vec<u16>), NTSTATUS> {
    if payload.len() < RuleSetRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let header = RuleSetRequest::decode_from(&payload[..RuleSetRequest::SIZE])
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if header.schema_version != RULE_SCHEMA_VERSION
        || header.flags != 0
        || header.reserved != 0
        || header.rule_count > MAX_RULES
        || header.pool_units > MAX_RULE_POOL_UNITS
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let rules_bytes = (header.rule_count as usize)
        .checked_mul(RuleEntry::SIZE)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let pool_bytes = (header.pool_units as usize)
        .checked_mul(2)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let expected = RuleSetRequest::SIZE
        .checked_add(rules_bytes)
        .and_then(|value| value.checked_add(pool_bytes))
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if payload.len() != expected {
        return Err(STATUS_INVALID_PARAMETER);
    }

    let pool_offset = RuleSetRequest::SIZE + rules_bytes;
    let mut pool: Vec<u16> = Vec::new();
    pool.try_reserve_exact(header.pool_units as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let (chunks, _) = payload[pool_offset..].as_chunks::<2>();
    for chunk in chunks {
        pool.push(u16::from_le_bytes(*chunk));
    }

    let mut stored: Vec<StoredRule> = Vec::new();
    stored
        .try_reserve_exact(header.rule_count as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let mut identifiers: Vec<u64> = Vec::new();
    identifiers
        .try_reserve_exact(header.rule_count as usize)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for index in 0..header.rule_count as usize {
        let start = RuleSetRequest::SIZE + index * RuleEntry::SIZE;
        let entry = RuleEntry::decode_from(&payload[start..start + RuleEntry::SIZE])
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if entry.rule_id == 0
            || identifiers.contains(&entry.rule_id)
            || !validate_rule(&entry, header.pool_units, &pool)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        identifiers.push(entry.rule_id);
        stored.push(StoredRule {
            order: index as u32,
            entry,
        });
    }
    // First-match-wins after priority ordering; stable input order breaks ties.
    stored.sort_unstable_by(|left, right| {
        left.entry
            .priority
            .cmp(&right.entry.priority)
            .then(left.order.cmp(&right.order))
    });
    Ok((stored, pool))
}

fn install_rule_set(rules: Vec<StoredRule>, pool: Vec<u16>) -> Result<(u64, u32, u32), NTSTATUS> {
    let has_network = rules.iter().any(|stored| {
        stored.entry.domain == rule_domain::NETWORK
            && stored.entry.flags & rule_flags::ENABLED != 0
    });
    let rule_count = rules.len();
    let pool_units = pool.len();
    let rules_bytes = rule_count
        .checked_mul(core::mem::size_of::<StoredRule>())
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let pool_bytes = pool_units
        .checked_mul(2)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let total_size = core::mem::size_of::<RuleSet>()
        .checked_add(rules_bytes)
        .and_then(|value| value.checked_add(pool_bytes))
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let allocation = crate::pool::alloc_nonpaged(total_size).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let base = allocation.as_ptr();
    let raw = base.cast::<RuleSet>();
    let rules_ptr = unsafe { base.add(core::mem::size_of::<RuleSet>()) }.cast::<StoredRule>();
    let pool_ptr =
        unsafe { base.add(core::mem::size_of::<RuleSet>() + rules_bytes) }.cast::<u16>();
    unsafe {
        core::ptr::copy_nonoverlapping(rules.as_ptr(), rules_ptr, rule_count);
        core::ptr::copy_nonoverlapping(pool.as_ptr(), pool_ptr, pool_units);
        raw.write(RuleSet {
            rules: rules_ptr,
            rule_count,
            pool: pool_ptr,
            pool_units,
            generation: 0,
            rundown: UnsafeCell::new(MaybeUninit::uninit()),
        });
        ExInitializeRundownProtection(rundown_ptr(raw));
    }

    let generation;
    let old: *mut RuleSet;
    unsafe {
        let irql = ExAcquireSpinLockExclusive(RULE_LOCK.0.get());
        if crate::lifecycle::connected_clients() == 0 {
            ExReleaseSpinLockExclusive(RULE_LOCK.0.get(), irql);
            free_rule_set(raw);
            return Err(STATUS_INVALID_DEVICE_STATE);
        }
        generation = GENERATION.load(Ordering::Relaxed).wrapping_add(1);
        (*raw).generation = generation;
        old = CURRENT.swap(raw, Ordering::AcqRel);
        GENERATION.store(generation, Ordering::Release);
        HAS_NETWORK_RULES.store(has_network, Ordering::Release);
        ExReleaseSpinLockExclusive(RULE_LOCK.0.get(), irql);
    }
    if !old.is_null() {
        unsafe {
            ExWaitForRundownProtectionRelease(rundown_ptr(old));
            free_rule_set(old);
        }
    }
    Ok((
        generation,
        rule_count as u32,
        pool_units as u32,
    ))
}

pub fn disarm_all() {
    let old = unsafe {
        let irql = ExAcquireSpinLockExclusive(RULE_LOCK.0.get());
        let old = CURRENT.swap(null_mut(), Ordering::AcqRel);
        if !old.is_null() {
            GENERATION.fetch_add(1, Ordering::AcqRel);
        }
        HAS_NETWORK_RULES.store(false, Ordering::Release);
        ExReleaseSpinLockExclusive(RULE_LOCK.0.get(), irql);
        old
    };
    if !old.is_null() {
        unsafe {
            ExWaitForRundownProtectionRelease(rundown_ptr(old));
            free_rule_set(old);
        }
    }
    monitor::disarm();
}

pub fn evaluate(
    domain: u32,
    subject_pid: u32,
    subject_start_key: u64,
    subject_path: &[u16],
    target_pid: u32,
    target_path: &[u16],
    access: u32,
) -> RuleDecision {
    // Rule storage uses pageable allocations; callbacks may never reach here above APC_LEVEL.
    if !crate::util::at_or_below_apc() {
        return RuleDecision::ALLOW;
    }
    let Some(set_pointer) = acquire_current() else {
        return RuleDecision::ALLOW;
    };
    let mut matched = None;
    unsafe {
        let set = &*set_pointer;
        let rules = core::slice::from_raw_parts(set.rules, set.rule_count);
        let pool = core::slice::from_raw_parts(set.pool, set.pool_units);
        for stored in rules {
            let rule = &stored.entry;
            if rule.domain != domain {
                continue;
            }
            if rule_entry_matches(
                rule,
                pool,
                subject_pid,
                subject_start_key,
                subject_path,
                target_pid,
                target_path,
                access,
            ) {
                matched = Some((rule.rule_id, rule.action, rule.strip_mask));
                break;
            }
        }
    }
    release_current(set_pointer);
    let Some((rule_id, action, strip_mask)) = matched else {
        return RuleDecision::ALLOW;
    };
    match action {
        rule_action::AUDIT => RuleDecision {
            action,
            decision: event_decision::AUDITED,
            rule_id,
            strip_mask: 0,
        },
        rule_action::BLOCK => RuleDecision {
            action,
            decision: event_decision::BLOCKED,
            rule_id,
            strip_mask: 0,
        },
        rule_action::STRIP_ACCESS => RuleDecision {
            action,
            decision: event_decision::STRIPPED,
            rule_id,
            strip_mask,
        },
        _ => RuleDecision::ALLOW,
    }
}

pub fn has_network_rules() -> bool {
    HAS_NETWORK_RULES.load(Ordering::Acquire)
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_network(
    subject_pid: u32,
    subject_start_key: u64,
    subject_path: &[u16],
    ip_address: &[u16],
    port: &[u16],
    access: u32,
) -> RuleDecision {
    if !HAS_NETWORK_RULES.load(Ordering::Acquire) {
        return RuleDecision::ALLOW;
    }
    let Some(set_pointer) = acquire_current() else {
        return RuleDecision::ALLOW;
    };
    let mut matched = None;
    unsafe {
        let set = &*set_pointer;
        let rules = core::slice::from_raw_parts(set.rules, set.rule_count);
        let pool = core::slice::from_raw_parts(set.pool, set.pool_units);
        for stored in rules {
            let rule = &stored.entry;
            if rule.domain != rule_domain::NETWORK {
                continue;
            }
            if rule_entry_matches_network(
                rule,
                pool,
                subject_pid,
                subject_start_key,
                subject_path,
                ip_address,
                port,
                access,
            ) {
                matched = Some((rule.rule_id, rule.action));
                break;
            }
        }
    }
    release_current(set_pointer);
    let Some((rule_id, action)) = matched else {
        return RuleDecision::ALLOW;
    };
    match action {
        rule_action::AUDIT => RuleDecision {
            action,
            decision: event_decision::AUDITED,
            rule_id,
            strip_mask: 0,
        },
        rule_action::BLOCK => RuleDecision {
            action,
            decision: event_decision::BLOCKED,
            rule_id,
            strip_mask: 0,
        },
        _ => RuleDecision::ALLOW,
    }
}

fn encode_response<T: opensysview_proto::ProtoStruct>(value: &T) -> Result<Vec<u8>, NTSTATUS> {
    let mut out = PayloadBuf::new(T::SIZE)?;
    out.push_struct(value)?;
    out.finish()
}

pub fn handle_set_snapshot(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    let (rules, pool) = build_rule_set(payload)?;
    let has_network = rules.iter().any(|stored| {
        stored.entry.domain == rule_domain::NETWORK
            && stored.entry.flags & rule_flags::ENABLED != 0
    });
    if has_network && !crate::network_rules::is_ready() {
        return Err(STATUS_NOT_SUPPORTED);
    }
    let (generation, accepted_rules, pool_units) = install_rule_set(rules, pool)?;
    encode_response(&RuleSetResponse {
        schema_version: RULE_SCHEMA_VERSION,
        flags: 0,
        generation,
        accepted_rules,
        pool_units,
        rejected_rules: 0,
        reserved: 0,
    })
}

pub fn handle_status(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() != RuleStatusRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request = RuleStatusRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.flags != 0 || request.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (active, generation, rule_count) = if let Some(set_pointer) = acquire_current() {
        let result = unsafe {
            let set = &*set_pointer;
            (1u32, set.generation, set.rule_count as u32)
        };
        release_current(set_pointer);
        result
    } else {
        (0u32, GENERATION.load(Ordering::Acquire), 0u32)
    };
    let response = RuleStatusResponse {
        schema_version: RULE_SCHEMA_VERSION,
        active,
        generation,
        rule_count,
        monitor_flags: monitor::active_flags(),
        monitor_active: u32::from(monitor::is_active()),
        reserved: 0,
        dropped_count: monitor::dropped_count(),
        enqueued_count: monitor::enqueued_count(),
        next_sequence: monitor::next_sequence(),
        coalesced_count: monitor::coalesced_count(),
    };
    encode_response(&response)
}
