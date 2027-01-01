use crate::payload::PayloadBuf;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use opensysview_proto::{
    monitor_flags, rule_domain_monitor_flag, EventPullRequest, EventPullResponse,
    EventRecordHeader, MonitorResponse, MonitorStartRequest, MonitorStopRequest, ProtoStruct,
    EVENT_RING_CAPACITY, MAX_EVENT_DETAIL_UNITS, MAX_EVENT_PATH_UNITS, MAX_EVENT_PULL_EVENTS,
};
use wdk_sys::ntddk::KeQueryInterruptTimePrecise;
use wdk_sys::NTSTATUS;

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;

const RING_CAPACITY: usize = EVENT_RING_CAPACITY as usize;
const PULL_PAYLOAD_CAPACITY: usize = 60 * 1024;
const COALESCE_WINDOW: u64 = 250 * 10_000;

extern "system" {
    fn ExAcquireSpinLockExclusive(spinlock: *mut i32) -> u8;
    fn ExReleaseSpinLockExclusive(spinlock: *mut i32, old_irql: u8);
}

#[repr(C, align(4))]
struct SpinLock(UnsafeCell<i32>);

unsafe impl Sync for SpinLock {}

impl SpinLock {
    const fn new() -> Self {
        Self(UnsafeCell::new(0))
    }
}

struct LastEvent {
    valid: bool,
    domain: u32,
    action: u32,
    decision: u32,
    pid: u32,
    tid: u32,
    rule_id: u64,
    access: u32,
    path_units: u32,
    detail_units: u32,
    timestamp: u64,
    path: [u16; MAX_EVENT_PATH_UNITS],
    detail: [u16; MAX_EVENT_DETAIL_UNITS],
}

impl LastEvent {
    const fn new() -> Self {
        Self {
            valid: false,
            domain: 0,
            action: 0,
            decision: 0,
            pid: 0,
            tid: 0,
            rule_id: 0,
            access: 0,
            path_units: 0,
            detail_units: 0,
            timestamp: 0,
            path: [0; MAX_EVENT_PATH_UNITS],
            detail: [0; MAX_EVENT_DETAIL_UNITS],
        }
    }
}

struct EventSlotData {
    header: EventRecordHeader,
    path: [u16; MAX_EVENT_PATH_UNITS],
    detail: [u16; MAX_EVENT_DETAIL_UNITS],
}

struct EventSlot {
    sequence: AtomicU64,
    data: UnsafeCell<MaybeUninit<EventSlotData>>,
}

unsafe impl Sync for EventSlot {}

impl EventSlot {
    const fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            data: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }
}

static SLOTS: [EventSlot; RING_CAPACITY] = [const { EventSlot::new() }; RING_CAPACITY];
static HEAD: AtomicU64 = AtomicU64::new(0);
static TAIL: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static ENQUEUED: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static FLAGS: AtomicU32 = AtomicU32::new(0);
static COALESCED: AtomicU64 = AtomicU64::new(0);
struct LastEventCell(UnsafeCell<LastEvent>);

unsafe impl Sync for LastEventCell {}

static LAST_LOCK: SpinLock = SpinLock::new();
static LAST_EVENT: LastEventCell = LastEventCell(UnsafeCell::new(LastEvent::new()));

fn query_timestamp() -> u64 {
    let mut qpc = 0u64;
    unsafe { KeQueryInterruptTimePrecise(&mut qpc) }
}

pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

pub fn active_flags() -> u32 {
    FLAGS.load(Ordering::Acquire)
}

pub fn dropped_count() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

pub fn enqueued_count() -> u64 {
    ENQUEUED.load(Ordering::Relaxed)
}

pub fn coalesced_count() -> u64 {
    COALESCED.load(Ordering::Relaxed)
}

fn clear_last_event() {
    unsafe {
        let irql = ExAcquireSpinLockExclusive(LAST_LOCK.0.get());
        let last = &mut *LAST_EVENT.0.get();
        last.valid = false;
        last.path_units = 0;
        last.detail_units = 0;
        ExReleaseSpinLockExclusive(LAST_LOCK.0.get(), irql);
    }
}

pub fn next_sequence() -> u64 {
    HEAD.load(Ordering::Acquire).wrapping_add(1)
}

pub fn start(flags: u32) -> Result<MonitorResponse, NTSTATUS> {
    if flags & !monitor_flags::ALL != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // Starting a new monitor session discards events left over from the
    // previous session instead of replaying them under a new domain mask.
    ACTIVE.store(false, Ordering::Release);
    let head = HEAD.load(Ordering::Acquire);
    TAIL.store(head, Ordering::Release);
    DROPPED.store(0, Ordering::Release);
    ENQUEUED.store(0, Ordering::Release);
    COALESCED.store(0, Ordering::Release);
    clear_last_event();
    FLAGS.store(flags, Ordering::Release);
    ACTIVE.store(true, Ordering::Release);
    Ok(MonitorResponse {
        active: 1,
        flags,
        dropped_count: dropped_count(),
        next_sequence: next_sequence(),
        coalesced_count: coalesced_count(),
    })
}

pub fn stop() -> MonitorResponse {
    ACTIVE.store(false, Ordering::Release);
    FLAGS.store(0, Ordering::Release);
    MonitorResponse {
        active: 0,
        flags: 0,
        dropped_count: dropped_count(),
        next_sequence: next_sequence(),
        coalesced_count: coalesced_count(),
    }
}

pub fn disarm() {
    ACTIVE.store(false, Ordering::Release);
    FLAGS.store(0, Ordering::Release);
    // Drop pending events so a reconnect starts from an empty stream.
    let head = HEAD.load(Ordering::Acquire);
    TAIL.store(head, Ordering::Release);
}

#[allow(clippy::too_many_arguments)]
pub fn record(
    domain: u32,
    action: u32,
    decision: u32,
    pid: u32,
    tid: u32,
    rule_id: u64,
    access: u32,
    path: &[u16],
    detail: &[u16],
) {
    if !ACTIVE.load(Ordering::Acquire) || !crate::util::at_or_below_dispatch() {
        return;
    }
    let flags = FLAGS.load(Ordering::Relaxed);
    let bit = rule_domain_monitor_flag(domain);
    if bit == 0 || flags & bit == 0 {
        return;
    }

    let path_units = path.len().min(MAX_EVENT_PATH_UNITS);
    let detail_units = detail.len().min(MAX_EVENT_DETAIL_UNITS);
    let timestamp = query_timestamp();
    unsafe {
        let irql = ExAcquireSpinLockExclusive(LAST_LOCK.0.get());
        let last = &mut *LAST_EVENT.0.get();
        let same_signature = last.valid
            && last.domain == domain
            && last.action == action
            && last.decision == decision
            && last.pid == pid
            && last.tid == tid
            && last.rule_id == rule_id
            && last.access == access
            && last.path_units as usize == path_units
            && last.detail_units as usize == detail_units
            && last.path[..path_units] == path[..path_units]
            && last.detail[..detail_units] == detail[..detail_units];
        let within_window = timestamp >= last.timestamp
            && timestamp - last.timestamp < COALESCE_WINDOW;
        if same_signature && within_window {
            COALESCED.fetch_add(1, Ordering::Relaxed);
            ExReleaseSpinLockExclusive(LAST_LOCK.0.get(), irql);
            return;
        }
        last.valid = true;
        last.domain = domain;
        last.action = action;
        last.decision = decision;
        last.pid = pid;
        last.tid = tid;
        last.rule_id = rule_id;
        last.access = access;
        last.path_units = path_units as u32;
        last.detail_units = detail_units as u32;
        last.timestamp = timestamp;
        last.path[..path_units].copy_from_slice(&path[..path_units]);
        last.detail[..detail_units].copy_from_slice(&detail[..detail_units]);
        ExReleaseSpinLockExclusive(LAST_LOCK.0.get(), irql);
    }

    let mut head = HEAD.load(Ordering::Acquire);
    loop {
        let tail = TAIL.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= RING_CAPACITY as u64 {
            DROPPED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match HEAD.compare_exchange_weak(
            head,
            head.wrapping_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => head = actual,
        }
    }

    let sequence = head.wrapping_add(1);
    let slot_index = (head % RING_CAPACITY as u64) as usize;
    let slot = &SLOTS[slot_index];
    let mut data = EventSlotData {
        header: EventRecordHeader {
            sequence,
            timestamp,
            rule_id,
            domain,
            action,
            decision,
            pid,
            tid,
            access,
            path_units: path_units as u32,
            detail_units: detail_units as u32,
        },
        path: [0u16; MAX_EVENT_PATH_UNITS],
        detail: [0u16; MAX_EVENT_DETAIL_UNITS],
    };
    data.path[..path_units].copy_from_slice(&path[..path_units]);
    data.detail[..detail_units].copy_from_slice(&detail[..detail_units]);
    unsafe {
        (*slot.data.get()).write(data);
    }
    slot.sequence.store(sequence, Ordering::Release);
    ENQUEUED.fetch_add(1, Ordering::Relaxed);
}

fn push_utf16(out: &mut PayloadBuf, units: &[u16]) -> Result<(), NTSTATUS> {
    for unit in units {
        out.push_bytes(&unit.to_le_bytes())?;
    }
    Ok(())
}

pub fn handle_start(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() != MonitorStartRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request =
        MonitorStartRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let response = start(request.flags)?;
    encode_response(&response)
}

pub fn handle_stop(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() != MonitorStopRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request =
        MonitorStopRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.flags != 0 || request.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    encode_response(&stop())
}

pub fn handle_pull(payload: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    if payload.len() != EventPullRequest::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let request = EventPullRequest::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)?;
    if request.flags != 0 || request.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let limit = request.limit.clamp(1, MAX_EVENT_PULL_EVENTS) as usize;
    let mut out = PayloadBuf::new(PULL_PAYLOAD_CAPACITY)?;
    let header_offset = out.len();
    out.push_struct(&EventPullResponse::default())?;
    let mut tail = TAIL.load(Ordering::Acquire);
    let mut count = 0usize;
    while count < limit {
        let slot_index = (tail % RING_CAPACITY as u64) as usize;
        let slot = &SLOTS[slot_index];
        if slot.sequence.load(Ordering::Acquire) != tail.wrapping_add(1) {
            break;
        }
        let data = unsafe { &*(slot.data.get() as *const EventSlotData) };
        let path_units = (data.header.path_units as usize).min(MAX_EVENT_PATH_UNITS);
        let detail_units = (data.header.detail_units as usize).min(MAX_EVENT_DETAIL_UNITS);
        let needed = EventRecordHeader::SIZE + (path_units + detail_units) * 2;
        if out.len().saturating_add(needed) > PULL_PAYLOAD_CAPACITY {
            break;
        }
        let mut header_bytes = [0u8; EventRecordHeader::SIZE];
        if !data.header.encode_to(&mut header_bytes) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        out.push_bytes(&header_bytes)?;
        push_utf16(&mut out, &data.path[..path_units])?;
        push_utf16(&mut out, &data.detail[..detail_units])?;
        tail = tail.wrapping_add(1);
        count += 1;
    }
    TAIL.store(tail, Ordering::Release);
    let header = EventPullResponse {
        flags: 0,
        count: count as u32,
        dropped_count: dropped_count(),
        total_events: enqueued_count(),
        next_sequence: next_sequence(),
        coalesced_count: coalesced_count(),
    };
    if !out.write_struct_at(header_offset, &header) {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    out.finish()
}

fn encode_response<T: ProtoStruct>(response: &T) -> Result<Vec<u8>, NTSTATUS> {
    let mut out = PayloadBuf::new(T::SIZE)?;
    out.push_struct(response)?;
    out.finish()
}
