use crate::rules;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};
use opensysview_proto::{event_decision, network_op, offset_module, rule_domain};
use wdk_sys::ntddk::{IoCreateDevice, IoDeleteDevice};
use wdk_sys::{HANDLE, NTSTATUS, PDEVICE_OBJECT, PDRIVER_OBJECT};

const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001_u32 as i32;
const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BB_u32 as i32;

const KERNEL_POINTER_MIN: u64 = 0xFFFF_8000_0000_0000;

const FWP_UINT8: u32 = 1;
const FWP_UINT16: u32 = 2;
const FWP_UINT32: u32 = 3;
const FWP_UINT64: u32 = 4;
const FWP_BYTE_ARRAY16_TYPE: u32 = 11;

const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
const FWP_ACTION_CONTINUE: u32 = 0x0000_2006;
const FWP_ACTION_CALLOUT_UNKNOWN: u32 = 0x0000_4005;

const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
const FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED: u32 = 0x0000_0010;
const RPC_C_AUTHN_WINNT: u32 = 10;

const FWPS_METADATA_FIELD_PROCESS_PATH: u32 = 0x0000_0008;
const FWPS_METADATA_FIELD_PROCESS_ID: u32 = 0x0000_0020;

const FIELD_IP_LOCAL_ADDRESS: usize = 2;
const FIELD_IP_LOCAL_PORT: usize = 4;
const FIELD_IP_PROTOCOL: usize = 5;
const FIELD_IP_REMOTE_ADDRESS: usize = 6;
const FIELD_IP_REMOTE_PORT: usize = 7;

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;

const LAYER_V4_SEND: u32 = 0;
const LAYER_V6_SEND: u32 = 1;
const LAYER_V4_RECV: u32 = 2;
const LAYER_V6_RECV: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
    Guid {
        data1,
        data2,
        data3,
        data4,
    }
}

const SUBLAYER_KEY: Guid = guid(
    0x6d8f7c21,
    0x3b54,
    0x4f0c,
    [0x8f, 0x1e, 0x22, 0x6a, 0x90, 0x33, 0x7c, 0xd4],
);

const CALLOUT_KEYS: [Guid; 4] = [
    guid(
        0x8f21b6c0,
        0x4f17,
        0x4a6e,
        [0x9d, 0x4a, 0x2b, 0x6f, 0x1c, 0x52, 0x8e, 0x11],
    ),
    guid(
        0x8f21b6c1,
        0x4f17,
        0x4a6e,
        [0x9d, 0x4a, 0x2b, 0x6f, 0x1c, 0x52, 0x8e, 0x11],
    ),
    guid(
        0x8f21b6c2,
        0x4f17,
        0x4a6e,
        [0x9d, 0x4a, 0x2b, 0x6f, 0x1c, 0x52, 0x8e, 0x11],
    ),
    guid(
        0x8f21b6c3,
        0x4f17,
        0x4a6e,
        [0x9d, 0x4a, 0x2b, 0x6f, 0x1c, 0x52, 0x8e, 0x11],
    ),
];

const LAYER_KEYS: [Guid; 4] = [
    guid(
        0xc38d57d1,
        0x05a7,
        0x4c33,
        [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
    ),
    guid(
        0x4a72393b,
        0x319f,
        0x44bc,
        [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
    ),
    guid(
        0xe1cd9fe7,
        0xf4b5,
        0x4273,
        [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
    ),
    guid(
        0xa3b42c97,
        0x9f04,
        0x4672,
        [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
    ),
];

#[repr(C)]
struct FwpByteBlob {
    size: u32,
    _pad: u32,
    data: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpValue0 {
    kind: u32,
    _pad: u32,
    data: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpsIncomingValue0 {
    value: FwpValue0,
}

#[repr(C)]
struct FwpsIncomingValues0 {
    layer_id: u16,
    value_count: u32,
    incoming_value: *mut FwpsIncomingValue0,
}

#[repr(C)]
struct FwpsIncomingMetadataValues0 {
    current_metadata_values: u32,
    flags: u32,
    reserved: u64,
    discard_metadata: [u8; 16],
    flow_handle: u64,
    ip_header_size: u32,
    transport_header_size: u32,
    process_path: *mut FwpByteBlob,
    token: u64,
    process_id: u64,
}

#[repr(C)]
struct FwpsClassifyOut0 {
    action_type: u32,
    _pad: u32,
    out_context: u64,
    filter_id: u64,
    rights: u32,
    flags: u32,
    reserved: u32,
    _pad2: u32,
}

type ClassifyFn0 = unsafe extern "system" fn(
    *const FwpsIncomingValues0,
    *const FwpsIncomingMetadataValues0,
    *mut c_void,
    *const c_void,
    u64,
    *mut FwpsClassifyOut0,
);
type NotifyFn0 = unsafe extern "system" fn(u32, *const Guid, *const c_void) -> NTSTATUS;
type FlowDeleteFn0 = unsafe extern "system" fn(u16, u32, u64);

#[repr(C)]
struct FwpsCallout0 {
    callout_key: Guid,
    flags: u32,
    _pad: u32,
    classify_fn: Option<ClassifyFn0>,
    notify_fn: Option<NotifyFn0>,
    flow_delete_fn: Option<FlowDeleteFn0>,
}

#[repr(C)]
struct FwpmDisplayData0 {
    name: *mut u16,
    description: *mut u16,
}

#[repr(C)]
struct FwpmAction0 {
    action_type: u32,
    callout_key: Guid,
}

#[repr(C)]
struct FwpmCallout0 {
    callout_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    _pad: u32,
    provider_key: *mut Guid,
    provider_data: FwpByteBlob,
    applicable_layer: Guid,
    callout_id: u32,
    _pad2: u32,
}

#[repr(C)]
struct FwpmSubLayer0 {
    sub_layer_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    _pad: u32,
    provider_key: *mut Guid,
    provider_data: FwpByteBlob,
    weight: u16,
    _pad2: [u8; 6],
}

#[repr(C)]
struct FwpmSession0 {
    session_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    txn_wait_timeout_in_msec: u32,
    process_id: u32,
    _pad: u32,
    sid: *mut c_void,
    username: *mut u16,
    kernel_mode: i32,
    _pad2: u32,
}

#[repr(C)]
struct FwpmFilter0 {
    filter_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    _pad: u32,
    provider_key: *mut Guid,
    provider_data: FwpByteBlob,
    layer_key: Guid,
    sub_layer_key: Guid,
    weight: FwpValue0,
    num_filter_conditions: u32,
    _pad2: u32,
    filter_condition: *mut c_void,
    action: FwpmAction0,
    _pad3: u32,
    context: [u64; 2],
    reserved: *mut Guid,
    filter_id: u64,
    effective_weight: FwpValue0,
}

const _: () = {
    assert!(core::mem::size_of::<Guid>() == 16);
    assert!(core::mem::size_of::<FwpValue0>() == 16);
    assert!(core::mem::size_of::<FwpsIncomingValues0>() == 16);
    assert!(core::mem::size_of::<FwpsIncomingValue0>() == 16);
    assert!(core::mem::size_of::<FwpsClassifyOut0>() == 40);
    assert!(core::mem::size_of::<FwpsCallout0>() == 48);
    assert!(core::mem::size_of::<FwpmCallout0>() == 88);
    assert!(core::mem::size_of::<FwpmSubLayer0>() == 72);
    assert!(core::mem::size_of::<FwpmSession0>() == 72);
    assert!(core::mem::size_of::<FwpmFilter0>() == 200);
};

type FwpsCalloutRegister0Fn =
    unsafe extern "system" fn(*mut c_void, *const FwpsCallout0, *mut u32) -> NTSTATUS;
type FwpsCalloutUnregisterById0Fn = unsafe extern "system" fn(u32) -> NTSTATUS;
type FwpmEngineOpen0Fn = unsafe extern "system" fn(
    *const u16,
    u32,
    *mut c_void,
    *const FwpmSession0,
    *mut HANDLE,
) -> NTSTATUS;
type FwpmEngineClose0Fn = unsafe extern "system" fn(HANDLE) -> NTSTATUS;
type FwpmTransactionBegin0Fn = unsafe extern "system" fn(HANDLE, u32) -> NTSTATUS;
type FwpmTransactionCommit0Fn = unsafe extern "system" fn(HANDLE) -> NTSTATUS;
type FwpmTransactionAbort0Fn = unsafe extern "system" fn(HANDLE) -> NTSTATUS;
type FwpmSubLayerAdd0Fn =
    unsafe extern "system" fn(HANDLE, *const FwpmSubLayer0, *mut c_void) -> NTSTATUS;
type FwpmSubLayerDeleteByKey0Fn =
    unsafe extern "system" fn(HANDLE, *const Guid) -> NTSTATUS;
type FwpmCalloutAdd0Fn = unsafe extern "system" fn(
    HANDLE,
    *const FwpmCallout0,
    *mut c_void,
    *mut u32,
) -> NTSTATUS;
type FwpmCalloutDeleteByKey0Fn =
    unsafe extern "system" fn(HANDLE, *const Guid) -> NTSTATUS;
type FwpmFilterAdd0Fn = unsafe extern "system" fn(
    HANDLE,
    *const FwpmFilter0,
    *mut c_void,
    *mut u64,
) -> NTSTATUS;
type FwpmFilterDeleteById0Fn = unsafe extern "system" fn(HANDLE, u64) -> NTSTATUS;

#[derive(Clone, Copy)]
struct WfpApis {
    register_callout: FwpsCalloutRegister0Fn,
    unregister_callout: FwpsCalloutUnregisterById0Fn,
    engine_open: FwpmEngineOpen0Fn,
    engine_close: FwpmEngineClose0Fn,
    transaction_begin: FwpmTransactionBegin0Fn,
    transaction_commit: FwpmTransactionCommit0Fn,
    transaction_abort: FwpmTransactionAbort0Fn,
    sublayer_add: FwpmSubLayerAdd0Fn,
    sublayer_delete: FwpmSubLayerDeleteByKey0Fn,
    callout_add: FwpmCalloutAdd0Fn,
    callout_delete: FwpmCalloutDeleteByKey0Fn,
    filter_add: FwpmFilterAdd0Fn,
    filter_delete: FwpmFilterDeleteById0Fn,
}

struct WfpState {
    apis: Option<WfpApis>,
    device: PDEVICE_OBJECT,
    engine: HANDLE,
    callout_ids: [u32; 4],
    callout_registered: [bool; 4],
    callout_added: [bool; 4],
    filter_ids: [u64; 4],
    filters_added: [bool; 4],
    sublayer_added: bool,
    transaction_active: bool,
}

impl WfpState {
    const fn new() -> Self {
        Self {
            apis: None,
            device: null_mut(),
            engine: null_mut(),
            callout_ids: [0; 4],
            callout_registered: [false; 4],
            callout_added: [false; 4],
            filter_ids: [0; 4],
            filters_added: [false; 4],
            sublayer_added: false,
            transaction_active: false,
        }
    }
}

struct WfpStateCell(UnsafeCell<WfpState>);
unsafe impl Sync for WfpStateCell {}

static STATE: WfpStateCell = WfpStateCell(UnsafeCell::new(WfpState::new()));
static READY: AtomicBool = AtomicBool::new(false);
pub fn is_ready() -> bool {
    READY.load(Ordering::Acquire)
}

fn resolve_fwp_fn<T: Copy>(
    snapshot: &crate::modules::ModuleSnapshot,
    name: &[u8],
) -> Option<T> {
    crate::offset_context::resolve_export_fn(offset_module::FWPKCLNT, snapshot, name)
}

fn resolve_apis(
    snapshot: &crate::modules::ModuleSnapshot,
) -> Result<WfpApis, NTSTATUS> {
    Ok(WfpApis {
        register_callout: resolve_fwp_fn(snapshot, b"FwpsCalloutRegister0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        unregister_callout: resolve_fwp_fn(snapshot, b"FwpsCalloutUnregisterById0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        engine_open: resolve_fwp_fn(snapshot, b"FwpmEngineOpen0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        engine_close: resolve_fwp_fn(snapshot, b"FwpmEngineClose0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        transaction_begin: resolve_fwp_fn(snapshot, b"FwpmTransactionBegin0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        transaction_commit: resolve_fwp_fn(snapshot, b"FwpmTransactionCommit0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        transaction_abort: resolve_fwp_fn(snapshot, b"FwpmTransactionAbort0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        sublayer_add: resolve_fwp_fn(snapshot, b"FwpmSubLayerAdd0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        sublayer_delete: resolve_fwp_fn(snapshot, b"FwpmSubLayerDeleteByKey0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        callout_add: resolve_fwp_fn(snapshot, b"FwpmCalloutAdd0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        callout_delete: resolve_fwp_fn(snapshot, b"FwpmCalloutDeleteByKey0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        filter_add: resolve_fwp_fn(snapshot, b"FwpmFilterAdd0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
        filter_delete: resolve_fwp_fn(snapshot, b"FwpmFilterDeleteById0")
            .ok_or(STATUS_NOT_SUPPORTED)?,
    })
}

fn write_wide(text: &str, out: &mut [u16; 96]) {
    out.fill(0);
    let mut index = 0usize;
    for unit in text.encode_utf16() {
        if index + 1 >= out.len() {
            break;
        }
        out[index] = unit;
        index += 1;
    }
    out[index] = 0;
}

unsafe extern "system" fn callout_notify(
    _notify_type: u32,
    _filter_key: *const Guid,
    _filter: *const c_void,
) -> NTSTATUS {
    0
}

fn push_ascii(out: &mut [u16], pos: &mut usize, text: &str) {
    for byte in text.bytes() {
        if *pos + 1 >= out.len() {
            break;
        }
        out[*pos] = byte as u16;
        *pos += 1;
    }
}

fn push_u32_decimal(out: &mut [u16], pos: &mut usize, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    if value == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while value > 0 && count < digits.len() {
            digits[count] = b'0' + (value % 10) as u8;
            value /= 10;
            count += 1;
        }
    }
    while count > 0 {
        count -= 1;
        if *pos + 1 >= out.len() {
            return;
        }
        out[*pos] = digits[count] as u16;
        *pos += 1;
    }
}

fn push_hex_u16(out: &mut [u16], pos: &mut usize, value: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut started = false;
    for shift in (0..4).rev() {
        let nibble = ((value >> (shift * 4)) & 0xF) as usize;
        if !started && nibble == 0 && shift != 0 {
            continue;
        }
        started = true;
        if *pos + 1 >= out.len() {
            return;
        }
        out[*pos] = HEX[nibble] as u16;
        *pos += 1;
    }
}

fn format_ipv4(raw: u32, out: &mut [u16; 64]) -> usize {
    out.fill(0);
    let bytes = raw.to_be_bytes();
    let mut pos = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            push_ascii(out, &mut pos, ".");
        }
        push_u32_decimal(out, &mut pos, *byte as u32);
    }
    pos
}

fn format_ipv6(bytes: &[u8; 16], out: &mut [u16; 64]) -> usize {
    out.fill(0);
    let mut groups = [0u16; 8];
    for (index, group) in groups.iter_mut().enumerate() {
        *group = u16::from_be_bytes([bytes[index * 2], bytes[index * 2 + 1]]);
    }
    let mut best_start = 8usize;
    let mut best_len = 0usize;
    let mut current_start = 0usize;
    let mut current_len = 0usize;
    for (index, group) in groups.iter().enumerate() {
        if *group == 0 {
            if current_len == 0 {
                current_start = index;
            }
            current_len += 1;
            if current_len > best_len {
                best_start = current_start;
                best_len = current_len;
            }
        } else {
            current_len = 0;
        }
    }
    if best_len < 2 {
        best_start = 8;
        best_len = 0;
    }
    let mut pos = 0usize;
    let mut index = 0usize;
    while index < 8 {
        if index == best_start && best_len >= 2 {
            push_ascii(out, &mut pos, "::");
            index += best_len;
            continue;
        }
        if index > 0 && !(index == best_start + best_len && best_len >= 2) {
            push_ascii(out, &mut pos, ":");
        }
        push_hex_u16(out, &mut pos, groups[index]);
        index += 1;
    }
    pos
}

fn format_port(port: u16, out: &mut [u16; 8]) -> usize {
    out.fill(0);
    let mut pos = 0usize;
    push_u32_decimal(out, &mut pos, port as u32);
    pos
}

fn fixed_value(values: &FwpsIncomingValues0, index: usize) -> Option<FwpValue0> {
    if index >= values.value_count as usize || values.incoming_value.is_null() {
        return None;
    }
    Some(unsafe { core::ptr::read(values.incoming_value.add(index)) }.value)
}

fn value_u32(value: &FwpValue0) -> Option<u32> {
    match value.kind {
        FWP_UINT8 => Some(value.data as u8 as u32),
        FWP_UINT32 => Some(value.data as u32),
        FWP_UINT16 => Some(value.data as u16 as u32),
        _ => None,
    }
}

fn value_u16(value: &FwpValue0) -> Option<u16> {
    match value.kind {
        FWP_UINT8 => Some(value.data as u8 as u16),
        FWP_UINT16 => Some(value.data as u16),
        FWP_UINT32 => Some(value.data as u16),
        _ => None,
    }
}

fn direct_read_kernel(address: u64, out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    if address < KERNEL_POINTER_MIN {
        return false;
    }
    if address.checked_add(out.len() as u64).is_none() {
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(address as *const u8, out.as_mut_ptr(), out.len());
    }
    true
}

fn read_ipv6(value: &FwpValue0) -> Option<[u8; 16]> {
    if value.kind != FWP_BYTE_ARRAY16_TYPE {
        return None;
    }
    let mut bytes = [0u8; 16];
    direct_read_kernel(value.data, &mut bytes).then_some(bytes)
}

fn process_path_from_metadata(meta: &FwpsIncomingMetadataValues0) -> ([u16; 260], usize) {
    let mut path = [0u16; 260];
    if meta.current_metadata_values & FWPS_METADATA_FIELD_PROCESS_PATH == 0
        || meta.process_path.is_null()
    {
        return (path, 0);
    }
    let blob = unsafe { &*meta.process_path };
    if blob.data.is_null() || blob.size < 2 {
        return (path, 0);
    }
    let byte_len = (blob.size as usize).min(path.len() * 2);
    let mut bytes = [0u8; 520];
    let read_len = byte_len.min(bytes.len());
    if !direct_read_kernel(blob.data as usize as u64, &mut bytes[..read_len]) {
        return (path, 0);
    }
    let mut units = 0usize;
    while units * 2 + 1 < read_len && units < path.len() {
        let unit = u16::from_le_bytes([bytes[units * 2], bytes[units * 2 + 1]]);
        if unit == 0 {
            break;
        }
        path[units] = unit;
        units += 1;
    }
    (path, units)
}

fn classify_common(
    layer: u32,
    fixed: *const FwpsIncomingValues0,
    meta: *const FwpsIncomingMetadataValues0,
    classify_out: *mut FwpsClassifyOut0,
) {
    if classify_out.is_null() {
        return;
    }
    unsafe {
        (*classify_out).action_type = FWP_ACTION_CONTINUE;
    }
    if fixed.is_null() || !rules::has_network_rules() {
        return;
    }
    let fixed = unsafe { &*fixed };
    let is_v4 = matches!(layer, LAYER_V4_SEND | LAYER_V4_RECV);
    let is_send = matches!(layer, LAYER_V4_SEND | LAYER_V6_SEND);
    let Some(remote_address_value) = fixed_value(fixed, FIELD_IP_REMOTE_ADDRESS) else {
        return;
    };
    let mut ip_buffer = [0u16; 64];
    let ip_len = if is_v4 {
        let Some(raw) = value_u32(&remote_address_value) else {
            return;
        };
        format_ipv4(raw, &mut ip_buffer)
    } else {
        let Some(bytes) = read_ipv6(&remote_address_value) else {
            return;
        };
        format_ipv6(&bytes, &mut ip_buffer)
    };
    let target_port_value = if is_send {
        fixed_value(fixed, FIELD_IP_REMOTE_PORT)
    } else {
        fixed_value(fixed, FIELD_IP_LOCAL_PORT)
    };
    let Some(target_port_value) = target_port_value else {
        return;
    };
    let Some(target_port_raw) = value_u16(&target_port_value) else {
        return;
    };
    let mut port_buffer = [0u16; 8];
    let port_len = format_port(target_port_raw, &mut port_buffer);

    let mut process_path = [0u16; 260];
    let mut process_path_len = 0usize;
    let mut process_id = 0u32;
    if !meta.is_null() {
        let meta = unsafe { &*meta };
        if meta.current_metadata_values & FWPS_METADATA_FIELD_PROCESS_ID != 0
            && meta.process_id != 0
            && meta.process_id <= u32::MAX as u64
        {
            process_id = meta.process_id as u32;
        }
        let (path, len) = process_path_from_metadata(meta);
        process_path = path;
        process_path_len = len;
    }
    if process_id == 0 {
        process_id = unsafe { wdk_sys::ntddk::PsGetCurrentProcessId() as usize as u32 };
    }
    if process_id <= 4 {
        return;
    }
    let mut start_key = 0u64;
    if process_path_len == 0 && crate::util::at_passive() {
        let mut fallback = [0u16; 260];
        let (key, units) =
            crate::intercept::lookup_process_identity(process_id, &mut fallback);
        start_key = key;
        if units > 0 {
            process_path = fallback;
            process_path_len = units;
        }
    }
    if start_key != 0 && crate::comm_port::is_active_client_identity(process_id, start_key) {
        return;
    }
    let access = if is_send {
        network_op::SEND
    } else {
        network_op::RECV
    };
    let decision = rules::evaluate_network(
        process_id,
        start_key,
        &process_path[..process_path_len],
        &ip_buffer[..ip_len],
        &port_buffer[..port_len],
        access,
    );
    if decision.rule_id != 0 {
        let mut path_text = [0u16; 96];
        let mut path_pos = 0usize;
        for unit in &ip_buffer[..ip_len] {
            if path_pos + 1 >= path_text.len() {
                break;
            }
            path_text[path_pos] = *unit;
            path_pos += 1;
        }
        push_ascii(&mut path_text, &mut path_pos, ":");
        for unit in &port_buffer[..port_len] {
            if path_pos + 1 >= path_text.len() {
                break;
            }
            path_text[path_pos] = *unit;
            path_pos += 1;
        }
        let mut local_ip_buffer = [0u16; 64];
        let local_ip_len = if let Some(value) = fixed_value(fixed, FIELD_IP_LOCAL_ADDRESS) {
            if is_v4 {
                value_u32(&value)
                    .map(|raw| format_ipv4(raw, &mut local_ip_buffer))
                    .unwrap_or(0)
            } else {
                read_ipv6(&value)
                    .map(|bytes| format_ipv6(&bytes, &mut local_ip_buffer))
                    .unwrap_or(0)
            }
        } else {
            0
        };
        let local_port = fixed_value(fixed, FIELD_IP_LOCAL_PORT)
            .and_then(|value| value_u16(&value))
            .unwrap_or(0);
        let protocol = fixed_value(fixed, FIELD_IP_PROTOCOL)
            .and_then(|value| value_u32(&value))
            .unwrap_or(0);
        let mut detail = [0u16; 260];
        let mut detail_pos = 0usize;
        if local_ip_len > 0 {
            for unit in &local_ip_buffer[..local_ip_len] {
                if detail_pos + 1 >= detail.len() {
                    break;
                }
                detail[detail_pos] = *unit;
                detail_pos += 1;
            }
            push_ascii(&mut detail, &mut detail_pos, ":");
        }
        push_u32_decimal(&mut detail, &mut detail_pos, local_port as u32);
        push_ascii(&mut detail, &mut detail_pos, " proto=");
        push_u32_decimal(&mut detail, &mut detail_pos, protocol);
        push_ascii(
            &mut detail,
            &mut detail_pos,
            if is_send {
                " dir=send"
            } else {
                " dir=recv"
            },
        );
        crate::monitor::record(
            rule_domain::NETWORK,
            decision.action,
            decision.decision,
            process_id,
            crate::util::current_tid() as u32,
            decision.rule_id,
            access,
            &path_text[..path_pos],
            &detail[..detail_pos],
        );
        if decision.decision == event_decision::BLOCKED {
            unsafe {
                (*classify_out).action_type = FWP_ACTION_BLOCK;
                (*classify_out).rights &= !1;
            }
            return;
        }
    }
    unsafe {
        (*classify_out).action_type = FWP_ACTION_CONTINUE;
    }
}

macro_rules! classify_wrapper {
    ($name:ident, $layer:expr) => {
        unsafe extern "system" fn $name(
            fixed: *const FwpsIncomingValues0,
            meta: *const FwpsIncomingMetadataValues0,
            _layer_data: *mut c_void,
            _filter: *const c_void,
            _flow_context: u64,
            classify_out: *mut FwpsClassifyOut0,
        ) {
            classify_common($layer, fixed, meta, classify_out);
        }
    };
}

classify_wrapper!(classify_v4_send, LAYER_V4_SEND);
classify_wrapper!(classify_v6_send, LAYER_V6_SEND);
classify_wrapper!(classify_v4_recv, LAYER_V4_RECV);
classify_wrapper!(classify_v6_recv, LAYER_V6_RECV);

const CLASSIFY_FNS: [ClassifyFn0; 4] = [
    classify_v4_send,
    classify_v6_send,
    classify_v4_recv,
    classify_v6_recv,
];

fn cleanup(state: &mut WfpState) {
    let Some(apis) = state.apis else {
        return;
    };
    if !state.engine.is_null() {
        if state.transaction_active {
            unsafe {
                let _ = (apis.transaction_abort)(state.engine);
            }
            state.transaction_active = false;
        }
        for index in 0..4 {
            if state.filters_added[index] {
                unsafe {
                    let _ = (apis.filter_delete)(state.engine, state.filter_ids[index]);
                }
                state.filters_added[index] = false;
                state.filter_ids[index] = 0;
            }
        }
        for index in 0..4 {
            if state.callout_added[index] {
                unsafe {
                    let _ = (apis.callout_delete)(state.engine, &CALLOUT_KEYS[index]);
                }
                state.callout_added[index] = false;
            }
        }
        if state.sublayer_added {
            unsafe {
                let _ = (apis.sublayer_delete)(state.engine, &SUBLAYER_KEY);
            }
            state.sublayer_added = false;
        }
        unsafe {
            let _ = (apis.engine_close)(state.engine);
        }
        state.engine = null_mut();
    }
    for index in 0..4 {
        if state.callout_registered[index] {
            unsafe {
                let _ = (apis.unregister_callout)(state.callout_ids[index]);
            }
            state.callout_registered[index] = false;
            state.callout_ids[index] = 0;
        }
    }
    if !state.device.is_null() {
        unsafe {
            IoDeleteDevice(state.device);
        }
        state.device = null_mut();
    }
    state.apis = None;
    READY.store(false, Ordering::Release);
}

pub unsafe fn init(driver_object: PDRIVER_OBJECT) -> Result<(), NTSTATUS> {
    if READY.load(Ordering::Acquire) {
        return Ok(());
    }
    let snapshot = crate::modules::ModuleSnapshot::capture().map_err(|_| STATUS_UNSUCCESSFUL)?;
    let apis = resolve_apis(&snapshot)?;
    let state = unsafe { &mut *STATE.0.get() };
    *state = WfpState::new();
    state.apis = Some(apis);

    let mut device: PDEVICE_OBJECT = null_mut();
    let create_status = unsafe {
        IoCreateDevice(
            driver_object,
            0,
            null_mut(),
            FILE_DEVICE_UNKNOWN,
            0,
            0,
            &mut device,
        )
    };
    if create_status < 0 || device.is_null() {
        state.apis = None;
        return Err(create_status);
    }
    state.device = device;
    let device_ptr = device.cast::<c_void>();

    for index in 0..4 {
        let callout = FwpsCallout0 {
            callout_key: CALLOUT_KEYS[index],
            flags: 0,
            _pad: 0,
            classify_fn: Some(CLASSIFY_FNS[index]),
            notify_fn: Some(callout_notify),
            flow_delete_fn: None,
        };
        let mut callout_id = 0u32;
        let status = unsafe {
            (apis.register_callout)(device_ptr, &callout, &mut callout_id)
        };
        if status < 0 {
            cleanup(state);
            return Err(status);
        }
        state.callout_ids[index] = callout_id;
        state.callout_registered[index] = true;
    }

    let session = FwpmSession0 {
        session_key: Guid {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        },
        display_data: FwpmDisplayData0 {
            name: null_mut(),
            description: null_mut(),
        },
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        txn_wait_timeout_in_msec: 0,
        process_id: 0,
        _pad: 0,
        sid: null_mut(),
        username: null_mut(),
        kernel_mode: 0,
        _pad2: 0,
    };
    let mut engine: HANDLE = null_mut();
    let status = unsafe {
        (apis.engine_open)(
            core::ptr::null(),
            RPC_C_AUTHN_WINNT,
            null_mut(),
            &session,
            &mut engine,
        )
    };
    if status < 0 || engine.is_null() {
        cleanup(state);
        return Err(if status < 0 { status } else { STATUS_UNSUCCESSFUL });
    }
    state.engine = engine;

    let status = unsafe { (apis.transaction_begin)(engine, 0) };
    if status < 0 {
        cleanup(state);
        return Err(status);
    }
    state.transaction_active = true;

    let mut sub_name = [0u16; 96];
    let mut sub_desc = [0u16; 96];
    write_wide("OpenSysView WFP Rules", &mut sub_name);
    write_wide("OpenSysView network rule sublayer", &mut sub_desc);
    let sublayer = FwpmSubLayer0 {
        sub_layer_key: SUBLAYER_KEY,
        display_data: FwpmDisplayData0 {
            name: sub_name.as_mut_ptr(),
            description: sub_desc.as_mut_ptr(),
        },
        flags: 0,
        _pad: 0,
        provider_key: null_mut(),
        provider_data: FwpByteBlob {
            size: 0,
            _pad: 0,
            data: null_mut(),
        },
        weight: 0xFFFF,
        _pad2: [0; 6],
    };
    let status = unsafe { (apis.sublayer_add)(engine, &sublayer, null_mut()) };
    if status < 0 {
        cleanup(state);
        return Err(status);
    }
    state.sublayer_added = true;

    for index in 0..4 {
        let mut callout_name = [0u16; 96];
        let mut callout_desc = [0u16; 96];
        let label = match index {
            0 => "OpenSysView ALE Connect V4",
            1 => "OpenSysView ALE Connect V6",
            2 => "OpenSysView ALE RecvAccept V4",
            _ => "OpenSysView ALE RecvAccept V6",
        };
        write_wide(label, &mut callout_name);
        write_wide("OpenSysView network rule callout", &mut callout_desc);
        let callout = FwpmCallout0 {
            callout_key: CALLOUT_KEYS[index],
            display_data: FwpmDisplayData0 {
                name: callout_name.as_mut_ptr(),
                description: callout_desc.as_mut_ptr(),
            },
            flags: 0,
            _pad: 0,
            provider_key: null_mut(),
            provider_data: FwpByteBlob {
                size: 0,
                _pad: 0,
                data: null_mut(),
            },
            applicable_layer: LAYER_KEYS[index],
            callout_id: state.callout_ids[index],
            _pad2: 0,
        };
        let mut added_id = 0u32;
        let status = unsafe {
            (apis.callout_add)(engine, &callout, null_mut(), &mut added_id)
        };
        if status < 0 {
            cleanup(state);
            return Err(status);
        }
        state.callout_added[index] = true;

        let mut filter_name = [0u16; 96];
        let mut filter_desc = [0u16; 96];
        write_wide(label, &mut filter_name);
        write_wide("OpenSysView network rule filter", &mut filter_desc);
        let weight_value: u64 = 0x0000_FFFF_FFFF_FFFF;
        let filter = FwpmFilter0 {
            filter_key: Guid {
                data1: 0,
                data2: 0,
                data3: 0,
                data4: [0; 8],
            },
            display_data: FwpmDisplayData0 {
                name: filter_name.as_mut_ptr(),
                description: filter_desc.as_mut_ptr(),
            },
            flags: FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED,
            _pad: 0,
            provider_key: null_mut(),
            provider_data: FwpByteBlob {
                size: 0,
                _pad: 0,
                data: null_mut(),
            },
            layer_key: LAYER_KEYS[index],
            sub_layer_key: SUBLAYER_KEY,
            weight: FwpValue0 {
                kind: FWP_UINT64,
                _pad: 0,
                data: (&weight_value as *const u64) as usize as u64,
            },
            num_filter_conditions: 0,
            _pad2: 0,
            filter_condition: null_mut(),
            action: FwpmAction0 {
                action_type: FWP_ACTION_CALLOUT_UNKNOWN,
                callout_key: CALLOUT_KEYS[index],
            },
            _pad3: 0,
            context: [0; 2],
            reserved: null_mut(),
            filter_id: 0,
            effective_weight: FwpValue0 {
                kind: 0,
                _pad: 0,
                data: 0,
            },
        };
        let mut filter_id = 0u64;
        let status = unsafe {
            (apis.filter_add)(engine, &filter, null_mut(), &mut filter_id)
        };
        if status < 0 {
            cleanup(state);
            return Err(status);
        }
        state.filter_ids[index] = filter_id;
        state.filters_added[index] = true;
    }

    let status = unsafe { (apis.transaction_commit)(engine) };
    if status < 0 {
        cleanup(state);
        return Err(status);
    }
    state.transaction_active = false;
    READY.store(true, Ordering::Release);
    klog_info!(
        "network_rules: WFP ALE callout registered callouts={}/{}/{}/{}",
        state.callout_ids[0],
        state.callout_ids[1],
        state.callout_ids[2],
        state.callout_ids[3]
    );
    Ok(())
}

pub fn shutdown() {
    if !READY.load(Ordering::Acquire) && unsafe { (*STATE.0.get()).apis.is_none() } {
        return;
    }
    let state = unsafe { &mut *STATE.0.get() };
    cleanup(state);
    klog_info!("network_rules: WFP ALE callout removed");
}

