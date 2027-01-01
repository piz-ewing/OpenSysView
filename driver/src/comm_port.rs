use crate::flt::{self, PFLT_FILTER, PFLT_PORT};
use crate::lifecycle;
use crate::memory;
use crate::offset_context;
use crate::offset_manifest;
use crate::offsets;
use crate::payload::PayloadBuf;
use crate::pool::RequestBuf;
use crate::process;
use crate::registry;
use crate::tables;
use crate::util::{object_attributes, WideBuf};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use opensysview_proto::{
    ntstatus as proto_status, opcode, DriverVersionResponse, EnableFileMonitoringResponse,
    HelloRequest, HelloResponse,
    MemoryRequest, ProtoStruct, RequestHeader, ResponseHeader, StatusResponse,
    DEFAULT_MAX_CONNECTIONS, DRIVER_VERSION, HEADER_SIZE, MAX_CLIENT_CONNECTIONS,
    MAX_MESSAGE_SIZE, MAX_PAYLOAD_SIZE, PROTOCOL_VERSION,
};
use wdk_sys::ntddk::{
    ExFreePool, IoGetCurrentProcess, PsGetProcessId, PsGetProcessStartKey,
    SeLocateProcessImageName,
};
use wdk_sys::{NTSTATUS, PEPROCESS, PVOID, STATUS_SUCCESS, UNICODE_STRING};

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023_u32 as i32;
const STATUS_INVALID_DEVICE_STATE: NTSTATUS = 0xC000_0184_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;

extern "C" {
    fn OsvProbeReadCopy(destination: PVOID, source: *const c_void, length: u32) -> NTSTATUS;
    fn OsvProbeWriteCopy(destination: PVOID, source: *const c_void, length: u32) -> NTSTATUS;
    fn OsvKernelReadCopy(destination: PVOID, source: *const c_void, length: u32) -> NTSTATUS;
    fn OsvKernelWriteCopy(destination: PVOID, source: *const c_void, length: u32) -> NTSTATUS;
}

extern "system" {
    fn KeDelayExecutionThread(wait_mode: i8, alertable: u8, interval: *const i64) -> NTSTATUS;
}

const SLOT_FREE: u32 = 0;
const SLOT_RESERVING: u32 = 1;
const SLOT_ACTIVE: u32 = 2;
const SLOT_CLOSING: u32 = 3;

struct ConnectionSlot {
    state: AtomicU32,
    pid: AtomicU32,
    start_key: AtomicU64,
    image_hash: [AtomicU64; 4],
    client_port: AtomicUsize,
    filter: AtomicUsize,
}

impl ConnectionSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(SLOT_FREE),
            pid: AtomicU32::new(0),
            start_key: AtomicU64::new(0),
            image_hash: [const { AtomicU64::new(0) }; 4],
            client_port: AtomicUsize::new(0),
            filter: AtomicUsize::new(0),
        }
    }
}

fn current_process_identity() -> (u32, u64) {
    let process = unsafe { IoGetCurrentProcess() };
    (
        unsafe { PsGetProcessId(process) as usize as u32 },
        unsafe { PsGetProcessStartKey(process) },
    )
}

fn current_image_path_digest() -> Option<[u8; 32]> {
    let process: PEPROCESS = unsafe { IoGetCurrentProcess() };
    let mut unicode_ptr: *mut UNICODE_STRING = null_mut();
    let status = unsafe { SeLocateProcessImageName(process, &mut unicode_ptr) };
    if status < 0 || unicode_ptr.is_null() {
        if !unicode_ptr.is_null() {
            unsafe {
                ExFreePool(unicode_ptr.cast());
            }
        }
        return None;
    }
    let mut unicode = core::mem::MaybeUninit::<UNICODE_STRING>::zeroed();
    let copy_status = unsafe {
        OsvKernelReadCopy(
            unicode.as_mut_ptr().cast(),
            unicode_ptr.cast(),
            core::mem::size_of::<UNICODE_STRING>() as u32,
        )
    };
    let mut hasher = opensysview_proto::Sha256::new();
    let mut valid = false;
    if copy_status >= 0 {
        let unicode = unsafe { unicode.assume_init() };
        let byte_len = (unicode.Length as usize).min(32 * 1024);
        if byte_len >= 2 && byte_len.is_multiple_of(2) && !unicode.Buffer.is_null() {
            let mut offset = 0usize;
            let mut chunk = [0u8; 256];
            let mut read_ok = true;
            while offset < byte_len {
                let take = (byte_len - offset).min(chunk.len());
                let status = unsafe {
                    OsvKernelReadCopy(
                        chunk.as_mut_ptr().cast(),
                        (unicode.Buffer as *const u8).add(offset).cast(),
                        take as u32,
                    )
                };
                if status < 0 {
                    read_ok = false;
                    break;
                }
                hasher.update(&chunk[..take]);
                offset += take;
            }
            valid = read_ok && offset == byte_len;
        }
    }
    unsafe {
        ExFreePool(unicode_ptr.cast());
    }
    valid.then(|| hasher.finalize())
}

fn load_slot_image_digest(slot: &ConnectionSlot) -> [u8; 32] {
    let mut digest = [0u8; 32];
    for (index, word) in slot.image_hash.iter().enumerate() {
        digest[index * 8..index * 8 + 8]
            .copy_from_slice(&word.load(Ordering::Acquire).to_le_bytes());
    }
    digest
}

fn store_slot_image_digest(slot: &ConnectionSlot, digest: &[u8; 32]) {
    for (index, chunk) in digest.as_chunks::<8>().0.iter().enumerate() {
        slot.image_hash[index].store(u64::from_le_bytes(*chunk), Ordering::Release);
    }
}

fn clear_slot_image_digest(slot: &ConnectionSlot) {
    for word in &slot.image_hash {
        word.store(0, Ordering::Release);
    }
}

static CONNECTION_SLOTS: [ConnectionSlot; MAX_CLIENT_CONNECTIONS as usize] =
    [const { ConnectionSlot::new() }; MAX_CLIENT_CONNECTIONS as usize];

fn reserve_connection_slot() -> Option<&'static ConnectionSlot> {
    CONNECTION_SLOTS.iter().find(|slot| {
        slot.state
            .compare_exchange(
                SLOT_FREE,
                SLOT_RESERVING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    })
}

fn connection_slot_from_cookie(cookie: PVOID) -> Option<&'static ConnectionSlot> {
    let address = cookie as usize;
    let base = CONNECTION_SLOTS.as_ptr() as usize;
    let stride = core::mem::size_of::<ConnectionSlot>();
    if address < base || stride == 0 {
        return None;
    }
    let offset = address - base;
    if !offset.is_multiple_of(stride) {
        return None;
    }
    let index = offset / stride;
    CONNECTION_SLOTS.get(index)
}

pub(crate) fn is_active_client_identity(pid: u32, start_key: u64) -> bool {
    CONNECTION_SLOTS.iter().any(|slot| {
        slot.state.load(Ordering::Acquire) == SLOT_ACTIVE
            && slot.pid.load(Ordering::Acquire) == pid
            && slot.start_key.load(Ordering::Acquire) == start_key
    })
}

pub unsafe fn close_all_clients(filter: PFLT_FILTER) {
    if filter.is_null() {
        return;
    }
    let interval: i64 = -10_000;
    loop {
        let mut closing = false;
        for slot in &CONNECTION_SLOTS {
            let state = slot.state.load(Ordering::Acquire);
            if state != SLOT_ACTIVE {
                if state == SLOT_CLOSING || state == SLOT_RESERVING {
                    closing = true;
                }
                continue;
            }
            if slot
                .state
                .compare_exchange(
                    SLOT_ACTIVE,
                    SLOT_CLOSING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                if slot.state.load(Ordering::Acquire) == SLOT_CLOSING {
                    closing = true;
                }
                continue;
            }
            let port = slot.client_port.swap(0, Ordering::AcqRel);
            let _ = slot.filter.swap(0, Ordering::AcqRel);
            slot.pid.store(0, Ordering::Release);
            slot.start_key.store(0, Ordering::Release);
            clear_slot_image_digest(slot);
            if port != 0 {
                let mut client_port = port as PFLT_PORT;
                unsafe {
                    flt::close_client_port(filter, &mut client_port);
                }
            }
            slot.state.store(SLOT_FREE, Ordering::Release);
            lifecycle::client_disconnected();
        }
        if !closing {
            break;
        }
        unsafe {
            KeDelayExecutionThread(0, 0, &interval);
        }
    }
}

pub unsafe fn create(filter: PFLT_FILTER) -> Result<PFLT_PORT, NTSTATUS> {
    let Some(name_buf) = WideBuf::<32>::from_str("\\OpenSysViewPort") else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let mut name = name_buf.as_unicode();

    let descriptor = match unsafe { flt::build_default_security_descriptor() } {
        Ok(descriptor) => descriptor,
        Err(status) => {
            klog_error!(
                "FltBuildDefaultSecurityDescriptor failed status=0x{:08X}",
                status as u32
            );
            return Err(status);
        }
    };

    let mut attributes = object_attributes(
        &mut name as *mut _,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        descriptor,
    );
    let mut port: PFLT_PORT = null_mut();
    let status = unsafe {
        flt::create_communication_port(
            filter,
            &mut port,
            &mut attributes,
            Some(connect_notify),
            Some(disconnect_notify),
            Some(message_notify),
            opensysview_proto::DEFAULT_MAX_CONNECTIONS,
        )
    };
    unsafe {
        flt::free_security_descriptor(descriptor);
    }

    if status < 0 || port.is_null() {
        klog_error!(
            "FltCreateCommunicationPort failed status=0x{:08X}",
            status as u32
        );
        return Err(if status < 0 { status } else { STATUS_INVALID_PARAMETER });
    }

    klog_info!("communication port created");
    Ok(port)
}

unsafe extern "system" fn connect_notify(
    client_port: PFLT_PORT,
    _server_port_cookie: PVOID,
    _connection_context: PVOID,
    size_of_context: u32,
    connection_cookie: *mut PVOID,
) -> NTSTATUS {
    if connection_cookie.is_null() {
        klog_error!("ConnectNotify: null ConnectionPortCookie");
        return STATUS_INVALID_PARAMETER;
    }
    *connection_cookie = null_mut();

    let (pid, start_key) = current_process_identity();
    let image_digest = match current_image_path_digest() {
        Some(digest) if pid != 0 && digest.iter().any(|byte| *byte != 0) => digest,
        _ => {
            klog_warn!(
                "ConnectNotify: rejected pid={} because caller identity/image path is unavailable",
                pid
            );
            return STATUS_ACCESS_DENIED;
        }
    };
    let sequence = lifecycle::next_connection_sequence();
    klog_info!(
        "ConnectNotify: seq={} pid={} tid={} context_size={}",
        sequence,
        pid,
        crate::util::current_tid(),
        size_of_context
    );
    if lifecycle::is_shutting_down() {
        klog_warn!(
            "ConnectNotify: rejected pid={} seq={} because driver is shutting down",
            pid,
            sequence
        );
        return STATUS_INVALID_DEVICE_STATE;
    }
    if !lifecycle::try_client_connected(MAX_CLIENT_CONNECTIONS) {
        klog_error!(
            "ConnectNotify: rejected pid={} seq={} connected_clients={} max={} status=STATUS_INSUFFICIENT_RESOURCES",
            pid,
            sequence,
            lifecycle::connected_clients(),
            DEFAULT_MAX_CONNECTIONS
        );
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let Some(slot) = reserve_connection_slot() else {
        lifecycle::client_disconnected();
        klog_error!(
            "ConnectNotify: rejected pid={} seq={} because no connection slot is available",
            pid,
            sequence
        );
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let filter = lifecycle::filter_handle();
    if filter.is_null() {
        slot.state.store(SLOT_FREE, Ordering::Release);
        lifecycle::client_disconnected();
        klog_error!(
            "ConnectNotify: rejected pid={} seq={} because filter handle is null",
            pid,
            sequence
        );
        return STATUS_INVALID_DEVICE_STATE;
    }
    slot.pid.store(pid, Ordering::Release);
    slot.start_key.store(start_key, Ordering::Release);
    store_slot_image_digest(slot, &image_digest);
    slot.filter.store(filter as usize, Ordering::Release);
    slot.client_port.store(client_port as usize, Ordering::Release);
    if lifecycle::is_shutting_down() {
        slot.client_port.store(0, Ordering::Release);
        slot.filter.store(0, Ordering::Release);
        slot.pid.store(0, Ordering::Release);
        slot.start_key.store(0, Ordering::Release);
        clear_slot_image_digest(slot);
        slot.state.store(SLOT_FREE, Ordering::Release);
        lifecycle::client_disconnected();
        return STATUS_INVALID_DEVICE_STATE;
    }
    slot.state.store(SLOT_ACTIVE, Ordering::Release);
    if lifecycle::is_shutting_down() {
        if slot
            .state
            .compare_exchange(
                SLOT_ACTIVE,
                SLOT_CLOSING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            slot.client_port.store(0, Ordering::Release);
            slot.filter.store(0, Ordering::Release);
            slot.pid.store(0, Ordering::Release);
            slot.start_key.store(0, Ordering::Release);
            clear_slot_image_digest(slot);
            slot.state.store(SLOT_FREE, Ordering::Release);
            lifecycle::client_disconnected();
        }
        return STATUS_INVALID_DEVICE_STATE;
    }
    *connection_cookie = slot as *const ConnectionSlot as *mut c_void;
    klog_info!(
        "ConnectNotify: accepted seq={} pid={} connected_clients={} max={}",
        sequence,
        pid,
        lifecycle::connected_clients(),
        DEFAULT_MAX_CONNECTIONS
    );
    STATUS_SUCCESS
}

unsafe extern "system" fn disconnect_notify(connection_cookie: PVOID) {
    let Some(slot) = connection_slot_from_cookie(connection_cookie) else {
        klog_warn!("DisconnectNotify: invalid cookie");
        return;
    };
    if slot
        .state
        .compare_exchange(
            SLOT_ACTIVE,
            SLOT_CLOSING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    let pid = slot.pid.swap(0, Ordering::AcqRel);
    slot.start_key.store(0, Ordering::Release);
    clear_slot_image_digest(slot);
    let port = slot.client_port.swap(0, Ordering::AcqRel);
    let filter = slot.filter.swap(0, Ordering::AcqRel) as PFLT_FILTER;
    if port != 0 && !filter.is_null() {
        let mut client_port = port as PFLT_PORT;
        unsafe {
            flt::close_client_port(filter, &mut client_port);
        }
    }
    slot.state.store(SLOT_FREE, Ordering::Release);
    lifecycle::client_disconnected();
    if !lifecycle::is_shutting_down() && lifecycle::connected_clients() == 0 {
        klog_warn!("DisconnectNotify: last client disconnected; disarming rules and monitor");
        crate::rules::disarm_all();
    }
    klog_info!(
        "DisconnectNotify: cookie_pid={} connected_clients={}",
        pid,
        lifecycle::connected_clients()
    );
}

fn small_payload<T: ProtoStruct>(value: &T) -> (i32, Vec<u8>) {
    match PayloadBuf::new(T::SIZE).and_then(|mut builder| {
        builder.push_struct(value)?;
        builder.finish()
    }) {
        Ok(payload) => (proto_status::SUCCESS, payload),
        Err(status) => (status, Vec::new()),
    }
}

fn result_payload(result: Result<Vec<u8>, NTSTATUS>) -> (i32, Vec<u8>) {
    match result {
        Ok(payload) => (proto_status::SUCCESS, payload),
        Err(status) => (status, Vec::new()),
    }
}

fn build_hello_response() -> (i32, Vec<u8>) {
    let (major, minor, build) = registry::os_version();
    let (lifecycle_state, _, _) = lifecycle::status_snapshot();
    let response = HelloResponse {
        driver_version: DRIVER_VERSION,
        protocol_version: PROTOCOL_VERSION,
        os_major: major,
        os_minor: minor,
        os_build: build,
        capabilities: lifecycle::capabilities(),
        lifecycle: lifecycle_state,
        max_message_size: MAX_MESSAGE_SIZE,
    };
    small_payload(&response)
}

fn decode_exact<T: ProtoStruct>(payload: &[u8]) -> Result<T, NTSTATUS> {
    if payload.len() != T::SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    T::decode_from(payload).ok_or(STATUS_INVALID_PARAMETER)
}

fn opcode_needs_exclusive_lock(opcode_value: u32) -> bool {
    matches!(
        opcode_value,
        opcode::ENABLE_FILE_MONITORING
            | opcode::WRITE_VIRTUAL_MEMORY
            | opcode::WRITE_PHYSICAL_MEMORY
            | opcode::CLEAR_UNLOADED_DRIVER_CACHE
            | opcode::FORCE_DELETE_FILE
            | opcode::BIND_MODULE_OFFSETS
            | opcode::CLEAR_MODULE_OFFSETS
            | opcode::RULE_SET_SNAPSHOT
            | opcode::MONITOR_START
            | opcode::MONITOR_STOP
            | opcode::EVENT_PULL
            | opcode::KERNEL_CONTROL
    )
}

fn handle_request(request: &RequestHeader, payload: &[u8]) -> (i32, Vec<u8>) {
    match request.opcode {
        opcode::HELLO => {
            if payload.len() != HelloRequest::SIZE {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            }
            let Some(hello) = HelloRequest::decode(payload) else {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            };
            if hello.protocol_version != PROTOCOL_VERSION {
                return (proto_status::NOT_SUPPORTED, Vec::new());
            }
            klog_info!(
                "HELLO app_version=0x{:08X} client_pid={}",
                hello.app_version,
                hello.client_pid
            );
            build_hello_response()
        }
        opcode::GET_CAPABILITIES => {
            if !payload.is_empty() {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            }
            build_hello_response()
        }
        opcode::GET_DRIVER_VERSION => {
            if !payload.is_empty() {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            }
            let response = DriverVersionResponse {
                driver_version: DRIVER_VERSION,
                protocol_version: PROTOCOL_VERSION,
            };
            small_payload(&response)
        }
        opcode::GET_STATUS => {
            if !payload.is_empty() {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            }
            let (lifecycle_state, clients, sequence) = lifecycle::status_snapshot();
            let response = StatusResponse {
                lifecycle: lifecycle_state,
                connected_clients: clients,
                capabilities: lifecycle::capabilities(),
                reserved: 0,
                state_sequence: sequence,
            };
            small_payload(&response)
        }
        opcode::ENABLE_FILE_MONITORING => {
            if !payload.is_empty() {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            }
            let status = lifecycle::enable_file_monitoring();
            if status < 0 {
                return (status, Vec::new());
            }
            let (lifecycle_state, _, _) = lifecycle::status_snapshot();
            let response = EnableFileMonitoringResponse {
                lifecycle: lifecycle_state,
                reserved: 0,
            };
            small_payload(&response)
        }
        opcode::DISCONNECT => {
            if !payload.is_empty() {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            }
            klog_info!("DISCONNECT request received");
            (proto_status::SUCCESS, Vec::new())
        }
        opcode::READ_VIRTUAL_MEMORY => {
            let request = match decode_exact::<MemoryRequest>(payload) {
                Ok(request) => request,
                Err(status) => return (status, Vec::new()),
            };
            if request.pid == u32::MAX || payload.len() != MemoryRequest::SIZE {
                return (proto_status::INVALID_PARAMETER, Vec::new());
            }
            result_payload(memory::handle_read_memory(&request, &payload[MemoryRequest::SIZE..]))
        }
        opcode::WRITE_VIRTUAL_MEMORY => result_payload(memory::handle_write_memory(payload)),
        opcode::READ_PHYSICAL_MEMORY => {
            let request = match decode_exact::<MemoryRequest>(payload) {
                Ok(request) => request,
                Err(status) => return (status, Vec::new()),
            };
            result_payload(memory::handle_read_physical(
                &request,
                &payload[MemoryRequest::SIZE..],
            ))
        }
        opcode::WRITE_PHYSICAL_MEMORY => {
            result_payload(memory::handle_write_physical(payload))
        }
        opcode::FORCE_DELETE_FILE => {
            result_payload(crate::file_ops::handle_force_delete(payload))
        }
        opcode::TRANSLATE_VIRTUAL_ADDRESS => result_payload(memory::handle_translate(payload)),
        opcode::QUERY_PROCESS_SUMMARY => result_payload(process::handle_summary(payload)),
        opcode::QUERY_PROCESS_TOKEN => result_payload(process::handle_token(payload)),
        opcode::QUERY_PROCESS_MODULES => result_payload(process::handle_modules(payload)),
        opcode::QUERY_PROCESS_MEMORY_MAP => {
            result_payload(process::handle_memory_map(payload))
        }
        opcode::QUERY_PROCESS_HANDLES => {
            result_payload(process::handle_process_handles(payload))
        }
        opcode::SET_PROCESS_PROTECTION => result_payload(process::handle_set_protection(payload)),
        opcode::QUERY_THREAD_DETAILS => result_payload(process::handle_thread_details(payload)),
        opcode::QUERY_THREAD_CONTEXT => result_payload(process::handle_thread_context(payload)),
        opcode::QUERY_THREAD_UNWIND => result_payload(process::handle_thread_unwind(payload)),
        opcode::QUERY_OBJECT_TYPE_METHODS => {
            result_payload(tables::handle_object_type_methods(payload))
        }
        opcode::QUERY_PROCESS_VAD => result_payload(process::handle_vad(payload)),
        opcode::QUERY_SYSTEM_HANDLES => {
            result_payload(crate::system_handles::handle_query_system_handles(payload))
        }
        opcode::QUERY_PROCESS_PROTECTION => result_payload(process::handle_protection(payload)),
        opcode::KERNEL_CONTROL => result_payload(crate::control::handle_kernel_control(payload)),
        opcode::MINIFILTER_CONTROL => {
            result_payload(crate::control::handle_minifilter_control(payload))
        }
        opcode::QUERY_TABLE => result_payload(tables::handle_query_table(payload)),
        opcode::GET_NDIS_PROPERTIES => result_payload(tables::handle_ndis_properties(payload)),
        opcode::GET_UNLOADED_DRIVERS => result_payload(tables::handle_get_unloaded_drivers(payload)),
        opcode::CLEAR_UNLOADED_DRIVER_CACHE => {
            result_payload(tables::handle_clear_unloaded_driver_cache(payload))
        }
        opcode::GET_DRIVER_DEVICES => result_payload(tables::handle_driver_devices(payload)),
        opcode::GET_DRIVER_IO_DISPATCH => result_payload(tables::handle_driver_dispatch(payload)),
        opcode::QUERY_OFFSET_MANIFEST => result_payload(offset_manifest::handle_query_manifest(payload)),
        opcode::QUERY_OFFSET_CONTEXT => result_payload(offset_context::handle_query_context(payload)),
        opcode::BIND_MODULE_OFFSETS => result_payload(offsets::handle_bind(payload)),
        opcode::CLEAR_MODULE_OFFSETS => result_payload(offsets::handle_clear(payload)),
        opcode::RULE_SET_SNAPSHOT => result_payload(crate::rules::handle_set_snapshot(payload)),
        opcode::RULE_GET_STATUS => result_payload(crate::rules::handle_status(payload)),
        opcode::MONITOR_START => result_payload(crate::monitor::handle_start(payload)),
        opcode::MONITOR_STOP => result_payload(crate::monitor::handle_stop(payload)),
        opcode::EVENT_PULL => result_payload(crate::monitor::handle_pull(payload)),
        other => {
            klog_warn!("unsupported opcode 0x{:08X}", other);
            (proto_status::NOT_SUPPORTED, Vec::new())
        }
    }
}

unsafe fn write_return_length(return_output_length: *mut u32, value: u32) -> NTSTATUS {
    let bytes = value.to_le_bytes();
    // ReturnOutputBufferLength may be a FltMgr-owned kernel pointer or a user pointer;
    // use SEH-protected copy without assuming a user address range.
    unsafe {
        OsvKernelWriteCopy(
            return_output_length.cast(),
            bytes.as_ptr().cast(),
            bytes.len() as u32,
        )
    }
}

unsafe extern "system" fn message_notify(
    port_cookie: PVOID,
    input_buffer: PVOID,
    input_buffer_length: u32,
    output_buffer: PVOID,
    output_buffer_length: u32,
    return_output_length: *mut u32,
) -> NTSTATUS {
    if return_output_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let status = unsafe { write_return_length(return_output_length, 0) };
    if status < 0 {
        return status;
    }

    let (caller_pid, caller_start_key) = current_process_identity();
    let Some(slot) = connection_slot_from_cookie(port_cookie) else {
        klog_error!(
            "MessageNotify: invalid port cookie from pid {}",
            caller_pid
        );
        return STATUS_ACCESS_DENIED;
    };
    let input_len = input_buffer_length as usize;
    if input_buffer.is_null() || input_len < HEADER_SIZE || input_buffer_length > MAX_MESSAGE_SIZE {
        klog_error!(
            "MessageNotify: invalid input buffer length={}",
            input_buffer_length
        );
        return STATUS_INVALID_PARAMETER;
    }

    let mut header_bytes = [0u8; HEADER_SIZE];
    let copy_status = unsafe {
        OsvProbeReadCopy(
            header_bytes.as_mut_ptr().cast(),
            input_buffer as *const c_void,
            HEADER_SIZE as u32,
        )
    };
    if copy_status < 0 {
        klog_error!(
            "MessageNotify: header copy failed status=0x{:08X}",
            copy_status as u32
        );
        return copy_status;
    }

    let Some(request) = RequestHeader::decode(&header_bytes) else {
        klog_error!("MessageNotify: failed to decode request header");
        return STATUS_INVALID_PARAMETER;
    };
    if !request.is_valid_envelope(input_len) {
        klog_error!(
            "MessageNotify: invalid envelope magic=0x{:08X} version={} opcode=0x{:X} payload_len={} input_len={}",
            request.magic,
            request.proto_version,
            request.opcode,
            request.payload_len,
            input_len
        );
        return STATUS_INVALID_PARAMETER;
    }
    let active = slot.state.load(Ordering::Acquire) == SLOT_ACTIVE
        && slot.client_port.load(Ordering::Acquire) != 0;
    if let Err(status) = crate::authorize::authorize_request(&crate::authorize::CallerContext {
        connection_active: active,
        connection_pid: slot.pid.load(Ordering::Acquire),
        connection_start_key: slot.start_key.load(Ordering::Acquire),
        expected_image_hash: load_slot_image_digest(slot),
        caller_pid,
        caller_start_key,
        current_image_hash: current_image_path_digest(),
    }) {
        klog_warn!(
            "MessageNotify: authorization failed opcode=0x{:04X} pid={} status=0x{:08X}",
            request.opcode,
            caller_pid,
            status as u32
        );
        return status;
    }

    let Some(mut buffer) = RequestBuf::new(input_len) else {
        klog_error!("MessageNotify: input buffer allocation failed len={}", input_len);
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let copy_status = unsafe {
        OsvProbeReadCopy(
            buffer.as_mut_ptr().cast(),
            input_buffer as *const c_void,
            input_buffer_length,
        )
    };
    if copy_status < 0 {
        klog_error!(
            "MessageNotify: payload copy failed status=0x{:08X}",
            copy_status as u32
        );
        return copy_status;
    }

    let payload = &buffer.as_slice()[HEADER_SIZE..];
    let Some(_request_guard) =
        lifecycle::RequestGuard::enter(opcode_needs_exclusive_lock(request.opcode))
    else {
        klog_warn!("MessageNotify: rejected because driver is shutting down");
        return STATUS_INVALID_DEVICE_STATE;
    };
    if slot.state.load(Ordering::Acquire) != SLOT_ACTIVE
        || slot.pid.load(Ordering::Acquire) != caller_pid
        || slot.start_key.load(Ordering::Acquire) != caller_start_key
    {
        return STATUS_ACCESS_DENIED;
    }
    let (protocol_status, payload_vec) = handle_request(&request, payload);
    if payload_vec.len() > MAX_PAYLOAD_SIZE as usize {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let total = HEADER_SIZE + payload_vec.len();
    if output_buffer.is_null() || output_buffer_length < total as u32 {
        let status = unsafe { write_return_length(return_output_length, total as u32) };
        if status < 0 {
            return status;
        }
        klog_error!(
            "MessageNotify: output buffer too small length={} required={}",
            output_buffer_length,
            total
        );
        return STATUS_BUFFER_TOO_SMALL;
    }

    let mut out = Vec::new();
    if out.try_reserve_exact(total).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    out.resize(total, 0);
    let response = ResponseHeader::new(
        request.opcode,
        request.request_id,
        protocol_status,
        payload_vec.len() as u32,
    );
    if !response.encode(&mut out[..HEADER_SIZE]) {
        return STATUS_INVALID_PARAMETER;
    }
    out[HEADER_SIZE..].copy_from_slice(&payload_vec);

    let copy_status = unsafe {
        OsvProbeWriteCopy(output_buffer, out.as_ptr() as *const c_void, total as u32)
    };
    if copy_status < 0 {
        klog_error!(
            "MessageNotify: output copy failed status=0x{:08X}",
            copy_status as u32
        );
        return copy_status;
    }

    let status = unsafe { write_return_length(return_output_length, total as u32) };
    if status < 0 {
        return status;
    }
    if protocol_status < 0 {
        klog_warn!(
            "proto: opcode=0x{:04X} request_id={} status=0x{:08X} in={} out={}",
            request.opcode,
            request.request_id,
            protocol_status as u32,
            input_buffer_length,
            total
        );
    }
    STATUS_SUCCESS
}
