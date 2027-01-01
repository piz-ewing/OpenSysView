use crate::application::error::{BackendError, KernelError};
use crate::windows::Handle;
use opensysview_proto::{
    opcode, ntstatus, BindModuleOffsetsRequest, BindModuleOffsetsResponse, BindOffsetEntry,
    DriverInfoRequest,
    EnableFileMonitoringResponse, HelloRequest, HelloResponse, KernelControlRequest,
    KernelControlResponse, MinifilterControlRequest, MinifilterControlResponse,
    NdisBlockRequest,
    ObjectTypeMethodsRequest, ObjectTypeMethodsResponse,
    OffsetContextHeader, OffsetManifestHeader, OffsetModuleContext, OffsetSlotDescriptor,
    QueryOffsetContextRequest, QueryOffsetManifestRequest,
    MemoryReadResponse, MemoryRequest, MemoryWriteResponse, ProcessHandlesEntry,
    ProcessHandlesHeader, ProcessHandlesRequest, ProcessMemoryMapEntry,
    ProcessMemoryMapHeader, ProcessMemoryMapRequest, ProcessModuleEntry,
    ProcessModulesHeader, ProcessModulesRequest, ProcessProtectionRequest,
    ProcessProtectionResponse, ProcessSummaryRequest, ProcessSummaryResponse,
    SetProcessProtectionRequest, SetProcessProtectionResponse,
    ProcessTokenRequest, ProcessVadEntry, ProcessVadHeader,
    ProcessVadRequest, ForceDeleteFileRequest, ProtoStruct, QueryTableRequest, RequestHeader,
    UnloadedDriversClearRequest, UnloadedDriversRequest,
    ResponseHeader, StatusResponse, SystemHandlesEntry, SystemHandlesHeader,
    SystemHandlesRequest, TablePageHeader, ThreadDetailsRequest,
    ThreadContextResponse, ThreadDetailsResponse, ThreadUnwindResponse, TranslateLevel, TranslateRequest,
    TranslateResponse, DRIVER_VERSION,
    HEADER_SIZE, MAX_MEMORY_CHUNK, MAX_MEMORY_WRITE_CHUNK, MAX_MESSAGE_SIZE, MAX_PAYLOAD_SIZE,
    MAX_PROCESS_HANDLES_PAGE, MAX_PROCESS_MEMORY_MAP_PAGE,
    MAX_SYSTEM_HANDLES_PAGE,
    MAX_PROCESS_PATH_UNITS, MAX_PROCESS_VAD_PAGE, PROTOCOL_VERSION,
};
use arc_swap::ArcSwap;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use windows_sys::Win32::Foundation::HANDLE;

#[link(name = "fltlib")]
unsafe extern "system" {
    fn FilterConnectCommunicationPort(
        lp_port_name: *const u16,
        dw_options: u32,
        lp_context: *const c_void,
        w_size_of_context: u16,
        lp_security_attributes: *const c_void,
        h_port: *mut HANDLE,
    ) -> i32;

    fn FilterSendMessage(
        h_port: HANDLE,
        lp_in_buffer: *mut c_void,
        dw_in_buffer_size: u32,
        lp_out_buffer: *mut c_void,
        dw_out_buffer_size: u32,
        lp_bytes_returned: *mut u32,
    ) -> i32;
}

struct Connection {
    port: Handle,
    hello: HelloResponse,
    next_request_id: u64,
    output: Vec<u8>,
}

static CLIENT: LazyLock<Mutex<Option<Connection>>> = LazyLock::new(|| Mutex::new(None));
static CONNECTED: AtomicBool = AtomicBool::new(false);
static HELLO_INFO: LazyLock<ArcSwap<Option<HelloResponse>>> =
    LazyLock::new(|| ArcSwap::from_pointee(None));

fn publish_connection_state(connected: bool, hello: Option<HelloResponse>) {
    HELLO_INFO.store(std::sync::Arc::new(hello));
    CONNECTED.store(connected, Ordering::Release);
}

fn hresult_to_kernel_error(api: &'static str, hr: i32) -> KernelError {
    match hr as u32 {
        0x8007_0002 | 0x8007_0003 | 0x8007_0006 | 0x8007_000E | 0x8007_0426
        | 0xC000_0008 | 0xC000_0034 | 0xC000_0037 | 0xC000_0128 | 0xC000_020C
        | 0xC000_035F | 0x801F_0001 | 0x801F_0007 | 0x801F_0013 => {
            KernelError::DriverNotConnected
        }
        0x8007_0005 => KernelError::AccessDenied,
        0x8007_05B4 => KernelError::Timeout,
        0xC000_0184 | 0x801F_000B => KernelError::DriverClosing,
        _ => KernelError::Backend(BackendError::from_hresult(api, hr)),
    }
}

fn map_connect_error(error: KernelError) -> KernelError {
    match error {
        KernelError::Unsupported => KernelError::VersionMismatch {
            app: PROTOCOL_VERSION,
            driver: 0,
        },
        other => other,
    }
}

fn validate_response_envelope(
    response: &ResponseHeader,
    opcode_value: u32,
    request_id: u64,
) -> Result<(), KernelError> {
    if response.magic != opensysview_proto::PROTO_MAGIC {
        return Err(KernelError::Protocol(format!(
            "invalid response envelope magic=0x{:08X}",
            response.magic
        )));
    }
    if response.proto_version != PROTOCOL_VERSION {
        return Err(KernelError::VersionMismatch {
            app: PROTOCOL_VERSION,
            driver: response.proto_version,
        });
    }
    if response.request_id != request_id || response.opcode != opcode_value {
        return Err(KernelError::Protocol(
            "response request id/opcode mismatch".into(),
        ));
    }
    if response.flags != 0 || response.reserved != 0 {
        return Err(KernelError::Protocol(format!(
            "invalid response envelope flags=0x{:08X} reserved={}",
            response.flags, response.reserved
        )));
    }
    if response.payload_len > MAX_PAYLOAD_SIZE {
        return Err(KernelError::Protocol(format!(
            "response payload length exceeds limit: {}",
            response.payload_len
        )));
    }
    Ok(())
}

fn ntstatus_to_kernel_error(status: i32) -> KernelError {
    match status {
        ntstatus::NOT_SUPPORTED => KernelError::Unsupported,
        ntstatus::ACCESS_DENIED => KernelError::AccessDenied,
        ntstatus::INVALID_DEVICE_STATE => KernelError::DriverClosing,
        ntstatus::INVALID_PARAMETER | ntstatus::BUFFER_TOO_SMALL => {
            KernelError::Protocol(format!("driver rejected request: NTSTATUS {status:#010x}"))
        }
        ntstatus::REVISION_MISMATCH => KernelError::Protocol(format!(
            "driver image revision mismatch: NTSTATUS {status:#010x}"
        )),
        other => KernelError::Backend(BackendError::from_ntstatus("OpenSysView driver", other)),
    }
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn connect() -> Result<(), KernelError> {
    let mut guard = CLIENT.lock().unwrap_or_else(|error| error.into_inner());
    if guard.is_some() {
        return Ok(());
    }
    let port_name = wide_null("\\OpenSysViewPort");
    let mut raw_port: HANDLE = ptr::null_mut();
    let hr = unsafe {
        FilterConnectCommunicationPort(
            port_name.as_ptr(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut raw_port,
        )
    };
    if hr < 0 {
        return Err(hresult_to_kernel_error("FilterConnectCommunicationPort", hr));
    }
    let port = Handle::new(raw_port)
        .map_err(|error| KernelError::Backend(BackendError::io("open OpenSysView port", error)))?;
    let mut connection = Connection {
        port,
        hello: HelloResponse {
            driver_version: DRIVER_VERSION,
            protocol_version: PROTOCOL_VERSION,
            ..Default::default()
        },
        next_request_id: 1,
        output: vec![0u8; MAX_MESSAGE_SIZE as usize],
    };
    let hello_request = HelloRequest {
        app_version: 0x0001_0300,
        protocol_version: PROTOCOL_VERSION,
        client_pid: std::process::id(),
        reserved: 0,
    };
    let mut hello_bytes = [0u8; HelloRequest::SIZE];
    hello_request.encode(&mut hello_bytes);
    let payload = send_on_connection(&mut connection, opcode::HELLO, &hello_bytes)
        .map_err(map_connect_error)?;
    let response = HelloResponse::decode(&payload).ok_or_else(|| {
        KernelError::Protocol(format!(
            "invalid HELLO response payload length {}",
            payload.len()
        ))
    })?;
    validate_hello(&response)?;
    connection.hello = response;
    *guard = Some(connection);
    publish_connection_state(true, Some(response));
    Ok(())
}

fn validate_hello(response: &HelloResponse) -> Result<(), KernelError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(KernelError::VersionMismatch {
            app: PROTOCOL_VERSION,
            driver: response.protocol_version,
        });
    }
    if response.driver_version != DRIVER_VERSION {
        return Err(KernelError::DriverVersionMismatch {
            app: DRIVER_VERSION,
            driver: response.driver_version,
        });
    }
    Ok(())
}

pub fn disconnect() {
    let mut guard = CLIENT.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(mut connection) = guard.take() {
        publish_connection_state(false, None);
        let _ = send_on_connection(&mut connection, opcode::DISCONNECT, &[]);
    } else {
        publish_connection_state(false, None);
    }
}

pub fn is_connected() -> bool {
    CONNECTED.load(Ordering::Acquire)
}

pub(crate) fn hello_info() -> Option<HelloResponse> {
    if !is_connected() {
        return None;
    }
    let hello = HELLO_INFO.load();
    **hello
}

fn encode_request_frame(
    opcode_value: u32,
    request_id: u64,
    payload: &[u8],
) -> Result<Vec<u8>, KernelError> {
    if payload.len() > MAX_PAYLOAD_SIZE as usize {
        return Err(KernelError::Protocol("request payload too large".into()));
    }
    let total = HEADER_SIZE
        .checked_add(payload.len())
        .ok_or_else(|| KernelError::Protocol("request size overflow".into()))?;
    if total > MAX_MESSAGE_SIZE as usize {
        return Err(KernelError::Protocol(
            "request exceeds message limit".into(),
        ));
    }
    let header = RequestHeader::new(opcode_value, request_id, payload.len() as u32);
    let mut input = vec![0u8; total];
    if !header.encode(&mut input[..HEADER_SIZE]) {
        return Err(KernelError::Protocol(
            "failed to encode request header".into(),
        ));
    }
    input[HEADER_SIZE..].copy_from_slice(payload);
    Ok(input)
}

fn parse_response_frame(
    output: &[u8],
    written: usize,
    expected_opcode: u32,
    request_id: u64,
) -> Result<Vec<u8>, KernelError> {
    let written = written.min(output.len());
    if written < HEADER_SIZE {
        return Err(KernelError::Protocol(format!(
            "response shorter than header: {written}"
        )));
    }
    let response = ResponseHeader::decode(&output[..HEADER_SIZE])
        .ok_or_else(|| KernelError::Protocol("failed to decode response header".into()))?;
    validate_response_envelope(&response, expected_opcode, request_id)?;
    let payload_len = response.payload_len as usize;
    let end = HEADER_SIZE
        .checked_add(payload_len)
        .ok_or_else(|| KernelError::Protocol("response payload length overflow".into()))?;
    if end > written {
        return Err(KernelError::Protocol(format!(
            "invalid response payload length {payload_len} (written {written})"
        )));
    }
    if response.status < 0 {
        return Err(ntstatus_to_kernel_error(response.status));
    }
    Ok(output[HEADER_SIZE..end].to_vec())
}

fn send_on_connection(
    connection: &mut Connection,
    opcode_value: u32,
    payload: &[u8],
) -> Result<Vec<u8>, KernelError> {
    let request_id = connection.next_request_id;
    connection.next_request_id = connection.next_request_id.wrapping_add(1).max(1);
    let mut input = encode_request_frame(opcode_value, request_id, payload)?;
    let port_handle = connection.port.0;
    let output = &mut connection.output;
    let mut written = 0u32;
    let hr = unsafe {
        FilterSendMessage(
            port_handle,
            input.as_mut_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut written,
        )
    };
    if hr < 0 {
        return Err(hresult_to_kernel_error("FilterSendMessage", hr));
    }
    parse_response_frame(output, written as usize, opcode_value, request_id)
}

pub fn send(opcode_value: u32, payload: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut guard = CLIENT.lock().unwrap_or_else(|error| error.into_inner());
    let result = {
        let connection = guard.as_mut().ok_or(KernelError::DriverNotConnected)?;
        send_on_connection(connection, opcode_value, payload)
    };
    if matches!(&result, Err(error) if error.is_connection_lost()) {
        guard.take();
        publish_connection_state(false, None);
    }
    result
}

pub fn status() -> Result<StatusResponse, KernelError> {
    let payload = send(opcode::GET_STATUS, &[])?;
    StatusResponse::decode(&payload).ok_or_else(|| KernelError::Protocol("invalid status response".into()))
}

fn send_struct<T: ProtoStruct + Copy>(opcode_value: u32, value: &T) -> Result<Vec<u8>, KernelError> {
    let mut payload = vec![0u8; T::SIZE];
    if !value.encode_to(&mut payload) {
        return Err(KernelError::Protocol("failed to encode request".into()));
    }
    send(opcode_value, &payload)
}

fn read_memory_chunks(
    opcode_value: u32,
    pid: u32,
    mut address: u64,
    size: usize,
    context: &'static str,
) -> Result<Vec<u8>, KernelError> {
    let mut output = Vec::new();
    let mut remaining = size;
    while remaining > 0 {
        let chunk = remaining.min(MAX_MEMORY_CHUNK as usize);
        let request = MemoryRequest {
            pid,
            flags: 0,
            address,
            size: chunk as u32,
            reserved: 0,
        };
        let payload = send_struct(opcode_value, &request)?;
        if payload.len() < MemoryReadResponse::SIZE {
            return Err(KernelError::Protocol(format!(
                "short {context} read response"
            )));
        }
        let response = MemoryReadResponse::decode(&payload).ok_or_else(|| {
            KernelError::Protocol(format!("invalid {context} read response"))
        })?;
        let data = &payload[MemoryReadResponse::SIZE..];
        let available = response.bytes as usize;
        if available == 0 {
            return Err(KernelError::Protocol(format!(
                "{context} read returned 0 bytes at 0x{address:016X} (requested {chunk})"
            )));
        }
        if available > chunk || data.len() < available {
            return Err(KernelError::Protocol(format!(
                "invalid {context} read length: reported {available}, payload {}, requested {chunk}",
                data.len()
            )));
        }
        if available < chunk {
            return Err(KernelError::Protocol(format!(
                "short {context} read at 0x{address:016X}: got {available} of {chunk} bytes"
            )));
        }
        output.extend_from_slice(&data[..available]);
        address = address.wrapping_add(available as u64);
        remaining -= available;
    }
    Ok(output)
}

pub fn read_memory(pid: u32, address: u64, size: usize) -> Result<Vec<u8>, KernelError> {
    read_memory_chunks(
        opcode::READ_VIRTUAL_MEMORY,
        pid,
        address,
        size,
        "virtual memory",
    )
}

fn write_memory_chunks(
    opcode_value: u32,
    pid: u32,
    address: u64,
    data: &[u8],
) -> Result<(), KernelError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let chunk = (data.len() - offset).min(MAX_MEMORY_WRITE_CHUNK as usize);
        let request = MemoryRequest {
            pid,
            flags: 0,
            address: address.wrapping_add(offset as u64),
            size: chunk as u32,
            reserved: 0,
        };
        let mut header = vec![0u8; MemoryRequest::SIZE];
        if !request.encode(&mut header) {
            return Err(KernelError::Protocol("failed to encode memory request".into()));
        }
        let mut payload = Vec::with_capacity(MemoryRequest::SIZE + chunk);
        payload.extend_from_slice(&header);
        payload.extend_from_slice(&data[offset..offset + chunk]);
        let response = send(opcode_value, &payload)?;
        let Some(response) = MemoryWriteResponse::decode(&response) else {
            return Err(KernelError::Protocol("invalid memory write response".into()));
        };
        let written = response.bytes as usize;
        if written == 0 || written > chunk {
            return Err(KernelError::Protocol("driver wrote invalid byte count".into()));
        }
        if written < chunk {
            return Err(KernelError::Protocol(format!(
                "short memory write at 0x{:016X}: wrote {written} of {chunk} bytes",
                address.wrapping_add(offset as u64)
            )));
        }
        offset += written;
    }
    Ok(())
}

pub fn write_memory(pid: u32, address: u64, data: &[u8]) -> Result<(), KernelError> {
    write_memory_chunks(opcode::WRITE_VIRTUAL_MEMORY, pid, address, data)
}

pub fn write_physical_memory(address: u64, data: &[u8]) -> Result<(), KernelError> {
    write_memory_chunks(opcode::WRITE_PHYSICAL_MEMORY, 0, address, data)
}

pub fn read_physical_memory(address: u64, size: usize) -> Result<Vec<u8>, KernelError> {
    read_memory_chunks(
        opcode::READ_PHYSICAL_MEMORY,
        0,
        address,
        size,
        "physical memory",
    )
}

pub fn translate(pid: u32, address: u64) -> Result<(TranslateResponse, Vec<TranslateLevel>), KernelError> {
    let request = TranslateRequest {
        pid,
        flags: 0,
        address,
    };
    let payload = send_struct(opcode::TRANSLATE_VIRTUAL_ADDRESS, &request)?;
    if payload.len() < TranslateResponse::SIZE {
        return Err(KernelError::Protocol("short translate response".into()));
    }
    let response = TranslateResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid translate response".into()))?;
    if !(4..=5).contains(&response.level_count) {
        return Err(KernelError::Protocol(
            "invalid translate level count".into(),
        ));
    }
    let expected = TranslateResponse::SIZE
        + response.level_count as usize * TranslateLevel::SIZE;
    if payload.len() != expected {
        return Err(KernelError::Protocol(
            "translate response payload length mismatch".into(),
        ));
    }
    let mut levels = Vec::with_capacity(response.level_count as usize);
    let mut offset = TranslateResponse::SIZE;
    for _ in 0..response.level_count {
        let Some(level) = TranslateLevel::decode(&payload[offset..offset + TranslateLevel::SIZE]) else {
            return Err(KernelError::Protocol("invalid translate level".into()));
        };
        levels.push(level);
        offset += TranslateLevel::SIZE;
    }
    Ok((response, levels))
}

pub fn query_table_page(
    table_id: u32,
    cursor: u32,
    limit: u32,
) -> Result<(TablePageHeader, Vec<Vec<String>>), KernelError> {
    let request = QueryTableRequest {
        table_id,
        flags: 0,
        cursor,
        limit,
    };
    let payload = send_struct(opcode::QUERY_TABLE, &request)?;
    parse_table_page(&payload)
}

pub fn query_object_type_methods(
    object_type: &str,
) -> Result<ObjectTypeMethodsResponse, KernelError> {
    let name = object_type.trim();
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.is_empty()
        || units.len() >= opensysview_proto::MAX_OBJECT_TYPE_NAME_UNITS
        || units.contains(&0)
    {
        return Err(KernelError::Protocol(
            "invalid object type name for methods query".into(),
        ));
    }
    let mut request = ObjectTypeMethodsRequest::default();
    request.object_type[..units.len()].copy_from_slice(&units);
    let payload = send_struct(opcode::QUERY_OBJECT_TYPE_METHODS, &request)?;
    if payload.len() != ObjectTypeMethodsResponse::SIZE {
        return Err(KernelError::Protocol(
            "invalid object type methods response length".into(),
        ));
    }
    ObjectTypeMethodsResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid object type methods response".into()))
}

fn parse_table_page(payload: &[u8]) -> Result<(TablePageHeader, Vec<Vec<String>>), KernelError> {
    if payload.len() < TablePageHeader::SIZE {
        return Err(KernelError::Protocol("short table page header".into()));
    }
    let header = TablePageHeader::decode(&payload[..TablePageHeader::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid table page header".into()))?;
    let mut offset = TablePageHeader::SIZE;
    let mut rows = Vec::new();
    for _ in 0..header.row_count {
        if offset + 4 > payload.len() {
            return Err(KernelError::Protocol("truncated table row".into()));
        }
        let cell_count = u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += 4;
        let mut row = Vec::with_capacity(cell_count);
        for _ in 0..cell_count {
            if offset + 4 > payload.len() {
                return Err(KernelError::Protocol("truncated table cell length".into()));
            }
            let byte_len = u32::from_le_bytes([
                payload[offset],
                payload[offset + 1],
                payload[offset + 2],
                payload[offset + 3],
            ]) as usize;
            offset += 4;
            if !byte_len.is_multiple_of(2) || offset + byte_len > payload.len() {
                return Err(KernelError::Protocol("invalid table cell length".into()));
            }
            let mut units = Vec::with_capacity(byte_len / 2);
            let (chunks, _) = payload[offset..offset + byte_len].as_chunks::<2>();
            for chunk in chunks {
                units.push(u16::from_le_bytes(*chunk));
            }
            row.push(String::from_utf16_lossy(&units));
            offset += byte_len;
        }
        rows.push(row);
    }
    Ok((header, rows))
}

pub fn query_all_table(table_id: u32) -> Result<Vec<Vec<String>>, KernelError> {
    let mut rows = Vec::new();
    let mut cursor = 0u32;
    for _ in 0..1024 {
        let (header, page) = query_table_page(table_id, cursor, 64)?;
        rows.extend(page);
        if header.next_cursor == 0 || rows.len() >= header.total_rows as usize {
            break;
        }
        cursor = header.next_cursor;
    }
    Ok(rows)
}

fn parse_unloaded_drivers_page(
    source: u32,
    payload: &[u8],
) -> Result<(TablePageHeader, Vec<Vec<String>>), KernelError> {
    let (header, rows) = parse_table_page(payload)?;
    if header.table_id != source {
        return Err(KernelError::Protocol(format!(
            "unloaded driver page source mismatch: expected {source}, got {}",
            header.table_id
        )));
    }
    Ok((header, rows))
}

pub fn query_unloaded_drivers_page(
    source: u32,
    cursor: u32,
    limit: u32,
) -> Result<(TablePageHeader, Vec<Vec<String>>), KernelError> {
    let request = UnloadedDriversRequest {
        source,
        flags: 0,
        cursor,
        limit,
    };
    let payload = send_struct(opcode::GET_UNLOADED_DRIVERS, &request)?;
    parse_unloaded_drivers_page(source, &payload)
}

fn force_delete_nt_path(path: &str) -> Result<String, KernelError> {
    if path.is_empty() {
        return Err(KernelError::Protocol("force delete path is empty".into()));
    }
    if path.contains('\0') {
        return Err(KernelError::Protocol(
            "force delete path contains NUL".into(),
        ));
    }
    let lower = path.to_ascii_lowercase();
    let mut nt_path = if lower.starts_with(r"\??\") {
        path.to_owned()
    } else if lower.starts_with(r"\\?\unc\") {
        format!(r"\??\UNC\{}", &path[8..])
    } else if lower.starts_with(r"\\?\") {
        format!(r"\??\{}", &path[4..])
    } else if lower.starts_with(r"\\.\") {
        return Err(KernelError::Protocol(
            "force delete does not accept device namespace paths".into(),
        ));
    } else if let Some(rest) = path.strip_prefix(r"\\") {
        format!(r"\??\UNC\{rest}")
    } else if path.as_bytes().first().is_some_and(|byte| byte.is_ascii_alphabetic())
        && path.as_bytes().get(1) == Some(&b':')
        && matches!(path.as_bytes().get(2), Some(b'\\') | Some(b'/'))
    {
        format!(r"\??\{}", &path[..2]) + &path[2..]
    } else {
        return Err(KernelError::Protocol(
            "force delete requires an absolute path".into(),
        ));
    };
    nt_path = nt_path.replace('/', "\\");
    while nt_path.len() > 4 && nt_path.ends_with('\\') {
        nt_path.pop();
    }
    if nt_path.len() <= 4 {
        return Err(KernelError::Protocol(
            "force delete requires a file or directory path".into(),
        ));
    }
    let rest = &nt_path[4..];
    let bytes = rest.as_bytes();
    let drive_root = bytes.len() <= 3
        && bytes.first().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.get(1) == Some(&b':');
    let empty_unc = bytes.eq_ignore_ascii_case(b"UNC") || bytes.eq_ignore_ascii_case(b"UNC\\");
    let unc_root = bytes.len() > 4
        && bytes[..4].eq_ignore_ascii_case(b"UNC\\")
        && bytes[4..].split(|byte| *byte == b'\\').filter(|part| !part.is_empty()).count() < 3;
    if drive_root || empty_unc || unc_root {
        return Err(KernelError::Protocol(
            "force delete refuses to delete a drive or share root".into(),
        ));
    }
    if nt_path.encode_utf16().count() > MAX_PROCESS_PATH_UNITS {
        return Err(KernelError::Protocol(
            "force delete path exceeds maximum length".into(),
        ));
    }
    Ok(nt_path)
}

pub fn enable_file_monitoring() -> Result<EnableFileMonitoringResponse, KernelError> {
    let response = send(opcode::ENABLE_FILE_MONITORING, &[])?;
    if response.len() != EnableFileMonitoringResponse::SIZE {
        return Err(KernelError::Protocol(
            "invalid enable file monitoring response length".into(),
        ));
    }
    let response = EnableFileMonitoringResponse::decode(&response)
        .ok_or_else(|| KernelError::Protocol("invalid enable file monitoring response".into()))?;
    if response.reserved != 0 || response.lifecycle != opensysview_proto::lifecycle::FILTERING {
        return Err(KernelError::Protocol(
            "file monitoring did not enter filtering state".into(),
        ));
    }
    Ok(response)
}

pub fn force_delete_file(path: &str) -> Result<(), KernelError> {
    let normalized = force_delete_nt_path(path)?;
    let units: Vec<u16> = normalized.encode_utf16().collect();
    let mut request = ForceDeleteFileRequest {
        path: [0u16; MAX_PROCESS_PATH_UNITS],
        flags: 0,
        reserved: 0,
    };
    request.path[..units.len()].copy_from_slice(&units);
    let mut bytes = [0u8; ForceDeleteFileRequest::SIZE];
    if !request.encode(&mut bytes) {
        return Err(KernelError::Protocol("force delete encode failed".into()));
    }
    let response = send(opcode::FORCE_DELETE_FILE, &bytes)?;
    if !response.is_empty() {
        return Err(KernelError::Protocol(
            "force delete returned unexpected payload".into(),
        ));
    }
    Ok(())
}

pub fn clear_unloaded_driver_cache(source: u32) -> Result<(), KernelError> {
    let request = UnloadedDriversClearRequest { source, flags: 0 };
    let payload = send_struct(opcode::CLEAR_UNLOADED_DRIVER_CACHE, &request)?;
    if !payload.is_empty() {
        return Err(KernelError::Protocol(
            "clear unloaded driver cache returned unexpected payload".into(),
        ));
    }
    Ok(())
}

pub fn query_process_summary(pid: u32) -> Result<ProcessSummaryResponse, KernelError> {
    let request = ProcessSummaryRequest { pid, flags: 0 };
    let payload = send_struct(opcode::QUERY_PROCESS_SUMMARY, &request)?;
    ProcessSummaryResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid process summary response".into()))
}

pub fn query_process_token(pid: u32) -> Result<Vec<u8>, KernelError> {
    let request = ProcessTokenRequest { pid, flags: 0 };
    send_struct(opcode::QUERY_PROCESS_TOKEN, &request)
}

pub fn query_process_token_summary(pid: u32) -> Result<Vec<u8>, KernelError> {
    let request = ProcessTokenRequest {
        pid,
        flags: opensysview_proto::token_request_flags::SUMMARY_ONLY,
    };
    send_struct(opcode::QUERY_PROCESS_TOKEN, &request)
}

pub fn query_process_modules(
    pid: u32,
) -> Result<Vec<ProcessModuleEntry>, KernelError> {
    let mut entries = Vec::new();
    let mut cursor = 0u32;
    for _ in 0..512 {
        let request = ProcessModulesRequest {
            pid,
            cursor,
            limit: 8,
            flags: 0,
        };
        let payload = send_struct(opcode::QUERY_PROCESS_MODULES, &request)?;
        if payload.len() < ProcessModulesHeader::SIZE {
            return Err(KernelError::Protocol("short process modules header".into()));
        }
        let header = ProcessModulesHeader::decode(&payload)
            .ok_or_else(|| KernelError::Protocol("invalid process modules header".into()))?;
        let mut offset = ProcessModulesHeader::SIZE;
        for _ in 0..header.count {
            if offset + ProcessModuleEntry::SIZE > payload.len() {
                return Err(KernelError::Protocol("truncated process module entry".into()));
            }
            let entry = ProcessModuleEntry::decode(&payload[offset..offset + ProcessModuleEntry::SIZE])
                .ok_or_else(|| KernelError::Protocol("invalid process module entry".into()))?;
            entries.push(entry);
            offset += ProcessModuleEntry::SIZE;
        }
        if header.next_cursor == 0 || entries.len() >= header.total as usize {
            break;
        }
        cursor = header.next_cursor;
    }
    Ok(entries)
}

fn parse_process_memory_map_page(
    payload: &[u8],
) -> Result<(ProcessMemoryMapHeader, Vec<ProcessMemoryMapEntry>), KernelError> {
    if payload.len() < ProcessMemoryMapHeader::SIZE {
        return Err(KernelError::Protocol(
            "short process memory map header".into(),
        ));
    }
    let header = ProcessMemoryMapHeader::decode(&payload[..ProcessMemoryMapHeader::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid process memory map header".into()))?;
    if header.flags != 0 || header.reserved != 0 || header.count > MAX_PROCESS_MEMORY_MAP_PAGE {
        return Err(KernelError::Protocol(
            "invalid process memory map header fields".into(),
        ));
    }
    let expected = ProcessMemoryMapHeader::SIZE
        .checked_add(header.count as usize * ProcessMemoryMapEntry::SIZE)
        .ok_or_else(|| KernelError::Protocol("process memory map size overflow".into()))?;
    if payload.len() != expected {
        return Err(KernelError::Protocol(
            "process memory map payload length mismatch".into(),
        ));
    }
    let mut entries = Vec::with_capacity(header.count as usize);
    let mut offset = ProcessMemoryMapHeader::SIZE;
    for _ in 0..header.count {
        let entry = ProcessMemoryMapEntry::decode(
            &payload[offset..offset + ProcessMemoryMapEntry::SIZE],
        )
        .ok_or_else(|| KernelError::Protocol("invalid process memory map entry".into()))?;
        entries.push(entry);
        offset += ProcessMemoryMapEntry::SIZE;
    }
    Ok((header, entries))
}

pub fn query_process_memory_map(
    pid: u32,
) -> Result<Vec<ProcessMemoryMapEntry>, KernelError> {
    const MAX_TOTAL_ENTRIES: usize = 262_144;
    let mut entries = Vec::new();
    let mut address = 0u64;
    for _ in 0..4096 {
        let request = ProcessMemoryMapRequest {
            pid,
            flags: 0,
            limit: MAX_PROCESS_MEMORY_MAP_PAGE,
            reserved: 0,
            start_address: address,
        };
        let payload = send_struct(opcode::QUERY_PROCESS_MEMORY_MAP, &request)?;
        let (header, page) = parse_process_memory_map_page(&payload)?;
        if entries.len().saturating_add(page.len()) > MAX_TOTAL_ENTRIES {
            return Err(KernelError::Protocol(
                "process memory map exceeded entry limit".into(),
            ));
        }
        entries.extend(page);
        if header.next_address == 0 {
            return Ok(entries);
        }
        if header.next_address <= address {
            return Err(KernelError::Protocol(
                "process memory map cursor did not advance".into(),
            ));
        }
        address = header.next_address;
    }
    Err(KernelError::Protocol(
        "process memory map exceeded page limit".into(),
    ))
}

fn parse_process_vad_page(
    payload: &[u8],
) -> Result<(ProcessVadHeader, Vec<ProcessVadEntry>), KernelError> {
    if payload.len() < ProcessVadHeader::SIZE {
        return Err(KernelError::Protocol("short process VAD header".into()));
    }
    let header = ProcessVadHeader::decode(&payload[..ProcessVadHeader::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid process VAD header".into()))?;
    if header.flags != 0 || header.count > MAX_PROCESS_VAD_PAGE {
        return Err(KernelError::Protocol("invalid process VAD header fields".into()));
    }
    let expected = ProcessVadHeader::SIZE
        .checked_add(header.count as usize * ProcessVadEntry::SIZE)
        .ok_or_else(|| KernelError::Protocol("process VAD page size overflow".into()))?;
    if payload.len() != expected {
        return Err(KernelError::Protocol("process VAD page length mismatch".into()));
    }
    let mut entries = Vec::with_capacity(header.count as usize);
    let mut offset = ProcessVadHeader::SIZE;
    for _ in 0..header.count {
        let entry = ProcessVadEntry::decode(&payload[offset..offset + ProcessVadEntry::SIZE])
            .ok_or_else(|| KernelError::Protocol("invalid process VAD entry".into()))?;
        entries.push(entry);
        offset += ProcessVadEntry::SIZE;
    }
    Ok((header, entries))
}

pub fn query_process_vad(pid: u32) -> Result<Vec<ProcessVadEntry>, KernelError> {
    const MAX_TOTAL_ENTRIES: usize = 262_144;
    let mut entries = Vec::new();
    let mut cursor = 0u32;
    for _ in 0..4096 {
        let request = ProcessVadRequest {
            pid,
            flags: 0,
            cursor,
            limit: MAX_PROCESS_VAD_PAGE,
        };
        let payload = send_struct(opcode::QUERY_PROCESS_VAD, &request)?;
        let (header, page) = parse_process_vad_page(&payload)?;
        if entries.len().saturating_add(page.len()) > MAX_TOTAL_ENTRIES {
            return Err(KernelError::Protocol("process VAD exceeded entry limit".into()));
        }
        entries.extend(page);
        if header.next_cursor == 0 {
            return Ok(entries);
        }
        if header.next_cursor <= cursor {
            return Err(KernelError::Protocol("process VAD cursor did not advance".into()));
        }
        cursor = header.next_cursor;
    }
    Err(KernelError::Protocol("process VAD exceeded page limit".into()))
}

fn parse_process_handles_page(
    payload: &[u8],
) -> Result<(ProcessHandlesHeader, Vec<ProcessHandlesEntry>), KernelError> {
    if payload.len() < ProcessHandlesHeader::SIZE {
        return Err(KernelError::Protocol(
            "short process handles header".into(),
        ));
    }
    let header = ProcessHandlesHeader::decode(&payload[..ProcessHandlesHeader::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid process handles header".into()))?;
    if header.flags != 0 || header.count > MAX_PROCESS_HANDLES_PAGE {
        return Err(KernelError::Protocol(
            "invalid process handles header fields".into(),
        ));
    }
    let expected = ProcessHandlesHeader::SIZE
        .checked_add(header.count as usize * ProcessHandlesEntry::SIZE)
        .ok_or_else(|| KernelError::Protocol("process handles page size overflow".into()))?;
    if payload.len() != expected {
        return Err(KernelError::Protocol(
            "process handles page length mismatch".into(),
        ));
    }
    let mut entries = Vec::with_capacity(header.count as usize);
    let mut offset = ProcessHandlesHeader::SIZE;
    for _ in 0..header.count {
        let entry =
            ProcessHandlesEntry::decode(&payload[offset..offset + ProcessHandlesEntry::SIZE])
                .ok_or_else(|| KernelError::Protocol("invalid process handles entry".into()))?;
        if entry.reserved != 0 || entry.reserved2 != 0 {
            return Err(KernelError::Protocol(
                "invalid process handles entry reserved fields".into(),
            ));
        }
        entries.push(entry);
        offset += ProcessHandlesEntry::SIZE;
    }
    Ok((header, entries))
}

pub fn query_process_handles(pid: u32) -> Result<Vec<ProcessHandlesEntry>, KernelError> {
    const MAX_TOTAL_ENTRIES: usize = 262_144;
    let mut entries = Vec::new();
    let mut cursor = 0u32;
    for _ in 0..4096 {
        let request = ProcessHandlesRequest {
            pid,
            flags: 0,
            cursor,
            limit: MAX_PROCESS_HANDLES_PAGE,
        };
        let payload = send_struct(opcode::QUERY_PROCESS_HANDLES, &request)?;
        let (header, page) = parse_process_handles_page(&payload)?;
        if entries.len().saturating_add(page.len()) > MAX_TOTAL_ENTRIES {
            return Err(KernelError::Protocol(
                "process handles exceeded entry limit".into(),
            ));
        }
        entries.extend(page);
        if header.next_cursor == 0 {
            return Ok(entries);
        }
        if header.next_cursor <= cursor || header.next_cursor > header.total {
            return Err(KernelError::Protocol(
                "process handles cursor did not advance".into(),
            ));
        }
        cursor = header.next_cursor;
    }
    Err(KernelError::Protocol(
        "process handles exceeded page limit".into(),
    ))
}

fn parse_system_handles_page(
    payload: &[u8],
) -> Result<(SystemHandlesHeader, Vec<SystemHandlesEntry>), KernelError> {
    if payload.len() < SystemHandlesHeader::SIZE {
        return Err(KernelError::Protocol(
            "short system handles header".into(),
        ));
    }
    let header = SystemHandlesHeader::decode(&payload[..SystemHandlesHeader::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid system handles header".into()))?;
    if header.flags != 0 || header.count > MAX_SYSTEM_HANDLES_PAGE {
        return Err(KernelError::Protocol(
            "invalid system handles header fields".into(),
        ));
    }
    let expected = SystemHandlesHeader::SIZE
        .checked_add(header.count as usize * SystemHandlesEntry::SIZE)
        .ok_or_else(|| KernelError::Protocol("system handles page size overflow".into()))?;
    if payload.len() != expected {
        return Err(KernelError::Protocol(
            "system handles page length mismatch".into(),
        ));
    }
    let mut entries = Vec::with_capacity(header.count as usize);
    let mut offset = SystemHandlesHeader::SIZE;
    for _ in 0..header.count {
        let entry = SystemHandlesEntry::decode(&payload[offset..offset + SystemHandlesEntry::SIZE])
            .ok_or_else(|| KernelError::Protocol("invalid system handle entry".into()))?;
        if entry.reserved0 != 0 {
            return Err(KernelError::Protocol(
                "invalid system handle entry reserved field".into(),
            ));
        }
        entries.push(entry);
        offset += SystemHandlesEntry::SIZE;
    }
    Ok((header, entries))
}

pub fn query_system_handles(
    cursor: u32,
    limit: u32,
    pid: u32,
    refresh: bool,
) -> Result<(SystemHandlesHeader, Vec<SystemHandlesEntry>), KernelError> {
    let request = SystemHandlesRequest {
        cursor,
        limit: limit.clamp(1, MAX_SYSTEM_HANDLES_PAGE),
        flags: if refresh {
            opensysview_proto::system_handle_flags::REFRESH
        } else {
            0
        },
        pid,
    };
    let payload = send_struct(opcode::QUERY_SYSTEM_HANDLES, &request)?;
    parse_system_handles_page(&payload)
}

pub fn query_process_protection(pid: u32) -> Result<ProcessProtectionResponse, KernelError> {
    let request = ProcessProtectionRequest { pid, flags: 0 };
    let payload = send_struct(opcode::QUERY_PROCESS_PROTECTION, &request)?;
    ProcessProtectionResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid process protection response".into()))
}

pub fn set_process_protection(
    pid: u32,
    raw: u8,
) -> Result<SetProcessProtectionResponse, KernelError> {
    crate::windows::kernel::offsets::ensure_module_offsets(
        opensysview_proto::offset_module::NTOSKRNL,
    )?;
    let request = SetProcessProtectionRequest {
        pid,
        raw: raw as u32,
        flags: 0,
        reserved: 0,
    };
    let payload = send_struct(opcode::SET_PROCESS_PROTECTION, &request)?;
    SetProcessProtectionResponse::decode(&payload).ok_or_else(|| {
        KernelError::Protocol("invalid set process protection response".into())
    })
}

pub fn kernel_control(
    request: &KernelControlRequest,
) -> Result<KernelControlResponse, KernelError> {
    let payload = send_struct(opcode::KERNEL_CONTROL, request)?;
    KernelControlResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid kernel control response".into()))
}

pub fn minifilter_control(
    action: u32,
    name: Option<&str>,
    filter_object: u64,
) -> Result<MinifilterControlResponse, KernelError> {
    let mut request = MinifilterControlRequest {
        action,
        flags: 0,
        filter_name: [0u16; 64],
        filter_name_len: 0,
        reserved: 0,
        filter_object,
    };
    if let Some(name) = name {
        let units: Vec<u16> = name.encode_utf16().collect();
        if units.is_empty() || units.len() >= request.filter_name.len() {
            return Err(KernelError::Protocol(
                "invalid minifilter name length".into(),
            ));
        }
        request.filter_name[..units.len()].copy_from_slice(&units);
        request.filter_name_len = units.len() as u32;
    }
    let payload = send_struct(opcode::MINIFILTER_CONTROL, &request)?;
    let response = MinifilterControlResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid minifilter control response".into()))?;
    if response.action != action || response.result == 0 {
        return Err(KernelError::Protocol(
            "minifilter control response mismatch".into(),
        ));
    }
    Ok(response)
}

pub fn query_thread_unwind(pid: u32, tid: u32) -> Result<ThreadUnwindResponse, KernelError> {
    let request = ThreadDetailsRequest {
        pid,
        tid,
        flags: 0,
        reserved: 0,
    };
    let payload = send_struct(opcode::QUERY_THREAD_UNWIND, &request)?;
    ThreadUnwindResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid thread unwind response".into()))
}

pub fn query_thread_details(pid: u32, tid: u32) -> Result<ThreadDetailsResponse, KernelError> {
    let request = ThreadDetailsRequest {
        pid,
        tid,
        flags: 0,
        reserved: 0,
    };
    let payload = send_struct(opcode::QUERY_THREAD_DETAILS, &request)?;
    ThreadDetailsResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid thread details response".into()))
}

pub fn query_thread_context(
    pid: u32,
    tid: u32,
) -> Result<ThreadContextResponse, KernelError> {
    let request = ThreadDetailsRequest {
        pid,
        tid,
        flags: 0,
        reserved: 0,
    };
    let payload = send_struct(opcode::QUERY_THREAD_CONTEXT, &request)?;
    ThreadContextResponse::decode(&payload)
        .ok_or_else(|| KernelError::Protocol("invalid thread context response".into()))
}

pub fn query_ndis_properties(
    block_type: u32,
    block_address: u64,
) -> Result<Vec<(String, String)>, KernelError> {
    let request = NdisBlockRequest {
        block_type,
        flags: 0,
        block_address,
    };
    let payload = send_struct(opcode::GET_NDIS_PROPERTIES, &request)?;
    let (_, rows) = parse_table_page(&payload)?;
    let mut fields = Vec::with_capacity(rows.len());
    for row in rows {
        if row.len() != 2 {
            return Err(KernelError::Protocol("invalid NDIS property row".into()));
        }
        fields.push((row[0].clone(), row[1].clone()));
    }
    Ok(fields)
}

pub fn driver_info_rows(
    opcode_value: u32,
    driver_name: &str,
) -> Result<Vec<Vec<String>>, KernelError> {
    let mut request = DriverInfoRequest::default();
    let units: Vec<u16> = driver_name.encode_utf16().take(request.name.len().saturating_sub(1)).collect();
    request.name[..units.len()].copy_from_slice(&units);
    let payload = send_struct(opcode_value, &request)?;
    let (_, rows) = parse_table_page(&payload)?;
    Ok(rows)
}


pub fn query_offset_manifest(
) -> Result<(OffsetManifestHeader, Vec<OffsetSlotDescriptor>), KernelError> {
    let request = QueryOffsetManifestRequest {
        flags: 0,
        reserved: 0,
    };
    let payload = send_struct(opcode::QUERY_OFFSET_MANIFEST, &request)?;
    if payload.len() < OffsetManifestHeader::SIZE {
        return Err(KernelError::Protocol("short offset manifest header".into()));
    }
    let header = OffsetManifestHeader::decode(&payload[..OffsetManifestHeader::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid offset manifest header".into()))?;
    let expected_size = OffsetManifestHeader::SIZE
        .checked_add(header.descriptor_count as usize * header.descriptor_size as usize)
        .ok_or_else(|| KernelError::Protocol("offset manifest size overflow".into()))?;
    if header.descriptor_size as usize != OffsetSlotDescriptor::SIZE
        || expected_size != payload.len()
    {
        return Err(KernelError::Protocol(format!(
            "offset manifest layout mismatch: count={} size={} payload={}",
            header.descriptor_count,
            header.descriptor_size,
            payload.len()
        )));
    }
    if header.descriptor_count > opensysview_proto::MAX_OFFSET_SLOTS {
        return Err(KernelError::Protocol("offset manifest too many descriptors".into()));
    }
    let mut descriptors = Vec::with_capacity(header.descriptor_count as usize);
    let mut offset = OffsetManifestHeader::SIZE;
    for _ in 0..header.descriptor_count {
        let descriptor =
            OffsetSlotDescriptor::decode(&payload[offset..offset + OffsetSlotDescriptor::SIZE])
                .ok_or_else(|| KernelError::Protocol("invalid offset descriptor".into()))?;
        descriptors.push(descriptor);
        offset += OffsetSlotDescriptor::SIZE;
    }
    Ok((header, descriptors))
}

pub fn query_offset_context(
    module_mask: u32,
) -> Result<(OffsetContextHeader, Vec<OffsetModuleContext>), KernelError> {
    let request = QueryOffsetContextRequest {
        flags: 0,
        module_mask,
        reserved: 0,
    };
    let payload = send_struct(opcode::QUERY_OFFSET_CONTEXT, &request)?;
    if payload.len() < OffsetContextHeader::SIZE {
        return Err(KernelError::Protocol("short offset context header".into()));
    }
    let header = OffsetContextHeader::decode(&payload[..OffsetContextHeader::SIZE])
        .ok_or_else(|| KernelError::Protocol("invalid offset context header".into()))?;
    let expected_size = OffsetContextHeader::SIZE
        .checked_add(header.context_count as usize * OffsetModuleContext::SIZE)
        .ok_or_else(|| KernelError::Protocol("offset context size overflow".into()))?;
    if expected_size != payload.len() {
        return Err(KernelError::Protocol(format!(
            "offset context layout mismatch: count={} payload={}",
            header.context_count,
            payload.len()
        )));
    }
    let mut contexts = Vec::with_capacity(header.context_count as usize);
    let mut offset = OffsetContextHeader::SIZE;
    for _ in 0..header.context_count {
        let context =
            OffsetModuleContext::decode(&payload[offset..offset + OffsetModuleContext::SIZE])
                .ok_or_else(|| KernelError::Protocol("invalid offset module context".into()))?;
        contexts.push(context);
        offset += OffsetModuleContext::SIZE;
    }
    Ok((header, contexts))
}

pub fn bind_module_offsets(
    module_id: u32,
    schema_version: u32,
    fingerprint: &opensysview_proto::ModuleFingerprint,
    entries: &[BindOffsetEntry],
) -> Result<BindModuleOffsetsResponse, KernelError> {
    if entries.is_empty() || entries.len() > opensysview_proto::MAX_BIND_ENTRIES as usize {
        return Err(KernelError::Protocol("invalid bind entry count".into()));
    }
    let header = BindModuleOffsetsRequest {
        module_id,
        flags: 0,
        entry_count: entries.len() as u32,
        schema_version,
        fingerprint: *fingerprint,
    };
    let total = BindModuleOffsetsRequest::SIZE + entries.len() * BindOffsetEntry::SIZE;
    let mut payload = vec![0u8; total];
    if !header.encode_to(&mut payload[..BindModuleOffsetsRequest::SIZE]) {
        return Err(KernelError::Protocol("failed to encode bind header".into()));
    }
    for (index, entry) in entries.iter().enumerate() {
        let start = BindModuleOffsetsRequest::SIZE + index * BindOffsetEntry::SIZE;
        if !entry.encode_to(&mut payload[start..start + BindOffsetEntry::SIZE]) {
            return Err(KernelError::Protocol("failed to encode bind entry".into()));
        }
    }
    let response = send(opcode::BIND_MODULE_OFFSETS, &payload)?;
    BindModuleOffsetsResponse::decode(&response)
        .ok_or_else(|| KernelError::Protocol("invalid bind response".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn force_delete_path_normalizes_win32_paths_to_nt_paths() {
        assert_eq!(
            force_delete_nt_path(r"C:\Temp\sample.bin").unwrap(),
            r"\??\C:\Temp\sample.bin"
        );
        assert_eq!(
            force_delete_nt_path("C:/Temp/sample.bin").unwrap(),
            r"\??\C:\Temp\sample.bin"
        );
        assert_eq!(
            force_delete_nt_path(r"\\server\share\folder\").unwrap(),
            r"\??\UNC\server\share\folder"
        );
        assert_eq!(
            force_delete_nt_path(r"\\?\UNC\server\share\folder").unwrap(),
            r"\??\UNC\server\share\folder"
        );
        assert_eq!(
            force_delete_nt_path(r"\\?\C:\Temp\sample.bin").unwrap(),
            r"\??\C:\Temp\sample.bin"
        );
        assert_eq!(
            force_delete_nt_path(r"\??\C:\Temp\sample.bin").unwrap(),
            r"\??\C:\Temp\sample.bin"
        );
        for invalid in [
            "",
            r"relative\file.txt",
            r"C:\",
            r"C:",
            r"\??\C:\",
            r"\\server\share",
            r"\\?\UNC\server",
            r"\\.\C:\Temp\sample.bin",
            "C:\\Temp\\a\0b",
        ] {
            assert!(
                force_delete_nt_path(invalid).is_err(),
                "path should be rejected: {invalid:?}"
            );
        }
    }

    fn handles_page(entry: ProcessHandlesEntry) -> Vec<u8> {
        let header = ProcessHandlesHeader {
            total: 2,
            next_cursor: 1,
            count: 1,
            flags: 0,
        };
        let mut payload =
            vec![0u8; ProcessHandlesHeader::SIZE + ProcessHandlesEntry::SIZE];
        assert!(header.encode(&mut payload[..ProcessHandlesHeader::SIZE]));
        assert!(entry.encode(
            &mut payload[ProcessHandlesHeader::SIZE
                ..ProcessHandlesHeader::SIZE + ProcessHandlesEntry::SIZE]
        ));
        payload
    }

    #[test]
    fn handles_page_parses_entry_and_rejects_nonzero_reserved() {
        let entry = ProcessHandlesEntry {
            handle: 0x4C,
            object: 0xFFFF_8000_1234_5678,
            access: 0x001F_0003,
            attributes: 0x40,
            type_index: 18,
            reserved: 0,
            reserved2: 0,
        };
        let (header, entries) =
            parse_process_handles_page(&handles_page(entry)).expect("valid handles page");
        assert_eq!(header.total, 2);
        assert_eq!(header.next_cursor, 1);
        assert_eq!(entries, vec![entry]);

        let mut invalid = entry;
        invalid.reserved = 1;
        assert!(parse_process_handles_page(&handles_page(invalid)).is_err());
    }

    fn system_handles_page(entry: SystemHandlesEntry) -> Vec<u8> {
        let header = SystemHandlesHeader {
            total: 2,
            next_cursor: 1,
            count: 1,
            flags: 0,
        };
        let mut payload =
            vec![0u8; SystemHandlesHeader::SIZE + SystemHandlesEntry::SIZE];
        assert!(header.encode(&mut payload[..SystemHandlesHeader::SIZE]));
        assert!(entry.encode(
            &mut payload[SystemHandlesHeader::SIZE
                ..SystemHandlesHeader::SIZE + SystemHandlesEntry::SIZE]
        ));
        payload
    }

    #[test]
    fn system_handles_page_parses_entry_and_rejects_reserved() {
        let entry = SystemHandlesEntry {
            pid: 4321,
            type_index: 18,
            reserved0: 0,
            handle: 0x4C,
            access: 0x001F_0003,
            attributes: 0x40,
            object: 0xFFFF_8000_1234_5678,
        };
        let (header, entries) =
            parse_system_handles_page(&system_handles_page(entry)).expect("valid system handles page");
        assert_eq!(header.total, 2);
        assert_eq!(header.next_cursor, 1);
        assert_eq!(entries, vec![entry]);

        let mut invalid = entry;
        invalid.reserved0 = 1;
        assert!(parse_system_handles_page(&system_handles_page(invalid)).is_err());
    }

    #[test]
    fn stale_port_errors_map_to_connection_lost() {
        for code in [
            0x8007_0006u32,
            0x8007_0426,
            0xC000_0008,
            0xC000_0037,
            0xC000_020C,
            0x801F_0001,
            0x801F_0013,
        ] {
            let error = hresult_to_kernel_error("FilterSendMessage", code as i32);
            assert!(
                matches!(error, KernelError::DriverNotConnected),
                "code {code:#010X} mapped to {error:?}"
            );
            assert!(error.is_connection_lost());
        }
        for code in [0xC000_0184u32, 0x801F_000B] {
            let closing = hresult_to_kernel_error("FilterSendMessage", code as i32);
            assert!(matches!(closing, KernelError::DriverClosing));
            assert!(closing.is_connection_lost());
        }
        assert!(matches!(
            hresult_to_kernel_error("FilterSendMessage", 0x8007_0005u32 as i32),
            KernelError::AccessDenied
        ));
        assert!(matches!(
            hresult_to_kernel_error("FilterSendMessage", 0x8007_05B4u32 as i32),
            KernelError::Timeout
        ));
    }

    #[test]
    fn ntstatus_mapping_matches_driver_error_contract() {
        assert!(matches!(
            ntstatus_to_kernel_error(ntstatus::NOT_SUPPORTED),
            KernelError::Unsupported
        ));
        assert!(matches!(
            ntstatus_to_kernel_error(ntstatus::ACCESS_DENIED),
            KernelError::AccessDenied
        ));
        assert!(matches!(
            ntstatus_to_kernel_error(ntstatus::INVALID_DEVICE_STATE),
            KernelError::DriverClosing
        ));
        for status in [
            ntstatus::INVALID_PARAMETER,
            ntstatus::BUFFER_TOO_SMALL,
            ntstatus::REVISION_MISMATCH,
        ] {
            assert!(
                matches!(ntstatus_to_kernel_error(status), KernelError::Protocol(_)),
                "status {status:#010X} must map to a protocol error"
            );
        }
        for status in [
            ntstatus::INSUFFICIENT_RESOURCES,
            ntstatus::NOT_FOUND,
            0xC000_0005u32 as i32,
        ] {
            assert!(
                matches!(
                    ntstatus_to_kernel_error(status),
                    KernelError::Backend(BackendError::NtStatus {
                        status: mapped,
                        ..
                    }) if mapped == status
                ),
                "status {status:#010X} must preserve the driver NTSTATUS"
            );
        }
    }

    #[test]
    fn response_envelope_protocol_mismatch_is_distinct() {
        let mut response = ResponseHeader::new(opcode::HELLO, 7, ntstatus::SUCCESS, 32);
        response.proto_version = PROTOCOL_VERSION + 1;
        let error = validate_response_envelope(&response, opcode::HELLO, 7)
            .expect_err("protocol mismatch must fail");
        assert!(matches!(
            error,
            KernelError::VersionMismatch { app, driver }
                if app == PROTOCOL_VERSION && driver == PROTOCOL_VERSION + 1
        ));

        let mut bad_magic = response;
        bad_magic.proto_version = PROTOCOL_VERSION;
        bad_magic.magic = opensysview_proto::PROTO_MAGIC ^ 1;
        assert!(matches!(
            validate_response_envelope(&bad_magic, opcode::HELLO, 7),
            Err(KernelError::Protocol(_))
        ));
    }

    #[test]
    fn hello_rejects_protocol_and_driver_version_mismatches() {
        let mut hello = HelloResponse {
            driver_version: DRIVER_VERSION,
            protocol_version: PROTOCOL_VERSION,
            ..Default::default()
        };
        assert!(validate_hello(&hello).is_ok());

        hello.driver_version = DRIVER_VERSION - 0x100;
        assert!(matches!(
            validate_hello(&hello),
            Err(KernelError::DriverVersionMismatch { app, driver })
                if app == DRIVER_VERSION && driver == DRIVER_VERSION - 0x100
        ));

        hello.driver_version = DRIVER_VERSION;
        hello.protocol_version = PROTOCOL_VERSION + 1;
        assert!(matches!(
            validate_hello(&hello),
            Err(KernelError::VersionMismatch { app, driver })
                if app == PROTOCOL_VERSION && driver == PROTOCOL_VERSION + 1
        ));
    }

    #[test]
    fn unsupported_hello_maps_to_version_mismatch() {
        let error = map_connect_error(KernelError::Unsupported);
        assert!(matches!(
            error,
            KernelError::VersionMismatch { app, driver }
                if app == PROTOCOL_VERSION && driver == 0
        ));
        assert!(matches!(
            map_connect_error(KernelError::DriverNotConnected),
            KernelError::DriverNotConnected
        ));
    }

    fn response_frame(opcode_value: u32, request_id: u64, status: i32, payload: &[u8]) -> Vec<u8> {
        let header = ResponseHeader::new(opcode_value, request_id, status, payload.len() as u32);
        let mut bytes = vec![0u8; HEADER_SIZE + payload.len()];
        assert!(header.encode(&mut bytes[..HEADER_SIZE]));
        bytes[HEADER_SIZE..].copy_from_slice(payload);
        bytes
    }

    #[test]
    fn request_frame_bounds_payload_and_accepts_maximum() {
        let payload = vec![0x5Au8; MAX_PAYLOAD_SIZE as usize];
        let frame = encode_request_frame(opcode::WRITE_VIRTUAL_MEMORY, 9, &payload)
            .expect("maximum payload frame");
        assert_eq!(frame.len(), MAX_MESSAGE_SIZE as usize);
        let header = RequestHeader::decode(&frame[..HEADER_SIZE]).expect("request header");
        assert_eq!(header.opcode, opcode::WRITE_VIRTUAL_MEMORY);
        assert_eq!(header.request_id, 9);
        assert_eq!(header.payload_len, MAX_PAYLOAD_SIZE);
        assert!(header.is_valid_envelope(frame.len()));

        assert!(matches!(
            encode_request_frame(
                opcode::GET_STATUS,
                1,
                &vec![0u8; MAX_PAYLOAD_SIZE as usize + 1]
            ),
            Err(KernelError::Protocol(_))
        ));

        let odd = encode_request_frame(0xFFFF_FFFF, 77, &[1, 2, 3]).expect("unknown opcode frame");
        let header = RequestHeader::decode(&odd[..HEADER_SIZE]).expect("request header");
        assert_eq!(header.opcode, 0xFFFF_FFFF);
        assert_eq!(header.request_id, 77);
        assert_eq!(header.payload_len, 3);
        assert_eq!(&odd[HEADER_SIZE..], &[1, 2, 3]);
    }

    #[test]
    fn maximum_write_chunk_fits_request_envelope() {
        let request = MemoryRequest {
            pid: 42,
            flags: 0,
            address: 0x1000,
            size: MAX_MEMORY_WRITE_CHUNK,
            reserved: 0,
        };
        let mut payload = vec![0u8; MemoryRequest::SIZE + MAX_MEMORY_WRITE_CHUNK as usize];
        assert!(request.encode(&mut payload[..MemoryRequest::SIZE]));
        let frame = encode_request_frame(opcode::WRITE_VIRTUAL_MEMORY, 7, &payload)
            .expect("maximum write chunk must fit one protocol frame");
        assert_eq!(frame.len(), MAX_MESSAGE_SIZE as usize);
        let header = RequestHeader::decode(&frame[..HEADER_SIZE]).expect("request header");
        assert_eq!(header.payload_len, MAX_PAYLOAD_SIZE);
        assert!(header.is_valid_envelope(frame.len()));
        assert!(MAX_MEMORY_WRITE_CHUNK < MAX_MEMORY_CHUNK);
    }

    #[test]
    fn response_frame_rejects_truncated_oversized_and_mismatched_frames() {
        let payload = [1u8, 2, 3, 4];
        let frame = response_frame(opcode::READ_VIRTUAL_MEMORY, 77, ntstatus::SUCCESS, &payload);
        assert_eq!(
            parse_response_frame(&frame, frame.len(), opcode::READ_VIRTUAL_MEMORY, 77)
                .expect("valid response"),
            payload
        );
        assert!(matches!(
            parse_response_frame(&frame, HEADER_SIZE - 1, opcode::READ_VIRTUAL_MEMORY, 77),
            Err(KernelError::Protocol(_))
        ));
        assert!(matches!(
            parse_response_frame(
                &frame,
                HEADER_SIZE + payload.len() - 1,
                opcode::READ_VIRTUAL_MEMORY,
                77
            ),
            Err(KernelError::Protocol(_))
        ));
        assert!(matches!(
            parse_response_frame(&frame, frame.len(), opcode::QUERY_PROCESS_SUMMARY, 77),
            Err(KernelError::Protocol(_))
        ));
        assert!(matches!(
            parse_response_frame(&frame, frame.len(), opcode::READ_VIRTUAL_MEMORY, 78),
            Err(KernelError::Protocol(_))
        ));

        let oversized = {
            let header = ResponseHeader::new(
                opcode::READ_VIRTUAL_MEMORY,
                77,
                ntstatus::SUCCESS,
                MAX_PAYLOAD_SIZE + 1,
            );
            let mut bytes = vec![0u8; HEADER_SIZE];
            assert!(header.encode(&mut bytes));
            bytes
        };
        assert!(matches!(
            parse_response_frame(&oversized, HEADER_SIZE, opcode::READ_VIRTUAL_MEMORY, 77),
            Err(KernelError::Protocol(_))
        ));

        let mut bad_flags = response_frame(opcode::READ_VIRTUAL_MEMORY, 77, ntstatus::SUCCESS, &[]);
        let mut header = ResponseHeader::decode(&bad_flags[..HEADER_SIZE]).unwrap();
        header.flags = 1;
        assert!(header.encode(&mut bad_flags[..HEADER_SIZE]));
        assert!(matches!(
            parse_response_frame(&bad_flags, bad_flags.len(), opcode::READ_VIRTUAL_MEMORY, 77),
            Err(KernelError::Protocol(_))
        ));

        let unsupported = response_frame(0x7777, 5, ntstatus::NOT_SUPPORTED, &[]);
        assert!(matches!(
            parse_response_frame(&unsupported, unsupported.len(), 0x7777, 5),
            Err(KernelError::Unsupported)
        ));
        for status in [ntstatus::INVALID_PARAMETER, ntstatus::BUFFER_TOO_SMALL] {
            let rejected = response_frame(opcode::HELLO, 5, status, &[]);
            assert!(matches!(
                parse_response_frame(&rejected, rejected.len(), opcode::HELLO, 5),
                Err(KernelError::Protocol(_))
            ));
        }
    }

    #[test]
    fn response_validation_is_thread_safe_for_concurrent_requests() {
        std::thread::scope(|scope| {
            for index in 0..8u64 {
                scope.spawn(move || {
                    let opcode_value = opcode::QUERY_PROCESS_SUMMARY + index as u32;
                    let request_id = 100 + index;
                    let payload: Vec<u8> = (0..index as usize + 1).map(|v| v as u8).collect();
                    let frame =
                        response_frame(opcode_value, request_id, ntstatus::SUCCESS, &payload);
                    assert_eq!(
                        parse_response_frame(&frame, frame.len(), opcode_value, request_id)
                            .expect("concurrent response"),
                        payload
                    );
                    assert!(matches!(
                        parse_response_frame(&frame, frame.len(), opcode_value, request_id + 10),
                        Err(KernelError::Protocol(_))
                    ));
                    let request = encode_request_frame(opcode_value, request_id, &payload)
                        .expect("concurrent request");
                    let header =
                        RequestHeader::decode(&request[..HEADER_SIZE]).expect("request header");
                    assert_eq!(header.opcode, opcode_value);
                    assert_eq!(header.request_id, request_id);
                    assert_eq!(header.payload_len, payload.len() as u32);
                });
            }
        });
    }

    #[test]
    fn table_page_rejects_truncation_and_invalid_cell_lengths() {
        let header = TablePageHeader {
            table_id: 1,
            flags: 0,
            total_rows: 1,
            next_cursor: 0,
            row_count: 1,
            reserved: 0,
        };
        let mut header_bytes = vec![0u8; TablePageHeader::SIZE];
        assert!(header.encode(&mut header_bytes));
        assert!(parse_table_page(&header_bytes[..TablePageHeader::SIZE - 1]).is_err());
        assert!(parse_table_page(&header_bytes).is_err());

        let mut row_header = header_bytes.clone();
        row_header.extend_from_slice(&[1, 0, 0, 0]);
        assert!(parse_table_page(&row_header).is_err());

        let mut out_of_bounds = row_header.clone();
        out_of_bounds.extend_from_slice(&100u32.to_le_bytes());
        out_of_bounds.extend_from_slice(&[b'A', 0, 0, 0]);
        assert!(parse_table_page(&out_of_bounds).is_err());

        let mut odd_length = row_header.clone();
        odd_length.extend_from_slice(&3u32.to_le_bytes());
        odd_length.extend_from_slice(&[b'A', 0, b'B']);
        assert!(parse_table_page(&odd_length).is_err());

        let mut valid = row_header;
        valid.extend_from_slice(&4u32.to_le_bytes());
        valid.extend_from_slice(&[b'A', 0, b'B', 0]);
        let (parsed, rows) = parse_table_page(&valid).expect("valid table page");
        assert_eq!(parsed.row_count, 1);
        assert_eq!(rows, vec![vec!["AB".to_owned()]]);
    }

    #[test]
    fn unloaded_driver_page_requires_matching_source() {
        let header = TablePageHeader {
            table_id: opensysview_proto::unloaded_source::PI_DDB_CACHE_TABLE,
            flags: 0,
            total_rows: 0,
            next_cursor: 0,
            row_count: 0,
            reserved: 0,
        };
        let mut payload = vec![0u8; TablePageHeader::SIZE];
        assert!(header.encode(&mut payload));
        let (parsed, rows) = parse_unloaded_drivers_page(
            opensysview_proto::unloaded_source::PI_DDB_CACHE_TABLE,
            &payload,
        )
        .expect("matching source");
        assert_eq!(parsed.table_id, header.table_id);
        assert!(rows.is_empty());
        assert!(matches!(
            parse_unloaded_drivers_page(
                opensysview_proto::unloaded_source::MM_UNLOADED_DRIVERS,
                &payload
            ),
            Err(KernelError::Protocol(_))
        ));
    }

    #[test]
    fn handle_and_memory_page_parsers_reject_truncation_and_excess_counts() {
        let handle_entry = ProcessHandlesEntry {
            handle: 0x4C,
            object: 0xFFFF_8000_1234_5678,
            access: 0x001F_0003,
            attributes: 0x40,
            type_index: 18,
            reserved: 0,
            reserved2: 0,
        };
        let page = handles_page(handle_entry);
        assert!(parse_process_handles_page(&page[..page.len() - 1]).is_err());
        let mut extra = page;
        extra.push(0);
        assert!(parse_process_handles_page(&extra).is_err());
        let excessive = ProcessHandlesHeader {
            total: 1,
            next_cursor: 0,
            count: MAX_PROCESS_HANDLES_PAGE + 1,
            flags: 0,
        };
        let mut bytes = vec![0u8; ProcessHandlesHeader::SIZE];
        assert!(excessive.encode(&mut bytes));
        assert!(parse_process_handles_page(&bytes).is_err());

        let system_entry = SystemHandlesEntry {
            pid: 4321,
            type_index: 18,
            reserved0: 0,
            handle: 0x4C,
            access: 0x001F_0003,
            attributes: 0x40,
            object: 0xFFFF_8000_1234_5678,
        };
        let system_page = system_handles_page(system_entry);
        assert!(parse_system_handles_page(&system_page[..system_page.len() - 1]).is_err());
        let mut extra_system = system_page;
        extra_system.push(0);
        assert!(parse_system_handles_page(&extra_system).is_err());

        let memory_map_header = ProcessMemoryMapHeader {
            next_address: 0,
            count: 1,
            flags: 0,
            reserved: 0,
        };
        let mut map_bytes = vec![0u8; ProcessMemoryMapHeader::SIZE];
        assert!(memory_map_header.encode(&mut map_bytes));
        assert!(parse_process_memory_map_page(&map_bytes).is_err());

        let vad_header = ProcessVadHeader {
            total: 1,
            next_cursor: 0,
            count: 1,
            flags: 0,
        };
        let mut vad_bytes = vec![0u8; ProcessVadHeader::SIZE];
        assert!(vad_header.encode(&mut vad_bytes));
        assert!(parse_process_vad_page(&vad_bytes).is_err());
        vad_bytes.push(0);
        assert!(parse_process_vad_page(&vad_bytes).is_err());
    }
}
