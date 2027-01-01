#![no_std]

extern crate alloc;

use core::mem::size_of;

pub const PROTO_MAGIC: u32 = 0x4F53_5650;
pub const PROTOCOL_VERSION: u32 = 1;
pub const DRIVER_VERSION: u32 = 0x0000_0201;
pub const HEADER_SIZE: usize = 40;
pub const MAX_MESSAGE_SIZE: u32 = 64 * 1024;
pub const MAX_PAYLOAD_SIZE: u32 = MAX_MESSAGE_SIZE - HEADER_SIZE as u32;
/// 驱动通信端口的系统级最大并发连接数，不是单进程或单会话上限。
/// 16 覆盖多实例、隐身切换、重启替换与诊断脚本并存，第 17 个连接由 FltMgr 拒绝。
pub const DEFAULT_MAX_CONNECTIONS: i32 = 16;
/// 与 [`DEFAULT_MAX_CONNECTIONS`] 对应的无符号上限，便于驱动侧计数与防御性检查。
pub const MAX_CLIENT_CONNECTIONS: u32 = DEFAULT_MAX_CONNECTIONS as u32;
pub const MAX_MEMORY_CHUNK: u32 = MAX_PAYLOAD_SIZE - MemoryReadResponse::SIZE as u32;
pub const MAX_MEMORY_WRITE_CHUNK: u32 = MAX_PAYLOAD_SIZE - MemoryRequest::SIZE as u32;
pub const MAX_MODULES_PER_PAGE: u32 = 8;
pub const MAX_TABLE_PAGE_ROWS: u32 = 64;
pub const MAX_PROCESS_MEMORY_MAP_PAGE: u32 = 128;
pub const MAX_PROCESS_VAD_PAGE: u32 = 128;
pub const MAX_PROCESS_HANDLES_PAGE: u32 = 1024;
pub const MAX_SYSTEM_HANDLES_PAGE: u32 = 1024;
pub const MAX_TOKEN_GROUPS: u32 = 32;
pub const MAX_TOKEN_PRIVILEGES: u32 = 64;
pub const MAX_TOKEN_CAPABILITIES: u32 = 32;
pub const MAX_TOKEN_CLAIMS: u32 = 32;
pub const MAX_TOKEN_CLAIM_VALUES: u32 = 16;
pub const MAX_TOKEN_CLAIM_NAME_UNITS: usize = 256;
pub const MAX_TOKEN_CLAIM_STRING_UNITS: usize = 256;
pub const MAX_TOKEN_CLAIM_VALUE_BYTES: usize = 256;
pub const MAX_TOKEN_CLAIM_PAYLOAD_BYTES: usize = 16 * 1024;
pub const SID_MAX_SIZE: usize = 68;
pub const MAX_PROCESS_NAME_UNITS: usize = 32;
pub const MAX_PROCESS_PATH_UNITS: usize = 260;
pub const MAX_MODULE_NAME_UNITS: usize = 64;
pub const MAX_MODULE_PATH_UNITS: usize = 260;

pub const OFFSET_MANIFEST_FORMAT_VERSION: u32 = 1;
pub const OFFSET_SCHEMA_VERSION: u32 = 1;
pub const MAX_OFFSET_SLOTS: u32 = 384;
pub const MAX_BIND_ENTRIES: u32 = 384;
pub const OFFSET_SLOT_DESCRIPTOR_SIZE: usize = 152;
pub const OFFSET_MANIFEST_HEADER_SIZE: usize = 24;
pub const MAX_OFFSET_NAME_LEN: usize = 63;
pub const RULE_SCHEMA_VERSION: u32 = 1;
pub const MAX_RULES: u32 = 128;
pub const MAX_RULE_POOL_UNITS: u32 = 16 * 1024;
pub const MAX_RULE_STRING_UNITS: u32 = 512;
pub const EVENT_RING_CAPACITY: u32 = 2048;
pub const MAX_EVENT_PULL_EVENTS: u32 = 256;
pub const MAX_EVENT_PATH_UNITS: usize = 260;
pub const MAX_EVENT_DETAIL_UNITS: usize = 260;
pub const MAX_OBJECT_TYPE_NAME_UNITS: usize = 64;
pub const MAX_OBJECT_TYPE_METHODS: usize = 8;

pub trait ProtoField: Copy {
    const SIZE: usize;
    fn encode_le(&self, dst: &mut [u8]);
    fn decode_le(src: &[u8]) -> Self;
}

impl ProtoField for u8 {
    const SIZE: usize = 1;
    fn encode_le(&self, dst: &mut [u8]) {
        dst[0] = *self;
    }
    fn decode_le(src: &[u8]) -> Self {
        src[0]
    }
}

impl ProtoField for u16 {
    const SIZE: usize = 2;
    fn encode_le(&self, dst: &mut [u8]) {
        dst[..2].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_le(src: &[u8]) -> Self {
        Self::from_le_bytes([src[0], src[1]])
    }
}

impl ProtoField for u32 {
    const SIZE: usize = 4;
    fn encode_le(&self, dst: &mut [u8]) {
        dst[..4].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_le(src: &[u8]) -> Self {
        Self::from_le_bytes([src[0], src[1], src[2], src[3]])
    }
}

impl ProtoField for i32 {
    const SIZE: usize = 4;
    fn encode_le(&self, dst: &mut [u8]) {
        dst[..4].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_le(src: &[u8]) -> Self {
        Self::from_le_bytes([src[0], src[1], src[2], src[3]])
    }
}

impl ProtoField for u64 {
    const SIZE: usize = 8;
    fn encode_le(&self, dst: &mut [u8]) {
        dst[..8].copy_from_slice(&self.to_le_bytes());
    }
    fn decode_le(src: &[u8]) -> Self {
        Self::from_le_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ])
    }
}

impl<const N: usize> ProtoField for [u8; N] {
    const SIZE: usize = N;
    fn encode_le(&self, dst: &mut [u8]) {
        dst[..N].copy_from_slice(self);
    }
    fn decode_le(src: &[u8]) -> Self {
        let mut out = [0u8; N];
        out.copy_from_slice(&src[..N]);
        out
    }
}

impl<const N: usize> ProtoField for [u16; N] {
    const SIZE: usize = N * 2;
    fn encode_le(&self, dst: &mut [u8]) {
        for (index, unit) in self.iter().enumerate() {
            dst[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }
    fn decode_le(src: &[u8]) -> Self {
        let mut out = [0u16; N];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = u16::from_le_bytes([src[index * 2], src[index * 2 + 1]]);
        }
        out
    }
}

impl<const N: usize> ProtoField for [u64; N] {
    const SIZE: usize = N * 8;
    fn encode_le(&self, dst: &mut [u8]) {
        for (index, value) in self.iter().enumerate() {
            dst[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    fn decode_le(src: &[u8]) -> Self {
        let mut out = [0u64; N];
        for (index, slot) in out.iter_mut().enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&src[index * 8..index * 8 + 8]);
            *slot = u64::from_le_bytes(bytes);
        }
        out
    }
}

pub trait ProtoStruct: Sized + Copy {
    const SIZE: usize;
    fn encode_to(&self, dst: &mut [u8]) -> bool;
    fn decode_from(src: &[u8]) -> Option<Self>;
}

pub mod opcode {
    pub const HELLO: u32 = 0x0001;
    pub const GET_CAPABILITIES: u32 = 0x0002;
    pub const GET_DRIVER_VERSION: u32 = 0x0003;
    pub const GET_STATUS: u32 = 0x0004;
    pub const DISCONNECT: u32 = 0x0010;
    pub const ENABLE_FILE_MONITORING: u32 = 0x0101;

    pub const READ_VIRTUAL_MEMORY: u32 = 0x0201;
    pub const WRITE_VIRTUAL_MEMORY: u32 = 0x0202;
    pub const READ_PHYSICAL_MEMORY: u32 = 0x0203;
    pub const WRITE_PHYSICAL_MEMORY: u32 = 0x0204;
    pub const TRANSLATE_VIRTUAL_ADDRESS: u32 = 0x0205;

    pub const QUERY_PROCESS_SUMMARY: u32 = 0x0301;
    pub const QUERY_PROCESS_TOKEN: u32 = 0x0302;
    pub const QUERY_PROCESS_MODULES: u32 = 0x0303;
    pub const QUERY_PROCESS_MEMORY_MAP: u32 = 0x0304;
    pub const QUERY_PROCESS_HANDLES: u32 = 0x0305;
    pub const QUERY_THREAD_DETAILS: u32 = 0x0306;
    pub const QUERY_PROCESS_PROTECTION: u32 = 0x0307;
    pub const SET_PROCESS_PROTECTION: u32 = 0x0308;
    pub const QUERY_THREAD_CONTEXT: u32 = 0x0309;
    pub const QUERY_PROCESS_VAD: u32 = 0x030A;
    pub const QUERY_SYSTEM_HANDLES: u32 = 0x030B;
    pub const KERNEL_CONTROL: u32 = 0x030C;
    pub const MINIFILTER_CONTROL: u32 = 0x030D;
    pub const QUERY_THREAD_UNWIND: u32 = 0x030E;
    pub const QUERY_OBJECT_TYPE_METHODS: u32 = 0x030F;

    pub const FORCE_DELETE_FILE: u32 = 0x0206;

    pub const QUERY_TABLE: u32 = 0x0401;
    pub const GET_UNLOADED_DRIVERS: u32 = 0x0402;
    pub const CLEAR_UNLOADED_DRIVER_CACHE: u32 = 0x0403;

    pub const GET_DRIVER_DEVICES: u32 = 0x0501;
    pub const GET_DRIVER_IO_DISPATCH: u32 = 0x0502;
    pub const GET_NDIS_PROPERTIES: u32 = 0x0503;

    pub const QUERY_OFFSET_MANIFEST: u32 = 0x0600;
    pub const QUERY_OFFSET_CONTEXT: u32 = 0x0601;
    pub const BIND_MODULE_OFFSETS: u32 = 0x0602;
    pub const CLEAR_MODULE_OFFSETS: u32 = 0x0603;

    pub const RULE_SET_SNAPSHOT: u32 = 0x0700;
    pub const RULE_GET_STATUS: u32 = 0x0701;
    pub const MONITOR_START: u32 = 0x0702;
    pub const MONITOR_STOP: u32 = 0x0703;
    pub const EVENT_PULL: u32 = 0x0704;
}

pub mod unloaded_source {
    pub const MM_UNLOADED_DRIVERS: u32 = 0;
    pub const PI_DDB_CACHE_TABLE: u32 = 1;
    pub const KERNEL_HASH_BUCKET_LIST: u32 = 2;
    pub const PE_PROCESS_HASH_BUCKET_LIST: u32 = 3;
}

pub mod capability {
    pub const PORT_READY: u32 = 1 << 0;
    pub const FILE_MONITORING: u32 = 1 << 1;
    pub const FILE_LOG: u32 = 1 << 2;
    pub const MEMORY_READ: u32 = 1 << 3;
    pub const MEMORY_WRITE: u32 = 1 << 4;
    pub const PHYSICAL_READ: u32 = 1 << 5;
    pub const PHYSICAL_WRITE: u32 = 1 << 13;
    pub const PAGE_TABLE: u32 = 1 << 6;
    pub const PROCESS_QUERY: u32 = 1 << 7;
    pub const TABLES: u32 = 1 << 8;
    pub const DRIVER_INFO: u32 = 1 << 9;
    pub const OFFSET_MANIFEST: u32 = 1 << 10;
    pub const OFFSET_BINDING: u32 = 1 << 11;
    pub const RULE_ENGINE: u32 = 1 << 14;
    pub const MONITOR_EVENTS: u32 = 1 << 15;
    pub const FILE_INTERCEPT: u32 = 1 << 16;
    pub const PROCESS_INTERCEPT: u32 = 1 << 17;
    pub const IMAGE_INTERCEPT: u32 = 1 << 18;
    pub const REGISTRY_INTERCEPT: u32 = 1 << 19;
    pub const HANDLE_INTERCEPT: u32 = 1 << 20;
    pub const FORCE_DELETE: u32 = 1 << 21;
}

pub mod rule_flags {
    pub const ENABLED: u32 = 1 << 0;
    /// Path/string matching is case-sensitive; otherwise ASCII paths are
    /// compared case-insensitively with `/` and `\` normalized.
    pub const CASE_SENSITIVE: u32 = 1 << 1;
    /// Invert the target pattern match. A missing/empty target never matches.
    pub const NEGATE: u32 = 1 << 2;
    /// Network rule target pattern is an IP address text pattern.
    pub const NETWORK_IP: u32 = 1 << 3;
    /// Network rule target pattern is a port number text pattern.
    pub const NETWORK_PORT: u32 = 1 << 4;
    pub const KNOWN_MASK: u32 = ENABLED | CASE_SENSITIVE | NEGATE | NETWORK_IP | NETWORK_PORT;
}

pub mod rule_network_field {
    pub const NONE: u32 = 0;
    pub const IP_ADDRESS: u32 = 1;
    pub const PORT: u32 = 2;
    pub const KNOWN_MASK: u32 = IP_ADDRESS | PORT;
}

pub mod network_op {
    pub const SEND: u32 = 1 << 0;
    pub const RECV: u32 = 1 << 1;
    pub const ALL: u32 = SEND | RECV;
}

pub mod rule_domain {
    pub const FILE_CREATE: u32 = 1;
    pub const FILE_SET_INFO: u32 = 2;
    pub const PROCESS_CREATE: u32 = 3;
    pub const IMAGE_LOAD: u32 = 4;
    pub const REGISTRY: u32 = 5;
    pub const HANDLE: u32 = 6;
    pub const FILE_READ: u32 = 7;
    pub const NETWORK: u32 = 8;
    pub const KNOWN_MASK: u32 = 0xFF;
}

pub mod file_set_info_op {
    pub const WRITE: u32 = 1 << 0;
    pub const DELETE: u32 = 1 << 1;
    pub const RENAME: u32 = 1 << 2;
    pub const HIDE: u32 = 1 << 3;
}

pub mod rule_action {
    pub const AUDIT: u32 = 1;
    pub const BLOCK: u32 = 2;
    pub const STRIP_ACCESS: u32 = 3;
    pub const KNOWN_MASK: u32 = AUDIT | BLOCK | STRIP_ACCESS;
}

pub mod monitor_flags {
    pub const FILE: u32 = 1 << 0;
    pub const PROCESS: u32 = 1 << 1;
    pub const IMAGE: u32 = 1 << 2;
    pub const REGISTRY: u32 = 1 << 3;
    pub const HANDLE: u32 = 1 << 4;
    pub const NETWORK: u32 = 1 << 5;
    pub const ALL: u32 = FILE | PROCESS | IMAGE | REGISTRY | HANDLE | NETWORK;
}

pub mod event_decision {
    pub const ALLOWED: u32 = 0;
    pub const BLOCKED: u32 = 1;
    pub const STRIPPED: u32 = 2;
    pub const AUDITED: u32 = 3;
}

pub const fn rule_domain_monitor_flag(domain: u32) -> u32 {
    match domain {
        rule_domain::FILE_CREATE | rule_domain::FILE_SET_INFO | rule_domain::FILE_READ => {
            monitor_flags::FILE
        }
        rule_domain::PROCESS_CREATE => monitor_flags::PROCESS,
        rule_domain::IMAGE_LOAD => monitor_flags::IMAGE,
        rule_domain::REGISTRY => monitor_flags::REGISTRY,
        rule_domain::HANDLE => monitor_flags::HANDLE,
        rule_domain::NETWORK => monitor_flags::NETWORK,
        _ => 0,
    }
}

pub mod lifecycle {
    pub const PORT_READY: u32 = 0;
    pub const FILTERING: u32 = 1;
    pub const SHUTTING_DOWN: u32 = 2;
}

pub mod ntstatus {
    pub const SUCCESS: i32 = 0;
    pub const BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
    pub const INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
    pub const INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
    pub const INVALID_DEVICE_STATE: i32 = 0xC000_0184_u32 as i32;
    pub const ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
    pub const NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;
    pub const INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;
    pub const NOT_FOUND: i32 = 0xC000_0225_u32 as i32;
    pub const REVISION_MISMATCH: i32 = 0xC000_0059_u32 as i32;
}

pub mod system_handle_flags {
    pub const REFRESH: u32 = 1 << 0;
}

pub mod ndis_block_kind {
    pub const FILTER: u32 = 1;
    pub const MINIPORT: u32 = 2;
    pub const PROTOCOL: u32 = 3;
}

pub mod offset_module {
    pub const ALL: u32 = 0;
    pub const NTOSKRNL: u32 = 1;
    pub const NDIS: u32 = 2;
    pub const WIN32KBASE: u32 = 3;
    pub const WIN32KFULL: u32 = 4;
    pub const FLTMGR: u32 = 5;
    pub const NETIO: u32 = 6;
    pub const FWPKCLNT: u32 = 7;
    pub const CI: u32 = 8;
    pub const MAX: u32 = 8;
}

pub mod module_offset_status {
    pub const LOADED: u32 = 0;
    pub const NOT_LOADED: u32 = 1;
    pub const RSDS_UNAVAILABLE: u32 = 2;
    pub const SESSION_UNAVAILABLE: u32 = 3;
    pub const UNSUPPORTED: u32 = 4;
}

pub mod offset_slot_kind {
    pub const STRUCT_SIZE: u32 = 1;
    pub const FIELD_OFFSET: u32 = 2;
    pub const DATA_RVA: u32 = 3;
    pub const CODE_RVA: u32 = 4;
}

pub mod offset_slot_flags {
    pub const OPTIONAL: u32 = 1 << 0;
    pub const KNOWN_MASK: u32 = OPTIONAL;
}

pub mod table_id {
    pub const IDT: u32 = 1;
    pub const GDT: u32 = 2;
    pub const SSDT: u32 = 3;
    pub const SHADOW_SSDT: u32 = 4;
    pub const NOTIFY_CALLBACKS: u32 = 5;
    pub const NOTIFY_TIMERS: u32 = 6;
    pub const NOTIFY_WORKERS: u32 = 7;
    pub const NOTIFY_FILTERS: u32 = 8;
    pub const NOTIFY_MINIFILTERS: u32 = 9;
    pub const HOTKEYS: u32 = 10;
    pub const DEBUG_CALLBACKS: u32 = 11;
    pub const DEBUG_EXCEPTIONS: u32 = 12;
    pub const MINIFILTER_OPERATIONS: u32 = 13;
    pub const AFD: u32 = 20;
    pub const TDX: u32 = 21;
    pub const NSI_PROXY: u32 = 22;
    pub const TCPIP: u32 = 23;
    pub const NDIS: u32 = 24;
    pub const SYSTEM_HANDLES: u32 = 25;
    pub const GUI_MESSAGE_HOOKS: u32 = 30;
    pub const GUI_EVENT_HOOKS: u32 = 31;
    pub const GUI_WINDOW_TIMERS: u32 = 32;
    pub const GUI_HANDLES: u32 = 33;
    pub const WFP_CALLOUTS: u32 = 40;
    pub const OBJECT_CALLBACKS: u32 = 41;
}

macro_rules! proto_struct {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $(pub $field:ident: $ty:ty),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name {
            $(pub $field: $ty,)+
        }

        impl Default for $name {
            fn default() -> Self {
                // SAFETY: proto structs contain only fixed-width integers and arrays of them.
                unsafe { core::mem::zeroed() }
            }
        }

        impl $crate::ProtoStruct for $name {
            const SIZE: usize = size_of::<Self>();

            fn encode_to(&self, dst: &mut [u8]) -> bool {
                if dst.len() < Self::SIZE {
                    return false;
                }
                let mut offset = 0usize;
                $(
                    let size = <$ty as $crate::ProtoField>::SIZE;
                    self.$field.encode_le(&mut dst[offset..offset + size]);
                    offset += size;
                )+
                let _ = offset;
                true
            }

            fn decode_from(src: &[u8]) -> Option<Self> {
                if src.len() < Self::SIZE {
                    return None;
                }
                let mut offset = 0usize;
                $(
                    let size = <$ty as $crate::ProtoField>::SIZE;
                    let $field = <$ty as $crate::ProtoField>::decode_le(&src[offset..offset + size]);
                    offset += size;
                )+
                let _ = offset;
                Some(Self { $($field,)+ })
            }
        }

        impl $name {
            pub const SIZE: usize = <Self as $crate::ProtoStruct>::SIZE;

            pub fn encode(&self, dst: &mut [u8]) -> bool {
                <Self as $crate::ProtoStruct>::encode_to(self, dst)
            }

            pub fn decode(src: &[u8]) -> Option<Self> {
                <Self as $crate::ProtoStruct>::decode_from(src)
            }
        }

        const _: () = assert!(size_of::<$name>() == 0 $(+ <$ty as $crate::ProtoField>::SIZE)+);
    };
}

proto_struct! {
    pub struct RequestHeader {
        pub magic: u32,
        pub proto_version: u32,
        pub opcode: u32,
        pub flags: u32,
        pub request_id: u64,
        pub payload_len: u32,
        pub auth_len: u32,
        pub reserved: u64,
    }
}

proto_struct! {
    pub struct ResponseHeader {
        pub magic: u32,
        pub proto_version: u32,
        pub opcode: u32,
        pub flags: u32,
        pub request_id: u64,
        pub status: i32,
        pub payload_len: u32,
        pub reserved: u64,
    }
}

proto_struct! {
    pub struct HelloRequest {
        pub app_version: u32,
        pub protocol_version: u32,
        pub client_pid: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct HelloResponse {
        pub driver_version: u32,
        pub protocol_version: u32,
        pub os_major: u32,
        pub os_minor: u32,
        pub os_build: u32,
        pub capabilities: u32,
        pub lifecycle: u32,
        pub max_message_size: u32,
    }
}

proto_struct! {
    pub struct DriverVersionResponse {
        pub driver_version: u32,
        pub protocol_version: u32,
    }
}

proto_struct! {
    pub struct StatusResponse {
        pub lifecycle: u32,
        pub connected_clients: u32,
        pub capabilities: u32,
        pub reserved: u32,
        pub state_sequence: u64,
    }
}

proto_struct! {
    pub struct EnableFileMonitoringResponse {
        pub lifecycle: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct MemoryRequest {
        pub pid: u32,
        pub flags: u32,
        pub address: u64,
        pub size: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct MemoryReadResponse {
        pub address: u64,
        pub bytes: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct MemoryWriteResponse {
        pub bytes: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct TranslateRequest {
        pub pid: u32,
        pub flags: u32,
        pub address: u64,
    }
}

pub mod translate_state {
    pub const UNMAPPED: u32 = 0;
    pub const MAPPED: u32 = 1;
    pub const PAGE_FILE: u32 = 2;
    pub const TRANSITION: u32 = 3;
    pub const PROTOTYPE: u32 = 4;
    pub const DEMAND_ZERO: u32 = 5;
    pub const TABLE: u32 = 6;
}

pub mod translate_cr3 {
    pub const ATTACHED: u32 = 0;
    pub const DIRECTORY_TABLE_BASE: u32 = 1;
    pub const USER_DIRECTORY_TABLE_BASE: u32 = 2;
}

pub mod translate_cr3_flags {
    pub const KVA_SHADOW: u32 = 1 << 0;
}

const PTE_PAGE_FILE_LOW_MASK: u64 = 0x1E;
const PTE_PROTECTION_MASK: u64 = 0x3E0;
const PTE_PROTOTYPE: u64 = 1 << 10;
const PTE_TRANSITION: u64 = 1 << 11;
const PTE_PAGE_FILE_HIGH_MASK: u64 = 0xFFFF_F000;

/// Classifies a page-table entry without assuming a particular Windows build.
/// Software PTE layout on x64: bits 1-4 page-file index, bits 5-9 protection,
/// bit 10 prototype, bit 11 transition, bits 12-31 page-file offset.
pub fn classify_translate_state(entry: u64, present: bool, leaf: bool) -> u32 {
    if present {
        return if leaf {
            translate_state::MAPPED
        } else {
            translate_state::TABLE
        };
    }
    if !leaf {
        return translate_state::UNMAPPED;
    }
    if entry & PTE_TRANSITION != 0 {
        translate_state::TRANSITION
    } else if entry & PTE_PROTOTYPE != 0 {
        translate_state::PROTOTYPE
    } else if entry & (PTE_PAGE_FILE_LOW_MASK | PTE_PAGE_FILE_HIGH_MASK) != 0 {
        translate_state::PAGE_FILE
    } else if entry & PTE_PROTECTION_MASK != 0 || entry == 0 {
        translate_state::DEMAND_ZERO
    } else {
        translate_state::UNMAPPED
    }
}

proto_struct! {
    pub struct TranslateResponse {
        pub virtual_address: u64,
        pub physical_address: u64,
        pub page_size: u32,
        pub level_count: u32,
        pub flags: u32,
        pub state: u32,
        pub cr3: u64,
        pub directory_table_base: u64,
        pub user_directory_table_base: u64,
        pub cr3_kind: u32,
        pub cr3_flags: u32,
    }
}

proto_struct! {
    pub struct TranslateLevel {
        pub index: u32,
        pub state: u32,
        pub entry_physical: u64,
        pub entry_value: u64,
    }
}

proto_struct! {
    pub struct ProcessSummaryRequest {
        pub pid: u32,
        pub flags: u32,
    }
}

proto_struct! {
    pub struct ProcessSummaryResponse {
        pub create_time: u64,
        pub start_key: u64,
        pub image_base: u64,
        pub pid: u32,
        pub ppid: u32,
        pub flags: u32,
        pub session_id: u32,
        pub image_bits: u32,
        pub protection_type: u32,
        pub protection_signer: u32,
        pub protection_audit: u32,
        pub protection_raw: u32,
        pub reserved: u32,
        pub name: [u16; MAX_PROCESS_NAME_UNITS],
        pub path: [u16; MAX_PROCESS_PATH_UNITS],
    }
}

proto_struct! {
    pub struct ProcessTokenRequest {
        pub pid: u32,
        pub flags: u32,
    }
}

pub mod token_request_flags {
    /// Return only the token header plus user/integrity SIDs for lightweight process-list identity.
    pub const SUMMARY_ONLY: u32 = 1 << 0;
}

pub mod token_flags {
    pub const ELEVATED: u32 = 1 << 0;
    pub const APP_CONTAINER: u32 = 1 << 1;
    pub const LINKED_TOKEN: u32 = 1 << 2;
    pub const LINKED_TOKEN_ELEVATED: u32 = 1 << 3;
    pub const CLAIMS_TRUNCATED: u32 = 1 << 4;
}

pub mod token_claim_scope {
    pub const USER: u32 = 0;
    pub const DEVICE: u32 = 1;
}

pub mod token_claim_type {
    pub const INT64: u32 = 1;
    pub const UINT64: u32 = 2;
    pub const STRING: u32 = 3;
    pub const FQBN: u32 = 4;
    pub const SID: u32 = 5;
    pub const BOOLEAN: u32 = 6;
    pub const OCTET_STRING: u32 = 16;
}

proto_struct! {
    pub struct ProcessTokenHeader {
        pub session_id: u32,
        pub user_sid_len: u32,
        pub integrity_sid_len: u32,
        pub group_count: u32,
        pub privilege_count: u32,
        pub app_container_sid_len: u32,
        pub capability_count: u32,
        pub claim_count: u32,
        pub linked_user_sid_len: u32,
        pub linked_integrity_sid_len: u32,
        pub elevation_type: u32,
        pub linked_elevation_type: u32,
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct ProcessClaimEntry {
        pub scope: u32,
        pub value_type: u32,
        pub flags: u32,
        pub value_count: u32,
        pub name_len: u32,
        pub values_bytes_len: u32,
    }
}

proto_struct! {
    pub struct ProcessSidEntry {
        pub attributes: u32,
        pub sid_len: u32,
        pub sid: [u8; SID_MAX_SIZE],
    }
}

proto_struct! {
    pub struct ProcessPrivilegeEntry {
        pub luid_low: u32,
        pub luid_high: u32,
        pub attributes: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct ProcessModulesRequest {
        pub pid: u32,
        pub cursor: u32,
        pub limit: u32,
        pub flags: u32,
    }
}

proto_struct! {
    pub struct ProcessModulesHeader {
        pub total: u32,
        pub next_cursor: u32,
        pub count: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct ProcessModuleEntry {
        pub base: u64,
        pub size: u64,
        pub load_time: u64,
        pub bits: u32,
        pub name_len: u32,
        pub path_len: u32,
        pub reserved: u32,
        pub name: [u16; MAX_MODULE_NAME_UNITS],
        pub path: [u16; MAX_MODULE_PATH_UNITS],
    }
}

proto_struct! {
    pub struct ProcessMemoryMapRequest {
        pub pid: u32,
        pub flags: u32,
        pub limit: u32,
        pub reserved: u32,
        pub start_address: u64,
    }
}

proto_struct! {
    pub struct ProcessMemoryMapHeader {
        pub next_address: u64,
        pub count: u32,
        pub flags: u32,
        pub reserved: u64,
    }
}

proto_struct! {
    pub struct ProcessMemoryMapEntry {
        pub base_address: u64,
        pub allocation_base: u64,
        pub region_size: u64,
        pub allocation_protect: u32,
        pub state: u32,
        pub protect: u32,
        pub kind: u32,
    }
}

pub mod vad_kind {
    pub const OTHER: u32 = 0;
    pub const PRIVATE: u32 = 1;
    pub const MAPPED: u32 = 2;
    pub const IMAGE: u32 = 3;
    pub const AWE: u32 = 4;
    pub const DEVICE: u32 = 5;
}

pub mod vad_flags {
    pub const PRIVATE_MEMORY: u32 = 1 << 0;
    pub const LARGE_PAGE: u32 = 1 << 1;
    pub const DELETE_IN_PROGRESS: u32 = 1 << 2;
}

proto_struct! {
    pub struct ProcessVadRequest {
        pub pid: u32,
        pub flags: u32,
        pub cursor: u32,
        pub limit: u32,
    }
}

proto_struct! {
    pub struct ProcessVadHeader {
        pub total: u32,
        pub next_cursor: u32,
        pub count: u32,
        pub flags: u32,
    }
}

proto_struct! {
    pub struct ProcessVadEntry {
        pub start_address: u64,
        pub size: u64,
        pub protection: u32,
        pub kind: u32,
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct ProcessHandlesRequest {
        pub pid: u32,
        pub flags: u32,
        pub cursor: u32,
        pub limit: u32,
    }
}

proto_struct! {
    pub struct ProcessHandlesHeader {
        pub total: u32,
        pub next_cursor: u32,
        pub count: u32,
        pub flags: u32,
    }
}

proto_struct! {
    pub struct ProcessHandlesEntry {
        pub handle: u64,
        pub object: u64,
        pub access: u32,
        pub attributes: u32,
        pub type_index: u16,
        pub reserved: u16,
        pub reserved2: u32,
    }
}

proto_struct! {
    pub struct SystemHandlesRequest {
        pub cursor: u32,
        pub limit: u32,
        pub flags: u32,
        pub pid: u32,
    }
}

proto_struct! {
    pub struct SystemHandlesHeader {
        pub total: u32,
        pub next_cursor: u32,
        pub count: u32,
        pub flags: u32,
    }
}

proto_struct! {
    pub struct SystemHandlesEntry {
        pub pid: u32,
        pub type_index: u16,
        pub reserved0: u16,
        pub handle: u64,
        pub access: u32,
        pub attributes: u32,
        pub object: u64,
    }
}

proto_struct! {
    pub struct ObjectTypeMethodsRequest {
        pub object_type: [u16; MAX_OBJECT_TYPE_NAME_UNITS],
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct ObjectTypeMethodsResponse {
        pub object_type: u64,
        pub type_index: u32,
        pub method_count: u32,
        pub addresses: [u64; MAX_OBJECT_TYPE_METHODS],
    }
}

proto_struct! {
    pub struct ProcessProtectionRequest {
        pub pid: u32,
        pub flags: u32,
    }
}

proto_struct! {
    pub struct ProcessProtectionResponse {
        pub pid: u32,
        pub raw: u32,
        pub protection_type: u32,
        pub signer: u32,
        pub audit: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct SetProcessProtectionRequest {
        pub pid: u32,
        pub raw: u32,
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct SetProcessProtectionResponse {
        pub pid: u32,
        pub previous: u32,
        pub current: u32,
        pub reserved: u32,
    }
}

pub mod kernel_control_action {
    pub const REMOVE_NOTIFY_CALLBACK: u32 = 1;
    pub const REMOVE_KERNEL_TIMER: u32 = 2;
    pub const REMOVE_DEBUG_CALLBACK: u32 = 3;
    pub const DISABLE_DISPATCH: u32 = 4;
    pub const ENABLE_DISPATCH: u32 = 5;
    pub const REMOVE_HOTKEY: u32 = 6;
    pub const REMOVE_WFP_CALLOUT: u32 = 7;
    pub const SET_DEFENDER_BLOCK_RULES: u32 = 8;
    pub const SET_OBJECT_CALLBACK_ENABLED: u32 = 9;
    pub const REMOVE_OBJECT_CALLBACK: u32 = 10;
    pub const SUSPEND_THREAD: u32 = 11;
    pub const RESUME_THREAD: u32 = 12;
    pub const DISABLE_NOTIFY_CALLBACK: u32 = 13;
    pub const ENABLE_NOTIFY_CALLBACK: u32 = 14;
    pub const DELETE_LEGACY_FILTER: u32 = 15;
    pub const REMOVE_GUI_HOOK: u32 = 16;
    pub const SET_WFP_CALLOUT_ENABLED: u32 = 17;
    pub const SET_NDIS_FILTER_BYPASS: u32 = 18;
}

pub mod kernel_control_kind {
    pub const PROCESS_NOTIFY: u32 = 0;
    pub const THREAD_NOTIFY: u32 = 1;
    pub const LOAD_IMAGE_NOTIFY: u32 = 2;
    pub const REGISTRY_NOTIFY: u32 = 3;

    pub const KTIMER: u32 = 0;
    pub const DPC: u32 = 1;
    pub const IO_TIMER: u32 = 2;

    pub const BUGCHECK_CALLBACK: u32 = 0;
    pub const BUGCHECK_REASON_CALLBACK: u32 = 1;

    pub const GUI_MESSAGE_HOOK: u32 = 0;
    pub const GUI_EVENT_HOOK: u32 = 1;
    pub const GUI_WINDOW_TIMER: u32 = 2;
}

proto_struct! {
    pub struct KernelControlRequest {
        pub action: u32,
        pub kind: u32,
        pub target: u64,
        pub auxiliary: u64,
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct KernelControlResponse {
        pub action: u32,
        pub kind: u32,
        pub detail: u32,
        pub reserved: u32,
    }
}

pub mod minifilter_action {
    pub const DISABLE: u32 = 0;
    pub const ENABLE: u32 = 1;
}

proto_struct! {
    pub struct MinifilterControlRequest {
        pub action: u32,
        pub flags: u32,
        pub filter_name: [u16; 64],
        pub filter_name_len: u32,
        pub reserved: u32,
        pub filter_object: u64,
    }
}

proto_struct! {
    pub struct MinifilterControlResponse {
        pub action: u32,
        pub result: u32,
        pub reserved: u64,
    }
}

proto_struct! {
    pub struct ThreadDetailsRequest {
        pub pid: u32,
        pub tid: u32,
        pub flags: u32,
        pub reserved: u32,
    }
}

pub mod thread_flags {
    pub const IRP_LIST: u32 = 1 << 0;
    pub const TOP_LEVEL_IRP: u32 = 1 << 1;
    pub const IMPERSONATION_DATA: u32 = 1 << 2;
    pub const IRP_LIST_TRUNCATED: u32 = 1 << 3;
    pub const EXTENDED_FIELDS: u32 = 1 << 4;
}

proto_struct! {
    pub struct ThreadDetailsResponse {
        pub create_time: u64,
        pub teb: u64,
        pub thread_object: u64,
        pub process_object: u64,
        pub start_address: u64,
        pub win32_start_address: u64,
        pub pid: u32,
        pub tid: u32,
        pub state: u32,
        pub wait_reason: u32,
        pub priority: u32,
        pub freeze_count: u32,
        pub suspend_count: u32,
        pub system_thread: u32,
        pub terminating: u32,
        pub exit_status: i32,
        pub flags: u32,
        pub irp_list_count: u32,
        pub context_switches: u32,
        pub kernel_time: u32,
        pub user_time: u32,
        pub detail_flags: u32,
        pub top_level_irp: u64,
        pub impersonation_data: u64,
        pub stack_base: u64,
        pub stack_limit: u64,
        pub kernel_stack: u64,
        pub trap_frame: u64,
        pub win32_thread: u64,
        pub user_fs_base: u64,
        pub user_gs_base: u64,
        pub device_to_verify: u64,
        pub wait_time: u32,
        pub previous_mode: u32,
        pub base_priority: u32,
        pub wait_irql: u32,
        pub wait_mode: u32,
        pub apc_state_index: u32,
        pub wait_block_count: u32,
        pub ideal_processor: u32,
        pub queue_priority: u32,
        pub system_call_number: u32,
        pub ready_time: u32,
        pub same_thread_passive_flags: u32,
        pub same_thread_apc_flags: u32,
        pub thread_name_len: u32,
        pub thread_name: [u16; 32],
        pub irp_list_entries: u32,
        pub irp_list_reserved: u32,
        pub irp_list: [u64; 16],
    }
}

proto_struct! {
    pub struct ThreadContextResponse {
        pub rip: u64,
        pub rsp: u64,
        pub rbp: u64,
        pub eflags: u32,
        pub reserved: u32,
    }
}

pub const MAX_UNWIND_FRAMES: usize = 48;

pub mod thread_unwind_flags {
    pub const APC_CAPTURE: u32 = 1;
}

proto_struct! {
    pub struct ThreadUnwindResponse {
        pub frame_count: u32,
        pub flags: u32,
        pub frames: [u64; 48],
    }
}

proto_struct! {
    pub struct QueryTableRequest {
        pub table_id: u32,
        pub flags: u32,
        pub cursor: u32,
        pub limit: u32,
    }
}

proto_struct! {
    pub struct UnloadedDriversRequest {
        pub source: u32,
        pub flags: u32,
        pub cursor: u32,
        pub limit: u32,
    }
}

proto_struct! {
    pub struct UnloadedDriversClearRequest {
        pub source: u32,
        pub flags: u32,
    }
}

proto_struct! {
    pub struct TablePageHeader {
        pub table_id: u32,
        pub flags: u32,
        pub total_rows: u32,
        pub next_cursor: u32,
        pub row_count: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct DriverInfoRequest {
        pub kind: u32,
        pub flags: u32,
        pub name: [u16; 96],
    }
}

proto_struct! {
    pub struct NdisBlockRequest {
        pub block_type: u32,
        pub flags: u32,
        pub block_address: u64,
    }
}

proto_struct! {
    pub struct QueryOffsetManifestRequest {
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct OffsetManifestHeader {
        pub manifest_format_version: u32,
        pub manifest_version: u32,
        pub schema_version: u32,
        pub descriptor_count: u32,
        pub descriptor_size: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct OffsetSlotDescriptor {
        pub slot_id: u32,
        pub module_id: u32,
        pub kind: u32,
        pub expected_width: u32,
        pub parent_slot_id: u32,
        pub flags: u32,
        pub type_name: [u8; 64],
        pub symbol_name: [u8; 64],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffsetManifestValidationError {
    UnsupportedFormat(u32),
    Invalid(&'static str),
}

impl core::fmt::Display for OffsetManifestValidationError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedFormat(version) => {
                write!(formatter, "unsupported offset manifest format version {version}")
            }
            Self::Invalid(reason) => write!(formatter, "invalid offset manifest: {reason}"),
        }
    }
}

fn offset_name_bytes_valid(bytes: &[u8], symbols: bool) -> bool {
    let Some(end) = bytes.iter().position(|byte| *byte == 0) else {
        return false;
    };
    if end == 0 || end > MAX_OFFSET_NAME_LEN || bytes[end..].iter().any(|byte| *byte != 0) {
        return false;
    }
    let name = &bytes[..end];
    if name.windows(2).any(|pair| pair == b"..") {
        return false;
    }
    name.iter().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(*byte, b'_' | b'.' | b'-')
            || (symbols && matches!(*byte, b'?' | b'@' | b'$'))
    })
}

fn offset_name_empty(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

/// Validates manifest headers and slot descriptors with one shared rule set for
/// the kernel driver and the user-mode loader.
pub fn validate_offset_manifest(
    header: &OffsetManifestHeader,
    descriptors: &[OffsetSlotDescriptor],
) -> Result<(), OffsetManifestValidationError> {
    if header.manifest_format_version != OFFSET_MANIFEST_FORMAT_VERSION {
        return Err(OffsetManifestValidationError::UnsupportedFormat(
            header.manifest_format_version,
        ));
    }
    if header.descriptor_size as usize != OFFSET_SLOT_DESCRIPTOR_SIZE
        || header.descriptor_count as usize != descriptors.len()
        || descriptors.is_empty()
        || descriptors.len() > MAX_OFFSET_SLOTS as usize
        || header.reserved != 0
    {
        return Err(OffsetManifestValidationError::Invalid(
            "header/layout mismatch",
        ));
    }
    for (index, descriptor) in descriptors.iter().enumerate() {
        if descriptor.slot_id == 0 {
            return Err(OffsetManifestValidationError::Invalid(
                "invalid slot/module id",
            ));
        }
        if descriptor.module_id == offset_module::ALL
            || descriptor.module_id > offset_module::MAX
        {
            return Err(OffsetManifestValidationError::Invalid(
                "invalid slot/module id",
            ));
        }
        if descriptor.flags & !offset_slot_flags::KNOWN_MASK != 0 {
            return Err(OffsetManifestValidationError::Invalid(
                "unknown slot flags",
            ));
        }
        if descriptors[..index].iter().any(|previous| {
            previous.module_id == descriptor.module_id
                && previous.slot_id == descriptor.slot_id
        }) {
            return Err(OffsetManifestValidationError::Invalid(
                "duplicate slot_id",
            ));
        }
        let type_name_empty = offset_name_empty(&descriptor.type_name);
        let symbol_name_empty = offset_name_empty(&descriptor.symbol_name);
        match descriptor.kind {
            offset_slot_kind::STRUCT_SIZE => {
                if !offset_name_bytes_valid(&descriptor.type_name, false)
                    || !symbol_name_empty
                    || descriptor.expected_width != 0
                    || descriptor.parent_slot_id != 0
                {
                    return Err(OffsetManifestValidationError::Invalid(
                        "invalid StructSize descriptor",
                    ));
                }
            }
            offset_slot_kind::FIELD_OFFSET => {
                if !offset_name_bytes_valid(&descriptor.type_name, false)
                    || !offset_name_bytes_valid(&descriptor.symbol_name, false)
                    || descriptor.expected_width == 0
                    || descriptor.parent_slot_id == 0
                {
                    return Err(OffsetManifestValidationError::Invalid(
                        "invalid FieldOffset descriptor",
                    ));
                }
            }
            offset_slot_kind::DATA_RVA | offset_slot_kind::CODE_RVA => {
                if !type_name_empty
                    || !offset_name_bytes_valid(&descriptor.symbol_name, true)
                    || descriptor.expected_width == 0
                    || descriptor.parent_slot_id != 0
                {
                    return Err(OffsetManifestValidationError::Invalid(
                        "invalid RVA symbol descriptor",
                    ));
                }
            }
            _ => {
                return Err(OffsetManifestValidationError::Invalid(
                    "unknown slot kind",
                ));
            }
        }
    }
    for descriptor in descriptors {
        if descriptor.kind != offset_slot_kind::FIELD_OFFSET {
            continue;
        }
        let Some(parent) = descriptors.iter().find(|candidate| {
            candidate.module_id == descriptor.module_id
                && candidate.slot_id == descriptor.parent_slot_id
        }) else {
            return Err(OffsetManifestValidationError::Invalid(
                "missing FieldOffset parent",
            ));
        };
        if parent.kind != offset_slot_kind::STRUCT_SIZE
            || parent.type_name != descriptor.type_name
        {
            return Err(OffsetManifestValidationError::Invalid(
                "FieldOffset parent mismatch",
            ));
        }
    }
    Ok(())
}

proto_struct! {
    pub struct ModuleFingerprint {
        pub size_of_image: u32,
        pub time_date_stamp: u32,
        pub check_sum: u32,
        pub pdb_guid: [u8; 16],
        pub pdb_age: u32,
        pub pdb_name_len: u16,
        pub reserved: u16,
        pub pdb_name: [u8; 64],
    }
}

impl ModuleFingerprint {
    /// Decode a complete fingerprint, returning `None` when the input is short.
    pub fn decode_checked(src: &[u8]) -> Option<Self> {
        let bytes: &[u8; 100] = src.first_chunk::<100>()?;
        Self::decode_from(bytes)
    }
}

impl ProtoField for ModuleFingerprint {
    const SIZE: usize = 100;
    fn encode_le(&self, dst: &mut [u8]) {
        if dst.len() < 100 {
            return;
        }
        let mut bytes = [0u8; 100];
        if self.encode_to(&mut bytes) {
            dst[..100].copy_from_slice(&bytes);
        }
    }
    fn decode_le(src: &[u8]) -> Self {
        Self::decode_checked(src).unwrap_or_default()
    }
}

proto_struct! {
    pub struct QueryOffsetContextRequest {
        pub flags: u32,
        pub module_mask: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct OffsetContextHeader {
        pub context_count: u32,
        pub schema_version: u32,
        pub os_build: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct OffsetModuleContext {
        pub module_id: u32,
        pub status: u32,
        pub schema_version: u32,
        pub binding_state: u32,
        pub binding_generation: u32,
        pub bound_entry_count: u32,
        pub binding_digest: [u8; 32],
        pub fingerprint: ModuleFingerprint,
    }
}

proto_struct! {
    pub struct BindModuleOffsetsRequest {
        pub module_id: u32,
        pub flags: u32,
        pub entry_count: u32,
        pub schema_version: u32,
        pub fingerprint: ModuleFingerprint,
    }
}

proto_struct! {
    pub struct BindOffsetEntry {
        pub slot_id: u32,
        pub kind: u32,
        pub value: u32,
        pub width: u32,
        pub struct_size: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct BindModuleOffsetsResponse {
        pub module_id: u32,
        pub accepted_count: u32,
        pub binding_generation: u32,
        pub binding_state: u32,
        pub binding_digest: [u8; 32],
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct ClearModuleOffsetsRequest {
        pub module_id: u32,
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct RuleSetRequest {
        pub schema_version: u32,
        pub flags: u32,
        pub rule_count: u32,
        pub pool_units: u32,
        pub reserved: u64,
    }
}

proto_struct! {
    pub struct RuleEntry {
        pub rule_id: u64,
        pub subject_start_key: u64,
        pub priority: u32,
        pub domain: u32,
        pub action: u32,
        pub flags: u32,
        pub subject_pid: u32,
        pub target_pid: u32,
        pub access_mask: u32,
        pub strip_mask: u32,
        pub subject_path_offset: u32,
        pub subject_path_len: u32,
        pub target_path_offset: u32,
        pub target_path_len: u32,
        pub reserved: u64,
    }
}

proto_struct! {
    pub struct RuleSetResponse {
        pub schema_version: u32,
        pub flags: u32,
        pub generation: u64,
        pub accepted_rules: u32,
        pub pool_units: u32,
        pub rejected_rules: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct RuleStatusRequest {
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct RuleStatusResponse {
        pub schema_version: u32,
        pub active: u32,
        pub generation: u64,
        pub rule_count: u32,
        pub monitor_flags: u32,
        pub monitor_active: u32,
        pub reserved: u32,
        pub dropped_count: u64,
        pub enqueued_count: u64,
        pub next_sequence: u64,
        pub coalesced_count: u64,
    }
}

proto_struct! {
    pub struct MonitorStartRequest {
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct MonitorStopRequest {
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct MonitorResponse {
        pub active: u32,
        pub flags: u32,
        pub dropped_count: u64,
        pub next_sequence: u64,
        pub coalesced_count: u64,
    }
}

proto_struct! {
    pub struct ForceDeleteFileRequest {
        pub path: [u16; MAX_PROCESS_PATH_UNITS],
        pub flags: u32,
        pub reserved: u32,
    }
}

proto_struct! {
    pub struct EventPullRequest {
        pub flags: u32,
        pub limit: u32,
        pub reserved: u64,
    }
}

proto_struct! {
    pub struct EventPullResponse {
        pub flags: u32,
        pub count: u32,
        pub dropped_count: u64,
        pub total_events: u64,
        pub next_sequence: u64,
        pub coalesced_count: u64,
    }
}

proto_struct! {
    pub struct EventRecordHeader {
        pub sequence: u64,
        pub timestamp: u64,
        pub rule_id: u64,
        pub domain: u32,
        pub action: u32,
        pub decision: u32,
        pub pid: u32,
        pub tid: u32,
        pub access: u32,
        pub path_units: u32,
        pub detail_units: u32,
    }
}

pub fn rule_pool_slice(pool_units: &[u16], offset: u32, len: u32) -> Option<&[u16]> {
    let start = offset as usize;
    let end = start.checked_add(len as usize)?;
    if end > pool_units.len() {
        return None;
    }
    Some(&pool_units[start..end])
}

fn rule_unit_matches(pattern: u16, text: u16, case_sensitive: bool) -> bool {
    if pattern == text {
        return true;
    }
    if case_sensitive {
        return false;
    }
    let normalize = |unit: u16| -> u16 {
        let path_unit = if unit == b'/' as u16 {
            b'\\' as u16
        } else {
            unit
        };
        if (b'A' as u16..=b'Z' as u16).contains(&path_unit) {
            path_unit + 32
        } else {
            path_unit
        }
    };
    normalize(pattern) == normalize(text)
}

/// Match a UTF-16 wildcard pattern (`*`, `?`) against a UTF-16 path/text.
pub fn wildcard_match(pattern: &[u16], text: &[u16], case_sensitive: bool) -> bool {
    const STAR: u16 = b'*' as u16;
    const QUESTION: u16 = b'?' as u16;
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star_index: Option<usize> = None;
    let mut star_text_index = 0usize;
    while text_index < text.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == QUESTION
                || rule_unit_matches(pattern[pattern_index], text[text_index], case_sensitive))
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == STAR {
            star_index = Some(pattern_index);
            pattern_index += 1;
            star_text_index = text_index;
        } else if let Some(star) = star_index {
            star_text_index += 1;
            text_index = star_text_index;
            pattern_index = star + 1;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == STAR {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

/// Join a registry root-object path with the relative complete name supplied to
/// `RegNtPreCreateKey` / `RegNtPreCreateKeyEx` callbacks. A single `\\` separator
/// is inserted and duplicate boundary separators are collapsed. Returns `None`
/// when the result does not fit in `out`.
pub fn join_registry_key_path(root: &[u16], complete: &[u16], out: &mut [u16]) -> Option<usize> {
    let root_units = root
        .iter()
        .rposition(|unit| *unit != b'\\' as u16)
        .map_or(0, |index| index + 1);
    let complete_start = complete
        .iter()
        .position(|unit| *unit != b'\\' as u16)
        .unwrap_or(complete.len());
    let complete_units = &complete[complete_start..];
    if root_units == 0 {
        if complete_units.len() > out.len() {
            return None;
        }
        out[..complete_units.len()].copy_from_slice(complete_units);
        return Some(complete_units.len());
    }
    if complete_units.is_empty() {
        if root_units > out.len() {
            return None;
        }
        out[..root_units].copy_from_slice(&root[..root_units]);
        return Some(root_units);
    }
    let total = root_units.checked_add(1)?.checked_add(complete_units.len())?;
    if total > out.len() {
        return None;
    }
    out[..root_units].copy_from_slice(&root[..root_units]);
    out[root_units] = b'\\' as u16;
    out[root_units + 1..total].copy_from_slice(complete_units);
    Some(total)
}

/// Match one rule against an event context. `pool` must already be validated
/// UTF-16 units; invalid string bounds simply do not match.
pub fn rule_entry_matches(
    rule: &RuleEntry,
    pool: &[u16],
    subject_pid: u32,
    subject_start_key: u64,
    subject_path: &[u16],
    target_pid: u32,
    target_path: &[u16],
    access: u32,
) -> bool {
    if rule.flags & rule_flags::ENABLED == 0 {
        return false;
    }
    if rule.subject_pid != 0 && rule.subject_pid != subject_pid {
        return false;
    }
    if rule.subject_start_key != 0 && rule.subject_start_key != subject_start_key {
        return false;
    }
    if rule.target_pid != 0 && rule.target_pid != target_pid {
        return false;
    }
    if rule.access_mask != 0 && access & rule.access_mask != rule.access_mask {
        return false;
    }
    if rule.subject_path_len != 0 {
        let Some(pattern) =
            rule_pool_slice(pool, rule.subject_path_offset, rule.subject_path_len)
        else {
            return false;
        };
        if !wildcard_match(
            pattern,
            subject_path,
            rule.flags & rule_flags::CASE_SENSITIVE != 0,
        ) {
            return false;
        }
    }
    if rule.target_path_len != 0 {
        let Some(pattern) =
            rule_pool_slice(pool, rule.target_path_offset, rule.target_path_len)
        else {
            return false;
        };
        if target_path.is_empty() {
            return false;
        }
        let matched = wildcard_match(
            pattern,
            target_path,
            rule.flags & rule_flags::CASE_SENSITIVE != 0,
        );
        let negate = rule.flags & rule_flags::NEGATE != 0;
        if matched == negate {
            return false;
        }
    }
    true
}

/// Network-domain rule matching (ALE connect/send and accept/recv).
///
/// `access` carries `network_op::SEND` / `network_op::RECV`. The process image
/// path is matched through `subject_path`; target IP/port conditions are
/// selected by `NETWORK_IP` / `NETWORK_PORT` flags and compared against the
/// caller-provided canonical text forms.
#[allow(clippy::too_many_arguments)]
pub fn rule_entry_matches_network(
    rule: &RuleEntry,
    pool: &[u16],
    subject_pid: u32,
    subject_start_key: u64,
    subject_path: &[u16],
    ip_address: &[u16],
    port: &[u16],
    access: u32,
) -> bool {
    if rule.flags & rule_flags::ENABLED == 0 {
        return false;
    }
    if rule.domain != rule_domain::NETWORK {
        return false;
    }
    if rule.subject_pid != 0 && rule.subject_pid != subject_pid {
        return false;
    }
    if rule.subject_start_key != 0 && rule.subject_start_key != subject_start_key {
        return false;
    }
    if rule.access_mask != 0 && access & rule.access_mask != rule.access_mask {
        return false;
    }
    let case_sensitive = rule.flags & rule_flags::CASE_SENSITIVE != 0;
    let negate = rule.flags & rule_flags::NEGATE != 0;
    if rule.subject_path_len != 0 {
        let Some(pattern) =
            rule_pool_slice(pool, rule.subject_path_offset, rule.subject_path_len)
        else {
            return false;
        };
        if subject_path.is_empty() {
            return false;
        }
        let matched = wildcard_match(pattern, subject_path, case_sensitive);
        if matched == negate {
            return false;
        }
    }
    let is_ip = rule.flags & rule_flags::NETWORK_IP != 0;
    let is_port = rule.flags & rule_flags::NETWORK_PORT != 0;
    if is_ip || is_port {
        let Some(pattern) =
            rule_pool_slice(pool, rule.target_path_offset, rule.target_path_len)
        else {
            return false;
        };
        let value = if is_ip { ip_address } else { port };
        if value.is_empty() {
            return false;
        }
        let matched = wildcard_match(pattern, value, case_sensitive);
        if matched == negate {
            return false;
        }
    }
    true
}

/// Streaming SHA-256 used by all three ends (tool / R3 / R0).
///
/// Thin wrapper over the shared `sha2` crate so the protocol crate, R3 and R0
/// all use the same audited implementation.
pub struct Sha256 {
    inner: sha2::Sha256,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            inner: <sha2::Sha256 as sha2::Digest>::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.inner, data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let digest = sha2::Digest::finalize(self.inner);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Canonical binding digest. `entries` MUST be sorted ascending by `slot_id`;
/// callers de-duplicate/validate before calling.
pub fn binding_digest(
    module_id: u32,
    schema_version: u32,
    fingerprint: &ModuleFingerprint,
    entries_sorted: &[BindOffsetEntry],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"OSVBIND1");
    hasher.update(&module_id.to_le_bytes());
    hasher.update(&schema_version.to_le_bytes());
    let mut fp = [0u8; ModuleFingerprint::SIZE];
    fingerprint.encode_to(&mut fp);
    hasher.update(&fp);
    hasher.update(&(entries_sorted.len() as u32).to_le_bytes());
    for entry in entries_sorted {
        hasher.update(&entry.slot_id.to_le_bytes());
        hasher.update(&entry.kind.to_le_bytes());
        hasher.update(&entry.value.to_le_bytes());
        hasher.update(&entry.width.to_le_bytes());
        hasher.update(&entry.struct_size.to_le_bytes());
    }
    hasher.finalize()
}

impl RequestHeader {
    pub const fn new(opcode: u32, request_id: u64, payload_len: u32) -> Self {
        Self {
            magic: PROTO_MAGIC,
            proto_version: PROTOCOL_VERSION,
            opcode,
            flags: 0,
            request_id,
            payload_len,
            auth_len: 0,
            reserved: 0,
        }
    }

    pub const fn is_valid_envelope(&self, total_len: usize) -> bool {
        self.magic == PROTO_MAGIC
            && self.proto_version == PROTOCOL_VERSION
            && self.flags == 0
            && self.auth_len == 0
            && self.reserved == 0
            && self.payload_len <= MAX_PAYLOAD_SIZE
            && total_len == HEADER_SIZE + self.payload_len as usize
    }
}

impl ResponseHeader {
    pub const fn new(opcode: u32, request_id: u64, status: i32, payload_len: u32) -> Self {
        Self {
            magic: PROTO_MAGIC,
            proto_version: PROTOCOL_VERSION,
            opcode,
            flags: 0,
            request_id,
            status,
            payload_len,
            reserved: 0,
        }
    }
}

pub fn trim_utf16_units(units: &[u16]) -> &[u16] {
    let mut len = units.len();
    while len > 0 && units[len - 1] == 0 {
        len -= 1;
    }
    &units[..len]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_max_connections_supports_multi_instance_clients() {
        assert_eq!(DEFAULT_MAX_CONNECTIONS, 16);
        assert_eq!(MAX_CLIENT_CONNECTIONS, 16);
        assert!(DEFAULT_MAX_CONNECTIONS > 1);
    }

    #[test]
    fn header_layout_is_stable() {
        assert_eq!(RequestHeader::SIZE, HEADER_SIZE);
        assert_eq!(ResponseHeader::SIZE, HEADER_SIZE);
        assert_eq!(RequestHeader::SIZE, 40);
        assert_eq!(ResponseHeader::SIZE, 40);
    }

    #[test]
    fn payload_layout_is_stable() {
        assert_eq!(HelloRequest::SIZE, 16);
        assert_eq!(HelloResponse::SIZE, 32);
        assert_eq!(DriverVersionResponse::SIZE, 8);
        assert_eq!(StatusResponse::SIZE, 24);
        assert_eq!(EnableFileMonitoringResponse::SIZE, 8);
        assert_eq!(MemoryRequest::SIZE, 24);
        assert_eq!(MemoryReadResponse::SIZE, 16);
        assert_eq!(MemoryWriteResponse::SIZE, 8);
        assert_eq!(TranslateRequest::SIZE, 16);
        assert_eq!(TranslateResponse::SIZE, 64);
        assert_eq!(TranslateLevel::SIZE, 24);
        assert_eq!(ProcessSummaryRequest::SIZE, 8);
        assert_eq!(ProcessSummaryResponse::SIZE, 648);
        assert_eq!(ProcessTokenHeader::SIZE, 56);
        assert_eq!(ProcessClaimEntry::SIZE, 24);
        assert_eq!(ProcessSidEntry::SIZE, 76);
        assert_eq!(ProcessPrivilegeEntry::SIZE, 16);
        assert_eq!(ProcessModulesRequest::SIZE, 16);
        assert_eq!(ProcessModulesHeader::SIZE, 16);
        assert_eq!(ProcessModuleEntry::SIZE, 688);
        assert_eq!(ProcessMemoryMapRequest::SIZE, 24);
        assert_eq!(ProcessMemoryMapHeader::SIZE, 24);
        assert_eq!(ProcessMemoryMapEntry::SIZE, 40);
        assert_eq!(ProcessVadRequest::SIZE, 16);
        assert_eq!(ProcessVadHeader::SIZE, 16);
        assert_eq!(ProcessVadEntry::SIZE, 32);
        assert_eq!(ProcessProtectionResponse::SIZE, 24);
        assert_eq!(SetProcessProtectionRequest::SIZE, 16);
        assert_eq!(SetProcessProtectionResponse::SIZE, 16);
        assert_eq!(KernelControlRequest::SIZE, 32);
        assert_eq!(KernelControlResponse::SIZE, 16);
        assert_eq!(MinifilterControlRequest::SIZE, 152);
        assert_eq!(MinifilterControlResponse::SIZE, 16);
        assert_eq!(ThreadDetailsRequest::SIZE, 16);
        assert_eq!(ThreadDetailsResponse::SIZE, 448);
        assert_eq!(ThreadUnwindResponse::SIZE, 392);
        assert_eq!(QueryTableRequest::SIZE, 16);
        assert_eq!(TablePageHeader::SIZE, 24);
        assert_eq!(DriverInfoRequest::SIZE, 200);
        assert_eq!(NdisBlockRequest::SIZE, 16);
    }

    #[test]
    fn header_roundtrip_and_validation() {
        let header = RequestHeader::new(opcode::HELLO, 0x1122_3344_5566_7788, 16);
        let mut bytes = [0u8; RequestHeader::SIZE];
        assert!(header.encode(&mut bytes));
        assert_eq!(&bytes[0..4], &PROTO_MAGIC.to_le_bytes());
        assert_eq!(RequestHeader::decode(&bytes), Some(header));
        assert!(header.is_valid_envelope(HEADER_SIZE + 16));
        assert!(!header.is_valid_envelope(HEADER_SIZE + 15));

        let mut response = ResponseHeader::new(opcode::HELLO, 7, ntstatus::SUCCESS, 32);
        response.flags = 1;
        let mut response_bytes = [0u8; ResponseHeader::SIZE];
        assert!(response.encode(&mut response_bytes));
        assert_eq!(ResponseHeader::decode(&response_bytes), Some(response));
    }

    #[test]
    fn short_buffers_are_rejected() {
        assert!(RequestHeader::decode(&[0u8; 4]).is_none());
        let mut buf = [0u8; 4];
        assert!(!HelloRequest::default().encode(&mut buf));
    }

    #[test]
    fn hello_roundtrip() {
        let hello = HelloRequest {
            app_version: 0x0001_0300,
            protocol_version: PROTOCOL_VERSION,
            client_pid: 4242,
            reserved: 0,
        };
        let mut bytes = [0u8; HelloRequest::SIZE];
        assert!(hello.encode(&mut bytes));
        assert_eq!(HelloRequest::decode(&bytes), Some(hello));
    }

    #[test]
    fn summary_and_module_roundtrip() {
        let mut summary = ProcessSummaryResponse {
            path: [0u16; MAX_PROCESS_PATH_UNITS],
            ..Default::default()
        };
        summary.pid = 123;
        summary.create_time = 0x1122;
        summary.path[0] = b'C' as u16;
        summary.path[1] = b':' as u16;
        let mut bytes = [0u8; ProcessSummaryResponse::SIZE];
        assert!(summary.encode(&mut bytes));
        assert_eq!(ProcessSummaryResponse::decode(&bytes), Some(summary));

        let mut module = ProcessModuleEntry {
            name: [0u16; MAX_MODULE_NAME_UNITS],
            path: [0u16; MAX_MODULE_PATH_UNITS],
            ..Default::default()
        };
        module.base = 0xffff_f800_0000_0000;
        module.name[0] = b'n' as u16;
        let mut bytes = [0u8; ProcessModuleEntry::SIZE];
        assert!(module.encode(&mut bytes));
        assert_eq!(ProcessModuleEntry::decode(&bytes), Some(module));
    }

    #[test]
    fn thread_details_extended_fields_roundtrip() {
        let response = ThreadDetailsResponse {
            tid: 4242,
            pid: 1337,
            flags: 0x0000_1200,
            irp_list_count: 7,
            detail_flags: thread_flags::IRP_LIST
                | thread_flags::TOP_LEVEL_IRP
                | thread_flags::IMPERSONATION_DATA
                | thread_flags::IRP_LIST_TRUNCATED,
            top_level_irp: 0xFFFF_8000_1234_5678,
            impersonation_data: 0xFFFF_8000_8765_4321,
            stack_base: 0xFFFF_9000_0001_0000,
            stack_limit: 0xFFFF_9000_0000_F000,
            kernel_stack: 0xFFFF_9000_0001_0000,
            trap_frame: 0xFFFF_9000_0000_E000,
            win32_thread: 0xFFFF_9000_0000_D000,
            user_fs_base: 0x0000_007F_0000_0000,
            user_gs_base: 0x0000_002B_0000_0000,
            device_to_verify: 0xFFFF_9000_0000_C000,
            wait_time: 1234,
            previous_mode: 1,
            base_priority: 8,
            wait_irql: 2,
            wait_mode: 0,
            apc_state_index: 1,
            wait_block_count: 1,
            ideal_processor: 3,
            queue_priority: 8,
            system_call_number: 0x55,
            ready_time: 42,
            same_thread_passive_flags: 0x11,
            same_thread_apc_flags: 0x22,
            thread_name_len: 6,
            thread_name: [b'W' as u16, b'o' as u16, b'r' as u16, b'k' as u16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..Default::default()
        };
        let mut response = response;
        response.irp_list_entries = 2;
        response.irp_list[0] = 0xFFFF_8000_1111_1111;
        response.irp_list[1] = 0xFFFF_8000_2222_2222;
        let mut bytes = [0u8; ThreadDetailsResponse::SIZE];
        assert!(response.encode(&mut bytes));
        assert_eq!(ThreadDetailsResponse::decode(&bytes), Some(response));
        assert_eq!(bytes[92..96], 7u32.to_le_bytes());
        assert_eq!(
            bytes[108..112],
            (thread_flags::IRP_LIST
                | thread_flags::TOP_LEVEL_IRP
                | thread_flags::IMPERSONATION_DATA
                | thread_flags::IRP_LIST_TRUNCATED)
                .to_le_bytes()
        );
    }

    #[test]
    fn translate_states_cover_software_ptes() {
        use translate_state::*;
        assert_eq!(classify_translate_state(0, false, true), DEMAND_ZERO);
        assert_eq!(classify_translate_state(0, false, false), UNMAPPED);
        assert_eq!(classify_translate_state(0x8000_0000_0000_0000 | 0x12, false, true), PAGE_FILE);
        assert_eq!(classify_translate_state(1 << 11, false, true), TRANSITION);
        assert_eq!(classify_translate_state(1 << 10, false, true), PROTOTYPE);
        assert_eq!(classify_translate_state(1, true, true), MAPPED);
        assert_eq!(classify_translate_state(1, true, false), TABLE);
    }

    #[test]
    fn process_memory_map_roundtrip() {
        let entry = ProcessMemoryMapEntry {
            base_address: 0x1000,
            allocation_base: 0x10000,
            region_size: 0x2000,
            allocation_protect: 4,
            state: 0x1000,
            protect: 4,
            kind: 0x20000,
        };
        let mut bytes = [0u8; ProcessMemoryMapEntry::SIZE];
        assert!(entry.encode(&mut bytes));
        assert_eq!(ProcessMemoryMapEntry::decode(&bytes), Some(entry));
        let request = ProcessMemoryMapRequest {
            pid: 42,
            flags: 0,
            limit: MAX_PROCESS_MEMORY_MAP_PAGE,
            reserved: 0,
            start_address: 0x1000,
        };
        let mut bytes = [0u8; ProcessMemoryMapRequest::SIZE];
        assert!(request.encode(&mut bytes));
        assert_eq!(ProcessMemoryMapRequest::decode(&bytes), Some(request));

        let vad = ProcessVadEntry {
            start_address: 0x10000,
            size: 0x2000,
            protection: 0x04,
            kind: vad_kind::PRIVATE,
            flags: vad_flags::PRIVATE_MEMORY,
            reserved: 0,
        };
        let mut bytes = [0u8; ProcessVadEntry::SIZE];
        assert!(vad.encode(&mut bytes));
        assert_eq!(ProcessVadEntry::decode(&bytes), Some(vad));

        let handles_request = ProcessHandlesRequest {
            pid: 42,
            flags: 0,
            cursor: 8,
            limit: MAX_PROCESS_HANDLES_PAGE,
        };
        let mut bytes = [0u8; ProcessHandlesRequest::SIZE];
        assert!(handles_request.encode(&mut bytes));
        assert_eq!(ProcessHandlesRequest::decode(&bytes), Some(handles_request));

        let handle_entry = ProcessHandlesEntry {
            handle: 0x4C,
            object: 0xFFFF_8000_1234_5678,
            access: 0x001F_0003,
            attributes: 0x42,
            type_index: 18,
            reserved: 0,
            reserved2: 0,
        };
        let mut bytes = [0u8; ProcessHandlesEntry::SIZE];
        assert!(handle_entry.encode(&mut bytes));
        assert_eq!(ProcessHandlesEntry::decode(&bytes), Some(handle_entry));
        assert_eq!(ProcessHandlesRequest::SIZE, 16);
        assert_eq!(ProcessHandlesHeader::SIZE, 16);
        assert_eq!(ProcessHandlesEntry::SIZE, 32);
        assert_eq!(SystemHandlesRequest::SIZE, 16);
        assert_eq!(SystemHandlesHeader::SIZE, 16);
        assert_eq!(SystemHandlesEntry::SIZE, 32);
    }

    #[test]
    fn offset_protocol_layouts_are_zero_padding() {
        use core::mem::offset_of;
        assert_eq!(OffsetManifestHeader::SIZE, OFFSET_MANIFEST_HEADER_SIZE);
        assert_eq!(OffsetSlotDescriptor::SIZE, OFFSET_SLOT_DESCRIPTOR_SIZE);
        assert_eq!(offset_of!(OffsetSlotDescriptor, slot_id), 0);
        assert_eq!(offset_of!(OffsetSlotDescriptor, type_name), 24);
        assert_eq!(offset_of!(OffsetSlotDescriptor, symbol_name), 88);
        assert_eq!(ModuleFingerprint::SIZE, 100);
        assert_eq!(offset_of!(ModuleFingerprint, pdb_guid), 12);
        assert_eq!(offset_of!(ModuleFingerprint, pdb_age), 28);
        assert_eq!(offset_of!(ModuleFingerprint, pdb_name_len), 32);
        assert_eq!(offset_of!(ModuleFingerprint, pdb_name), 36);
        assert_eq!(OffsetModuleContext::SIZE, 156);
        assert_eq!(offset_of!(OffsetModuleContext, binding_digest), 24);
        assert_eq!(offset_of!(OffsetModuleContext, fingerprint), 56);
        assert_eq!(BindModuleOffsetsRequest::SIZE, 116);
        assert_eq!(offset_of!(BindModuleOffsetsRequest, fingerprint), 16);
        assert_eq!(BindOffsetEntry::SIZE, 24);
        assert_eq!(BindModuleOffsetsResponse::SIZE, 52);
        assert_eq!(QueryOffsetManifestRequest::SIZE, 8);
        assert_eq!(QueryOffsetContextRequest::SIZE, 12);
        assert_eq!(OffsetContextHeader::SIZE, 16);
        assert_eq!(ClearModuleOffsetsRequest::SIZE, 12);
        assert!(
            OFFSET_MANIFEST_HEADER_SIZE
                + OFFSET_SLOT_DESCRIPTOR_SIZE * MAX_OFFSET_SLOTS as usize
                <= MAX_PAYLOAD_SIZE as usize
        );
    }

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde,
                0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8,
                0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
                0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
            ]
        );
    }

    #[test]
    fn module_fingerprint_decode_rejects_short_slices_without_panicking() {
        let fingerprint = ModuleFingerprint {
            size_of_image: 0x1000,
            time_date_stamp: 0x1122_3344,
            check_sum: 0x5566_7788,
            pdb_guid: [7u8; 16],
            pdb_age: 3,
            pdb_name_len: 5,
            reserved: 0,
            pdb_name: {
                let mut name = [0u8; 64];
                name[..5].copy_from_slice(b"a.pdb");
                name
            },
        };
        let mut encoded = [0u8; ModuleFingerprint::SIZE];
        assert!(fingerprint.encode_to(&mut encoded));
        assert_eq!(ModuleFingerprint::decode_checked(&encoded), Some(fingerprint));
        for len in 0..ModuleFingerprint::SIZE {
            assert_eq!(ModuleFingerprint::decode_checked(&encoded[..len]), None);
            assert_eq!(
                <ModuleFingerprint as ProtoField>::decode_le(&encoded[..len]),
                ModuleFingerprint::default()
            );
        }
        assert_eq!(
            <ModuleFingerprint as ProtoField>::decode_le(&encoded),
            fingerprint
        );
        let mut short_dst = [0u8; 99];
        fingerprint.encode_le(&mut short_dst);
        assert_eq!(short_dst, [0u8; 99]);
    }

    #[test]
    fn sha256_streaming_matches_one_shot() {
        let data = b"OpenSysView protocol digest streaming test payload";
        let mut hasher = Sha256::new();
        hasher.update(&data[..7]);
        hasher.update(&data[7..31]);
        hasher.update(&data[31..]);
        assert_eq!(hasher.finalize(), sha256(data));
        assert_eq!(Sha256::default().finalize(), sha256(b""));
    }

    #[test]
    fn binding_digest_is_deterministic_and_canonical() {
        let fingerprint = ModuleFingerprint {
            size_of_image: 0x1000,
            time_date_stamp: 0x1122_3344,
            check_sum: 0x5566_7788,
            pdb_guid: [7u8; 16],
            pdb_age: 1,
            pdb_name_len: 5,
            reserved: 0,
            pdb_name: {
                let mut name = [0u8; 64];
                name[..5].copy_from_slice(b"a.pdb");
                name
            },
        };
        let entries = [
            BindOffsetEntry {
                slot_id: 1,
                kind: 1,
                value: 0x8f0,
                width: 0,
                struct_size: 0,
                reserved: 0,
            },
            BindOffsetEntry {
                slot_id: 2,
                kind: 2,
                value: 0x3d0,
                width: 1,
                struct_size: 0x8f0,
                reserved: 0,
            },
        ];
        let digest = binding_digest(1, 1, &fingerprint, &entries);
        assert_eq!(digest, binding_digest(1, 1, &fingerprint, &entries));
        let mut changed = entries;
        changed[1].value += 1;
        assert_ne!(digest, binding_digest(1, 1, &fingerprint, &changed));
    }

    #[test]
    fn translate_response_carries_cr3_source_and_directory_table_bases() {
        use core::mem::offset_of;
        assert_eq!(offset_of!(TranslateResponse, cr3), 32);
        assert_eq!(offset_of!(TranslateResponse, directory_table_base), 40);
        assert_eq!(offset_of!(TranslateResponse, user_directory_table_base), 48);
        assert_eq!(offset_of!(TranslateResponse, cr3_kind), 56);
        assert_eq!(offset_of!(TranslateResponse, cr3_flags), 60);
        let response = TranslateResponse {
            virtual_address: 0x1_0000_1234,
            physical_address: 0x2_5000_1234,
            page_size: 0x1000,
            level_count: 4,
            flags: 0x67,
            state: translate_state::MAPPED,
            cr3: 0x2_8000_0000,
            directory_table_base: 0x2_0000_0000,
            user_directory_table_base: 0x2_8000_0000,
            cr3_kind: translate_cr3::USER_DIRECTORY_TABLE_BASE,
            cr3_flags: translate_cr3_flags::KVA_SHADOW,
        };
        let mut bytes = [0u8; TranslateResponse::SIZE];
        assert!(response.encode(&mut bytes));
        let decoded = TranslateResponse::decode(&bytes).expect("decode translate response");
        assert_eq!(decoded.cr3, response.cr3);
        assert_eq!(decoded.directory_table_base, response.directory_table_base);
        assert_eq!(
            decoded.user_directory_table_base,
            response.user_directory_table_base
        );
        assert_eq!(decoded.cr3_kind, response.cr3_kind);
        assert_eq!(decoded.cr3_flags, response.cr3_flags);
        assert_eq!(decoded.physical_address, response.physical_address);
        assert_eq!(decoded.state, response.state);
    }

    #[test]
    fn token_header_and_claim_entry_roundtrip() {
        use core::mem::offset_of;
        assert_eq!(offset_of!(ProcessTokenHeader, reserved), 52);
        assert_eq!(offset_of!(ProcessClaimEntry, values_bytes_len), 20);
        let header = ProcessTokenHeader {
            session_id: 7,
            user_sid_len: 12,
            integrity_sid_len: 12,
            group_count: 5,
            privilege_count: 9,
            app_container_sid_len: 16,
            capability_count: 3,
            claim_count: 2,
            linked_user_sid_len: 12,
            linked_integrity_sid_len: 12,
            elevation_type: 3,
            linked_elevation_type: 2,
            flags: token_flags::LINKED_TOKEN | token_flags::ELEVATED,
            reserved: 0,
        };
        let mut bytes = [0u8; ProcessTokenHeader::SIZE];
        assert!(header.encode(&mut bytes));
        let decoded = ProcessTokenHeader::decode(&bytes).expect("decode token header");
        assert_eq!(decoded.app_container_sid_len, 16);
        assert_eq!(decoded.capability_count, 3);
        assert_eq!(decoded.claim_count, 2);
        assert_eq!(decoded.linked_elevation_type, 2);
        assert_eq!(decoded.flags, header.flags);

        let claim = ProcessClaimEntry {
            scope: token_claim_scope::USER,
            value_type: token_claim_type::STRING,
            flags: 0x12,
            value_count: 2,
            name_len: 4,
            values_bytes_len: 30,
        };
        let mut claim_bytes = [0u8; ProcessClaimEntry::SIZE];
        assert!(claim.encode(&mut claim_bytes));
        let decoded_claim =
            ProcessClaimEntry::decode(&claim_bytes).expect("decode claim entry");
        assert_eq!(decoded_claim.scope, token_claim_scope::USER);

        let request = ProcessTokenRequest {
            pid: 4242,
            flags: token_request_flags::SUMMARY_ONLY,
        };
        let mut request_bytes = [0u8; ProcessTokenRequest::SIZE];
        assert!(request.encode(&mut request_bytes));
        let decoded_request =
            ProcessTokenRequest::decode(&request_bytes).expect("decode token request");
        assert_eq!(decoded_request.pid, 4242);
        assert_eq!(
            decoded_request.flags & token_request_flags::SUMMARY_ONLY,
            token_request_flags::SUMMARY_ONLY
        );
        assert_eq!(decoded_claim.value_type, token_claim_type::STRING);
        assert_eq!(decoded_claim.flags, 0x12);
        assert_eq!(decoded_claim.value_count, 2);
        assert_eq!(decoded_claim.name_len, 4);
        assert_eq!(decoded_claim.values_bytes_len, 30);
    }

    #[test]
    fn envelope_rejects_malformed_headers_and_bounds_payload() {
        let base = RequestHeader::new(opcode::GET_STATUS, 42, 0);
        assert!(base.is_valid_envelope(HEADER_SIZE));
        assert!(!base.is_valid_envelope(HEADER_SIZE - 1));
        assert!(!base.is_valid_envelope(HEADER_SIZE + 1));

        let invalid_headers = [
            RequestHeader {
                magic: PROTO_MAGIC ^ 1,
                ..base
            },
            RequestHeader {
                proto_version: PROTOCOL_VERSION + 1,
                ..base
            },
            RequestHeader {
                flags: 1,
                ..base
            },
            RequestHeader {
                auth_len: 1,
                ..base
            },
            RequestHeader {
                reserved: 1,
                ..base
            },
            RequestHeader {
                payload_len: MAX_PAYLOAD_SIZE + 1,
                ..base
            },
            RequestHeader {
                payload_len: u32::MAX,
                ..base
            },
        ];
        for header in invalid_headers {
            let matching_len = HEADER_SIZE + header.payload_len as usize;
            assert!(
                !header.is_valid_envelope(matching_len),
                "malformed header accepted: {header:?}"
            );
        }

        let max = RequestHeader::new(opcode::WRITE_VIRTUAL_MEMORY, 1, MAX_PAYLOAD_SIZE);
        assert!(max.is_valid_envelope(MAX_MESSAGE_SIZE as usize));
        assert!(!max.is_valid_envelope(MAX_MESSAGE_SIZE as usize - 1));
    }

    #[test]
    fn unloaded_driver_requests_roundtrip() {
        let request = UnloadedDriversRequest {
            source: unloaded_source::PI_DDB_CACHE_TABLE,
            flags: 0,
            cursor: 64,
            limit: 32,
        };
        let mut bytes = [0u8; UnloadedDriversRequest::SIZE];
        assert!(request.encode(&mut bytes));
        assert_eq!(UnloadedDriversRequest::decode(&bytes), Some(request));
        assert!(UnloadedDriversRequest::decode(&bytes[..UnloadedDriversRequest::SIZE - 1]).is_none());

        let clear = UnloadedDriversClearRequest {
            source: unloaded_source::MM_UNLOADED_DRIVERS,
            flags: 0,
        };
        let mut clear_bytes = [0u8; UnloadedDriversClearRequest::SIZE];
        assert!(clear.encode(&mut clear_bytes));
        assert_eq!(UnloadedDriversClearRequest::decode(&clear_bytes), Some(clear));
    }

    #[test]
    fn offset_module_ids_cover_network_modules() {
        assert_eq!(offset_module::NTOSKRNL, 1);
        assert_eq!(offset_module::FLTMGR, 5);
        assert_eq!(offset_module::NETIO, 6);
        assert_eq!(offset_module::FWPKCLNT, 7);
        assert_eq!(offset_module::CI, 8);
        assert_eq!(offset_module::MAX, offset_module::CI);
        let full_mask = ((1u32 << (offset_module::MAX + 1)) - 1) & !1;
        assert_eq!(full_mask, 0x1FE);
    }

    #[test]
    fn memory_chunk_constants_fit_payload_and_message_limits() {
        assert_eq!(
            MAX_MEMORY_CHUNK + MemoryReadResponse::SIZE as u32,
            MAX_PAYLOAD_SIZE
        );
        assert_eq!(
            MAX_MEMORY_WRITE_CHUNK + MemoryRequest::SIZE as u32,
            MAX_PAYLOAD_SIZE
        );
        assert!(
            HEADER_SIZE + MAX_PAYLOAD_SIZE as usize == MAX_MESSAGE_SIZE as usize,
            "header plus max payload must equal the message limit"
        );
    }

    #[test]
    fn rule_protocol_layout_and_wildcard_matching() {
        assert_eq!(RuleSetRequest::SIZE, 24);
        assert_eq!(RuleEntry::SIZE, 72);
        assert_eq!(RuleSetResponse::SIZE, 32);
        assert_eq!(RuleStatusResponse::SIZE, 64);
        assert_eq!(MonitorResponse::SIZE, 32);
        assert_eq!(EventPullRequest::SIZE, 16);
        assert_eq!(EventPullResponse::SIZE, 40);
        assert_eq!(EventRecordHeader::SIZE, 56);
        assert_eq!(ForceDeleteFileRequest::SIZE, 528);

        let utf16 = |value: &str| value.encode_utf16().collect::<alloc::vec::Vec<u16>>();
        assert!(wildcard_match(&utf16("C:\\Windows\\*.exe"), &utf16("c:/windows/system32/notepad.EXE"), false));
        assert!(!wildcard_match(&utf16("C:\\Windows\\*.exe"), &utf16("c:/windows/system32/notepad.EXE"), true));
        assert!(wildcard_match(&utf16("?????.dll"), &utf16("win32.dll"), false));
        assert!(!wildcard_match(&utf16("a*b"), &utf16("ac"), false));
        assert!(wildcard_match(&utf16("*"), &[], false));
        assert!(wildcard_match(&[], &[], false));
        assert!(!wildcard_match(&[], &utf16("x"), false));

        let pool = utf16("C:\\Temp\\*");
        let rule = RuleEntry {
            rule_id: 7,
            subject_start_key: 0x1234,
            priority: 10,
            domain: rule_domain::FILE_CREATE,
            action: rule_action::BLOCK,
            flags: rule_flags::ENABLED,
            subject_pid: 42,
            target_pid: 0,
            access_mask: 0x1,
            strip_mask: 0,
            subject_path_offset: 0,
            subject_path_len: pool.len() as u32,
            target_path_offset: 0,
            target_path_len: 0,
            reserved: 0,
        };
        assert!(rule_entry_matches(
            &rule,
            &pool,
            42,
            0x1234,
            &utf16("c:\\temp\\evil.txt"),
            0,
            &[],
            0x1
        ));
        assert!(!rule_entry_matches(
            &rule,
            &pool,
            42,
            0x9999,
            &utf16("c:\\temp\\evil.txt"),
            0,
            &[],
            0x1
        ));
        assert!(!rule_entry_matches(
            &rule,
            &pool,
            42,
            0x1234,
            &utf16("c:\\temp\\evil.txt"),
            0,
            &[],
            0x2
        ));
        let mut bad = rule;
        bad.subject_path_offset = 999;
        assert!(!rule_entry_matches(
            &bad,
            &pool,
            42,
            0x1234,
            &utf16("c:\\temp\\evil.txt"),
            0,
            &[],
            0x1
        ));
        assert!(rule_domain_monitor_flag(rule_domain::FILE_SET_INFO) == monitor_flags::FILE);
        assert!(rule_domain_monitor_flag(rule_domain::FILE_READ) == monitor_flags::FILE);
        let negate_pool: alloc::vec::Vec<u16> = utf16("evil");
        let negate = RuleEntry {
            flags: rule_flags::ENABLED | rule_flags::NEGATE,
            domain: rule_domain::FILE_READ,
            access_mask: 0,
            subject_path_offset: 0,
            subject_path_len: 0,
            target_path_offset: 0,
            target_path_len: negate_pool.len() as u32,
            ..rule
        };
        let target = utf16("good");
        let target_match = utf16("evil");
        assert!(rule_entry_matches(
            &negate,
            &negate_pool,
            42,
            0x1234,
            &[],
            0,
            &target,
            0
        ));
        assert!(!rule_entry_matches(
            &negate,
            &negate_pool,
            42,
            0x1234,
            &[],
            0,
            &target_match,
            0
        ));
        assert!(!rule_entry_matches(
            &negate,
            &negate_pool,
            42,
            0x1234,
            &[],
            0,
            &[],
            0
        ));
    }

    #[test]
    fn network_rule_matching_and_monitor_flags() {
        let utf16 = |value: &str| value.encode_utf16().collect::<alloc::vec::Vec<u16>>();
        let subject = utf16("*powershell.exe");
        let port = utf16("18082");
        let address = utf16("127.0.0.1");
        let mut pool: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
        let subject_offset = pool.len() as u32;
        pool.extend_from_slice(&subject);
        let port_offset = pool.len() as u32;
        pool.extend_from_slice(&port);
        let address_offset = pool.len() as u32;
        pool.extend_from_slice(&address);
        let port_rule = RuleEntry {
            rule_id: 11,
            subject_start_key: 0,
            priority: 0,
            domain: rule_domain::NETWORK,
            action: rule_action::BLOCK,
            flags: rule_flags::ENABLED | rule_flags::NETWORK_PORT,
            subject_pid: 0,
            target_pid: 0,
            access_mask: network_op::SEND,
            strip_mask: 0,
            subject_path_offset: subject_offset,
            subject_path_len: subject.len() as u32,
            target_path_offset: port_offset,
            target_path_len: port.len() as u32,
            reserved: 0,
        };
        let path = utf16(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        assert!(rule_entry_matches_network(
            &port_rule,
            &pool,
            42,
            0,
            &path,
            &address,
            &port,
            network_op::SEND
        ));
        assert!(!rule_entry_matches_network(
            &port_rule,
            &pool,
            42,
            0,
            &path,
            &address,
            &port,
            network_op::RECV
        ));
        assert!(!rule_entry_matches_network(
            &port_rule,
            &pool,
            42,
            0,
            &path,
            &address,
            &utf16("18083"),
            network_op::SEND
        ));
        assert!(!rule_entry_matches_network(
            &port_rule,
            &pool,
            42,
            0,
            &utf16(r"C:\Windows\notepad.exe"),
            &address,
            &port,
            network_op::SEND
        ));
        let mut disabled = port_rule;
        disabled.flags = rule_flags::NETWORK_PORT;
        assert!(!rule_entry_matches_network(
            &disabled,
            &pool,
            42,
            0,
            &path,
            &address,
            &port,
            network_op::SEND
        ));
        let mut wildcard_direction = port_rule;
        wildcard_direction.access_mask = 0;
        assert!(rule_entry_matches_network(
            &wildcard_direction,
            &pool,
            42,
            0,
            &path,
            &address,
            &port,
            network_op::RECV
        ));
        let ip_rule = RuleEntry {
            flags: rule_flags::ENABLED | rule_flags::NETWORK_IP,
            subject_path_offset: 0,
            subject_path_len: 0,
            target_path_offset: address_offset,
            target_path_len: address.len() as u32,
            access_mask: network_op::RECV,
            ..port_rule
        };
        assert!(rule_entry_matches_network(
            &ip_rule,
            &pool,
            0,
            0,
            &[],
            &address,
            &port,
            network_op::RECV
        ));
        assert!(!rule_entry_matches_network(
            &ip_rule,
            &pool,
            0,
            0,
            &[],
            &utf16("127.0.0.2"),
            &port,
            network_op::RECV
        ));
        let mut negated = ip_rule;
        negated.flags |= rule_flags::NEGATE;
        assert!(!rule_entry_matches_network(
            &negated,
            &pool,
            0,
            0,
            &[],
            &address,
            &port,
            network_op::RECV
        ));
        assert!(rule_entry_matches_network(
            &negated,
            &pool,
            0,
            0,
            &[],
            &utf16("10.0.0.1"),
            &port,
            network_op::RECV
        ));
        let mut bad = ip_rule;
        bad.target_path_offset = 9000;
        assert!(!rule_entry_matches_network(
            &bad,
            &pool,
            0,
            0,
            &[],
            &address,
            &port,
            network_op::RECV
        ));
        assert_eq!(
            rule_domain_monitor_flag(rule_domain::NETWORK),
            monitor_flags::NETWORK
        );
        assert_ne!(monitor_flags::ALL & monitor_flags::NETWORK, 0);
    }

    #[test]
    fn join_registry_key_path_combines_relative_create_names() {
        let utf16 = |value: &str| value.encode_utf16().collect::<alloc::vec::Vec<u16>>();
        let mut out = [0u16; 128];
        let root = utf16(r"\REGISTRY\USER\S-1-5-21\Software");
        let complete = utf16("OSV_BlockCreate");
        let units = join_registry_key_path(&root, &complete, &mut out).expect("combined path");
        assert_eq!(
            &out[..units],
            utf16(r"\REGISTRY\USER\S-1-5-21\Software\OSV_BlockCreate").as_slice()
        );

        let root = utf16(r"\REGISTRY\USER\S-1-5-21\Software\");
        let complete = utf16(r"\OSV_BlockCreate");
        let units = join_registry_key_path(&root, &complete, &mut out).expect("normalized join");
        assert_eq!(
            &out[..units],
            utf16(r"\REGISTRY\USER\S-1-5-21\Software\OSV_BlockCreate").as_slice()
        );

        let mut small = [0u16; 8];
        assert!(join_registry_key_path(&root, &complete, &mut small).is_none());
    }

    fn shared_manifest_fixture() -> (OffsetManifestHeader, alloc::vec::Vec<OffsetSlotDescriptor>) {
        let name = |value: &str| {
            let mut bytes = [0u8; 64];
            bytes[..value.len()].copy_from_slice(value.as_bytes());
            bytes
        };
        let descriptor = |slot_id,
                          kind,
                          width,
                          parent,
                          flags,
                          type_name: &str,
                          symbol_name: &str| OffsetSlotDescriptor {
            slot_id,
            module_id: offset_module::NTOSKRNL,
            kind,
            expected_width: width,
            parent_slot_id: parent,
            flags,
            type_name: name(type_name),
            symbol_name: name(symbol_name),
        };
        let descriptors = alloc::vec![
            descriptor(
                1,
                offset_slot_kind::STRUCT_SIZE,
                0,
                0,
                0,
                "_ETHREAD",
                ""
            ),
            descriptor(
                2,
                offset_slot_kind::FIELD_OFFSET,
                8,
                1,
                offset_slot_flags::OPTIONAL,
                "_ETHREAD",
                "StartAddress"
            ),
            descriptor(
                3,
                offset_slot_kind::DATA_RVA,
                8,
                0,
                0,
                "",
                "KeServiceDescriptorTable"
            ),
        ];
        let header = OffsetManifestHeader {
            manifest_format_version: OFFSET_MANIFEST_FORMAT_VERSION,
            manifest_version: 1,
            schema_version: OFFSET_SCHEMA_VERSION,
            descriptor_count: descriptors.len() as u32,
            descriptor_size: OFFSET_SLOT_DESCRIPTOR_SIZE as u32,
            reserved: 0,
        };
        (header, descriptors)
    }

    #[test]
    fn shared_offset_manifest_validation_accepts_valid_and_rejects_malformed_descriptors() {
        let (header, descriptors) = shared_manifest_fixture();
        assert_eq!(validate_offset_manifest(&header, &descriptors), Ok(()));

        let mut duplicate = descriptors.clone();
        duplicate[1].slot_id = 1;
        assert!(validate_offset_manifest(&header, &duplicate).is_err());

        let mut missing_parent = descriptors.clone();
        missing_parent[1].parent_slot_id = 99;
        assert!(validate_offset_manifest(&header, &missing_parent).is_err());

        let mut bad_width = descriptors.clone();
        bad_width[1].expected_width = 0;
        assert!(validate_offset_manifest(&header, &bad_width).is_err());

        let mut unknown_kind = descriptors.clone();
        unknown_kind[0].kind = 99;
        assert!(validate_offset_manifest(&header, &unknown_kind).is_err());

        let mut bad_flags = descriptors.clone();
        bad_flags[0].flags = 1 << 31;
        assert!(validate_offset_manifest(&header, &bad_flags).is_err());

        let mut bad_header = header;
        bad_header.descriptor_count += 1;
        assert!(validate_offset_manifest(&bad_header, &descriptors).is_err());
    }

    #[test]
    fn truncated_and_unaligned_headers_are_decoded_safely() {
        let header = RequestHeader::new(opcode::HELLO, 7, 16);
        let mut bytes = [0u8; HEADER_SIZE];
        assert!(header.encode(&mut bytes));
        for len in 0..HEADER_SIZE {
            assert!(RequestHeader::decode(&bytes[..len]).is_none());
            assert!(ResponseHeader::decode(&bytes[..len]).is_none());
        }

        let mut unaligned = [0xA5u8; HEADER_SIZE + 3];
        assert!(header.encode(&mut unaligned[1..1 + HEADER_SIZE]));
        assert_eq!(RequestHeader::decode(&unaligned[1..]), Some(header));
        assert_eq!(
            RequestHeader::decode(&unaligned[1..1 + HEADER_SIZE]),
            Some(header)
        );
        assert!(RequestHeader::decode(&unaligned[1..HEADER_SIZE]).is_none());

        let request = MemoryRequest {
            pid: 7,
            flags: 0,
            address: 0x1_0000_0001,
            size: 13,
            reserved: 0,
        };
        let mut raw = [0u8; MemoryRequest::SIZE + 1];
        assert!(request.encode(&mut raw[1..]));
        assert_eq!(MemoryRequest::decode(&raw[1..]), Some(request));
        let mut short = [0u8; MemoryRequest::SIZE];
        assert!(!request.encode(&mut short[1..]));
    }
}
