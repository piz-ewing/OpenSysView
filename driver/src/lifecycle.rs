use crate::comm_port;
use crate::flt;
use crate::flt::PFLT_FILTER;
use crate::offset_manifest;
use crate::registry;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use opensysview_proto::{capability, lifecycle, DRIVER_VERSION, PROTOCOL_VERSION};
use wdk_sys::ntddk::{
    ExAcquireResourceExclusiveLite, ExAcquireResourceSharedLite, ExDeleteResourceLite,
    ExInitializeResourceLite, ExReleaseResourceLite,
};
use wdk_sys::{ERESOURCE, NTSTATUS, PCUNICODE_STRING, PDRIVER_OBJECT, STATUS_SUCCESS};

const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const STATUS_INVALID_DEVICE_STATE: NTSTATUS = 0xC000_0184_u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STAGE_INITIALIZING: u32 = 0;
const STAGE_PORT_READY: u32 = 1;
const STAGE_STARTING_FILTER: u32 = 2;
const STAGE_FILTERING: u32 = 3;
const STAGE_SHUTTING_DOWN: u32 = 4;
const STAGE_UNLOADED: u32 = 5;

struct GlobalState {
    stage: AtomicU32,
    filter: AtomicPtr<c_void>,
    port: AtomicPtr<c_void>,
    connected: AtomicU32,
    sequence: AtomicU64,
}

static STATE: GlobalState = GlobalState {
    stage: AtomicU32::new(STAGE_INITIALIZING),
    filter: AtomicPtr::new(null_mut()),
    port: AtomicPtr::new(null_mut()),
    connected: AtomicU32::new(0),
    sequence: AtomicU64::new(0),
};

static CONNECTION_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// 16 连接共享同一驱动时，只读请求共享进入 handler，变更/规则/事件请求独占；
/// 既保护 tables/offsets/system_handles 等全局状态，也允许只读查询并发。
struct RequestResource(UnsafeCell<MaybeUninit<ERESOURCE>>);
unsafe impl Sync for RequestResource {}

static REQUEST_RESOURCE: RequestResource =
    RequestResource(UnsafeCell::new(MaybeUninit::uninit()));
static REQUEST_READY: AtomicBool = AtomicBool::new(false);
static REQUEST_ACTIVE: AtomicU32 = AtomicU32::new(0);

fn request_resource_ptr() -> *mut ERESOURCE {
    unsafe { (*REQUEST_RESOURCE.0.get()).as_mut_ptr() }
}

pub struct RequestGuard;

impl RequestGuard {
    pub fn enter(exclusive: bool) -> Option<Self> {
        if !REQUEST_READY.load(Ordering::Acquire) || is_shutting_down() {
            return None;
        }
        REQUEST_ACTIVE.fetch_add(1, Ordering::AcqRel);
        if !REQUEST_READY.load(Ordering::Acquire) || is_shutting_down() {
            REQUEST_ACTIVE.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        unsafe {
            if exclusive {
                ExAcquireResourceExclusiveLite(request_resource_ptr(), 1);
            } else {
                ExAcquireResourceSharedLite(request_resource_ptr(), 1);
            }
        }
        Some(Self)
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        unsafe {
            ExReleaseResourceLite(request_resource_ptr());
        }
        REQUEST_ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn init_request_lock() -> bool {
    if REQUEST_READY.load(Ordering::Acquire) {
        return true;
    }
    let status = unsafe { ExInitializeResourceLite(request_resource_ptr()) };
    if !crate::util::nt_success(status) {
        klog_error!(
            "init_request_lock: ExInitializeResourceLite failed status=0x{:08X}",
            status as u32
        );
        return false;
    }
    REQUEST_ACTIVE.store(0, Ordering::Release);
    REQUEST_READY.store(true, Ordering::Release);
    true
}

extern "system" {
    fn KeDelayExecutionThread(wait_mode: i8, alertable: u8, interval: *const i64) -> NTSTATUS;
}

pub fn shutdown_request_lock() {
    if !REQUEST_READY.swap(false, Ordering::AcqRel) {
        return;
    }
    let interval: i64 = -10_000;
    while REQUEST_ACTIVE.load(Ordering::Acquire) != 0 {
        unsafe {
            KeDelayExecutionThread(0, 0, &interval);
        }
    }
    unsafe {
        let _ = ExDeleteResourceLite(request_resource_ptr());
    }
}

pub fn is_shutting_down() -> bool {
    matches!(
        STATE.stage.load(Ordering::Acquire),
        STAGE_SHUTTING_DOWN | STAGE_UNLOADED
    )
}

pub fn filter_handle() -> PFLT_FILTER {
    STATE.filter.load(Ordering::Acquire)
}

pub fn next_connection_sequence() -> u64 {
    CONNECTION_SEQUENCE.fetch_add(1, Ordering::AcqRel) + 1
}

/// 原子占用一个连接名额；达到系统级上限时返回 false，避免超限连接进入通知处理。
pub fn try_client_connected(max_connections: u32) -> bool {
    let mut current = STATE.connected.load(Ordering::Acquire);
    loop {
        if current >= max_connections {
            return false;
        }
        match STATE.connected.compare_exchange_weak(
            current,
            current.saturating_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

pub fn client_disconnected() {
    let mut current = STATE.connected.load(Ordering::Acquire);
    loop {
        let next = current.saturating_sub(1);
        match STATE.connected.compare_exchange_weak(
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
}

pub fn connected_clients() -> u32 {
    STATE.connected.load(Ordering::Acquire)
}

pub fn capabilities() -> u32 {
    capability::PORT_READY
        | capability::FILE_MONITORING
        | capability::FILE_LOG
        | capability::MEMORY_READ
        | capability::MEMORY_WRITE
        | capability::PHYSICAL_READ
        | capability::PHYSICAL_WRITE
        | capability::PAGE_TABLE
        | capability::PROCESS_QUERY
        | capability::TABLES
        | capability::DRIVER_INFO
        | capability::OFFSET_MANIFEST
        | capability::OFFSET_BINDING
        | capability::RULE_ENGINE
        | capability::MONITOR_EVENTS
        | capability::FORCE_DELETE
        | crate::intercept::capabilities()
}

pub fn status_snapshot() -> (u32, u32, u64) {
    let stage = STATE.stage.load(Ordering::Acquire);
    let lifecycle_state = match stage {
        STAGE_PORT_READY | STAGE_STARTING_FILTER | STAGE_INITIALIZING => {
            lifecycle::PORT_READY
        }
        STAGE_FILTERING => lifecycle::FILTERING,
        STAGE_SHUTTING_DOWN | STAGE_UNLOADED => lifecycle::SHUTTING_DOWN,
        _ => lifecycle::PORT_READY,
    };
    (
        lifecycle_state,
        STATE.connected.load(Ordering::Acquire),
        STATE.sequence.load(Ordering::Acquire),
    )
}

pub fn enable_file_monitoring() -> NTSTATUS {
    loop {
        let current = STATE.stage.load(Ordering::Acquire);
        match current {
            STAGE_PORT_READY => {
                if STATE
                    .stage
                    .compare_exchange(
                        STAGE_PORT_READY,
                        STAGE_STARTING_FILTER,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break;
                }
            }
            STAGE_FILTERING => {
                klog_info!("enable_file_monitoring: already filtering");
                return STATUS_SUCCESS;
            }
            STAGE_STARTING_FILTER => {
                klog_warn!("enable_file_monitoring: start already in progress");
                return STATUS_INVALID_DEVICE_STATE;
            }
            STAGE_SHUTTING_DOWN | STAGE_UNLOADED => {
                klog_warn!("enable_file_monitoring: driver shutting down");
                return STATUS_INVALID_DEVICE_STATE;
            }
            _ => {
                klog_warn!("enable_file_monitoring: driver not ready stage={}", current);
                return STATUS_INVALID_DEVICE_STATE;
            }
        }
    }

    let filter = STATE.filter.load(Ordering::Acquire);
    if filter.is_null() {
        STATE.stage.store(STAGE_PORT_READY, Ordering::Release);
        klog_error!("enable_file_monitoring: filter handle is null");
        return STATUS_INVALID_DEVICE_STATE;
    }

    klog_info!("enable_file_monitoring: calling FltStartFiltering");
    let status = unsafe { flt::start_filtering(filter) };
    if status >= 0 {
        let updated = STATE
            .stage
            .compare_exchange(
                STAGE_STARTING_FILTER,
                STAGE_FILTERING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if updated {
            STATE.sequence.fetch_add(1, Ordering::AcqRel);
            klog_info!("enable_file_monitoring: FltStartFiltering succeeded");
        } else {
            klog_warn!("enable_file_monitoring: completed while driver is shutting down");
        }
        STATUS_SUCCESS
    } else {
        let _ = STATE.stage.compare_exchange(
            STAGE_STARTING_FILTER,
            STAGE_PORT_READY,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        klog_error!(
            "enable_file_monitoring: FltStartFiltering failed status=0x{:08X}",
            status as u32
        );
        status
    }
}

pub unsafe fn driver_entry(
    driver_object: PDRIVER_OBJECT,
    registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    crate::log::init();
    klog_info!(
        "DriverEntry: OpenSysView driver version=0x{:08X} proto={}",
        DRIVER_VERSION,
        PROTOCOL_VERSION
    );

    if driver_object.is_null() || registry_path.is_null() {
        klog_error!(
            "DriverEntry: invalid arguments driver_object_null={} registry_path_null={}",
            driver_object.is_null(),
            registry_path.is_null()
        );
        crate::log::shutdown();
        return STATUS_INVALID_PARAMETER;
    }

    let (major, minor, build) = registry::os_version();
    klog_info!("OS version {}.{}.{}", major, minor, build);

    if !init_request_lock() {
        klog_error!("DriverEntry: request serialization initialization failed");
        crate::log::shutdown();
        return STATUS_INVALID_PARAMETER;
    }

    if !offset_manifest::validate_manifest() {
        klog_error!("DriverEntry: offset manifest validation failed");
        shutdown_request_lock();
        crate::log::shutdown();
        return STATUS_INVALID_PARAMETER;
    }

    let heal_status = unsafe { registry::ensure_filter_instances(registry_path) };
    if heal_status < 0 {
        klog_error!(
            "DriverEntry: registry self-heal failed status=0x{:08X}",
            heal_status as u32
        );
        shutdown_request_lock();
        crate::log::shutdown();
        return heal_status;
    }

    let mut filter: flt::PFLT_FILTER = null_mut();
    let register_status = unsafe { flt::register_filter(driver_object, &mut filter) };
    if register_status < 0 {
        klog_error!(
            "DriverEntry: FltRegisterFilter failed status=0x{:08X}",
            register_status as u32
        );
        shutdown_request_lock();
        crate::log::shutdown();
        return register_status;
    }
    STATE.filter.store(filter, Ordering::Release);
    klog_info!("DriverEntry: FltRegisterFilter succeeded");

    let port = match unsafe { comm_port::create(filter) } {
        Ok(port) => port,
        Err(status) => {
            klog_error!(
                "DriverEntry: communication port creation failed status=0x{:08X}",
                status as u32
            );
            unsafe {
                flt::unregister_filter(filter);
            }
            STATE.filter.store(null_mut(), Ordering::Release);
            shutdown_request_lock();
            crate::log::shutdown();
            return status;
        }
    };
    if !crate::system_handles::init() {
        klog_error!("DriverEntry: system handle cache initialization failed");
        unsafe {
            flt::close_communication_port(port);
            flt::unregister_filter(filter);
        }
        STATE.filter.store(null_mut(), Ordering::Release);
        shutdown_request_lock();
        crate::log::shutdown();
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if !crate::process::init_process_caches() {
        klog_error!("DriverEntry: process snapshot cache initialization failed");
        crate::system_handles::shutdown();
        unsafe {
            flt::close_communication_port(port);
            flt::unregister_filter(filter);
        }
        STATE.filter.store(null_mut(), Ordering::Release);
        shutdown_request_lock();
        crate::log::shutdown();
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if !crate::tables::init_table_caches() {
        klog_error!("DriverEntry: table snapshot cache initialization failed");
        crate::process::shutdown_process_caches();
        crate::system_handles::shutdown();
        unsafe {
            flt::close_communication_port(port);
            flt::unregister_filter(filter);
        }
        STATE.filter.store(null_mut(), Ordering::Release);
        shutdown_request_lock();
        crate::log::shutdown();
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATE.port.store(port, Ordering::Release);
    unsafe {
        crate::intercept::register(driver_object);
    }
    if let Err(status) = unsafe { crate::network_rules::init(driver_object) } {
        klog_error!(
            "DriverEntry: network rule callout initialization failed status=0x{:08X}",
            status as u32
        );
    }
    STATE.stage.store(STAGE_PORT_READY, Ordering::Release);
    STATE.sequence.fetch_add(1, Ordering::AcqRel);
    klog_info!("DriverEntry: success, zero-volume-attach ready, port_name=\\OpenSysViewPort");
    STATUS_SUCCESS
}

pub unsafe extern "system" fn filter_unload_callback(flags: u32) -> NTSTATUS {
    klog_info!("FilterUnloadCallback: flags=0x{:X}", flags);
    let previous = STATE.stage.swap(STAGE_SHUTTING_DOWN, Ordering::AcqRel);
    klog_info!("FilterUnloadCallback: previous stage={}", previous);

    let port = STATE.port.swap(null_mut(), Ordering::AcqRel);
    if !port.is_null() {
        klog_info!("FilterUnloadCallback: closing communication port");
        unsafe {
            flt::close_communication_port(port);
        }
    }

    let filter = STATE.filter.load(Ordering::Acquire);
    if !filter.is_null() {
        klog_info!("FilterUnloadCallback: closing client connections");
        comm_port::close_all_clients(filter);
    }
    // Drain every in-flight MessageNotify request before removing callbacks/filter rules.
    // Otherwise a request could race FltStartFiltering against FltUnregisterFilter or
    // replace the rule set after disarm_all() freed it.
    shutdown_request_lock();
    crate::tables::restore_disabled_callbacks();
    if !crate::tables::restore_all_ndis_bypass() {
        klog_error!("FilterUnloadCallback: NDIS bypass restore incomplete");
    }
    crate::network_rules::shutdown();
    if !filter.is_null() {
        crate::intercept::unregister();
        crate::rules::disarm_all();
        klog_info!("FilterUnloadCallback: calling FltUnregisterFilter");
        unsafe {
            flt::unregister_filter(filter);
        }
        STATE.filter.store(null_mut(), Ordering::Release);
    }

    crate::system_handles::shutdown();
    crate::process::shutdown_process_caches();
    crate::tables::shutdown_table_caches();
    crate::offsets::reset_all();

    STATE.stage.store(STAGE_UNLOADED, Ordering::Release);
    STATE.sequence.fetch_add(1, Ordering::AcqRel);
    klog_info!("FilterUnloadCallback: cleanup complete");
    crate::log::shutdown();
    STATUS_SUCCESS
}
