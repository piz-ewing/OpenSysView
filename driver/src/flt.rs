use core::ffi::c_void;
use core::ptr::null_mut;
use wdk_sys::{NTSTATUS, OBJECT_ATTRIBUTES, PDRIVER_OBJECT, PVOID, STATUS_SUCCESS, UNICODE_STRING};

pub type PFLT_FILTER = *mut c_void;
pub type PFLT_PORT = *mut c_void;
pub type FLT_FILTER_UNLOAD_FLAGS = u32;

pub type PFLT_FILTER_UNLOAD_CALLBACK =
    Option<unsafe extern "system" fn(FLT_FILTER_UNLOAD_FLAGS) -> NTSTATUS>;
pub type PFLT_CONNECT_NOTIFY = Option<
    unsafe extern "system" fn(PFLT_PORT, PVOID, PVOID, u32, *mut PVOID) -> NTSTATUS,
>;
pub type PFLT_DISCONNECT_NOTIFY = Option<unsafe extern "system" fn(PVOID)>;
pub type PFLT_MESSAGE_NOTIFY = Option<
    unsafe extern "system" fn(PVOID, PVOID, u32, PVOID, u32, *mut u32) -> NTSTATUS,
>;
pub type PFLT_PRE_OPERATION_CALLBACK = Option<
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32,
>;
pub type PFLT_POST_OPERATION_CALLBACK = Option<
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, u32) -> i32,
>;
type OpaqueCallback = Option<unsafe extern "system" fn()>;

pub const FLT_REGISTRATION_VERSION: u16 = 0x0203;
pub const FLT_PORT_ALL_ACCESS: u32 = 0x001F_0001;
const IRP_MJ_OPERATION_END: u8 = 0x80;

#[repr(C)]
pub struct FLT_OPERATION_REGISTRATION {
    pub MajorFunction: u8,
    pub Flags: u32,
    pub PreOperation: PFLT_PRE_OPERATION_CALLBACK,
    pub PostOperation: PFLT_POST_OPERATION_CALLBACK,
    pub Reserved1: *mut c_void,
}

#[repr(C)]
pub struct FLT_REGISTRATION {
    pub Size: u16,
    pub Version: u16,
    pub Flags: u32,
    pub ContextRegistration: *const c_void,
    pub OperationRegistration: *const FLT_OPERATION_REGISTRATION,
    pub FilterUnloadCallback: PFLT_FILTER_UNLOAD_CALLBACK,
    pub InstanceSetupCallback: OpaqueCallback,
    pub InstanceQueryTeardownCallback: OpaqueCallback,
    pub InstanceTeardownStartCallback: OpaqueCallback,
    pub InstanceTeardownCompleteCallback: OpaqueCallback,
    pub GenerateFileNameCallback: OpaqueCallback,
    pub NormalizeNameComponentCallback: OpaqueCallback,
    pub NormalizeContextCleanupCallback: OpaqueCallback,
    pub TransactionNotificationCallback: OpaqueCallback,
    pub NormalizeNameComponentExCallback: OpaqueCallback,
    pub SectionNotificationCallback: OpaqueCallback,
}

const _: () = assert!(core::mem::size_of::<FLT_OPERATION_REGISTRATION>() == 32);
const _: () = assert!(core::mem::size_of::<FLT_REGISTRATION>() == 112);

const OPERATIONS: [FLT_OPERATION_REGISTRATION; 5] = [
    FLT_OPERATION_REGISTRATION {
        MajorFunction: 0x00, // IRP_MJ_CREATE
        // FltGetFileNameInformation must not run on paging I/O.
        Flags: 0x1, // FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO
        PreOperation: Some(crate::intercept::pre_create),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: 0x03, // IRP_MJ_READ
        Flags: 0x1, // skip paging I/O
        PreOperation: Some(crate::intercept::pre_read),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: 0x06, // IRP_MJ_SET_INFORMATION
        Flags: 0x1, // FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO
        PreOperation: Some(crate::intercept::pre_set_information),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: 0xFF, // IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION
        Flags: 0,
        PreOperation: Some(crate::intercept::pre_acquire_for_section),
        PostOperation: None,
        Reserved1: null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: IRP_MJ_OPERATION_END,
        Flags: 0,
        PreOperation: None,
        PostOperation: None,
        Reserved1: null_mut(),
    },
];

const REGISTRATION: FLT_REGISTRATION = FLT_REGISTRATION {
    Size: core::mem::size_of::<FLT_REGISTRATION>() as u16,
    Version: FLT_REGISTRATION_VERSION,
    Flags: 0,
    ContextRegistration: core::ptr::null(),
    OperationRegistration: OPERATIONS.as_ptr(),
    FilterUnloadCallback: Some(crate::lifecycle::filter_unload_callback),
    InstanceSetupCallback: None,
    InstanceQueryTeardownCallback: None,
    InstanceTeardownStartCallback: None,
    InstanceTeardownCompleteCallback: None,
    GenerateFileNameCallback: None,
    NormalizeNameComponentCallback: None,
    NormalizeContextCleanupCallback: None,
    TransactionNotificationCallback: None,
    NormalizeNameComponentExCallback: None,
    SectionNotificationCallback: None,
};

extern "system" {
    fn FltRegisterFilter(
        driver: PDRIVER_OBJECT,
        registration: *const FLT_REGISTRATION,
        ret_filter: *mut PFLT_FILTER,
    ) -> NTSTATUS;

    fn FltUnregisterFilter(filter: PFLT_FILTER);

    fn FltStartFiltering(filter: PFLT_FILTER) -> NTSTATUS;

    fn FltLoadFilter(filter_name: *const UNICODE_STRING) -> NTSTATUS;

    fn FltUnloadFilter(filter_name: *const UNICODE_STRING) -> NTSTATUS;

    fn FltCreateCommunicationPort(
        filter: PFLT_FILTER,
        server_port: *mut PFLT_PORT,
        object_attributes: *mut OBJECT_ATTRIBUTES,
        server_port_cookie: PVOID,
        connect_notify: PFLT_CONNECT_NOTIFY,
        disconnect_notify: PFLT_DISCONNECT_NOTIFY,
        message_notify: PFLT_MESSAGE_NOTIFY,
        max_connections: i32,
    ) -> NTSTATUS;

    fn FltCloseCommunicationPort(server_port: PFLT_PORT);

    fn FltCloseClientPort(filter: PFLT_FILTER, client_port: *mut PFLT_PORT);

    fn FltBuildDefaultSecurityDescriptor(
        security_descriptor: *mut *mut c_void,
        desired_access: u32,
    ) -> NTSTATUS;

    fn FltFreeSecurityDescriptor(security_descriptor: *mut c_void);
}

pub unsafe fn register_filter(
    driver: PDRIVER_OBJECT,
    out_filter: *mut PFLT_FILTER,
) -> NTSTATUS {
    unsafe { FltRegisterFilter(driver, &REGISTRATION, out_filter) }
}

pub unsafe fn unregister_filter(filter: PFLT_FILTER) {
    unsafe {
        FltUnregisterFilter(filter);
    }
}

pub unsafe fn start_filtering(filter: PFLT_FILTER) -> NTSTATUS {
    unsafe { FltStartFiltering(filter) }
}

pub unsafe fn load_filter(filter_name: &UNICODE_STRING) -> NTSTATUS {
    unsafe { FltLoadFilter(filter_name) }
}

pub unsafe fn unload_filter(filter_name: &UNICODE_STRING) -> NTSTATUS {
    unsafe { FltUnloadFilter(filter_name) }
}

pub unsafe fn create_communication_port(
    filter: PFLT_FILTER,
    out_port: *mut PFLT_PORT,
    object_attributes: *mut OBJECT_ATTRIBUTES,
    connect_notify: PFLT_CONNECT_NOTIFY,
    disconnect_notify: PFLT_DISCONNECT_NOTIFY,
    message_notify: PFLT_MESSAGE_NOTIFY,
    max_connections: i32,
) -> NTSTATUS {
    unsafe {
        FltCreateCommunicationPort(
            filter,
            out_port,
            object_attributes,
            null_mut(),
            connect_notify,
            disconnect_notify,
            message_notify,
            max_connections,
        )
    }
}

pub unsafe fn close_communication_port(port: PFLT_PORT) {
    unsafe {
        FltCloseCommunicationPort(port);
    }
}

pub unsafe fn close_client_port(filter: PFLT_FILTER, client_port: &mut PFLT_PORT) {
    unsafe {
        FltCloseClientPort(filter, client_port as *mut PFLT_PORT);
    }
}

pub unsafe fn build_default_security_descriptor() -> Result<*mut c_void, NTSTATUS> {
    let mut descriptor: *mut c_void = null_mut();
    let status = unsafe {
        FltBuildDefaultSecurityDescriptor(&mut descriptor, FLT_PORT_ALL_ACCESS)
    };
    if status == STATUS_SUCCESS {
        Ok(descriptor)
    } else {
        Err(status)
    }
}

pub unsafe fn free_security_descriptor(descriptor: *mut c_void) {
    unsafe {
        FltFreeSecurityDescriptor(descriptor);
    }
}
