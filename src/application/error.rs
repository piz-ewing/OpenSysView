//! 分层错误类型：参数、前置条件、用户态平台、内核通道、应用包装。

#[derive(Debug, Clone, thiserror::Error)]
pub enum ValidationError {
    #[error("field `{field}` is missing")]
    MissingField { field: &'static str },
    #[error("field `{field}` is invalid: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("invalid PID")]
    InvalidPid,
    #[error("invalid address")]
    InvalidAddress,
    #[error("no selected row")]
    NoSelection,
    #[error("value out of range: {field}")]
    OutOfRange { field: &'static str },
}

impl ValidationError {
    pub fn message(reason: impl Into<String>) -> Self {
        Self::InvalidField {
            field: "input",
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum PreconditionError {
    #[error("administrator privileges required")]
    AdminRequired,
}

/// 用户态平台/后端错误：Win32、COM、WMI、IO、注册表、ETW、DbgHelp 等。
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("{api} failed with Win32 error {code:#x}")]
    Win32 { api: &'static str, code: u32 },
    #[error("{api} failed with HRESULT {code:#x}")]
    Hresult { api: &'static str, code: i32 },
    #[error("{api} failed with NTSTATUS {status:#010x}")]
    NtStatus { api: &'static str, status: i32 },
    #[error("WMI query `{query}` failed: {message}")]
    Wmi {
        query: &'static str,
        message: String,
    },
    #[error("I/O failed during {operation}")]
    Io {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid request field `{field}`")]
    InvalidRequest { field: &'static str },
    #[error("resource not found: {target}")]
    NotFound { target: &'static str },
    #[error("value out of range: {field}")]
    OutOfRange { field: &'static str },
    #[error("parse failed: {0}")]
    Parse(String),
    #[error("backend operation failed: {0}")]
    Other(String),
}

/// 仅用于驱动/IOCTL/内核通道错误。
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("kernel mode required")]
    KernelModeRequired,
    #[error("driver is not connected")]
    DriverNotConnected,
    #[error("driver is closing")]
    DriverClosing,
    #[error("kernel operation is read-only")]
    ReadOnly,
    #[error("kernel operation is not supported by the current driver")]
    Unsupported,
    #[error("kernel offset resolution incomplete: {0}")]
    OffsetUnresolved(String),
    #[error("kernel request timed out")]
    Timeout,
    #[error("kernel access denied")]
    AccessDenied,
    #[error("kernel response is malformed: {0}")]
    Protocol(String),
    #[error("driver protocol version mismatch: app={app} driver={driver}")]
    VersionMismatch { app: u32, driver: u32 },
    #[error("driver version mismatch: app={app:#x} driver={driver:#x}")]
    DriverVersionMismatch { app: u32, driver: u32 },
    #[error(transparent)]
    Backend(#[from] BackendError),
}

impl KernelError {
    pub fn is_connection_lost(&self) -> bool {
        matches!(self, Self::DriverNotConnected | Self::DriverClosing)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BackgroundError {
    #[error("operation cancelled")]
    Cancelled,
    #[error("background queue is full")]
    QueueFull,
    #[error("background task panicked")]
    Panicked,
    #[error("background worker disconnected")]
    Disconnected,
}

/// 应用层统一包装：UI presenter 只处理 AppError。
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error(transparent)]
    Precondition(#[from] PreconditionError),
    #[error(transparent)]
    Backend(#[from] BackendError),
    #[error(transparent)]
    Kernel(#[from] KernelError),
    #[error(transparent)]
    Background(#[from] BackgroundError),
}

impl AppError {
    pub fn backend_other(message: impl Into<String>) -> Self {
        Self::Backend(BackendError::Other(message.into()))
    }

    pub fn io(operation: &'static str, source: std::io::Error) -> Self {
        Self::Backend(BackendError::Io { operation, source })
    }
}

impl BackendError {
    pub fn other(message: impl Into<String>) -> Self {
        Self::Other(message.into())
    }

    pub fn invalid_request(field: &'static str) -> Self {
        Self::InvalidRequest { field }
    }

    pub fn not_found(target: &'static str) -> Self {
        Self::NotFound { target }
    }

    pub fn out_of_range(field: &'static str) -> Self {
        Self::OutOfRange { field }
    }

    pub fn io(operation: &'static str, source: std::io::Error) -> Self {
        Self::Io { operation, source }
    }

    pub fn last_os(api: &'static str) -> Self {
        Self::Win32 {
            api,
            code: std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32,
        }
    }

    pub fn from_raw_os_error(code: i32) -> Self {
        Self::Win32 {
            api: "Win32",
            code: code as u32,
        }
    }

    pub fn from_hresult(api: &'static str, code: i32) -> Self {
        Self::Hresult { api, code }
    }

    pub fn from_ntstatus(api: &'static str, status: i32) -> Self {
        Self::NtStatus { api, status }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElevationNeed {
    AdminRequired,
    AccessDenied,
}

impl AppError {
    /// 是否属于“提权后可能解决”的权限不足错误。
    pub fn elevation_need(&self) -> Option<ElevationNeed> {
        match self {
            Self::Precondition(PreconditionError::AdminRequired) => {
                Some(ElevationNeed::AdminRequired)
            }
            Self::Kernel(KernelError::Backend(error)) | Self::Backend(error) => {
                backend_elevation_need(error)
            }
            _ => None,
        }
    }

    pub fn requires_elevation(&self) -> bool {
        self.elevation_need().is_some()
    }

    pub fn is_access_denied(&self) -> bool {
        match self {
            Self::Backend(BackendError::Win32 { code: 5, .. }) => true,
            Self::Backend(BackendError::Hresult { code, .. }) => (*code & 0xFFFF) == 5,
            Self::Backend(BackendError::NtStatus { status, .. }) => {
                *status == 0xC000_0022u32 as i32
            }
            Self::Kernel(KernelError::Backend(BackendError::Win32 { code: 5, .. })) => true,
            Self::Kernel(KernelError::Backend(BackendError::Hresult { code, .. })) => {
                (*code & 0xFFFF) == 5
            }
            Self::Kernel(KernelError::Backend(BackendError::NtStatus { status, .. })) => {
                *status == 0xC000_0022u32 as i32
            }
            _ => false,
        }
    }

    pub fn is_section_permission_denied(&self) -> bool {
        match self {
            Self::Backend(BackendError::NtStatus { status, .. }) => {
                *status == 0xC000_0022u32 as i32
                    || *status == 0xC000_0045u32 as i32
                    || *status == 0xC000_004Eu32 as i32
            }
            _ => self.is_access_denied(),
        }
    }
}

fn backend_elevation_need(error: &BackendError) -> Option<ElevationNeed> {
    match error {
        BackendError::Win32 { code: 5, .. } => Some(ElevationNeed::AccessDenied),
        BackendError::Hresult { code, .. } if (*code & 0xFFFF) == 5 => {
            Some(ElevationNeed::AccessDenied)
        }
        BackendError::NtStatus { status, .. }
            if *status == 0xC000_0022u32 as i32
                || *status == 0xC000_0045u32 as i32
                || *status == 0xC000_004Eu32 as i32 =>
        {
            Some(ElevationNeed::AccessDenied)
        }
        BackendError::Io { source, .. }
            if source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            Some(ElevationNeed::AccessDenied)
        }
        _ => None,
    }
}
