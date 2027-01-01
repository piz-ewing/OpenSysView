//! MCP 工具业务错误码与映射。

use serde_json::{Value, json};

use crate::application::error::{
    AppError, BackendError, BackgroundError, KernelError, PreconditionError, ValidationError,
};

#[derive(Clone, Debug)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
}

impl ToolError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_argument", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message)
    }

    pub fn access_denied(message: impl Into<String>) -> Self {
        Self::new("access_denied", message)
    }

    pub fn admin_required(message: impl Into<String>) -> Self {
        Self::new("admin_required", message)
    }

    pub fn kernel_required(message: impl Into<String>) -> Self {
        Self::new("kernel_required", message)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new("timeout", message)
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new("cancelled", message)
    }

    pub fn busy(message: impl Into<String>) -> Self {
        Self::new("busy", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal_error", message)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        })
    }

    pub fn from_app(error: AppError) -> Self {
        match error {
            AppError::Validation(validation) => Self::from_validation(validation),
            AppError::Precondition(PreconditionError::AdminRequired) => {
                Self::admin_required("administrator privileges required")
            }
            AppError::Backend(backend) => Self::from_backend(backend),
            AppError::Kernel(kernel) => Self::from_kernel(kernel),
            AppError::Background(background) => Self::from_background(background),
        }
    }

    pub fn from_validation(error: ValidationError) -> Self {
        Self::invalid(error.to_string())
    }

    pub fn from_backend(error: BackendError) -> Self {
        match &error {
            BackendError::NotFound { .. } => Self::not_found(error.to_string()),
            BackendError::InvalidRequest { .. } | BackendError::OutOfRange { .. } => {
                Self::invalid(error.to_string())
            }
            BackendError::Win32 { code: 5, .. } => Self::access_denied(format!(
                "{error}; run OpenSysView as administrator to perform this operation"
            )),
            BackendError::Hresult { code, .. } if (*code & 0xFFFF) == 5 => Self::access_denied(
                format!("{error}; run OpenSysView as administrator to perform this operation"),
            ),
            BackendError::NtStatus { status, .. }
                if *status == 0xC000_0022u32 as i32
                    || *status == 0xC000_0045u32 as i32
                    || *status == 0xC000_004Eu32 as i32 =>
            {
                Self::access_denied(format!(
                    "{error}; run OpenSysView as administrator to perform this operation"
                ))
            }
            BackendError::Io { source, .. }
                if source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                Self::access_denied(format!(
                    "{error}; run OpenSysView as administrator to perform this operation"
                ))
            }
            BackendError::Parse(_) => Self::invalid(error.to_string()),
            _ => Self::new("backend_error", error.to_string()),
        }
    }

    pub fn from_kernel(error: KernelError) -> Self {
        match error {
            KernelError::KernelModeRequired
            | KernelError::DriverNotConnected
            | KernelError::DriverClosing => Self::kernel_required(error.to_string()),
            KernelError::ReadOnly => Self::new("kernel_read_only", error.to_string()),
            KernelError::Unsupported => Self::new("kernel_unsupported", error.to_string()),
            KernelError::OffsetUnresolved(_) => Self::new("offset_unresolved", error.to_string()),
            KernelError::Timeout => Self::new("kernel_timeout", error.to_string()),
            KernelError::AccessDenied => Self::access_denied(error.to_string()),
            KernelError::Protocol(_) => Self::new("backend_error", error.to_string()),
            KernelError::VersionMismatch { .. } | KernelError::DriverVersionMismatch { .. } => {
                Self::new("kernel_version_mismatch", error.to_string())
            }
            KernelError::Backend(backend) => Self::from_backend(backend),
        }
    }

    pub fn from_background(error: BackgroundError) -> Self {
        match error {
            BackgroundError::Cancelled => Self::cancelled(error.to_string()),
            BackgroundError::QueueFull => Self::busy(error.to_string()),
            BackgroundError::Panicked => Self::internal(error.to_string()),
            BackgroundError::Disconnected => Self::new("backend_error", error.to_string()),
        }
    }

    pub fn from_io(operation: &str, error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => {
                Self::access_denied(format!("{operation}: {error}"))
            }
            std::io::ErrorKind::NotFound => Self::not_found(format!("{operation}: {error}")),
            std::io::ErrorKind::InvalidInput => Self::invalid(format!("{operation}: {error}")),
            std::io::ErrorKind::TimedOut => Self::timeout(format!("{operation}: {error}")),
            _ => {
                let raw = error.raw_os_error();
                if raw == Some(5) {
                    Self::access_denied(format!("{operation}: {error}"))
                } else {
                    Self::new("backend_error", format!("{operation}: {error}"))
                }
            }
        }
    }
}

impl From<BackendError> for ToolError {
    fn from(error: BackendError) -> Self {
        Self::from_backend(error)
    }
}

impl From<AppError> for ToolError {
    fn from(error: AppError) -> Self {
        Self::from_app(error)
    }
}

impl From<KernelError> for ToolError {
    fn from(error: KernelError) -> Self {
        Self::from_kernel(error)
    }
}

impl From<ValidationError> for ToolError {
    fn from(error: ValidationError) -> Self {
        Self::from_validation(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_access_denied_maps_to_admin_hint() {
        let error = ToolError::from_backend(BackendError::Win32 {
            api: "FwpmSubLayerAdd0",
            code: 5,
        });
        assert_eq!(error.code, "access_denied");
        assert!(error.message.contains("FwpmSubLayerAdd0"));
        assert!(error.message.contains("administrator"));
    }
}
