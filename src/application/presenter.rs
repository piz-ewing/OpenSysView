//! 将 typed error 映射为统一的日志/UI 呈现信息。

use super::error::{AppError, BackendError, BackgroundError, KernelError, ValidationError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Warn,
    Error,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PresentedError {
    pub level: ToastLevel,
    pub message_key: &'static str,
    pub detail: Option<String>,
    pub retryable: bool,
}

fn present(
    level: ToastLevel,
    key: &'static str,
    detail: Option<String>,
    retryable: bool,
) -> PresentedError {
    PresentedError {
        level,
        message_key: key,
        detail,
        retryable,
    }
}

pub fn present_error(error: &AppError) -> PresentedError {
    match error {
        AppError::Validation(ValidationError::NoSelection) => {
            present(ToastLevel::Info, "error_no_selection", None, false)
        }
        AppError::Validation(ValidationError::MissingField { field }) => present(
            ToastLevel::Info,
            "error_invalid_parameter",
            Some(format!("{field}")),
            false,
        ),
        AppError::Validation(ValidationError::InvalidField { field, reason }) => present(
            ToastLevel::Info,
            "error_invalid_parameter",
            Some(format!("{field}: {reason}")),
            false,
        ),
        AppError::Validation(ValidationError::InvalidPid) => present(
            ToastLevel::Info,
            "error_invalid_parameter",
            Some("PID".into()),
            false,
        ),
        AppError::Validation(ValidationError::InvalidAddress) => present(
            ToastLevel::Info,
            "error_invalid_parameter",
            Some("address".into()),
            false,
        ),
        AppError::Validation(ValidationError::OutOfRange { field }) => present(
            ToastLevel::Info,
            "error_invalid_parameter",
            Some(format!("{field}")),
            false,
        ),
        AppError::Precondition(precondition) => {
            use super::error::PreconditionError;
            match precondition {
                PreconditionError::AdminRequired => {
                    present(ToastLevel::Warn, "permission_denied", None, true)
                }
            }
        }
        AppError::Kernel(error) => match error {
            KernelError::KernelModeRequired | KernelError::DriverNotConnected => {
                present(ToastLevel::Warn, "error_kernel_mode_required", None, false)
            }
            KernelError::DriverClosing => present(ToastLevel::Warn, "driver_closing", None, true),
            KernelError::ReadOnly => {
                present(ToastLevel::Warn, "memory_view_read_only", None, false)
            }
            KernelError::Unsupported => present(
                ToastLevel::Warn,
                "ntstatus_desc_not_supported",
                None,
                false,
            ),
            KernelError::OffsetUnresolved(message) => present(
                ToastLevel::Warn,
                "error_offset_unavailable",
                Some(message.clone()),
                false,
            ),
            KernelError::Timeout => present(
                ToastLevel::Warn,
                "error_operation_failed",
                Some(error.to_string()),
                false,
            ),
            KernelError::AccessDenied => {
                present(ToastLevel::Warn, "error_access_denied", None, false)
            }
            KernelError::Protocol(message) => present(
                ToastLevel::Error,
                "error_operation_failed",
                Some(message.clone()),
                false,
            ),
            KernelError::VersionMismatch { .. } | KernelError::DriverVersionMismatch { .. } => {
                present(
                    ToastLevel::Error,
                    "error_operation_failed",
                    Some(error.to_string()),
                    false,
                )
            }
            KernelError::Backend(BackendError::Win32 { code: 5, .. }) => {
                present(ToastLevel::Warn, "error_access_denied", None, false)
            }
            KernelError::Backend(error) => present_backend(error),
        },
        AppError::Backend(error) => present_backend(error),
        AppError::Background(error) => match error {
            BackgroundError::Cancelled => present(ToastLevel::Info, "error_cancelled", None, false),
            BackgroundError::QueueFull => {
                present(ToastLevel::Info, "error_background_busy", None, true)
            }
            BackgroundError::Panicked => {
                present(ToastLevel::Error, "error_background_failed", None, true)
            }
            BackgroundError::Disconnected => {
                present(ToastLevel::Warn, "error_background_failed", None, true)
            }
        },
    }
}

fn present_backend(error: &BackendError) -> PresentedError {
    match error {
        BackendError::Win32 { code, .. } => match *code {
            5 => present(ToastLevel::Warn, "error_access_denied", None, false),
            2 | 3 => present(ToastLevel::Warn, "error_file_not_found", None, false),
            87 => present(ToastLevel::Warn, "error_invalid_parameter", None, false),
            _ => present(
                ToastLevel::Warn,
                "error_operation_failed",
                Some(format!("Win32 {code:#x}")),
                false,
            ),
        },
        BackendError::Hresult { code, .. } => match code & 0xFFFF {
            5 => present(ToastLevel::Warn, "error_access_denied", None, false),
            2 | 3 => present(ToastLevel::Warn, "error_file_not_found", None, false),
            _ => present(
                ToastLevel::Warn,
                "error_operation_failed",
                Some(format!("HRESULT {code:#x}")),
                false,
            ),
        },
        BackendError::NtStatus { status, .. } if *status == 0xC000_0022u32 as i32 => {
            present(ToastLevel::Warn, "error_access_denied", None, false)
        }
        BackendError::NtStatus { status, .. }
            if *status == 0xC000_0045u32 as i32 || *status == 0xC000_004Eu32 as i32 =>
        {
            present(ToastLevel::Warn, "memory_view_read_only", None, false)
        }
        BackendError::NtStatus { status, .. } => present(
            ToastLevel::Warn,
            "error_operation_failed",
            Some(format!("NTSTATUS {status:#010x}")),
            false,
        ),
        BackendError::Wmi { query, message } => present(
            ToastLevel::Warn,
            "error_operation_failed",
            Some(format!("{query}: {message}")),
            false,
        ),
        BackendError::Io { source, .. } => present(
            ToastLevel::Warn,
            "error_operation_failed",
            Some(source.to_string()),
            false,
        ),
        BackendError::InvalidRequest { field } => {
            let key = match *field {
                "driver_service" => "driver_service_required",
                "driver_file" => "driver_file_required",
                "driver_inf" => "driver_inf_required",
                "driver_external_exe" => "driver_external_exe_required",
                "driver_external_driver" => "driver_external_driver_required",
                "driver_command_script" => "driver_command_script_required",
                "path" => "path_is_empty",
                "program" => "failed_to_launch_tool",
                "port" | "ipv4" | "targets" => "invalid_target_or_port",
                "handle_dump" => "handle_dump_not_file",
                _ => "error_invalid_parameter",
            };
            present(ToastLevel::Warn, key, None, false)
        }
        BackendError::NotFound { target } => {
            let key = match *target {
                "driver_service" => "driver_service_not_found",
                "file" => "file_not_found_marker",
                "path" => "path_not_found",
                "section_type" => "object_section_type_missing",
                "host" => "invalid_target_or_port",
                "tool_path" => "tool_path_not_found_configure_the_folder_fec1fb0d",
                _ => "error_file_not_found",
            };
            present(ToastLevel::Warn, key, None, false)
        }
        BackendError::OutOfRange { field } => {
            let key = match *field {
                "section_length" => "section_invalid_length",
                "section_offset" => "section_invalid_offset",
                "section_offset_range" => "section_offset_out_of_range",
                "port_range" => "invalid_port_range",
                "targets" | "probe_count" => "invalid_target_or_port",
                _ => "error_invalid_parameter",
            };
            present(ToastLevel::Warn, key, None, false)
        }
        BackendError::Parse(message) | BackendError::Other(message) => present(
            ToastLevel::Warn,
            "error_operation_failed",
            Some(message.clone()),
            false,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::error::{BackgroundError, ValidationError};

    #[test]
    fn presenter_maps_error_categories() {
        assert_eq!(
            present_error(&AppError::Validation(ValidationError::NoSelection)).message_key,
            "error_no_selection"
        );
        assert_eq!(
            present_error(&AppError::Kernel(KernelError::KernelModeRequired)).message_key,
            "error_kernel_mode_required"
        );
        assert_eq!(
            present_error(&AppError::Kernel(KernelError::Unsupported)).message_key,
            "ntstatus_desc_not_supported"
        );
        assert_eq!(
            present_error(&AppError::Kernel(KernelError::OffsetUnresolved(
                "missing snapshot".into()
            )))
            .message_key,
            "error_offset_unavailable"
        );
        let mismatch = present_error(&AppError::Kernel(KernelError::VersionMismatch {
            app: 1,
            driver: 2,
        }));
        assert_eq!(mismatch.level, ToastLevel::Error);
        assert_eq!(mismatch.message_key, "error_operation_failed");
        assert!(
            mismatch
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("app=1 driver=2"))
        );
        assert_eq!(
            present_error(&AppError::Backend(BackendError::Win32 {
                api: "test",
                code: 5
            }))
            .message_key,
            "error_access_denied"
        );
        assert_eq!(
            present_error(&AppError::Background(BackgroundError::Cancelled)).message_key,
            "error_cancelled"
        );
        let busy = present_error(&AppError::Background(BackgroundError::QueueFull));
        assert!(busy.retryable);
        assert_eq!(busy.message_key, "error_background_busy");

        let denied = present_error(&AppError::Backend(BackendError::Win32 {
            api: "test",
            code: 5,
        }));
        assert!(!denied.retryable);
        let unknown = present_error(&AppError::Backend(BackendError::Other("x".into())));
        assert!(!unknown.retryable);
        assert_eq!(
            present_error(&AppError::Backend(BackendError::InvalidRequest {
                field: "driver_service"
            }))
            .message_key,
            "driver_service_required"
        );
        assert_eq!(
            present_error(&AppError::Backend(BackendError::NotFound {
                target: "path"
            }))
            .message_key,
            "path_not_found"
        );
        assert_eq!(
            present_error(&AppError::Backend(BackendError::OutOfRange {
                field: "section_length"
            }))
            .message_key,
            "section_invalid_length"
        );
    }
}

pub fn format_message(presented: &PresentedError) -> String {
    let base = cpui::t!(presented.message_key).to_string();
    match presented.detail.as_deref() {
        Some(detail) if !detail.is_empty() => format!("{base}: {detail}"),
        _ => base,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentedToast {
    pub level: ToastLevel,
    pub text: String,
}

pub fn toast(error: &AppError) -> PresentedToast {
    let presented = present_error(error);
    PresentedToast {
        level: presented.level,
        text: format_message(&presented),
    }
}
