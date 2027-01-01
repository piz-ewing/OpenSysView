//! Adapters from MCP/legacy target strings to typed kernel action targets.

use crate::application::error::ValidationError;
use crate::windows::kernel::driver_control::{KernelAction, KernelActionTarget};

fn parse_hex_or_decimal_u32(text: &str) -> Option<u32> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u32>().ok()
    }
}

fn parse_tid(target: &str) -> Result<u32, ValidationError> {
    let normalized = target.trim().to_ascii_lowercase();
    let mut expect_tid = false;
    for token in normalized.split_whitespace() {
        if expect_tid {
            return token
                .parse::<u32>()
                .ok()
                .filter(|value| *value != 0)
                .ok_or_else(|| ValidationError::message("invalid thread target tid"));
        }
        if token == "tid" || token == "thread" {
            expect_tid = true;
            continue;
        }
        if let Some(value) = token.strip_prefix("tid=").or_else(|| token.strip_prefix("thread=")) {
            return value
                .parse::<u32>()
                .ok()
                .filter(|value| *value != 0)
                .ok_or_else(|| ValidationError::message("invalid thread target tid"));
        }
        if let Some(value) = parse_hex_or_decimal_u32(token).filter(|value| *value != 0) {
            return Ok(value);
        }
    }
    Err(ValidationError::message(format!(
        "invalid thread target `{target}`; expected `TID <tid>`"
    )))
}

fn parse_process_page_table(target: &str) -> Result<(u32, u64), ValidationError> {
    let normalized = target.trim().to_ascii_lowercase();
    let mut pid: Option<u32> = None;
    let mut address: Option<u64> = None;
    let mut expect_pid = false;
    let mut expect_address = false;
    for token in normalized.split_whitespace() {
        if expect_pid {
            pid = Some(
                token
                    .parse::<u32>()
                    .ok()
                    .filter(|value| *value != 0)
                    .ok_or_else(|| ValidationError::message("invalid page table target pid"))?,
            );
            expect_pid = false;
            continue;
        }
        if expect_address {
            address = crate::domain::common::parse_hex_u64(token).filter(|value| *value != 0);
            if address.is_none() {
                return Err(ValidationError::message("invalid page table target address"));
            }
            expect_address = false;
            continue;
        }
        if token == "pid" {
            expect_pid = true;
        } else if let Some(value) = token.strip_prefix("pid=") {
            pid = Some(
                value
                    .parse::<u32>()
                    .ok()
                    .filter(|value| *value != 0)
                    .ok_or_else(|| ValidationError::message("invalid page table target pid"))?,
            );
        } else if token == "address" || token == "addr" || token == "va" {
            expect_address = true;
        } else if let Some(value) = token
            .strip_prefix("address=")
            .or_else(|| token.strip_prefix("addr="))
            .or_else(|| token.strip_prefix("va="))
        {
            address = crate::domain::common::parse_hex_u64(value).filter(|value| *value != 0);
            if address.is_none() {
                return Err(ValidationError::message("invalid page table target address"));
            }
        } else if token.starts_with("0x") {
            if address.is_none() {
                address = crate::domain::common::parse_hex_u64(token).filter(|value| *value != 0);
            }
        } else if let Some(value) = parse_hex_or_decimal_u32(token) {
            if pid.is_none() && value != 0 {
                pid = Some(value);
            }
        }
    }
    match (pid, address) {
        (Some(pid), Some(address)) if pid != 0 && address != 0 => Ok((pid, address)),
        _ => Err(ValidationError::message(format!(
            "invalid page table target `{target}`; expected `PID <pid> address=0x<addr>`"
        ))),
    }
}

fn parse_process_protection(target: &str) -> Result<(u32, u8), ValidationError> {
    let normalized = target.trim().to_ascii_lowercase();
    let mut pid: Option<u32> = None;
    let mut raw: Option<u8> = None;
    let mut expect_pid = false;
    let mut expect_protection = false;
    for token in normalized.split_whitespace() {
        if expect_pid {
            pid = Some(
                token
                    .parse::<u32>()
                    .ok()
                    .filter(|value| *value != 0)
                    .ok_or_else(|| ValidationError::message("invalid protection target pid"))?,
            );
            expect_pid = false;
            continue;
        }
        if expect_protection {
            let value = parse_hex_or_decimal_u32(token)
                .filter(|value| *value <= 0xFF)
                .ok_or_else(|| ValidationError::message("invalid protection target raw"))?;
            raw = Some(value as u8);
            expect_protection = false;
            continue;
        }
        if token == "pid" {
            expect_pid = true;
        } else if let Some(value) = token.strip_prefix("pid=") {
            pid = Some(
                value
                    .parse::<u32>()
                    .ok()
                    .filter(|value| *value != 0)
                    .ok_or_else(|| ValidationError::message("invalid protection target pid"))?,
            );
        } else if token == "protection" || token == "raw" {
            expect_protection = true;
        } else if let Some(value) = token
            .strip_prefix("protection=")
            .or_else(|| token.strip_prefix("raw="))
        {
            let value = parse_hex_or_decimal_u32(value)
                .filter(|value| *value <= 0xFF)
                .ok_or_else(|| ValidationError::message("invalid protection target raw"))?;
            raw = Some(value as u8);
        } else if let Some(value) = parse_hex_or_decimal_u32(token) {
            if token.starts_with("0x") {
                if value <= 0xFF && raw.is_none() {
                    raw = Some(value as u8);
                }
            } else if pid.is_none() {
                pid = Some(value);
            } else if raw.is_none() && value <= 0xFF {
                raw = Some(value as u8);
            }
        }
    }
    match (pid, raw) {
        (Some(pid), Some(raw)) if pid != 0 => Ok((pid, raw)),
        _ => Err(ValidationError::message(format!(
            "invalid protection target `{target}`; expected `PID <pid> protection=0x<raw>`"
        ))),
    }
}

pub(crate) fn parse_kernel_action_target(
    action: KernelAction,
    target: &str,
) -> Result<KernelActionTarget, ValidationError> {
    if target.trim().is_empty() {
        return Err(ValidationError::MissingField { field: "target" });
    }
    Ok(match action {
        KernelAction::ViewTypeMethods => KernelActionTarget::ObjectType(target.trim().to_owned()),
        KernelAction::ViewProcessPageTable => {
            let (pid, address) = parse_process_page_table(target)?;
            KernelActionTarget::PageTable { pid, address }
        }
        KernelAction::SuspendSystemThread
        | KernelAction::ResumeSystemThread
        | KernelAction::ViewSystemThreadInfo
        | KernelAction::ViewSystemThreadStack => KernelActionTarget::Thread {
            tid: parse_tid(target)?,
        },
        KernelAction::ViewDriverDevices | KernelAction::ViewDriverIoDispatch => {
            KernelActionTarget::Driver(target.trim().to_owned())
        }
        KernelAction::SetProcessProtection => {
            let (pid, raw) = parse_process_protection(target)?;
            KernelActionTarget::ProcessProtection { pid, raw }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_protection_target_parser_accepts_ui_and_mcp_formats() {
        for (text, pid, raw) in [
            ("PID 123 protection=0x21", 123, 0x21),
            ("pid=77 raw=0", 77, 0),
            ("123 0x62", 123, 0x62),
        ] {
            assert_eq!(
                parse_kernel_action_target(KernelAction::SetProcessProtection, text).unwrap(),
                KernelActionTarget::ProcessProtection { pid, raw }
            );
        }
        assert!(parse_kernel_action_target(KernelAction::SetProcessProtection, "PID 0 protection=0x21").is_err());
        assert!(parse_kernel_action_target(KernelAction::SetProcessProtection, "PID 123 protection=0x1ff").is_err());
        assert!(parse_kernel_action_target(KernelAction::SetProcessProtection, "nonsense").is_err());
    }

    #[test]
    fn thread_and_page_table_target_parsers_validate_fields() {
        assert_eq!(
            parse_kernel_action_target(KernelAction::SuspendSystemThread, "TID 432").unwrap(),
            KernelActionTarget::Thread { tid: 432 }
        );
        assert_eq!(
            parse_kernel_action_target(KernelAction::ResumeSystemThread, "432").unwrap(),
            KernelActionTarget::Thread { tid: 432 }
        );
        assert!(parse_kernel_action_target(KernelAction::SuspendSystemThread, "TID 0").is_err());
        assert_eq!(
            parse_kernel_action_target(KernelAction::ViewProcessPageTable, "PID 123 address=0x7FF600000000").unwrap(),
            KernelActionTarget::PageTable { pid: 123, address: 0x7FF600000000 }
        );
        assert!(parse_kernel_action_target(KernelAction::ViewProcessPageTable, "PID 123 address=0x0").is_err());
    }
}
