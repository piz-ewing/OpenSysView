//! Kernel control request helpers and table routing metadata.

use crate::application::error::KernelError;

use super::{KernelCallbackTarget, KernelTable, NotifyCallbackKind};

pub(super) fn send_kernel_control(
    action: u32,
    kind: u32,
    target: u64,
    auxiliary: u64,
) -> Result<opensysview_proto::KernelControlResponse, KernelError> {
    let request = opensysview_proto::KernelControlRequest {
        action,
        kind,
        target,
        auxiliary,
        flags: 0,
        reserved: 0,
    };
    let response = crate::windows::kernel::flt_client::kernel_control(&request)?;
    if response.action != action || response.kind != kind {
        return Err(KernelError::Protocol(
            "kernel control response mismatch".into(),
        ));
    }
    Ok(response)
}

pub(super) fn require_control_detail(
    response: &opensysview_proto::KernelControlResponse,
    message: String,
) -> Result<(), KernelError> {
    if response.detail == 0 {
        Err(KernelError::Protocol(message))
    } else {
        Ok(())
    }
}

pub(super) fn parse_required_hex(text: &str, field: &str) -> Result<u64, KernelError> {
    crate::domain::common::parse_hex_u64(text.trim())
        .filter(|value| *value != 0)
        .ok_or_else(|| KernelError::Protocol(format!("invalid {field} address")))
}

pub(super) fn parse_optional_hex(text: &str) -> Result<Option<u64>, KernelError> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return Ok(None);
    }
    parse_required_hex(trimmed, "target").map(Some)
}

pub(super) fn callback_control_fields(
    target: &KernelCallbackTarget<'_>,
) -> Result<(u32, u64, u64), KernelError> {
    let kind = target.kind.control_kind();
    if target.kind == NotifyCallbackKind::Registry {
        let cookie = target
            .cookie
            .filter(|cookie| *cookie != 0)
            .ok_or_else(|| KernelError::Protocol("missing registry callback cookie".into()))?;
        return Ok((kind, 0, cookie));
    }
    let routine = parse_required_hex(target.entry, "callback routine")?;
    Ok((kind, routine, 0))
}

pub(super) fn kernel_table_offset_modules(table: KernelTable) -> &'static [u32] {
    use opensysview_proto::offset_module;
    match table {
        KernelTable::Hotkeys
        | KernelTable::GuiMessageHooks
        | KernelTable::GuiEventHooks
        | KernelTable::GuiWindowTimers => &[offset_module::WIN32KFULL],
        KernelTable::GuiHandles => &[offset_module::WIN32KFULL, offset_module::WIN32KBASE],
        KernelTable::NotifyCallbacks
        | KernelTable::ObjectCallbacks
        | KernelTable::NotifyFilters
        | KernelTable::NotifyTimers
        | KernelTable::NotifyWorkers
        | KernelTable::Ssdt
        | KernelTable::ShadowSsdt => &[offset_module::NTOSKRNL],
        KernelTable::NotifyMinifilters | KernelTable::MinifilterOperations => {
            &[offset_module::FLTMGR]
        }
        KernelTable::DebugCallbacks | KernelTable::DebugExceptions => {
            &[offset_module::NTOSKRNL, offset_module::NDIS]
        }
        KernelTable::WfpCallouts => &[offset_module::NETIO],
        KernelTable::Ndis => &[offset_module::NDIS],
        _ => &[],
    }
}

pub(super) fn ensure_kernel_table_offsets(table: KernelTable) -> Result<(), KernelError> {
    for module_id in kernel_table_offset_modules(table) {
        crate::windows::kernel::offsets::ensure_module_offsets(*module_id)?;
    }
    Ok(())
}

pub(super) fn kernel_table_id(table: KernelTable) -> Option<u32> {
    use opensysview_proto::table_id;
    Some(match table {
        KernelTable::Idt => table_id::IDT,
        KernelTable::Gdt => table_id::GDT,
        KernelTable::Ssdt => table_id::SSDT,
        KernelTable::ShadowSsdt => table_id::SHADOW_SSDT,
        KernelTable::NotifyMinifilters => table_id::NOTIFY_MINIFILTERS,
        KernelTable::MinifilterOperations => table_id::MINIFILTER_OPERATIONS,
        KernelTable::NotifyCallbacks => table_id::NOTIFY_CALLBACKS,
        KernelTable::ObjectCallbacks => table_id::OBJECT_CALLBACKS,
        KernelTable::NotifyFilters => table_id::NOTIFY_FILTERS,
        KernelTable::NotifyTimers => table_id::NOTIFY_TIMERS,
        KernelTable::NotifyWorkers => table_id::NOTIFY_WORKERS,
        KernelTable::DebugCallbacks => table_id::DEBUG_CALLBACKS,
        KernelTable::DebugExceptions => table_id::DEBUG_EXCEPTIONS,
        KernelTable::Hotkeys => table_id::HOTKEYS,
        KernelTable::GuiMessageHooks => table_id::GUI_MESSAGE_HOOKS,
        KernelTable::GuiEventHooks => table_id::GUI_EVENT_HOOKS,
        KernelTable::GuiWindowTimers => table_id::GUI_WINDOW_TIMERS,
        KernelTable::GuiHandles => table_id::GUI_HANDLES,
        KernelTable::WfpCallouts => table_id::WFP_CALLOUTS,
        KernelTable::Ndis => table_id::NDIS,
        KernelTable::SystemHandles => table_id::SYSTEM_HANDLES,
        KernelTable::Afd => table_id::AFD,
        KernelTable::Tdx => table_id::TDX,
        KernelTable::NsiProxy => table_id::NSI_PROXY,
        KernelTable::Tcpip => table_id::TCPIP,
        _ => return None,
    })
}

