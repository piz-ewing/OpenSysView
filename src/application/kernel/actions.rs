//! 内核/回调/GUI Hook 控制的共享动作适配器，供 App 异步任务与 MCP 工具复用。

use crate::application::error::KernelError;
use crate::windows::kernel::driver_control::{
    DriverControl, GuiHookKind, GuiHookTarget, KernelCallbackAction, KernelTable, NotifyAction,
};

/// 统一通过驱动生命周期入口执行内核控制动作。
pub(crate) fn with_kernel_driver<R>(
    f: impl FnOnce(&dyn DriverControl) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    crate::windows::kernel::driver_control::call_driver(f)
}

fn cell(cells: &[String], index: usize) -> &str {
    cells.get(index).map(String::as_str).unwrap_or("").trim()
}

pub(crate) fn dispatch_table_for_host(host: &str) -> Option<KernelTable> {
    match host {
        "table-afd" => Some(KernelTable::Afd),
        "table-tdx" => Some(KernelTable::Tdx),
        "table-nsiproxy" => Some(KernelTable::NsiProxy),
        "table-tcpip" => Some(KernelTable::Tcpip),
        _ => None,
    }
}

pub(crate) fn apply_notify_action(
    action: NotifyAction,
    cells: &[String],
) -> Result<(), KernelError> {
    let get = |index: usize| cell(cells, index);
    with_kernel_driver(|driver| match action {
        NotifyAction::RemoveCallback => {
            driver.modify_kernel_callback(KernelCallbackAction::Remove, get(0), get(1), get(5))
        }
        NotifyAction::RemoveDebugCallback => driver.remove_debug_callback(get(0), get(1)),
        NotifyAction::RemoveExceptionCallback => driver.remove_exception_callback(get(0)),
        NotifyAction::DisableCallback => {
            driver.modify_kernel_callback(KernelCallbackAction::Disable, get(0), get(1), get(5))
        }
        NotifyAction::EnableCallback => {
            driver.modify_kernel_callback(KernelCallbackAction::Enable, get(0), get(1), get(5))
        }
        NotifyAction::DeleteFilter => driver.delete_notify_filter(get(0), get(1), get(2), get(3)),
        NotifyAction::DisableMinifilter => {
            driver.set_minifilter_enabled(get(0), get(2), get(5), false)
        }
        NotifyAction::EnableMinifilter => {
            driver.set_minifilter_enabled(get(0), get(2), get(5), true)
        }
        NotifyAction::RemoveTimer => driver.remove_kernel_timer(get(0), get(1), get(6), get(5)),
        NotifyAction::RemoveHotkey => {
            driver.delete_kernel_hotkey(get(0), get(2), get(5), get(6), get(7))
        }
        NotifyAction::DisableWfpCallout => {
            driver.set_wfp_callout_enabled(get(0), get(1), get(5), false)
        }
        NotifyAction::EnableWfpCallout => {
            driver.set_wfp_callout_enabled(get(0), get(1), get(5), true)
        }
        NotifyAction::DeleteWfpCallout => driver.delete_wfp_callout(get(0), get(1), get(5)),
    })
}

pub(crate) fn apply_network_dispatch(
    table: KernelTable,
    cells: &[String],
    enabled: bool,
) -> Result<(), KernelError> {
    with_kernel_driver(|driver| {
        driver.set_network_dispatch_enabled(
            table,
            cell(cells, 2),
            cell(cells, 0),
            cell(cells, 1),
            cell(cells, 3),
            enabled,
        )
    })
}

pub(crate) fn build_gui_hook_target(kind: GuiHookKind, cells: &[String]) -> GuiHookTarget<'_> {
    let get = |index: usize| cell(cells, index);
    match kind {
        GuiHookKind::Message | GuiHookKind::WindowTimer => GuiHookTarget {
            kind,
            handle: get(0),
            hook_type: get(1),
            event_min: "",
            event_max: "",
            address: get(3),
            module: get(4),
            pid: get(5),
            thread_id: get(6),
        },
        GuiHookKind::Event => GuiHookTarget {
            kind,
            handle: get(0),
            hook_type: "event",
            event_min: get(1),
            event_max: get(2),
            address: get(4),
            module: get(5),
            pid: get(6),
            thread_id: get(7),
        },
    }
}

pub(crate) fn apply_remove_gui_hook(
    kind: GuiHookKind,
    cells: &[String],
) -> Result<(), KernelError> {
    let target = build_gui_hook_target(kind, cells);
    with_kernel_driver(|driver| driver.remove_gui_hook(&target))
}
