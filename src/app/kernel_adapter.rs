//! UI table row adapters for kernel commands.
//!
//! Positional table cells stop here. Column positions come from
//! `domain::kernel_columns`, which is verified against `tables.json` in tests.

use crate::application::error::KernelError;
use crate::application::kernel::commands::{
    GuiHookFields, GuiHookSpec, NetworkDispatchTarget, NdisPropertiesFields,
    NotifyActionFields, NotifyActionPayload,
};
use crate::domain::kernel_columns::{
    debug_callbacks, debug_exceptions, gui_event_hooks, gui_message_hooks, gui_window_timers,
    hotkeys, ndis, net_dispatch, notify_callbacks, notify_filters, notify_minifilters,
    notify_timers, object_callbacks, wfp_callouts,
};
use crate::windows::kernel::driver_control::{GuiHookKind, NotifyAction};

fn cell(cells: &[String], index: usize) -> String {
    cells
        .get(index)
        .map(|value| value.trim().to_owned())
        .unwrap_or_default()
}

fn parse_cookie_from_extra(extra: &str) -> Option<u64> {
    let lower = extra.to_ascii_lowercase();
    let index = lower.find("cookie=0x")?;
    let rest = &extra[index + "cookie=0x".len()..];
    let end = rest
        .find(|character: char| !character.is_ascii_hexdigit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    u64::from_str_radix(&rest[..end], 16).ok().filter(|cookie| *cookie != 0)
}

pub(crate) fn notify_action_payload(
    action: NotifyAction,
    cells: &[String],
) -> Result<NotifyActionPayload, KernelError> {
    let mut fields = NotifyActionFields::default();
    match action {
        NotifyAction::RemoveCallback
        | NotifyAction::DisableCallback
        | NotifyAction::EnableCallback => {
            fields.entry = cell(cells, notify_callbacks::ENTRY);
            fields.callback_type = cell(cells, notify_callbacks::KIND);
            let extra = cell(cells, notify_callbacks::EXTRA);
            fields.cookie = parse_cookie_from_extra(&extra).map(|cookie| format!("0x{cookie:X}"));
        }
        NotifyAction::RemoveDebugCallback => {
            fields.address = cell(cells, debug_callbacks::ENTRY);
            fields.callback_type = cell(cells, debug_callbacks::KIND);
        }
        NotifyAction::RemoveExceptionCallback => {
            fields.address = cell(cells, debug_exceptions::ENTRY);
        }
        NotifyAction::DeleteFilter => {
            fields.object_name = cell(cells, notify_filters::OBJECT_NAME);
            fields.filter_type = cell(cells, notify_filters::KIND);
            fields.driver_path = cell(cells, notify_filters::DRIVER_PATH);
            fields.driver_object = cell(cells, notify_filters::DRIVER_OBJECT);
        }
        NotifyAction::DisableMinifilter | NotifyAction::EnableMinifilter => {
            fields.name = cell(cells, notify_minifilters::NAME);
            fields.driver_path = cell(cells, notify_minifilters::DRIVER_PATH);
            fields.filter_object = cell(cells, notify_minifilters::FILTER_OBJECT);
        }
        NotifyAction::RemoveTimer => {
            fields.entry = cell(cells, notify_timers::ENTRY);
            fields.timer_type = cell(cells, notify_timers::KIND);
            fields.timer_object = cell(cells, notify_timers::TIMER_OBJECT);
            fields.dpc_object = cell(cells, notify_timers::DPC_OBJECT);
        }
        NotifyAction::RemoveHotkey => {
            fields.name = cell(cells, hotkeys::NAME);
            fields.hotkey = cell(cells, hotkeys::HOTKEY);
            fields.object_address = cell(cells, hotkeys::OBJECT_ADDRESS);
            fields.hotkey_id = cell(cells, hotkeys::HOTKEY_ID);
            fields.handle = cell(cells, hotkeys::HANDLE);
        }
        NotifyAction::DisableWfpCallout
        | NotifyAction::EnableWfpCallout
        | NotifyAction::DeleteWfpCallout => {
            fields.callout_id = cell(cells, wfp_callouts::CALLOUT_ID);
            fields.callout_object = cell(cells, wfp_callouts::CALLOUT_OBJECT);
            fields.driver_path = cell(cells, wfp_callouts::DRIVER_PATH);
        }
        NotifyAction::RemoveObjectCallback
        | NotifyAction::DisableObjectCallback
        | NotifyAction::EnableObjectCallback => {
            fields.handle = cell(cells, object_callbacks::REGISTRATION);
            fields.entry = cell(cells, object_callbacks::ENTRY);
        }
        NotifyAction::DisableNdisFilter | NotifyAction::EnableNdisFilter => {
            fields.block_type = cell(cells, ndis::BLOCK_TYPE);
            fields.block_address = cell(cells, ndis::BLOCK_ADDRESS);
            fields.driver_path = cell(cells, ndis::DRIVER_PATH);
        }
    }
    NotifyActionPayload::from_named(action, &fields)
}

pub(crate) fn gui_hook_spec(kind: GuiHookKind, cells: &[String]) -> GuiHookSpec {
    let mut fields = GuiHookFields::default();
    match kind {
        GuiHookKind::Message => {
            fields.handle = cell(cells, gui_message_hooks::HANDLE);
            fields.hook_type = cell(cells, gui_message_hooks::KIND);
            fields.address = cell(cells, gui_message_hooks::ADDRESS);
            fields.module = cell(cells, gui_message_hooks::MODULE);
            fields.pid = cell(cells, gui_message_hooks::PID);
            fields.thread_id = cell(cells, gui_message_hooks::THREAD_ID);
        }
        GuiHookKind::Event => {
            fields.handle = cell(cells, gui_event_hooks::HANDLE);
            fields.event_min = cell(cells, gui_event_hooks::EVENT_MIN);
            fields.event_max = cell(cells, gui_event_hooks::EVENT_MAX);
            fields.address = cell(cells, gui_event_hooks::ADDRESS);
            fields.module = cell(cells, gui_event_hooks::MODULE);
            fields.pid = cell(cells, gui_event_hooks::PID);
            fields.thread_id = cell(cells, gui_event_hooks::THREAD_ID);
        }
        GuiHookKind::WindowTimer => {
            fields.handle = cell(cells, gui_window_timers::TIMER_OBJECT);
            fields.hook_type = cell(cells, gui_window_timers::INTERVAL);
            fields.address = cell(cells, gui_window_timers::ADDRESS);
            fields.module = cell(cells, gui_window_timers::MODULE);
            fields.pid = cell(cells, gui_window_timers::PID);
            fields.thread_id = cell(cells, gui_window_timers::THREAD_ID);
        }
    }
    GuiHookSpec::from_named(kind, &fields)
}

pub(crate) fn network_dispatch_target(cells: &[String]) -> NetworkDispatchTarget {
    NetworkDispatchTarget {
        function_code: cell(cells, net_dispatch::FUNCTION_CODE),
        driver: cell(cells, net_dispatch::DRIVER_PATH),
        pointer: cell(cells, net_dispatch::ADDRESS),
        slot: cell(cells, net_dispatch::ADDRESS_REFERENCE),
    }
}

pub(crate) fn ndis_properties_fields(cells: &[String]) -> NdisPropertiesFields {
    NdisPropertiesFields {
        block_type: cell(cells, ndis::BLOCK_TYPE),
        block_address: cell(cells, ndis::BLOCK_ADDRESS),
        next_block: cell(cells, ndis::NEXT_BLOCK),
        related_block_object: cell(cells, ndis::RELATED_BLOCK_OBJECT),
        driver_path: cell(cells, ndis::DRIVER_PATH),
        status: cell(cells, ndis::STATUS),
        interface_index: cell(cells, ndis::INTERFACE_INDEX),
        name: cell(cells, ndis::NAME),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::kernel::driver_control::NotifyCallbackKind;

    fn row(len: usize, values: &[(usize, &str)]) -> Vec<String> {
        let mut cells = vec![String::new(); len];
        for (index, value) in values {
            cells[*index] = (*value).to_owned();
        }
        cells
    }

    #[test]
    fn notify_callback_adapter_uses_shared_columns() {
        let cells = row(
            notify_callbacks::HEADERS.len(),
            &[
                (notify_callbacks::ENTRY, "0xFFFF800012345678"),
                (notify_callbacks::KIND, "ProcessNotify"),
                (notify_callbacks::EXTRA, "-"),
            ],
        );
        let payload = notify_action_payload(NotifyAction::RemoveCallback, &cells).unwrap();
        assert_eq!(
            payload,
            NotifyActionPayload::Callback {
                entry: "0xFFFF800012345678".to_owned(),
                callback_kind: NotifyCallbackKind::Process,
                cookie: None,
            }
        );
    }

    #[test]
    fn registry_callback_adapter_extracts_cookie_at_edge() {
        let cells = row(
            notify_callbacks::HEADERS.len(),
            &[
                (notify_callbacks::ENTRY, "-"),
                (notify_callbacks::KIND, "RegistryNotify"),
                (notify_callbacks::EXTRA, "Altitude=385200 Cookie=0xABC"),
            ],
        );
        let payload = notify_action_payload(NotifyAction::EnableCallback, &cells).unwrap();
        assert_eq!(
            payload,
            NotifyActionPayload::Callback {
                entry: "-".to_owned(),
                callback_kind: NotifyCallbackKind::Registry,
                cookie: Some(0xABC),
            }
        );
        let missing = row(
            notify_callbacks::HEADERS.len(),
            &[
                (notify_callbacks::KIND, "RegistryNotify"),
                (notify_callbacks::EXTRA, "Altitude=385200"),
            ],
        );
        assert!(notify_action_payload(NotifyAction::RemoveCallback, &missing).is_err());
    }

    #[test]
    fn gui_and_network_adapters_follow_table_layout() {
        let message = row(
            gui_message_hooks::HEADERS.len(),
            &[
                (gui_message_hooks::HANDLE, "0x10"),
                (gui_message_hooks::KIND, "WH_KEYBOARD"),
                (gui_message_hooks::MODULE, "user32.dll"),
                (gui_message_hooks::PID, "42"),
            ],
        );
        let spec = gui_hook_spec(GuiHookKind::Message, &message);
        assert_eq!(spec.handle, "0x10");
        assert_eq!(spec.hook_type, "WH_KEYBOARD");
        assert_eq!(spec.module, "user32.dll");
        assert_eq!(spec.pid, "42");

        let event = row(
            gui_event_hooks::HEADERS.len(),
            &[
                (gui_event_hooks::HANDLE, "0x20"),
                (gui_event_hooks::EVENT_MIN, "0x0001"),
                (gui_event_hooks::EVENT_MAX, "0x0002"),
                (gui_event_hooks::MODULE, "user32.dll"),
            ],
        );
        let spec = gui_hook_spec(GuiHookKind::Event, &event);
        assert_eq!(
            (spec.event_min.as_str(), spec.event_max.as_str()),
            ("0x0001", "0x0002")
        );

        let dispatch = row(
            net_dispatch::HEADERS.len(),
            &[
                (net_dispatch::FUNCTION_CODE, "IRP_MJ_CREATE"),
                (net_dispatch::ADDRESS, "0x1000"),
                (net_dispatch::DRIVER_PATH, r"\Driver\afd"),
                (net_dispatch::ADDRESS_REFERENCE, "0x2000"),
            ],
        );
        let target = network_dispatch_target(&dispatch);
        assert_eq!(target.function_code, "IRP_MJ_CREATE");
        assert_eq!(target.driver, r"\Driver\afd");
        assert_eq!(target.pointer, "0x1000");
        assert_eq!(target.slot, "0x2000");
    }

    #[test]
    fn ndis_properties_adapter_matches_table_columns() {
        let cells = row(
            ndis::HEADERS.len(),
            &[
                (ndis::BLOCK_TYPE, "LWF Filter Block"),
                (ndis::BLOCK_ADDRESS, "0xFFFF800000001000"),
                (ndis::NEXT_BLOCK, "-"),
                (ndis::RELATED_BLOCK_OBJECT, "-"),
                (ndis::DRIVER_PATH, r"\SystemRoot\System32\drivers\foo.sys"),
                (ndis::STATUS, "Running"),
                (ndis::INTERFACE_INDEX, "7"),
                (ndis::NAME, "foo"),
            ],
        );
        let fields = ndis_properties_fields(&cells);
        assert_eq!(fields.block_type, "LWF Filter Block");
        assert_eq!(fields.block_address, "0xFFFF800000001000");
        assert_eq!(fields.interface_index, "7");
        assert_eq!(fields.name, "foo");
    }
}
