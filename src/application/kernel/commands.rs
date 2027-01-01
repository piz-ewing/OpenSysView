//! Typed kernel command payloads and boundary adapters.
//!
//! UI and MCP adapters construct these values from shared column schemas or
//! named parameters. Nothing below the boundary stores or forwards positional
//! `cells` vectors.

use crate::windows::kernel::driver_control::{
    DebugCallbackKind, DriverControl, GuiHookKind, GuiHookTarget, KernelTable, KernelTimerKind,
    KernelCallbackTarget, NotifyAction, NotifyCallbackKind, NotifyFilterKind,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NotifyActionPayload {
    Callback {
        entry: String,
        callback_kind: NotifyCallbackKind,
        cookie: Option<u64>,
    },
    DebugCallback {
        address: String,
        callback_kind: DebugCallbackKind,
    },
    ExceptionCallback {
        address: String,
    },
    DeleteFilter {
        object_name: String,
        filter_kind: NotifyFilterKind,
        driver_path: String,
        driver_object: String,
    },
    Minifilter {
        name: String,
        driver_path: String,
        filter_object: String,
    },
    Timer {
        callback_entry: String,
        timer_kind: KernelTimerKind,
        timer_object: String,
        dpc_object: String,
    },
    Hotkey {
        name: String,
        hotkey: String,
        object_address: String,
        hotkey_id: String,
        handle: String,
    },
    WfpCallout {
        callout_id: String,
        callout_object: String,
        driver_path: String,
    },
    ObjectCallback {
        handle: String,
        entry: String,
    },
    NdisFilter {
        block_type: String,
        block_address: String,
        driver_path: String,
    },
}

#[derive(Clone, Debug, Default)]
pub(crate) struct NotifyActionFields {
    pub entry: String,
    pub callback_type: String,
    pub cookie: Option<String>,
    pub address: String,
    pub object_name: String,
    pub filter_type: String,
    pub driver_path: String,
    pub driver_object: String,
    pub name: String,
    pub filter_object: String,
    pub timer_type: String,
    pub timer_object: String,
    pub dpc_object: String,
    pub hotkey: String,
    pub object_address: String,
    pub hotkey_id: String,
    pub handle: String,
    pub callout_id: String,
    pub callout_object: String,
    pub block_type: String,
    pub block_address: String,
}

impl NotifyActionPayload {
    pub(crate) fn from_named(
        action: NotifyAction,
        fields: &NotifyActionFields,
    ) -> Result<Self, crate::application::error::KernelError> {
        let payload = match action {
            NotifyAction::RemoveCallback
            | NotifyAction::DisableCallback
            | NotifyAction::EnableCallback => {
                let callback_kind = NotifyCallbackKind::from_label(&fields.callback_type)?;
                let cookie = if callback_kind == NotifyCallbackKind::Registry {
                    let raw = fields.cookie.as_deref().unwrap_or("");
                    Some(
                        crate::domain::common::parse_hex_u64(raw)
                            .filter(|cookie| *cookie != 0)
                            .ok_or_else(|| {
                                crate::application::error::KernelError::Protocol(
                                    "missing registry callback cookie".into(),
                                )
                            })?,
                    )
                } else {
                    None
                };
                Self::Callback {
                    entry: fields.entry.clone(),
                    callback_kind,
                    cookie,
                }
            }
            NotifyAction::RemoveDebugCallback => Self::DebugCallback {
                address: fields.address.clone(),
                callback_kind: DebugCallbackKind::from_label(&fields.callback_type)?,
            },
            NotifyAction::RemoveExceptionCallback => Self::ExceptionCallback {
                address: fields.address.clone(),
            },
            NotifyAction::DeleteFilter => Self::DeleteFilter {
                object_name: fields.object_name.clone(),
                filter_kind: NotifyFilterKind::from_label(&fields.filter_type)?,
                driver_path: fields.driver_path.clone(),
                driver_object: fields.driver_object.clone(),
            },
            NotifyAction::DisableMinifilter | NotifyAction::EnableMinifilter => {
                Self::Minifilter {
                    name: fields.name.clone(),
                    driver_path: fields.driver_path.clone(),
                    filter_object: fields.filter_object.clone(),
                }
            }
            NotifyAction::RemoveTimer => Self::Timer {
                callback_entry: fields.entry.clone(),
                timer_kind: KernelTimerKind::from_label(&fields.timer_type)?,
                timer_object: fields.timer_object.clone(),
                dpc_object: fields.dpc_object.clone(),
            },
            NotifyAction::RemoveHotkey => Self::Hotkey {
                name: fields.name.clone(),
                hotkey: fields.hotkey.clone(),
                object_address: fields.object_address.clone(),
                hotkey_id: fields.hotkey_id.clone(),
                handle: fields.handle.clone(),
            },
            NotifyAction::DisableWfpCallout
            | NotifyAction::EnableWfpCallout
            | NotifyAction::DeleteWfpCallout => Self::WfpCallout {
                callout_id: fields.callout_id.clone(),
                callout_object: fields.callout_object.clone(),
                driver_path: fields.driver_path.clone(),
            },
            NotifyAction::RemoveObjectCallback
            | NotifyAction::DisableObjectCallback
            | NotifyAction::EnableObjectCallback => Self::ObjectCallback {
                handle: fields.handle.clone(),
                entry: fields.entry.clone(),
            },
            NotifyAction::DisableNdisFilter | NotifyAction::EnableNdisFilter => {
                Self::NdisFilter {
                    block_type: fields.block_type.clone(),
                    block_address: fields.block_address.clone(),
                    driver_path: fields.driver_path.clone(),
                }
            }
        };
        if !payload.matches(action) {
            return Err(crate::application::error::KernelError::Protocol(
                "notify payload mismatch".into(),
            ));
        }
        Ok(payload)
    }

    pub(crate) fn matches(&self, action: NotifyAction) -> bool {
        match (action, self) {
            (
                NotifyAction::RemoveCallback
                | NotifyAction::DisableCallback
                | NotifyAction::EnableCallback,
                Self::Callback { .. },
            )
            | (NotifyAction::RemoveDebugCallback, Self::DebugCallback { .. })
            | (NotifyAction::RemoveExceptionCallback, Self::ExceptionCallback { .. })
            | (NotifyAction::DeleteFilter, Self::DeleteFilter { .. })
            | (
                NotifyAction::DisableMinifilter | NotifyAction::EnableMinifilter,
                Self::Minifilter { .. },
            )
            | (NotifyAction::RemoveTimer, Self::Timer { .. })
            | (NotifyAction::RemoveHotkey, Self::Hotkey { .. })
            | (
                NotifyAction::DisableWfpCallout
                | NotifyAction::EnableWfpCallout
                | NotifyAction::DeleteWfpCallout,
                Self::WfpCallout { .. },
            )
            | (
                NotifyAction::RemoveObjectCallback
                | NotifyAction::DisableObjectCallback
                | NotifyAction::EnableObjectCallback,
                Self::ObjectCallback { .. },
            )
            | (
                NotifyAction::DisableNdisFilter | NotifyAction::EnableNdisFilter,
                Self::NdisFilter { .. },
            ) => true,
            _ => false,
        }
    }

    pub(crate) fn detail(&self, action: NotifyAction) -> String {
        let join = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.trim())
                .filter(|value| !value.is_empty() && *value != "-")
                .collect::<Vec<_>>()
                .join(" / ")
        };
        match (action, self) {
            (
                NotifyAction::RemoveCallback
                | NotifyAction::DisableCallback
                | NotifyAction::EnableCallback,
                Self::Callback {
                    entry,
                    callback_kind,
                    ..
                },
            ) => join(&[entry, callback_kind.label()]),
            (
                NotifyAction::RemoveDebugCallback,
                Self::DebugCallback {
                    address,
                    callback_kind,
                },
            ) => join(&[
                address,
                match callback_kind {
                    DebugCallbackKind::BugCheck => "BugCheck",
                    DebugCallbackKind::BugCheckReason => "BugCheckReason",
                },
            ]),
            (NotifyAction::RemoveExceptionCallback, Self::ExceptionCallback { address }) => {
                address.clone()
            }
            (NotifyAction::DeleteFilter, Self::DeleteFilter { object_name, .. }) => {
                object_name.clone()
            }
            (
                NotifyAction::DisableMinifilter | NotifyAction::EnableMinifilter,
                Self::Minifilter { name, .. },
            ) => name.clone(),
            (NotifyAction::RemoveTimer, Self::Timer { callback_entry, timer_object, .. }) => {
                join(&[callback_entry, timer_object])
            }
            (NotifyAction::RemoveHotkey, Self::Hotkey { hotkey, .. }) => hotkey.clone(),
            (
                NotifyAction::DisableWfpCallout
                | NotifyAction::EnableWfpCallout
                | NotifyAction::DeleteWfpCallout,
                Self::WfpCallout {
                    callout_id,
                    callout_object,
                    ..
                },
            ) => join(&[callout_id, callout_object]),
            (
                NotifyAction::RemoveObjectCallback
                | NotifyAction::DisableObjectCallback
                | NotifyAction::EnableObjectCallback,
                Self::ObjectCallback { handle, entry },
            ) => join(&[handle, entry]),
            (
                NotifyAction::DisableNdisFilter | NotifyAction::EnableNdisFilter,
                Self::NdisFilter {
                    block_type,
                    block_address,
                    driver_path,
                },
            ) => join(&[block_type, block_address, driver_path]),
            _ => String::new(),
        }
    }

    pub(crate) fn apply(&self, action: NotifyAction) -> Result<(), crate::application::error::KernelError> {
        use crate::windows::kernel::driver_control::KernelCallbackAction;
        let mismatch = || {
            crate::application::error::KernelError::Protocol("notify payload mismatch".into())
        };
        crate::windows::kernel::driver_control::with_driver(|driver: &dyn DriverControl| {
            match (action, self) {
                (
                    NotifyAction::RemoveCallback,
                    Self::Callback {
                        entry,
                        callback_kind,
                        cookie,
                    },
                ) => driver.modify_kernel_callback(
                    KernelCallbackAction::Remove,
                    &KernelCallbackTarget {
                        kind: *callback_kind,
                        entry,
                        cookie: *cookie,
                    },
                ),
                (
                    NotifyAction::DisableCallback,
                    Self::Callback {
                        entry,
                        callback_kind,
                        cookie,
                    },
                ) => driver.modify_kernel_callback(
                    KernelCallbackAction::Disable,
                    &KernelCallbackTarget {
                        kind: *callback_kind,
                        entry,
                        cookie: *cookie,
                    },
                ),
                (
                    NotifyAction::EnableCallback,
                    Self::Callback {
                        entry,
                        callback_kind,
                        cookie,
                    },
                ) => driver.modify_kernel_callback(
                    KernelCallbackAction::Enable,
                    &KernelCallbackTarget {
                        kind: *callback_kind,
                        entry,
                        cookie: *cookie,
                    },
                ),
                (
                    NotifyAction::RemoveDebugCallback,
                    Self::DebugCallback {
                        address,
                        callback_kind,
                    },
                ) => driver.remove_debug_callback(address, *callback_kind),
                (NotifyAction::RemoveExceptionCallback, Self::ExceptionCallback { address }) => {
                    driver.remove_exception_callback(address)
                }
                (
                    NotifyAction::DeleteFilter,
                    Self::DeleteFilter {
                        object_name,
                        filter_kind,
                        driver_path,
                        driver_object,
                    },
                ) => driver.delete_notify_filter(
                    object_name,
                    *filter_kind,
                    driver_path,
                    driver_object,
                ),
                (
                    NotifyAction::DisableMinifilter,
                    Self::Minifilter {
                        name,
                        driver_path,
                        filter_object,
                    },
                ) => driver.set_minifilter_enabled(name, driver_path, filter_object, false),
                (
                    NotifyAction::EnableMinifilter,
                    Self::Minifilter {
                        name,
                        driver_path,
                        filter_object,
                    },
                ) => driver.set_minifilter_enabled(name, driver_path, filter_object, true),
                (
                    NotifyAction::RemoveTimer,
                    Self::Timer {
                        callback_entry,
                        timer_kind,
                        timer_object,
                        dpc_object,
                    },
                ) => driver.remove_kernel_timer(
                    callback_entry,
                    *timer_kind,
                    timer_object,
                    dpc_object,
                ),
                (
                    NotifyAction::RemoveHotkey,
                    Self::Hotkey {
                        name,
                        hotkey,
                        object_address,
                        hotkey_id,
                        handle,
                    },
                ) => driver.delete_kernel_hotkey(name, hotkey, object_address, hotkey_id, handle),
                (
                    NotifyAction::DisableWfpCallout,
                    Self::WfpCallout {
                        callout_id,
                        callout_object,
                        driver_path,
                    },
                ) => driver.set_wfp_callout_enabled(callout_id, callout_object, driver_path, false),
                (
                    NotifyAction::EnableWfpCallout,
                    Self::WfpCallout {
                        callout_id,
                        callout_object,
                        driver_path,
                    },
                ) => driver.set_wfp_callout_enabled(callout_id, callout_object, driver_path, true),
                (
                    NotifyAction::DeleteWfpCallout,
                    Self::WfpCallout {
                        callout_id,
                        callout_object,
                        driver_path,
                    },
                ) => driver.delete_wfp_callout(callout_id, callout_object, driver_path),
                (NotifyAction::RemoveObjectCallback, Self::ObjectCallback { handle, entry }) => {
                    driver.remove_object_callback(handle, entry)
                }
                (NotifyAction::DisableObjectCallback, Self::ObjectCallback { handle, .. }) => {
                    driver.set_object_callback_enabled(handle, false)
                }
                (NotifyAction::EnableObjectCallback, Self::ObjectCallback { handle, .. }) => {
                    driver.set_object_callback_enabled(handle, true)
                }
                (
                    NotifyAction::DisableNdisFilter,
                    Self::NdisFilter {
                        block_type,
                        block_address,
                        driver_path,
                    },
                ) => driver.set_ndis_filter_bypassed(
                    block_type,
                    block_address,
                    driver_path,
                    true,
                ),
                (
                    NotifyAction::EnableNdisFilter,
                    Self::NdisFilter {
                        block_type,
                        block_address,
                        driver_path,
                    },
                ) => driver.set_ndis_filter_bypassed(
                    block_type,
                    block_address,
                    driver_path,
                    false,
                ),
                _ => Err(mismatch()),
            }
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuiHookSpec {
    pub kind: GuiHookKind,
    pub handle: String,
    pub hook_type: String,
    pub event_min: String,
    pub event_max: String,
    pub address: String,
    pub module: String,
    pub pid: String,
    pub thread_id: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct GuiHookFields {
    pub handle: String,
    pub hook_type: String,
    pub event_min: String,
    pub event_max: String,
    pub address: String,
    pub module: String,
    pub pid: String,
    pub thread_id: String,
}

impl GuiHookSpec {
    pub(crate) fn from_named(kind: GuiHookKind, fields: &GuiHookFields) -> Self {
        Self {
            kind,
            handle: fields.handle.trim().to_owned(),
            hook_type: if kind == GuiHookKind::Event {
                "event".to_owned()
            } else {
                fields.hook_type.trim().to_owned()
            },
            event_min: if kind == GuiHookKind::Event {
                fields.event_min.trim().to_owned()
            } else {
                String::new()
            },
            event_max: if kind == GuiHookKind::Event {
                fields.event_max.trim().to_owned()
            } else {
                String::new()
            },
            address: fields.address.trim().to_owned(),
            module: fields.module.trim().to_owned(),
            pid: fields.pid.trim().to_owned(),
            thread_id: fields.thread_id.trim().to_owned(),
        }
    }

    pub(crate) fn as_target(&self) -> GuiHookTarget<'_> {
        GuiHookTarget {
            kind: self.kind,
            handle: &self.handle,
            hook_type: &self.hook_type,
            event_min: &self.event_min,
            event_max: &self.event_max,
            address: &self.address,
            module: &self.module,
            pid: &self.pid,
            thread_id: &self.thread_id,
        }
    }

    pub(crate) fn detail(&self) -> String {
        [self.handle.as_str(), self.module.as_str()]
            .into_iter()
            .filter(|value| !value.is_empty() && *value != "-")
            .collect::<Vec<_>>()
            .join(" / ")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetworkDispatchTarget {
    pub function_code: String,
    pub driver: String,
    pub pointer: String,
    pub slot: String,
}

impl NetworkDispatchTarget {
    pub(crate) fn detail(&self) -> String {
        format!("{} / {}", self.driver, self.function_code)
    }
}

pub(crate) fn apply_network_dispatch(
    table: KernelTable,
    target: &NetworkDispatchTarget,
    enabled: bool,
) -> Result<(), crate::application::error::KernelError> {
    crate::windows::kernel::driver_control::with_driver(|driver| {
        driver.set_network_dispatch_enabled(
            table,
            &target.driver,
            &target.function_code,
            &target.pointer,
            &target.slot,
            enabled,
        )
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NdisPropertiesFields {
    pub block_type: String,
    pub block_address: String,
    pub next_block: String,
    pub related_block_object: String,
    pub driver_path: String,
    pub status: String,
    pub interface_index: String,
    pub name: String,
}

pub(crate) fn apply_gui_hook_removal(
    spec: &GuiHookSpec,
) -> Result<(), crate::application::error::KernelError> {
    let target = spec.as_target();
    crate::windows::kernel::driver_control::with_driver(|driver| driver.remove_gui_hook(&target))
}
