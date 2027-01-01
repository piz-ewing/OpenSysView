//! Page-bound modal form dialogs rendered inside the host window.

use super::*;

const PAGE_DIALOG_KEY: &str = "opensysview-page-dialog";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PageDialogContext {
    page: usize,
    kernel_tab: usize,
    kernel_north: usize,
}

pub struct PageDialogSlot {
    pub(crate) title: String,
    pub(crate) context: Option<PageDialogContext>,
    pub(crate) dialog: PageDialog,
}

pub enum PageDialog {
    AddAtom {
        name: String,
    },
    EditEnv(EnvEditState),
    HandleAccess(HandleAccessState),
    HandlePermissions(HandlePermissionsState),
    MemoryProtect(MemoryProtectState),
    DumpModulePe(DumpPeState),
    LocateMemory {
        pid: u32,
        addr_input: String,
        error: String,
    },
    EditRoute(EditRouteState),
    EditFirewall(EditFirewallState),
    StorageInput(StorageInputState),
    SelectPid {
        pid_input: String,
        hex: bool,
    },
    WinCheckSec {
        path: String,
        rows: Vec<(String, String, String)>,
    },
    PeDetect {
        path: String,
        rows: Vec<(String, String)>,
    },
    ChooseColumns(Box<ChooseColumnsState>),
    OepCompare {
        pid: u32,
        name: String,
        base: u64,
        comparison: Box<crate::domain::pe_oep::OepComparison>,
    },
}

fn dialog_key(host: cpui::Window) -> (&'static str, cpui::Window) {
    (PAGE_DIALOG_KEY, host)
}

impl App {
    fn main_dialog_context(&self) -> PageDialogContext {
        let kernel_tab = self.kernel_tab;
        PageDialogContext {
            page: self.page,
            kernel_tab,
            kernel_north: self.kernel_north.get(kernel_tab).copied().unwrap_or(0),
        }
    }

    /// Opens or replaces the page-bound form dialog of the current host window.
    pub(crate) fn open_page_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        title: impl Into<String>,
        dialog: PageDialog,
    ) {
        let host = ui.window();
        let context = (host == Window::MAIN).then(|| self.main_dialog_context());
        self.page_dialogs.insert(
            host,
            PageDialogSlot {
                title: title.into(),
                context,
                dialog,
            },
        );
        ui.open_dialog(dialog_key(host));
        ui.request_repaint();
    }

    pub(crate) fn render_page_dialog(&mut self, ui: &mut Ui<'_>) {
        let host = ui.window();
        let key = dialog_key(host);
        let Some(mut slot) = self.page_dialogs.remove(&host) else {
            return;
        };
        if let Some(context) = slot.context
            && context != self.main_dialog_context()
        {
            if ui.is_dialog_open(key) {
                ui.close_dialog(key);
            }
            return;
        }
        if !ui.is_dialog_open(key) {
            ui.open_dialog(key);
        }
        let result = ui
            .dialog(key)
            .title(slot.title.clone())
            .children(|ui| self.render_page_dialog_body(ui, &mut slot.dialog));
        if let Some(close) = result {
            if close || ui.dialog_dismissed(key) {
                ui.close_dialog(key);
            } else if !self.page_dialogs.contains_key(&host) {
                self.page_dialogs.insert(host, slot);
            }
        } else if !ui.dialog_dismissed(key) && !self.page_dialogs.contains_key(&host) {
            // The first frame of a dialog can still be fading in and not draw its body yet.
            self.page_dialogs.insert(host, slot);
        }
    }

    fn render_page_dialog_body(&mut self, ui: &mut Ui<'_>, dialog: &mut PageDialog) -> bool {
        match dialog {
            PageDialog::AddAtom { name } => self.add_atom_dialog(ui, name),
            PageDialog::EditEnv(s) => self.env_edit_dialog(ui, s),
            PageDialog::HandleAccess(s) => self.handle_access_window(ui, s),
            PageDialog::HandlePermissions(s) => self.handle_permissions_window(ui, s),
            PageDialog::MemoryProtect(s) => self.memory_protect_window(ui, s),
            PageDialog::DumpModulePe(s) => self.dump_module_pe_window(ui, s),
            PageDialog::LocateMemory {
                pid,
                addr_input,
                error,
            } => self.locate_memory_dialog(ui, *pid, addr_input, error),
            PageDialog::EditRoute(s) => self.route_dialog(ui, s),
            PageDialog::EditFirewall(s) => self.firewall_dialog(ui, s),
            PageDialog::StorageInput(s) => self.storage_input_dialog(ui, s),
            PageDialog::SelectPid { pid_input, hex } => self.select_pid_dialog(ui, pid_input, hex),
            PageDialog::WinCheckSec { path, rows } => self.winchecksec_dialog(ui, path, rows),
            PageDialog::PeDetect { path, rows } => self.pe_detect_dialog(ui, path, rows),
            PageDialog::ChooseColumns(state) => self.choose_columns_dialog(ui, state),
            PageDialog::OepCompare {
                pid,
                name,
                base,
                comparison,
            } => self.oep_compare_dialog(ui, *pid, name, *base, comparison),
        }
    }

    fn oep_compare_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        name: &str,
        base: u64,
        comparison: &crate::domain::pe_oep::OepComparison,
    ) -> bool {
        use crate::domain::pe_oep::{OepConclusion, section_for_rva};
        let mut close = false;
        let format_bytes = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let conclusion = match comparison.conclusion {
            OepConclusion::Match => t!("oep_match").to_string(),
            OepConclusion::EntryRvaMismatch => t!("oep_rva_diff").to_string(),
            OepConclusion::EntryBytesMismatch => t!("oep_bytes_diff").to_string(),
            OepConclusion::Unreadable => t!("oep_unreadable").to_string(),
        };
        let disk_rva = comparison
            .disk
            .entry_rva
            .map(|rva| format!("0x{rva:X}"))
            .unwrap_or_else(|| "-".into());
        let memory_rva = comparison
            .memory
            .entry_rva
            .map(|rva| format!("0x{rva:X}"))
            .unwrap_or_else(|| "-".into());
        let runtime_entry = comparison
            .memory
            .entry_rva
            .map(|rva| format!("0x{:X}", base.wrapping_add(u64::from(rva))))
            .unwrap_or_else(|| "-".into());
        let section = comparison
            .memory
            .entry_rva
            .and_then(|rva| section_for_rva(&comparison.memory.sections, rva))
            .or_else(|| {
                comparison
                    .disk
                    .entry_rva
                    .and_then(|rva| section_for_rva(&comparison.disk.sections, rva))
            })
            .unwrap_or("-")
            .to_owned();
        let disk_bytes = if let Some(error) = &comparison.disk.bytes_error {
            format!("- ({error})")
        } else if comparison.disk.bytes.is_empty() {
            "-".into()
        } else {
            format_bytes(&comparison.disk.bytes)
        };
        let memory_bytes = if let Some(error) = &comparison.memory.bytes_error {
            format!("- ({error})")
        } else if comparison.memory.bytes.is_empty() {
            "-".into()
        } else {
            format_bytes(&comparison.memory.bytes)
        };
        let row = |ui: &mut Ui<'_>, label: String, value: String, color: Option<cpui::Color>| {
            ui.row().w_fill().gap(8).items_start().children(|ui| {
                ui.text(label).w(150.0);
                if let Some(color) = color {
                    ui.text(value).text_color(color);
                } else {
                    ui.text(value);
                }
            });
        };
        ui.column().w_fill().gap(6).children(|ui| {
            let ok_color = ui.theme().success;
            let warning_color = ui.theme().warning;
            let danger_color = ui.theme().danger;
            ui.text(format!("PID {pid} · {name} @ 0x{base:X}"));
            row(
                ui,
                t!("oep_conclusion").to_string(),
                conclusion,
                Some(match comparison.conclusion {
                    OepConclusion::Match => ok_color,
                    OepConclusion::Unreadable => warning_color,
                    _ => danger_color,
                }),
            );
            row(ui, t!("oep_disk_rva").to_string(), disk_rva, None);
            row(ui, t!("oep_memory_rva").to_string(), memory_rva, None);
            row(ui, t!("oep_runtime_entry").to_string(), runtime_entry, None);
            row(ui, t!("oep_section").to_string(), section, None);
            if let Some(error) = &comparison.disk.error {
                row(
                    ui,
                    t!("oep_disk_error").to_string(),
                    error.clone(),
                    Some(warning_color),
                );
            }
            if let Some(error) = &comparison.memory.error {
                row(
                    ui,
                    t!("oep_memory_error").to_string(),
                    error.clone(),
                    Some(warning_color),
                );
            }
            row(ui, t!("oep_disk_bytes").to_string(), disk_bytes, None);
            row(ui, t!("oep_memory_bytes").to_string(), memory_bytes, None);
            ui.row().w_fill().justify_end().children(|ui| {
                if ui.button(t!("close")).primary().clicked() {
                    close = true;
                }
            });
        });
        close
    }

    fn add_atom_dialog(&mut self, ui: &mut Ui<'_>, name: &mut String) -> bool {
        let mut close = false;

        let mut submit = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("atom_name")).w(80);
            if ui.text_input(name).w_fill().autofocus().submitted() {
                submit = true;
            }
        });
        ui.spacer();
        ui.row().w_fill().justify_end().gap(8).children(|ui| {
            if ui.button(t!("ok")).primary().clicked() {
                submit = true;
            }
            if ui.button(t!("cancel")).clicked() {
                close = true;
            }
        });
        if submit {
            let atom_name = name.trim().to_owned();
            if atom_name.is_empty() {
                log::warn!("Atom name is empty");
                self.notify_toast(Some(ToastMessage::warn(t!("atom_name").to_string())));
            } else {
                let request = crate::application::window::AtomActionRequest::new(
                    crate::application::window::AtomAction::Add(atom_name.clone()),
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "atom",
                    entry: "dialog_confirm",
                });
                if let Some(crate::application::window::AtomActionOutput::Added(atom)) =
                    self.execute_user(Ok(request)).completed()
                {
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {} (0x{:x})",
                        t!("atom_added"),
                        atom_name,
                        atom
                    ))));
                    self.refresh_gui_atoms_now();
                    self.last_refreshed_kernel = None;
                    close = true;
                }
            }
        }

        close
    }

    fn env_edit_dialog(&mut self, ui: &mut Ui<'_>, s: &mut EnvEditState) -> bool {
        let mut close = false;

        ui.column().w_fill().gap(6).children(|ui| {
            ui.text(t!("env_edit_scope_note", pid = s.pid).to_string());
            let mut submit = false;
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("name_2")).w(56);
                submit |= ui
                    .text_input(&mut s.name)
                    .mono()
                    .w_fill()
                    .autofocus()
                    .submitted();
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("value_2")).w(56);
                submit |= ui.text_input(&mut s.value).mono().w_fill().submitted();
            });
            if !s.error.is_empty() {
                let danger = ui.theme().danger;
                ui.text(s.error.as_str()).text_sm().text_color(danger);
            }
            ui.spacer();
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui.button(t!("ok")).primary().clicked() {
                    submit = true;
                }
                if ui.button(t!("cancel")).clicked() {
                    close = true;
                }
            });
            if submit {
                let name = s.name.trim().to_owned();
                let request = crate::application::process::ProcessEnvEditRequest::new(
                    s.pid,
                    s.original_name.clone(),
                    Some(name.clone()),
                    Some(s.value.clone()),
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process_properties",
                    entry: "edit_env_dialog",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::debug!("Updated environment variable");
                    self.refresh_process_scope(
                        s.pid,
                        crate::domain::process_details::ProcessDetailsScope::ENV,
                    );
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {name}",
                        t!("environment_variable_set")
                    ))));
                    close = true;
                } else {
                    s.error = t!("error_operation_failed").to_string();
                }
            }
        });

        close
    }

    fn route_dialog(&mut self, ui: &mut Ui<'_>, s: &mut EditRouteState) -> bool {
        let mut close = false;

        if !s.interfaces_loaded {
            let request = crate::application::network::RouteInterfacesRequest {
                origin: Some(crate::application::operation::UiOrigin {
                    page: "route_edit",
                    entry: "load_interfaces",
                }),
            };
            if let Some(interfaces) = self.execute_user(Ok(request)).completed() {
                s.interfaces = interfaces;
            }
            s.interfaces_loaded = true;
        }
        let label_w = 74.0;
        let mut submit = false;
        ui.column().w_fill().gap(4).children(|ui| {
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(t!("protocol_2")).w(label_w);
                let mut protocol = 0usize;
                let options = [(0usize, "IPv4".to_string())];
                ui.select(&mut protocol, &options).small().w_fill();
                s.protocol = "IPv4".into();
            });
            submit |= route_input_row(
                ui,
                &t!("destination").to_string(),
                &mut s.dest,
                &t!("route_destination_placeholder").to_string(),
                label_w,
                true,
            );
            submit |= route_input_row(
                ui,
                &t!("subnet_mask").to_string(),
                &mut s.mask,
                &t!("route_mask_placeholder").to_string(),
                label_w,
                false,
            );
            submit |= route_input_row(
                ui,
                &t!("gateway_2").to_string(),
                &mut s.gateway,
                "",
                label_w,
                false,
            );
            submit |= route_input_row(
                ui,
                &t!("interface_index_2").to_string(),
                &mut s.ifindex,
                "",
                label_w,
                false,
            );
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(format!("{}:", t!("interface_alias"))).w(label_w);
                let mut selected_index = s.ifindex.trim().parse::<u32>().unwrap_or(0);
                let mut options: Vec<(u32, String)> = s
                    .interfaces
                    .iter()
                    .map(|interface| {
                        (
                            interface.index,
                            format!("{} ({})", interface.alias, interface.index),
                        )
                    })
                    .collect();
                if selected_index != 0 && !options.iter().any(|(index, _)| *index == selected_index)
                {
                    let alias = if s.ifalias.trim().is_empty() {
                        "未知接口"
                    } else {
                        s.ifalias.trim()
                    };
                    options.insert(0, (selected_index, format!("{alias} ({selected_index})")));
                }
                let before = selected_index;
                ui.select(&mut selected_index, &options).small().w_fill();
                if selected_index != before {
                    s.ifindex = selected_index.to_string();
                    s.ifalias = s
                        .interfaces
                        .iter()
                        .find(|interface| interface.index == selected_index)
                        .map(|interface| interface.alias.clone())
                        .unwrap_or_default();
                }
            });
            submit |= route_input_row(
                ui,
                &t!("metric_2").to_string(),
                &mut s.metric,
                &t!("route_metric_placeholder").to_string(),
                label_w,
                false,
            );
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(format!("{}:", t!("persistence"))).w(label_w);
                let mut persistence = usize::from(s.persistent);
                let options = [
                    (0usize, t!("route_temporary").to_string()),
                    (1usize, t!("route_persistent").to_string()),
                ];
                ui.select(&mut persistence, &options).small().w_fill();
                s.persistent = persistence == 1;
            });
        });
        if !s.error.is_empty() {
            let danger = ui.theme().danger;
            ui.text(&s.error).text_sm().text_color(danger).selectable();
        }
        ui.spacer();
        ui.row().w_fill().justify_end().gap(6).children(|ui| {
            if ui.button(t!("ok").to_string()).small().primary().clicked() {
                submit = true;
            }
            if ui.button(t!("cancel")).small().clicked() {
                close = true;
            }
        });
        if submit {
            use crate::application::network::{RouteAddRequest, RouteDeleteRequest};
            let origin_query = crate::application::operation::UiOrigin {
                page: "route",
                entry: "dialog_confirm",
            };
            let parsed = (|| -> Result<(String, String, String, u32, u32), crate::application::error::ValidationError> {
                            use crate::application::error::ValidationError;
                            if s.protocol.trim() != "IPv4" {
                                return Err(ValidationError::message("当前仅支持 IPv4 路由"));
                            }
                            let destination = s.dest.trim().to_owned();
                            if destination.is_empty() {
                                return Err(ValidationError::MissingField {
                                    field: "destination",
                                });
                            }
                            let mask = s.mask.trim().to_owned();
                            if mask.is_empty() {
                                return Err(ValidationError::MissingField { field: "mask" });
                            }
                            let gateway = if s.gateway.trim().is_empty() {
                                "0.0.0.0".to_owned()
                            } else {
                                s.gateway.trim().to_owned()
                            };
                            let interface_index = s
                                .ifindex
                                .trim()
                                .parse::<u32>()
                                .map_err(|_| ValidationError::message("无效的接口索引"))?;
                            if interface_index == 0 {
                                return Err(ValidationError::OutOfRange {
                                    field: "interface_index",
                                });
                            }
                            let metric = s
                                .metric
                                .trim()
                                .parse::<u32>()
                                .map_err(|_| ValidationError::message("无效的跃点数"))?;
                            Ok((destination, mask, gateway, interface_index, metric))
                        })();
            match parsed {
                Ok((destination, mask, gateway, interface_index, metric)) => {
                    if let Some((dest, mask, gateway, old_if, old_metric)) = s.original.clone()
                        && old_if != 0
                        && !s.was_disabled
                    {
                        let delete =
                            RouteDeleteRequest::new(dest, mask, gateway, old_if, old_metric)
                                .with_origin(origin_query);
                        let _ = self.execute_user(Ok(delete));
                    }
                    let request = RouteAddRequest::new(
                        destination,
                        mask,
                        gateway,
                        interface_index,
                        metric,
                        s.persistent,
                    )
                    .with_origin(origin_query);
                    if self.execute_user(Ok(request)).completed().is_some() {
                        if let Some((dest, mask, gateway, old_if, old_metric)) = s.original.clone()
                            && s.was_disabled
                            && let Some(position) = self.route_disabled_position_by_fields(
                                &dest, &mask, &gateway, old_if, old_metric,
                            )
                        {
                            self.route_disabled.remove(position);
                        }
                        let added = s.original.is_none();
                        if added {
                            log::info!("Route added");
                        } else {
                            log::info!("Route updated");
                        }
                        self.notify_toast(Some(ToastMessage::info(
                            t!(if added {
                                "route_added"
                            } else {
                                "route_updated"
                            })
                            .to_string(),
                        )));
                        self.route_refresh_disabled_style();
                        self.last_refreshed_kernel = None;
                        close = true;
                    } else {
                        s.error = t!("error_operation_failed").to_string();
                    }
                }
                Err(error) => {
                    let error = crate::application::error::AppError::Validation(error);
                    log::error!("Route validation failed: {error}");
                    s.error = crate::application::presenter::format_message(
                        &crate::application::presenter::present_error(&error),
                    );
                    self.handle_app_error(
                        error,
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
            }
        }

        close
    }

    fn firewall_dialog(&mut self, ui: &mut Ui<'_>, s: &mut EditFirewallState) -> bool {
        let mut close = false;

        if let Some(paths) = ui.file_dialog_result(&s.dialog_key) {
            if let Some(path) = paths.first() {
                s.program = path.to_string_lossy().into_owned();
            }
        }
        let label_w = 82.0;
        let mut submit = false;
        ui.column().w_fill().gap(4).children(|ui| {
            submit |= route_input_row(
                ui,
                &t!("rule_name_2").to_string(),
                &mut s.name,
                "",
                label_w,
                s.original_name.is_none(),
            );
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(t!("program_2")).w(label_w);
                let input = ui
                    .text_input(&mut s.program)
                    .placeholder(t!("firewall_program_placeholder"))
                    .small()
                    .w_fill();
                submit |= input.submitted();
                if ui.button("...".to_string()).small().w(30).clicked() {
                    ui.show_file_dialog(
                        &s.dialog_key,
                        FileDialog::open_file().title(t!("program_2").to_string()),
                    );
                }
            });
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(t!("direction_2")).w(label_w);
                let mut direction = usize::from(s.dir.contains('入'));
                let options = [(0usize, "出站".to_owned()), (1usize, "入站".to_owned())];
                ui.select(&mut direction, &options).small().w_fill();
                s.dir = options[direction].1.clone();
            });
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(t!("action_2")).w(label_w);
                let mut action = usize::from(!s.action.contains('允'));
                let options = [(0usize, "允许".to_owned()), (1usize, "阻止".to_owned())];
                ui.select(&mut action, &options).small().w_fill();
                s.action = options[action].1.clone();
            });
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(t!("protocol_2")).w(label_w);
                let protocols = ["TCP", "UDP", "ICMPv4", "ICMPv6", "任何"];
                let mut protocol = protocols
                    .iter()
                    .position(|value| *value == s.proto.trim())
                    .unwrap_or(4);
                let options: Vec<(usize, String)> = protocols
                    .iter()
                    .enumerate()
                    .map(|(index, value)| (index, (*value).to_owned()))
                    .collect();
                ui.select(&mut protocol, &options).small().w_fill();
                s.proto = protocols[protocol].to_owned();
            });
            submit |= route_input_row(
                ui,
                &t!("local_port_2").to_string(),
                &mut s.lport,
                &t!("firewall_port_placeholder").to_string(),
                label_w,
                false,
            );
            submit |= route_input_row(
                ui,
                &t!("remote_port_2").to_string(),
                &mut s.rport,
                &t!("firewall_port_placeholder").to_string(),
                label_w,
                false,
            );
        });
        if !s.error.is_empty() {
            let danger = ui.theme().danger;
            ui.text(&s.error).text_sm().text_color(danger).selectable();
        }
        ui.spacer();
        ui.row().w_fill().justify_end().gap(6).children(|ui| {
            if ui.button(t!("ok").to_string()).small().primary().clicked() {
                submit = true;
            }
            if ui.button(t!("cancel")).small().clicked() {
                close = true;
            }
        });
        if submit {
            let request = crate::application::network::FirewallRuleSaveRequest {
                original_name: s.original_name.clone(),
                name: s.name.clone(),
                direction: s.dir.clone(),
                action: s.action.clone(),
                protocol: s.proto.clone(),
                local_ports: s.lport.clone(),
                remote_ports: s.rport.clone(),
                program: s.program.clone(),
                profiles: s.profile.clone(),
                origin: Some(crate::application::operation::UiOrigin {
                    page: "firewall",
                    entry: "dialog_confirm",
                }),
            };
            if self.execute_user(Ok(request)).completed().is_some() {
                log::info!("Firewall rule saved");
                self.notify_toast(Some(ToastMessage::info(t!("firewall_rule_saved").to_string())));
                self.last_refreshed_kernel = None;
                close = true;
            } else {
                s.error = t!("error_operation_failed").to_string();
            }
        }

        close
    }

    fn storage_input_dialog(&mut self, ui: &mut Ui<'_>, s: &mut StorageInputState) -> bool {
        let mut close = false;

        let heading = match s.kind {
            StorageInputKind::NewFolder => t!("storage_new_folder_title").to_string(),
            StorageInputKind::NewRegValue => t!("storage_new_value_title").to_string(),
            StorageInputKind::RenameRegKey => t!("storage_rename_key_title").to_string(),
            StorageInputKind::RenameRegValue => t!("storage_rename_value_title").to_string(),
            StorageInputKind::RenameFile => t!("storage_rename_file_title").to_string(),
            StorageInputKind::EditRegValue => t!("storage_edit_value_title").to_string(),
        };
        let mut submit = false;
        ui.text(format!("{} {}", t!("path_2"), s.path))
            .text_sm()
            .muted();
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let label = if matches!(
                s.kind,
                StorageInputKind::NewRegValue | StorageInputKind::EditRegValue
            ) {
                t!("storage_value_name").to_string()
            } else {
                t!("name_2").to_string()
            };
            ui.text(label).w(72);
            if s.kind == StorageInputKind::EditRegValue {
                let mut display_name = s.name.clone();
                ui.text_input(&mut display_name).read_only().w_fill();
            } else {
                submit = ui.text_input(&mut s.name).w_fill().autofocus().submitted();
            }
        });
        if matches!(
            s.kind,
            StorageInputKind::NewRegValue | StorageInputKind::EditRegValue
        ) {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("storage_value_type")).w(72);
                let options: Vec<(usize, String)> = if s.kind == StorageInputKind::NewRegValue {
                    std::iter::once((0, t!("registry_key_item").to_string()))
                        .chain(
                            crate::windows::storage::storage::REGISTRY_TYPE_OPTIONS
                                .iter()
                                .enumerate()
                                .map(|(index, (_, name))| (index + 1, (*name).to_owned())),
                        )
                        .collect()
                } else {
                    crate::windows::storage::storage::REGISTRY_TYPE_OPTIONS
                        .iter()
                        .enumerate()
                        .map(|(index, (_, name))| (index, (*name).to_owned()))
                        .collect()
                };
                let selected = s.reg_type.min(options.len().saturating_sub(1));
                s.reg_type = selected;
                ui.select(&mut s.reg_type, &options).w_fill();
            });
            if !(s.kind == StorageInputKind::NewRegValue && s.reg_type == 0) {
                ui.row().w_fill().gap(8).children(|ui| {
                    ui.text(t!("storage_value_data")).w(72);
                    let area = ui.textarea(&mut s.data).mono().multiline(3).w_fill();
                    if s.kind == StorageInputKind::EditRegValue {
                        area.autofocus();
                    }
                });
            }
        }
        if !s.error.is_empty() {
            let danger = ui.theme().danger;
            ui.text(&s.error).text_color(danger).selectable();
        }
        ui.spacer();
        ui.row().w_fill().justify_end().gap(8).children(|ui| {
            if ui.button(t!("ok")).primary().clicked() {
                submit = true;
            }
            if ui.button(t!("cancel")).clicked() {
                close = true;
            }
        });
        if submit {
            use crate::application::storage::{StorageWriteAction, StorageWriteRequest};
            let action = match s.kind {
                StorageInputKind::NewFolder => StorageWriteAction::CreateDirectory {
                    parent: s.path.clone(),
                    name: s.name.clone(),
                },
                StorageInputKind::NewRegValue if s.reg_type == 0 => {
                    StorageWriteAction::CreateRegistryKey {
                        parent: s.path.clone(),
                        name: s.name.trim().to_owned(),
                    }
                }
                StorageInputKind::NewRegValue => {
                    let kind = crate::windows::storage::storage::REGISTRY_TYPE_OPTIONS
                        .get(s.reg_type - 1)
                        .map(|(kind, _)| *kind)
                        .unwrap_or(crate::windows::storage::storage::REGISTRY_TYPE_OPTIONS[0].0);
                    StorageWriteAction::SetRegistryValue {
                        key_path: s.path.clone(),
                        name: s.name.trim().to_owned(),
                        kind,
                        data: s.data.clone(),
                    }
                }
                StorageInputKind::RenameRegKey => {
                    let parent = s
                        .path
                        .rsplit_once('\\')
                        .map(|(parent, _)| parent)
                        .unwrap_or(&s.path)
                        .to_owned();
                    StorageWriteAction::RenameRegistryKey {
                        parent,
                        old_name: s.original.clone(),
                        new_name: s.name.clone(),
                    }
                }
                StorageInputKind::RenameRegValue => StorageWriteAction::RenameRegistryValue {
                    key_path: s.path.clone(),
                    old_name: s.original.clone(),
                    new_name: s.name.clone(),
                },
                StorageInputKind::RenameFile => StorageWriteAction::RenamePath {
                    path: s.path.clone(),
                    new_name: s.name.clone(),
                },
                StorageInputKind::EditRegValue => {
                    let kind = crate::windows::storage::storage::REGISTRY_TYPE_OPTIONS
                        .get(s.reg_type)
                        .map(|(kind, _)| *kind)
                        .unwrap_or(crate::windows::storage::storage::REGISTRY_TYPE_OPTIONS[0].0);
                    StorageWriteAction::SetRegistryValue {
                        key_path: s.path.clone(),
                        name: s.original.clone(),
                        kind,
                        data: s.data.clone(),
                    }
                }
            };
            let request = StorageWriteRequest::new(action).with_origin(
                crate::application::operation::UiOrigin {
                    page: "storage",
                    entry: "input_dialog",
                },
            );
            match self.execute_user(Ok(request)) {
                crate::application::operation::OperationCompletion::Completed(message) => {
                    self.complete_storage_input(s, &heading, message);
                    return true;
                }
                _ => {
                    s.error = t!("storage_action_failed").to_string();
                }
            }
        }

        close
    }

    fn winchecksec_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        path: &str,
        rows: &[(String, String, String)],
    ) -> bool {
        let success = ui.theme().success;
        let danger = ui.theme().danger;
        let muted = ui.theme().muted_foreground;
        let foreground = ui.theme().foreground;
        let mut close = false;
        ui.column().w_fill().gap(6).children(|ui| {
            ui.text(path).text_sm().text_color(muted).truncate();
            ui.separator();
            for (name, state, detail) in rows {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(name.as_str())
                        .w(130.0)
                        .font_semibold()
                        .text_color(foreground);
                    let color = match state.as_str() {
                        "ON" => success,
                        "OFF" => danger,
                        _ => muted,
                    };
                    ui.text(state.as_str()).w(42.0).text_color(color);
                    ui.text(detail.as_str()).text_sm().text_color(muted);
                });
            }
            ui.spacer();
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui.button(t!("ok")).primary().clicked() {
                    close = true;
                }
            });
        });
        close
    }

    fn pe_detect_dialog(&mut self, ui: &mut Ui<'_>, path: &str, rows: &[(String, String)]) -> bool {
        let muted = ui.theme().muted_foreground;
        let foreground = ui.theme().foreground;
        let mut close = false;
        ui.column().w_fill().gap(6).children(|ui| {
            ui.text(path).text_sm().text_color(muted).truncate();
            ui.separator();
            if rows.is_empty() {
                ui.text(t!("pe_detect_none").to_string()).text_color(muted);
            } else {
                for (title, detail) in rows {
                    ui.column().w_fill().gap(2).children(|ui| {
                        ui.text(title.as_str())
                            .font_semibold()
                            .text_color(foreground);
                        ui.text(detail.as_str()).text_sm().text_color(muted);
                    });
                }
            }
            ui.spacer();
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui.button(t!("ok")).primary().clicked() {
                    close = true;
                }
            });
        });
        close
    }

    fn select_pid_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        pid_input: &mut String,
        hex: &mut bool,
    ) -> bool {
        let mut close = false;

        let pid = parse_pid_base(pid_input, *hex);
        let (name, path) = pid
            .and_then(|pid| find_process_info(&self.processes, pid))
            .unwrap_or_default();
        let mut submit = false;
        ui.column().w_fill().gap(6).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("pid_2")).w(60);
                submit |= ui
                    .text_input(pid_input)
                    .mono()
                    .w(150)
                    .autofocus()
                    .submitted();
                ui.radio(hex, false, t!("decimal").to_string());
                ui.radio(hex, true, t!("hex").to_string());
            });
            let mut name_value = name;
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("name_2")).w(60);
                ui.text_input(&mut name_value).read_only().w_fill();
            });
            let mut path_value = path;
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("path_2")).w(60);
                ui.text_input(&mut path_value).read_only().w_fill();
            });
            ui.spacer();
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui.button(t!("ok")).primary().clicked() {
                    submit = true;
                }
                if ui.button(t!("cancel")).clicked() {
                    close = true;
                }
            });
        });
        if submit {
            match parse_pid_base(pid_input, *hex) {
                Some(pid) => {
                    self.select_process_pid(pid);
                    close = true;
                }
                None => {
                    log::warn!("Invalid PID");
                    self.notify_toast(Some(ToastMessage::warn(t!("select_pid_invalid").to_string())));
                }
            }
        }

        close
    }

    fn locate_memory_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        addr_input: &mut String,
        error: &mut String,
    ) -> bool {
        let mut close = false;

        let mut submit = false;
        ui.column().w_fill().gap(6).children(|ui| {
            ui.text(format!(
                "{} ({} {})",
                t!("locate_memory_prompt"),
                t!("pid_2"),
                pid
            ));
            submit = ui
                .text_input(addr_input)
                .mono()
                .w_fill()
                .autofocus()
                .submitted();
            if !error.is_empty() {
                let danger = ui.theme().danger;
                ui.text(error.as_str()).text_sm().text_color(danger);
            }
            ui.spacer();
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui.button(t!("ok")).primary().clicked() {
                    submit = true;
                }
                if ui.button(t!("cancel")).clicked() {
                    close = true;
                }
            });
        });
        if submit {
            match parse_address_input(addr_input) {
                None => {
                    *error = t!("invalid_memory_address").to_string();
                }
                Some(address) => {
                    let pid_value = pid;
                    self.ensure_process_memory(pid_value);
                    let found = self.proc_details.get(&pid_value).and_then(|details| {
                        details
                            .memory_records
                            .iter()
                            .enumerate()
                            .find(|(_, record)| {
                                address >= record.address
                                    && address < record.address.saturating_add(record.size)
                            })
                            .map(|(index, record)| (index, record.clone()))
                    });
                    match found {
                        Some((index, record)) => {
                            let mut changed = false;
                            if self.memory_hide_uncommitted && record.state != "MEM_COMMIT" {
                                self.memory_hide_uncommitted = false;
                                changed = true;
                            }
                            if self.memory_hide_free && record.state == "MEM_FREE" {
                                self.memory_hide_free = false;
                                changed = true;
                            }
                            if self.memory_hide_non_exec && record.protect & 0xF0 == 0 {
                                self.memory_hide_non_exec = false;
                                changed = true;
                            }
                            if self.memory_hide_non_module && record.kind != "MEM_IMAGE" {
                                self.memory_hide_non_module = false;
                                changed = true;
                            }
                            let module =
                                record.module.trim().replace('/', "\\").to_ascii_lowercase();
                            if self
                                .table_hide_system_modules
                                .get("p_memory")
                                .copied()
                                .unwrap_or(false)
                                && module.starts_with("c:\\windows\\")
                            {
                                self.table_hide_system_modules
                                    .insert("p_memory".into(), false);
                                changed = true;
                            }
                            if changed {
                                self.save_config();
                            }
                            self.request_table_selection(
                                &format!("prop{pid_value}-4"),
                                index.to_string(),
                            );
                            if let Some(waker) = &self.waker {
                                waker.wake();
                            }
                            ui.request_repaint();
                            close = true;
                        }
                        None => {
                            *error = t!("memory_region_not_found").to_string();
                        }
                    }
                }
            }
        }

        close
    }
}
