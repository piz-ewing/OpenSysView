use super::*;

pub struct EnvEditState {
    pub pid: u32,
    pub original_name: Option<String>,
    pub name: String,
    pub value: String,
    pub error: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StorageInputKind {
    NewFolder,
    NewRegValue,
    RenameRegKey,
    RenameRegValue,
    RenameFile,
    EditRegValue,
}

pub struct StorageInputState {
    pub kind: StorageInputKind,
    pub path: String,
    pub original: String,
    pub name: String,
    pub data: String,
    pub reg_type: usize,
    pub error: String,
}

pub struct MemoryProtectState {
    pub pid: u32,
    pub address: u64,
    pub size: u64,
    pub protect_input: String,
    pub status: String,
    pub status_ok: bool,
}

pub struct DumpPeState {
    pub pid: u32,
    pub base: u64,
    pub name: String,
    pub dialog_key: String,
    pub layout: usize,
    pub fix_imports: bool,
    pub fix_relocs: bool,
    pub saving: bool,
    pub status: String,
    pub status_ok: bool,
    pub job: Option<OneShot<Result<std::path::PathBuf, crate::application::error::AppError>>>,
}

pub struct EditRouteState {
    pub protocol: String,
    pub dest: String,
    pub mask: String,
    pub gateway: String,
    pub ifindex: String,
    pub ifalias: String,
    pub metric: String,
    pub persistent: bool,
    pub original: Option<(String, String, String, u32, u32)>,
    pub was_disabled: bool,
    pub interfaces: Vec<crate::windows::network::network::RouteInterface>,
    pub interfaces_loaded: bool,
    pub error: String,
}

impl EditRouteState {
    pub fn blank() -> Self {
        Self {
            protocol: "IPv4".into(),
            dest: String::new(),
            mask: String::new(),
            gateway: "0.0.0.0".into(),
            ifindex: String::new(),
            ifalias: String::new(),
            metric: String::new(),
            persistent: false,
            original: None,
            was_disabled: false,
            interfaces: Vec::new(),
            interfaces_loaded: false,
            error: String::new(),
        }
    }

    pub fn from_cells(cells: &[String]) -> Self {
        let get = |i: usize| cells.get(i).cloned().unwrap_or_default();
        let ifindex = get(4);
        let metric = get(6);
        let original = Some((
            get(1),
            get(2),
            get(3),
            ifindex.trim().parse().unwrap_or(0),
            metric.trim().parse().unwrap_or(0),
        ));
        Self {
            protocol: if get(0).trim().is_empty() {
                "IPv4".into()
            } else {
                get(0).trim().to_owned()
            },
            dest: get(1),
            mask: get(2),
            gateway: get(3),
            ifindex,
            ifalias: get(5),
            metric,
            persistent: matches!(get(7).trim(), "1" | "是" | "永久" | "持久"),
            original,
            was_disabled: false,
            interfaces: Vec::new(),
            interfaces_loaded: false,
            error: String::new(),
        }
    }

    pub fn copy_from_cells(cells: &[String]) -> Self {
        let mut state = Self::from_cells(cells);
        state.original = None;
        state.was_disabled = false;
        state
    }
}

pub struct EditFirewallState {
    pub dialog_key: String,
    pub name: String,
    pub dir: String,
    pub action: String,
    pub proto: String,
    pub lport: String,
    pub rport: String,
    pub program: String,
    pub profile: String,
    pub original_name: Option<String>,
    pub error: String,
}

impl EditFirewallState {
    pub fn blank() -> Self {
        Self {
            dialog_key: String::new(),
            name: String::new(),
            dir: "出站".into(),
            action: "阻止".into(),
            proto: "任何".into(),
            lport: String::new(),
            rport: String::new(),
            program: String::new(),
            profile: "全部".into(),
            original_name: None,
            error: String::new(),
        }
    }

    pub fn from_cells(cells: &[String]) -> Self {
        let get = |i: usize| cells.get(i).cloned().unwrap_or_default();
        let clean = |text: String| match text.trim() {
            "*" | "-" => String::new(),
            _ => text,
        };
        let name = clean(get(0));
        let proto = match get(3).trim() {
            "" | "Any" | "任何" => "任何".to_owned(),
            other => other.to_owned(),
        };
        let profile = match get(7).trim() {
            "" | "-" => "全部".to_owned(),
            other => other.to_owned(),
        };
        Self {
            dialog_key: String::new(),
            original_name: (!name.is_empty()).then(|| name.clone()),
            name,
            dir: get(1),
            action: get(2),
            proto,
            lport: clean(get(4)),
            rport: clean(get(5)),
            program: clean(get(6)),
            profile,
            error: String::new(),
        }
    }
}

pub struct IoctlState {
    pub device: String,
    pub code: String,
    pub input: String,
    pub out_len: String,
    pub result: String,
    pub result_ok: bool,
}

impl Default for IoctlState {
    fn default() -> Self {
        Self {
            device: String::new(),
            code: String::new(),
            input: String::new(),
            out_len: "0x100".into(),
            result: String::new(),
            result_ok: true,
        }
    }
}

impl App {
    pub(crate) fn open_route_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        state: EditRouteState,
        title: &str,
    ) {
        let suffix = if state.dest.trim().is_empty() {
            String::new()
        } else if state.mask.trim().is_empty() {
            format!(" - {}", state.dest.trim())
        } else {
            format!(" - {} / {}", state.dest.trim(), state.mask.trim())
        };
        let title = format!("{title}{suffix}");
        self.open_page_dialog(ui, title, crate::ui::windows::PageDialog::EditRoute(state));
    }

    pub(crate) fn open_firewall_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        mut state: EditFirewallState,
        title: &str,
    ) {
        self.next_dialog_id += 1;
        state.dialog_key = format!("firewall-program-{}", self.next_dialog_id);
        let name = state
            .original_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .or_else(|| (!state.name.trim().is_empty()).then_some(state.name.as_str()));
        let title = match name {
            Some(name) => format!("{title} - {name}"),
            None => title.to_owned(),
        };
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::EditFirewall(state),
        );
    }

    pub(super) fn memory_protect_window(
        &mut self,
        ui: &mut Ui<'_>,
        s: &mut MemoryProtectState,
    ) -> bool {
        const COMMON: &str = "Common\n\
0x01 - PAGE_NOACCESS\n\
0x02 - PAGE_READONLY\n\
0x04 - PAGE_READWRITE\n\
0x08 - PAGE_WRITECOPY\n\
0x10 - PAGE_EXECUTE\n\
0x20 - PAGE_EXECUTE_READ\n\
0x40 - PAGE_EXECUTE_READWRITE\n\
0x80 - PAGE_EXECUTE_WRITECOPY\n\
\n\
Modifier:\n\
0x100 - PAGE_GUARD\n\
0x200 - PAGE_NOCACHE\n\
0x400 - PAGE_WRITECOMBINE";
        let mut apply = false;
        let mut close = false;
        let parsed = parse_hex_u64(&s.protect_input).map(|value| value as u32);
        let description = match parsed {
            Some(mask) => format!(
                "0x{mask:X} - {}",
                crate::windows::process::process_details::protect_text(mask)
            ),
            None => t!("invalid_accessmask").to_string(),
        };
        ui.column().w_fill().gap(8).children(|ui| {
            ui.text(format!(
                "{} {}    {} 0x{:X}    {} 0x{:X}",
                t!("pid_2"),
                s.pid,
                t!("address_2"),
                s.address,
                t!("size_2"),
                s.size
            ))
            .text_sm()
            .muted();
            ui.container(
                Style::column()
                    .w_fill()
                    .h(180.0)
                    .p(8)
                    .border(1.0, ui.theme().border),
            )
            .selectable_text()
            .children(|ui| {
                ui.scroll().w_fill().h_fill().children(|ui| {
                    ui.text(COMMON).mono().text_sm().selectable();
                });
            });
            ui.separator();
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("Protect:").w(90);
                if ui
                    .text_input(&mut s.protect_input)
                    .mono()
                    .w_fill()
                    .autofocus()
                    .submitted()
                {
                    apply = true;
                }
                if ui.button(t!("modify_value")).small().clicked() {
                    apply = true;
                }
                if ui.button(t!("cancel")).small().clicked() {
                    close = true;
                }
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("{}:", t!("description_info"))).w(90);
                ui.text(description).mono().selectable();
            });
            if !s.status.is_empty() {
                let danger = ui.theme().danger;
                let color = if s.status_ok {
                    ui.theme().foreground
                } else {
                    danger
                };
                ui.text(s.status.as_str()).text_sm().text_color(color);
            }
        });
        if apply {
            match parsed {
                Some(mask) => {
                    let request = crate::application::memory::MemoryProtectRequest::new(
                        s.pid, s.address, s.size, mask,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "memory_protect",
                        entry: "dialog_confirm",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Changed memory protection");
                        s.protect_input = format!("0x{mask:X}");
                        s.status = t!("done").to_string();
                        s.status_ok = true;
                        self.refresh_process_memory(s.pid);
                    } else {
                        s.status_ok = false;
                    }
                }
                None => {
                    s.status = t!("invalid_accessmask").to_string();
                    s.status_ok = false;
                }
            }
        }
        close
    }

    pub(super) fn dump_module_pe_window(&mut self, ui: &mut Ui<'_>, s: &mut DumpPeState) -> bool {
        enum Outcome {
            Chosen(std::path::PathBuf),
            Cancelled,
            Unavailable,
        }
        let mut close = false;
        if let Some(mut job) = s.job.take() {
            match job.poll() {
                OneShotPoll::Pending => s.job = Some(job),
                OneShotPoll::Ready(Ok(path)) => {
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("saved_to_file"),
                        path.display()
                    ))));
                    return true;
                }
                OneShotPoll::Ready(Err(error)) => {
                    s.status_ok = false;
                    if matches!(
                        error,
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Cancelled
                        )
                    ) {
                        s.status = t!("cancel").to_string();
                    } else {
                        s.status = format!("{}: {error}", t!("export_failed"));
                    }
                }
                OneShotPoll::Failed => {
                    s.status_ok = false;
                    s.status = format!("{}: background task failed", t!("export_failed"));
                }
            }
        }
        if s.saving {
            let outcome = ui
                .file_dialog_outcome(&s.dialog_key)
                .map(|outcome| match outcome {
                    cpui::FileDialogOutcome::Chosen(paths) => match paths.first() {
                        Some(path) => Outcome::Chosen(path.clone()),
                        None => Outcome::Cancelled,
                    },
                    cpui::FileDialogOutcome::Cancelled => Outcome::Cancelled,
                    cpui::FileDialogOutcome::Unavailable => Outcome::Unavailable,
                    _ => Outcome::Unavailable,
                });
            if let Some(outcome) = outcome {
                s.saving = false;
                match outcome {
                    Outcome::Chosen(path) => {
                        let request = crate::application::files::DumpModulePeRequest {
                            pid: s.pid,
                            base: s.base,
                            layout: s.layout,
                            fix_imports: s.fix_imports,
                            fix_relocs: s.fix_relocs,
                            path,
                            wake: self.background_wake(),
                            origin: None,
                        };
                        s.status_ok = true;
                        s.status = t!("exporting").to_string();
                        s.job = self.execute_user(Ok(request)).submitted_value();
                    }
                    Outcome::Cancelled => {}
                    Outcome::Unavailable => {
                        s.status_ok = false;
                        s.status = t!("file_dialog_unavailable").to_string();
                    }
                }
            }
        }
        ui.text(format!(
            "{} {}    {}: {}    0x{:X}",
            t!("pid_2"),
            s.pid,
            t!("name_2"),
            if s.name.trim().is_empty() {
                "-"
            } else {
                s.name.trim()
            },
            s.base
        ))
        .text_sm()
        .muted();
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("section_layout")).w(78);
            let options = [
                (0usize, t!("auto_layout").to_string()),
                (1usize, t!("raw_layout").to_string()),
                (2usize, t!("raw_eq_va_layout").to_string()),
                (3usize, t!("memory_layout").to_string()),
            ];
            ui.select(&mut s.layout, &options).w_fill();
        });
        ui.checkbox(&mut s.fix_imports, t!("fix_import_table"));
        ui.checkbox(&mut s.fix_relocs, t!("fix_relocation_table"));
        if !s.status.is_empty() {
            let (success, danger) = (ui.theme().success, ui.theme().danger);
            let color = if s.status_ok { success } else { danger };
            ui.text(&s.status).text_sm().text_color(color);
        }
        ui.spacer();
        ui.row()
            .w_fill()
            .justify_end()
            .gap(8)
            .items_center()
            .children(|ui| {
                if ui.button("OK").primary().small().w(86).clicked() && !s.saving {
                    let file_name = if s.name.is_empty() {
                        format!("module_{:X}.bin", s.base)
                    } else {
                        s.name.clone()
                    };
                    let title = t!("dump_module_pe_dialog").to_string();
                    s.saving = true;
                    s.status.clear();
                    ui.show_file_dialog(
                        &s.dialog_key,
                        FileDialog::save_file().title(title).file_name(file_name),
                    );
                }
                if ui.button(t!("cancel")).small().w(86).clicked() {
                    close = true;
                }
            });
        close
    }
}
