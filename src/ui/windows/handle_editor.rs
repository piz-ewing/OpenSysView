//! 句柄访问权限编辑窗口。

use super::*;

pub struct HandlePermissionsState {
    pub pid: u32,
    pub handle: u64,
    pub kind: String,
    pub name: String,
    pub object: u64,
    pub sddl: String,
    pub status: String,
    pub status_ok: bool,
}

pub struct HandleAccessState {
    pub pid: u32,
    pub handle: u64,
    pub kind: String,
    pub name: String,
    pub object: u64,
    pub access_input: String,
    pub status: String,
    pub status_ok: bool,
}

impl App {
    pub(super) fn handle_access_window(
        &mut self,
        ui: &mut Ui<'_>,
        s: &mut HandleAccessState,
    ) -> bool {
        let mut modify = false;
        let mut open_constants = false;
        let mut close = false;
        ui.column().w_fill().gap(8).children(|ui| {
            ui.text(format!("{} {}", t!("pid_2"), s.pid))
                .text_sm()
                .muted();
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("{}:", t!("handle"))).w(76);
                ui.text(format!("0x{:X}", s.handle)).mono().selectable();
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("type_2")).w(76);
                ui.text(s.kind.clone()).selectable();
                if !s.name.is_empty() {
                    ui.text(s.name.clone()).mono().text_sm().truncate();
                }
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("Object:").w(76);
                ui.text(format!("0x{:X}", s.object)).mono().selectable();
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("access_2")).w(76);
                if ui
                    .text_input(&mut s.access_input)
                    .mono()
                    .w_fill()
                    .autofocus()
                    .submitted()
                {
                    modify = true;
                }
                if ui.button(t!("modify_value")).small().clicked() {
                    modify = true;
                }
            });
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui.button(t!("view_constants")).small().clicked() {
                    open_constants = true;
                }
                if ui.button(t!("cancel")).small().clicked() {
                    close = true;
                }
            });
            if !s.status.is_empty() {
                let danger = ui.theme().danger;
                let status_color = if s.status_ok {
                    ui.theme().foreground
                } else {
                    danger
                };
                ui.text(s.status.as_str())
                    .text_sm()
                    .text_color(status_color);
            }
            let description = self.handle_access_description(s);
            ui.container(
                Style::column()
                    .w_fill()
                    .h(250.0)
                    .p(6)
                    .border(1.0, ui.theme().border),
            )
            .selectable_text()
            .children(|ui| {
                ui.scroll().w_fill().h_fill().children(|ui| {
                    ui.text(description).mono().text_sm().selectable();
                });
            });
        });
        if open_constants {
            let kind = s.kind.clone();
            let mask = parse_hex_u64(&s.access_input).map(|value| value as u32);
            self.coder_tab = 2;
            self.const_tab = 2;
            if let Some(mask) = mask {
                self.const_access_mask = format!("0x{mask:X}");
            }
            self.const_access_type = crate::ui::pages::coder::access_mask_type_index(&kind);
            self.navigate_to_page(2);
        }
        if modify {
            match parse_hex_u64(&s.access_input) {
                Some(mask) => {
                    let request = crate::application::handle::SetHandleAccessRequest::new(
                        s.pid,
                        s.handle,
                        mask as u32,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "handle_access",
                        entry: "dialog_confirm",
                    });
                    if let Some(new_handle) = self.execute_user(Ok(request)).completed() {
                        log::debug!("Changed handle access");
                        s.handle = new_handle;
                        s.access_input = format!("0x{:X}", mask as u32);
                        s.status = t!("handle_access_modified").to_string();
                        s.status_ok = true;
                        self.refresh_process_handles(s.pid);
                    } else {
                        s.status = t!("error_operation_failed").to_string();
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

    fn handle_access_description(&self, s: &HandleAccessState) -> String {
        let mask = parse_hex_u64(&s.access_input).unwrap_or(0) as u32;
        let separator = "-".repeat(52);
        let mut lines = vec![
            format!("AccessMask: 0x{mask:X} ({mask})"),
            separator.clone(),
            "Generic".to_owned(),
        ];
        let generic = [
            ("GENERIC_ALL", 0x1000_0000u32),
            ("GENERIC_EXECUTE", 0x2000_0000),
            ("GENERIC_WRITE", 0x4000_0000),
            ("GENERIC_READ", 0x8000_0000),
        ];
        let mut shown = 0usize;
        for (name, value) in generic {
            let set = mask & value != 0;
            if set {
                lines.push(format!(
                    "  [{}] {} 0x{value:08X}",
                    if set { "x" } else { " " },
                    name
                ));
                shown += 1;
            }
        }
        if shown == 0 {
            lines.push("  (none)".into());
        }
        lines.push(separator);
        lines.push(s.kind.clone());
        let key = crate::ui::pages::coder::access_mask_type_key(&s.kind);
        let flags = key
            .and_then(|key| self.data.extras.ck_access_flags.get(key))
            .cloned()
            .unwrap_or_default();
        if flags.is_empty() {
            lines.push("  (no constants available for this object type)".into());
        } else {
            let mut matched = 0u32;
            let mut shown = 0usize;
            for (name, value) in &flags {
                let value = *value as u32;
                if value == 0 || name.starts_with("GENERIC_") || name.ends_with("_ALL_ACCESS") {
                    continue;
                }
                let set = mask & value == value;
                if set {
                    matched |= value;
                }
                if set {
                    lines.push(format!(
                        "  [{}] {name} 0x{value:08X}",
                        if set { "x" } else { " " }
                    ));
                    shown += 1;
                }
            }
            if shown == 0 {
                lines.push("  (none)".into());
            }
            let remaining = mask & !matched & !0xF000_0000;
            if !false && remaining != 0 {
                lines.push(format!("  Unmatched bits: 0x{remaining:08X}"));
            }
        }
        lines.join("\n")
    }
}

impl App {
    pub(super) fn handle_permissions_window(
        &mut self,
        ui: &mut Ui<'_>,
        s: &mut HandlePermissionsState,
    ) -> bool {
        let mut apply = false;
        let mut close = false;
        ui.column().w_fill().gap(8).children(|ui| {
            ui.text(format!("{} {}", t!("pid_2"), s.pid))
                .text_sm()
                .muted();
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("{}:", t!("handle"))).w(76);
                ui.text(format!("0x{:X}", s.handle)).mono().selectable();
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("type_2")).w(76);
                ui.text(s.kind.clone()).selectable();
                if !s.name.is_empty() {
                    ui.text(s.name.clone()).mono().text_sm().truncate();
                }
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("Object:").w(76);
                ui.text(format!("0x{:X}", s.object)).mono().selectable();
            });
            ui.row().w_fill().gap(8).items_start().children(|ui| {
                ui.text("SDDL:").w(76);
                ui.text_input(&mut s.sddl)
                    .mono()
                    .multiline(4)
                    .w_fill()
                    .autofocus();
            });
            ui.text(t!("handle_security_hint"))
                .text_sm()
                .muted();
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui
                    .button(t!("handle_security_apply"))
                    .small()
                    .clicked()
                {
                    apply = true;
                }
                if ui.button(t!("cancel")).small().clicked() {
                    close = true;
                }
            });
            if !s.status.is_empty() {
                let danger = ui.theme().danger;
                let status_color = if s.status_ok {
                    ui.theme().foreground
                } else {
                    danger
                };
                ui.text(s.status.as_str())
                    .text_sm()
                    .text_color(status_color);
            }
        });
        if apply {
            let request = crate::application::handle::SetHandleSecurityRequest::new(
                s.pid,
                s.handle,
                s.kind.clone(),
                s.sddl.trim().to_owned(),
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "handle_security",
                entry: "dialog_confirm",
            });
            if let Some(normalized) = self.execute_user(Ok(request)).completed() {
                log::debug!("Changed object security descriptor");
                s.sddl = normalized;
                s.status = t!("handle_security_modified").to_string();
                s.status_ok = true;
            } else {
                s.status = t!("error_operation_failed").to_string();
                s.status_ok = false;
            }
        }
        close
    }
}
