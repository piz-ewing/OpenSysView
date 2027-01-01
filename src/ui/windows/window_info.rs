use super::*;

pub struct WindowInfoState {
    pub pid: u32,
    pub hwnd: u64,
    pub title: String,
    pub class: String,
    pub original_title: String,
    pub style: u32,
    pub exstyle: u32,
    pub original_style: u32,
    pub original_exstyle: u32,
    pub selected_style: Option<u32>,
    pub selected_exstyle: Option<u32>,
    pub error: String,
}

impl App {
    pub(crate) fn open_window_info_window(&mut self, ui: &mut Ui<'_>, state: WindowInfoState) {
        let title = format!(
            "{} - PID {} - {}",
            t!("window_information"),
            state.pid,
            state.title.trim()
        );
        self.open_window_kind(
            ui,
            &title,
            840.0,
            500.0,
            WindowKind::WindowInfo(Box::new(state)),
        );
    }

    pub(super) fn window_info_window(&mut self, ui: &mut Ui<'_>, s: &mut WindowInfoState) {
        if self.window_info_body(ui, s) {
            ui.close_window();
        }
    }

    fn window_info_body(&mut self, ui: &mut Ui<'_>, s: &mut WindowInfoState) -> bool {
        let mut close = false;

        let dark = ui.theme().is_dark();
        let palette =
            crate::ui::theme::system_palette::resolve_system_palette(&self.settings, dark);
        let stripe_alt = palette[7];
        let stripe = palette[9];
        let disabled_fg = ui.theme().muted_foreground;
        let foreground = ui.theme().foreground;
        let accent = ui.theme().accent;
        let read_only_bg = ui.theme().muted;
        let read_only_border = ui.theme().border;
        let ordered = |flags: Vec<(u32, &'static str)>, value: u32| {
            let mut rows: Vec<(u32, &'static str, bool)> = flags
                .into_iter()
                .map(|(mask, name)| (mask, name, value & mask != 0))
                .collect();
            rows.sort_by_key(|(_, _, enabled)| if *enabled { 0 } else { 1 });
            rows
        };
        let style_flags = ordered(
            crate::windows::system::window::window_style_flags(),
            s.style,
        );
        let exstyle_flags = ordered(
            crate::windows::system::window::window_exstyle_flags(),
            s.exstyle,
        );
        let mut title_submitted = false;
        ui.column().w_fill().gap(6).children(|ui| {
            ui.text(format!("{} {}    HWND 0x{:X}", t!("pid_2"), s.pid, s.hwnd))
                .text_sm()
                .muted();
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("{}:", t!("window_title"))).w(96);
                title_submitted = ui.text_input(&mut s.title).w_fill().autofocus().submitted();
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("{}:", t!("window_class"))).w(96);
                ui.container(
                    Style::row()
                        .w_fill()
                        .h(28.0)
                        .px(8.0)
                        .items_center()
                        .bg(read_only_bg)
                        .border(1.0, read_only_border)
                        .rounded(4.0),
                )
                .children(|ui| {
                    ui.text(s.class.as_str()).mono().selectable().truncate();
                });
            });
            ui.row()
                .w_fill()
                .h(280.0)
                .gap(12)
                .items_start()
                .children(|ui| {
                    let mut style_value = s.style;
                    let mut style_selection = s.selected_style;
                    let mut instant_theme = ui.theme();
                    instant_theme.motion = 0.0;
                    ui.with_theme(instant_theme, |ui| {
                        ui.column().w_fill().h_fill().gap(4).children(|ui| {
                            ui.text(format!("{} (0x{:08X})", t!("window_style"), style_value))
                                .font_semibold();
                            ui.scroll().w_fill().h_fill().bordered().children(|ui| {
                                for (index, (mask, name, enabled)) in style_flags.iter().enumerate()
                                {
                                    let mask = *mask;
                                    let enabled = *enabled;
                                    let selected = style_selection == Some(mask);
                                    let bg = if selected {
                                        accent.alpha(0.18)
                                    } else if index % 2 == 0 {
                                        stripe
                                    } else {
                                        stripe_alt
                                    };
                                    let text_color = if enabled { foreground } else { disabled_fg };
                                    let response = ui
                                        .container(
                                            Style::row()
                                                .w_fill()
                                                .h(22.0)
                                                .px(6.0)
                                                .items_center()
                                                .bg(bg),
                                        )
                                        .hover(move |style| {
                                            if selected {
                                                style
                                            } else {
                                                style.bg(accent.alpha(0.08))
                                            }
                                        })
                                        .children_with_response(|ui| {
                                            ui.text(*name).mono().text_sm().text_color(text_color);
                                            ui.spacer();
                                            ui.text(format!("0x{mask:08X}"))
                                                .mono()
                                                .text_sm()
                                                .text_color(text_color);
                                        })
                                        .1;
                                    if response.double_clicked() {
                                        style_value ^= mask;
                                        style_selection = Some(mask);
                                    } else if response.clicked() {
                                        style_selection = Some(mask);
                                    }
                                }
                            });
                        });
                    });
                    s.style = style_value;
                    s.selected_style = style_selection;
                    let mut exstyle_value = s.exstyle;
                    let mut exstyle_selection = s.selected_exstyle;
                    let mut instant_theme = ui.theme();
                    instant_theme.motion = 0.0;
                    ui.with_theme(instant_theme, |ui| {
                        ui.column().w_fill().h_fill().gap(4).children(|ui| {
                            ui.text(format!(
                                "{} (0x{:08X})",
                                t!("window_exstyle"),
                                exstyle_value
                            ))
                            .font_semibold();
                            ui.scroll().w_fill().h_fill().bordered().children(|ui| {
                                for (index, (mask, name, enabled)) in
                                    exstyle_flags.iter().enumerate()
                                {
                                    let mask = *mask;
                                    let enabled = *enabled;
                                    let selected = exstyle_selection == Some(mask);
                                    let bg = if selected {
                                        accent.alpha(0.18)
                                    } else if index % 2 == 0 {
                                        stripe
                                    } else {
                                        stripe_alt
                                    };
                                    let text_color = if enabled { foreground } else { disabled_fg };
                                    let response = ui
                                        .container(
                                            Style::row()
                                                .w_fill()
                                                .h(22.0)
                                                .px(6.0)
                                                .items_center()
                                                .bg(bg),
                                        )
                                        .hover(move |style| {
                                            if selected {
                                                style
                                            } else {
                                                style.bg(accent.alpha(0.08))
                                            }
                                        })
                                        .children_with_response(|ui| {
                                            ui.text(*name).mono().text_sm().text_color(text_color);
                                            ui.spacer();
                                            ui.text(format!("0x{mask:08X}"))
                                                .mono()
                                                .text_sm()
                                                .text_color(text_color);
                                        })
                                        .1;
                                    if response.double_clicked() {
                                        exstyle_value ^= mask;
                                        exstyle_selection = Some(mask);
                                    } else if response.clicked() {
                                        exstyle_selection = Some(mask);
                                    }
                                }
                            });
                        });
                    });
                    s.exstyle = exstyle_value;
                    s.selected_exstyle = exstyle_selection;
                });
            if !s.error.is_empty() {
                let danger = ui.theme().danger;
                ui.text(s.error.as_str()).text_sm().text_color(danger);
            }
            let mut apply = title_submitted;
            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                if ui.button(t!("modify_2")).primary().clicked() {
                    apply = true;
                }
                if ui.button(t!("close")).clicked() {
                    close = true;
                }
            });
            ui.row().w_fill().justify_start().children(|ui| {
                ui.text(t!("window_info_hint")).text_sm().muted();
            });
            if apply {
                let title_changed = s.title != s.original_title;
                let style_changed = s.style != s.original_style;
                let exstyle_changed = s.exstyle != s.original_exstyle;
                let request = crate::application::window::WindowActionRequest::new(
                    s.hwnd,
                    crate::application::window::WindowAction::Apply {
                        title: title_changed.then(|| s.title.clone()),
                        style: style_changed.then_some(s.style),
                        exstyle: exstyle_changed.then_some(s.exstyle),
                    },
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "window_info",
                    entry: "dialog_confirm",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::debug!("Updated window");
                    if title_changed || style_changed || exstyle_changed {
                        self.refresh_process_scope(
                            s.pid,
                            crate::domain::process_details::ProcessDetailsScope::WINDOWS,
                        );
                    }
                    let message = match (title_changed, style_changed || exstyle_changed) {
                        (true, true) => t!("window_modified").to_string(),
                        (true, false) => t!("window_text_modified").to_string(),
                        (false, true) => t!("window_style_modified").to_string(),
                        (false, false) => t!("done").to_string(),
                    };
                    self.notify_toast(Some(ToastMessage::info(message)));
                    s.original_title = s.title.clone();
                    s.original_style = s.style;
                    s.original_exstyle = s.exstyle;
                    s.error.clear();
                } else {
                    s.error = t!("error_operation_failed").to_string();
                }
            }
        });

        close
    }
}
