use crate::app::App;
use crate::domain::common::parse_hex_color_u32;
use crate::messages::tr;
use crate::ui::controls::table::system_palette_color;
use crate::ui::toast::ToastMessage;
use crate::windows::system::desktop::repo_root;
use cpui::t;
use cpui::{Color, FileDialog, Response, Style, Ui};

const COLOR_ITEMS: [&str; 15] = [
    "已删除 / 文件缺失",
    "新增项目",
    "运行中 / 可执行",
    "当前进程 / 结构信息",
    "非微软模块",
    "进程名 / 未启用字段",
    "禁用 / 暂停",
    "浅灰背景",
    "紫色背景",
    "白色背景",
    "有效签名",
    "未签名",
    "无效签名",
    "签名校验失败",
    "签名无法访问",
];

fn parse_hex_color(text: &str) -> Option<Color> {
    parse_hex_color_u32(text).map(Color::hex)
}

fn color_to_hex(color: Color) -> String {
    let byte = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round() as u32;
    format!(
        "#{:02X}{:02X}{:02X}",
        byte(color.r),
        byte(color.g),
        byte(color.b)
    )
}

fn reset_system_color_arrays(settings: &mut crate::services::config::SettingsState) {
    let appearance = &crate::services::defaults::load().appearance;
    settings.system_colors_light = appearance.system_colors_light.to_vec();
    settings.system_colors_dark = appearance.system_colors_dark.to_vec();
}

fn choose_system_color_preset(settings: &mut crate::services::config::SettingsState, preset: &str) {
    settings.system_color_preset = preset.to_owned();
    reset_system_color_arrays(settings);
}

fn freeze_custom_system_colors(
    settings: &mut crate::services::config::SettingsState,
    light: &[Color; 15],
    dark: &[Color; 15],
) {
    if settings.system_color_preset == "custom" {
        return;
    }
    settings.system_colors_light = light.iter().map(|color| color_to_hex(*color)).collect();
    settings.system_colors_dark = dark.iter().map(|color| color_to_hex(*color)).collect();
    settings.system_color_preset = "custom".into();
}

fn settings_group(
    ui: &mut Ui<'_>,
    title: impl std::fmt::Display,
    content: impl FnOnce(&mut Ui<'_>),
) {
    let _ = settings_group_with_response(ui, title, false, content);
}

fn settings_group_with_response(
    ui: &mut Ui<'_>,
    title: impl std::fmt::Display,
    highlighted: bool,
    content: impl FnOnce(&mut Ui<'_>),
) -> Response {
    let theme = ui.theme();
    let mut style = Style::column()
        .w_fill()
        .gap(8)
        .p(14)
        .pt(12)
        .bg(theme.surface)
        .border(1.0, theme.border)
        .rounded(6.0);
    if highlighted {
        style = style.bg(theme.accent.alpha(0.10)).border(1.0, theme.accent);
    }
    let (_, response) = ui.container(style).children_with_response(|ui| {
        ui.text(title.to_string())
            .font_semibold()
            .text_size(theme.font_size + 0.5)
            .text_color(theme.foreground);
        ui.column().w_fill().gap(8).children(|ui| content(ui));
    });
    response
}

fn settings_form_row(
    ui: &mut Ui<'_>,
    label: impl std::fmt::Display,
    content: impl FnOnce(&mut Ui<'_>),
) {
    let foreground = ui.theme().foreground;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label.to_string()).w(150.0).text_color(foreground);
        content(ui);
    });
}

fn theme_color_row(
    ui: &mut Ui<'_>,
    label: &str,
    light: &mut String,
    dark: &mut String,
    light_default: Color,
    dark_default: Color,
) -> bool {
    let mut light_color = parse_hex_color(light).unwrap_or(light_default);
    let mut dark_color = parse_hex_color(dark).unwrap_or(dark_default);
    let mut light_changed = false;
    let mut dark_changed = false;
    let mut reset = false;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(label).w(220.0);
        ui.container(Style::row().w(190.0).items_center())
            .children(|ui| {
                if ui.color_picker(&mut light_color).changed() {
                    light_changed = true;
                }
            });
        ui.container(Style::row().w(190.0).items_center())
            .children(|ui| {
                if ui.color_picker(&mut dark_color).changed() {
                    dark_changed = true;
                }
            });
        if ui.button(t!("default").to_string()).small().clicked() {
            reset = true;
        }
    });
    if reset {
        light.clear();
        dark.clear();
        return true;
    }
    if light_changed {
        *light = color_to_hex(light_color);
    }
    if dark_changed {
        *dark = color_to_hex(dark_color);
    }
    light_changed || dark_changed
}

fn parse_hover_percent(value: &str) -> Option<u32> {
    value
        .trim()
        .trim_end_matches('%')
        .parse::<u32>()
        .ok()
        .filter(|percent| *percent <= 100)
}

fn theme_percent_row(
    ui: &mut Ui<'_>,
    label: &str,
    light: &mut String,
    dark: &mut String,
    light_default: u32,
    dark_default: u32,
) {
    let mut light_percent = parse_hover_percent(light).unwrap_or(light_default);
    let mut dark_percent = parse_hover_percent(dark).unwrap_or(dark_default);
    let mut light_changed = false;
    let mut dark_changed = false;
    let mut reset = false;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(label).w(220.0);
        ui.container(Style::row().w(190.0).gap(4.0).items_center())
            .children(|ui| {
                if ui.slider(&mut light_percent, 0..=100).w(136.0).changed() {
                    light_changed = true;
                }
                ui.text(format!("{light_percent}%")).w(42.0);
            });
        ui.container(Style::row().w(190.0).gap(4.0).items_center())
            .children(|ui| {
                if ui.slider(&mut dark_percent, 0..=100).w(136.0).changed() {
                    dark_changed = true;
                }
                ui.text(format!("{dark_percent}%")).w(42.0);
            });
        if ui.button(t!("default").to_string()).small().clicked() {
            reset = true;
        }
    });
    if reset {
        light.clear();
        dark.clear();
        return;
    }
    if light_changed {
        *light = light_percent.to_string();
    }
    if dark_changed {
        *dark = dark_percent.to_string();
    }
}

fn settings_path_row(
    ui: &mut Ui<'_>,
    label: impl std::fmt::Display,
    value: &mut String,
    read_only: bool,
    placeholder: Option<&str>,
) -> bool {
    let theme = ui.theme();
    let mut open_clicked = false;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label.to_string())
            .w(150.0)
            .text_color(theme.foreground);
        let mut input = ui.text_input(value);
        if read_only {
            input = input.read_only();
        }
        if let Some(placeholder) = placeholder {
            input = input.placeholder(placeholder);
        }
        input.mono().w_fill();
        ui.container(Style::row().w(84.0).justify_end())
            .children(|ui| {
                open_clicked = ui.button(t!("open_folder_2").to_string()).small().clicked();
            });
    });
    open_clicked
}

fn open_settings_dir(app: &mut App, dir: &std::path::Path) {
    if let Err(error) = std::fs::create_dir_all(dir) {
        log::error!("无法创建设置目录：{error}");
    }
    let _ = app.execute_shell(
        crate::application::shell::ShellOpenTarget::Folder(dir.to_string_lossy().into_owned()),
        "settings",
        "open_folder",
    );
}

fn encode_issue_url_component(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn offset_issue_url(build: Option<u32>, status: &str, diagnostics: &str) -> String {
    let build = build
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    let diagnostics: String = diagnostics.chars().take(4000).collect();
    let title = format!("Missing kernel offset snapshot for Windows Build {build}");
    let body = format!(
        "Windows Build: {build}\nStatus: {status}\n\nDiagnostics:\n```\n{diagnostics}\n```\n"
    );
    format!(
        "https://github.com/piz-ewing/OpenSysView/issues/new?title={}&body={}",
        encode_issue_url_component(&title),
        encode_issue_url_component(&body)
    )
}

fn mcp_guide(addr: &str, port: &str, token: &str) -> String {
    let endpoint = format!("http://{addr}:{port}/mcp");
    t!("mcp_guide", endpoint = endpoint.as_str(), token = token).to_string()
}

impl App {
    pub fn settings_window(&mut self, ui: &mut Ui<'_>) {
        let tabs: Vec<(usize, String)> = ["常规", "驱动", "工具设置", "MCP", "外观", "偏移"]
            .iter()
            .enumerate()
            .map(|(index, label)| (index, tr(label).into_owned()))
            .collect();
        let theme_mode_before = self.theme_mode;
        let mut settings_snapshot = self
            .settings_snapshot
            .take()
            .unwrap_or_else(|| self.settings.clone());
        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            crate::ui::classic_tabs(ui, &mut self.settings.tab, &tabs);
            let tab = self.settings.tab.min(tabs.len().saturating_sub(1));
            self.settings.tab = tab;
            if tab != 1 {
                self.file_drop_hover = None;
            }
            match tab {
                0 => {
                    let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
                        ui.column().w_fill().gap(12).children(|ui| {
                            self.settings_general_tab(ui);
                        });
                    });
                    self.sync_scroll_position(ui, "scroll:settings-0", &scroll);
                }
                1 => {
                    let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
                        ui.column().w_fill().gap(12).children(|ui| {
                            self.settings_driver_tab(ui);
                        });
                    });
                    self.sync_scroll_position(ui, "scroll:settings-1", &scroll);
                }
                2 => {
                    let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
                        ui.column().w_fill().gap(12).children(|ui| {
                            self.settings_tools_tab(ui);
                        });
                    });
                    self.sync_scroll_position(ui, "scroll:settings-2", &scroll);
                }
                3 => self.settings_mcp_tab(ui),
                4 => self.settings_appearance_tab(ui),
                _ => {
                    let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
                        ui.column().w_fill().gap(12).children(|ui| {
                            self.settings_offsets_tab(ui);
                        });
                    });
                    self.sync_scroll_position(ui, "scroll:settings-5", &scroll);
                }
            }
        });
        let settings_changed = self.settings != settings_snapshot;
        let mode_changed = self.theme_mode != theme_mode_before;
        let appearance_changed = mode_changed
            || self.settings.theme_style != settings_snapshot.theme_style
            || self.settings.appearance_scale != settings_snapshot.appearance_scale
            || self.settings.font_color != settings_snapshot.font_color
            || self.settings.theme_accent_light != settings_snapshot.theme_accent_light
            || self.settings.theme_accent_dark != settings_snapshot.theme_accent_dark
            || self.settings.theme_hover_light != settings_snapshot.theme_hover_light
            || self.settings.theme_hover_dark != settings_snapshot.theme_hover_dark
            || self.settings.theme_hover_opacity_light
                != settings_snapshot.theme_hover_opacity_light
            || self.settings.theme_hover_opacity_dark != settings_snapshot.theme_hover_opacity_dark
            || self.settings.theme_selection_opacity_light
                != settings_snapshot.theme_selection_opacity_light
            || self.settings.theme_selection_opacity_dark
                != settings_snapshot.theme_selection_opacity_dark
            || self.settings.opacity != settings_snapshot.opacity;
        if appearance_changed {
            self.apply_theme(ui);
        }
        if settings_changed || mode_changed {
            self.save_config();
            settings_snapshot = self.settings.clone();
        }
        self.settings_snapshot = Some(settings_snapshot);
    }

    fn settings_general_tab(&mut self, ui: &mut Ui<'_>) {
        settings_group(ui, t!("general_settings"), |ui| {
            let ctx_before = self.settings.ctx_menu;
            if ui
                .checkbox(
                    &mut self.settings.ctx_menu,
                    t!("enable_context_menu").to_string(),
                )
                .changed()
                && self.settings.ctx_menu != ctx_before
            {
                let request = crate::application::shell::SetContextMenuRequest {
                    enabled: self.settings.ctx_menu,
                    origin: Some(crate::application::operation::UiOrigin {
                        page: "settings",
                        entry: "context_menu",
                    }),
                };
                if self.execute_user(Ok(request)).completed().is_none() {
                    self.settings.ctx_menu = ctx_before;
                    log::error!("Failed to update context menu setting");
                    self.notify_toast(Some(ToastMessage::error(
                        t!("registry_update_failed").to_string(),
                    )));
                }
            }
            ui.checkbox(
                &mut self.settings.close_to_tray,
                t!("minimize_to_tray_on_close").to_string(),
            );
            ui.checkbox(
                &mut self.settings.start_tray,
                t!("start_minimized_to_tray").to_string(),
            );
            let autostart_before = self.settings.autostart;
            if ui
                .checkbox(
                    &mut self.settings.autostart,
                    t!("start_with_windows").to_string(),
                )
                .changed()
                && self.settings.autostart != autostart_before
            {
                let request = crate::application::shell::SetAutostartRequest {
                    enabled: self.settings.autostart,
                    origin: Some(crate::application::operation::UiOrigin {
                        page: "settings",
                        entry: "autostart",
                    }),
                };
                if self.execute_user(Ok(request)).completed().is_none() {
                    self.settings.autostart = autostart_before;
                    log::error!("Failed to update autostart setting");
                    self.notify_toast(Some(ToastMessage::error(
                        t!("registry_update_failed").to_string(),
                    )));
                }
            }
            ui.checkbox(
                &mut self.settings.run_admin,
                format!(
                    "{} {}",
                    t!("run_as_administrator"),
                    t!("takes_effect_next_launch_hint")
                ),
            );
            ui.checkbox(
                &mut self.settings.table_typing_focus_filter,
                t!("table_typing_focus_filter"),
            )
            .tooltip(t!("table_typing_focus_filter_hint"));
            ui.checkbox(
                &mut self.settings.default_kernel_mode,
                t!("start_in_kernel_mode_by_default").to_string(),
            )
            .disabled(true);
            let debug_before = self.settings.debug_pass_blank_context;
            if ui
                .checkbox(
                    &mut self.settings.debug_pass_blank_context,
                    t!("debug_mode_pass_blank_context").to_string(),
                )
                .changed()
                && self.settings.debug_pass_blank_context != debug_before
            {
                // 调试模式开启时把控制台级别调到 DEBUG(3)，关闭时回到 INFO(2)。
                self.settings.console_log_level = if self.settings.debug_pass_blank_context {
                    3
                } else {
                    2
                };
                crate::services::logs::set_levels(
                    crate::services::logs::level_from_setting(self.settings.console_log_level),
                    crate::services::logs::level_from_setting(self.settings.file_log_level),
                );
            }
            let single_before = self.settings.single_instance;
            if ui
                .checkbox(
                    &mut self.settings.single_instance,
                    t!("single_instance").to_string(),
                )
                .changed()
                && self.settings.single_instance != single_before
            {
                if self.settings.single_instance {
                    if self.instance_guard.is_none() {
                        let request = crate::application::shell::AcquireSingleInstanceRequest {
                            origin: Some(crate::application::operation::UiOrigin {
                                page: "settings",
                                entry: "single_instance",
                            }),
                        };
                        match self.execute_user(Ok(request)).completed() {
                            Some(crate::windows::system::instance::Acquire::Acquired(guard)) => {
                                self.instance_guard = Some(guard);
                            }
                            Some(crate::windows::system::instance::Acquire::AlreadyRunning) => {
                                self.settings.single_instance = single_before;
                                log::warn!("Single instance already running");
                                self.notify_toast(Some(ToastMessage::warn(
                                    t!("single_instance_already_running").to_string(),
                                )));
                            }
                            None => {
                                self.settings.single_instance = single_before;
                            }
                        }
                    }
                } else {
                    self.instance_guard = None;
                }
            }
            let float_before = self.settings.console_float;
            if ui
                .checkbox(
                    &mut self.settings.console_float,
                    t!("show_console_as_floating_window_by_default").to_string(),
                )
                .changed()
                && self.settings.console_float != float_before
            {
                if self.settings.console_float {
                    self.console_open = false;
                } else if let Some(id) = self.console_window_id.take()
                    && ui.is_window_open(cpui::Window::named(("win", id)))
                {
                    self.pending_close_windows.push(id);
                }
            }
        });
        let console_log_before = self.settings.console_log_level;
        let file_log_before = self.settings.file_log_level;
        let log_level_options = [
            (0, "ERROR".to_owned()),
            (1, "WARN".to_owned()),
            (2, "INFO".to_owned()),
            (3, "DEBUG".to_owned()),
            (4, "TRACE".to_owned()),
        ];
        settings_group(ui, t!("log_settings"), |ui| {
            settings_form_row(ui, t!("console_log_level"), |ui| {
                ui.select(&mut self.settings.console_log_level, &log_level_options)
                    .small()
                    .w_fill();
            });
            settings_form_row(ui, t!("file_log_level"), |ui| {
                ui.select(&mut self.settings.file_log_level, &log_level_options)
                    .small()
                    .w_fill();
            });
        });
        if self.settings.console_log_level != console_log_before
            || self.settings.file_log_level != file_log_before
        {
            crate::services::logs::set_levels(
                crate::services::logs::level_from_setting(self.settings.console_log_level),
                crate::services::logs::level_from_setting(self.settings.file_log_level),
            );
        }
        self.settings_paths_section(ui);
        let mut reset_requested = false;
        settings_group(ui, t!("reset_config"), |ui| {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(t!("reset_config_hint")).muted().text_sm().w_fill();
                if ui
                    .button(t!("reset_config").to_string())
                    .small()
                    .outline()
                    .clicked()
                {
                    reset_requested = true;
                }
            });
        });
        if reset_requested {
            self.show_confirm_dialog(
                ui,
                t!("reset_config").to_string(),
                t!("reset_config_confirm").to_string(),
                crate::app::PendingDialogAction::ResetConfig,
            );
        }
    }

    fn settings_paths_section(&mut self, ui: &mut Ui<'_>) {
        settings_group(ui, t!("path_settings"), |ui| {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(t!("name")).muted().text_sm().w(150.0);
                ui.text(t!("path")).muted().text_sm().w_fill();
                ui.container(Style::row().w(84.0).justify_end())
                    .children(|ui| {
                        ui.text(t!("action")).muted().text_sm();
                    });
            });
            ui.separator();

            let mut config_display = crate::services::defaults::load().paths.appdata_dir.clone();
            if settings_path_row(ui, t!("config_directory"), &mut config_display, true, None) {
                let config_dir = self
                    .config_path
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .to_path_buf();
                open_settings_dir(self, &config_dir);
            }
            ui.separator();

            let mut log_display = crate::services::defaults::load().paths.log_dir.clone();
            if settings_path_row(ui, t!("log_directory"), &mut log_display, true, None) {
                let log_dir = crate::services::logs::directory();
                open_settings_dir(self, &log_dir);
            }
            ui.separator();

            if settings_path_row(
                ui,
                t!("symbol_cache_directory"),
                &mut self.settings.symbol_cache_dir,
                false,
                None,
            ) {
                let expanded =
                    crate::windows::expand_windows_env(self.settings.symbol_cache_dir.trim());
                let symbol_dir = if expanded.trim().is_empty() {
                    std::env::temp_dir().join("OpenSysView").join("symbols")
                } else {
                    std::path::PathBuf::from(expanded)
                };
                open_settings_dir(self, &symbol_dir);
            }
            ui.text(t!("symbol_cache_hint"))
                .muted()
                .text_sm()
                .w_fill();
        });
    }

    fn settings_tools_tab(&mut self, ui: &mut Ui<'_>) {
        let foreground = ui.theme().foreground;
        settings_group(ui, t!("source_settings"), |ui| {
            settings_form_row(ui, t!("toolbox_url"), |ui| {
                ui.text_input(&mut self.settings.repo_url).w_fill();
            });
            if settings_path_row(
                ui,
                t!("toolbox_folder"),
                &mut self.settings.repo_dir,
                false,
                Some(crate::services::defaults::load().paths.repo_dir.as_str()),
            ) {
                let toolbox_dir = repo_root(&self.settings.repo_dir);
                open_settings_dir(self, &toolbox_dir);
            }
        });
        settings_group(ui, t!("usage_stats"), |ui| {
            ui.row().w_fill().gap(16).items_center().children(|ui| {
                ui.checkbox(
                    &mut self.settings.count_runs,
                    t!("track_tool_launch_count").to_string(),
                );
                ui.checkbox(
                    &mut self.settings.sort_runs,
                    t!("sort_by_launch_count").to_string(),
                );
            });
        });
        settings_group(ui, t!("cleaner_settings"), |ui| {
            ui.row().w_fill().gap(10).items_start().children(|ui| {
                ui.text(t!("clean_paths")).w(150.0).text_color(foreground);
                ui.text_input(&mut self.settings.clean_paths)
                    .placeholder(t!("enter_clean_paths_one_per_line"))
                    .multiline(6)
                    .mono()
                    .w_fill();
            });
            settings_form_row(ui, t!("file_extensions"), |ui| {
                ui.text_input(&mut self.settings.clean_exts)
                    .placeholder("*.tmp;*.log;*.bak")
                    .mono()
                    .w_fill();
            });
        });
    }

    fn settings_mcp_tab(&mut self, ui: &mut Ui<'_>) {
        if self.settings.mcp_token.trim().is_empty()
            && let Err(error) = crate::services::config::ensure_mcp_token(&mut self.settings)
        {
            log::error!("Failed to generate MCP token: {error}");
        }
        let status = self.mcp_status();
        let running = matches!(
            status,
            crate::services::mcp::McpServiceStatus::Running { .. }
        );
        let starting = matches!(status, crate::services::mcp::McpServiceStatus::Starting);
        let (guide_addr, guide_port) = match &status {
            crate::services::mcp::McpServiceStatus::Running { addr, port } => {
                (addr.clone(), port.to_string())
            }
            _ => (
                self.settings.mcp_addr.clone(),
                self.settings.mcp_port.clone(),
            ),
        };
        let theme = ui.theme();
        ui.column().w_fill().h_fill().gap(10).children(|ui| {
            settings_group(ui, t!("mcp_service_control"), |ui| {
                ui.checkbox(
                    &mut self.settings.mcp_auto,
                    t!("start_mcp_automatically_on_launch").to_string(),
                );
                ui.checkbox(
                    &mut self.settings.mcp_allow_remote,
                    t!("mcp_allow_remote_listen").to_string(),
                )
                .disabled(running || starting);
                ui.text(t!("mcp_allow_remote_hint")).muted().text_sm();
                let dangerous_before = self.settings.mcp_allow_dangerous_writes;
                if ui
                    .checkbox(
                        &mut self.settings.mcp_allow_dangerous_writes,
                        t!("mcp_allow_dangerous_writes").to_string(),
                    )
                    .changed()
                    && self.settings.mcp_allow_dangerous_writes != dangerous_before
                {
                    let request =
                        crate::application::mcp::service::SetDangerousWritesRequest::new(
                            self.settings.mcp_allow_dangerous_writes,
                        )
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "settings_mcp",
                            entry: "allow_dangerous_writes",
                        });
                    if self.execute_user(Ok(request)).completed().is_none() {
                        self.settings.mcp_allow_dangerous_writes = dangerous_before;
                    }
                }
                ui.text(t!("mcp_allow_dangerous_writes_hint")).muted().text_sm();
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("address_2")).w(50.0);
                    ui.text_input(&mut self.settings.mcp_addr)
                        .disabled(running || starting)
                        .w(180.0);
                    ui.text(t!("port")).w(50.0);
                    ui.text_input(&mut self.settings.mcp_port)
                        .disabled(running || starting)
                        .w(90.0);
                    if ui
                        .button(t!("start").to_string())
                        .small()
                        .primary()
                        .disabled(running || starting)
                        .clicked()
                    {
                        self.execute_user(Ok(
                            crate::application::mcp::service::StartMcpRequest::new(None)
                                .with_origin(crate::application::operation::UiOrigin {
                                    page: "settings_mcp",
                                    entry: "start",
                                }),
                        ));
                    }
                    if ui
                        .button(t!("stop"))
                        .small()
                        .disabled(!running && !starting)
                        .clicked()
                    {
                        self.execute_user(Ok(
                            crate::application::mcp::service::StopMcpRequest::new().with_origin(
                                crate::application::operation::UiOrigin {
                                    page: "settings_mcp",
                                    entry: "stop",
                                },
                            ),
                        ));
                    }
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("access_token")).w(50.0);
                    ui.text_input(&mut self.settings.mcp_token)
                        .read_only()
                        .mono()
                        .w_fill();
                    if ui.button(t!("regenerate")).small().clicked() {
                        self.execute_user(Ok(
                            crate::application::mcp::service::RegenerateMcpTokenRequest::new()
                                .with_origin(crate::application::operation::UiOrigin {
                                    page: "settings_mcp",
                                    entry: "regenerate_token",
                                }),
                        ));
                    }
                });
                ui.row().w_fill().items_center().children(|ui| {
                    let (state, color) = match &status {
                        crate::services::mcp::McpServiceStatus::Running { addr, port } => {
                            (format!("{} ({addr}:{port})", t!("running")), theme.accent)
                        }
                        crate::services::mcp::McpServiceStatus::Starting => {
                            (t!("mcp_starting").to_string(), theme.accent)
                        }
                        crate::services::mcp::McpServiceStatus::Failed(error) => {
                            (format!("{}: {error}", t!("mcp_failed")), ui.theme().danger)
                        }
                        crate::services::mcp::McpServiceStatus::Stopped => (
                            t!("stopped").to_string(),
                            system_palette_color(&self.settings, ui.theme().is_dark(), 0),
                        ),
                    };
                    ui.text(format!("{}: ", t!("current_status"))).muted();
                    ui.text(state).text_color(color);
                });
            });
            ui.container(
                Style::column()
                    .w_fill()
                    .h_fill()
                    .gap(8)
                    .p(14)
                    .pt(12)
                    .bg(theme.surface)
                    .border(1.0, theme.border)
                    .rounded(6.0),
            )
            .children(|ui| {
                ui.row().w_fill().items_center().children(|ui| {
                    ui.text(t!("mcp_guide_title"))
                        .font_semibold()
                        .text_size(theme.font_size + 0.5);
                    ui.spacer();
                    let copied_remaining = ui.local_mut(
                        ("mcp_guide_copied",),
                        || None::<std::time::Instant>,
                        |copied_at| {
                            let stamp = (*copied_at)?;
                            let elapsed = stamp.elapsed();
                            if elapsed >= std::time::Duration::from_secs(1) {
                                *copied_at = None;
                                None
                            } else {
                                Some(std::time::Duration::from_secs(1) - elapsed)
                            }
                        },
                    );
                    if let Some(remaining) = copied_remaining {
                        ui.request_repaint_after(remaining);
                    }
                    let copied = copied_remaining.is_some();
                    let label = if copied {
                        t!("copied").to_string()
                    } else {
                        t!("copy").to_string()
                    };
                    if ui.button(label).small().disabled(copied).clicked() {
                        let guide = mcp_guide(&guide_addr, &guide_port, &self.settings.mcp_token);
                        ui.copy_text(guide);
                        ui.local_mut(
                            ("mcp_guide_copied",),
                            || None::<std::time::Instant>,
                            |at| {
                                *at = Some(std::time::Instant::now());
                            },
                        );
                        ui.request_repaint();
                        ui.request_repaint_after(std::time::Duration::from_secs(1));
                        self.notify_toast(Some(ToastMessage::info(t!("copied_to_clipboard").to_string())));
                    }
                });
                let mut guide = mcp_guide(&guide_addr, &guide_port, &self.settings.mcp_token);
                ui.text_input(&mut guide)
                    .multiline(16)
                    .read_only()
                    .mono()
                    .w_fill()
                    .h_fill();
            });
        });
    }

    fn settings_driver_tab(&mut self, ui: &mut Ui<'_>) {
        settings_group(ui, t!("driver_load_mode"), |ui| {
            let current = self.settings.driver_load_mode.min(1);
            let mut mode = current;
            ui.row().w_fill().gap(18).items_center().children(|ui| {
                ui.radio(&mut mode, 0, t!("standard_load_driver").to_string());
                ui.radio(&mut mode, 1, t!("command_line_load_driver").to_string());
            });
            if mode != current {
                if mode == 1 && !self.settings.command_load_safety_acknowledged {
                    self.show_confirm_dialog(
                        ui,
                        t!("command_load_safety_title").to_string(),
                        t!("command_load_safety_notice").to_string(),
                        crate::app::PendingDialogAction::EnableCommandLoadMode,
                    );
                } else {
                    self.settings.driver_load_mode = mode;
                }
            }
        });
        let default_driver_file = self.default_standard_driver_file();
        settings_group(ui, t!("standard_driver_config"), |ui| {
            ui.text(t!("standard_load_driver_hint")).muted().text_sm();
            ui.checkbox(
                &mut self.settings.standard_driver_use_custom_path,
                t!("use_custom_driver_path"),
            );
            let custom_path = self.settings.standard_driver_use_custom_path;
            settings_form_row(ui, t!("driver_file"), |ui| {
                let mut default_file = default_driver_file.clone();
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    let placeholder = t!("standard_driver_file_placeholder");
                    if custom_path {
                        ui.text_input(&mut self.settings.standard_driver_file)
                            .placeholder(placeholder)
                            .mono()
                            .w_fill();
                    } else {
                        ui.text_input(&mut default_file)
                            .placeholder(placeholder)
                            .mono()
                            .read_only()
                            .w_fill();
                    }
                    if ui.button(t!("browse_2").to_string()).small().clicked() {
                        ui.show_file_dialog(
                            "settings-drv-std",
                            FileDialog::open_file()
                                .title(t!("select_driver_file").to_string())
                                .filter("Driver Files", &["sys", "drv"]),
                        );
                    }
                });
            });
            settings_form_row(ui, t!("service_name"), |ui| {
                ui.text_input(&mut self.settings.standard_driver_service)
                    .placeholder(t!("service_name_placeholder"))
                    .w_fill();
            });
        });
        if self.settings.driver_load_mode.min(1) == 1 {
            settings_group(ui, t!("command_line_load_driver"), |ui| {
                ui.text(t!("command_script_hint")).muted().text_sm();
                ui.text(t!("command_load_safety_notice")).muted().text_sm();
                ui.checkbox(
                    &mut self.settings.command_load_safety_acknowledged,
                    t!("command_load_safety_ack"),
                );
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(t!("command_load_script"));
                    ui.text_input(&mut self.settings.command_load_script)
                        .multiline(8)
                        .mono()
                        .w_fill();
                });
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(t!("command_unload_script"));
                    ui.text_input(&mut self.settings.command_unload_script)
                        .multiline(4)
                        .mono()
                        .w_fill();
                });
            });
        }
        if let Some(paths) = ui.file_dialog_result("settings-drv-std")
            && let Some(path) = paths.first()
        {
            self.settings.standard_driver_use_custom_path = true;
            self.settings.standard_driver_file = path.to_string_lossy().into_owned();
        }
    }

    fn request_offset_status_refresh(&mut self) {
        let wake = self.background_wake();
        self.offset_status_loaded =
            crate::application::kernel::background::submit_offset_status_refresh(wake);
    }

    fn settings_offsets_tab(&mut self, ui: &mut Ui<'_>) {
        use crate::application::kernel::background;
        use crate::services::background::{OneShot, OneShotPoll, poll_slot};

        if let Some(poll) = poll_slot(&mut self.baseline_job) {
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready(Ok(message)) => {
                    log::info!("Diagnostic baseline collection completed: {message}");
                    let text =
                        t!("offset_baseline_complete", message = message.as_str()).to_string();
                    self.notify_toast(Some(ToastMessage::info(text)));
                }
                OneShotPoll::Ready(Err(error)) => {
                    log::warn!("Diagnostic baseline collection failed: {error}");
                    let text = t!("offset_baseline_failed", error = error.as_str()).to_string();
                    self.notify_toast(Some(ToastMessage::warn(text)));
                }
                OneShotPoll::Failed => {
                    log::error!("Diagnostic baseline background task terminated");
                    let text = t!("offset_baseline_task_failed").to_string();
                    self.notify_toast(Some(ToastMessage::warn(text)));
                }
            }
        }
        if let Some(poll) = background::poll_offset_status_refresh() {
            match poll {
                Ok(new_state) => {
                    if let Ok(mut state) = self.offset_status_state.lock() {
                        *state = new_state;
                    }
                    self.offset_status_loaded = true;
                }
                Err(()) => {
                    log::error!("Offset status refresh background task terminated");
                    let text = t!("offset_refresh_task_failed").to_string();
                    if let Ok(mut state) = self.offset_status_state.lock() {
                        state.status = text.clone();
                    }
                    self.offset_status_loaded = true;
                    self.notify_toast(Some(ToastMessage::warn(text)));
                }
            }
        }
        if let Some(poll) = poll_slot(&mut self.offset_update_job) {
            use crate::windows::kernel::offsets::builtin::SnapshotUpdateOutcome;
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready(Ok(SnapshotUpdateOutcome::Downloaded { os_build, bytes })) => {
                    log::info!("Offset snapshot updated: build={os_build} bytes={bytes}");
                    self.notify_toast(Some(ToastMessage::info(
                        t!(
                            "offset_update_complete",
                            build = os_build,
                            bytes = bytes
                        )
                        .to_string(),
                    )));
                    self.offset_status_loaded = false;
                    self.request_offset_status_refresh();
                }
                OneShotPoll::Ready(Ok(SnapshotUpdateOutcome::NotFound { os_build })) => {
                    log::warn!("Offset snapshot not found on GitHub: build={os_build}");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("offset_update_not_found", build = os_build).to_string(),
                    )));
                }
                OneShotPoll::Ready(Err(error)) => {
                    log::warn!("Offset snapshot update failed: {error}");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("offset_update_failed", error = error.as_str()).to_string(),
                    )));
                }
                OneShotPoll::Failed => {
                    log::error!("Offset snapshot update background task terminated");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("offset_update_task_failed").to_string(),
                    )));
                }
            }
        }
        if !self.offset_status_loaded {
            self.request_offset_status_refresh();
        }

        let theme = ui.theme();
        let small_size = theme.font_size - 1.0;
        let baseline_dir = crate::windows::kernel::offsets::baseline::baseline_dir();
        let baseline_dir_text = baseline_dir.display().to_string();
        let offset_cache_dir = crate::windows::kernel::offsets::builtin::cache_dir();
        let offset_cache_dir_text = offset_cache_dir.display().to_string();
        let refresh_pending = background::offset_status_refresh_pending();
        let updating = self.offset_update_job.is_some();
        let busy =
            self.baseline_job.is_some() || refresh_pending || updating;
        let connected = crate::application::kernel::actions::is_driver_connected();
        let current_build = crate::windows::kernel::offsets::current_os_build();
        let update_progress = if updating {
            self.offset_update_progress
                .lock()
                .ok()
                .map(|progress| progress.clone())
        } else {
            None
        };
        let (rows, status, diagnostics, level) = {
            let snapshot = self
                .offset_status_state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            (
                snapshot.rows.clone(),
                snapshot.status.clone(),
                snapshot.diagnostics.clone(),
                snapshot.level,
            )
        };
        let mut refresh_clicked = false;
        let mut copy_clicked = false;
        let mut update_clicked = false;
        let mut issue_clicked = false;
        let mut baseline_clicked = false;
        let mut open_baseline_clicked = false;

        settings_group(ui, t!("offset_status_title"), |ui| {
            if status.is_empty() {
                ui.text(t!("offset_status_checking"))
                    .muted()
                    .text_size(small_size)
                    .w_fill();
            } else {
                ui.text(status.as_str()).w_fill();
            }
            if level == crate::windows::kernel::offsets::status::OffsetStatusLevel::Missing {
                ui.text(t!("offset_missing_guidance"))
                    .text_color(theme.danger)
                    .text_size(small_size)
                    .w_fill();
            }
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(t!("offset_col_module"))
                    .w(120.0)
                    .font_semibold()
                    .text_size(small_size);
                ui.text(t!("offset_col_snapshot"))
                    .w(190.0)
                    .font_semibold()
                    .text_size(small_size);
                ui.text(t!("offset_col_provenance"))
                    .w_fill()
                    .font_semibold()
                    .text_size(small_size);
                ui.text(t!("offset_col_binding"))
                    .w(260.0)
                    .font_semibold()
                    .text_size(small_size);
            });
            for row in &rows {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text(row.first().map(String::as_str).unwrap_or(""))
                        .w(120.0)
                        .text_size(small_size)
                        .mono();
                    ui.text(row.get(1).map(String::as_str).unwrap_or(""))
                        .w(190.0)
                        .text_size(small_size);
                    ui.text(row.get(2).map(String::as_str).unwrap_or(""))
                        .w_fill()
                        .text_size(small_size)
                        .mono();
                    ui.text(row.get(3).map(String::as_str).unwrap_or(""))
                        .w(260.0)
                        .text_size(small_size);
                });
            }
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if ui
                    .button(t!("offset_refresh_status"))
                    .small()
                    .disabled(busy)
                    .clicked()
                {
                    refresh_clicked = true;
                }
                if ui
                    .button(t!("offset_update_snapshot"))
                    .small()
                    .primary()
                    .disabled(
                        updating
                            || refresh_pending
                            || self.baseline_job.is_some()
                            || current_build.is_none(),
                    )
                    .clicked()
                {
                    update_clicked = true;
                }
                if level == crate::windows::kernel::offsets::status::OffsetStatusLevel::Missing
                    && ui
                        .button(t!("offset_submit_issue"))
                        .small()
                        .clicked()
                {
                    issue_clicked = true;
                }
                if ui
                    .button(t!("offset_copy_diagnostics"))
                    .small()
                    .disabled(diagnostics.is_empty())
                    .clicked()
                {
                    copy_clicked = true;
                }
                if busy {
                    ui.text(t!("offset_working")).text_size(small_size);
                }
            });
            if let Some(progress) = update_progress.as_ref() {
                let fraction = progress
                    .total
                    .filter(|total| *total > 0)
                    .map(|total| (progress.downloaded as f32 / total as f32).clamp(0.0, 1.0))
                    .unwrap_or(0.0);
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    crate::ui::controls::progress::progress_bar(
                        ui,
                        fraction,
                        cpui::Sizing::FILL,
                        8.0,
                    );
                    crate::ui::controls::progress::progress_percent(ui, fraction);
                });
                let progress_text = match progress.total {
                    Some(total) if total > 0 => t!(
                        "offset_update_progress",
                        downloaded = progress.downloaded,
                        total = total
                    )
                    .to_string(),
                    _ => t!(
                        "offset_update_progress_unknown",
                        downloaded = progress.downloaded
                    )
                    .to_string(),
                };
                ui.text(progress_text)
                    .muted()
                    .text_size(small_size)
                    .w_fill();
                ui.request_repaint_after(std::time::Duration::from_millis(100));
            }
        });

        settings_group(ui, t!("offset_diagnostics_title"), |ui| {
            ui.text(
                t!(
                    "offset_baseline_directory",
                    path = baseline_dir_text.as_str()
                )
                .to_string(),
            )
            .mono()
            .text_size(small_size)
            .w_fill();
            ui.text(
                t!(
                    "offset_cache_directory",
                    path = offset_cache_dir_text.as_str()
                )
                .to_string(),
            )
            .mono()
            .text_size(small_size)
            .w_fill();
            ui.text(t!("offset_diagnostics_hint"))
                .muted()
                .text_size(small_size)
                .w_fill();
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if ui
                    .button(t!("offset_export_baseline"))
                    .primary()
                    .disabled(busy || !connected)
                    .clicked()
                {
                    baseline_clicked = true;
                }
                if ui
                    .button(t!("offset_open_baseline_dir"))
                    .small()
                    .clicked()
                {
                    open_baseline_clicked = true;
                }
            });
        });

        if copy_clicked {
            ui.copy_text(diagnostics.clone());
            self.notify_toast(Some(ToastMessage::info(
                t!("offset_diagnostics_copied").to_string(),
            )));
        }
        if open_baseline_clicked {
            open_settings_dir(self, &baseline_dir);
        }
        if refresh_clicked {
            self.request_offset_status_refresh();
            self.notify_toast(Some(ToastMessage::info(
                t!("offset_status_refreshed").to_string(),
            )));
        }
        if issue_clicked {
            let url = offset_issue_url(current_build, &status, &diagnostics);
            let _ = self.execute_shell(
                crate::application::shell::ShellOpenTarget::Url(url),
                "settings",
                "submit_offset_issue",
            );
        }
        if update_clicked
            && self.offset_update_job.is_none()
            && let Some(os_build) = current_build
        {
            if let Ok(mut progress) = self.offset_update_progress.lock() {
                *progress =
                    crate::windows::kernel::offsets::builtin::SnapshotUpdateProgress::default();
            }
            let progress = std::sync::Arc::clone(&self.offset_update_progress);
            let wake = self.background_wake();
            self.offset_update_job = Some(OneShot::spawn_wake_optional(
                move || {
                    let mut on_progress = |downloaded: u64, total: Option<u64>| {
                        if let Ok(mut state) = progress.lock() {
                            state.downloaded = downloaded;
                            state.total = total;
                        }
                    };
                    crate::windows::kernel::offsets::builtin::update_snapshot_for_build(
                        os_build,
                        &mut on_progress,
                    )
                },
                wake,
            ));
            ui.request_repaint_after(std::time::Duration::from_millis(50));
        }
        if self.offset_update_job.is_some() {
            ui.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if baseline_clicked && self.baseline_job.is_none() && connected {
            let wake = self.background_wake();
            self.baseline_job = Some(OneShot::spawn_wake_optional(
                move || {
                    crate::windows::kernel::offsets::baseline::collect_default_baseline()
                        .map_err(|error| error.to_string())
                },
                wake,
            ));
        }
    }

    fn settings_appearance_tab(&mut self, ui: &mut Ui<'_>) {
        let theme = ui.theme();
        ui.column().w_fill().h_fill().gap(10).children(|ui| {
            let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
                ui.column().w_fill().gap(12).children(|ui| {
                    settings_group(ui, t!("appearance_2"), |ui| {
                        settings_form_row(ui, t!("theme_style"), |ui| {
                            ui.select(
                                &mut self.settings.theme_style,
                                &[
                                    (0, t!("theme_cold_moon")),
                                    (5, t!("theme_china_red")),
                                    (6, t!("theme_new_year")),
                                    (7, t!("theme_graffiti")),
                                    (3, t!("theme_geek")),
                                    (1, t!("theme_utility")),
                                    (4, t!("theme_christmas")),
                                    (2, t!("theme_classic")),
                                ],
                            )
                            .small()
                            .w_fill();
                        });
                        settings_form_row(ui, t!("theme_depth"), |ui| {
                            let mut mode = usize::from(self.theme_mode);
                            ui.select(
                                &mut mode,
                                &[(0, t!("system_2")), (1, t!("light_mode")), (2, t!("dark"))],
                            )
                            .small()
                            .w_fill();
                            if mode != usize::from(self.theme_mode) {
                                self.theme_mode = mode as u8;
                            }
                        });
                        settings_form_row(ui, t!("font_and_ui_scale"), |ui| {
                            ui.select(
                                &mut self.settings.appearance_scale,
                                &[
                                    (4, "80%"),
                                    (0, "100%"),
                                    (1, "110%"),
                                    (2, "125%"),
                                    (3, "150%"),
                                ],
                            )
                            .small()
                            .w_fill();
                        });
                        settings_form_row(ui, t!("font"), |ui| {
                            ui.select(
                                &mut self.settings.appearance_font,
                                &[(0, "Microsoft YaHei UI"), (1, "Segoe UI"), (2, "SimSun")],
                            )
                            .small()
                            .w_fill();
                        });
                        let default_font_color = theme.foreground;
                        let mut font_color = parse_hex_color(&self.settings.font_color)
                            .unwrap_or(default_font_color);
                        let mut font_color_changed = false;
                        settings_form_row(ui, t!("global_font_color"), |ui| {
                            if ui.color_picker(&mut font_color).changed() {
                                font_color_changed = true;
                            }
                            if ui.button(t!("default")).small().clicked() {
                                self.settings.font_color.clear();
                            }
                        });
                        if font_color_changed {
                            self.settings.font_color = color_to_hex(font_color);
                        }
                        settings_form_row(ui, t!("window_opacity"), |ui| {
                            let mut opacity = self
                                .settings
                                .opacity
                                .trim()
                                .parse::<u32>()
                                .unwrap_or(100)
                                .clamp(10, 100);
                            if ui.button("-").small().clicked() {
                                opacity = opacity.saturating_sub(5).max(10);
                            }
                            ui.slider(&mut opacity, 10..=100).w(260.0);
                            if ui.button("+").small().clicked() {
                                opacity = (opacity + 5).min(100);
                            }
                            ui.text(format!("{opacity}%")).w(48.0);
                            let value = opacity.to_string();
                            if self.settings.opacity != value {
                                self.settings.opacity = value;
                            }
                        });
                    });
                    let overrides =
                        crate::ui::theme::ThemeColorOverrides::from_settings(&self.settings);
                    let light_base = crate::ui::theme::effective_theme(
                        self.settings.theme_style as u8,
                        false,
                        &overrides,
                    );
                    let dark_base = crate::ui::theme::effective_theme(
                        self.settings.theme_style as u8,
                        true,
                        &overrides,
                    );
                    settings_group(ui, t!("theme_colors"), |ui| {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.text(t!("item")).w(220.0);
                            ui.text(t!("light_mode")).w(190.0);
                            ui.text(t!("dark_mode")).w(190.0);
                        });
                        theme_color_row(
                            ui,
                            &t!("accent_color").to_string(),
                            &mut self.settings.theme_accent_light,
                            &mut self.settings.theme_accent_dark,
                            light_base.accent,
                            dark_base.accent,
                        );
                        theme_color_row(
                            ui,
                            &t!("hover_color").to_string(),
                            &mut self.settings.theme_hover_light,
                            &mut self.settings.theme_hover_dark,
                            light_base.accent_hover,
                            dark_base.accent_hover,
                        );
                        let style = self.settings.theme_style as u8;
                        let light_opacity =
                            (crate::ui::theme::default_table_hover_opacity(style, false) * 100.0)
                                .round() as u32;
                        let dark_opacity =
                            (crate::ui::theme::default_table_hover_opacity(style, true) * 100.0)
                                .round() as u32;
                        theme_percent_row(
                            ui,
                            &t!("hover_opacity").to_string(),
                            &mut self.settings.theme_hover_opacity_light,
                            &mut self.settings.theme_hover_opacity_dark,
                            light_opacity,
                            dark_opacity,
                        );
                        let light_selection =
                            (crate::ui::theme::default_table_selection_opacity(style, false)
                                * 100.0)
                                .round() as u32;
                        let dark_selection = (crate::ui::theme::default_table_selection_opacity(
                            style, true,
                        ) * 100.0)
                            .round() as u32;
                        theme_percent_row(
                            ui,
                            &t!("selection_opacity").to_string(),
                            &mut self.settings.theme_selection_opacity_light,
                            &mut self.settings.theme_selection_opacity_dark,
                            light_selection,
                            dark_selection,
                        );
                    });
                    settings_group(ui, t!("system_colors"), |ui| {
                        let presets = crate::ui::theme::system_palette::presets();
                        let current_key = self
                            .settings
                            .system_color_preset
                            .trim()
                            .to_ascii_lowercase();
                        let is_custom = current_key == "custom";
                        let mut options = Vec::with_capacity(presets.len() + 2);
                        options.push((0usize, t!("color_preset_default").to_string()));
                        for (index, preset) in presets.iter().enumerate() {
                            options.push((index + 1, preset.name.clone()));
                        }
                        let custom_index = options.len();
                        if is_custom {
                            options.push((custom_index, t!("custom").to_string()));
                        }
                        let mut selected = if is_custom {
                            custom_index
                        } else {
                            presets
                                .iter()
                                .position(|preset| preset.key.eq_ignore_ascii_case(&current_key))
                                .map_or(0, |index| index + 1)
                        };
                        let mut chosen_preset: Option<String> = None;
                        settings_form_row(ui, t!("color_preset"), |ui| {
                            let before = selected;
                            ui.select(&mut selected, &options).small().w_fill();
                            if selected != before {
                                chosen_preset = Some(if selected == 0 {
                                    "default".into()
                                } else if selected <= presets.len() {
                                    presets[selected - 1].key.clone()
                                } else {
                                    "custom".into()
                                });
                            }
                        });
                        if let Some(preset) = chosen_preset {
                            choose_system_color_preset(&mut self.settings, &preset);
                        }
                        let resolved_light =
                            crate::ui::theme::system_palette::resolve_system_palette(
                                &self.settings,
                                false,
                            );
                        let resolved_dark =
                            crate::ui::theme::system_palette::resolve_system_palette(
                                &self.settings,
                                true,
                            );
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.text(t!("item")).w(220.0);
                            ui.text(t!("light_mode")).w(190.0);
                            ui.text(t!("dark_mode")).w(190.0);
                        });
                        for (index, label) in COLOR_ITEMS.iter().enumerate() {
                            let mut light_color = resolved_light[index];
                            let mut dark_color = resolved_dark[index];
                            let mut light_changed = false;
                            let mut dark_changed = false;
                            ui.row().w_fill().gap(8).items_center().children(|ui| {
                                ui.text(tr(label).into_owned()).w(220.0);
                                ui.container(Style::row().w(190.0).items_center())
                                    .children(|ui| {
                                        if ui.color_picker(&mut light_color).changed() {
                                            light_changed = true;
                                        }
                                    });
                                ui.container(Style::row().w(190.0).items_center())
                                    .children(|ui| {
                                        if ui.color_picker(&mut dark_color).changed() {
                                            dark_changed = true;
                                        }
                                    });
                            });
                            if light_changed || dark_changed {
                                freeze_custom_system_colors(
                                    &mut self.settings,
                                    &resolved_light,
                                    &resolved_dark,
                                );
                                if light_changed {
                                    self.settings.system_colors_light[index] =
                                        color_to_hex(light_color);
                                }
                                if dark_changed {
                                    self.settings.system_colors_dark[index] =
                                        color_to_hex(dark_color);
                                }
                            }
                        }
                    });
                });
            });
            self.sync_scroll_position(ui, "scroll:settings-3", &scroll);
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("opacity_and_overlay_strength_apply_immed_6e17ba29").to_string())
                    .muted()
                    .text_sm();
                ui.spacer();
                if ui
                    .button(t!("restore_defaults").to_string())
                    .small()
                    .clicked()
                {
                    self.settings.reset_appearance();
                    self.theme_mode = 0;
                    self.notify_toast(Some(ToastMessage::info(
                        t!("default_settings_restored").to_string(),
                    )));
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::config::SettingsState;
    use crate::ui::theme::system_palette::resolve_system_palette;

    #[test]
    fn hover_opacity_percent_accepts_valid_values_only() {
        assert_eq!(parse_hover_percent("35"), Some(35));
        assert_eq!(parse_hover_percent(" 28% "), Some(28));
        assert_eq!(parse_hover_percent("0"), Some(0));
        assert_eq!(parse_hover_percent("100"), Some(100));
        assert_eq!(parse_hover_percent("101"), None);
        assert_eq!(parse_hover_percent(""), None);
        assert_eq!(parse_hover_percent("-5"), None);
        assert_eq!(parse_hover_percent("abc"), None);
    }

    #[test]
    fn editing_a_preset_color_freezes_both_modes_into_custom() {
        let mut settings = SettingsState::default();
        settings.system_color_preset = "catppuccin".into();
        let light = resolve_system_palette(&settings, false);
        let dark = resolve_system_palette(&settings, true);
        freeze_custom_system_colors(&mut settings, &light, &dark);
        assert_eq!(settings.system_color_preset, "custom");
        assert_eq!(settings.system_colors_light.len(), 15);
        assert_eq!(settings.system_colors_dark.len(), 15);
        assert_eq!(settings.system_colors_light[0], color_to_hex(light[0]));
        assert_eq!(settings.system_colors_dark[14], color_to_hex(dark[14]));
    }

    #[test]
    fn offset_issue_url_encodes_build_and_diagnostics() {
        let url = offset_issue_url(Some(26300), "status text", "module=ntoskrnl");
        assert!(url.starts_with("https://github.com/piz-ewing/OpenSysView/issues/new?title="));
        assert!(url.contains("26300"));
        assert!(url.contains("body="));
        assert!(!url.contains(' '));
        assert!(!url.contains('\n'));
    }

    #[test]
    fn choosing_a_preset_clears_custom_arrays() {
        let mut settings = SettingsState::default();
        settings.system_color_preset = "custom".into();
        settings.system_colors_light[0] = "#123456".into();
        choose_system_color_preset(&mut settings, "nord");
        assert_eq!(settings.system_color_preset, "nord");
        assert_eq!(
            settings.system_colors_light,
            crate::services::defaults::load()
                .appearance
                .system_colors_light
                .to_vec()
        );
        choose_system_color_preset(&mut settings, "default");
        assert_eq!(settings.system_color_preset, "default");
    }
}
