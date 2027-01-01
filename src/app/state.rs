use super::*;
use cpui::{Color, IconName, Style};

fn about_badge(ui: &mut Ui<'_>, text: &str, foreground: Color, background: Color) {
    ui.container(
        Style::row()
            .px(9.0)
            .py(3.0)
            .rounded(999.0)
            .bg(background)
            .items_center(),
    )
    .children(|ui| {
        ui.text(text).text_sm().text_color(foreground);
    });
}

fn about_divider(ui: &mut Ui<'_>) {
    let border = ui.theme().border;
    ui.container(Style::row().w_fill().h(1.0).bg(border))
        .children(|_| {});
}

fn about_detail_row(ui: &mut Ui<'_>, label: &str, value: &str) {
    let theme = ui.theme();
    ui.row()
        .w_fill()
        .gap(10.0)
        .items_center()
        .py(6.0)
        .children(|ui| {
            ui.text(label)
                .w(86.0)
                .text_sm()
                .text_color(theme.muted_foreground);
            ui.text(value)
                .w_fill()
                .text_sm()
                .text_color(theme.foreground)
                .selectable();
        });
}

impl App {
    pub fn apply_theme(&mut self, ui: &mut Ui<'_>) {
        let font_color = crate::domain::common::parse_hex_color_u32(&self.settings.font_color);
        let overrides = theme::ThemeColorOverrides::from_settings(&self.settings);
        theme::apply_with_overrides(
            ui,
            self.theme_mode,
            self.settings.theme_style as u8,
            self.settings.appearance_scale,
            font_color,
            &overrides,
        );
        self.apply_wallpaper(ui);
        self.sync_window_opacity(ui);
    }

    fn apply_wallpaper(&mut self, ui: &mut Ui<'_>) {
        let wallpaper = theme::wallpaper_spec().and_then(|(key, opacity, fit)| {
            if let Some(existing) = self.wallpapers.get(key) {
                return Some(existing.clone());
            }
            let bitmap = self.icons.get(key)?;
            let (width, height) = bitmap.size();
            let wallpaper = Arc::new(cpui::Wallpaper::new(
                width,
                height,
                bitmap.rgba(),
                opacity,
                fit,
            )?);
            self.wallpapers.insert(key, wallpaper.clone());
            Some(wallpaper)
        });
        ui.set_wallpaper(wallpaper);
    }

    pub(crate) fn refresh_gui_atoms_now(&mut self) {
        if let Some(def) = self.data.table_mut("guiAtoms") {
            def.rows = crate::windows::system::gui::atoms();
        }
    }

    pub fn appearance_restart_required(&self) -> bool {
        self.settings.appearance_font != self.appearance_font_active
    }

    pub fn window_opacity_percent(&self) -> u8 {
        self.settings
            .opacity
            .trim()
            .parse::<i32>()
            .unwrap_or(100)
            .clamp(10, 100) as u8
    }

    pub(super) fn sync_window_opacity(&mut self, ui: &mut Ui<'_>) {
        use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let Ok(handle) = ui.window_handle() else {
            return;
        };
        let RawWindowHandle::Win32(win32) = handle.as_raw() else {
            return;
        };
        let hwnd = win32.hwnd.get() as isize;
        let opacity = self.window_opacity_percent();
        if self.window_opacity_applied.get(&hwnd).copied() == Some(opacity) {
            return;
        }
        crate::windows::system::window::set_window_opacity(hwnd, opacity);
        self.window_opacity_applied.insert(hwnd, opacity);
    }

    pub fn console_visible(&self) -> bool {
        (self.console_open && !self.settings.console_float) || self.console_window_id.is_some()
    }

    pub fn toggle_console(&mut self, ui: &mut Ui<'_>) {
        if self.settings.console_float {
            if let Some(id) = self.console_window_id {
                if ui.is_window_open(Window::named(("win", id))) {
                    self.pending_close_windows.push(id);
                    self.console_window_id = None;
                    return;
                }
                self.console_window_id = None;
            }
            self.console_open = false;
            let title = t!("console").to_string();
            let icon = self.icons.get("icons/console.ico");
            let before = self.next_win_id;
            self.open_window_kind_with_icon(ui, &title, 760.0, 460.0, WindowKind::Console, icon);
            if self.next_win_id > before {
                self.console_window_id = Some(self.next_win_id);
            }
        } else {
            if let Some(id) = self.console_window_id.take()
                && ui.is_window_open(Window::named(("win", id)))
            {
                self.pending_close_windows.push(id);
            }
            self.console_open = !self.console_open;
        }
    }

    pub fn open_settings(&mut self, ui: &mut Ui<'_>) {
        let title = t!("settings").to_string();
        let titlebar_height = crate::ui::theme::spec().titlebar.height;
        self.open_window_kind(
            ui,
            &title,
            870.0,
            615.0 - titlebar_height,
            WindowKind::Settings,
        );
    }

    pub(super) fn capture_navigation(&self) -> NavLocation {
        NavLocation {
            page: self.page,
            kernel_tab: self.kernel_tab,
            kernel_north: self.kernel_north.clone(),
            coder_tab: self.coder_tab,
            scan_type: self.scan_type,
            scan_left: self.scan_left,
            util_tab: self.util_tab,
            util_log_tab: self.util_log_tab,
            rev_tab: self.rev_tab,
            proc_filter_type: self.proc_filter_type,
            proc_filter: self.proc_filter.clone(),
            proc_regex: self.proc_regex,
            proc_tree: self.proc_tree,
            proc_selected: self.proc_selected,
            proc_selected_id: self.proc_selected_id.clone(),
            proc_selected_info: self.proc_selected_info.clone(),
        }
    }

    pub(super) fn restore_navigation(&mut self, location: NavLocation) {
        self.navigate_to_page(location.page);
        self.kernel_tab = location.kernel_tab;
        self.kernel_north = location.kernel_north;
        self.coder_tab = location.coder_tab;
        self.scan_type = location.scan_type;
        self.scan_left = location.scan_left;
        self.util_tab = location.util_tab;
        self.util_log_tab = location.util_log_tab;
        self.rev_tab = location.rev_tab;
        self.proc_filter_type = location.proc_filter_type;
        self.proc_filter = location.proc_filter;
        self.proc_regex = location.proc_regex;
        self.proc_tree = location.proc_tree;
        self.proc_selected = location.proc_selected;
        self.proc_selected_id = location.proc_selected_id;
        self.proc_selected_info = location.proc_selected_info;
        self.inspector_details_pid = None;
        self.inspector_details_tab = None;
    }

    pub(super) fn push_navigation(stack: &mut VecDeque<NavLocation>, location: NavLocation) {
        if stack.len() == 5 {
            stack.pop_front();
        }
        stack.push_back(location);
    }

    pub(super) fn page_unconsumed_edit_input(ui: &Ui<'_>) -> Option<PageEditInput> {
        let input = ui.input();
        if !input.preedit.is_empty() {
            return None;
        }
        let mut has_text_shortcut = false;
        let mut edit_key = None;
        for &shortcut in &input.shortcuts {
            if shortcut.mods.cmd || shortcut.mods.ctrl || shortcut.mods.alt {
                continue;
            }
            if !ui.shortcut_pressed(shortcut) {
                continue;
            }
            match shortcut.key {
                cpui::KeyCode::Char(_) => has_text_shortcut = true,
                cpui::KeyCode::Named(cpui::Key::Backspace) => {
                    edit_key = Some(PageEditInput::Backspace);
                }
                _ => {}
            }
        }
        if has_text_shortcut {
            let text: String = input.text.chars().filter(|ch| !ch.is_control()).collect();
            if !text.is_empty() {
                return Some(PageEditInput::Text(text));
            }
        }
        edit_key
    }

    pub(crate) fn filter_panel_present(&self, panel: &str) -> bool {
        self.page_filter_panels.iter().any(|item| item == panel)
            || self
                .previous_filter_panels
                .get(&self.current_filter_window)
                .is_some_and(|panels| panels.iter().any(|item| item == panel))
    }

    pub(crate) fn note_selected_row_key(&mut self, host: &str, key: Option<String>) {
        if self.selected_row_keys.get(host) != Some(&key) {
            self.selected_row_keys.insert(host.to_owned(), key);
        }
    }

    pub(crate) fn pending_filter_selection_return(
        &self,
        host: &str,
    ) -> Option<FilterSelectionReturn> {
        self.pending_filter_table_focus
            .as_ref()
            .and_then(|(window, pending, _, action)| {
                (*window == self.current_filter_window && pending == host).then_some(*action)
            })
    }

    pub(crate) fn take_pre_filter_selection(&mut self, host: &str) -> Option<String> {
        self.filter_selection_before.remove(host).flatten()
    }

    pub(crate) fn note_filter_panel_interaction(&mut self, panel: &str) {
        if self.active_filter_panel.as_deref() != Some(panel) {
            self.active_filter_panel = Some(panel.to_owned());
        }
    }

    /// 声明当前窗口本帧渲染了某个面板，即使该面板当前没有过滤框。
    pub(crate) fn mark_filter_panel_present(&mut self, panel: &str) {
        if !self.page_filter_panels.iter().any(|item| item == panel) {
            self.page_filter_panels.push(panel.to_owned());
        }
    }

    pub(super) fn filter_panel_present_current(&self, panel: &str) -> bool {
        self.page_filter_panels.iter().any(|item| item == panel)
    }

    pub(crate) fn apply_page_filter_fallback(&mut self, ui: &mut Ui<'_>) {
        if let Some((window, host, _, _)) = &self.pending_filter_table_focus
            && *window == self.current_filter_window
            && !self.page_filter_hosts.iter().any(|item| item == host)
        {
            // 页面/过滤栏已经离开，丢弃过期的待还焦点。
            self.pending_filter_table_focus = None;
        }
        if !self.settings.table_typing_focus_filter
            || self.filter_redirect_this_pass
            || ui.context_menu_open()
            || self.pending_dialog.is_some()
        {
            return;
        }
        // 多过滤框页面优先沿用当前聚焦/交互面板的过滤框；如果该面板本帧存在但
        // 没有过滤框（空面板、基础信息标签等），不要回退到其他面板的过滤框。
        // 只有当前没有活跃面板时才退回渲染顺序的第一个。
        let host = match self
            .active_filter_panel
            .clone()
            .filter(|panel| self.filter_panel_present_current(panel))
        {
            Some(panel) => self
                .page_filter_hosts
                .iter()
                .find(|host| {
                    self.filter_host_panels.get(*host).map(String::as_str) == Some(panel.as_str())
                })
                .cloned(),
            None => self.page_filter_hosts.first().cloned(),
        };
        let Some(host) = host else {
            return;
        };
        let Some(response) = self.filter_responses.get(&host).copied() else {
            return;
        };
        if response.focused() {
            return;
        }
        let Some(input) = Self::page_unconsumed_edit_input(ui) else {
            return;
        };
        let Some((len, last_start)) = self.filter_snapshots.get(&host).copied() else {
            return;
        };
        match input {
            PageEditInput::Text(text) => {
                ui.focus(&response);
                ui.replace_text(&response, len..len, &text);
                let end = len + text.len();
                ui.select_text(&response, end..end);
            }
            PageEditInput::Backspace => {
                if len == 0 {
                    // 过滤框为空时，Backspace 不应把焦点放进过滤框。
                    return;
                }
                // 列表未聚焦时没有光标位置，Backspace 作用于过滤词末尾；删空后
                // 与 Esc 一样把焦点放回列表，而不是停在空的过滤框上。
                let will_be_empty = len > last_start && last_start == 0;
                if len > last_start {
                    ui.replace_text(&response, last_start..len, "");
                }
                if will_be_empty {
                    // 下一 pass 由表格注册处还焦点，避开当前 Backspace 键盘来源，
                    // 不绘制整张列表的焦点框。
                    self.pending_filter_table_focus = Some((
                        self.current_filter_window,
                        host.clone(),
                        self.filter_pass,
                        FilterSelectionReturn::Restore,
                    ));
                    self.filter_redirect_this_pass = true;
                } else {
                    ui.focus(&response);
                    ui.select_text(&response, last_start..last_start);
                }
            }
        }
    }

    pub(super) fn observe_navigation(&mut self) {
        let current = self.capture_navigation();
        let target = current.target();
        if let Some(previous) = self.nav_observed.replace(current) {
            if previous.target() != target {
                Self::push_navigation(&mut self.nav_back, previous);
                self.nav_forward.clear();
            }
        }
    }

    pub(super) fn navigation_back(&mut self) {
        if let Some(previous) = self.nav_back.pop_back() {
            let current = self.capture_navigation();
            Self::push_navigation(&mut self.nav_forward, current);
            self.restore_navigation(previous);
            self.nav_observed = Some(self.capture_navigation());
        }
    }

    pub(super) fn navigation_forward(&mut self) {
        if let Some(next) = self.nav_forward.pop_back() {
            let current = self.capture_navigation();
            Self::push_navigation(&mut self.nav_back, current);
            self.restore_navigation(next);
            self.nav_observed = Some(self.capture_navigation());
        }
    }

    pub fn check_state(&self, key: &str) -> bool {
        match key {
            "console" => self.console_visible(),
            "ontop" => self.always_on_top,
            "invisible" => self.invisible,
            "kernel_mode" => self.kernel_mode,
            "locating" => self.locating,
            "admin" => self.elevated,
            "lang:system" => self.language_follows_system,
            "lang:en" => !self.language_follows_system && self.lang == 1,
            "lang:zh" => !self.language_follows_system && self.lang == 0,
            "theme_style:coldmoon" => self.settings.theme_style == 0,
            "theme_style:utility" => self.settings.theme_style == 1,
            "theme_style:classic" => self.settings.theme_style == 2,
            "theme_style:geek" => self.settings.theme_style == 3,
            "theme_style:christmas" => self.settings.theme_style == 4,
            "theme_style:china_red" => self.settings.theme_style == 5,
            "theme_style:new_year" => self.settings.theme_style == 6,
            "theme_style:graffiti" => self.settings.theme_style == 7,
            "theme_mode:system" => self.theme_mode == 0,
            "theme_mode:light" => self.theme_mode == 1,
            "theme_mode:dark" => self.theme_mode == 2,
            _ => false,
        }
    }

    pub fn dispatch(&mut self, ui: &mut Ui<'_>, cmd: Command) {
        match cmd {
            Command::Exit => {
                self.save_config();
                ui.quit();
            }
            Command::OpenSettings => self.open_settings(ui),
            Command::OpenAbout => ui.open_dialog("about"),
            Command::FeatureMap => self.open_feature_map(ui),
            Command::ToggleInspector => {
                if self.page == 0 && self.inspector_open {
                    self.inspector_open = false;
                } else {
                    self.inspector_open = true;
                    if self.page != 0 {
                        self.navigate_to_page(0);
                    }
                }
            }
            Command::ToolSearch => {
                if self.page == 5 && self.rev_tab == 0 {
                    if self.nav_back.is_empty() {
                        self.navigate_to_page(0);
                    } else {
                        self.navigation_back();
                    }
                } else {
                    self.navigate_to_page(5);
                    self.rev_tab = 0;
                }
            }
            Command::ToggleConsole => self.toggle_console(ui),
            Command::ToggleOntop => {
                self.always_on_top = !self.always_on_top;
                ui.set_always_on_top(self.always_on_top);
            }
            Command::ToggleInvisible => {
                if self.invisible || crate::windows::system::stealth::hidden_mode() {
                    log::info!("Invisible mode is already active");
                    self.notify_toast(Some(ToastMessage::info(t!("invisible_mode_active").to_string())));
                    return;
                }
                if self.hidden_mode_job.is_some() {
                    self.notify_toast(Some(ToastMessage::info(
                        t!("invisible_mode_switching").to_string(),
                    )));
                    return;
                }
                let request = crate::application::stealth::LaunchHiddenModeRequest::new()
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "shell",
                        entry: "invisible_mode",
                    });
                let _ = self.execute_user(Ok(request));
            }
            Command::ToggleKernelMode => self.request_kernel_mode_toggle(ui),
            Command::LocateProcess => {
                if self.locating {
                    self.stop_locator();
                    self.notify_toast(Some(ToastMessage::info(t!("window_locator_stopped").to_string())));
                } else {
                    match Locator::start() {
                        Ok(locator) => {
                            self.locator = Some(locator);
                            self.locating = true;
                            self.locate_ticker = self
                                .waker
                                .clone()
                                .map(|waker| Self::spawn_wake_ticker(waker, 16));
                            log::info!("Window locator started");
                        }
                        Err(error) => {
                            self.locating = false;
                            log::error!("Failed to start locator: {error}");
                            self.notify_toast(Some(ToastMessage::error(format!(
                                "{}: {error}",
                                t!("failed_to_start_locator")
                            ))));
                        }
                    }
                }
            }
            Command::Refresh => {
                if self.page == 0 {
                    let request = crate::application::process::ProcessRefreshRequest::new(
                        crate::application::process::RefreshReason::User,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "process",
                        entry: "refresh",
                    });
                    let _ = self.execute_user(Ok(request));
                } else if self.page == 1 {
                    self.last_refreshed_kernel = None;
                    self.k_hardware_loaded = false;
                    self.k_hardware_loading = false;
                }
            }
            Command::ExpandAll => {
                process_domain::collect_parent_ids(&self.processes, &mut self.proc_expanded);
                self.proc_expanded_revision = self.proc_expanded_revision.wrapping_add(1);
                self.table_collapsed.clear();
                self.notify_toast(Some(ToastMessage::info(t!("expanded_all").to_string())));
            }
            Command::CollapseAll => {
                self.proc_expanded.clear();
                self.proc_expanded_revision = self.proc_expanded_revision.wrapping_add(1);
                self.table_collapsed.clear();
                self.notify_toast(Some(ToastMessage::info(t!("collapsed_all").to_string())));
            }
            Command::Backward => self.navigation_back(),
            Command::Forward => self.navigation_forward(),
            Command::Reset => {
                self.table_columns.clear();
                self.table_gutter.clear();
                self.table_sort.clear();
                self.proc_sort = None;
                self.notify_toast(Some(ToastMessage::info(t!("layout_reset").to_string())));
            }
            Command::Run => {
                if let Err(error) = desktop::run_dialog() {
                    log::error!("Failed to open Run dialog: {error}");
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("failed_to_open_run_dialog")
                    ))));
                }
            }
            Command::Open => {
                let title = t!("open_file").to_string();
                ui.show_file_dialog("main-open", FileDialog::open_file().title(title));
            }
            Command::Save => self.save_current_page(ui),
            Command::Export => self.save_current_page(ui),
            Command::Admin => {
                if self.restart.is_some() {
                    return;
                }
                self.admin_hint.reset_latch();
                if self.elevated {
                    let _ = self.request_restart_privileges_prompt(
                        ui.window(),
                        "OpenSysView",
                        t!("switching_to_normal_privileges_requires_9c4b0ecd").to_string(),
                    );
                } else {
                    self.start_privilege_restart();
                }
            }
            Command::Manuals => {
                let _ = self.execute_shell(
                    crate::application::shell::ShellOpenTarget::Url(
                        "https://github.com/piz-ewing/OpenSysView/wiki".to_owned(),
                    ),
                    "app",
                    "manuals",
                );
            }
            Command::Donate => {
                let _ = self.execute_shell(
                    crate::application::shell::ShellOpenTarget::Url(
                        "https://github.com/piz-ewing/OpenSysView".to_owned(),
                    ),
                    "app",
                    "donate",
                );
            }
            Command::Subscribe => {
                let _ = self.execute_shell(
                    crate::application::shell::ShellOpenTarget::Url(
                        "https://github.com/piz-ewing/OpenSysView".to_owned(),
                    ),
                    "app",
                    "subscribe",
                );
            }
            Command::UpdateCheck => self.open_update_window(ui),
            Command::LangSystem => {
                self.language_follows_system = true;
                self.lang = crate::services::config::system_language();
                crate::messages::set_language(self.lang);
                ui.set_language(language_tag(self.lang));
                ui.set_title(window_title());
                self.save_config();
            }
            Command::LangEn => {
                self.language_follows_system = false;
                self.lang = 1;
                crate::messages::set_language(self.lang);
                ui.set_language(language_tag(self.lang));
                ui.set_title(window_title());
                self.save_config();
            }
            Command::LangZh => {
                self.language_follows_system = false;
                self.lang = 0;
                crate::messages::set_language(self.lang);
                ui.set_language(language_tag(self.lang));
                ui.set_title(window_title());
                self.save_config();
            }
            Command::ThemePreset(preset) => {
                self.settings.theme_style = usize::from(preset);
                self.apply_theme(ui);
                self.save_config();
            }
            Command::ThemeMode(mode) => {
                self.theme_mode = mode;
                self.apply_theme(ui);
                self.save_config();
            }
            Command::GoTab(page) => {
                self.navigate_to_page(page);
            }
        }
    }

    pub(super) fn flush_logs_to_console(&mut self) {
        let lines = logs::drain(&mut self.log_cursor);
        if !lines.is_empty() {
            self.console_output.extend(lines);
            let overflow = self.console_output.len().saturating_sub(5000);
            if overflow > 0 {
                self.console_output.drain(..overflow);
            }
        }
    }

    /// 统一的页面切换入口；只更新当前页面，不抢主窗口焦点。
    pub fn navigate_to_page(&mut self, page: usize) {
        self.page = page;
    }

    pub(crate) fn cycle_interval(cycle: usize) -> Option<Duration> {
        match cycle {
            0 => Some(Duration::from_secs(1)),
            1 => Some(Duration::from_secs(2)),
            2 => Some(Duration::from_secs(5)),
            _ => None,
        }
    }

    pub(super) fn apply_process_snapshot(&mut self, mut snapshot: ProcessSnapshot) {
        let now = Instant::now();
        let day = crate::services::traffic::today_key();
        if !snapshot.process_traffic.is_empty() || !snapshot.endpoint_traffic.is_empty() {
            {
                let mut history = self
                    .traffic_history
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                for delta in &snapshot.process_traffic {
                    history.record_process(
                        &day,
                        delta.pid,
                        &delta.name,
                        &delta.path,
                        delta.uploaded,
                        delta.downloaded,
                    );
                }
                for delta in &snapshot.endpoint_traffic {
                    history.record_endpoint(
                        &day,
                        delta.pid,
                        &delta.remote,
                        delta.port,
                        &delta.path,
                        delta.uploaded,
                        delta.downloaded,
                    );
                }
                history.prune(crate::services::traffic::HISTORY_DAYS);
            }
            if self.traffic_save_deadline.is_none() {
                self.traffic_save_deadline = Some(now + Duration::from_secs(10));
            }
        }
        self.proc_lifecycle.set_keep_exited(self.proc_exited, now);
        self.proc_lifecycle.observe(&snapshot.processes, now);
        let mut expanded_changed = false;
        for id in process_domain::parent_ids(&snapshot.processes) {
            if self.proc_seen_parents.insert(id.clone()) {
                self.proc_expanded.insert(id);
                expanded_changed = true;
            }
        }
        if expanded_changed {
            self.proc_expanded_revision = self.proc_expanded_revision.wrapping_add(1);
        }
        let live = mem::take(&mut snapshot.processes);
        let previous = mem::replace(&mut self.processes, Vec::new());
        self.processes = self.proc_lifecycle.compose_tree(live, &previous);
        let mut instances = HashSet::new();
        process_domain::collect_process_instances(&self.processes, &mut instances);
        self.process_signature_overrides
            .retain(|pid, (create_time, _)| instances.contains(&(*pid, *create_time)));
        process_domain::apply_signatures(&mut self.processes, &self.process_signature_overrides);
        self.processes_revision = self.processes_revision.wrapping_add(1);
        self.status_summary = format_status(&snapshot);
        self.metrics = Some(snapshot);
        self.resolve_pending_locate();
    }

    pub fn select_process_pid(&mut self, pid: u32) {
        self.proc_hide_system = false;
        self.pending_locate = Some((pid, None));
        self.resolve_pending_locate();
        if self.pending_locate.is_some() {
            self.pending_locate = None;
            log::warn!("Process not found");
            self.notify_toast(Some(ToastMessage::warn(t!("process_not_found").to_string())));
        }
    }

    pub(crate) fn route_is_disabled(&self, cells: &[String]) -> bool {
        self.route_disabled
            .iter()
            .any(|disabled| crate::windows::network::network::route_rows_match(disabled, cells))
    }

    pub(crate) fn route_disabled_position(&self, cells: &[String]) -> Option<usize> {
        self.route_disabled.iter().position(|disabled| {
            crate::windows::network::network::route_rows_match(disabled, cells)
        })
    }

    pub(crate) fn route_disabled_position_by_fields(
        &self,
        destination: &str,
        mask: &str,
        gateway: &str,
        interface_index: u32,
        metric: u32,
    ) -> Option<usize> {
        self.route_disabled.iter().position(|disabled| {
            crate::windows::network::network::route_row_matches_fields(
                disabled,
                destination,
                mask,
                gateway,
                interface_index,
                metric,
            )
        })
    }

    /// 将已禁用路由重新合并回路由表，并为它们设置灰色行样式。
    pub(crate) fn route_apply_rows(&mut self, mut rows: Vec<Vec<String>>) {
        rows.extend(self.route_disabled.iter().cloned());
        crate::windows::network::network::sort_route_rows(&mut rows);
        let mut classes = serde_json::Map::new();
        for (index, row) in rows.iter().enumerate() {
            if self
                .route_disabled
                .iter()
                .any(|disabled| crate::windows::network::network::route_rows_match(disabled, row))
            {
                classes.insert(
                    index.to_string(),
                    serde_json::Value::String("row-gray".into()),
                );
            }
        }
        if let Some(def) = self.data.table_mut("routes") {
            def.rows = rows;
            def.row_class = (!classes.is_empty()).then_some(serde_json::Value::Object(classes));
        }
    }

    /// 立即刷新当前路由表中禁用行的灰色样式，不等待后台重新枚举。
    pub(crate) fn route_refresh_disabled_style(&mut self) {
        let disabled = self.route_disabled.clone();
        if let Some(def) = self.data.table_mut("routes") {
            let mut classes = serde_json::Map::new();
            for (index, row) in def.rows.iter().enumerate() {
                if disabled
                    .iter()
                    .any(|entry| crate::windows::network::network::route_rows_match(entry, row))
                {
                    classes.insert(
                        index.to_string(),
                        serde_json::Value::String("row-gray".into()),
                    );
                }
            }
            def.row_class = (!classes.is_empty()).then_some(serde_json::Value::Object(classes));
        }
    }

    pub(super) fn spawn_wake_ticker(waker: Waker, interval_ms: u64) -> Arc<AtomicBool> {
        let stop = Arc::new(AtomicBool::new(false));
        let interval = Duration::from_millis(interval_ms.max(1));
        let scheduler = wake_ticker_scheduler();
        let mut entries = scheduler.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.push(WakeTickerEntry {
            waker,
            interval,
            next: Instant::now() + interval,
            stop: stop.clone(),
        });
        scheduler.wakeup.notify_one();
        stop
    }

    pub(super) fn stop_ticker(ticker: &mut Option<Arc<AtomicBool>>) {
        if let Some(stop) = ticker.take() {
            stop.store(true, Ordering::Relaxed);
            wake_ticker_scheduler().wakeup.notify_one();
        }
    }

    pub(crate) fn request_table_selection(&mut self, host: &str, key: impl Into<String>) {
        self.pending_table_select
            .insert(host.to_owned(), key.into());
    }

    pub fn current_config(&self) -> AppConfig {
        let mut config = AppConfig::default();
        config.language = if self.language_follows_system {
            "system".into()
        } else if self.lang == 1 {
            "en".into()
        } else {
            "zh".into()
        };
        config.theme_mode = self.theme_mode;
        config.refresh_cycle = self.proc_cycle;
        config.show_exited_processes = self.proc_exited;
        config.hide_system_processes = self.proc_hide_system;
        config.handles_hide_unnamed = self.handle_hide_unnamed;
        config.brute_force_pid = self.proc_brute_pid;
        config.ui.process_regex = self.proc_regex;
        config.ui.process_tree = self.proc_tree;
        config.ui.process_filter_type = self.proc_filter_type;
        config.ui.process_sort = self.proc_sort.map(sort_to_preference);
        config.ui.thread_hide_system_module = self.thread_hide_system_module;
        config.ui.module_hide_system_module = self.module_hide_system_module;
        config.ui.memory_hide_uncommitted = self.memory_hide_uncommitted;
        config.ui.memory_hide_non_exec = self.memory_hide_non_exec;
        config.ui.memory_hide_non_module = self.memory_hide_non_module;
        config.ui.memory_hide_free = self.memory_hide_free;
        config.ui.thread_highlight_non_module = self.thread_highlight_non_module;
        config.ui.thread_non_module_only = self.thread_non_module_only;
        config.ui.last_property_tab = self.last_property_tab;
        config.ui.network_auto_refresh = self.network_auto_refresh;
        config.ui.table_hide_system_modules = self.table_hide_system_modules.clone();
        config.ui.table_columns = self.table_columns.clone();
        config.ui.table_regex = self.table_regex.clone();
        config.ui.table_sorts = self
            .table_sort
            .iter()
            .filter_map(|(key, sort)| sort.map(|sort| (key.clone(), sort_to_preference(sort))))
            .collect();
        config.ui.scan_strings_regex = self.scan_strings_regex;
        config.ui.k_hosts_regex = self.k_hosts_regex;
        config.ui.k_search_wild = self.k_search_wild;
        config.ui.k_search_case = self.k_search_case;
        config.ui.k_net_stats = self.k_net_stats;
        config.ui.k_etw_cats = self.k_etw_cats;
        config.ui.k_cb_std = self.k_cb_std;
        config.ui.k_cb_extra = self.k_cb_extra;
        config.ui.k_etw_rules = self.k_etw_rules.clone();
        config.ui.k_etw_event_extras = self.k_etw_event_extras.clone();
        config.ui.k_cb_rules = self.k_cb_rules.clone();
        config.ui.k_int_rules = self.k_int_rules.clone();
        config.ui.mc_pad = self.mc_pad;
        config.ui.mc_signed = self.mc_signed;
        config.ui.mc_opt = self.mc_opt;
        config.ui.const_nt_regex = self.const_nt_regex;
        config.ui.const_msg_regex = self.const_msg_regex;
        config.ui.const_nt_sort = self.const_nt_sort.map(sort_to_preference);
        config.ui.const_msg_sort = self.const_msg_sort.map(sort_to_preference);
        config.ui.clean_custom = self.clean_custom;
        config.ui.clean_builtin = self.clean_builtin;
        config.ui.clean_sort = self.clean_sort.map(sort_to_preference);
        config.ui.tool_regex = self.tool_regex;
        config.ui.tool_filter_type = self.tool_filter_type;
        config.ui.collect_checked = self.collect_checked.clone();
        config.defaults_version = self.data.defaults.version;
        if self.main_window_size.0 > 0.0 && self.main_window_size.1 > 0.0 {
            config.main_window_width = self.main_window_size.0;
            config.main_window_height = self.main_window_size.1;
        }
        config.main_window_x = self.main_window_pos.map(|pos| pos.0);
        config.main_window_y = self.main_window_pos.map(|pos| pos.1);
        config.window_sizes = self.window_sizes.clone();
        config.last_window_x = self.last_child_window_pos.map(|pos| pos.0);
        config.last_window_y = self.last_child_window_pos.map(|pos| pos.1);
        config.history.process_filter = self.proc_history.clone();
        config.history.feature_map = self.map_history.clone();
        if self.tool_history.is_empty() {
            config.history.filters.remove("toolbox.search");
        } else {
            config
                .history
                .filters
                .insert("toolbox.search".into(), self.tool_history.clone());
        }
        config.run_counts = self.tool_run_counts.clone();
        config.settings = self.settings.clone();
        config.settings.symbol_repo = self.k_sym_repo;
        config.settings.debugger = self.k_debugger;
        config.settings.debugger_path = self.k_debugger_path.clone();
        config
    }

    pub fn save_config(&mut self) {
        if self.restart_skip_save {
            return;
        }
        if self.config_save_job.is_some() {
            self.config_save_dirty = true;
            return;
        }
        self.config_save_deadline = Some(Instant::now() + Duration::from_millis(500));
        if let Some(waker) = &self.waker {
            waker.wake();
        }
    }

    pub(super) fn start_config_save_job(&mut self) {
        if self.restart_skip_save {
            self.config_save_deadline = None;
            return;
        }
        if self.config_save_job.is_some() {
            self.config_save_deadline = None;
            self.config_save_dirty = true;
            return;
        }
        self.config_save_deadline = None;
        self.config_save_dirty = false;
        let config = self.current_config();
        let path = self.config_path.clone();
        let wake = self.background_wake();
        self.config_save_job = Some(
            crate::services::background::OneShot::spawn_cancellable_with_wake(
                move |cancel| {
                    config
                        .save_if(&path, || !cancel.is_cancelled())
                        .map_err(|error| {
                            crate::application::error::AppError::io("save configuration", error)
                        })
                },
                wake,
            ),
        );
    }

    pub(super) fn poll_config_save(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(poll) = crate::services::background::poll_slot(&mut self.config_save_job) else {
            return;
        };
        match poll {
            OneShotPoll::Pending => {}
            OneShotPoll::Ready(Ok(())) => {
                if self.config_save_dirty {
                    self.config_save_dirty = false;
                    self.start_config_save_job();
                }
            }
            OneShotPoll::Ready(Err(error)) => {
                log::warn!("保存配置失败：{error}");
                if self.config_save_dirty {
                    self.config_save_dirty = false;
                    self.start_config_save_job();
                }
            }
            OneShotPoll::Failed => {
                log::warn!("保存配置后台任务失败");
                if self.config_save_dirty {
                    self.config_save_dirty = false;
                    self.start_config_save_job();
                }
            }
        }
    }

    pub fn save_config_now(&mut self) {
        if self.restart_skip_save {
            return;
        }
        self.config_save_deadline = None;
        self.config_save_job = None;
        self.config_save_dirty = false;
        let config = self.current_config();
        if let Err(error) = config.save(&self.config_path) {
            log::error!("Failed to save configuration: {error}");
        }
    }

    pub(super) fn save_current_page(&mut self, ui: &mut Ui<'_>) {
        let (headers, rows, default_name) = match self.page {
            0 => {
                let headers = self
                    .data
                    .tables
                    .get("process")
                    .map(|def| def.cols.iter().map(|col| col.t.clone()).collect())
                    .unwrap_or_default();
                let rows = self
                    .proc_view_cache
                    .value()
                    .map(|view| view.rows.iter().map(|row| row.cells.clone()).collect())
                    .unwrap_or_default();
                (headers, rows, "processes.csv")
            }
            3 => {
                let key = self
                    .data
                    .table_key_for("table-scanGeneral")
                    .unwrap_or("scanGeneral");
                let def = self.data.tables.get(key);
                let headers = def
                    .map(|def| def.cols.iter().map(|col| col.t.clone()).collect())
                    .unwrap_or_default();
                let rows = def.map(|def| def.rows.clone()).unwrap_or_default();
                (headers, rows, "file-scan.csv")
            }
            _ => {
                log::warn!("Current page does not support saving");
                self.notify_toast(Some(ToastMessage::warn(
                    t!("this_page_does_not_support_saving").to_string(),
                )));
                return;
            }
        };
        self.pending_export = Some((headers, rows));
        ui.show_file_dialog(
            "save-csv",
            FileDialog::save_file()
                .title(t!("save").to_string())
                .filter("CSV", &["csv"])
                .file_name(default_name),
        );
    }

    pub fn has_feature_map(&self) -> bool {
        self.windows
            .values()
            .any(|w| matches!(w.kind, WindowKind::FeatureMap(_)))
    }

    pub(super) fn render_about_dialog(&mut self, ui: &mut Ui<'_>) {
        let theme = ui.theme();
        let version = env!("CARGO_PKG_VERSION");
        let repo_url = "https://github.com/piz-ewing/OpenSysView";
        let mut open_url: Option<&'static str> = None;
        let mut close = false;
        let mut open_update = false;
        ui.dialog("about")
            .title(t!("about_opensysview").to_string())
            .children(|ui| {
                ui.column().w_fill().gap(12.0).children(|ui| {
                    ui.row().w_fill().gap(12.0).items_center().children(|ui| {
                        ui.container(
                            Style::row()
                                .size(50.0, 50.0)
                                .items_center()
                                .justify_center()
                                .rounded(13.0)
                                .bg(theme.muted)
                                .border(1.0, theme.border),
                        )
                        .children(|ui| {
                            if let Some(icon) = self.icons.app() {
                                ui.image(&icon).size(35, 35);
                            } else {
                                ui.icon(IconName::Shield).size(22).text_color(theme.accent);
                            }
                        });
                        ui.column().w_fill().gap(2.0).children(|ui| {
                            ui.row().w_fill().gap(7.0).items_center().children(|ui| {
                                ui.text("OpenSysView")
                                    .font_semibold()
                                    .text_size(theme.font_size + 5.0)
                                    .text_color(theme.foreground);
                                about_badge(
                                    ui,
                                    &format!("v{version}"),
                                    theme.accent,
                                    theme.accent.alpha(0.12),
                                );
                            });
                            ui.text("Open System View · Windows 10/11 64-bit")
                                .text_sm()
                                .text_color(theme.muted_foreground);
                        });
                        about_badge(ui, "MITNC-1.1", theme.muted_foreground, theme.muted);
                    });
                    ui.text(t!("about_description"))
                        .w_fill()
                        .text_sm()
                        .text_color(theme.foreground);
                    ui.container(
                        Style::column()
                            .w_fill()
                            .gap(0.0)
                            .p(13.0)
                            .px(14.0)
                            .bg(theme.surface)
                            .border(1.0, theme.border)
                            .rounded(12.0),
                    )
                    .children(|ui| {
                        about_detail_row(
                            ui,
                            &t!("about_platform").to_string(),
                            "Windows 10/11 64-bit",
                        );
                        about_divider(ui);
                        about_detail_row(ui, &t!("about_license").to_string(), "MITNC-1.1");
                        about_divider(ui);
                        about_detail_row(ui, &t!("about_build").to_string(), "Rust · 2026");
                        about_divider(ui);
                        about_detail_row(ui, &t!("about_copyright").to_string(), "© 2026 ewing");
                        about_divider(ui);
                        ui.row()
                            .w_fill()
                            .gap(8.0)
                            .items_center()
                            .py(6.0)
                            .children(|ui| {
                                ui.icon(IconName::Globe)
                                    .size(14)
                                    .text_color(theme.muted_foreground);
                                ui.text("github.com/piz-ewing/OpenSysView")
                                    .w_fill()
                                    .text_sm()
                                    .text_color(theme.foreground)
                                    .selectable()
                                    .truncate();
                                if ui
                                    .button("GitHub")
                                    .link()
                                    .small()
                                    .icon_end(IconName::ExternalLink)
                                    .clicked()
                                {
                                    open_url = Some(repo_url);
                                }
                            });
                    });
                    ui.container(
                        Style::row()
                            .w_fill()
                            .items_center()
                            .justify_between()
                            .gap(10.0)
                            .px(14.0)
                            .py(10.0)
                            .bg(theme.muted)
                            .border(1.0, theme.border)
                            .rounded(8.0),
                    )
                    .children(|ui| {
                        ui.text(t!("about_made_with_rust"))
                            .text_sm()
                            .text_color(theme.muted_foreground);
                        ui.row().gap(8.0).items_center().children(|ui| {
                            if ui.button(t!("update_check_title")).outline().clicked() {
                                open_update = true;
                            }
                            if ui.button(t!("close")).primary().w(88.0).clicked() {
                                close = true;
                            }
                        });
                    });
                });
            });
        if close {
            ui.close_dialog("about");
        }
        if open_update {
            ui.close_dialog("about");
            self.open_update_window(ui);
        }
        if let Some(url) = open_url {
            let _ = self.execute_shell(
                crate::application::shell::ShellOpenTarget::Url(url.to_owned()),
                "about",
                "open_link",
            );
        }
    }

    pub(super) fn assign_row_file_icons(
        &mut self,
        table_key: &str,
        namespace: &str,
        paths: &[String],
        error_flags: &[bool],
        fallback: &str,
    ) {
        let mut icons_map = serde_json::Map::new();
        let mut cache: HashMap<String, Option<String>> = HashMap::new();
        let mut next_id = 0usize;
        for (index, path) in paths.iter().enumerate() {
            if error_flags.get(index).copied().unwrap_or(false) {
                icons_map.insert(
                    index.to_string(),
                    serde_json::Value::String("icons/kernel/error.png".into()),
                );
                continue;
            }
            let trimmed = path.trim();
            let key = if trimmed.is_empty() {
                fallback.to_owned()
            } else {
                let lower = trimmed.to_ascii_lowercase();
                if let Some(cached) = cache.get(&lower) {
                    cached.clone().unwrap_or_else(|| fallback.to_owned())
                } else {
                    let key = format!("{namespace}-icon-{next_id}");
                    next_id += 1;
                    let ok = self.icons.set_external(&key, icon_for_path(trimmed));
                    let resolved = ok.then_some(key);
                    cache.insert(lower, resolved.clone());
                    resolved.unwrap_or_else(|| fallback.to_owned())
                }
            };
            icons_map.insert(index.to_string(), serde_json::Value::String(key));
        }
        if let Some(def) = self.data.table_mut(table_key) {
            def.icon_col = Some(0);
            def.row_icons = serde_json::Value::Object(icons_map);
        }
    }

    pub(super) fn decorate_tree_icons(
        &mut self,
        table_key: &str,
        namespace: &str,
        path_col: usize,
    ) {
        let Some(def) = self.data.table_mut(table_key) else {
            return;
        };
        let Some(mut nodes) = def.tree_nodes.take() else {
            return;
        };
        let mut cache: HashMap<String, Option<String>> = HashMap::new();
        let mut next_id = 0usize;
        decorate_tree_node_icons(
            &mut self.icons,
            &mut nodes,
            namespace,
            path_col,
            &mut cache,
            &mut next_id,
        );
        if let Some(def) = self.data.table_mut(table_key) {
            def.tree_nodes = Some(nodes);
        }
    }

    pub fn save_traffic_history(&mut self) {
        self.schedule_traffic_save();
    }

    pub(super) fn schedule_traffic_save(&mut self) {
        if self.traffic_save_job.is_some() {
            self.traffic_save_dirty = true;
            return;
        }
        let history = std::sync::Arc::clone(&self.traffic_history);
        let path = crate::services::traffic::history_path();
        let wake = self.background_wake();
        self.traffic_save_job = Some(
            crate::services::background::OneShot::spawn_cancellable_with_wake(
                move |cancel| {
                    if cancel.is_cancelled() {
                        return Ok(());
                    }
                    let bytes = {
                        let history = history.lock().unwrap_or_else(|poison| poison.into_inner());
                        history.to_json_bytes()
                    }
                    .map_err(|error| {
                        crate::application::error::AppError::io("serialize traffic history", error)
                    })?;
                    crate::services::atomic_file::atomic_write(&path, &bytes).map_err(|error| {
                        crate::application::error::AppError::io("save traffic history", error)
                    })
                },
                wake,
            ),
        );
    }

    pub(super) fn poll_traffic_save(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(poll) = crate::services::background::poll_slot(&mut self.traffic_save_job) else {
            return;
        };
        match poll {
            OneShotPoll::Pending => {}
            OneShotPoll::Ready(Ok(())) => {
                if self.traffic_save_dirty {
                    self.traffic_save_dirty = false;
                    self.schedule_traffic_save();
                }
            }
            OneShotPoll::Ready(Err(error)) => {
                log::warn!("保存流量统计失败：{error}");
                if self.traffic_save_dirty {
                    self.traffic_save_dirty = false;
                    self.schedule_traffic_save();
                }
            }
            OneShotPoll::Failed => {
                log::warn!("保存流量统计后台任务失败");
                if self.traffic_save_dirty {
                    self.traffic_save_dirty = false;
                    self.schedule_traffic_save();
                }
            }
        }
    }

    pub fn save_traffic_history_blocking(&mut self) {
        self.traffic_save_job = None;
        self.traffic_save_dirty = false;
        let history = self
            .traffic_history
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Err(error) = history.save(&crate::services::traffic::history_path()) {
            log::warn!("保存流量统计失败：{error}");
        }
    }

    pub fn clear_traffic_history(&mut self) {
        self.traffic_history
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        self.traffic_save_deadline = None;
        self.save_traffic_history_blocking();
    }

    /// 今日流量与图表/明细表统一从同一份历史记录派生，避免两个持久化来源偏差。
    pub(crate) fn today_traffic_totals(&self) -> (u64, u64) {
        self.traffic_history
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .day_totals(&crate::services::traffic::today_key())
    }

    pub fn apply_network_ports_snapshot(&mut self, rows: Vec<Vec<String>>) {
        let now = Instant::now();
        let mut current_keys = HashSet::new();
        let mut last_rows = HashMap::new();
        for row in &rows {
            let key = port_row_key(row);
            if self.port_seen_initialized && !self.port_seen_keys.contains(&key) {
                self.port_highlight_until
                    .insert(key.clone(), (true, now + Duration::from_secs(1)));
            }
            current_keys.insert(key.clone());
            last_rows.insert(key, row.clone());
        }
        self.port_closed_rows
            .retain(|(key, _, _)| !current_keys.contains(key));
        if self.port_seen_initialized {
            for key in &self.port_seen_keys {
                if current_keys.contains(key) {
                    continue;
                }
                if let Some(old_row) = self.port_last_rows.get(key)
                    && !self.port_closed_rows.iter().any(|(k, _, _)| k == key)
                {
                    self.port_closed_rows.push((
                        key.clone(),
                        old_row.clone(),
                        now + Duration::from_secs(1),
                    ));
                }
            }
        }
        self.port_seen_initialized = true;
        self.port_seen_keys = current_keys;
        self.port_last_rows = last_rows;
        self.port_base_rows = rows;
        self.rebuild_port_table(now);
    }

    pub fn clear_port_highlights(&mut self) {
        self.port_base_rows.clear();
        self.port_highlight_until.clear();
        self.port_closed_rows.clear();
    }

    pub fn sync_port_highlights(&mut self, ui: &mut Ui<'_>) {
        let now = Instant::now();
        let highlight_count = self.port_highlight_until.len();
        let closed_count = self.port_closed_rows.len();
        self.port_highlight_until
            .retain(|_, (_, until)| *until > now);
        self.port_closed_rows.retain(|(_, _, until)| *until > now);
        let expired = self.port_highlight_until.len() != highlight_count
            || self.port_closed_rows.len() != closed_count;
        if expired {
            self.rebuild_port_table(now);
        }
        let next = self
            .port_highlight_until
            .values()
            .map(|(_, until)| *until)
            .chain(self.port_closed_rows.iter().map(|(_, _, until)| *until))
            .min();
        if let Some(next) = next {
            let wait = next
                .saturating_duration_since(now)
                .max(Duration::from_millis(1));
            ui.request_repaint_after(wait);
        }
    }

    pub(crate) fn port_process_cache(
        &self,
    ) -> HashMap<u32, crate::windows::network::network::PortProcessInfo> {
        fn walk(
            nodes: &[ProcessNode],
            out: &mut HashMap<u32, crate::windows::network::network::PortProcessInfo>,
        ) {
            for node in nodes {
                if let Ok(pid) = node.pid.parse::<u32>() {
                    out.insert(
                        pid,
                        crate::windows::network::network::PortProcessInfo {
                            create_time: node.create_time,
                            path: node.path.clone(),
                        },
                    );
                }
                walk(&node.children, out);
            }
        }
        let mut cache = HashMap::new();
        walk(&self.processes, &mut cache);
        cache
    }

    pub(super) fn rebuild_port_table(&mut self, _now: Instant) {
        let mut rows = self.port_base_rows.clone();
        let mut classes = serde_json::Map::new();
        for (index, row) in self.port_base_rows.iter().enumerate() {
            let key = port_row_key(row);
            if self.port_highlight_until.contains_key(&key) {
                classes.insert(
                    index.to_string(),
                    serde_json::Value::String("row-new".into()),
                );
            }
        }
        for (_, row, _) in &self.port_closed_rows {
            let index = rows.len();
            rows.push(row.clone());
            classes.insert(
                index.to_string(),
                serde_json::Value::String("row-red".into()),
            );
        }
        let mut row_icons = serde_json::Map::new();
        for (index, row) in rows.iter().enumerate() {
            let Some(pid) = row
                .get(8)
                .and_then(|value| value.trim().parse::<u32>().ok())
                .filter(|pid| *pid != 0)
            else {
                continue;
            };
            let path = row.get(9).map(String::as_str).unwrap_or("").trim();
            if path.is_empty() || path == "-" {
                continue;
            }
            let key = format!("port-pid-{pid}");
            let has_icon = if self.icons.get(&key).is_some() {
                true
            } else {
                let icon = process_icon_for_pid(&self.processes, pid)
                    .or_else(|| icon_for_path(path))
                    .or_else(|| self.icons.get("procs/app.png"));
                self.icons.set_external(&key, icon)
            };
            if has_icon {
                row_icons.insert(index.to_string(), serde_json::Value::String(key));
            }
        }
        let mut seen_keys = HashSet::new();
        let row_keys = rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let base = port_row_key(row);
                if seen_keys.insert(base.clone()) {
                    base
                } else {
                    format!("{base}#{index}")
                }
            })
            .collect();
        if let Some(def) = self.data.table_mut_keep_version("ports") {
            def.rows = rows;
            def.row_keys = row_keys;
            def.icon_col = Some(9);
            def.row_class = (!classes.is_empty()).then_some(serde_json::Value::Object(classes));
            def.row_icons = if row_icons.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::Object(row_icons)
            };
        }
    }
}

impl Default for App {
    fn default() -> Self {
        let mut data = Data::load();
        let config_path = config_path();
        let config = AppConfig::load(&config_path).unwrap_or_default();
        let manifest_path = desktop::repo_root(&config.settings.repo_dir).join("toolrepo.json");
        if let Some(repo) = crate::domain::toolrepo::ToolRepo::load(&manifest_path) {
            data.tool_repo = repo;
        }
        let main_window_size = if config.main_window_width > 0.0 && config.main_window_height > 0.0
        {
            (config.main_window_width, config.main_window_height)
        } else {
            (0.0, 0.0)
        };
        let main_window_pos = config.main_window_x.zip(config.main_window_y);
        let window_sizes = config.window_sizes.clone();
        let last_child_window_pos = config.last_window_x.zip(config.last_window_y);
        let lang = config.language();
        let appearance_font_active = config.settings.appearance_font;
        let mut collect_checked: Vec<Vec<bool>> = data
            .defaults
            .collect_tree
            .iter()
            .map(|g| g.items.iter().map(|item| item.checked).collect())
            .collect();
        if config.ui.collect_checked.len() == collect_checked.len()
            && config
                .ui
                .collect_checked
                .iter()
                .zip(collect_checked.iter())
                .all(|(saved, defaults)| saved.len() == defaults.len())
        {
            collect_checked = config.ui.collect_checked.clone();
        }
        let collect_expanded = vec![true; data.defaults.collect_tree.len()];
        let table_sorts: HashMap<String, Option<Sort>> = config
            .ui
            .table_sorts
            .iter()
            .map(|(key, preference)| (key.clone(), Some(sort_from_preference(*preference))))
            .collect();
        let mut traffic_history = crate::services::traffic::TrafficHistory::load(
            &crate::services::traffic::history_path(),
        );
        traffic_history.prune(crate::services::traffic::HISTORY_DAYS);
        let mut app = Self {
            data,
            icons: Icons::new(),
            pending_toasts: HashMap::new(),
            current_toast_window: cpui::Window::MAIN,
            pending_dialog: None,
            admin_hint: crate::app::AdminHintState::default(),
            active_invocation: None,
            data_job_sources: HashMap::new(),
            page_dialogs: HashMap::new(),
            wallpapers: HashMap::new(),
            next_dialog_id: 0,
            table_filter: HashMap::new(),
            table_filter_type: HashMap::new(),
            table_filtered_count: HashMap::new(),
            table_filter_headers: HashMap::new(),
            table_regex: config.ui.table_regex.clone(),
            table_collapsed: HashMap::new(),
            table_sort: table_sorts,
            table_selected: HashMap::new(),
            table_selected_key: HashMap::new(),
            table_row_selection_keys: HashMap::new(),
            table_columns: config.ui.table_columns.clone(),
            table_gutter: HashMap::new(),
            table_scroll: HashMap::new(),
            table_view_anchors: HashMap::new(),

            frame: 0,
            ui_guard_log: None,
            next_win_id: 0,
            windows: HashMap::new(),

            page: 0,
            last_refreshed_page: None,
            last_refreshed_kernel: None,
            last_refreshed_log: None,
            k_hardware_text: String::new(),
            k_hardware_loading: false,
            k_hardware_loaded: false,
            k_fs_dir: format!(
                "{}\\",
                std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned())
            ),
            k_fs_path_text: format!(
                "{}\\",
                std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned())
            ),
            k_fs_listed_dir: String::new(),
            k_fs_open: HashSet::new(),
            k_fs_known: Vec::new(),
            k_fs_children_cache: HashMap::new(),
            k_fs_has_children_cache: HashMap::new(),
            k_reg_path: "HKEY_CURRENT_CONFIG".to_owned(),
            k_reg_path_text: "HKEY_CURRENT_CONFIG".to_owned(),
            reg_path_popup_open: false,
            k_reg_open: HashSet::from(["/".to_owned()]),
            k_reg_known: Vec::new(),
            k_reg_children_cache: HashMap::new(),
            k_unlock_path: String::new(),
            file_drop_hover: None,
            pending_fs_copy: None,
            fs_path_popup_open: false,
            pending_section_dump: None,
            nav_back: VecDeque::new(),
            nav_forward: VecDeque::new(),
            nav_observed: None,
            console_open: false,
            always_on_top: false,
            invisible: false,
            locating: false,
            lang,
            language_follows_system: config.language_follows_system(),
            theme_mode: config.theme_mode,
            console_input: String::new(),
            console_output: vec![
                t!("opensysview_console_ready_type_help_for_commands").to_string(),
            ],
            console_history: Vec::new(),
            console_hist_idx: None,
            console_jobs: Vec::new(),
            console_pending_filters: Vec::new(),
            quit_requested: false,
            console_height: 178.0,
            console_window_id: None,
            pending_console_export: None,

            proc_filter_type: config.ui.process_filter_type,
            proc_filter: String::new(),
            proc_history_open: false,
            proc_regex: config.ui.process_regex,
            proc_tree: config.ui.process_tree,
            proc_exited: config.show_exited_processes,
            proc_hide_system: config.hide_system_processes,
            proc_brute_pid: config.brute_force_pid,
            thread_hide_system_module: config.ui.thread_hide_system_module,
            thread_highlight_non_module: config.ui.thread_highlight_non_module,
            thread_non_module_only: config.ui.thread_non_module_only,
            handle_kind_filters: HashMap::new(),
            module_hide_system_module: config.ui.module_hide_system_module,
            memory_hide_uncommitted: config.ui.memory_hide_uncommitted,
            memory_hide_non_exec: config.ui.memory_hide_non_exec,
            memory_hide_non_module: config.ui.memory_hide_non_module,
            memory_hide_free: config.ui.memory_hide_free,
            table_hide_system_modules: config.ui.table_hide_system_modules.clone(),
            gui_global_hooks_only: false,
            module_signature_overrides: HashMap::new(),
            module_signature_overrides_revision: 0,
            process_signature_overrides: HashMap::new(),
            filtered_prop_tables: HashMap::new(),
            pending_inject_pid: None,
            pending_proc_export: None,
            pending_proc_export_title: None,
            pending_proc_dump: None,
            pending_mod_search_refresh: false,
            pending_driver_info_refresh: None,
            proc_cycle: config.refresh_cycle,
            proc_sort: config.ui.process_sort.map(sort_from_preference),
            proc_selected: None,
            proc_selected_id: None,
            proc_expanded: HashSet::new(),
            proc_expanded_revision: 0,
            proc_history: config.history.process_filter.clone(),
            processes_revision: 0,
            proc_view_cache: crate::services::cache::DerivedCache::default(),
            proc_selected_info: None,
            proc_scroll_pid: None,
            proc_view_anchor: None,
            processes: Vec::new(),
            proc_seen_parents: HashSet::new(),
            proc_lifecycle: ProcessLifecycle::new(),
            proc_service: None,
            process_details_correlation: HashMap::new(),
            pending_process_refresh_correlation: None,
            deferred_process_refresh: false,
            metrics: None,
            status_summary: t!("sampling_system_information").to_string(),
            traffic_history: std::sync::Arc::new(std::sync::Mutex::new(traffic_history)),
            traffic_save_deadline: None,
            config_save_deadline: None,
            config_save_job: None,
            config_save_dirty: false,
            traffic_save_job: None,
            traffic_save_dirty: false,
            proc_details: HashMap::new(),
            data_jobs: crate::services::background::DataTaskCenter::new(),
            mem_symbol_cache: HashMap::new(),
            handle_hide_unnamed: config.handles_hide_unnamed,
            pending_handle_dump: None,
            pending_memory_dump: None,
            pending_table_select: HashMap::new(),
            pending_table_scroll: HashMap::new(),
            offscreen_windows: HashMap::new(),
            duplicated_handles: Vec::new(),
            inspector_details_pid: None,
            inspector_details_tab: None,

            inspector_open: false,
            inspector_tab: 0,
            last_property_tab: config.ui.last_property_tab.min(12),
            network_auto_refresh: config.ui.network_auto_refresh,
            network_refresh_due: None,
            inspector_sec_tab: 0,
            inspector_height: 260.0,

            map_history: config.history.feature_map.clone(),

            kernel_tab: 0,
            kernel_north: vec![0; 14],
            k_unloaded_source: 0,
            k_driver_file: String::new(),
            k_service: String::new(),
            k_inf: String::new(),
            k_hwid: String::new(),
            k_standard_driver_file: String::new(),
            k_standard_driver_service: crate::services::defaults::load()
                .settings
                .standard_driver_service
                .clone(),
            k_search_start: "0x0".into(),
            k_search_end: "0x7FFFFFFFFFFF".into(),
            k_search_type: 0,
            k_search_query: String::new(),
            k_search_wild: config.ui.k_search_wild,
            k_search_case: config.ui.k_search_case,
            k_search_threads: "8".into(),
            k_search_running: false,
            k_search_mode: 0,
            k_search_status: t!("pause").to_string(),
            k_search_all: true,
            k_search_pid_list: String::new(),
            k_mem: MemRwState::default(),
            k_mem_pool: [true, true, true],
            k_addr_pid: "0".into(),
            k_addr_input: "0xFFFFF80000000000".into(),
            k_addr_status: String::new(),
            k_addr_summary: None,
            k_addr_job: None,
            k_ioctl_code: String::new(),
            k_hosts_text: String::new(),
            k_hosts_regex: config.ui.k_hosts_regex,
            k_hosts_tab: 0,
            k_hosts_tabs: vec!["hosts".into()],
            k_hosts_loaded: None,
            k_hosts_read_job: None,
            k_hosts_loading_label: None,
            k_hosts_write_job: None,
            k_update_start: String::new(),
            k_update_end: String::new(),
            k_hv_tab: 0,
            k_hv_summary: String::new(),
            k_defender_temp_disabled: false,
            k_defender_policy_backup:
                crate::windows::security::security::defender_policy_backup_exists(),
            k_sym_repo: config.settings.symbol_repo,
            k_sym_cn_mirror: {
                let env = std::env::var("_NT_SYMBOL_PATH").unwrap_or_default();
                let configured = !crate::services::defaults::load()
                    .symbols
                    .cn_mirror_server
                    .trim()
                    .is_empty();
                configured
                    && (env.trim().is_empty()
                        || env.to_ascii_lowercase().contains("blackint3.com"))
            },
            k_sym_official: {
                let env = std::env::var("_NT_SYMBOL_PATH").unwrap_or_default();
                env.trim().is_empty() || env.to_ascii_lowercase().contains("msdl.microsoft.com")
            },
            k_sym_path: std::env::var("_NT_SYMBOL_PATH")
                .unwrap_or_else(|_| "%SystemRoot%\\symbols".into()),
            k_debugger: config.settings.debugger.min(2),
            k_debugger_path: config.settings.debugger_path.clone(),
            k_debugger_detected: !config.settings.debugger_path.trim().is_empty(),
            k_plugins_scan_key: String::new(),
            k_plugins_job: None,
            k_plugins_requested_key: None,
            k_debugger_detect_job: None,
            offset_status_state: std::sync::Arc::new(std::sync::Mutex::new(
                crate::windows::kernel::offsets::status::OffsetStatusUiState::default(),
            )),
            baseline_job: None,
            offset_update_job: None,
            offset_update_progress: std::sync::Arc::new(std::sync::Mutex::new(
                crate::windows::kernel::offsets::builtin::SnapshotUpdateProgress::default(),
            )),
            offset_status_loaded: false,
            startup_disabled: Vec::new(),
            hijack_disabled: Vec::new(),
            route_disabled: Vec::new(),
            firewall_enabled: None,
            startup_group_order: std::collections::HashMap::new(),
            k_mon_running: [false; 3],
            k_etw_cats: config.ui.k_etw_cats,
            k_cb_std: config.ui.k_cb_std,
            k_cb_extra: config.ui.k_cb_extra,
            k_etw_rules: config.ui.k_etw_rules.clone(),
            k_etw_event_extras: config.ui.k_etw_event_extras.clone(),
            etw_event_details: HashMap::new(),
            etw_detail_events: HashMap::new(),
            pending_etw_detail_refresh: None,
            monitor_import_job: None,
            etw_event_seq: 0,
            k_cb_rules: config.ui.k_cb_rules.clone(),
            k_int_rules: config.ui.k_int_rules.clone(),
            k_event_session: None,
            k_event_dropped: 0,
            k_event_coalesced: 0,
            etw_monitor: None,
            k_net_stats: config.ui.k_net_stats,
            port_filter_v4: true,
            port_filter_v6: true,
            port_filter_tcp_listen: true,
            port_filter_tcp_conn: true,
            port_filter_udp: true,
            port_seen_keys: HashSet::new(),
            port_seen_initialized: false,
            port_last_rows: HashMap::new(),
            port_highlight_until: HashMap::new(),
            port_closed_rows: Vec::new(),
            port_base_rows: Vec::new(),

            coder_tab: 0,
            cp_format: 0,
            cp_width: 0,
            cp_radix: 0,
            cp_input: String::new(),
            cp_codepage: String::new(),
            cu_dos: String::new(),
            cu_nt: String::new(),
            cu_hr: String::new(),
            cu_msg: String::new(),
            mc_endian: 0,
            mc_size: 2,
            mc_pad: config.ui.mc_pad,
            mc_signed: config.ui.mc_signed,
            mc_opt: config.ui.mc_opt,
            mc_expr: String::new(),
            const_tab: 0,
            const_nt_filter: String::new(),
            const_nt_regex: config.ui.const_nt_regex,
            const_msg_filter: String::new(),
            const_msg_regex: config.ui.const_msg_regex,
            const_nt_sel: None,
            const_msg_sel: None,
            const_nt_sort: config.ui.const_nt_sort.map(sort_from_preference),
            const_msg_sort: config.ui.const_msg_sort.map(sort_from_preference),
            const_access_mask: String::new(),
            const_access_type: 1,
            const_access_view: String::new(),
            alg_type: 0,
            alg_mode: 0,
            alg_input: String::new(),
            alg_key: String::new(),
            alg_output: String::new(),
            asm_arch: 0,
            asm_endian: 0,
            asm_fmt: 0,
            asm_src: String::new(),
            asm_dst: String::new(),
            asm_error: String::new(),
            asm_source_is_bytes: false,

            scan_type: 0,
            scan_left: [0; 4],
            scan_path: String::new(),
            scan_loaded: false,
            scan_strings_q: String::new(),
            scan_strings_regex: config.ui.scan_strings_regex,
            scan_rva_base: String::new(),
            scan_rva_rebase: String::new(),
            scan_rva_va: String::new(),
            scan_rva_reva: String::new(),
            scan_rva_rva: String::new(),
            scan_rva_raw: String::new(),
            scan_rva_revision: 0,
            scan_res_type: String::new(),
            scan_res_rva: None,
            scan_res_size: 0,
            scan_res_code_page: 0,
            scan_res_dump: String::new(),
            scan_res_error: None,
            scan_res_selected_key: None,
            scan_res_bytes: Vec::new(),
            scan_res_preview_icon: None,
            scan_res_preview_text: None,
            scan_res_ico_bytes: None,
            pending_res_export: None,
            scan_res_key: None,
            scan_res_preview_job: None,
            pending_scan: None,
            pending_scan_dump: None,
            scan_dump_save_job: None,
            scan_dump_file_name: None,
            pending_upx_job: None,
            upx_job: None,
            pe_detect_job: None,
            signature_verify_job: None,
            signature_verify_progress: None,
            signature_verify_context: None,
            signature_verify_single: None,
            signature_verify_window: cpui::Window::MAIN,
            auto_signature_job: None,
            auto_signature_context: None,
            auto_signature_queue: VecDeque::new(),
            process_signature_seen_revision: u64::MAX,
            process_signature_requested: None,
            process_signature_refresh_pending: false,
            module_signature_due: HashSet::new(),
            background_file_job: None,
            k_fs_tree_job: None,
            k_fs_right_job: None,
            k_reg_tree_job: None,
            k_reg_values_job: None,
            k_pending_job: None,
            table_responses: HashMap::new(),
            filter_responses: HashMap::new(),
            filter_snapshots: HashMap::new(),
            page_filter_hosts: Vec::new(),
            filter_host_panels: HashMap::new(),
            page_filter_panels: Vec::new(),
            previous_filter_panels: HashMap::new(),
            current_filter_window: cpui::Window::MAIN,
            active_filter_panel: None,
            filter_panel_context: None,
            pending_filter_table_focus: None,
            filter_selection_before: HashMap::new(),
            selected_row_keys: HashMap::new(),
            filter_pass: 0,
            filter_redirect_this_pass: false,
            pending_strings_collect: false,
            scan_service: ScannerService::default(),
            scan_image_base: 0,
            scan_size_of_headers: 0,
            scan_sections: Vec::new(),
            table_row_selection: HashMap::new(),
            table_cell_selection: HashMap::new(),
            proc_selection_ids: BTreeSet::new(),
            import_all_rows: Vec::new(),
            import_groups: Vec::new(),
            import_selected: None,
            reloc_all_rows: Vec::new(),
            reloc_groups: Vec::new(),
            reloc_selected: None,

            util_tab: 0,
            util_log_tab: 0,
            collect_checked,
            collect_expanded,
            collect_results: std::sync::Arc::new(Vec::new()),
            collect_results_row_class: None,
            collect_history: std::sync::Arc::new(Vec::new()),
            collect_history_loaded: false,
            collect_saved_path: None,
            collect_total: 0,
            collect_done: 0,
            collect_progress: Arc::new(Mutex::new(CollectProgress::default())),
            collect_progress_revision: 0,
            collect_history_selected: None,
            collect_outcome: None,
            collect_export_kind: None,
            collect_job: None,

            rev_tab: 0,
            tool_filter: String::new(),
            tool_history_open: false,
            tool_filter_type: config.ui.tool_filter_type,
            tool_regex: config.ui.tool_regex,
            tool_date: String::new(),
            tool_history: config
                .history
                .filters
                .get("toolbox.search")
                .cloned()
                .unwrap_or_default(),
            tool_run_counts: config.run_counts.clone(),
            tool_task: None,
            clean_task: None,
            clean_clusters: Vec::new(),
            clean_custom: config.ui.clean_custom,
            clean_builtin: config.ui.clean_builtin,
            clean_status: t!("status_not_started").to_string(),
            clean_rows: std::sync::Arc::new(Vec::new()),
            clean_sort: config.ui.clean_sort.map(sort_from_preference),
            clean_selected: None,
            clean_detail: String::new(),
            rev_progress: 0.0,

            settings: config.settings.clone(),
            settings_snapshot: None,
            mcp_service: crate::services::mcp::McpService::new(),
            mcp_auto_attempted: false,
            appearance_font_active,
            window_opacity_applied: HashMap::new(),
            pending_start_hidden: false,
            pending_hide_main: false,
            hidden_mode_job: None,
            instance_guard: None,
            pending_unlock_path: None,
            pending_unlock_window: cpui::Window::MAIN,
            unlock_task: None,
            unlock_task_window: cpui::Window::MAIN,
            config_path,
            exporter: Exporter::default(),
            pending_export: None,
            main_window_size,
            main_window_pos,
            window_sizes,
            last_child_window_pos,
            last_child_window_id: None,
            child_window_positions: HashMap::new(),
            pending_close_windows: Vec::new(),
            window_save_deadline: None,
            log_cursor: 0,
            elevated: desktop::elevated().unwrap_or(false),
            kernel_mode: false,
            pending_kernel_mode_entry: None,
            startup_driver_checked: false,
            kernel_exit_pending: false,
            kernel_monitor_ticker: None,
            kernel_monitor_job: None,
            kernel_monitor_last_state: None,
            kernel_monitor_next: None,
            pending_open_settings: false,
            pending_open_offset_settings: false,
            waker: None,
            wake_callback: None,
            locator: None,
            locate_ticker: None,
            window_flash: None,
            window_flash_ticker: None,
            pending_locate: None,
            restart: None,
            restart_ticker: None,
            restart_skip_save: false,
        };
        app.k_standard_driver_file = app.default_standard_driver_file();
        app.rebuild_tool_rows();
        log::info!("OpenSysView started");
        app
    }
}
