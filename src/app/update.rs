use super::*;

const KERNEL_MONITOR_TICK_MS: u64 = 2000;
const KERNEL_MONITOR_INTERVAL: Duration = Duration::from_secs(5);
const KERNEL_MONITOR_INITIAL_BACKOFF: Duration = Duration::from_secs(5);
const KERNEL_MONITOR_MAX_BACKOFF: Duration = Duration::from_secs(60);

static KERNEL_MONITOR_BACKOFF_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

impl App {
    pub(super) fn reset_kernel_monitor_backoff(&self) {
        KERNEL_MONITOR_BACKOFF_MS.store(0, Ordering::Relaxed);
    }

    fn next_kernel_monitor_backoff() -> Duration {
        let current = KERNEL_MONITOR_BACKOFF_MS.load(Ordering::Relaxed);
        let next_ms = if current == 0 {
            KERNEL_MONITOR_INITIAL_BACKOFF.as_millis() as u64
        } else {
            current
                .saturating_mul(2)
                .min(KERNEL_MONITOR_MAX_BACKOFF.as_millis() as u64)
        };
        KERNEL_MONITOR_BACKOFF_MS.store(next_ms, Ordering::Relaxed);
        Duration::from_millis(next_ms)
    }

    fn poll_kernel_driver_monitor(&mut self) {
        use crate::services::background::{OneShot, OneShotPoll};

        if !self.kernel_mode || self.kernel_exit_pending {
            Self::stop_ticker(&mut self.kernel_monitor_ticker);
            self.kernel_monitor_job = None;
            self.kernel_monitor_last_state = None;
            self.kernel_monitor_next = None;
            self.reset_kernel_monitor_backoff();
            return;
        }
        if self.kernel_monitor_ticker.is_none() {
            if let Some(waker) = self.waker.clone() {
                self.kernel_monitor_ticker =
                    Some(Self::spawn_wake_ticker(waker, KERNEL_MONITOR_TICK_MS));
            }
        }
        if let Some(poll) = crate::services::background::poll_slot(&mut self.kernel_monitor_job) {
            let now = Instant::now();
            match poll {
                OneShotPoll::Ready(state) => {
                    use crate::windows::kernel::driver_control::DriverConnectionState;
                    let delay = match state {
                        DriverConnectionState::Connected => {
                            KERNEL_MONITOR_BACKOFF_MS.store(0, Ordering::Relaxed);
                            KERNEL_MONITOR_INTERVAL
                        }
                        DriverConnectionState::Disconnected
                        | DriverConnectionState::VersionMismatch => Self::next_kernel_monitor_backoff(),
                        DriverConnectionState::Connecting
                        | DriverConnectionState::Closing
                        | DriverConnectionState::Draining => Duration::from_secs(2),
                    };
                    self.kernel_monitor_next = Some(now + delay);
                    self.apply_kernel_driver_state(state);
                    if matches!(
                        state,
                        DriverConnectionState::Disconnected
                            | DriverConnectionState::VersionMismatch
                    ) {
                        let wake = self.background_wake();
                        let _ = crate::application::kernel::probe::request_background_probe(
                            false, wake,
                        );
                    }
                }
                OneShotPoll::Failed => {
                    log::warn!("driver connection monitor task failed");
                    self.kernel_monitor_next =
                        Some(now + Self::next_kernel_monitor_backoff());
                }
                OneShotPoll::Pending => {}
            }
        }
        if self.kernel_monitor_job.is_none() {
            let now = Instant::now();
            if self
                .kernel_monitor_next
                .is_none_or(|deadline| now >= deadline)
            {
                self.kernel_monitor_job = Some(OneShot::spawn(|| {
                    crate::windows::kernel::driver_control::monitor_connection()
                }));
            }
        }
    }

    fn poll_kernel_background_jobs(&mut self) {
        let Some((source, result)) =
            crate::application::kernel::background::poll_clear_unloaded_driver_cache()
        else {
            return;
        };
        match result {
            Ok(()) => {
                log::info!(
                    "Cleared unloaded driver cache source={}",
                    source.label()
                );
                self.last_refreshed_kernel = None;
                self.notify_toast(Some(ToastMessage::info(t!("cache_cleared").to_string())));
            }
            Err(error) => {
                log::error!(
                    "DriverControl::clear_unloaded_driver_cache({}) failed: {error}",
                    source.label()
                );
                self.notify_toast(Some(ToastMessage::error(format!(
                    "{}: {error}",
                    t!("clear_cache")
                ))));
            }
        }
    }

    fn apply_kernel_driver_state(
        &mut self,
        state: crate::windows::kernel::driver_control::DriverConnectionState,
    ) {
        use crate::windows::kernel::driver_control::DriverConnectionState;

        if self.kernel_monitor_last_state == Some(state) {
            return;
        }
        let previous = self.kernel_monitor_last_state.replace(state);
        match state {
            DriverConnectionState::Connected => {
                if previous.is_some_and(|previous| previous != state) {
                    log::info!("driver connection restored; kernel mode remains active");
                    self.notify_toast(Some(ToastMessage::info(
                        t!("kernel_driver_reconnected").to_string(),
                    )));
                    self.last_refreshed_kernel = None;
                } else {
                    log::debug!("driver connection monitor: connected");
                }
            }
            DriverConnectionState::Disconnected => {
                log::warn!("driver connection lost; background monitor will retry");
                self.notify_toast(Some(ToastMessage::warn(
                    t!("kernel_driver_connection_lost").to_string(),
                )));
            }
            DriverConnectionState::VersionMismatch => {
                log::error!("driver protocol version mismatch; background monitor will retry");
                self.notify_toast(Some(ToastMessage::error(
                    t!("kernel_driver_version_mismatch").to_string(),
                )));
            }
            DriverConnectionState::Closing | DriverConnectionState::Draining => {
                log::debug!("driver connection closing: {state:?}");
            }
            DriverConnectionState::Connecting => {
                log::debug!("driver connection connecting");
            }
        }
    }
}

impl App {
    fn kernel_monitor_page_visible(&self) -> bool {
        if self.page != 1 {
            return false;
        }
        let Some(pane) = self.data.layout.kernel.west_panes.get(self.kernel_tab) else {
            return false;
        };
        if pane.tab != "monitor" {
            return false;
        }
        let index = self.kernel_north.get(self.kernel_tab).copied().unwrap_or(0);
        pane.north_tabs
            .get(index)
            .is_some_and(|tab| matches!(tab.tab.as_str(), "callback" | "intercept"))
    }

    fn stop_kernel_monitor_if_page_hidden(&mut self) {
        if self.k_event_session.is_some() && !self.kernel_monitor_page_visible() {
            if let Some(kind) = self.k_event_session.as_ref().map(|session| session.kind) {
                self.stop_kernel_event_session(kind);
            }
        }
    }
}

impl CpuiApp for App {
    fn close_requested(&mut self, window: Window) -> bool {
        if let Some(kind) = self.k_event_session.as_ref().map(|session| session.kind) {
            self.stop_kernel_event_session(kind);
        }
        self.window_save_deadline = None;
        self.traffic_save_deadline = None;
        self.save_traffic_history_blocking();
        self.save_config_now();
        if window == Window::MAIN {
            if self.settings.close_to_tray {
                self.pending_hide_main = true;
                return false;
            }
            return true;
        }
        let is_settings = self.windows.values().any(|state| {
            matches!(state.kind, WindowKind::Settings) && Window::named(("win", state.id)) == window
        });
        if is_settings && self.appearance_restart_required() {
            if self.pending_dialog.is_none() {
                self.pending_dialog = Some(PendingDialog {
                    window,
                    title: t!("restart_required").to_string(),
                    body: t!("appearance_restart_required").to_string(),
                    confirm: true,
                    action: PendingDialogAction::RestartAppearance,
                });
            }
            return false;
        }
        true
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        let win = ui.window();
        self.current_filter_window = win;
        self.current_toast_window = win;
        self.filter_pass = self.filter_pass.wrapping_add(1);
        self.previous_filter_panels
            .insert(win, std::mem::take(&mut self.page_filter_panels));
        self.handle_global_shortcuts(ui);
        if win != Window::MAIN {
            let found = self
                .windows
                .values()
                .find(|w| Window::named(("win", w.id)) == win)
                .map(|w| w.id);
            if let Some(id) = found {
                if let Some(mut state) = self.windows.remove(&id) {
                    state.seen_open = true;
                    self.page_filter_hosts.clear();
                    self.filter_redirect_this_pass = false;
                    self.apply_theme(ui);
                    ui.set_language(language_tag(self.lang));
                    Self::configure_toast_layout(ui);
                    self.render_window(ui, &mut state);
                    self.apply_page_filter_fallback(ui);
                    self.windows.insert(id, state);
                    self.drain_window_toasts(ui, win);
                }
            }
            return;
        }
        self.frame += 1;
        if self.pending_open_settings {
            self.pending_open_settings = false;
            self.settings.tab = 1;
            self.open_settings(ui);
        }
        if self.pending_open_offset_settings {
            self.pending_open_offset_settings = false;
            self.settings.tab = 5;
            self.open_settings(ui);
        }
        self.page_filter_hosts.clear();
        self.filter_redirect_this_pass = false;
        if let Some(deadline) = self.config_save_deadline {
            let now = Instant::now();
            if now >= deadline {
                self.start_config_save_job();
            } else {
                ui.request_repaint_after(deadline.saturating_duration_since(now));
            }
        }
        if self.frame == 1 {
            ui.set_language(language_tag(self.lang));
            ui.set_title(window_title());
        }
        self.apply_theme(ui);
        Self::configure_toast_layout(ui);
        self.setup_tray(ui);
        self.setup_elevated_file_drop(ui);
        let closed: Vec<u64> = self
            .windows
            .values()
            .filter(|w| {
                w.seen_open
                    && self.frame > w.created_frame + 1
                    && !ui.is_window_open(Window::named(("win", w.id)))
            })
            .map(|w| w.id)
            .collect();
        for id in closed {
            if self
                .pending_dialog
                .as_ref()
                .is_some_and(|dialog| dialog.window == Window::named(("win", id)))
            {
                self.pending_dialog = None;
            }
            let closed_properties_tab =
                self.windows.get(&id).and_then(|window| match &window.kind {
                    WindowKind::Properties { pid, tab, .. } => Some((*pid, *tab)),
                    _ => None,
                });
            let closed_etw_host = self.windows.get(&id).and_then(|window| match &window.kind {
                WindowKind::EtwEventDetail(detail) => Some(detail.host.clone()),
                _ => None,
            });
            if let Some((pid, tab)) = closed_properties_tab {
                self.filtered_prop_tables
                    .retain(|(cache_pid, _), _| *cache_pid != pid);
                if tab == 2 {
                    self.invalidate_module_signature_auto(pid);
                }
            }
            if let Some(host) = closed_etw_host {
                self.etw_detail_events.remove(&host);
            }
            self.page_dialogs.remove(&Window::named(("win", id)));
            self.remove_window_toasts(Window::named(("win", id)));
            self.windows.remove(&id);
            self.previous_filter_panels
                .remove(&Window::named(("win", id)));
            self.child_window_positions.remove(&id);
            if self.last_child_window_id == Some(id) {
                self.last_child_window_id = None;
            }
            if self.console_window_id == Some(id) {
                self.console_window_id = None;
            }
        }
        self.prune_orphan_toasts();
        self.handle_file_dialogs(ui);
        self.poll_tool_task();
        self.poll_clean_task();
        for drop in crate::windows::storage::drop_target::take_dropped_files() {
            let at = drop.point.map(|(x, y)| {
                let scale = ui.scale_factor();
                let scale = if scale > 0.0 { scale } else { 1.0 };
                (x as f32 / scale, y as f32 / scale)
            });
            ui.push_file_drops(drop.paths, at);
        }
        self.main_ui(ui);
        self.apply_page_filter_fallback(ui);
        if self.tool_task.is_some() || self.clean_task.is_some() {
            ui.request_repaint_after(std::time::Duration::from_millis(33));
        }
        if self.etw_monitor.is_some() || self.k_event_session.is_some() {
            ui.request_repaint_after(std::time::Duration::from_millis(50));
        }
        let (window_width, window_height) = ui.window_size();
        let maximized = ui.window_maximized();
        self.note_window_size(None, window_width, window_height, maximized, ui);
        self.note_window_position(true, 0, ui);
        if let Some(path) = ui
            .unclaimed_file_drops()
            .iter()
            .find_map(|drop| drop.paths.first().cloned())
        {
            self.open_scan_path(path);
        }
        self.observe_navigation();
        if ui.unclaimed_file_hover() {
            let accent = ui.theme().accent;
            ui.overlay(Place::Center)
                .p(16)
                .bg_surface()
                .rounded(6.0)
                .border(1.0, accent)
                .children(|ui| {
                    ui.text(t!("release_to_scan_this_file")).font_semibold();
                });
        }
        self.render_about_dialog(ui);
        self.render_page_dialog(ui);
        self.render_pending_dialog(ui);
        self.drain_window_toasts(ui, Window::MAIN);
        self.flush_logs_to_console();
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        if !app.windows().contains(&Window::MAIN) {
            if let Some(kind) = self.k_event_session.as_ref().map(|session| session.kind) {
                self.stop_kernel_event_session(kind);
            }
            app.quit();
            return;
        }
        if self.quit_requested {
            self.save_config_now();
            self.mcp_service.stop();
            app.quit();
            return;
        }
        self.sync_kernel_mode_with_driver_state();
        self.maybe_auto_start_mcp();
        if !self.pending_close_windows.is_empty() {
            let ids = std::mem::take(&mut self.pending_close_windows);
            for id in ids {
                app.close_window(Window::named(("win", id)));
            }
            self.save_config();
        }
        self.current_filter_window = Window::MAIN;
        self.current_toast_window = Window::MAIN;
        self.waker = Some(app.waker());
        if self.wake_callback.is_none() {
            let waker = app.waker();
            self.wake_callback = Some(Arc::new(move || waker.wake()));
        }
        self.resume_pending_kernel_mode_entry();
        self.poll_kernel_driver_monitor();
        self.poll_kernel_background_jobs();
        self.handle_app_messages(app);
        self.start_pending_unlock();
        self.poll_unlock_task();
        self.poll_signature_verify_job();
        self.poll_auto_signature_jobs();
        self.poll_background_file_job();
        self.poll_console_jobs();
        self.poll_collect_job();
        self.poll_storage_jobs();
        self.poll_data_jobs();
        self.poll_hidden_mode_job();
        self.poll_etw_monitor();
        self.stop_kernel_monitor_if_page_hidden();
        self.poll_kernel_event_session();
        if let Some(deadline) = self.window_save_deadline
            && Instant::now() >= deadline
        {
            self.window_save_deadline = None;
            self.save_config();
        }
        self.poll_config_save();
        self.poll_traffic_save();
        if let Some(deadline) = self.traffic_save_deadline
            && Instant::now() >= deadline
        {
            self.traffic_save_deadline = None;
            self.save_traffic_history();
        }
        self.flush_logs_to_console();
        if self.proc_service.is_none() {
            let waker = app.waker();
            let wake = move || waker.wake();
            self.proc_service = Some(ProcessService::start(
                wake,
                Self::cycle_interval(self.proc_cycle),
                self.proc_brute_pid,
            ));
        }
        if self.deferred_process_refresh {
            self.deferred_process_refresh = false;
            if let (Some(correlation_id), Some(service)) =
                (self.pending_process_refresh_correlation, &self.proc_service)
            {
                service.refresh_with_correlation(correlation_id);
                log::debug!("process refresh dispatched after service start: id={correlation_id}");
            }
        }
        let desired = Self::cycle_interval(self.proc_cycle);
        if let Some(service) = &self.proc_service {
            if service.interval() != desired {
                service.set_interval(desired);
            }
        }
        if let Some(result) = self.proc_service.as_ref().and_then(|s| s.take()) {
            match result {
                Ok((correlation_id, snapshot)) => {
                    match crate::application::process::classify_process_refresh_result(
                        self.pending_process_refresh_correlation,
                        correlation_id,
                    ) {
                        crate::application::process::ProcessRefreshDecision::DropStale => {
                            log::debug!(
                                "drop stale process refresh result: id={correlation_id:?} expected={:?}",
                                self.pending_process_refresh_correlation
                            );
                        }
                        crate::application::process::ProcessRefreshDecision::Apply {
                            consumes_pending,
                        } => {
                            if consumes_pending {
                                self.pending_process_refresh_correlation = None;
                                log::debug!(
                                    "process refresh applied: id={correlation_id:?} elapsed_result"
                                );
                            }
                            self.apply_process_snapshot(snapshot);
                        }
                    }
                }
                Err((correlation_id, error)) => {
                    match crate::application::process::classify_process_refresh_result(
                        self.pending_process_refresh_correlation,
                        correlation_id,
                    ) {
                        crate::application::process::ProcessRefreshDecision::DropStale => {
                            log::debug!(
                                "drop stale process refresh error: id={correlation_id:?} expected={:?}",
                                self.pending_process_refresh_correlation
                            );
                        }
                        crate::application::process::ProcessRefreshDecision::Apply {
                            consumes_pending,
                        } => {
                            if consumes_pending {
                                self.pending_process_refresh_correlation = None;
                            }
                            log::error!("Process collection failed: {error}");
                        }
                    }
                }
            }
        }
        if let Some(flash) = self.window_flash.as_mut() {
            if flash.poll() {
                self.window_flash = None;
                Self::stop_ticker(&mut self.window_flash_ticker);
            }
        }
        if self.locator.is_some() {
            let event = match self.locator.as_mut().map(|locator| locator.poll()) {
                Some(Ok(event)) => Some(event),
                Some(Err(error)) => {
                    self.stop_locator();
                    log::error!("Locator failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("locator_failed")
                    ))));
                    None
                }
                None => None,
            };
            match event {
                Some(LocateEvent::Active) => {}
                Some(LocateEvent::Finished) => {
                    let target = self
                        .locator
                        .as_ref()
                        .and_then(|locator| locator.pid.map(|pid| (pid, locator.create_time)));
                    self.stop_locator();
                    if let Some((pid, create_time)) = target {
                        self.pending_locate = Some((pid, create_time));
                        if let Some(service) = &self.proc_service {
                            service.refresh();
                        }
                    }
                }
                Some(LocateEvent::Cancelled) => {
                    self.stop_locator();
                    self.notify_toast(Some(ToastMessage::info(t!("window_locator_stopped").to_string())));
                }
                None => {}
            }
        }
        if self.restart.is_some() {
            let outcome = self.restart.as_ref().map(|restart| restart.ready());
            match outcome {
                Some(Ok(true)) => {
                    Self::stop_ticker(&mut self.restart_ticker);
                    self.restart = None;
                    if !self.restart_skip_save {
                        self.save_config();
                    }
                    log::info!("Replacement instance is ready; exiting");
                    app.quit();
                    return;
                }
                Some(Ok(false)) => {}
                Some(Err(error)) => {
                    Self::stop_ticker(&mut self.restart_ticker);
                    self.restart = None;
                    log::error!("Privilege restart failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("restart_failed")
                    ))));
                }
                None => {}
            }
        }
        if let Some(path) = self.pending_scan.take() {
            let waker = app.waker();
            let wake = move || waker.wake();
            self.scan_service.open(path, wake);
        }
        if self.pending_strings_collect {
            self.pending_strings_collect = false;
            let target = self.scan_path.trim().to_owned();
            if !target.is_empty() {
                let waker = app.waker();
                let wake = move || waker.wake();
                self.scan_service.collect_strings(target, wake);
            }
        }
        if let Some(result) = self.scan_service.poll() {
            match result {
                Ok(report) => {
                    self.apply_scan_report(&report);
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("scan_finished"),
                        self.scan_path
                    ))));
                }
                Err(error) => {
                    self.scan_loaded = false;
                    log::error!("Scan failed: {error}");
                    let detail = crate::application::presenter::format_message(
                        &crate::application::presenter::present_error(&error),
                    );
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {detail}",
                        t!("scan_failed")
                    ))));
                }
            }
        }
        if let Some(result) = self.scan_service.poll_strings() {
            match result {
                Ok(table) => {
                    let key = match self.scan_type {
                        1 => "scanStringsPE",
                        2 => "scanStringsElf",
                        3 => "scanStringsMachO",
                        _ => "scanStringsGeneral",
                    };
                    if let Some(def) = self.data.table_mut(key) {
                        def.rows = table.rows;
                        def.row_class = None;
                    }
                    self.notify_toast(Some(ToastMessage::info(t!("all_strings_collected").to_string())));
                }
                Err(error) => {
                    log::error!("String collection failed: {error}");
                    let detail = crate::application::presenter::format_message(
                        &crate::application::presenter::present_error(&error),
                    );
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {detail}",
                        t!("scan_failed")
                    ))));
                }
            }
        }
        if let Some(result) = self.exporter.take() {
            match result {
                Ok(path) => {
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("saved"),
                        path.display()
                    ))))}
                Err(error) => {
                    log::error!("Export save failed: {error}");
                    self.handle_app_error(
                        error,
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
            }
        }
    }
}
