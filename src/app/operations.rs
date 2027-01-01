use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KernelModeToggleAction {
    ExitKernelMode,
    Activated,
    OpenDriverSettings,
    ConfirmEnter { use_defaults: bool },
    RequestElevation { use_defaults: bool },
}

impl App {
    pub(crate) fn submit_defender_action(
        &mut self,
        action: crate::windows::security::security::DefenderAction,
    ) {
        let request = crate::application::security::DefenderActionRequest::new(action);
        let _ = self.execute_user(Ok(request));
    }

    pub fn parse_cli_action(args: &[String]) -> Option<CliAction> {
        let first = args.first()?.trim();
        if first.eq_ignore_ascii_case("scan") {
            return args.get(1).map(|path| CliAction::Scan(path.clone()));
        }
        if first.eq_ignore_ascii_case("unlock") {
            return args.get(1).map(|path| CliAction::Unlock(path.clone()));
        }
        if std::path::Path::new(first).is_file() {
            return Some(CliAction::Scan(first.to_owned()));
        }
        None
    }

    pub fn run_cli_action(&mut self, action: CliAction) {
        match action {
            CliAction::Scan(path) => self.open_scan_path(PathBuf::from(path)),
            CliAction::Unlock(path) => self.queue_file_unlock(path),
        }
    }

    pub fn queue_file_unlock(&mut self, path: String) {
        let request = crate::application::files::UnlockFileRequest::new(path);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn queue_file_unlock_job(&mut self, path: String) {
        if path.trim().is_empty()
            || self.pending_unlock_path.is_some()
            || self.unlock_task.is_some()
        {
            return;
        }
        self.pending_unlock_window = self.current_invocation_window();
        self.pending_unlock_path = Some(path);
        if self.waker.is_some() {
            self.start_pending_unlock();
        }
    }

    pub(super) fn start_pending_unlock(&mut self) {
        let Some(path) = self.pending_unlock_path.take() else {
            return;
        };
        let Some(waker) = self.waker.clone() else {
            self.pending_unlock_path = Some(path);
            return;
        };
        self.unlock_task_window = self.pending_unlock_window;
        let display = path.clone();
        let wake: crate::services::background::Wake = Arc::new(move || waker.wake());
        self.unlock_task = Some(crate::services::background::OneShot::spawn_with_wake(
            move || {
                let result = crate::windows::process::process_handles::unlock_file(&path)
                    .map_err(crate::application::error::AppError::from);
                (path, result)
            },
            wake,
        ));
        self.notify_toast(Some(ToastMessage::info(format!(
            "{}: {display}",
            t!("unlocking_file")
        ))));
        log::info!("Unlocking file handles");
    }

    pub(super) fn poll_unlock_task(&mut self) {
        use crate::services::background::OneShotPoll;
        let result = match crate::services::background::poll_slot(&mut self.unlock_task) {
            Some(OneShotPoll::Ready(value)) => Some(value),
            Some(OneShotPoll::Failed) | None => None,
            Some(OneShotPoll::Pending) => None,
        };
        let Some((path, outcome)) = result else {
            return;
        };
        self.unlock_task = None;
        self.last_refreshed_kernel = None;
        let previous_toast_window = self.current_toast_window;
        self.current_toast_window = self.live_toast_window(self.unlock_task_window);
        match outcome {
            Ok((closed, failed)) => {
                log::info!("File unlock");
                self.notify_toast(Some(if closed > 0 {
                    ToastMessage::info(format!("{}: {path} ({closed})", t!("unlock_finished")))
                } else if failed > 0 {
                    log::error!("File unlock permission denied");
                    ToastMessage::error(format!("{}: {path}", t!("unlock_permission_denied")))
                } else {
                    ToastMessage::info(format!("{}: {path}", t!("unlock_no_handles")))
                }));
            }
            Err(error) => {
                log::error!("File unlock failed: {error}");
                self.notify_toast(Some(ToastMessage::error(format!(
                    "{}: {error}",
                    t!("unlock_failed")
                ))));
            }
        }
        self.current_toast_window = previous_toast_window;
    }

    pub(super) fn handle_app_messages(&mut self, app: &mut AppControl<'_>) {
        for message in crate::windows::system::app_window::take_messages() {
            match message {
                crate::windows::system::app_window::AppMessage::ShowMain => {
                    app.focus_window(Window::MAIN);
                }
                crate::windows::system::app_window::AppMessage::Exit => {
                    self.save_config_now();
                    app.quit();
                    return;
                }
            }
        }
    }

    pub(super) fn setup_tray(&mut self, ui: &mut Ui<'_>) {
        use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let Ok(handle) = ui.window_handle() else {
            return;
        };
        let RawWindowHandle::Win32(win32) = handle.as_raw() else {
            return;
        };
        crate::windows::system::app_window::install(win32.hwnd.get(), self.wake_callback.clone());
        crate::windows::system::app_window::set_tray_visible(
            self.settings.close_to_tray || self.settings.start_tray,
        );
        if self.pending_start_hidden {
            self.pending_start_hidden = false;
            if self.settings.start_tray {
                ui.hide_window();
            }
        }
        if self.pending_hide_main {
            self.pending_hide_main = false;
            ui.hide_window();
        }
    }

    pub(crate) fn show_confirm_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        title: impl Into<String>,
        body: impl Into<String>,
        action: PendingDialogAction,
    ) {
        self.queue_dialog(ui, title.into(), body.into(), true, action);
    }

    pub(super) fn queue_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        title: String,
        body: String,
        confirm: bool,
        action: PendingDialogAction,
    ) {
        if self.pending_dialog.is_some() {
            log::debug!("pending dialog busy; ignoring new dialog request");
            return;
        }
        self.pending_dialog = Some(PendingDialog {
            window: ui.window(),
            title,
            body,
            confirm,
            action,
        });
        ui.open_dialog(APP_DIALOG_KEY);
    }

    /// Shows the shared restart-as-administrator prompt in `window`, unless a dialog is already open.
    pub(crate) fn request_restart_privileges_prompt(
        &mut self,
        window: Window,
        title: impl Into<String>,
        body: impl Into<String>,
    ) -> bool {
        self.request_restart_privileges_prompt_with_action(
            window,
            title,
            body,
            PendingDialogAction::RestartPrivileges,
        )
    }

    fn request_restart_privileges_prompt_for_kernel_mode(
        &mut self,
        window: Window,
        title: impl Into<String>,
        body: impl Into<String>,
        use_defaults: bool,
    ) -> bool {
        self.request_restart_privileges_prompt_with_action(
            window,
            title,
            body,
            PendingDialogAction::RestartPrivilegesForKernelMode { use_defaults },
        )
    }

    fn request_restart_privileges_prompt_with_action(
        &mut self,
        window: Window,
        title: impl Into<String>,
        body: impl Into<String>,
        action: PendingDialogAction,
    ) -> bool {
        if self.pending_dialog.is_some() {
            return false;
        }
        let alive = window == Window::MAIN
            || window == self.current_filter_window
            || self
                .windows
                .values()
                .any(|state| Window::named(("win", state.id)) == window);
        if !alive {
            log::debug!("origin window is closed; skipping administrator prompt");
            return false;
        }
        self.pending_dialog = Some(PendingDialog {
            window,
            title: title.into(),
            body: body.into(),
            confirm: true,
            action,
        });
        if let Some(waker) = self.waker.clone() {
            waker.wake();
        }
        true
    }

    pub(crate) fn render_pending_dialog(&mut self, ui: &mut Ui<'_>) {
        let Some(dialog) = self.pending_dialog.as_ref() else {
            return;
        };
        if dialog.window != ui.window() {
            return;
        }
        if !ui.is_dialog_open(APP_DIALOG_KEY) {
            ui.open_dialog(APP_DIALOG_KEY);
        }
        let title = dialog.title.clone();
        let body = dialog.body.clone();
        let confirm = dialog.confirm;
        let (confirm_label, cancel_label) = match &dialog.action {
            PendingDialogAction::RestartPrivileges
            | PendingDialogAction::RestartPrivilegesForKernelMode { .. } => (
                Some(t!("restart_now").to_string()),
                Some(t!("cancel").to_string()),
            ),
            PendingDialogAction::RestartAppearance => (
                Some(t!("restart_now").to_string()),
                Some(t!("later").to_string()),
            ),
            PendingDialogAction::ResetConfig => (
                Some(t!("reset_and_restart").to_string()),
                Some(t!("cancel").to_string()),
            ),
            PendingDialogAction::EnterKernelMode { use_defaults: true } => (
                Some(t!("use_default_driver_config").to_string()),
                Some(t!("cancel").to_string()),
            ),
            PendingDialogAction::EnterKernelMode {
                use_defaults: false,
            } => (
                Some(t!("enter_kernel_mode").to_string()),
                Some(t!("cancel").to_string()),
            ),
            PendingDialogAction::EnterKernelModeWithCommand { .. }
            | PendingDialogAction::EnableCommandLoadMode => (
                Some(t!("command_load_safety_confirm").to_string()),
                Some(t!("cancel").to_string()),
            ),
            PendingDialogAction::ExitKernelMode => (
                Some(t!("exit_kernel_mode").to_string()),
                Some(t!("cancel").to_string()),
            ),
            PendingDialogAction::OpenDriverSettings => (
                Some(t!("open_driver_settings").to_string()),
                Some(t!("cancel").to_string()),
            ),
            PendingDialogAction::OpenOffsetSettings => (
                Some(t!("offset_open_settings").to_string()),
                Some(t!("cancel").to_string()),
            ),
            _ => (None, None),
        };
        let icon = self.icons.app();
        let Some(accepted) = dialogs::message_dialog_with_labels(
            ui,
            APP_DIALOG_KEY,
            &title,
            &body,
            icon.as_ref(),
            confirm,
            confirm_label.as_deref(),
            cancel_label.as_deref(),
        ) else {
            return;
        };
        let Some(dialog) = self.pending_dialog.take() else {
            return;
        };
        if accepted {
            self.run_pending_dialog_action(dialog.action);
        } else {
            match dialog.action {
                PendingDialogAction::RestartAppearance => ui.close_window(),
                _ => {}
            }
        }
    }

    pub(super) fn run_pending_dialog_action(&mut self, action: PendingDialogAction) {
        match action {
            PendingDialogAction::DefenderRealtime(enabled) => {
                self.submit_defender_action(
                    crate::windows::security::security::DefenderAction::Realtime(enabled),
                );
            }
            PendingDialogAction::ClearSymbolPath => {
                let request = crate::application::shell::SetEnvironmentVariableRequest::new(
                    "_NT_SYMBOL_PATH",
                    None,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "symbols",
                    entry: "clear_path",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Cleared _NT_SYMBOL_PATH");
                    self.k_sym_path.clear();
                    self.k_sym_cn_mirror = false;
                    self.k_sym_official = false;
                    self.notify_toast(Some(ToastMessage::info(t!("nt_symbol_path_cleared").to_string())));
                }
            }
            PendingDialogAction::DefenderTempDisable => {
                self.submit_defender_action(
                    crate::windows::security::security::DefenderAction::TempDisable,
                );
            }
            PendingDialogAction::DefenderPermanentDisable => {
                self.submit_defender_action(
                    crate::windows::security::security::DefenderAction::PermanentDisable,
                );
            }
            PendingDialogAction::DefenderRestore => {
                self.submit_defender_action(
                    crate::windows::security::security::DefenderAction::Restore,
                );
            }
            PendingDialogAction::RemoveObjectCallback { handle, entry } => {
                self.submit_notify_action_payload(
                    crate::windows::kernel::driver_control::NotifyAction::RemoveObjectCallback,
                    crate::application::kernel::commands::NotifyActionPayload::ObjectCallback {
                        handle,
                        entry,
                    },
                );
            }
            PendingDialogAction::RestartPrivileges => self.start_privilege_restart(),
            PendingDialogAction::RestartPrivilegesForKernelMode { use_defaults } => {
                self.start_privilege_restart_with_kernel_mode(Some(use_defaults));
            }
            PendingDialogAction::RestartAppearance => self.start_appearance_restart(),
            PendingDialogAction::ResetConfig => self.reset_config_and_restart(),
            PendingDialogAction::EnterKernelMode { use_defaults } => {
                self.enter_kernel_mode_from_config(use_defaults);
            }
            PendingDialogAction::EnterKernelModeWithCommand { use_defaults } => {
                self.enter_kernel_mode_from_config(use_defaults);
            }
            PendingDialogAction::EnableCommandLoadMode => {
                self.settings.driver_load_mode = 1;
            }
            PendingDialogAction::ExitKernelMode => self.exit_kernel_mode_from_toolbar(),
            PendingDialogAction::OpenDriverSettings => {
                self.settings.tab = 1;
                self.pending_open_settings = true;
            }
            PendingDialogAction::OpenOffsetSettings => {
                self.settings.tab = 5;
                self.pending_open_offset_settings = true;
            }
            PendingDialogAction::DeleteEnvironmentVariable { pid, name } => {
                let request = crate::application::process::ProcessEnvEditRequest::new(
                    pid,
                    Some(name.clone()),
                    None,
                    None,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process_properties",
                    entry: "delete_env_dialog",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Deleted environment variable");
                    self.refresh_process_scope(pid, ProcessDetailsScope::ENV);
                    self.notify_toast(Some(ToastMessage::info(
                        t!("environment_variable_deleted").to_string(),
                    )));
                }
            }
            PendingDialogAction::DeleteResource { path, key } => {
                self.delete_resource_confirmed(path, key);
            }
            PendingDialogAction::StorageDelete { path, permanent } => {
                let request = crate::application::storage::StorageWriteRequest::new(
                    crate::application::storage::StorageWriteAction::DeletePath {
                        path: path.clone(),
                        permanent,
                    },
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "storage",
                    entry: "delete_dialog",
                });
                if let Some(detail) = self.execute_user(Ok(request)).completed() {
                    log::info!("Deleted path");
                    self.k_fs_children_cache.clear();
                    self.k_fs_has_children_cache.clear();
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {detail}", t!("delete")))));
                }
            }
            PendingDialogAction::StorageDeleteRegistryKey { path } => {
                let request = crate::application::storage::StorageWriteRequest::new(
                    crate::application::storage::StorageWriteAction::DeleteRegistryKey {
                        path: path.clone(),
                    },
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "storage",
                    entry: "delete_dialog",
                });
                if let Some(detail) = self.execute_user(Ok(request)).completed() {
                    log::info!("Deleted registry key");
                    let prefix = format!("{path}\\");
                    if self.k_reg_path.eq_ignore_ascii_case(&path)
                        || self
                            .k_reg_path
                            .to_ascii_lowercase()
                            .starts_with(&prefix.to_ascii_lowercase())
                    {
                        self.k_reg_path = path
                            .rsplit_once('\\')
                            .map(|(parent, _)| parent.to_owned())
                            .unwrap_or_else(|| "HKEY_LOCAL_MACHINE".to_owned());
                        self.k_reg_path_text = self.k_reg_path.clone();
                    }
                    self.k_reg_children_cache.clear();
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {detail}", t!("delete")))));
                }
            }
            PendingDialogAction::StorageDeleteRegistryValue { key_path, name } => {
                let label = if name.is_empty() {
                    t!("registry_default_value").to_string()
                } else {
                    name.clone()
                };
                let request = crate::application::storage::StorageWriteRequest::new(
                    crate::application::storage::StorageWriteAction::DeleteRegistryValue {
                        key_path,
                        name,
                    },
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "storage",
                    entry: "delete_dialog",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Deleted registry value");
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {label}", t!("delete")))));
                }
            }
            PendingDialogAction::DeleteService { name } => {
                let request = crate::application::storage::ServiceActionRequest::new(
                    crate::application::storage::ServiceAction::Delete,
                    name.clone(),
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "service",
                    entry: "delete_dialog",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Deleted service");
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {name}", t!("delete")))));
                    self.last_refreshed_kernel = None;
                }
            }
            PendingDialogAction::DeleteStartupItem { id } => {
                if let Some(pos) = self
                    .startup_disabled
                    .iter()
                    .position(|entry| entry.id == id)
                {
                    let entry = self.startup_disabled.remove(pos);
                    let name = entry.cells.first().cloned().unwrap_or_default();
                    log::info!("Deleted startup item");
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {name}", t!("delete")))));
                    self.last_refreshed_kernel = None;
                } else {
                    let request = crate::application::security::DeleteStartupItemRequest::new(id)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "startup",
                            entry: "delete_dialog",
                        });
                    if let Some(name) = self.execute_user(Ok(request)).completed() {
                        log::info!("Deleted startup item");
                        self.notify_toast(Some(ToastMessage::info(format!("{}: {name}", t!("delete")))));
                        self.last_refreshed_kernel = None;
                    }
                }
            }
            PendingDialogAction::DeleteHijackItem { id } => {
                if let Some(pos) = self.hijack_disabled.iter().position(|entry| entry.id == id) {
                    let entry = self.hijack_disabled.remove(pos);
                    let name = entry.cells.first().cloned().unwrap_or_default();
                    log::info!("Deleted IFEO hijack");
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {name}", t!("delete")))));
                    self.last_refreshed_kernel = None;
                } else {
                    let request = crate::application::security::DeleteHijackItemRequest::new(id)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "hijack",
                            entry: "delete_dialog",
                        });
                    if let Some(name) = self.execute_user(Ok(request)).completed() {
                        log::info!("Deleted IFEO hijack");
                        self.notify_toast(Some(ToastMessage::info(format!("{}: {name}", t!("delete")))));
                        self.last_refreshed_kernel = None;
                    }
                }
            }
            PendingDialogAction::DeleteRoute {
                destination,
                mask,
                gateway,
                interface_index,
                metric,
            } => {
                if let Some(position) = self.route_disabled_position_by_fields(
                    &destination,
                    &mask,
                    &gateway,
                    interface_index,
                    metric,
                ) {
                    self.route_disabled.remove(position);
                    self.route_refresh_disabled_style();
                    self.last_refreshed_kernel = None;
                    log::info!("Deleted disabled route");
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {destination}",
                        t!("delete")
                    ))));
                } else {
                    let request = crate::application::network::RouteDeleteRequest::new(
                        destination.clone(),
                        mask.clone(),
                        gateway.clone(),
                        interface_index,
                        metric,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "network",
                        entry: "delete_dialog",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::info!("Deleted route");
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: {destination}",
                            t!("delete")
                        ))));
                        self.last_refreshed_kernel = None;
                    }
                }
            }
            PendingDialogAction::DeleteFirewallRule { name } => {
                let request =
                    crate::application::network::FirewallRuleDeleteRequest::new(name.clone())
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "firewall",
                            entry: "delete_dialog",
                        });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Deleted firewall rule");
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {name}", t!("delete")))));
                    self.last_refreshed_kernel = None;
                }
            }
            PendingDialogAction::DeleteTask { path } => {
                let request = crate::application::storage::TaskActionRequest::new(
                    crate::application::storage::TaskAction::Delete,
                    path.clone(),
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "task",
                    entry: "delete_dialog",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Deleted scheduled task");
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {path}", t!("delete")))));
                    self.last_refreshed_kernel = None;
                }
            }
            PendingDialogAction::StorageRemovePending { index } => {
                let action = match index {
                    Some(index) => {
                        crate::application::storage::StorageWriteAction::RemovePendingOperation {
                            index,
                        }
                    }
                    None => crate::application::storage::StorageWriteAction::ClearPendingOperations,
                };
                let request = crate::application::storage::StorageWriteRequest::new(action)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "storage",
                        entry: "pending_delete",
                    });
                if self.execute_user(Ok(request)).completed().is_some() {
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(
                        t!("storage_pending_removed").to_string(),
                    )));
                }
            }
        }
    }

    fn driver_config_configured(&self) -> bool {
        let driver_ready = !self.settings.standard_driver_use_custom_path
            || !self.settings.standard_driver_file.trim().is_empty();
        match self.settings.driver_load_mode.min(1) {
            0 => driver_ready,
            _ => {
                driver_ready
                    && self.settings.command_load_safety_acknowledged
                    && !self.settings.command_load_script.trim().is_empty()
                    && !self.settings.command_unload_script.trim().is_empty()
            }
        }
    }

    pub(crate) fn effective_standard_driver_file(&self) -> String {
        if self.settings.standard_driver_use_custom_path
            && !self.settings.standard_driver_file.trim().is_empty()
        {
            return self.settings.standard_driver_file.trim().to_owned();
        }
        self.default_standard_driver_file()
    }

    pub(crate) fn default_standard_driver_file(&self) -> String {
        static DEFAULT_STANDARD_DRIVER_FILE: std::sync::OnceLock<String> =
            std::sync::OnceLock::new();
        DEFAULT_STANDARD_DRIVER_FILE
            .get_or_init(|| {
                if let Ok(exe) = std::env::current_exe()
                    && let Some(dir) = exe.parent()
                {
                    let bundled = dir.join("OpenSysView.sys");
                    if bundled.is_file() {
                        return bundled.to_string_lossy().into_owned();
                    }
                }
                let installed = std::env::var("SystemRoot")
                    .map(|root| {
                        std::path::PathBuf::from(root)
                            .join("System32")
                            .join("drivers")
                            .join("OpenSysView.sys")
                    })
                    .unwrap_or_else(|_| {
                        std::path::PathBuf::from(
                            r"C:\Windows\System32\drivers\OpenSysView.sys",
                        )
                    });
                installed.to_string_lossy().into_owned()
            })
            .clone()
    }

    pub(crate) fn effective_driver_service(&self) -> String {
        let configured = self.settings.standard_driver_service.trim();
        if !configured.is_empty() {
            return configured.to_owned();
        }
        let raw_file = self.effective_standard_driver_file();
        let expanded = crate::windows::expand_windows_env(&raw_file);
        std::path::Path::new(&expanded)
            .file_stem()
            .map(|stem| stem.to_string_lossy().trim().to_owned())
            .filter(|stem| !stem.is_empty())
            .unwrap_or_else(|| "OpenSysView".to_owned())
    }

    pub(crate) fn request_kernel_mode_toggle(&mut self, ui: &mut Ui<'_>) {
        self.request_kernel_mode_toggle_with(
            ui,
            crate::windows::kernel::sys_ops::activate_loaded_driver,
        );
    }

    fn request_kernel_mode_toggle_with(
        &mut self,
        ui: &mut Ui<'_>,
        activate: impl FnOnce() -> bool,
    ) {
        if self.restart.is_some() {
            return;
        }
        match self.kernel_mode_toggle_action_with(activate) {
            KernelModeToggleAction::ExitKernelMode => {
                self.show_confirm_dialog(
                    ui,
                    t!("exit_kernel_mode").to_string(),
                    t!("exit_kernel_mode_confirm").to_string(),
                    PendingDialogAction::ExitKernelMode,
                );
            }
            KernelModeToggleAction::Activated => {}
            KernelModeToggleAction::OpenDriverSettings => {
                self.show_confirm_dialog(
                    ui,
                    t!("driver_not_configured_title").to_string(),
                    t!("command_driver_not_configured_confirm").to_string(),
                    PendingDialogAction::OpenDriverSettings,
                );
            }
            KernelModeToggleAction::ConfirmEnter { use_defaults } => {
                if self.settings.driver_load_mode.min(1) == 1 {
                    self.show_confirm_dialog(
                        ui,
                        t!("command_load_safety_title").to_string(),
                        t!("command_load_safety_notice").to_string(),
                        PendingDialogAction::EnterKernelModeWithCommand { use_defaults },
                    );
                } else {
                    let body = if use_defaults {
                        t!("kernel_driver_not_configured_confirm").to_string()
                    } else {
                        t!("enter_kernel_mode_confirm").to_string()
                    };
                    self.show_confirm_dialog(
                        ui,
                        t!("enter_kernel_mode").to_string(),
                        body,
                        PendingDialogAction::EnterKernelMode { use_defaults },
                    );
                }
            }
            KernelModeToggleAction::RequestElevation { use_defaults } => {
                if self.settings.driver_load_mode.min(1) == 1 {
                    self.show_confirm_dialog(
                        ui,
                        t!("command_load_safety_title").to_string(),
                        t!("command_load_safety_notice").to_string(),
                        PendingDialogAction::EnterKernelModeWithCommand { use_defaults },
                    );
                } else {
                    let body = if use_defaults {
                        t!("enter_kernel_mode_admin_required_defaults").to_string()
                    } else {
                        t!("enter_kernel_mode_admin_required").to_string()
                    };
                    let _ = self.request_restart_privileges_prompt_for_kernel_mode(
                        ui.window(),
                        t!("enter_kernel_mode").to_string(),
                        body,
                        use_defaults,
                    );
                }
            }
        }
    }

    fn kernel_mode_toggle_action_with(
        &mut self,
        activate: impl FnOnce() -> bool,
    ) -> KernelModeToggleAction {
        if self.kernel_mode {
            return KernelModeToggleAction::ExitKernelMode;
        }
        if self.try_activate_loaded_driver_kernel_mode_with(activate) {
            return KernelModeToggleAction::Activated;
        }
        let configured = self.driver_config_configured();
        if !configured && self.settings.driver_load_mode.min(1) != 0 {
            return KernelModeToggleAction::OpenDriverSettings;
        }
        let use_defaults = !configured;
        if self.elevated {
            KernelModeToggleAction::ConfirmEnter { use_defaults }
        } else {
            KernelModeToggleAction::RequestElevation { use_defaults }
        }
    }

    pub(crate) fn try_activate_loaded_driver_kernel_mode(&mut self) -> bool {
        self.try_activate_loaded_driver_kernel_mode_with(
            crate::windows::kernel::sys_ops::activate_loaded_driver,
        )
    }

    fn try_activate_loaded_driver_kernel_mode_with(
        &mut self,
        activate: impl FnOnce() -> bool,
    ) -> bool {
        if self.kernel_mode {
            return true;
        }
        if !activate() {
            crate::application::kernel::probe::reset_probe_backoff();
            return false;
        }
        crate::application::kernel::probe::reset_probe_backoff();
        self.kernel_mode = true;
        self.kernel_exit_pending = false;
        self.last_refreshed_kernel = None;
        log::info!("OpenSysView driver already loaded; switched to kernel mode");
        if let Some(waker) = self.waker.clone() {
            waker.wake();
        }
        true
    }

    /// 启动后首次刷新与后台任务连接后同步内核模式状态及工具栏图标。
    pub(crate) fn sync_kernel_mode_with_driver_state(&mut self) {
        if let Some(probe) = crate::application::kernel::probe::poll_background_probe() {
            if probe.success && !self.kernel_mode && !self.kernel_exit_pending {
                if crate::windows::kernel::driver_control::is_connected() {
                    let _ = self.try_activate_loaded_driver_kernel_mode();
                }
            } else if let Some(error) = probe.error {
                log::debug!("background driver probe failed: {error}");
            } else if probe.success {
                log::debug!("background driver probe connected: {:?}", probe.state);
            }
        }
        if self.kernel_exit_pending {
            if matches!(
                crate::windows::kernel::driver_control::connection_state(),
                crate::windows::kernel::driver_control::DriverConnectionState::Disconnected
            ) {
                self.kernel_exit_pending = false;
            }
            return;
        }
        if self.kernel_mode {
            return;
        }
        if !self.startup_driver_checked {
            self.startup_driver_checked = true;
            let wake = self.background_wake();
            let _ = crate::application::kernel::probe::request_background_probe(true, wake);
            return;
        }
        if crate::windows::kernel::driver_control::is_connected() {
            let _ = self.try_activate_loaded_driver_kernel_mode();
        }
    }

    fn enter_kernel_mode_from_config(&mut self, use_defaults: bool) {
        self.enter_kernel_mode_from_config_with(
            use_defaults,
            crate::windows::kernel::sys_ops::activate_loaded_driver,
            Self::load_driver_and_enter_kernel_mode,
        );
    }

    fn enter_kernel_mode_from_config_with(
        &mut self,
        use_defaults: bool,
        activate: impl FnOnce() -> bool,
        load: impl FnOnce(&mut Self, bool),
    ) {
        if !self.elevated {
            let body = if use_defaults {
                t!("enter_kernel_mode_admin_required_defaults").to_string()
            } else {
                t!("enter_kernel_mode_admin_required").to_string()
            };
            let _ = self.request_restart_privileges_prompt_for_kernel_mode(
                self.current_filter_window,
                t!("enter_kernel_mode").to_string(),
                body,
                use_defaults,
            );
            return;
        }
        // After an elevation restart the driver from the previous process may
        // still be loaded. Attach to it first instead of trying to load the
        // service again.
        if self.try_activate_loaded_driver_kernel_mode_with(activate) {
            log::info!("OpenSysView driver already loaded; switched to kernel mode without reloading");
            return;
        }
        load(self, use_defaults);
    }

    fn load_driver_and_enter_kernel_mode(&mut self, use_defaults: bool) {
        let origin = crate::application::operation::UiOrigin {
            page: "shell",
            entry: "kernel_mode",
        };
        use crate::application::kernel::{DriverAction, DriverActionOutput, DriverActionRequest};
        let mode = self.settings.driver_load_mode.min(1);
        let raw_file = if use_defaults {
            self.default_standard_driver_file()
        } else {
            self.effective_standard_driver_file()
        };
        let driver_path = crate::windows::expand_windows_env(&raw_file);
        let service = if use_defaults && self.settings.standard_driver_service.trim().is_empty() {
            "OpenSysView".to_owned()
        } else {
            self.effective_driver_service()
        };
        if mode == 0 {
            let write = DriverActionRequest::new(DriverAction::WriteRegistry {
                file_path: driver_path,
                service,
            })
            .with_origin(origin);
            let Some(DriverActionOutput::Text(service)) = self.execute_user(Ok(write)).completed()
            else {
                return;
            };
            let load = DriverActionRequest::new(DriverAction::Load { service }).with_origin(origin);
            if self.execute_user(Ok(load)).completed().is_none() {
                return;
            }
        } else {
            let request = DriverActionRequest::new(DriverAction::RunCommand {
                script: self.settings.command_load_script.clone(),
                service,
                driver_path,
            })
            .with_origin(origin);
            if self.execute_user(Ok(request)).completed().is_none() {
                return;
            }
        }
        match crate::windows::kernel::sys_ops::enter_kernel_mode() {
            Ok(()) => {
                crate::application::kernel::probe::reset_probe_backoff();
                self.kernel_mode = true;
                self.startup_driver_checked = true;
                self.kernel_exit_pending = false;
                self.last_refreshed_kernel = None;
                log::info!("Kernel mode enabled");
                self.notify_toast(Some(ToastMessage::info(t!("kernel_mode_enabled").to_string())));
            }
            Err(error) => {
                log::error!("Failed to enter kernel mode: {error}");
                self.handle_app_error(
                    crate::application::error::AppError::Kernel(error),
                    crate::application::operation::Invocation::User {
                        window: self.current_filter_window,
                    },
                );
            }
        }
    }

    pub(crate) fn leave_kernel_mode_for_driver_unload(&mut self) {
        let was_kernel_mode = self.kernel_mode;
        crate::windows::kernel::sys_ops::exit_kernel_mode();
        self.kernel_mode = false;
        if was_kernel_mode {
            self.kernel_exit_pending = true;
        }
        Self::stop_ticker(&mut self.kernel_monitor_ticker);
        self.kernel_monitor_job = None;
        self.kernel_monitor_last_state = None;
        self.kernel_monitor_next = None;
        self.reset_kernel_monitor_backoff();
        crate::application::kernel::probe::reset_probe_backoff();
        self.last_refreshed_kernel = None;
    }

    fn exit_kernel_mode_from_toolbar(&mut self) {
        use crate::application::kernel::{DriverAction, DriverActionRequest};
        let origin = crate::application::operation::UiOrigin {
            page: "shell",
            entry: "kernel_mode",
        };
        let service = self.effective_driver_service();
        let request = if self.settings.driver_load_mode.min(1) == 1
            && !self.settings.command_unload_script.trim().is_empty()
        {
            let raw_file = self.effective_standard_driver_file();
            DriverActionRequest::new(DriverAction::RunUnloadCommand {
                script: self.settings.command_unload_script.clone(),
                service,
                driver_path: crate::windows::expand_windows_env(&raw_file),
            })
        } else {
            DriverActionRequest::new(DriverAction::Unload { service })
        };
        let request = request.with_origin(origin);
        self.leave_kernel_mode_for_driver_unload();
        if self.execute_user(Ok(request)).completed().is_none() {
            log::warn!("Failed to unload driver");
            return;
        }
        log::info!("Kernel mode disabled");
        self.notify_toast(Some(ToastMessage::info(t!("kernel_mode_disabled").to_string())));
    }

    pub(crate) fn submit_defender_action_job(
        &mut self,
        action: crate::windows::security::security::DefenderAction,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        self.submit_data_job(
            DataJobKey::DefenderAction(action),
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                action.run()?;
                Ok(DataJobValue::DefenderActionDone)
            },
            true,
        );
    }

    pub(super) fn start_privilege_restart(&mut self) {
        self.start_privilege_restart_with_kernel_mode(None);
    }

    fn start_privilege_restart_with_kernel_mode(&mut self, enter_kernel_mode: Option<bool>) {
        let navigation = serde_json::to_string(&self.capture_navigation()).ok();
        self.start_app_restart(
            !self.elevated,
            t!("restarting_with_new_privileges").to_string(),
            navigation,
            enter_kernel_mode,
        );
    }

    /// 提权重启后恢复用户在重启前确认过的内核模式入口。
    pub fn restore_kernel_mode_entry_from_args(&mut self, args: &[String]) {
        self.pending_kernel_mode_entry = desktop::parse_kernel_mode_restart_arg(args);
    }

    pub(crate) fn resume_pending_kernel_mode_entry(&mut self) {
        self.resume_pending_kernel_mode_entry_with(Self::enter_kernel_mode_from_config);
    }

    fn resume_pending_kernel_mode_entry_with(&mut self, enter: impl FnOnce(&mut Self, bool)) {
        let Some(use_defaults) = self.pending_kernel_mode_entry.take() else {
            return;
        };
        if !self.elevated || self.kernel_mode {
            return;
        }
        log::info!("Resuming kernel mode entry after privilege restart");
        enter(self, use_defaults);
    }

    /// 模式切换重启后恢复上次所在页面/子标签，保证新进程打开最后所在功能。
    pub fn restore_navigation_from_args(&mut self, args: &[String]) {
        let Some(raw) = args
            .iter()
            .find_map(|arg| arg.strip_prefix(desktop::NAV_ARG_PREFIX))
        else {
            return;
        };
        match serde_json::from_str::<NavLocation>(raw) {
            Ok(mut location) => {
                location.page = location.page.min(MAIN_TABS.len().saturating_sub(1));
                self.restore_navigation(location);
                self.last_refreshed_page = None;
                self.last_refreshed_kernel = None;
                self.nav_observed = Some(self.capture_navigation());
                log::info!("Restored last feature after privilege mode switch");
            }
            Err(error) => {
                log::warn!("Invalid navigation restore argument: {error}");
            }
        }
    }

    /// 需要管理员权限的操作入口：未提权时显示提权确认框，返回是否已具备权限。
    pub(crate) fn ensure_elevated_or_restart(&mut self, ui: &mut Ui<'_>) -> bool {
        if self.elevated {
            true
        } else {
            let _ = self.request_restart_privileges_prompt(
                ui.window(),
                t!("admin_required").to_string(),
                t!("admin_required_for_operation").to_string(),
            );
            false
        }
    }

    /// 动作参数预检查：正常模式拦截不合法/缺失的必需参数；调试模式放行给目标方法。
    /// 将错误提示投递到指定来源窗口；来源窗口已关闭时回退主窗口。
    fn present_app_error_to(
        &mut self,
        window: Window,
        error: &crate::application::error::AppError,
    ) {
        use crate::application::presenter::{ToastLevel as PLevel, present_error};
        let text = Self::app_error_text(error);
        let presented = present_error(error);
        match presented.level {
            PLevel::Info => log::info!("{text}"),
            PLevel::Warn => log::warn!("{text}"),
            PLevel::Error => log::error!("{text}"),
        }
        self.queue_toast_for_window(
            window,
            match presented.level {
                PLevel::Info => ToastMessage::info(text),
                PLevel::Warn => ToastMessage::warn(text),
                PLevel::Error => ToastMessage::error(text),
            },
        );
    }

    fn app_error_text(error: &crate::application::error::AppError) -> String {
        use crate::application::presenter::present_error;
        let presented = present_error(error);
        let base = t!(presented.message_key).to_string();
        match presented.detail {
            Some(detail) if !detail.is_empty() => format!("{base}: {detail}"),
            _ => base,
        }
    }

    /// 统一错误出口：权限不足时按主动/被动来源分流，其余错误维持日志 + toast。
    pub(crate) fn handle_app_error(
        &mut self,
        error: crate::application::error::AppError,
        invocation: crate::application::operation::Invocation,
    ) {
        self.handle_app_error_shared(&error, &invocation);
    }

    /// Like [`Self::handle_app_error`], for callers that still need to inspect the error after
    /// routing it (for example a background result that also updates a table).
    pub(crate) fn handle_app_error_shared(
        &mut self,
        error: &crate::application::error::AppError,
        invocation: &crate::application::operation::Invocation,
    ) {
        if !error.requires_elevation() {
            let window = match invocation {
                crate::application::operation::Invocation::User { window } => *window,
                crate::application::operation::Invocation::Passive(_) => self.current_toast_window,
            };
            self.present_app_error_to(window, error);
            if matches!(
                error,
                crate::application::error::AppError::Kernel(
                    crate::application::error::KernelError::OffsetUnresolved(_)
                )
            ) && matches!(
                invocation,
                crate::application::operation::Invocation::User { .. }
            ) {
                self.queue_offset_missing_dialog(window);
            }
            return;
        }
        self.handle_app_error_ref(error, invocation);
    }

    fn queue_offset_missing_dialog(&mut self, window: Window) {
        if self.pending_dialog.is_some() {
            return;
        }
        let alive = window == Window::MAIN
            || window == self.current_filter_window
            || self
                .windows
                .values()
                .any(|state| Window::named(("win", state.id)) == window);
        if !alive {
            return;
        }
        self.pending_dialog = Some(PendingDialog {
            window,
            title: t!("offset_missing_title").to_string(),
            body: t!("offset_missing_guidance").to_string(),
            confirm: true,
            action: PendingDialogAction::OpenOffsetSettings,
        });
        if let Some(waker) = self.waker.clone() {
            waker.wake();
        }
    }

    pub(crate) fn handle_app_error_ref(
        &mut self,
        error: &crate::application::error::AppError,
        invocation: &crate::application::operation::Invocation,
    ) {
        use crate::application::operation::Invocation;
        if !error.requires_elevation() {
            return;
        }
        let text = Self::app_error_text(error);
        log::warn!("{text}");
        match invocation {
            Invocation::User { window } => {
                if self.elevated {
                    self.queue_toast_for_window(*window, ToastMessage::warn(text));
                } else {
                    let _ = self.request_restart_privileges_prompt(
                        *window,
                        t!("admin_required").to_string(),
                        t!("admin_required_for_operation").to_string(),
                    );
                }
            }
            Invocation::Passive(origin) => {
                if !self.elevated
                    && self.admin_hint.note(origin.clone(), Instant::now())
                    && let Some(waker) = self.waker.clone()
                {
                    waker.wake();
                }
            }
        }
    }

    #[track_caller]
    fn execute_with_invocation<R: crate::application::operation::OperationRequest>(
        &mut self,
        request: Result<R, crate::application::error::ValidationError>,
        invocation: crate::application::operation::Invocation,
    ) -> crate::application::operation::OperationCompletion<R::Output> {
        use crate::application::error::AppError;
        use crate::application::operation::{
            OperationCompletion, OperationContext, OperationRuntime, next_correlation_id,
        };

        let request = match request {
            Ok(request) => request,
            Err(error) => {
                self.handle_app_error(AppError::Validation(error), invocation);
                return OperationCompletion::Failed;
            }
        };
        if matches!(&invocation, crate::application::operation::Invocation::User { .. })
            && !self.kernel_mode
            && !self.kernel_exit_pending
        {
            if crate::windows::kernel::driver_control::is_connected() {
                let _ = self.try_activate_loaded_driver_kernel_mode();
            } else if self.elevated {
                let wake = self.background_wake();
                let _ = crate::application::kernel::probe::request_background_probe(false, wake);
            }
        }
        let correlation_id = next_correlation_id();
        let origin = request.ui_origin();
        let previous_invocation = self.active_invocation.replace(invocation.clone());
        let runtime = OperationRuntime::new(self);
        let mut ctx = OperationContext::start(origin, invocation.clone(), correlation_id, runtime);
        let runner = crate::application::checker::OperationRunner::for_request::<R>();
        let result = runner.run(request, &mut ctx);
        drop(ctx);
        self.active_invocation = previous_invocation;
        match result {
            Ok(completion) => completion,
            Err(error) => {
                self.handle_app_error(error, invocation);
                OperationCompletion::Failed
            }
        }
    }

    pub(crate) fn current_invocation(&self) -> crate::application::operation::Invocation {
        self.active_invocation
            .clone()
            .unwrap_or(crate::application::operation::Invocation::User {
                window: self.current_filter_window,
            })
    }

    /// 在自动刷新/后台入口临时设置来源，内部所有 execute 与后台任务自动继承。
    pub(crate) fn with_invocation<R>(
        &mut self,
        invocation: crate::application::operation::Invocation,
        action: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let previous = self.active_invocation.replace(invocation);
        let result = action(self);
        self.active_invocation = previous;
        result
    }

    pub(crate) fn with_auto_refresh<R>(
        &mut self,
        scope: &'static str,
        action: impl FnOnce(&mut Self) -> R,
    ) -> R {
        self.with_invocation(
            crate::application::operation::Invocation::Passive(
                crate::application::operation::PassiveOrigin::AutoRefresh {
                    scope: scope.to_owned(),
                },
            ),
            action,
        )
    }

    #[track_caller]
    pub fn execute_user<R: crate::application::operation::OperationRequest>(
        &mut self,
        request: Result<R, crate::application::error::ValidationError>,
    ) -> crate::application::operation::OperationCompletion<R::Output> {
        let invocation = self.current_invocation();
        self.execute_with_invocation(request, invocation)
    }

    #[track_caller]
    pub fn execute_passive<R: crate::application::operation::OperationRequest>(
        &mut self,
        request: Result<R, crate::application::error::ValidationError>,
        origin: crate::application::operation::PassiveOrigin,
    ) -> crate::application::operation::OperationCompletion<R::Output> {
        self.execute_with_invocation(
            request,
            crate::application::operation::Invocation::Passive(origin),
        )
    }

    pub(crate) fn execute_shell(
        &mut self,
        target: crate::application::shell::ShellOpenTarget,
        page: &'static str,
        entry: &'static str,
    ) -> bool {
        let request = crate::application::shell::OpenShellRequest::new(target)
            .with_origin(crate::application::operation::UiOrigin { page, entry });
        self.execute_user(Ok(request)).completed().is_some()
    }

    pub(crate) fn ui_guard(
        &mut self,
        action: &str,
        result: Result<(), crate::application::error::ValidationError>,
    ) -> bool {
        let ok = result.is_ok();
        let repeated =
            self.ui_guard_log
                .as_ref()
                .is_some_and(|(frame, logged_action, logged_ok)| {
                    *frame == self.frame && *logged_ok == ok && logged_action == action
                });
        self.ui_guard_log = Some((self.frame, action.to_owned(), ok));
        match result {
            Ok(()) => {
                if !repeated {
                    log::debug!("动作调用：{action}");
                }
                true
            }
            Err(error) => {
                if self.settings.debug_pass_blank_context {
                    if !repeated {
                        log::warn!("调试模式放行：{action}");
                    }
                    return true;
                }
                if !repeated {
                    log::warn!("参数预检查拦截：{action}");
                }
                let error = crate::application::error::AppError::Validation(error);
                let presented = crate::application::presenter::present_error(&error);
                let detail = crate::application::presenter::format_message(&presented);
                self.notify_toast(Some(ToastMessage::warn(format!("{}: {detail}", tr(action)))));
                false
            }
        }
    }

    pub(crate) fn start_appearance_restart(&mut self) {
        self.start_app_restart_impl(
            self.elevated,
            t!("restarting_app").to_string(),
            None,
            None,
            true,
        );
    }

    pub(crate) fn start_hidden_mode_launch(&mut self) {
        if self.hidden_mode_job.is_some() {
            self.notify_toast(Some(ToastMessage::info(
                t!("invisible_mode_switching").to_string(),
            )));
            return;
        }
        if self.invisible || crate::windows::system::stealth::hidden_mode() {
            self.notify_toast(Some(ToastMessage::info(t!("invisible_mode_active").to_string())));
            return;
        }
        let wake = self.background_wake();
        self.hidden_mode_job = Some(
            crate::services::background::OneShot::spawn_cancellable_with_wake(
                move |cancel| crate::windows::system::stealth::launch_hidden_instance(&cancel),
                wake,
            ),
        );
        self.notify_toast(Some(ToastMessage::info(
            t!("invisible_mode_switching").to_string(),
        )));
    }

    pub(super) fn poll_hidden_mode_job(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(poll) = crate::services::background::poll_slot(&mut self.hidden_mode_job) else {
            return;
        };
        match poll {
            OneShotPoll::Pending => {}
            OneShotPoll::Ready(Ok(_)) => {
                log::info!("Hidden mode instance started; exiting current instance");
                self.save_traffic_history_blocking();
                self.quit_requested = true;
            }
            OneShotPoll::Ready(Err(error)) => {
                if matches!(
                    error,
                    crate::application::error::AppError::Background(
                        crate::application::error::BackgroundError::Cancelled
                    )
                ) {
                    log::debug!("Hidden mode launch cancelled");
                } else {
                    log::error!("Hidden mode launch failed: {error}");
                    self.handle_app_error(
                        error,
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
            }
            OneShotPoll::Failed => {
                log::error!("Hidden mode background task failed");
                self.handle_app_error(
                    crate::application::error::AppError::Background(
                        crate::application::error::BackgroundError::Disconnected,
                    ),
                    crate::application::operation::Invocation::User {
                        window: self.current_filter_window,
                    },
                );
            }
        }
    }

    pub(super) fn start_app_restart(
        &mut self,
        as_admin: bool,
        message: String,
        navigation: Option<String>,
        enter_kernel_mode: Option<bool>,
    ) {
        self.start_app_restart_impl(as_admin, message, navigation, enter_kernel_mode, true);
    }

    pub(super) fn reset_config_and_restart(&mut self) {
        let path = self.config_path.clone();
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                log::error!("Failed to remove config for reset: {error}");
                self.notify_toast(Some(ToastMessage::error(format!(
                    "{}: {error}",
                    t!("restart_failed")
                ))));
                return;
            }
        }
        log::info!("Removed config for reset: {}", path.display());
        self.restart_skip_save = true;
        self.start_app_restart_impl(
            self.elevated,
            t!("restarting_app").to_string(),
            None,
            None,
            false,
        );
    }

    fn start_app_restart_impl(
        &mut self,
        as_admin: bool,
        message: String,
        navigation: Option<String>,
        enter_kernel_mode: Option<bool>,
        save_config: bool,
    ) {
        if save_config {
            self.save_config_now();
        }
        match Restart::start_with_options(as_admin, navigation.as_deref(), enter_kernel_mode) {
            Ok(restart) => {
                self.restart = Some(restart);
                self.restart_ticker = self
                    .waker
                    .clone()
                    .map(|waker| Self::spawn_wake_ticker(waker, 100));
                self.notify_toast(Some(ToastMessage::info(message)));
                log::info!("Restarting");
            }
            Err(error) => {
                self.restart_skip_save = false;
                if error.raw_os_error() == Some(1223) {
                    log::info!("Restart canceled by the user");
                } else {
                    log::error!("Restart failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("restart_failed")
                    ))));
                }
            }
        }
    }

    pub(super) fn setup_elevated_file_drop(&mut self, ui: &mut Ui<'_>) {
        if !self.elevated {
            return;
        }
        use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let Ok(handle) = ui.window_handle() else {
            return;
        };
        let RawWindowHandle::Win32(win32) = handle.as_raw() else {
            return;
        };
        crate::windows::storage::drop_target::install_elevated(
            win32.hwnd.get(),
            self.wake_callback.clone(),
        );
    }

    pub fn open_scan_path(&mut self, path: PathBuf) {
        if path.as_os_str().is_empty() {
            return;
        }
        if !path.is_file() {
            log::warn!("Only a single file is supported for scanning");
            self.notify_toast(Some(ToastMessage::warn(format!(
                "{}: {}",
                t!("only_a_single_dropped_file_is_supported"),
                path.display()
            ))));
            return;
        }
        self.scan_path = path.display().to_string();
        self.scan_type = crate::domain::scanner::detect_file_format(&path);
        self.scan_left[self.scan_type] = 0;
        self.navigate_to_page(3);
        self.request_scan();
        log::info!("Open file for scan");
    }

    pub fn open_module_scan(&mut self, pid: u32, base: u64, size: u64) {
        if base == 0 || size == 0 || (pid == 0 && base < 0xFFFF_8000_0000_0000) {
            log::warn!("Cannot start module scan: invalid parameters");
            self.notify_toast(Some(ToastMessage::warn(
                t!("cannot_obtain_process_path").to_string(),
            )));
            return;
        }
        let target = format!("mem://{pid}:0x{base:X}:0x{size:X}");
        self.scan_path = target.clone();
        self.scan_type = 1;
        self.scan_left[1] = 0;
        self.navigate_to_page(3);
        self.request_scan();
        log::info!("Open module image for scan");
    }

    pub(super) fn stop_locator(&mut self) {
        self.locator = None;
        self.locating = false;
        Self::stop_ticker(&mut self.locate_ticker);
    }

    pub fn flash_window_border(
        &mut self,
        hwnd: u64,
    ) -> Result<(), crate::application::error::BackendError> {
        self.stop_window_flash();
        let flash = WindowFlash::start(hwnd)
            .map_err(|error| crate::application::error::BackendError::other(error.to_string()))?;
        self.window_flash = Some(flash);
        self.window_flash_ticker = self
            .waker
            .clone()
            .map(|waker| Self::spawn_wake_ticker(waker, 40));
        Ok(())
    }

    pub(super) fn stop_window_flash(&mut self) {
        self.window_flash = None;
        Self::stop_ticker(&mut self.window_flash_ticker);
    }

    pub(super) fn resolve_pending_locate(&mut self) {
        let Some((pid, create_time)) = self.pending_locate else {
            return;
        };
        let mut ancestors = Vec::new();
        let Some((name, path)) = find_proc_path(&self.processes, pid, create_time, &mut ancestors)
        else {
            return;
        };
        if !path.is_empty() {
            for id in &path {
                self.proc_expanded.insert(id.clone());
            }
            self.proc_expanded_revision = self.proc_expanded_revision.wrapping_add(1);
        }
        self.pending_locate = None;
        self.navigate_to_page(0);
        self.proc_hide_system = false;
        self.proc_filter.clear();
        self.proc_filter_type = 0;
        let rows = if let Some(sort) = self.proc_sort {
            let dir = match sort.direction {
                SortDirection::Ascending => 1,
                SortDirection::Descending => -1,
            };
            process_domain::sorted_rows(
                &self.processes,
                "",
                0,
                self.proc_regex,
                self.proc_tree,
                (sort.column, dir),
            )
        } else {
            process_domain::visible_rows(
                &self.processes,
                &self.proc_expanded,
                "",
                0,
                self.proc_regex,
                self.proc_tree,
            )
        };
        if let Some(index) = rows.iter().position(|row| row.pid == pid) {
            let id = rows.get(index).map(|row| row.id.clone());
            self.proc_selection_ids.clear();
            if let Some(id) = &id {
                self.proc_selection_ids.insert(id.clone());
            }
            self.proc_selected = Some(index);
            self.proc_selected_id = id;
            self.proc_selected_info = Some((pid, name.clone()));
            self.proc_scroll_pid = Some(pid);
            self.inspector_details_pid = None;
            self.inspector_details_tab = None;
            self.notify_toast(Some(ToastMessage::info(format!(
                "{}: {name} ({pid})",
                t!("process_located")
            ))));
            log::info!("Located process");
        }
    }

    pub fn request_strings_collection(&mut self) {
        let target = self.scan_path.trim().to_owned();
        if target.is_empty() {
            log::warn!("Select a file to scan");
            self.notify_toast(Some(ToastMessage::warn(t!("select_a_file_to_scan").to_string())));
            return;
        }
        self.pending_strings_collect = true;
        self.notify_toast(Some(ToastMessage::info(format!("{}: {target}", t!("scanning")))));
    }

    pub(super) fn clear_scan_tables(&mut self) {
        for key in SCAN_TABLE_KEYS {
            if let Some(def) = self.data.table_mut(*key) {
                def.rows.clear();
                def.tree_nodes = None;
                def.row_class = None;
                def.row_icons = serde_json::Value::Null;
            }
        }
    }

    pub fn request_scan(&mut self) {
        let path = self.scan_path.trim().to_owned();
        if path.is_empty() {
            log::warn!("Select a file to scan");
            self.notify_toast(Some(ToastMessage::warn(t!("select_a_file_to_scan").to_string())));
            return;
        }
        self.pending_scan = Some(path);
        self.scan_loaded = false;
        self.clear_scan_tables();
        self.notify_toast(Some(ToastMessage::info(format!(
            "{}: {}",
            t!("scanning"),
            self.scan_path
        ))));
    }

    pub(super) fn apply_scan_report(&mut self, report: &Report) {
        self.scan_image_base = report.image_base;
        self.scan_size_of_headers = report.size_of_headers;
        self.scan_sections = report.sections.clone();
        self.scan_rva_revision = self.scan_rva_revision.wrapping_add(1);
        if report.format == 1 {
            let (base, rebase) = match self.scan_mem_target() {
                Some((_, loaded_base, _)) if loaded_base != 0 => (
                    loaded_base,
                    if report.image_base != 0 {
                        report.image_base
                    } else {
                        loaded_base
                    },
                ),
                _ => (report.image_base, report.image_base),
            };
            let base_text = format!("0x{base:X}");
            let rebase_text = format!("0x{rebase:X}");
            self.scan_rva_base = base_text.clone();
            self.scan_rva_va = base_text;
            self.scan_rva_rebase = rebase_text.clone();
            self.scan_rva_reva = rebase_text;
            self.scan_rva_rva = "0".into();
            self.scan_rva_raw = "0".into();
        } else {
            self.scan_rva_base = "0".into();
            self.scan_rva_rebase = "0".into();
            self.scan_rva_va = "0".into();
            self.scan_rva_reva = "0".into();
            self.scan_rva_rva = "0".into();
            self.scan_rva_raw = "0".into();
        }
        self.table_row_selection.clear();
        self.table_cell_selection.clear();
        self.table_selected.clear();
        self.scan_res_type.clear();
        self.scan_res_rva = None;
        self.scan_res_size = 0;
        self.scan_res_code_page = 0;
        self.scan_res_dump.clear();
        self.scan_res_error = None;
        self.scan_res_selected_key = None;
        self.scan_res_bytes.clear();
        self.scan_res_preview_icon = None;
        self.scan_res_preview_text = None;
        self.scan_res_ico_bytes = None;
        self.scan_res_key = None;
        self.scan_res_preview_job = None;
        for key in SCAN_TABLE_KEYS {
            if let Some(def) = self.data.table_mut(*key) {
                def.rows.clear();
                def.tree_nodes = None;
                def.row_class = None;
                def.row_icons = serde_json::Value::Null;
            }
        }
        for (key, table) in &report.tables {
            if let Some(def) = self.data.table_mut(key) {
                def.rows = table.rows.clone();
                def.tree_nodes = table.nodes.as_ref().map(|nodes| scan_nodes_to_tree(nodes));
                let mut classes = serde_json::Map::new();
                for (index, class) in table.row_classes.iter().enumerate() {
                    if let Some(class) = class {
                        classes.insert(index.to_string(), serde_json::Value::String(class.clone()));
                    }
                }
                def.row_class = if classes.is_empty() {
                    None
                } else {
                    Some(serde_json::Value::Object(classes))
                };
            }
        }
        let general_rows: Vec<Vec<String>> = report
            .general
            .iter()
            .map(|(k, v)| vec![k.clone(), v.clone()])
            .collect();
        if let Some(def) = self.data.table_mut("scanGeneral") {
            def.rows = general_rows.clone();
        }
        let summary_path = report
            .summary_up
            .as_ref()
            .and_then(|table| table.rows.first())
            .and_then(|row| row.get(1))
            .cloned()
            .or_else(|| {
                report
                    .general
                    .iter()
                    .find(|(name, _)| name == "文件路径")
                    .map(|(_, value)| value.clone())
            });
        let summary_icon = match summary_path.as_deref() {
            Some(path) if path.starts_with("mem://") => Some("icons/memory.ico".to_owned()),
            Some(path) if !path.is_empty() => {
                let key = "scan-summary-path-icon";
                if self.icons.set_external(key, icon_for_path(path)) {
                    Some(key.to_owned())
                } else {
                    Some("icons/kernel/file.png".to_owned())
                }
            }
            _ => None,
        };
        if let Some(def) = self.data.table_mut("summaryUp") {
            def.rows = report
                .summary_up
                .as_ref()
                .map(|table| table.rows.clone())
                .unwrap_or_else(|| general_rows.clone());
            let has_path_row = def
                .rows
                .first()
                .is_some_and(|row| row.first().map(String::as_str) == Some("文件路径"));
            if has_path_row && let Some(icon) = summary_icon {
                def.icon_col = Some(1);
                def.row_icons = serde_json::json!({"0": icon});
            } else {
                def.icon_col = None;
                def.row_icons = serde_json::Value::Null;
            }
        }
        if let Some(def) = self.data.table_mut("summaryDown") {
            def.rows = report
                .summary_down
                .as_ref()
                .map(|table| table.rows.clone())
                .unwrap_or_default();
        }
        self.import_all_rows = report
            .tables
            .iter()
            .find(|(key, _)| key == "importFuncs")
            .map(|(_, table)| table.rows.clone())
            .unwrap_or_default();
        self.import_groups = report
            .import_groups
            .iter()
            .map(|group| (group.start, group.end))
            .collect();
        self.import_selected = None;
        if let Some(def) = self.data.table_mut("importFuncs") {
            def.rows.clear();
        }
        self.table_cell_selection.remove("table-importFuncs");
        self.table_row_selection.remove("table-importFuncs");
        self.table_selected.remove("table-importFuncs");
        self.reloc_all_rows = report
            .tables
            .iter()
            .find(|(key, _)| key == "relocItems")
            .map(|(_, table)| table.rows.clone())
            .unwrap_or_default();
        self.reloc_groups = report
            .reloc_groups
            .iter()
            .map(|group| (group.start, group.end))
            .collect();
        self.reloc_selected = None;
        if let Some(def) = self.data.table_mut("relocItems") {
            def.rows.clear();
        }
        self.table_cell_selection.remove("table-relocItems");
        self.table_row_selection.remove("table-relocItems");
        self.table_selected.remove("table-relocItems");
        match report.format {
            2 => {
                if let Some(def) = self.data.table_mut("scanElfSummary") {
                    def.rows = general_rows;
                }
            }
            3 => {
                if let Some(def) = self.data.table_mut("scanMachOSummary") {
                    def.rows = general_rows;
                }
            }
            _ => {}
        }
        let strings_key = match report.format {
            1 => "scanStringsPE",
            2 => "scanStringsElf",
            3 => "scanStringsMachO",
            _ => "scanStringsGeneral",
        };
        if let Some(def) = self.data.table_mut(strings_key) {
            def.rows = report.strings.rows.clone();
        }
        self.scan_type = report.format.min(3);
        self.scan_loaded = true;
    }

    pub(crate) fn handle_file_dialogs(&mut self, ui: &mut Ui<'_>) {
        use crate::services::background::OneShotPoll;
        if ui.window() == Window::MAIN
            && let Some(poll) = crate::services::background::poll_slot(&mut self.upx_job)
        {
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready(Ok(path)) => {
                    log::info!("UPX operation completed");
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("saved"),
                        path.display()
                    ))));
                }
                OneShotPoll::Ready(Err(error)) => {
                    if matches!(
                        error,
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Cancelled
                        )
                    ) {
                        log::debug!("UPX operation cancelled");
                    } else {
                        log::error!("UPX operation failed: {error}");
                        self.handle_app_error(
                            error,
                            crate::application::operation::Invocation::User {
                                window: self.current_filter_window,
                            },
                        );
                    }
                }
                OneShotPoll::Failed => {
                    log::error!("UPX operation background task failed");
                    self.handle_app_error(
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Disconnected,
                        ),
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
            }
        }
        if ui.window() == Window::MAIN
            && let Some(poll) = crate::services::background::poll_slot(&mut self.pe_detect_job)
        {
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready(Ok(report)) => {
                    log::info!(
                        "PE analysis completed: {} finding(s)",
                        report.findings.len()
                    );
                    let rows: Vec<(String, String)> = report
                        .findings
                        .iter()
                        .map(|finding| {
                            let category = t!(finding.kind.label_key()).to_string();
                            let mut detail = finding.description.clone();
                            if !finding.evidence.is_empty() {
                                detail.push_str(" · ");
                                detail.push_str(&finding.evidence.join(", "));
                            }
                            (
                                format!("{} · {category}", finding.mitre_technique_id),
                                detail,
                            )
                        })
                        .collect();
                    let title = format!("{} - {}", t!("packer_detection").to_string(), report.path);
                    self.open_page_dialog(
                        ui,
                        title,
                        crate::ui::windows::PageDialog::PeDetect {
                            path: report.path,
                            rows,
                        },
                    );
                }
                OneShotPoll::Ready(Err(error)) => {
                    if matches!(
                        error,
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Cancelled
                        )
                    ) {
                        log::debug!("PE analysis cancelled");
                    } else {
                        log::error!("PE analysis failed: {error}");
                        self.handle_app_error(
                            error,
                            crate::application::operation::Invocation::User {
                                window: self.current_filter_window,
                            },
                        );
                    }
                }
                OneShotPoll::Failed => {
                    log::error!("PE analysis background task failed");
                    self.handle_app_error(
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Disconnected,
                        ),
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
            }
        }
        if let Some(paths) = ui.file_dialog_result("scan-upx-output") {
            if let Some(destination) = paths.first().cloned() {
                if let Some((pack, source)) = self.pending_upx_job.take() {
                    let repo_dir = self.settings.repo_dir.clone();
                    let repo_url = self.settings.repo_url.clone();
                    let wake = self.background_wake();
                    self.upx_job = Some(
                        crate::services::background::OneShot::spawn_cancellable_with_wake(
                            move |cancel| {
                                crate::services::upx::run_upx_operation(
                                    pack,
                                    source,
                                    destination,
                                    repo_dir,
                                    repo_url,
                                    cancel,
                                )
                            },
                            wake,
                        ),
                    );
                }
            } else {
                self.pending_upx_job = None;
            }
        }
        if ui.window() == Window::MAIN
            && let Some(poll) =
                crate::services::background::poll_slot(&mut self.scan_dump_save_job)
        {
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready(Ok(path)) => {
                    log::info!("Dumped scanned PE");
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("saved"),
                        path.display()
                    ))));
                }
                OneShotPoll::Ready(Err(error)) => {
                    if matches!(
                        error,
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Cancelled
                        )
                    ) {
                        log::debug!("Dump scanned PE cancelled");
                    } else {
                        log::error!("Failed to dump scanned PE: {error}");
                        self.handle_app_error(
                            error,
                            crate::application::operation::Invocation::User {
                                window: self.current_filter_window,
                            },
                        );
                    }
                }
                OneShotPoll::Failed => {
                    log::error!("Failed to dump scanned PE: background task failed");
                    self.handle_app_error(
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Disconnected,
                        ),
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
            }
        }
        if let Some(paths) = ui.file_dialog_result("scan-dump-pe") {
            if let Some(path) = paths.first() {
                if let Some(source) = self.pending_scan_dump.take() {
                    let destination = path.clone();
                    let wake = self.background_wake();
                    self.scan_dump_save_job = Some(
                        crate::services::background::OneShot::spawn_cancellable_with_wake(
                            move |cancel| {
                                crate::ui::pages::scanner::dump_scan_source(
                                    source,
                                    destination,
                                    cancel,
                                )
                            },
                            wake,
                        ),
                    );
                }
                self.scan_dump_file_name = None;
            } else {
                self.pending_scan_dump = None;
                self.scan_dump_file_name = None;
            }
        }
        if let Some(paths) = ui.file_dialog_result("main-open") {
            if let Some(path) = paths.first() {
                self.open_scan_path(path.clone());
            }
        }
        if let Some(paths) = ui.file_dialog_result("proc-handle-dump") {
            if let Some(path) = paths.first() {
                if let Some(bytes) = self.pending_handle_dump.take() {
                    let request =
                        crate::application::files::WriteExportFileRequest::new(path.clone(), bytes)
                            .with_origin(crate::application::operation::UiOrigin {
                                page: "handle",
                                entry: "dump_file",
                            });
                    let _ = self.execute_user(Ok(request));
                }
            } else {
                self.pending_handle_dump = None;
            }
        }
        if let Some(paths) = ui.file_dialog_result("proc-memory-dump") {
            if let Some(path) = paths.first() {
                if let Some(bytes) = self.pending_memory_dump.take() {
                    let request =
                        crate::application::files::WriteExportFileRequest::new(path.clone(), bytes)
                            .with_origin(crate::application::operation::UiOrigin {
                                page: "memory",
                                entry: "dump_file",
                            });
                    let _ = self.execute_user(Ok(request));
                }
            } else {
                self.pending_memory_dump = None;
            }
        }
        if let Some(paths) = ui.file_dialog_result("section-dump") {
            if let Some(destination) = paths.first().cloned() {
                if let Some((section_path, size)) = self.pending_section_dump.take() {
                    let request = crate::application::files::SectionDumpRequest::new(
                        section_path,
                        size,
                        destination.to_string_lossy().into_owned(),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "memory",
                        entry: "dump_section",
                    });
                    let _ = self.execute_user(Ok(request));
                }
            } else {
                self.pending_section_dump = None;
            }
        }
        if let Some(paths) = ui.file_dialog_result("proc-dump") {
            if let Some((pid, full)) = self.pending_proc_dump.take()
                && let Some(path) = paths.first().cloned()
            {
                let request = crate::application::files::ProcessDumpRequest::new(pid, full, path)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "process",
                        entry: "dump_file",
                    });
                let _ = self.execute_user(Ok(request));
            }
        }
        if let Some(paths) = ui.file_dialog_result("scan-res-icon") {
            if let Some(path) = paths.first() {
                self.modify_pe_icon(&path.to_string_lossy());
            }
        }
        if let Some(paths) = ui.file_dialog_result("scan-res-export") {
            if let Some(path) = paths.first() {
                if let Some(bytes) = self.pending_res_export.take() {
                    let request =
                        crate::application::files::WriteExportFileRequest::new(path.clone(), bytes)
                            .with_origin(crate::application::operation::UiOrigin {
                                page: "scanner",
                                entry: "export_resource",
                            });
                    let _ = self.execute_user(Ok(request));
                }
            } else {
                self.pending_res_export = None;
            }
        }
        if let Some(paths) = ui.file_dialog_result("save-csv") {
            if let Some(path) = paths.first() {
                if let Some((headers, rows)) = self.pending_export.take() {
                    self.exporter.start(path.clone(), headers, rows);
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("exporting"),
                        path.display()
                    ))));
                }
            }
        }
        if let Some(paths) = ui.file_dialog_result("proc-inject-dll") {
            if let Some(pid) = self.pending_inject_pid.take() {
                if let Some(path) = paths.first().cloned() {
                    let request = crate::application::files::InjectDllRequest::new(pid, path)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "process",
                            entry: "inject_dll",
                        });
                    let _ = self.execute_user(Ok(request));
                }
            }
        }
        if let Some(paths) = ui.file_dialog_result("collect-export") {
            let kind = self.collect_export_kind.take();
            if let (Some(path), Some(kind)) = (paths.first().cloned(), kind) {
                self.finish_collect_export(&kind, &path);
            }
        }
        if let Some(paths) = ui.file_dialog_result("console-export") {
            let content = self.pending_console_export.take();
            if let (Some(path), Some(content)) = (paths.first().cloned(), content) {
                let request = crate::application::check::WriteTextFileRequest::new(path, content)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "console",
                        entry: "export",
                    });
                let _ = self.execute_user(Ok(request));
            }
        }
        if let Some(paths) = ui.file_dialog_result("proc-export") {
            if let Some(path) = paths.first() {
                if let Some((format, headers, rows)) = self.pending_proc_export.take() {
                    let title = self
                        .pending_proc_export_title
                        .take()
                        .unwrap_or_else(|| "OpenSysView Process List".to_owned());
                    let content = match format.as_str() {
                        "json" => render_table_json(&headers, &rows),
                        "txt" => render_table_text(&headers, &rows),
                        _ => render_table_html(&title, &headers, &rows),
                    };
                    let request = crate::application::files::WriteExportFileRequest::new(
                        path.clone(),
                        content.into_bytes(),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "process",
                        entry: "export_list",
                    });
                    let _ = self.execute_user(Ok(request));
                }
            } else {
                self.pending_proc_export = None;
                self.pending_proc_export_title = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::error::{AppError, ElevationNeed, PreconditionError};
    use crate::application::operation::{Invocation, PassiveOrigin};

    #[test]
    fn user_elevation_error_requests_one_prompt_in_origin_window() {
        let mut app = App::default();
        assert!(!app.elevated);
        let child = Window::named(("win", 99));
        app.current_filter_window = child;
        app.handle_app_error(
            AppError::Precondition(PreconditionError::AdminRequired),
            Invocation::User { window: child },
        );
        let dialog = app.pending_dialog.as_ref().expect("prompt is queued");
        assert_eq!(dialog.window, child);
        assert!(matches!(
            dialog.action,
            PendingDialogAction::RestartPrivileges
        ));
        let body = dialog.body.clone();
        assert!(!app.request_restart_privileges_prompt(child, "other", "overwrite"));
        assert_eq!(
            app.pending_dialog
                .as_ref()
                .map(|dialog| dialog.body.as_str()),
            Some(body.as_str())
        );
    }

    #[test]
    fn elevation_error_from_closed_window_does_not_prompt() {
        let mut app = App::default();
        app.current_filter_window = Window::MAIN;
        let closed = Window::named(("win", 99));
        app.handle_app_error(
            AppError::Precondition(PreconditionError::AdminRequired),
            Invocation::User { window: closed },
        );
        assert!(app.pending_dialog.is_none());
        assert!(!app.request_restart_privileges_prompt(closed, "t", "b"));
        assert!(app.pending_dialog.is_none());
    }

    #[test]
    fn passive_kernel_mode_error_does_not_start_admin_hint() {
        let mut app = App::default();
        app.handle_app_error(
            AppError::Kernel(crate::application::error::KernelError::KernelModeRequired),
            Invocation::Passive(PassiveOrigin::PageEnter { page: 0 }),
        );
        assert!(app.pending_dialog.is_none());
        assert!(app.admin_hint.tick(Instant::now()).is_none());
    }

    #[test]
    fn passive_elevation_error_only_starts_icon_hint() {
        let mut app = App::default();
        app.handle_app_error(
            AppError::Precondition(PreconditionError::AdminRequired),
            Invocation::Passive(PassiveOrigin::PageEnter { page: 0 }),
        );
        assert!(app.pending_dialog.is_none());
        assert!(app.admin_hint.tick(Instant::now()).is_some());
    }

    #[test]
    fn non_admin_enter_kernel_mode_queues_restart_with_kernel_intent() {
        let mut app = App::default();
        app.elevated = false;
        app.enter_kernel_mode_from_config(true);
        let dialog = app.pending_dialog.as_ref().expect("admin prompt is queued");
        assert!(matches!(
            &dialog.action,
            PendingDialogAction::RestartPrivilegesForKernelMode { use_defaults: true }
        ));
    }

    #[test]
    fn kernel_mode_toggle_requests_single_elevation_prompt_when_not_elevated() {
        let mut app = App::default();
        app.elevated = false;
        app.settings.driver_load_mode = 0;
        app.settings.standard_driver_use_custom_path = true;
        app.settings.standard_driver_file = r"C:\drivers\sample.sys".into();
        app.settings.standard_driver_service = "OpenSysView".into();
        assert_eq!(
            app.kernel_mode_toggle_action_with(|| false),
            KernelModeToggleAction::RequestElevation {
                use_defaults: false
            }
        );

        app.settings.standard_driver_file.clear();
        assert_eq!(
            app.kernel_mode_toggle_action_with(|| false),
            KernelModeToggleAction::RequestElevation { use_defaults: true }
        );

        app.elevated = true;
        assert_eq!(
            app.kernel_mode_toggle_action_with(|| false),
            KernelModeToggleAction::ConfirmEnter { use_defaults: true }
        );
    }

    #[test]
    fn non_admin_kernel_mode_toggle_shows_only_one_elevation_dialog() {
        struct Harness {
            app: App,
            opened: bool,
        }
        impl cpui::App for Harness {
            fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
                if self.opened {
                    return;
                }
                self.opened = true;
                self.app.current_filter_window = ui.window();
                self.app.request_kernel_mode_toggle_with(ui, || false);
            }
        }
        let mut app = App::default();
        app.elevated = false;
        app.kernel_mode = false;
        app.settings.driver_load_mode = 0;
        app.settings.standard_driver_use_custom_path = true;
        app.settings.standard_driver_file = r"C:\drivers\sample.sys".into();
        app.settings.standard_driver_service = "OpenSysView".into();
        let Ok(mut target) = cpui::Offscreen::new(800.0, 600.0, 1.0) else {
            return;
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut harness = Harness { app, opened: false };
        ctx.frame(&mut target, &mut harness);
        let dialog = harness
            .app
            .pending_dialog
            .as_ref()
            .expect("single elevation dialog is queued");
        assert!(matches!(
            dialog.action,
            PendingDialogAction::RestartPrivilegesForKernelMode {
                use_defaults: false
            }
        ));
        assert!(dialog.confirm);
    }

    #[test]
    fn kernel_mode_toggle_skips_enter_confirmation_for_loaded_driver_and_unconfigured_command_mode()
    {
        let mut app = App::default();
        app.elevated = false;
        app.kernel_mode = true;
        assert_eq!(
            app.kernel_mode_toggle_action_with(|| false),
            KernelModeToggleAction::ExitKernelMode
        );

        let mut app = App::default();
        app.kernel_mode = false;
        assert_eq!(
            app.kernel_mode_toggle_action_with(|| true),
            KernelModeToggleAction::Activated
        );

        let mut app = App::default();
        app.elevated = false;
        app.settings.driver_load_mode = 1;
        app.settings.standard_driver_use_custom_path = true;
        app.settings.standard_driver_file.clear();
        assert_eq!(
            app.kernel_mode_toggle_action_with(|| false),
            KernelModeToggleAction::OpenDriverSettings
        );

        app.settings.standard_driver_use_custom_path = false;
        assert_eq!(
            app.effective_standard_driver_file()
                .rsplit(['\\', '/'])
                .next(),
            Some("OpenSysView.sys")
        );
    }

    fn configured_command_mode_app(elevated: bool) -> App {
        let mut app = App::default();
        app.elevated = elevated;
        app.kernel_mode = false;
        app.current_filter_window = Window::MAIN;
        app.settings.driver_load_mode = 1;
        app.settings.command_load_safety_acknowledged = true;
        app.settings.standard_driver_use_custom_path = true;
        app.settings.standard_driver_file = r"C:\drivers\sample.sys".into();
        app.settings.standard_driver_service = "OpenSysView".into();
        app.settings.command_load_script = "load {name} {sys}".into();
        app.settings.command_unload_script = "unload {name}".into();
        app
    }

    #[test]
    fn enabling_command_load_mode_applies_after_confirmation() {
        let mut app = App::default();
        app.settings.driver_load_mode = 0;
        assert_eq!(app.settings.driver_load_mode, 0);
        app.run_pending_dialog_action(PendingDialogAction::EnableCommandLoadMode);
        assert_eq!(app.settings.driver_load_mode, 1);
    }

    #[test]
    fn command_mode_kernel_toggle_requires_safety_notice_before_loading() {
        struct Harness {
            app: App,
            opened: bool,
        }
        impl cpui::App for Harness {
            fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
                if self.opened {
                    return;
                }
                self.opened = true;
                self.app.current_filter_window = ui.window();
                self.app.request_kernel_mode_toggle_with(ui, || false);
            }
        }
        let app = configured_command_mode_app(true);
        let Ok(mut target) = cpui::Offscreen::new(800.0, 600.0, 1.0) else {
            return;
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut harness = Harness { app, opened: false };
        ctx.frame(&mut target, &mut harness);
        let dialog = harness
            .app
            .pending_dialog
            .as_ref()
            .expect("safety notice is shown before command-mode loading");
        assert_eq!(dialog.title, t!("command_load_safety_title").to_string());
        assert_eq!(dialog.body, t!("command_load_safety_notice").to_string());
        assert!(matches!(
            dialog.action,
            PendingDialogAction::EnterKernelModeWithCommand { use_defaults: false }
        ));
        assert!(dialog.confirm);
    }

    #[test]
    fn confirming_command_mode_elevation_continues_to_restart_prompt() {
        let mut app = configured_command_mode_app(false);
        app.run_pending_dialog_action(PendingDialogAction::EnterKernelModeWithCommand {
            use_defaults: false,
        });
        let dialog = app
            .pending_dialog
            .as_ref()
            .expect("elevation prompt follows safety confirmation");
        assert!(matches!(
            dialog.action,
            PendingDialogAction::RestartPrivilegesForKernelMode {
                use_defaults: false
            }
        ));
    }

    #[test]
    fn canceled_kernel_mode_elevation_prompt_can_be_requested_again() {
        let mut app = App::default();
        app.elevated = false;
        app.current_filter_window = Window::MAIN;
        assert!(app.request_restart_privileges_prompt_for_kernel_mode(
            Window::MAIN,
            "title",
            "body",
            false
        ));
        let canceled = app.pending_dialog.take().expect("prompt queued");
        assert!(matches!(
            canceled.action,
            PendingDialogAction::RestartPrivilegesForKernelMode {
                use_defaults: false
            }
        ));

        assert!(app.request_restart_privileges_prompt_for_kernel_mode(
            Window::MAIN,
            "title",
            "body",
            false
        ));
        assert!(matches!(
            app.pending_dialog.as_ref().map(|dialog| &dialog.action),
            Some(PendingDialogAction::RestartPrivilegesForKernelMode {
                use_defaults: false
            })
        ));
    }

    #[test]
    fn privilege_restart_resumes_pending_kernel_mode_entry_once() {
        let mut app = App::default();
        app.elevated = true;
        app.restore_kernel_mode_entry_from_args(&["--kernel-mode=defaults".to_owned()]);
        let mut calls = Vec::new();
        app.resume_pending_kernel_mode_entry_with(|_, use_defaults| calls.push(use_defaults));
        app.resume_pending_kernel_mode_entry_with(|_, use_defaults| calls.push(use_defaults));
        assert_eq!(calls, vec![true]);
        assert_eq!(app.pending_kernel_mode_entry, None);
    }

    #[test]
    fn enter_kernel_mode_reuses_loaded_driver_before_loading_again() {
        let mut app = App::default();
        app.elevated = true;
        let mut load_called = false;
        app.enter_kernel_mode_from_config_with(
            true,
            || true,
            |_, _| load_called = true,
        );
        assert!(!load_called);
        assert!(app.kernel_mode);
        assert!(app.check_state("kernel_mode"));

        let mut app = App::default();
        app.elevated = true;
        let mut loaded = None;
        app.enter_kernel_mode_from_config_with(
            true,
            || false,
            |_, use_defaults| loaded = Some(use_defaults),
        );
        assert_eq!(loaded, Some(true));
        assert!(!app.kernel_mode);
    }

    #[test]
    fn pending_kernel_mode_entry_is_dropped_when_not_elevated_or_already_active() {
        let mut app = App::default();
        app.elevated = false;
        app.restore_kernel_mode_entry_from_args(&["--kernel-mode=configured".to_owned()]);
        let mut calls = Vec::new();
        app.resume_pending_kernel_mode_entry_with(|_, use_defaults| calls.push(use_defaults));
        assert!(calls.is_empty());
        assert_eq!(app.pending_kernel_mode_entry, None);

        let mut app = App::default();
        app.elevated = true;
        app.kernel_mode = true;
        app.restore_kernel_mode_entry_from_args(&["--kernel-mode=configured".to_owned()]);
        app.resume_pending_kernel_mode_entry_with(|_, use_defaults| calls.push(use_defaults));
        assert!(calls.is_empty());
        assert_eq!(app.pending_kernel_mode_entry, None);
    }

    #[test]
    fn elevated_user_elevation_error_uses_toast_instead_of_prompt() {
        let mut app = App::default();
        app.elevated = true;
        app.handle_app_error(
            AppError::Precondition(PreconditionError::AdminRequired),
            Invocation::User {
                window: Window::MAIN,
            },
        );
        assert!(app.pending_dialog.is_none());
        assert!(!app.pending_toast_texts(Window::MAIN).is_empty());
    }

    #[test]
    fn loaded_driver_activation_sets_kernel_mode_and_toolbar_check() {
        let mut app = App::default();
        app.last_refreshed_kernel = Some(("io".to_owned(), "idt".to_owned()));
        assert!(!app.kernel_mode);
        assert!(!app.check_state("kernel_mode"));
        assert!(app.try_activate_loaded_driver_kernel_mode_with(|| true));
        assert!(app.kernel_mode);
        assert!(app.check_state("kernel_mode"));
        assert!(app.last_refreshed_kernel.is_none());
        assert!(!app.kernel_exit_pending);
    }

    #[test]
    fn failed_loaded_driver_probe_keeps_user_mode() {
        let mut app = App::default();
        assert!(!app.try_activate_loaded_driver_kernel_mode_with(|| false));
        assert!(!app.kernel_mode);
        assert!(!app.check_state("kernel_mode"));
    }

    #[test]
    fn offset_unresolved_user_error_guides_to_offset_settings_page() {
        let mut app = App::default();
        app.current_filter_window = Window::MAIN;
        app.handle_app_error(
            AppError::Kernel(crate::application::error::KernelError::OffsetUnresolved(
                "missing snapshot".into(),
            )),
            Invocation::User {
                window: Window::MAIN,
            },
        );
        let dialog = app
            .pending_dialog
            .as_ref()
            .expect("missing offset snapshot dialog");
        assert!(matches!(
            dialog.action,
            PendingDialogAction::OpenOffsetSettings
        ));
        app.run_pending_dialog_action(PendingDialogAction::OpenOffsetSettings);
        assert_eq!(app.settings.tab, 5);
        assert!(app.pending_open_offset_settings);

        let mut passive = App::default();
        passive.current_toast_window = Window::MAIN;
        passive.handle_app_error(
            AppError::Kernel(crate::application::error::KernelError::OffsetUnresolved(
                "missing snapshot".into(),
            )),
            Invocation::Passive(PassiveOrigin::PageEnter { page: 0 }),
        );
        assert!(passive.pending_dialog.is_none());
    }

    #[test]
    fn elevation_classification_covers_known_error_shapes() {
        assert_eq!(
            AppError::Precondition(PreconditionError::AdminRequired).elevation_need(),
            Some(ElevationNeed::AdminRequired)
        );
        assert_eq!(
            AppError::Kernel(crate::application::error::KernelError::KernelModeRequired)
                .elevation_need(),
            None
        );
        assert_eq!(
            AppError::Backend(crate::application::error::BackendError::Win32 {
                api: "test",
                code: 5
            })
            .elevation_need(),
            Some(ElevationNeed::AccessDenied)
        );
        assert_eq!(
            AppError::Backend(crate::application::error::BackendError::Hresult {
                api: "test",
                code: 0x8007_0005u32 as i32
            })
            .elevation_need(),
            Some(ElevationNeed::AccessDenied)
        );
        assert_eq!(
            AppError::io(
                "open",
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied")
            )
            .elevation_need(),
            Some(ElevationNeed::AccessDenied)
        );
        assert_eq!(
            AppError::Backend(crate::application::error::BackendError::Win32 {
                api: "test",
                code: 2
            })
            .elevation_need(),
            None
        );
    }
}
