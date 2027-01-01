use crate::ui::toast::ToastMessage;
use cpui::t;
use cpui::{Color, FileDialog, Font, IconName, Painter, Rect, Sizing, Style, Ui};
use std::fs;

use crate::app::App;
use crate::domain::common::parse_hex_u64;
use crate::domain::drop_files::DropField;
use crate::domain::ioctl::IoctlCode;

use crate::services::system::timestamp;
use crate::ui::{nav_sidebar, page_tabs};
use crate::windows::kernel::system::hosts_path;

const CLEAR_CACHE_CONFIRM_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);
static CLEAR_CACHE_CONFIRM: std::sync::LazyLock<
    std::sync::Mutex<Option<(usize, std::time::Instant)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

fn clear_cache_confirm_armed(source: usize) -> bool {
    let guard = CLEAR_CACHE_CONFIRM
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    guard.as_ref().is_some_and(|(armed_source, deadline)| {
        *armed_source == source && std::time::Instant::now() <= *deadline
    })
}

fn take_clear_cache_confirmation(source: usize) -> bool {
    let mut guard = CLEAR_CACHE_CONFIRM
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let now = std::time::Instant::now();
    if let Some((armed_source, deadline)) = guard.take()
        && armed_source == source
        && now <= deadline
    {
        return true;
    }
    *guard = Some((source, now + CLEAR_CACHE_CONFIRM_WINDOW));
    false
}
fn apply_plugin_rows(data: &mut crate::data::Data, rows: Vec<Vec<String>>) {
    let mut icons = serde_json::Map::new();
    for (index, row) in rows.iter().enumerate() {
        let icon = if row
            .first()
            .is_some_and(|name| name.to_ascii_lowercase().ends_with(".py"))
        {
            "../assets/icons/kernel/pyfile.png"
        } else {
            "../assets/icons/kernel/file.png"
        };
        icons.insert(index.to_string(), serde_json::Value::String(icon.into()));
    }
    if let Some(def) = data.table_mut("kplugins") {
        def.rows = rows;
        def.row_icons = serde_json::Value::Object(icons);
    }
}

use crate::application::hosts::HostsFileOutcome;

impl App {
    pub(crate) fn open_kernel_pane(&mut self, west: &str, north: &str) {
        let indices = {
            let kernel = &self.data.layout.kernel;
            let Some(west_idx) = kernel.west_tabs.iter().position(|tab| tab.tab == west) else {
                return;
            };
            let north_idx = kernel
                .west_panes
                .iter()
                .find(|pane| pane.tab == west)
                .and_then(|pane| pane.north_tabs.iter().position(|tab| tab.tab == north))
                .unwrap_or(0);
            (west_idx, north_idx)
        };
        let changed = self.page != 1
            || self.kernel_tab != indices.0
            || self.kernel_north.get(indices.0).copied().unwrap_or(0) != indices.1;
        self.kernel_tab = indices.0;
        if self.kernel_north.len() <= indices.0 {
            self.kernel_north.resize(indices.0 + 1, 0);
        }
        self.kernel_north[indices.0] = indices.1;
        self.page = 1;
        if changed {
            self.admin_hint.reset_latch();
        }
        self.last_refreshed_kernel = None;
        self.last_refreshed_page = None;
    }

    pub fn kernel_page(&mut self, ui: &mut Ui<'_>) {
        let west_tabs = self.data.layout.kernel.west_tabs.clone();
        let labels: Vec<String> = west_tabs.iter().map(|t| t.label.clone()).collect();
        let surface = crate::ui::theme::page_surface(ui.theme());
        ui.row().w_fill().h_fill().gap(0).children(|ui| {
            let previous = self.kernel_tab;
            let mut current = self.kernel_tab.min(labels.len().saturating_sub(1));
            nav_sidebar(ui, &mut current, &labels);
            self.kernel_tab = current;
            if current != previous {
                self.admin_hint.reset_latch();
            }
            ui.column()
                .w_fill()
                .h_fill()
                .gap(8)
                .p(10)
                .bg(surface)
                .children(|ui| {
                    crate::ui::theme::paint_page_background(ui, &mut self.icons);
                    if let Some((notice, level)) =
                        crate::windows::kernel::offsets::status::current_banner()
                    {
                        let theme = ui.theme();
                        let (fg, bg) = match level {
                            crate::windows::kernel::offsets::status::OffsetStatusLevel::Missing => {
                                (theme.danger, theme.danger.alpha(0.12))
                            }
                            _ => (theme.warning, theme.warning.alpha(0.12)),
                        };
                        ui.container(
                            cpui::Style::row()
                                .w_fill()
                                .px(10.0)
                                .py(6.0)
                                .rounded(4.0)
                                .bg(bg)
                                .items_center(),
                        )
                        .children(|ui| {
                            ui.text(notice)
                                .text_color(fg)
                                .text_sm()
                                .w_fill();
                            if matches!(
                                level,
                                crate::windows::kernel::offsets::status::OffsetStatusLevel::Missing
                            ) && ui
                                .button(t!("offset_open_settings"))
                                .small()
                                .clicked()
                            {
                                self.pending_open_offset_settings = true;
                            }
                        });
                    }
                    self.kernel_content(ui);
                });
        });
    }

    fn kernel_content(&mut self, ui: &mut Ui<'_>) {
        let Some(pane) = self
            .data
            .layout
            .kernel
            .west_panes
            .get(self.kernel_tab)
            .cloned()
        else {
            return;
        };
        if pane.north_tabs.is_empty() {
            self.refresh_kernel_tab(&pane.tab, "");
            self.kernel_simple_pane(ui, &pane.tab);
            return;
        }
        let idx = self.kernel_north.get(self.kernel_tab).copied().unwrap_or(0);
        let idx = idx.min(pane.north_tabs.len().saturating_sub(1));
        let mut current = idx;
        let labels: Vec<String> = pane.north_tabs.iter().map(|t| t.label.clone()).collect();
        page_tabs(ui, &mut current, &labels);
        if self.kernel_tab < self.kernel_north.len() {
            self.kernel_north[self.kernel_tab] = current;
        }
        if current != idx {
            self.admin_hint.reset_latch();
        }
        ui.separator();
        let north_tab = pane
            .north_tabs
            .get(current)
            .map(|t| t.tab.clone())
            .unwrap_or_default();
        self.refresh_kernel_tab(&pane.tab, &north_tab);
        self.kernel_north_pane(ui, &pane.tab, &north_tab);
    }

    fn kernel_tables_for(&mut self, ui: &mut Ui<'_>, west: &str, north: &str) {
        let tables = self
            .data
            .layout
            .kernel
            .west_panes
            .iter()
            .find(|p| p.tab == west)
            .and_then(|p| p.north.iter().find(|n| n.tab == north))
            .map(|n| n.tables.clone())
            .unwrap_or_default();
        for t in tables.iter() {
            let key = self
                .data
                .table_key_for(&t.id)
                .map(str::to_owned)
                .unwrap_or_else(|| t.menu.clone());
            let show_filter = t.id != "table-sysInfo" && t.id != "table-memStats";
            self.table_pane(ui, &t.id, &key, show_filter);
        }
    }

    fn kernel_simple_pane(&mut self, ui: &mut Ui<'_>, west: &str) {
        let tables = self
            .data
            .layout
            .kernel
            .west_panes
            .iter()
            .find(|p| p.tab == west)
            .map(|p| p.tables.clone())
            .unwrap_or_default();
        for t in tables.iter() {
            let key = self
                .data
                .table_key_for(&t.id)
                .map(str::to_owned)
                .unwrap_or_else(|| t.menu.clone());
            self.table_pane(ui, &t.id, &key, true);
        }
    }

    fn port_traffic_bar(&mut self, ui: &mut Ui<'_>) {
        let (upload_bytes, download_bytes) = {
            let day = crate::services::traffic::today_key();
            let now = std::time::Instant::now();
            let app = &*self;
            ui.local_mut(
                ("port_today_traffic",),
                || (day.clone(), app.today_traffic_totals(), now),
                |state| {
                    if state.0 != day || state.2.elapsed() >= std::time::Duration::from_secs(1) {
                        state.0 = day.clone();
                        state.1 = app.today_traffic_totals();
                        state.2 = now;
                    }
                    state.1
                },
            )
        };
        let upload = crate::domain::common::format_size(upload_bytes);
        let download = crate::domain::common::format_size(download_bytes);
        let theme = ui.theme();
        ui.separator();
        ui.row().w_fill().gap(8).p(4).items_center().children(|ui| {
            ui.text(t!("traffic_stats")).text_sm();
            ui.vertical_separator();
            ui.text(format!("{}:", t!("today_upload"))).text_sm();
            ui.text(upload).text_sm().text_color(theme.danger);
            ui.text(format!("{}:", t!("today_download"))).text_sm();
            ui.text(download).text_sm().text_color(theme.success);
            ui.spacer();
            if ui
                .button(t!("local_ip"))
                .icon(IconName::Globe)
                .small()
                .clicked()
            {
                self.open_local_ip(ui);
            }
            if ui
                .button(t!("port_scan"))
                .icon(IconName::Search)
                .small()
                .clicked()
            {
                self.open_port_scan(ui);
            }
            ui.vertical_separator();
            if ui
                .button(t!("traffic_details"))
                .icon(IconName::Table)
                .small()
                .clicked()
            {
                self.open_traffic_details(ui);
            }
        });
    }

    fn kernel_north_pane(&mut self, ui: &mut Ui<'_>, west: &str, north: &str) {
        match (west, north) {
            ("entry", "sysinfo") => {
                self.kernel_tables_for(ui, west, north);
            }
            ("entry", "hardware") => {
                if self.k_hardware_loading {
                    ui.column()
                        .w_fill()
                        .h_fill()
                        .items_center()
                        .justify_center()
                        .children(|ui| {
                            ui.text(t!("loading_hardware_information")).muted();
                        });
                } else {
                    ui.text_input(&mut self.k_hardware_text)
                        .multiline(16)
                        .read_only()
                        .mono()
                        .w_fill()
                        .h_fill();
                }
            }
            ("driver", "unloaded") => self.unloaded_drivers_pane(ui),
            ("driver", "driverkit") => self.driverkit_pane(ui),
            ("memory", "layout") => {
                ui.row().w_fill().gap(14).items_center().children(|ui| {
                    ui.text(t!("memory_pool_type"));
                    ui.checkbox(&mut self.k_mem_pool[0], t!("paged_pool"));
                    ui.checkbox(&mut self.k_mem_pool[1], t!("non_paged_pool"));
                    ui.checkbox(&mut self.k_mem_pool[2], t!("large_system_pool").to_string());
                });
                self.kernel_tables_for(ui, west, north);
            }
            ("memory", "addr") => self.kernel_address_translation_pane(ui),
            ("memory", "search") => self.kernel_search_pane(ui),
            ("memory", "memrw") => self.kernel_memrw_pane(ui),
            ("storage", "files") => self.storage_files_pane(ui),
            ("storage", "registry") => self.storage_registry_pane(ui),
            ("storage", "unlock") => self.storage_unlock_pane(ui),
            ("storage", "pending") => self.storage_pending_pane(ui),
            ("network", "hosts") => self.hosts_pane(ui),
            ("network", "port") => {
                if self.network_auto_refresh {
                    let now = std::time::Instant::now();
                    if self.network_refresh_due.is_none_or(|due| now >= due) {
                        self.network_refresh_due = Some(now + std::time::Duration::from_secs(1));
                        self.last_refreshed_kernel = None;
                    }
                } else {
                    self.network_refresh_due = None;
                }
                self.sync_port_highlights(ui);
                let key = self
                    .data
                    .table_key_for("table-ports")
                    .map(str::to_owned)
                    .unwrap_or_else(|| "ports".to_owned());
                self.table_pane(ui, "table-ports", &key, false);
                self.table_filter_bar_for_host(ui, "table-ports");
                self.port_traffic_bar(ui);
            }
            ("network", "route") => {
                self.kernel_tables_for(ui, west, north);
            }
            ("network", "firewall") => {
                self.kernel_tables_for(ui, west, north);
            }
            ("security", "av") => {
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.text(t!("installed_antivirus_software")).font_semibold();
                    if ui.button(t!("refresh")).small().clicked() {
                        self.last_refreshed_kernel = None;
                    }
                    ui.spacer();
                    let count = self
                        .data
                        .tables
                        .get("av")
                        .map(|def| def.rows.len())
                        .unwrap_or(0);
                    ui.text(format!("{} {}", count, t!("antivirus_programs")))
                        .muted();
                });
                self.kernel_tables_for(ui, west, north);
            }
            ("security", "update") => {
                if self.k_update_start.trim().is_empty() {
                    self.k_update_start = "-".into();
                }
                if self.k_update_end.trim().is_empty() {
                    self.k_update_end =
                        crate::windows::security::security::default_update_pause_end_local();
                }
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(t!("pause_start")).w(110);
                        ui.text_input(&mut self.k_update_start)
                            .read_only()
                            .disabled(true)
                            .w(210);
                    });
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(t!("pause_end")).w(110);
                        let current_end = self.k_update_end.clone();
                        let options = [(current_end.clone(), current_end)];
                        ui.select(&mut self.k_update_end, &options).small().w(210);
                    });
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        if ui.button(t!("refresh")).small().clicked() {
                            self.last_refreshed_kernel = None;
                        }
                        if ui.button(t!("enable_update").to_string()).small().clicked() {
                            let request = crate::application::security::UpdatePauseRequest::new(
                                false, "", "",
                            )
                            .with_origin(
                                crate::application::operation::UiOrigin {
                                    page: "update",
                                    entry: "enable",
                                },
                            );
                            if self.execute_user(Ok(request)).completed().is_some() {
                                self.last_refreshed_kernel = None;
                                self.notify_toast(Some(ToastMessage::info(
                                    t!("windows_update_enabled").to_string(),
                                )));
                            }
                        }
                        if ui
                            .button(t!("disable_update").to_string())
                            .small()
                            .clicked()
                        {
                            let start = self.k_update_start.clone();
                            let end = self.k_update_end.clone();
                            let request = crate::application::security::UpdatePauseRequest::new(
                                true, start, end,
                            )
                            .with_origin(
                                crate::application::operation::UiOrigin {
                                    page: "update",
                                    entry: "disable",
                                },
                            );
                            if self.execute_user(Ok(request)).completed().is_some() {
                                self.last_refreshed_kernel = None;
                                self.notify_toast(Some(ToastMessage::info(
                                    t!("windows_update_disabled").to_string(),
                                )));
                            }
                        }
                    });
                    ui.text(t!("windows_update_pause_settings_loaded_tim_8095fe54"))
                        .muted()
                        .text_sm();
                });
                self.kernel_tables_for(ui, west, north);
            }
            ("security", "defender") => {
                use crate::app::PendingDialogAction;
                use crate::windows::security::security::DefenderAction;
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    if ui
                        .button(t!("temporarily_disable").to_string())
                        .small()
                        .disabled(self.k_defender_temp_disabled)
                        .clicked()
                    {
                        self.show_confirm_dialog(
                            ui,
                            t!("defender_control").to_string(),
                            t!("defender_temp_disable_confirm").to_string(),
                            PendingDialogAction::DefenderTempDisable,
                        );
                    }
                    if ui
                        .button(t!("re_enable_remove_block_rules").to_string())
                        .small()
                        .disabled(!self.k_defender_temp_disabled)
                        .clicked()
                    {
                        self.submit_defender_action(DefenderAction::TempEnable);
                    }
                    if ui
                        .button(t!("permanently_disable").to_string())
                        .small()
                        .disabled(self.k_defender_policy_backup)
                        .clicked()
                    {
                        self.show_confirm_dialog(
                            ui,
                            t!("defender_control").to_string(),
                            t!("defender_permanent_disable_confirm").to_string(),
                            PendingDialogAction::DefenderPermanentDisable,
                        );
                    }
                    if ui
                        .button(t!("restore_original_values").to_string())
                        .small()
                        .disabled(!self.k_defender_policy_backup)
                        .clicked()
                    {
                        let (count, time) =
                            crate::windows::security::security::defender_policy_backup_summary()
                                .unwrap_or_else(|| (0, "-".to_owned()));
                        self.show_confirm_dialog(
                            ui,
                            t!("defender_control").to_string(),
                            t!(
                                "defender_restore_confirm",
                                count = count,
                                time = time.as_str()
                            )
                            .to_string(),
                            PendingDialogAction::DefenderRestore,
                        );
                    }
                    if ui.button(t!("refresh")).small().clicked() {
                        self.refresh_defender_processes();
                    }
                });
                self.table_pane(ui, "table-defender", "defender", true);
                let has_selection = self
                    .table_row_selection
                    .get("table-defenderExcl")
                    .is_some_and(|selection| !selection.is_empty())
                    || self
                        .table_selected
                        .get("table-defenderExcl")
                        .copied()
                        .flatten()
                        .is_some();
                ui.column()
                    .w_fill()
                    .h_fill()
                    .bordered()
                    .p(4.0)
                    .gap(4.0)
                    .children(|ui| {
                        ui.row().w_fill().gap(6).items_center().children(|ui| {
                            ui.text(t!("defender_exclusions")).font_semibold();
                            if ui.button(t!("refresh")).small().clicked() {
                                self.refresh_defender_exclusions();
                            }
                            if ui.button(t!("add_folder")).small().clicked() {
                                ui.show_file_dialog(
                                    "def-excl-folder",
                                    FileDialog::open_folder()
                                        .title(t!("select_folder").to_string()),
                                );
                            }
                            if ui
                                .button(t!("exclude_all_drives").to_string())
                                .small()
                                .clicked()
                            {
                                self.add_all_fixed_defender_drive_exclusions();
                            }
                            if ui
                                .button(t!("delete_selected").to_string())
                                .small()
                                .disabled(!has_selection)
                                .clicked()
                            {
                                let mut indices: Vec<usize> = self
                                    .table_row_selection
                                    .get("table-defenderExcl")
                                    .map(|rows| rows.iter().copied().collect())
                                    .unwrap_or_default();
                                if indices.is_empty()
                                    && let Some(index) = self
                                        .table_selected
                                        .get("table-defenderExcl")
                                        .copied()
                                        .flatten()
                                {
                                    indices.push(index);
                                }
                                let paths: Vec<String> = self
                                    .data
                                    .tables
                                    .get("defenderExcl")
                                    .map(|def| {
                                        indices
                                            .into_iter()
                                            .filter_map(|index| {
                                                def.rows
                                                    .get(index)
                                                    .and_then(|row| row.first())
                                                    .map(|path| path.trim().to_owned())
                                            })
                                            .filter(|path| !path.is_empty())
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                self.remove_defender_exclusion_paths(&paths);
                            }
                            ui.spacer();
                            let count = self
                                .data
                                .tables
                                .get("defenderExcl")
                                .map(|def| def.rows.len())
                                .unwrap_or(0);
                            ui.text(format!("{} {}", count, t!("defender_exclusions_2")))
                                .muted();
                        });
                        if let Some(paths) = ui.file_dialog_result("def-excl-folder")
                            && let Some(path) = paths.first()
                        {
                            let path_text = path.to_string_lossy().into_owned();
                            let request =
                                crate::application::security::DefenderExclusionRequest::new(
                                    crate::application::security::DefenderExclusionAction::Add,
                                    path_text,
                                )
                                .with_origin(
                                    crate::application::operation::UiOrigin {
                                        page: "defender",
                                        entry: "add_exclusion_dialog",
                                    },
                                );
                            if self.execute_user(Ok(request)).completed().is_some() {
                                log::info!("Added Defender exclusion");
                                self.refresh_defender_exclusions();
                                self.notify_toast(Some(ToastMessage::info(
                                    t!("defender_exclusion_added").to_string(),
                                )));
                            }
                        }
                        self.table_pane(ui, "table-defenderExcl", "defenderExcl", true);
                    });
            }
            ("security", "hyperv") => {
                let sub = [
                    "Information",
                    "Virtualization Processes",
                    "Hypercall Interface",
                    "Security",
                ];
                let keys = ["hvInfo", "hvProc", "hvHyper", "hvSec"];
                let hosts = [
                    "table-hvInfo",
                    "table-hvProc",
                    "table-hvHyper",
                    "table-hvSec",
                ];
                let mut cur = self.k_hv_tab.min(3);
                let labels: Vec<String> = sub.iter().map(|s| s.to_string()).collect();
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if ui.button(t!("refresh")).small().clicked() {
                        self.last_refreshed_kernel = None;
                    }
                    if !self.k_hv_summary.is_empty() {
                        ui.text(&self.k_hv_summary).text_sm().muted();
                    }
                });
                page_tabs(ui, &mut cur, &labels);
                self.k_hv_tab = cur;
                self.table_pane(ui, hosts[cur], keys[cur], true);
            }
            ("io", "ioctls") => self.ioctls_pane(ui),
            ("debug", "plugins") => self.plugins_pane(ui),
            ("debug", "symbols") => self.symbols_pane(ui),
            ("monitor", "etw") => self.etw_monitor_pane(ui),
            ("monitor", "callback") => self.callback_monitor_pane(ui),
            ("monitor", "intercept") => self.intercept_monitor_pane(ui),
            _ => self.kernel_tables_for(ui, west, north),
        }
    }

    pub(crate) fn add_all_fixed_defender_drive_exclusions(&mut self) {
        let drives = crate::windows::security::security::fixed_drive_roots();
        let mut all_ok = true;
        for drive in drives {
            let request = crate::application::security::DefenderExclusionRequest::new(
                crate::application::security::DefenderExclusionAction::Add,
                drive,
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "defender",
                entry: "add_fixed_drives",
            });
            if self.execute_user(Ok(request)).completed().is_none() {
                all_ok = false;
            }
        }
        self.refresh_defender_exclusions();
        if all_ok {
            log::info!("Adding fixed drive Defender exclusions completed");
            self.notify_toast(Some(ToastMessage::info(
                t!("defender_exclusion_added").to_string(),
            )));
        }
    }

    pub(crate) fn remove_defender_exclusion_paths(&mut self, paths: &[String]) {
        let mut removed = 0usize;
        for path in paths {
            if path.trim().is_empty() {
                continue;
            }
            let request = crate::application::security::DefenderExclusionRequest::new(
                crate::application::security::DefenderExclusionAction::Remove,
                path.trim(),
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "defender",
                entry: "remove_exclusions",
            });
            if self.execute_user(Ok(request)).completed().is_some() {
                removed += 1;
            }
        }
        self.refresh_defender_exclusions();
        if removed > 0 {
            log::info!("Removed Defender exclusion(s): {removed}");
            self.notify_toast(Some(ToastMessage::info(
                t!("defender_exclusion_removed").to_string(),
            )));
        }
    }

    fn ioctls_pane(&mut self, ui: &mut Ui<'_>) {
        let parsed = IoctlCode::parse(&self.k_ioctl_code);
        let device = parsed
            .map(|code| format!("0x{:X}", code.device_type))
            .unwrap_or_default();
        let function = parsed
            .map(|code| format!("0x{:X}", code.function))
            .unwrap_or_default();
        let access = parsed
            .map(|code| code.access.to_string())
            .unwrap_or_default();
        let method = parsed
            .map(|code| code.method.to_string())
            .unwrap_or_default();
        ui.row()
            .w_fill()
            .h_fill()
            .gap(28.0)
            .items_start()
            .children(|ui| {
                ui.column().w(300.0).gap(7.0).children(|ui| {
                    ui.row().w_fill().gap(6.0).items_center().children(|ui| {
                        ui.text(t!("ioctl_hex_label")).w(105.0);
                        ui.text_input(&mut self.k_ioctl_code)
                            .mono()
                            .w(180.0)
                            .placeholder(t!("ioctl_hex_placeholder"));
                    });
                    let fields = [
                        (t!("device").to_string(), device),
                        (t!("ioctl_function_label").to_string(), function),
                        (t!("access_2").to_string(), access),
                        (t!("ioctl_method_label").to_string(), method),
                    ];
                    for (label, mut value) in fields {
                        ui.row().w_fill().gap(6.0).items_center().children(|ui| {
                            ui.text(label).w(105.0);
                            ui.text_input(&mut value)
                                .mono()
                                .read_only()
                                .disabled(true)
                                .w(180.0);
                        });
                    }
                });
                let diagram_ink = ui.theme().foreground;
                let diagram_line = ui.theme().border_strong;
                ui.canvas(Sizing::FILL, 104.0).paint(move |p| {
                    draw_ioctl_diagram(p, parsed, diagram_ink, diagram_line);
                });
            });
    }

    fn unloaded_drivers_pane(&mut self, ui: &mut Ui<'_>) {
        self.table_pane(ui, "table-unloadedDrivers", "unloadedDrivers", false);
        ui.row().w_fill().gap(12).items_center().children(|ui| {
            let mut source = self.k_unloaded_source;
            for (index, item) in crate::windows::kernel::drivers::UnloadedDriverSource::ALL
                .iter()
                .enumerate()
            {
                ui.radio(&mut source, index, item.label().to_string());
            }
            if source != self.k_unloaded_source {
                self.k_unloaded_source = source;
                self.last_refreshed_kernel = None;
            }
            ui.spacer();
            let clear_pending =
                crate::application::kernel::background::clear_unloaded_cache_pending();
            let armed = clear_cache_confirm_armed(self.k_unloaded_source);
            let label = if armed {
                t!("confirm_clear_cache")
            } else {
                t!("clear_cache")
            };
            if ui
                .button(label)
                .small()
                .disabled(clear_pending)
                .clicked()
            {
                if take_clear_cache_confirmation(self.k_unloaded_source) {
                    let source =
                        crate::windows::kernel::drivers::UnloadedDriverSource::from_index(
                            self.k_unloaded_source,
                        );
                    let wake = self.background_wake();
                    if crate::application::kernel::background::submit_clear_unloaded_driver_cache(
                        source, wake,
                    ) {
                        self.notify_toast(Some(ToastMessage::info(
                            t!("clear_cache_started").to_string(),
                        )));
                    }
                } else {
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("clear_cache_confirm_hint").to_string(),
                    )));
                }
            }
        });
        self.table_filter_bar_for_host(ui, "table-unloadedDrivers");
    }

    fn driverkit_pane(&mut self, ui: &mut Ui<'_>) {
        let previous_hover = self.file_drop_hover;
        let mut next_hover = None;
        let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
            ui.text(t!("driver_toolkit_drag_hint")).muted();
            let accent = ui.theme().accent;
            let driver_hovered = previous_hover == Some(DropField::DriverFile);
            let mut card = ui.column().w_fill().gap(10).p(12).bordered().rounded(6.0);
            if driver_hovered {
                card = card.border(1.0, accent).bg(accent.alpha(0.10));
            }
            let (_, card_response) = card.children_with_response(|ui| {
                ui.text(t!("nt_driver_installation")).font_semibold();
                let hint_key = if driver_hovered {
                    "drop_release_to_fill"
                } else {
                    "driver_toolkit_driver_drop_hint"
                };
                let hint = ui.text(t!(hint_key));
                if driver_hovered {
                    hint.text_color(accent);
                } else {
                    hint.muted();
                }
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("driver_file")).w(70);
                    ui.text_input(&mut self.k_driver_file)
                        .placeholder(t!("driver_file_placeholder"))
                        .w_fill();
                    if ui.button(t!("browse_2")).small().clicked() {
                        ui.show_file_dialog(
                            "drv-file",
                            FileDialog::open_file().title(t!("select_driver_file").to_string()),
                        );
                    }
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("service_name")).w(70);
                    ui.text_input(&mut self.k_service)
                        .placeholder(t!("service_name_placeholder"))
                        .w(190);
                    ui.spacer();
                    if ui
                        .button(t!("install").to_string())
                        .small()
                        .primary()
                        .clicked()
                    {
                        if self.ensure_elevated_or_restart(ui) {
                            use crate::application::kernel::{
                                DriverAction, DriverActionOutput, DriverActionRequest,
                            };
                            let write = DriverActionRequest::new(DriverAction::WriteRegistry {
                                file_path: self.k_driver_file.clone(),
                                service: self.k_service.clone(),
                            });
                            if let Some(DriverActionOutput::Text(service)) =
                                self.execute_user(Ok(write)).completed()
                            {
                                let load = DriverActionRequest::new(DriverAction::Load {
                                    service: service.clone(),
                                });
                                if self.execute_user(Ok(load)).completed().is_some() {
                                    self.k_service = service.clone();
                                    log::info!("Installed driver service");
                                    self.notify_toast(Some(ToastMessage::info(format!(
                                        "{} {} {}",
                                        t!("driver_service"),
                                        service,
                                        t!("installed")
                                    ))));
                                }
                            }
                        }
                    }
                    if ui
                        .button(t!("write_registry").to_string())
                        .small()
                        .clicked()
                    {
                        if self.ensure_elevated_or_restart(ui) {
                            use crate::application::kernel::{
                                DriverAction, DriverActionOutput, DriverActionRequest,
                            };
                            let request = DriverActionRequest::new(DriverAction::WriteRegistry {
                                file_path: self.k_driver_file.clone(),
                                service: self.k_service.clone(),
                            });
                            if let Some(DriverActionOutput::Text(service)) =
                                self.execute_user(Ok(request)).completed()
                            {
                                self.k_service = service;
                                self.notify_toast(Some(ToastMessage::info(
                                    t!("driver_registry_entry_written").to_string(),
                                )));
                            }
                        }
                    }
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.spacer();
                    if ui.button(t!("uninstall")).small().clicked() {
                        if self.ensure_elevated_or_restart(ui) {
                            use crate::application::kernel::{DriverAction, DriverActionRequest};
                            let service = if self.k_service.trim().is_empty() {
                                self.settings.standard_driver_service.trim().to_owned()
                            } else {
                                self.k_service.trim().to_owned()
                            };
                            let request = DriverActionRequest::new(DriverAction::Unload {
                                service: service.clone(),
                            });
                            if self.execute_user(Ok(request)).completed().is_some() {
                                log::info!("Unloaded driver service");
                                self.notify_toast(Some(ToastMessage::info(format!(
                                    "{} {} {}",
                                    t!("driver_service"),
                                    service,
                                    t!("uninstalled")
                                ))));
                            }
                        }
                    }
                    if ui
                        .button(t!("clean_registry").to_string())
                        .small()
                        .clicked()
                    {
                        if self.ensure_elevated_or_restart(ui) {
                            use crate::application::kernel::{DriverAction, DriverActionRequest};
                            let service = if self.k_service.trim().is_empty() {
                                self.settings.standard_driver_service.trim().to_owned()
                            } else {
                                self.k_service.trim().to_owned()
                            };
                            let request = DriverActionRequest::new(DriverAction::DeleteRegistry {
                                service,
                            });
                            if self.execute_user(Ok(request)).completed().is_some() {
                                self.notify_toast(Some(ToastMessage::info(
                                    t!("driver_registry_cleaned").to_string(),
                                )));
                            }
                        }
                    }
                });
            });
            self.register_drop_field(ui, &card_response, DropField::DriverFile, &mut next_hover);
            let accent = ui.theme().accent;
            let inf_hovered = previous_hover == Some(DropField::Inf);
            let mut card = ui.column().w_fill().gap(10).p(12).bordered().rounded(6.0);
            if inf_hovered {
                card = card.border(1.0, accent).bg(accent.alpha(0.10));
            }
            let (_, card_response) = card.children_with_response(|ui| {
                ui.text(t!("wdm_driver_installation")).font_semibold();
                let hint_key = if inf_hovered {
                    "drop_release_to_fill"
                } else {
                    "driver_toolkit_inf_drop_hint"
                };
                let hint = ui.text(t!(hint_key));
                if inf_hovered {
                    hint.text_color(accent);
                } else {
                    hint.muted();
                }
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("inf_file")).w(70);
                    ui.text_input(&mut self.k_inf)
                        .placeholder(t!("select_wdm_driver_inf_file_2"))
                        .w_fill();
                    if ui.button(t!("browse_2")).small().clicked() {
                        ui.show_file_dialog(
                            "drv-inf",
                            FileDialog::open_file()
                                .title(t!("select_wdm_driver_inf_file").to_string()),
                        );
                    }
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("hardware_id")).w(70);
                    ui.text_input(&mut self.k_hwid)
                        .placeholder(t!("optional_e_g_root_opensysviewdevice"))
                        .w_fill();
                    if ui
                        .button(t!("install_wdm_driver").to_string())
                        .small()
                        .primary()
                        .clicked()
                    {
                        if self.ensure_elevated_or_restart(ui) {
                            use crate::application::kernel::{
                                DriverAction, DriverActionOutput, DriverActionRequest,
                            };
                            let request = DriverActionRequest::new(DriverAction::InstallWdm {
                                inf_path: self.k_inf.clone(),
                                hardware_id: self.k_hwid.clone(),
                            });
                            if let Some(DriverActionOutput::Flag(reboot)) =
                                self.execute_user(Ok(request)).completed()
                            {
                                let message = if reboot {
                                    format!(
                                        "{} ({})",
                                        t!("wdm_driver_installation_complete"),
                                        t!("restart_required")
                                    )
                                } else {
                                    t!("wdm_driver_installation_complete").to_string()
                                };
                                self.notify_toast(Some(ToastMessage::info(message)));
                            }
                        }
                    }
                });
            });
            self.register_drop_field(ui, &card_response, DropField::Inf, &mut next_hover);
            let accent = ui.theme().accent;
            let standard_hovered = previous_hover == Some(DropField::StandardDriver);
            let mut card = ui.column().w_fill().gap(10).p(12).bordered().rounded(6.0);
            if standard_hovered {
                card = card.border(1.0, accent).bg(accent.alpha(0.10));
            }
            let (_, card_response) = card.children_with_response(|ui| {
                ui.text(t!("standard_driver_config")).font_semibold();
                let hint_key = if standard_hovered {
                    "drop_release_to_fill"
                } else {
                    "driver_toolkit_standard_drop_hint"
                };
                let hint = ui.text(t!(hint_key));
                if standard_hovered {
                    hint.text_color(accent);
                } else {
                    hint.muted();
                }
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("driver_file")).w(70);
                    ui.text_input(&mut self.k_standard_driver_file)
                        .placeholder(t!("driver_file_placeholder"))
                        .w_fill();
                    if ui.button(t!("browse_2")).small().clicked() {
                        ui.show_file_dialog(
                            "drv-standard-driver",
                            FileDialog::open_file()
                                .title(t!("select_driver_file").to_string())
                                .filter("Driver Files", &["sys", "drv"]),
                        );
                    }
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(t!("service_name")).w(70);
                    ui.text_input(&mut self.k_standard_driver_service)
                        .placeholder(t!("service_name_placeholder"))
                        .w(190);
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.spacer();
                    if ui
                        .button(t!("load").to_string())
                        .small()
                        .primary()
                        .clicked()
                        && self.ensure_elevated_or_restart(ui)
                    {
                        use crate::application::kernel::{
                            DriverAction, DriverActionOutput, DriverActionRequest,
                        };
                        let write = DriverActionRequest::new(DriverAction::WriteRegistry {
                            file_path: self.k_standard_driver_file.clone(),
                            service: self.k_standard_driver_service.trim().to_owned(),
                        });
                        if let Some(DriverActionOutput::Text(service)) =
                            self.execute_user(Ok(write)).completed()
                        {
                            let load = DriverActionRequest::new(DriverAction::Load {
                                service: service.clone(),
                            });
                            if self.execute_user(Ok(load)).completed().is_some() {
                                self.k_standard_driver_service = service.clone();
                                log::info!("Loaded driver service with standard path");
                                self.notify_toast(Some(ToastMessage::info(format!(
                                    "{} {} {}",
                                    t!("driver_service"),
                                    service,
                                    t!("driver_loaded")
                                ))));
                            }
                        }
                    }
                    if ui
                        .button(t!("unload").to_string())
                        .small()
                        .clicked()
                        && self.ensure_elevated_or_restart(ui)
                    {
                        use crate::application::kernel::{DriverAction, DriverActionRequest};
                        let service = self.k_standard_driver_service.trim().to_owned();
                        self.leave_kernel_mode_for_driver_unload();
                        let request = DriverActionRequest::new(DriverAction::Unload {
                            service: service.clone(),
                        });
                        if self.execute_user(Ok(request)).completed().is_some() {
                            log::info!("Unloaded driver service with standard path");
                            self.notify_toast(Some(ToastMessage::info(format!(
                                "{} {} {}",
                                t!("driver_service"),
                                service,
                                t!("uninstalled")
                            ))));
                        }
                    }
                });
            });
            self.register_drop_field(
                ui,
                &card_response,
                DropField::StandardDriver,
                &mut next_hover,
            );
        });
        self.file_drop_hover = next_hover;
        self.sync_scroll_position(ui, "scroll:kernel-driverkit", &scroll);
        if let Some(paths) = ui.file_dialog_result("drv-file") {
            if let Some(p) = paths.first() {
                self.k_driver_file = p.to_string_lossy().to_string();
            }
        }
        if let Some(paths) = ui.file_dialog_result("drv-inf") {
            if let Some(p) = paths.first() {
                self.k_inf = p.to_string_lossy().to_string();
            }
        }
        if let Some(paths) = ui.file_dialog_result("drv-standard-driver") {
            if let Some(p) = paths.first() {
                self.k_standard_driver_file = p.to_string_lossy().to_string();
            }
        }
    }

    pub(crate) fn start_memory_search(&mut self) {
        use crate::windows::memory::memory_search::{MemorySearchRequest, MemorySearchTarget};
        let target = if self.k_search_mode == 1 {
            MemorySearchTarget::KernelRange {
                start: self.k_search_start.clone(),
                end: self.k_search_end.clone(),
            }
        } else {
            MemorySearchTarget::Processes {
                all_processes: self.k_search_all,
                pid_list: self.k_search_pid_list.clone(),
            }
        };
        let request = MemorySearchRequest {
            query: self.k_search_query.clone(),
            search_type: self.k_search_type,
            wildcard: self.k_search_wild,
            match_case: self.k_search_case,
            threads: self
                .k_search_threads
                .trim()
                .parse::<usize>()
                .unwrap_or(8)
                .clamp(1, 32),
            max_results: 10000,
            limit_range: None,
            target,
        };
        let op_request = crate::application::memory::RunMemorySearchRequest::new(request)
            .with_origin(crate::application::operation::UiOrigin {
                page: "memory_search",
                entry: "start",
            });
        let _ = self.execute_user(Ok(op_request));
    }

    fn kernel_address_translation_pane(&mut self, ui: &mut Ui<'_>) {
        use crate::services::background::{OneShot, OneShotPoll, poll_slot};
        if let Some(poll) = poll_slot(&mut self.k_addr_job) {
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready(Ok(report)) => {
                    let rows = report.rows();
                    if let Some(def) = self.data.table_mut("addrTrans") {
                        def.rows = rows;
                    }
                    self.k_addr_summary = Some(report.summary_table());
                    self.k_addr_status.clear();
                }
                OneShotPoll::Ready(Err(error)) => {
                    self.k_addr_status = t!(
                        "address_translation_failed",
                        error = error.to_string()
                    )
                    .to_string();
                    self.notify_toast(Some(ToastMessage::warn(format!(
                        "{}: {error}",
                        t!("address_translation")
                    ))));
                }
                OneShotPoll::Failed => {
                    self.k_addr_status =
                        t!("address_translation_task_failed").to_string();
                    self.notify_toast(Some(ToastMessage::warn(format!(
                        "{}: {}",
                        t!("address_translation"),
                        t!("address_translation_task_failed")
                    ))));
                }
            }
        }
        let busy = self.k_addr_job.is_some();
        let mut submit = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("pid"));
            ui.text_input(&mut self.k_addr_pid).mono().w(90);
            ui.text(t!("va_abbr"));
            if ui
                .text_input(&mut self.k_addr_input)
                .mono()
                .w_fill()
                .submitted()
            {
                submit = true;
            }
            if ui
                .button(t!("address_translation").to_string())
                .small()
                .primary()
                .disabled(busy)
                .clicked()
            {
                submit = true;
            }
        });
        if let Some(summary) = self.k_addr_summary.take() {
            ui.column().w_fill().h(258.0).children(|ui| {
                self.detail_table(ui, "table-addrTransSummary", &summary, None, false);
            });
            self.k_addr_summary = Some(summary);
        }
        if !self.k_addr_status.is_empty() {
            ui.text(self.k_addr_status.as_str()).text_sm().muted();
        }
        if submit && !busy {
            let pid = self.k_addr_pid.trim().parse::<u32>();
            let address = crate::domain::common::parse_hex_u64(&self.k_addr_input);
            match (pid, address) {
                (Ok(pid), Some(address)) => {
                    self.k_addr_status =
                        t!("address_translation_in_progress").to_string();
                    self.k_addr_job = Some(OneShot::spawn(move || {
                        crate::windows::kernel::address_translation::TranslationReport::query(
                            pid, address,
                        )
                    }));
                }
                _ => {
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("error_invalid_parameter").to_string(),
                    )));
                }
            }
        }
        self.table_pane(ui, "table-addrTrans", "addrTrans", true);
    }

    fn kernel_search_pane(&mut self, ui: &mut Ui<'_>) {
        let kernel_mode = self.k_search_mode == 1;
        if !kernel_mode {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("pid_list")).text_sm();
                let all_processes = self.k_search_all;
                let pid_list_changed = ui
                    .text_input(&mut self.k_search_pid_list)
                    .placeholder(t!("pid_list_placeholder"))
                    .mono()
                    .w_fill()
                    .disabled(all_processes)
                    .changed();
                if pid_list_changed {
                    self.k_search_all = false;
                }
                ui.checkbox(&mut self.k_search_all, t!("all_processes"));
            });
        }
        if kernel_mode {
            let range_text = match (
                parse_hex_u64(&self.k_search_start),
                parse_hex_u64(&self.k_search_end),
            ) {
                (Some(start), Some(end)) if end >= start => {
                    format!("0x{:X}", end - start + 1)
                }
                _ => "-".to_owned(),
            };
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("start_address_2"));
                ui.text_input(&mut self.k_search_start).mono().w_fill();
                ui.text(t!("end_address_2"));
                ui.text_input(&mut self.k_search_end).mono().w_fill();
                ui.text(t!("range"));
                let mut range_text = range_text;
                ui.text_input(&mut range_text).mono().read_only().w(120);
            });
        }
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.select(
                &mut self.k_search_type,
                &[(0, t!("text_2")), (1, t!("bytes")), (2, t!("unicode_text"))],
            )
            .small()
            .w(120);
            let submitted = ui.text_input(&mut self.k_search_query).w_fill().submitted();
            ui.checkbox(&mut self.k_search_wild, t!("wildcard"));
            ui.checkbox(&mut self.k_search_case, t!("match_case"));
            ui.text(t!("threads_3"));
            ui.text_input(&mut self.k_search_threads).w(44);
            let clicked = ui
                .button(t!("start_search").to_string())
                .small()
                .primary()
                .clicked();
            if clicked || submitted {
                self.start_memory_search();
            }
        });
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("current_status"));
            ui.text(&self.k_search_status);
            ui.spacer();
            ui.radio(&mut self.k_search_mode, 0, t!("process_search").to_string());
            ui.radio(&mut self.k_search_mode, 1, t!("kernel_search").to_string());
        });
        self.table_pane(ui, "table-memSearch", "memSearch", true);
    }

    fn kernel_memrw_pane(&mut self, ui: &mut Ui<'_>) {
        if self.k_mem.dialog_key.is_empty() {
            self.k_mem.dialog_key = "kernel-memrw".to_owned();
            self.k_mem.pid = std::process::id().to_string();
            let base = crate::windows::process::process_ops::current_image_base();
            self.k_mem.addr = format!("0x{base:X}");
            self.k_mem.size = "0x200".to_owned();
            self.k_mem.auto_read = true;
        }
        let mut state = std::mem::take(&mut self.k_mem);
        self.memrw_window(ui, &mut state);
        self.k_mem = state;
    }

    pub(crate) fn refresh_hosts_tabs(&mut self) {
        let current_label = self.k_hosts_tabs.get(self.k_hosts_tab).cloned();
        let mut tabs = vec!["hosts".to_owned()];
        tabs.extend(crate::windows::kernel::system::hosts_backup_file_names());
        self.k_hosts_tabs = tabs;
        self.k_hosts_tab = current_label
            .and_then(|label| self.k_hosts_tabs.iter().position(|item| *item == label))
            .unwrap_or(0);
    }

    fn hosts_pane(&mut self, ui: &mut Ui<'_>) {
        let hosts = hosts_path();
        let etc_dir = hosts
            .parent()
            .map(|path| path.to_path_buf())
            .unwrap_or_default();
        let read_label = self
            .k_hosts_tabs
            .get(self.k_hosts_tab.min(self.k_hosts_tabs.len().saturating_sub(1)))
            .cloned()
            .unwrap_or_else(|| "hosts".to_owned());
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_hosts_read_job) {
            use crate::services::background::OneShotPoll;
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready((label, result)) => {
                    if self.k_hosts_loading_label.as_deref() == Some(label.as_str()) {
                        self.k_hosts_loading_label = None;
                    }
                    if label == read_label {
                        match result {
                            Ok(content) => {
                                self.k_hosts_text = content;
                                self.k_hosts_loaded = Some(label);
                            }
                            Err(error) => {
                                log::error!("Failed to read hosts file: {error}");
                                self.k_hosts_text.clear();
                                self.k_hosts_loaded = Some(label);
                                self.handle_app_error(
                                    error,
                                    crate::application::operation::Invocation::Passive(
                                        crate::application::operation::PassiveOrigin::AutoRefresh {
                                            scope: "hosts_load".to_owned(),
                                        },
                                    ),
                                );
                            }
                        }
                    }
                }
                OneShotPoll::Failed => {
                    self.k_hosts_loading_label = None;
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: background task failed",
                        t!("read")
                    ))));
                }
            }
        }
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_hosts_write_job) {
            use crate::services::background::OneShotPoll;
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready(Ok(outcome)) => match outcome {
                    HostsFileOutcome::Saved(path) => {
                        log::info!("Saved hosts file");
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: {}",
                            t!("hosts_file_saved"),
                            path.display()
                        ))));
                    }
                    HostsFileOutcome::BackedUp { name, path } => {
                        if !self.k_hosts_tabs.contains(&name) {
                            self.k_hosts_tabs.push(name);
                        }
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: {}",
                            t!("hosts_file_backed_up"),
                            path.display()
                        ))));
                    }
                    HostsFileOutcome::Deleted { name, path } => {
                        if let Some(index) = self.k_hosts_tabs.iter().position(|tab| *tab == name) {
                            self.k_hosts_tabs.remove(index);
                            if index == self.k_hosts_tab {
                                self.k_hosts_tab = 0;
                                self.k_hosts_loaded = None;
                                self.admin_hint.reset_latch();
                            } else if index < self.k_hosts_tab {
                                self.k_hosts_tab -= 1;
                            }
                        }
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: {}",
                            t!("hosts_file_deleted"),
                            path.display()
                        ))));
                    }
                },
                OneShotPoll::Ready(Err(error)) => {
                    log::error!("Failed to save hosts file: {error}");
                    self.handle_app_error(
                        error,
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
                OneShotPoll::Failed => {
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: background task failed",
                        t!("save_failed")
                    ))));
                }
            }
        }
        let tabs = self.k_hosts_tabs.clone();
        let current = self.k_hosts_tab.min(tabs.len().saturating_sub(1));
        let current_label = tabs
            .get(current)
            .cloned()
            .unwrap_or_else(|| "hosts".to_owned());
        let current_file = etc_dir.join(&current_label);
        if self.k_hosts_loaded.as_deref() != Some(current_label.as_str())
            && self.k_hosts_loading_label.as_deref() != Some(current_label.as_str())
        {
            let request = crate::application::hosts::HostsReadRequest::new(
                current_label.clone(),
                current_file.display().to_string(),
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "hosts",
                entry: "load",
            });
            let _ = self.execute_passive(
                Ok(request),
                crate::application::operation::PassiveOrigin::AutoRefresh {
                    scope: "hosts_load".to_owned(),
                },
            );
        }
        let surface = ui.theme().surface;
        let border = ui.theme().border;
        let foreground = ui.theme().foreground;
        let (selected_bg, selected_fg) = crate::ui::theme::table_selection_colors(ui.theme());
        let hover_bg = crate::ui::theme::table_hover_overlay(ui.theme());
        let mut switch_to: Option<usize> = None;
        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            ui.row().w_fill().h_fill().gap(6).children(|ui| {
                ui.container(
                    Style::column()
                        .w(220.0)
                        .h_fill()
                        .bg(surface)
                        .border(1.0, border)
                        .p(2.0),
                )
                .children(|ui| {
                    ui.scroll().w_fill().h_fill().children(|ui| {
                        for (index, label) in tabs.iter().enumerate() {
                            let mut row_style = Style::row()
                                .w_fill()
                                .h(24.0)
                                .px(8.0)
                                .items_center()
                                .rounded(2.0);
                            if index == current {
                                row_style = row_style.bg(selected_bg);
                            }
                            let response = ui
                                .container(row_style)
                                .hover(|style| style.bg(hover_bg))
                                .children_with_response(|ui| {
                                    let color = if index == current {
                                        selected_fg
                                    } else {
                                        foreground
                                    };
                                    ui.text(label).truncate().text_color(color);
                                })
                                .1;
                            if response.clicked() {
                                switch_to = Some(index);
                            }
                        }
                    });
                });
                ui.text_input(&mut self.k_hosts_text)
                    .multiline(40)
                    .mono()
                    .w_fill()
                    .h_fill();
            });
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                if ui
                    .button(t!("open_hosts_folder").to_string())
                    .small()
                    .clicked()
                {
                    if self.execute_shell(
                        crate::application::shell::ShellOpenTarget::Folder(
                            etc_dir.display().to_string(),
                        ),
                        "hosts",
                        "open_folder",
                    ) {
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: {}",
                            t!("opened"),
                            etc_dir.display()
                        ))));
                    }
                }
                if ui
                    .button(t!("open_in_notepad").to_string())
                    .small()
                    .clicked()
                {
                    if self.execute_shell(
                        crate::application::shell::ShellOpenTarget::EditTextFile(
                            current_file.display().to_string(),
                        ),
                        "hosts",
                        "open_notepad",
                    ) {
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: {}",
                            t!("opened_in_notepad"),
                            current_file.display()
                        ))));
                    }
                }
                ui.spacer();
                if ui.button(t!("save_s")).small().clicked() {
                    let request = crate::application::hosts::HostsWriteRequest::new(
                        current_file.display().to_string(),
                        self.k_hosts_text.clone(),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "hosts",
                        entry: "save",
                    });
                    let _ = self.execute_user(Ok(request));
                }
                if ui.button(t!("clear_2")).small().clicked() {
                    self.k_hosts_text.clear();
                }
                if ui.button(t!("backup")).small().clicked() {
                    let name = format!("hosts.{}.bak", timestamp());
                    let backup_path = etc_dir.join(&name);
                    let request = crate::application::hosts::HostsWriteRequest::backup(
                        backup_path.display().to_string(),
                        self.k_hosts_text.clone(),
                        name,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "hosts",
                        entry: "backup",
                    });
                    let _ = self.execute_user(Ok(request));
                }
                if current_label != "hosts"
                    && ui.button(t!("delete")).small().clicked()
                {
                    let request = crate::application::hosts::HostsDeleteRequest::new(
                        current_file.display().to_string(),
                        current_label.clone(),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "hosts",
                        entry: "delete",
                    });
                    let _ = self.execute_user(Ok(request));
                }
                if ui.button(t!("refresh_r")).small().clicked() {
                    self.refresh_hosts_tabs();
                    self.k_hosts_loaded = None;
                    self.admin_hint.reset_latch();
                    self.notify_toast(Some(ToastMessage::info(t!("hosts_refreshed").to_string())));
                }
            });
        });
        if let Some(index) = switch_to
            && index != self.k_hosts_tab
        {
            self.k_hosts_tab = index;
            self.admin_hint.reset_latch();
        }
    }

    fn symbols_pane(&mut self, ui: &mut Ui<'_>) {
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let generated =
            build_symbol_repository_path(self.k_sym_cn_mirror, self.k_sym_official, &cache_dir);
        if self.k_sym_path != generated {
            self.k_sym_path = generated;
        }
        let repo_lines: Vec<String> = self
            .k_sym_path
            .split(';')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect();
        let repo_rows: Vec<Vec<String>> =
            repo_lines.iter().map(|line| vec![line.clone()]).collect();
        let version = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            self.k_sym_path.hash(&mut hasher);
            hasher.finish()
        };
        let table_def = crate::data::TableDef {
            menu: Some("k_symbol_repo".into()),
            cols: vec![crate::data::Col {
                t: t!("path").to_string(),
                w: 600.0,
            }],
            rows: repo_rows,
            row_keys: repo_lines,
            version,
            mono_cols: vec![0],
            ..Default::default()
        };
        let mut env_display = self.k_sym_path.clone();
        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            ui.column()
                .w_fill()
                .h_fill()
                .bordered()
                .p(6)
                .gap(4)
                .children(|ui| {
                    ui.text(t!("symbol_store")).font_semibold();
                    self.table_pane_def(ui, "table-symbolRepos", &table_def, false);
                });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("nt_symbol_path_environment_variable"));
                ui.spacer();
                let cn_mirror_available = !crate::services::defaults::load()
                    .symbols
                    .cn_mirror_server
                    .trim()
                    .is_empty();
                let mut cn_mirror = self.k_sym_cn_mirror && cn_mirror_available;
                let mut official = self.k_sym_official;
                let cn_changed = ui
                    .checkbox(&mut cn_mirror, t!("cn_mirror").to_string())
                    .disabled(!cn_mirror_available)
                    .changed();
                let official_changed = ui
                    .checkbox(&mut official, t!("microsoft_official").to_string())
                    .changed();
                if cn_changed || official_changed {
                    self.k_sym_cn_mirror = cn_mirror;
                    self.k_sym_official = official;
                    let cache_dir = self.settings.symbol_cache_dir.clone();
                    self.k_sym_path = build_symbol_repository_path(cn_mirror, official, &cache_dir);
                    self.k_sym_repo = if official && !cn_mirror { 1 } else { 0 };
                    self.save_config();
                }
                if ui
                    .button(t!("modify_variable").to_string())
                    .small()
                    .primary()
                    .clicked()
                {
                    let value = self.k_sym_path.trim().to_owned();
                    let request = crate::application::shell::SetEnvironmentVariableRequest::new(
                        "_NT_SYMBOL_PATH",
                        (!value.is_empty()).then_some(value.clone()),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "symbols",
                        entry: "save_path",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        self.save_config();
                        log::info!("Updated _NT_SYMBOL_PATH");
                        self.notify_toast(Some(ToastMessage::info(t!("nt_symbol_path_updated").to_string())));
                    }
                }
                if ui
                    .button(t!("clear_variable").to_string())
                    .small()
                    .clicked()
                {
                    self.show_confirm_dialog(
                        ui,
                        t!("clear_variable").to_string(),
                        t!("confirm_clear_symbol_path").to_string(),
                        crate::app::PendingDialogAction::ClearSymbolPath,
                    );
                }
            });
            ui.text_input(&mut env_display)
                .read_only()
                .multiline(1)
                .mono()
                .small()
                .w_fill()
                .h(110.0);
        });
    }

    pub(crate) fn spawn_plugin_scan_job(&mut self, dir: String, key: String, source: String) {
        let dir = std::path::PathBuf::from(dir);
        let wake = self.background_wake();
        self.k_plugins_job = Some(crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let mut rows = Vec::new();
                if let Ok(read) = fs::read_dir(&dir) {
                    for entry in read.flatten() {
                        let Ok(metadata) = entry.metadata() else {
                            continue;
                        };
                        if !metadata.is_file() {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let path = entry.path().to_string_lossy().into_owned();
                        let info =
                            crate::windows::process::process_details::file_version_info(&path);
                        let version = if info.version.is_empty() || info.version == "0.0.0.0" {
                            "-".into()
                        } else {
                            info.version.clone()
                        };
                        let company = if info.company.is_empty() {
                            "-".into()
                        } else {
                            info.company.clone()
                        };
                        rows.push(vec![name, version, company, source.clone(), path]);
                    }
                }
                rows.sort_by_key(|row| {
                    row.first()
                        .map(|value| value.to_lowercase())
                        .unwrap_or_default()
                });
                (key, rows)
            },
            wake,
        ));
    }

    fn spawn_debugger_detection(&mut self, notify_missing: bool) {
        let request = crate::application::kernel::KernelDebuggerDetectRequest {
            kind: self.k_debugger,
            notify_missing,
            origin: None,
        };
        let _ = self.execute_passive(
            Ok(request),
            crate::application::operation::PassiveOrigin::AutoRefresh {
                scope: "debugger_detect".to_owned(),
            },
        );
    }

    pub(crate) fn spawn_debugger_detection_job(&mut self, kind: usize, notify_missing: bool) {
        let wake = self.background_wake();
        self.k_debugger_detect_job =
            Some(crate::services::background::OneShot::spawn_wake_optional(
                move || {
                    let found = detect_debugger_path(kind);
                    (kind, found, notify_missing)
                },
                wake,
            ));
    }

    fn poll_debugger_detection(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(poll) = crate::services::background::poll_slot(&mut self.k_debugger_detect_job)
        else {
            return;
        };
        match poll {
            OneShotPoll::Pending => {}
            OneShotPoll::Ready((kind, found, notify_missing)) => {
                if kind != self.k_debugger {
                    return;
                }
                if let Some(path) = found {
                    self.k_debugger_path = path;
                    self.k_plugins_scan_key.clear();
                    self.save_config();
                } else if notify_missing {
                    log::warn!("Debugger not found");
                    self.notify_toast(Some(ToastMessage::warn(t!("debugger_not_found").to_string())));
                }
            }
            OneShotPoll::Failed => {
                log::warn!("Debugger detection task failed");
            }
        }
    }

    fn plugins_pane(&mut self, ui: &mut Ui<'_>) {
        self.poll_debugger_detection();
        if !self.k_debugger_detected {
            self.k_debugger_detected = true;
            if self.k_debugger_path.trim().is_empty() && self.k_debugger_detect_job.is_none() {
                self.spawn_debugger_detection(false);
            }
        }
        let dir = debugger_plugin_directory(self.k_debugger, self.k_debugger_path.trim());
        let scan_key = format!("{}|{}", self.k_debugger, dir.display());
        if let Some(poll) = crate::services::background::poll_slot(&mut self.k_plugins_job) {
            use crate::services::background::OneShotPoll;
            match poll {
                OneShotPoll::Pending => {}
                OneShotPoll::Ready((key, rows)) => {
                    if self.k_plugins_requested_key.as_deref() == Some(key.as_str()) {
                        self.k_plugins_requested_key = None;
                    }
                    if key == scan_key {
                        self.k_plugins_scan_key = key;
                        apply_plugin_rows(&mut self.data, rows);
                    }
                }
                OneShotPoll::Failed => {
                    self.k_plugins_requested_key = None;
                    self.notify_toast(Some(ToastMessage::error("plugin scan failed".to_owned())));
                }
            }
        }
        if self.k_plugins_scan_key != scan_key
            && self.k_plugins_requested_key.as_deref() != Some(scan_key.as_str())
        {
            self.k_plugins_requested_key = Some(scan_key.clone());
            let request = crate::application::kernel::KernelPluginScanRequest {
                dir: dir.to_string_lossy().into_owned(),
                key: scan_key.clone(),
                source: t!("plugin_source_local").to_string(),
                origin: None,
            };
            let _ = self.execute_passive(
                Ok(request),
                crate::application::operation::PassiveOrigin::AutoRefresh {
                    scope: "kernel_plugins".to_owned(),
                },
            );
        }
        let mut debugger_changed = false;
        ui.row().w_fill().gap(16).items_center().children(|ui| {
            ui.text(t!("debugger")).font_semibold();
            debugger_changed |= ui.radio(&mut self.k_debugger, 0, "Windbg").changed();
            debugger_changed |= ui.radio(&mut self.k_debugger, 1, "IDA").changed();
            debugger_changed |= ui.radio(&mut self.k_debugger, 2, "x64dbg").changed();
        });
        if debugger_changed {
            self.k_debugger_detected = true;
            self.k_plugins_scan_key.clear();
            self.spawn_debugger_detection(false);
            self.save_config();
        }
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("program_path")).w(70);
            ui.text_input(&mut self.k_debugger_path).w_fill();
            if ui.button(t!("browse_2")).small().clicked() {
                ui.show_file_dialog(
                    "debugger-path",
                    FileDialog::open_file().title(t!("select_debugger_program").to_string()),
                );
            }
            if ui.button(t!("auto_detect")).small().clicked() {
                self.k_debugger_detected = true;
                self.spawn_debugger_detection(true);
            }
        });
        if let Some(paths) = ui.file_dialog_result("debugger-path") {
            if let Some(p) = paths.first() {
                self.k_debugger_path = p.to_string_lossy().to_string();
                self.k_debugger_detected = true;
                self.k_plugins_scan_key.clear();
                self.save_config();
            }
        }
        ui.row().w_fill().items_center().children(|ui| {
            ui.text(format!("{}: {}", t!("plugin_directory"), dir.display()))
                .text_sm()
                .muted();
            ui.spacer();
            if ui.button(t!("open_plugin_location")).small().clicked() {
                let _ = fs::create_dir_all(&dir);
                let _ = self.execute_shell(
                    crate::application::shell::ShellOpenTarget::Folder(dir.display().to_string()),
                    "plugins",
                    "open_location",
                );
            }
        });
        self.table_pane(ui, "table-kplugins", "kplugins", true);
    }
}

const IOCTL_DIAGRAM_FIELDS: [(&str, &str, f32); 6] = [
    ("ioctl_diagram_common", "Common", 3.0),
    ("ioctl_diagram_device_type", "Device Type", 16.0),
    ("ioctl_diagram_required_access", "Required Access", 2.0),
    ("ioctl_diagram_custom", "Custom", 1.0),
    ("ioctl_diagram_function_code", "Function Code", 10.0),
    ("ioctl_diagram_transfer_type", "Transfer Type", 2.0),
];

fn draw_ioctl_diagram(
    p: &mut Painter<'_>,
    _parsed: Option<IoctlCode>,
    ink: Color,
    line_color: Color,
) {
    let (width, _) = p.size();
    if width <= 0.0 {
        return;
    }
    let bit_font = Font::ui(9.5);
    let label_font = Font::ui(11.0);
    let vertical_font = Font::ui(8.5);
    let boxes_y = 16.0;
    let boxes_h = 68.0;
    let bit_w = width / 32.0;
    for (index, bit) in (0..32).rev().enumerate() {
        let text = bit.to_string();
        let text_w = p.measure(bit_font, &text);
        let x = index as f32 * bit_w + (bit_w - text_w) / 2.0;
        p.text(bit_font, (x, 0.0), text, ink);
    }
    let total_weight: f32 = IOCTL_DIAGRAM_FIELDS.iter().map(|(_, _, w)| *w).sum();
    let mut left = 0.0f32;
    let mut edges = Vec::with_capacity(IOCTL_DIAGRAM_FIELDS.len() + 1);
    edges.push(0.0);
    for (key, _fallback, weight) in IOCTL_DIAGRAM_FIELDS {
        let label = t!(key).to_string();
        let field_w = width * weight / total_weight;
        let rect = Rect::new(left, boxes_y, field_w, boxes_h);
        if weight >= 10.0 {
            let font = label_font;
            let text_w = p.measure(font, &label);
            let x = rect.x + (rect.w - text_w) / 2.0;
            p.text(font, (x, rect.y + (rect.h - font.size) / 2.0), label, ink);
        } else if weight >= 2.5 {
            draw_ioctl_vertical_label(p, rect, &label, vertical_font, ink);
        } else {
            draw_ioctl_vertical_label(p, rect, &label, vertical_font, ink);
        }
        left += field_w;
        edges.push(left);
    }
    for edge in &edges {
        p.line(
            (*edge, boxes_y),
            (*edge, boxes_y + boxes_h),
            1.0,
            line_color,
        );
    }
    p.line((0.0, boxes_y), (width, boxes_y), 1.0, line_color);
    p.line(
        (0.0, boxes_y + boxes_h),
        (width, boxes_y + boxes_h),
        1.0,
        line_color,
    );
    let footer = t!("ioctl_diagram_footer").to_string();
    p.text(Font::ui(10.0), (0.0, boxes_y + boxes_h + 3.0), footer, ink);
}

fn draw_ioctl_vertical_label(
    p: &mut Painter<'_>,
    rect: Rect,
    text: &str,
    font: Font,
    color: Color,
) {
    let columns: Vec<&str> = text.split_whitespace().collect();
    if columns.is_empty() {
        return;
    }
    let gap = 1.0f32;
    let line_h = 8.0f32;
    let mut column_widths = Vec::with_capacity(columns.len());
    for column in &columns {
        let mut column_w = 0.0f32;
        for ch in column.chars() {
            let mut buf = [0u8; 4];
            let text = ch.encode_utf8(&mut buf);
            column_w = column_w.max(p.measure(font, text));
        }
        column_widths.push(column_w.max(1.0));
    }
    let total_w: f32 =
        column_widths.iter().sum::<f32>() + gap * (columns.len().saturating_sub(1) as f32);
    let mut x = rect.x + (rect.w - total_w) / 2.0;
    for (column, column_w) in columns.iter().zip(column_widths.iter()) {
        let chars: Vec<char> = column.chars().collect();
        let total_h = chars.len() as f32 * line_h;
        let mut y = rect.y + (rect.h - total_h) / 2.0;
        for ch in chars {
            let mut buf = [0u8; 4];
            let text = ch.encode_utf8(&mut buf);
            let char_w = p.measure(font, text);
            p.text(font, (x + (*column_w - char_w) / 2.0, y), text, color);
            y += line_h;
        }
        x += *column_w + gap;
    }
}

fn expanded_symbol_cache_dir(cache_dir: &str) -> String {
    let expanded = crate::windows::expand_windows_env(cache_dir.trim());
    if !expanded.trim().is_empty() {
        return expanded.trim().to_owned();
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
    format!(r"{}\symbols", drive.trim_end_matches('\\'))
}

pub(crate) fn build_symbol_repository_path(
    cn_mirror: bool,
    official: bool,
    cache_dir: &str,
) -> String {
    let cache = expanded_symbol_cache_dir(cache_dir);
    let mut entries = Vec::new();
    let symbols = &crate::services::defaults::load().symbols;
    let is_http_server = |url: &str| {
        let lower = url.trim().to_ascii_lowercase();
        lower.starts_with("http://") || lower.starts_with("https://")
    };
    if official && is_http_server(&symbols.microsoft_server) {
        entries.push(format!("srv*{cache}*{}", symbols.microsoft_server));
    }
    if cn_mirror && is_http_server(&symbols.cn_mirror_server) {
        entries.push(format!("srv*{cache}*{}", symbols.cn_mirror_server));
    }
    if entries.is_empty() {
        String::new()
    } else {
        format!("{};", entries.join(";"))
    }
}

pub(crate) fn debugger_plugin_directory(kind: usize, debugger_path: &str) -> std::path::PathBuf {
    let trimmed = debugger_path.trim();
    if trimmed.is_empty() {
        return std::path::PathBuf::new();
    }
    let exe = std::path::PathBuf::from(trimmed);
    let Some(base) = exe.parent() else {
        return std::path::PathBuf::new();
    };
    match kind {
        1 => base.join("plugins"),
        0 => {
            let winext = base.join("winext");
            if winext.is_dir() {
                winext
            } else {
                base.join("plugins")
            }
        }
        _ => {
            let direct = base.join("plugins");
            if direct.is_dir() {
                return direct;
            }
            if let Some(parent) = base.parent() {
                let parent_plugins = parent.join("plugins");
                if parent_plugins.is_dir() {
                    return parent_plugins;
                }
            }
            direct
        }
    }
}

fn detect_debugger_path(kind: usize) -> Option<String> {
    let candidates: Vec<std::path::PathBuf> = match kind {
        0 => vec![
            std::path::PathBuf::from(
                r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\windbg.exe",
            ),
            std::path::PathBuf::from(r"C:\Program Files\Windows Kits\10\Debuggers\x64\windbg.exe"),
        ],
        1 => {
            let mut found = Vec::new();
            for base in [r"C:\Program Files", r"C:\Program Files (x86)"] {
                if let Ok(read) = std::fs::read_dir(base) {
                    for entry in read.flatten() {
                        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if name.starts_with("ida") {
                            for exe in ["ida64.exe", "ida.exe"] {
                                let path = entry.path().join(exe);
                                if path.is_file() {
                                    found.push(path);
                                }
                            }
                        }
                    }
                }
            }
            found
        }
        _ => vec![
            std::path::PathBuf::from(r"C:\Program Files\x64dbg\release\x64\x64dbg.exe"),
            std::path::PathBuf::from(r"C:\Tools\x64dbg\release\x64\x64dbg.exe"),
        ],
    };
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .map(|path| path.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    const EN: &str = include_str!("../../../locales/en-US/app.ftl");
    const ZH: &str = include_str!("../../../locales/zh-CN/app.ftl");

    fn catalog_line<'a>(catalog: &'a str, key: &str) -> Option<&'a str> {
        catalog.lines().find_map(|line| {
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix(" = "))
        })
    }

    #[test]
    fn driver_toolkit_copy_advertises_dragging_in_both_locales() {
        let zh = catalog_line(ZH, "driver_toolkit_drag_hint").expect("zh driver toolkit drag hint");
        let en = catalog_line(EN, "driver_toolkit_drag_hint").expect("en driver toolkit drag hint");
        assert!(
            zh.contains("拖"),
            "zh hint should say objects can be dragged: {zh}"
        );
        assert!(
            en.to_ascii_lowercase().contains("drag"),
            "en hint should say objects can be dragged: {en}"
        );
        for key in [
            "driver_toolkit_driver_drop_hint",
            "driver_toolkit_inf_drop_hint",
            "driver_toolkit_standard_drop_hint",
            "drop_release_to_fill",
        ] {
            assert!(catalog_line(ZH, key).is_some(), "missing zh key {key}");
            assert!(catalog_line(EN, key).is_some(), "missing en key {key}");
        }
    }
}
