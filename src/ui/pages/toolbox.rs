use crate::app::App;
use crate::domain::common::format_size;
use crate::domain::toolrepo::{ToolEntry, ToolRepo};
use crate::messages::tr;
use crate::services::background::OneShotPoll;
use crate::services::config::AppConfig;
use crate::ui::controls::table::{sort_compare, sort_dir};
use crate::ui::nav_sidebar;
use crate::ui::theme::{self, FooterStyle};
use crate::ui::toast::ToastMessage;
use crate::windows::storage::cleaner::{CleanOutcome, CleanTaskKind, JunkCluster};
use crate::windows::storage::tool_repo::{ToolTaskKind, ToolTaskResult};
use crate::windows::system::desktop::{repo_root, tool_exec_target, tool_workdir};
use cpui::t;
use cpui::{FileDialog, IconName, Sizing, Style, Ui};
use std::sync::Arc;

const GRID_KEYS: [&str; 6] = [
    "revWinGrid",
    "revLinuxGrid",
    "revAndroidGrid",
    "revDevkitsGrid",
    "revSysToolsGrid",
    "revOthersGrid",
];

fn footer_action_button(ui: &mut Ui<'_>, label: String, enabled: bool, spec: &FooterStyle) -> bool {
    let style = Style::row()
        .h(spec.button_height)
        .px(spec.button_pad_x)
        .items_center()
        .justify_center()
        .rounded(spec.button_radius)
        .bg(if enabled {
            spec.button_bg
        } else {
            spec.button_disabled_bg
        })
        .border(
            1.0,
            if enabled {
                spec.button_border
            } else {
                spec.button_disabled_border
            },
        );
    let fg = if enabled {
        spec.button_text
    } else {
        spec.button_disabled_text
    };
    let response = ui
        .container(style)
        .hover(move |s| {
            if enabled {
                s.bg(spec.button_hover_bg)
                    .border(1.0, spec.button_hover_border)
            } else {
                s
            }
        })
        .children_with_response(|ui| {
            ui.text(label).text_size(12.0).text_color(fg);
        });
    enabled && response.1.clicked()
}

fn clean_row_from_cluster(cluster: &JunkCluster) -> Vec<String> {
    let dir = if cluster.is_recycle_bin() {
        t!("recycle_bin").to_string()
    } else {
        cluster.dir.clone()
    };
    let status = if cluster.has_permission_denied() {
        t!("permission_denied").to_string()
    } else if cluster.has_failures() {
        t!("delete_failed").to_string()
    } else {
        String::new()
    };
    vec![
        dir,
        cluster.file_count.to_string(),
        format_size(cluster.size),
        format!("{} B", cluster.size),
        status,
    ]
}

fn clean_row_detail(row: &[String]) -> String {
    let cell = |index: usize| row.get(index).map(String::as_str).unwrap_or("");
    let mut detail = format!(
        "{}{}\n{}{}\n{}{}\n{}{}",
        t!("folder_path"),
        cell(0),
        t!("files"),
        cell(1),
        t!("details_4"),
        cell(2),
        t!("total_size_2"),
        cell(3)
    );
    let status = cell(4);
    if !status.is_empty() {
        detail.push_str(&format!("\n{}: {status}", t!("status")));
    }
    detail
}

impl App {
    pub fn toolbox_page(&mut self, ui: &mut Ui<'_>) {
        let tabs = self.data.layout.reverse.west_tabs.clone();
        let labels: Vec<String> = tabs.iter().map(|t| t.label.clone()).collect();
        let surface = crate::ui::theme::page_surface(ui.theme());
        let grid_spec = theme::spec().grid;
        ui.column().w_fill().h_fill().gap(0).children(|ui| {
            ui.row().w_fill().h_fill().gap(0).children(|ui| {
                let mut current = self.rev_tab.min(labels.len().saturating_sub(1));
                nav_sidebar(ui, &mut current, &labels);
                self.rev_tab = current;
                ui.column()
                    .w_fill()
                    .h_fill()
                    .gap(0)
                    .bg(surface)
                    .children(|ui| {
                        crate::ui::theme::paint_page_background(ui, &mut self.icons);
                        ui.column()
                            .w_fill()
                            .h_fill()
                            .gap(8)
                            .px(grid_spec.area_pad_x)
                            .py(grid_spec.area_pad_y)
                            .children(|ui| match self.rev_tab {
                                0 => self.toolsearch_pane(ui),
                                1..=6 => self.reverse_grid_pane(ui, GRID_KEYS[self.rev_tab - 1]),
                                _ => self.cleaner_pane(ui),
                            });
                        if self.rev_tab != 7 {
                            self.toolbox_bottom_bar(ui);
                        }
                    });
            });
        });
    }

    fn toolbox_bottom_bar(&mut self, ui: &mut Ui<'_>) {
        let progress = if self.tool_task.is_some() {
            self.rev_progress.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let can_stop = self.tool_task.is_some();
        let surface = ui.theme().surface;
        let spec = theme::spec().footer;
        let mut flush_clicked = false;
        let mut settings_clicked = false;
        let mut stop_clicked = false;
        ui.column().w_fill().gap(0).children(|ui| {
            ui.separator();
            ui.row()
                .w_fill()
                .h(spec.height)
                .px(spec.pad_x)
                .gap(spec.gap)
                .items_center()
                .bg(surface)
                .children(|ui| {
                    crate::ui::controls::progress::progress_bar(ui, progress, Sizing::FILL, 8.0);
                    crate::ui::controls::progress::progress_percent(ui, progress);
                    if spec.boxed_buttons {
                        stop_clicked = footer_action_button(
                            ui,
                            t!("stop_download").to_string(),
                            can_stop,
                            &spec,
                        );
                        flush_clicked =
                            footer_action_button(ui, t!("flush_dns").to_string(), true, &spec);
                        settings_clicked = footer_action_button(
                            ui,
                            t!("toolbox_settings").to_string(),
                            true,
                            &spec,
                        );
                    } else {
                        stop_clicked = ui
                            .button(t!("stop_download").to_string())
                            .small()
                            .disabled(!can_stop)
                            .clicked();
                        flush_clicked = ui.button(t!("flush_dns")).small().clicked();
                        settings_clicked = ui
                            .button(t!("toolbox_settings").to_string())
                            .small()
                            .clicked();
                    }
                });
        });
        if stop_clicked {
            self.cancel_tool_task();
        }
        if flush_clicked {
            let request = crate::application::shell::FlushDnsRequest::new().with_origin(
                crate::application::operation::UiOrigin {
                    page: "toolbox",
                    entry: "flush_dns",
                },
            );
            if self.execute_user(Ok(request)).completed().is_some() {
                self.notify_toast(Some(ToastMessage::info(t!("dns_cache_flushed").to_string())));
            }
        }
        if settings_clicked {
            self.settings.tab = 2;
            self.open_settings(ui);
        }
    }

    fn toolsearch_pane(&mut self, ui: &mut Ui<'_>) {
        let host = "table-toolSearch";
        self.table_filter
            .insert(host.to_owned(), self.tool_filter.clone());
        self.table_filter_type
            .insert(host.to_owned(), self.tool_filter_type);
        self.table_regex.insert(host.to_owned(), self.tool_regex);
        ui.column().w_fill().h_fill().gap(0).children(|ui| {
            self.table_pane(ui, host, "toolSearch", false);
            let count = self
                .table_filtered_count
                .get(host)
                .copied()
                .unwrap_or_else(|| {
                    self.data
                        .tables
                        .get("toolSearch")
                        .map_or(0, |def| def.rows.len())
                });
            self.toolsearch_filter_bar(ui, host, count);
        });
    }

    fn toolsearch_filter_bar(&mut self, ui: &mut Ui<'_>, host: &str, count: usize) {
        let lang = self.lang;
        let options: Vec<(usize, String)> = ui.local_mut(
            ("toolsearch_filter_options", lang, host.to_owned()),
            Vec::<(usize, String)>::new,
            |options: &mut Vec<(usize, String)>| {
                if options.is_empty() {
                    let headers: Vec<String> = self
                        .data
                        .tables
                        .get("toolSearch")
                        .map(|def| def.cols.iter().map(|col| tr(&col.t).into_owned()).collect())
                        .unwrap_or_default();
                    *options = std::iter::once((0, t!("all").to_string()))
                        .chain(
                            headers
                                .iter()
                                .enumerate()
                                .map(|(index, header)| (index + 1, header.clone())),
                        )
                        .collect();
                }
                options.clone()
            },
        );
        let history = self.tool_history.clone();
        let type_before = self.tool_filter_type;
        let regex_before = self.tool_regex;
        let accent = ui.theme().accent;
        let mut submitted = false;
        let mut update_clicked = false;
        self.begin_filter_input(ui, "table-toolSearch");
        ui.row()
            .w_fill()
            .h(34.0)
            .px(4.0)
            .gap(6.0)
            .items_center()
            .children(|ui| {
                ui.select(&mut self.tool_filter_type, &options).small();
                let mut history_open = self.tool_history_open;
                let field = crate::ui::controls::completion::completion_field(
                    ui,
                    "tool-filter",
                    &mut self.tool_filter,
                    &history,
                    &mut history_open,
                    &t!("enter_filter_text_press_enter_to_save_se_5c39372c").to_string(),
                    &t!("search_history").to_string(),
                    false,
                    24.0,
                    true,
                );
                self.tool_history_open = history_open;
                let filter_value = self.tool_filter.clone();
                self.register_filter_input(ui, "table-toolSearch", &field.response, &filter_value);
                submitted |= field.submitted;
                if field.accepted {
                    submitted = false;
                }
                ui.checkbox(&mut self.tool_regex, t!("regex"));
                ui.text(format!("{}: {count}", t!("count"))).text_sm();
                ui.text(&self.tool_date).text_sm().text_color(accent);
                if ui
                    .button(t!("update_repository").to_string())
                    .small()
                    .clicked()
                {
                    update_clicked = true;
                }
            });
        if submitted {
            AppConfig::remember(&mut self.tool_history, &self.tool_filter);
            self.save_config();
        }
        if self.tool_filter_type != type_before || self.tool_regex != regex_before {
            self.save_config();
        }
        if update_clicked {
            self.start_repo_update();
        }
    }

    /// Rebuilds the visible tool table from `data.tool_repo` and saved run counts.
    pub(crate) fn rebuild_tool_rows(&mut self) {
        let tools = self.data.tool_repo.tools.clone();
        let default_icon = "../assets/icons/revtools/default.ico".to_owned();
        let mut entries: Vec<(usize, Vec<String>, serde_json::Value, u32)> =
            Vec::with_capacity(tools.len());
        for (index, entry) in tools.iter().enumerate() {
            let display = entry.display_name();
            let version = if entry.ver.trim().is_empty() {
                "-"
            } else {
                entry.ver.trim()
            };
            let category = if entry.category_zhcn.trim().is_empty() {
                entry.category.trim()
            } else {
                entry.category_zhcn.trim()
            };
            let pkg = if entry.pkgtype_zhcn.trim().is_empty() {
                entry.pkgtype.trim()
            } else {
                entry.pkgtype_zhcn.trim()
            };
            let descript = if entry.descript_zhcn.trim().is_empty() {
                entry.descript.trim()
            } else {
                entry.descript_zhcn.trim()
            };
            let run_count = self.tool_run_counts.get(&entry.name).copied().unwrap_or(0);
            let candidate = if entry.icon.trim().is_empty() {
                default_icon.clone()
            } else if entry.icon.starts_with("data:") {
                entry.icon.clone()
            } else {
                format!(
                    "../assets/icons/{}",
                    entry.icon.trim().trim_start_matches('/')
                )
            };
            let icon = if self.icons.contains(&candidate) {
                candidate
            } else {
                default_icon.clone()
            };
            entries.push((
                index,
                vec![
                    index.to_string(),
                    display.to_owned(),
                    version.to_owned(),
                    category.to_owned(),
                    pkg.to_owned(),
                    descript.to_owned(),
                    run_count.to_string(),
                ],
                serde_json::Value::String(icon),
                run_count,
            ));
        }
        if self.settings.sort_runs {
            entries.sort_by(|a, b| b.3.cmp(&a.3).then(a.0.cmp(&b.0)));
        }
        let rows: Vec<Vec<String>> = entries.iter().map(|item| item.1.clone()).collect();
        let icons = serde_json::Value::Array(entries.into_iter().map(|item| item.2).collect());
        if let Some(def) = self.data.table_mut("toolSearch") {
            def.rows = rows;
            def.row_icons = icons;
            def.icon_col = Some(1);
            def.menu = Some("tool_list".into());
        }
        self.tool_date = if self.data.tool_repo.release.trim().is_empty() {
            "-".into()
        } else {
            self.data.tool_repo.release.clone()
        };
    }

    fn refresh_tool_list(&mut self) {
        let manifest = repo_root(&self.settings.repo_dir).join("toolrepo.json");
        let repo = ToolRepo::load(&manifest).unwrap_or_else(|| ToolRepo::embedded().clone());
        self.data.tool_repo = repo;
        self.rebuild_tool_rows();
        log::info!("Refreshed tool list");
        self.notify_toast(Some(ToastMessage::info(t!("refreshed").to_string())));
    }

    fn tool_entry_for_cells(&self, cells: &[String]) -> Option<(usize, ToolEntry)> {
        let index = cells.first()?.trim().parse::<usize>().ok()?;
        let entry = self.data.tool_repo.tools.get(index)?;
        Some((index, entry.clone()))
    }

    fn start_repo_update(&mut self) {
        if self.tool_task.is_some() {
            log::warn!("Tool download already pending");
            self.notify_toast(Some(ToastMessage::warn(t!("tool_download_pending").to_string())));
            return;
        }
        log::info!("Tool repository update started");
        let request =
            crate::application::storage::ToolRepoUpdateRequest::new(self.settings.repo_dir.clone())
                .with_origin(crate::application::operation::UiOrigin {
                    page: "toolbox",
                    entry: "repo_update",
                });
        let _ = self.execute_user(Ok(request));
    }

    fn start_tool_download(&mut self, index: usize, entry: ToolEntry) {
        let display_name = entry.display_name().to_owned();
        log::info!("Downloading tool package");
        self.notify_toast(Some(ToastMessage::info(
            t!("tool_downloading_named", name = display_name).to_string(),
        )));
        let request = crate::application::storage::ToolDownloadRequest::new(
            index,
            entry,
            self.settings.repo_url.clone(),
            self.settings.repo_dir.clone(),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "toolbox",
            entry: "tool_download",
        });
        let _ = self.execute_user(Ok(request));
    }

    fn cancel_tool_task(&mut self) {
        if let Some(task) = &self.tool_task {
            task.progress.cancel();
        }
    }

    pub(crate) fn poll_tool_task(&mut self) {
        let Some(task) = self.tool_task.as_mut() else {
            return;
        };
        let fraction = task.progress.fraction();
        let polled = match task.job.poll() {
            OneShotPoll::Pending => None,
            OneShotPoll::Ready(result) => Some((task.kind, result)),
            OneShotPoll::Failed => Some((
                task.kind,
                Err(crate::application::error::AppError::Background(
                    crate::application::error::BackgroundError::Panicked,
                )),
            )),
        };
        self.rev_progress = fraction;
        let Some((kind, outcome)) = polled else {
            return;
        };
        self.tool_task = None;
        self.rev_progress = 0.0;
        match (kind, outcome) {
            (ToolTaskKind::Repo, Ok(ToolTaskResult::RepoUpdated(repo))) => {
                let release = repo.release.clone();
                let count = repo.tools.len();
                self.data.tool_repo = repo;
                self.rebuild_tool_rows();
                log::info!("Tool repository updated");
                self.notify_toast(Some(ToastMessage::info(
                    t!("repo_update_loaded", release = release, tools = count).to_string(),
                )));
            }
            (ToolTaskKind::Repo, Ok(_)) => {}
            (ToolTaskKind::Repo, Err(error)) => {
                if matches!(
                    error,
                    crate::application::error::AppError::Background(
                        crate::application::error::BackgroundError::Cancelled
                    )
                ) {
                    log::warn!("Tool repository update cancelled");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("tool_download_cancelled").to_string(),
                    )));
                } else {
                    log::error!("Tool repository update failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(
                        t!("repo_update_failed", error = error.to_string()).to_string(),
                    )));
                }
            }
            (ToolTaskKind::Tool(index), Ok(ToolTaskResult::ToolDownloaded)) => {
                let Some(entry) = self.data.tool_repo.tools.get(index).cloned() else {
                    return;
                };
                if let Some((path, _)) = tool_exec_target(&entry, &self.settings.repo_dir) {
                    if !path.exists() {
                        log::error!("Tool file missing after download");
                        let path_text = path.to_string_lossy();
                        self.notify_toast(Some(ToastMessage::error(
                            t!(
                                "tool_file_missing_after_download",
                                path = path_text.as_ref()
                            )
                            .to_string(),
                        )));
                        return;
                    }
                }
                self.execute_tool_entry(index, &entry);
            }
            (ToolTaskKind::Tool(_), Ok(_)) => {}
            (ToolTaskKind::Tool(_), Err(error)) => {
                if matches!(
                    error,
                    crate::application::error::AppError::Background(
                        crate::application::error::BackgroundError::Cancelled
                    )
                ) {
                    log::warn!("Tool download cancelled");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("tool_download_cancelled").to_string(),
                    )));
                } else {
                    log::error!("Tool download failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(
                        t!("tool_download_failed", error = error.to_string()).to_string(),
                    )));
                }
            }
        }
    }

    pub(crate) fn poll_clean_task(&mut self) {
        let Some(task) = self.clean_task.as_mut() else {
            return;
        };
        let kind = task.kind;
        let outcome = match task.job.poll() {
            OneShotPoll::Pending => return,
            OneShotPoll::Ready(outcome) => outcome,
            OneShotPoll::Failed => Err(crate::application::error::AppError::Background(
                crate::application::error::BackgroundError::Panicked,
            )),
        };
        self.clean_task = None;
        match outcome {
            Ok(CleanOutcome::Scanned(clusters)) => {
                let count = clusters.len();
                let rows: Vec<Vec<String>> = clusters.iter().map(clean_row_from_cluster).collect();
                log::info!("Cleaner scan complete");
                self.clean_rows = Arc::new(rows);
                self.clean_clusters = clusters;
                self.clean_selected = None;
                self.clean_sort = None;
                self.clean_status = format!(
                    "{} {} {}",
                    t!("status_scan_complete_found"),
                    count,
                    t!("junk_folders")
                );
                self.clean_detail = self
                    .clean_rows
                    .first()
                    .map(|row| clean_row_detail(row))
                    .unwrap_or_default();
            }
            Ok(CleanOutcome::Cleaned(result)) => {
                let report = result.report;
                let remaining = result.remaining;
                let permission_denied = report.permission_denied > 0
                    || remaining
                        .iter()
                        .any(|cluster| cluster.has_permission_denied());
                log::info!("Cleaner clean complete");
                self.clean_selected = None;
                if remaining.is_empty() {
                    self.clean_rows = Arc::new(Vec::new());
                    self.clean_detail.clear();
                    self.clean_status = format!(
                        "{} {} {}",
                        t!("status_clean_complete_removed"),
                        report.clusters,
                        t!("junk_folders")
                    );
                    self.notify_toast(Some(ToastMessage::info(t!("cleanup_complete").to_string())));
                } else {
                    let count = remaining.len();
                    let rows: Vec<Vec<String>> =
                        remaining.iter().map(clean_row_from_cluster).collect();
                    self.clean_clusters = remaining;
                    self.clean_rows = Arc::new(rows);
                    self.clean_detail = self
                        .clean_rows
                        .first()
                        .map(|row| clean_row_detail(row))
                        .unwrap_or_default();
                    let message = t!("clean_partial_complete", count = count).to_string();
                    self.clean_status = message.clone();
                    let toast = if permission_denied {
                        t!("clean_permission_denied").to_string()
                    } else {
                        message
                    };
                    log::warn!("Cleaner clean partially completed");
                    self.notify_toast(Some(ToastMessage::warn(toast)));
                }
            }
            Err(error) => match kind {
                CleanTaskKind::Scan => {
                    log::error!("Cleaner scan failed: {error}");
                    let message = t!("junk_scan_failed", error = error.to_string()).to_string();
                    self.clean_status = message.clone();
                    self.notify_toast(Some(ToastMessage::error(message)));
                }
                CleanTaskKind::Clean => {
                    log::error!("Cleaner clean failed: {error}");
                    let message = t!("junk_clean_failed", error = error.to_string()).to_string();
                    self.clean_status = message.clone();
                    self.notify_toast(Some(ToastMessage::error(message)));
                }
            },
        }
    }

    fn try_open_builtin_info_tool(&mut self, name: &str) -> bool {
        let lower = name.trim().to_ascii_lowercase();
        let target = match lower.as_str() {
            "sysinfo" | "systeminfo" | "ipv4" | "ipv6" | "系统信息" => ("entry", "sysinfo"),
            "route" | "路由表" => ("network", "route"),
            _ => return false,
        };
        self.open_kernel_location(target.0, target.1);
        true
    }

    pub(crate) fn open_kernel_location(&mut self, west_tab: &str, north_tab: &str) {
        let kernel = &self.data.layout.kernel;
        let Some(west_index) = kernel.west_tabs.iter().position(|tab| tab.tab == west_tab) else {
            return;
        };
        let north_index = kernel
            .west_panes
            .iter()
            .find(|pane| pane.tab == west_tab)
            .and_then(|pane| pane.north_tabs.iter().position(|tab| tab.tab == north_tab))
            .unwrap_or(0);
        self.page = 1;
        self.kernel_tab = west_index;
        if self.kernel_north.len() <= west_index {
            self.kernel_north.resize(west_index + 1, 0);
        }
        self.kernel_north[west_index] = north_index;
        self.last_refreshed_kernel = None;
    }

    fn execute_tool_entry(&mut self, index: usize, entry: &ToolEntry) {
        if entry.kind == 5 && self.try_open_builtin_info_tool(&entry.name) {
            log::info!("Opened in-app system info tool");
            self.record_tool_run(index, &entry.name);
            return;
        }
        let request = crate::application::shell::LaunchToolEntryRequest::new(
            entry.clone(),
            self.settings.repo_dir.clone(),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "toolbox",
            entry: "launch_tool",
        });
        if self.execute_user(Ok(request)).completed().is_some() {
            log::info!("Launched tool");
            self.record_tool_run(index, &entry.name);
            self.notify_toast(Some(ToastMessage::info(format!(
                "{}: {}",
                t!("tool_launched"),
                entry.display_name()
            ))));
        }
    }

    fn record_tool_run(&mut self, index: usize, name: &str) {
        if !self.settings.count_runs {
            return;
        }
        let count = {
            let entry = self.tool_run_counts.entry(name.to_owned()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        if self.settings.sort_runs {
            self.rebuild_tool_rows();
        } else {
            self.update_tool_row_count(index, count);
        }
        self.save_config();
    }

    fn update_tool_row_count(&mut self, index: usize, count: u32) {
        let key = index.to_string();
        if let Some(def) = self.data.table_mut("toolSearch")
            && let Some(row) = def
                .rows
                .iter_mut()
                .find(|row| row.first().map(String::as_str) == Some(key.as_str()))
            && row.len() > 6
        {
            row[6] = count.to_string();
        }
    }

    fn launch_legacy_grid_tool(&mut self, name: &str, display_name: &str) {
        if self.try_open_builtin_info_tool(name) {
            self.notify_toast(Some(ToastMessage::info(format!(
                "{}: {display_name}",
                t!("tool_launched")
            ))));
            return;
        }
        let request = crate::application::shell::LaunchToolRequest::new(
            name.to_owned(),
            self.settings.repo_dir.clone(),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "toolbox",
            entry: "legacy_grid",
        });
        if self.execute_user(Ok(request)).completed().is_some() {
            self.notify_toast(Some(ToastMessage::info(format!(
                "{}: {display_name}",
                t!("tool_launched")
            ))));
        }
    }

    pub(crate) fn run_tool_cells(&mut self, cells: &[String], force: bool) {
        let Some((index, entry)) = self.tool_entry_for_cells(cells) else {
            return;
        };
        self.run_tool_index(index, entry, force);
    }

    fn run_tool_index(&mut self, index: usize, entry: ToolEntry, force: bool) {
        if matches!(entry.kind, 5 | 6 | 8) {
            self.execute_tool_entry(index, &entry);
            return;
        }
        let target = tool_exec_target(&entry, &self.settings.repo_dir);
        let exists = target.as_ref().is_some_and(|(path, _)| path.exists());
        if !force && exists {
            self.execute_tool_entry(index, &entry);
            return;
        }
        if entry.uri.trim().is_empty() {
            self.execute_tool_entry(index, &entry);
            return;
        }
        if let Some(task) = &self.tool_task {
            if task.kind == ToolTaskKind::Tool(index) {
                return;
            }
            log::warn!("Tool download already pending");
            self.notify_toast(Some(ToastMessage::warn(t!("tool_download_pending").to_string())));
            return;
        }
        self.start_tool_download(index, entry);
    }

    fn reset_tool_run_count(&mut self, index: usize, name: &str) {
        self.tool_run_counts.remove(name);
        if self.settings.sort_runs {
            self.rebuild_tool_rows();
        } else {
            self.update_tool_row_count(index, 0);
        }
        self.save_config();
        self.notify_toast(Some(ToastMessage::info(t!("run_count_reset").to_string())));
    }

    fn open_tool_folder(&mut self, entry: &ToolEntry) {
        let dir = tool_workdir(entry, &self.settings.repo_dir);
        if !dir.exists() {
            log::warn!("Tool path not found");
            self.notify_toast(Some(ToastMessage::warn(format!(
                "{}: {}",
                t!("tool_path_not_found_configure_the_folder_fec1fb0d"),
                dir.to_string_lossy()
            ))));
            return;
        }
        if self.execute_shell(
            crate::application::shell::ShellOpenTarget::Folder(dir.to_string_lossy().into_owned()),
            "toolbox",
            "open_folder",
        ) {
            self.notify_toast(Some(ToastMessage::info(format!(
                "{}: {}",
                t!("open_folder_o"),
                dir.to_string_lossy()
            ))));
        }
    }

    fn open_tool_cmd(&mut self, entry: &ToolEntry) {
        let dir = tool_workdir(entry, &self.settings.repo_dir);
        if let Err(error) = std::fs::create_dir_all(&dir) {
            log::error!("Failed to create tool directory: {error}");
            self.notify_toast(Some(ToastMessage::error(format!(
                "{}: {error}",
                t!("failed_to_open_folder_2")
            ))));
            return;
        }
        if self.execute_shell(
            crate::application::shell::ShellOpenTarget::CmdPrompt(
                dir.to_string_lossy().into_owned(),
            ),
            "toolbox",
            "open_cmd",
        ) {
            self.notify_toast(Some(ToastMessage::info(format!(
                "{}: {}",
                t!("command_prompt_h"),
                dir.to_string_lossy()
            ))));
        }
    }

    fn show_tool_properties(&mut self, entry: &ToolEntry) {
        let path = tool_exec_target(entry, &self.settings.repo_dir)
            .map(|(path, _)| path)
            .unwrap_or_else(|| repo_root(&self.settings.repo_dir));
        if !path.exists() {
            log::warn!("Tool path not found");
            self.notify_toast(Some(ToastMessage::warn(format!(
                "{}: {}",
                t!("tool_path_not_found_configure_the_folder_fec1fb0d"),
                path.to_string_lossy()
            ))));
            return;
        }
        let _ = self.execute_shell(
            crate::application::shell::ShellOpenTarget::Properties(
                path.to_string_lossy().into_owned(),
            ),
            "toolbox",
            "properties",
        );
    }

    fn create_tool_shortcut(&mut self, entry: &ToolEntry) {
        let request = crate::application::shell::CreateToolShortcutRequest::new(
            entry.clone(),
            self.settings.repo_dir.clone(),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "toolbox",
            entry: "create_shortcut",
        });
        if let Some(path) = self.execute_user(Ok(request)).completed() {
            log::info!("Created desktop shortcut");
            let path_text = path.to_string_lossy();
            self.notify_toast(Some(ToastMessage::info(
                t!("shortcut_created", path = path_text.as_ref()).to_string(),
            )));
        }
    }

    pub(crate) fn handle_tool_ctx(
        &mut self,
        _ui: &mut Ui<'_>,
        label: &str,
        cells: &[String],
    ) -> bool {
        if label == "刷新" {
            self.refresh_tool_list();
            return true;
        }
        let Some((index, entry)) = self.tool_entry_for_cells(cells) else {
            return matches!(
                label,
                "运行"
                    | "强制运行"
                    | "重置运行次数"
                    | "命令提示符"
                    | "打开目录"
                    | "创建桌面快捷方式"
                    | "属性"
            );
        };
        match label {
            "运行" => {
                self.run_tool_cells(cells, false);
                true
            }
            "强制运行" => {
                self.run_tool_cells(cells, true);
                true
            }
            "重置运行次数" => {
                self.reset_tool_run_count(index, &entry.name);
                true
            }
            "命令提示符" => {
                self.open_tool_cmd(&entry);
                true
            }
            "打开目录" => {
                self.open_tool_folder(&entry);
                true
            }
            "创建桌面快捷方式" => {
                self.create_tool_shortcut(&entry);
                true
            }
            "属性" => {
                self.show_tool_properties(&entry);
                true
            }
            _ => false,
        }
    }

    fn reverse_grid_pane(&mut self, ui: &mut Ui<'_>, grid_key: &str) {
        let Some(grid) = self.data.extras.reverse_grids.get(grid_key).cloned() else {
            ui.text(t!("missing_grid_data")).muted();
            return;
        };
        if let Some(note) = grid.note.as_deref() {
            ui.text(note).text_sm().muted();
        }
        let spec = theme::spec().grid;
        let icon_size = spec.icon_physical.unwrap_or(16.0);
        let columns = grid.rows.iter().map(Vec::len).max().unwrap_or(0);
        let col_widths: Vec<f32> = if let Some(width) = spec.fixed_width {
            vec![width; columns]
        } else {
            let font = cpui::Font::ui(ui.theme().font_size_sm);
            let mut widths = vec![96.0f32; columns];
            for row in &grid.rows {
                for (col, cell) in row.iter().enumerate() {
                    let Some(info) = cell else { continue };
                    let name = info.first().cloned().unwrap_or_default();
                    let display = tr(&name);
                    let measured = ui.font_system().measure(font, &display);
                    let width = (measured + 36.0).ceil().clamp(96.0, 210.0);
                    if let Some(slot) = widths.get_mut(col) {
                        *slot = slot.max(width);
                    }
                }
            }
            widths
        };
        let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
            ui.column().gap(spec.row_gap).children(|ui| {
                for row in &grid.rows {
                    ui.row().gap(spec.col_gap).children(|ui| {
                        for (col, cell) in row.iter().enumerate() {
                            let width = col_widths.get(col).copied().unwrap_or(130.0);
                            if let Some(info) = cell {
                                let name = info.first().cloned().unwrap_or_default();
                                let display_name = tr(&name).into_owned();
                                let icon = info.get(1).cloned().unwrap_or_default();
                                let target_name = info
                                    .get(2)
                                    .map(String::as_str)
                                    .filter(|target| !target.is_empty());
                                let repo_index =
                                    target_name.and_then(|target| {
                                        self.data.tool_repo.tools.iter().position(|entry| {
                                            entry.name.eq_ignore_ascii_case(target)
                                        })
                                    });
                                let bitmap = self.icons.get(&icon);
                                let clicked = ui
                                    .container(
                                        Style::row()
                                            .w(width)
                                            .h(spec.button_height)
                                            .px(spec.button_px)
                                            .gap(spec.button_gap)
                                            .items_center()
                                            .bg(spec.bg)
                                            .border(1.0, spec.border)
                                            .rounded(spec.button_radius),
                                    )
                                    .hover(move |s| {
                                        s.bg(spec.hover_bg).border(1.0, spec.hover_border)
                                    })
                                    .children_with_response(|ui| {
                                        if let Some(b) = bitmap.as_ref() {
                                            ui.image(b).size(icon_size, icon_size);
                                        } else {
                                            ui.icon(IconName::Package).size(icon_size);
                                        }
                                        ui.text(&display_name)
                                            .text_size(spec.font_size)
                                            .text_color(spec.text)
                                            .truncate();
                                    })
                                    .1
                                    .clicked();
                                if clicked {
                                    if let Some(index) = repo_index {
                                        let entry = self.data.tool_repo.tools[index].clone();
                                        if grid_key == "revSysToolsGrid" {
                                            if entry.kind == 5 {
                                                self.execute_tool_entry(index, &entry);
                                            } else {
                                                self.launch_legacy_grid_tool(&name, &display_name);
                                            }
                                        } else {
                                            self.run_tool_index(index, entry, false);
                                        }
                                    } else if grid_key != "revSysToolsGrid" && target_name.is_some()
                                    {
                                        log::warn!("Tool unavailable");
                                        self.notify_toast(Some(ToastMessage::warn(
                                            t!("tool_unavailable").to_string(),
                                        )));
                                    } else {
                                        self.launch_legacy_grid_tool(&name, &display_name);
                                    }
                                }
                            } else {
                                ui.container(Style::row().w(width).h(28.0))
                                    .children(|_ui| {});
                            }
                        }
                    });
                }
            });
        });
        let host = format!("scroll:reverse-grid-{grid_key}");
        self.sync_scroll_position(ui, &host, &scroll);
    }

    fn cleaner_pane(&mut self, ui: &mut Ui<'_>) {
        let busy = self.clean_task.is_some();
        let scanning = matches!(
            self.clean_task.as_ref().map(|task| task.kind),
            Some(CleanTaskKind::Scan)
        );
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(&self.clean_status).text_sm();
            ui.spacer();
            if busy {
                let label = if scanning {
                    t!("scanning").to_string()
                } else {
                    t!("cleaning").to_string()
                };
                ui.text(label).muted().text_sm();
            }
        });
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.checkbox(&mut self.clean_custom, t!("custom_folders"));
            ui.checkbox(&mut self.clean_builtin, t!("built_in_folders"));
            ui.spacer();
            if ui
                .button(t!("scan_2").to_string())
                .small()
                .primary()
                .disabled(busy)
                .clicked()
            {
                if !self.clean_custom && !self.clean_builtin {
                    log::warn!("No clean scope selected");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("no_clean_scope_selected").to_string(),
                    )));
                } else {
                    self.clean_rows = Arc::new(Vec::new());
                    self.clean_clusters.clear();
                    self.clean_selected = None;
                    self.clean_detail.clear();
                    self.clean_status = format!("{}...", t!("scanning"));
                    let request = crate::application::storage::CleanerScanRequest::new(
                        self.clean_custom,
                        self.clean_builtin,
                        self.settings.clean_paths.clone(),
                        self.settings.clean_exts.clone(),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "toolbox",
                        entry: "cleaner_scan",
                    });
                    let _ = self.execute_user(Ok(request));
                }
            }
            if ui
                .button(t!("clean").to_string())
                .small()
                .disabled(busy)
                .clicked()
            {
                if self.clean_rows.is_empty() || self.clean_clusters.is_empty() {
                    log::warn!("Scan for junk files first");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("scan_for_junk_files_first").to_string(),
                    )));
                } else {
                    self.clean_status = t!("cleaning").to_string();
                    let clusters = std::mem::take(&mut self.clean_clusters);
                    let request = crate::application::storage::CleanerCleanRequest::new(clusters)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "toolbox",
                            entry: "cleaner_clean",
                        });
                    let _ = self.execute_user(Ok(request));
                }
            }
            if ui.button(t!("settings_2")).small().clicked() {
                self.settings.tab = 2;
                self.open_settings(ui);
            }
        });
        ui.separator();
        ui.column().w_fill().h_fill().gap(4).children(|ui| {
            self.clean_table(ui);
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("folder_path")).font_semibold();
                ui.spacer();
                if ui.button(t!("select_folder")).small().clicked() {
                    ui.show_file_dialog(
                        "clean-folder",
                        FileDialog::open_folder().title(t!("select_folder_to_clean").to_string()),
                    );
                }
            });
            ui.text_input(&mut self.clean_detail)
                .multiline(6)
                .mono()
                .w_fill()
                .h(120.0);
        });
        if let Some(paths) = ui.file_dialog_result("clean-folder")
            && let Some(p) = paths.first()
        {
            let path = p.to_string_lossy().to_string();
            let exists = self
                .settings
                .clean_paths
                .lines()
                .any(|line| line.trim().eq_ignore_ascii_case(&path));
            if exists {
                log::warn!("Clean folder already exists");
                let message = t!("clean_folder_exists").to_string();
                self.clean_status = message.clone();
                self.notify_toast(Some(ToastMessage::warn(message)));
            } else {
                let current = self.settings.clean_paths.trim_end().to_owned();
                self.settings.clean_paths = if current.is_empty() {
                    path.clone()
                } else {
                    format!("{current}\n{path}")
                };
                self.clean_custom = true;
                self.save_config();
                let message = t!("clean_folder_added", path = path.as_str()).to_string();
                self.clean_status = message.clone();
                self.notify_toast(Some(ToastMessage::info(message)));
            }
        }
    }

    fn clean_table(&mut self, ui: &mut Ui<'_>) {
        let cols = self
            .data
            .tables
            .get("junkFolders")
            .map(|d| d.cols.clone())
            .unwrap_or_default();
        let rows = Arc::clone(&self.clean_rows);
        let mut selected = self.clean_selected;
        let mut sort = self.clean_sort;
        let mut order: Vec<usize> = (0..rows.len()).collect();
        if let Some(s) = sort {
            let dir = sort_dir(s);
            order.sort_by(|a, b| {
                let sa = rows[*a].get(s.column).map(String::as_str).unwrap_or("");
                let sb = rows[*b].get(s.column).map(String::as_str).unwrap_or("");
                sort_compare(sa, sb, dir)
            });
        }
        let result = self.render_flat_table(
            ui,
            "clean-junk-folders",
            &cols,
            rows.as_slice(),
            Some(&order),
            false,
            23.0,
            &mut selected,
            Some(&mut sort),
        );
        self.clean_sort = sort;
        if result.sort_changed {
            self.clean_selected = None;
        } else {
            self.clean_selected = selected;
        }
        if result.activated.is_some() || result.changed {
            if let Some(i) = self.clean_selected
                && let Some(actual) = order.get(i)
                && let Some(r) = self.clean_rows.get(*actual)
            {
                self.clean_detail = clean_row_detail(r);
            }
        }
        if rows.is_empty() {
            ui.text(t!("no_junk_files_click_scan_to_start"))
                .muted()
                .text_sm();
        }
    }
}
